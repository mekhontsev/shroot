#define _GNU_SOURCE
#include "fd_return.h"
#include "fd_return_policy.h"
#include "fd_channel.h"
#include "fd_inbox.h"
#include <errno.h>
#include <fcntl.h>

static int release(struct md_fd_return *r) {
    if (r->mailbox_plus_one) md_fd_inbox_close((int)(r->mailbox_plus_one-1));
    int error=md_fd_channel_output_end(r->channel,&r->channel_order,r->request);
    md_fd_delivery_dispose(&r->delivery);
    md_fd_channel_release(r->channel);
    int ended=md_fd_order_release(&r->files);
    *r=(struct md_fd_return){0}; return error ? error : ended;
}
int md_fd_return_begin(struct md_fd_return *r, struct md_fd_origins *files, int source,
        struct md_fd_object *origin, unsigned flags, struct md_fd_receipt *receipt,
        struct md_resource_wakeup *wake) {
    if (!r || !files || source<0 || !receipt) return -EINVAL;
    if (r->files.table || r->delivery.capacity) return -EBUSY;
    int error=md_fd_delivery_prepare_mapped(&r->delivery,files,&origin,flags,1,
        &r->update,&r->number,receipt);
    if (!error) {
        r->source=source; r->endpoint=-1;
        error=md_fd_order_begin(files,&r->files,wake);
        if (error>=0) return 0;
    }
    release(r); return error;
}
int md_fd_return_vector_begin(struct md_fd_return *r, struct md_fd_origins *files,
        const int *sources, unsigned count, const struct md_fd_return_publication *publication,
        struct md_resource_wakeup *wake) {
    if (!r || !files || !sources || !count || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    if (r->files.table || r->delivery.capacity) return -EBUSY;
    for (unsigned i=0;i<count;++i) if (sources[i]<0) return -EBADF;
    int error=0;
    if (publication) {
        if (!!publication->memory==!!publication->observation) return -EINVAL;
        if (publication->observation) {
            if (publication->directory<0 || publication->observation->capacity) return -EINVAL;
            error=md_fd_delivery_prepare_observed(&r->delivery,files,publication->origins,
                publication->flags,count,publication->updates,publication->numbers,publication->observation);
        } else error=md_fd_delivery_prepare_mapped(&r->delivery,files,publication->origins,
            publication->flags,count,publication->updates,publication->numbers,publication->memory);
    }
    if (error) return error;
    r->vector=sources; r->count=count; r->endpoint=-1;
    if (publication) { r->observation=publication->observation; r->observation_directory=publication->directory; }
    error=md_fd_order_begin(files,&r->files,wake);
    if (error>=0) return 0;
    release(r); return error;
}
int md_fd_return_progress(struct md_fd_return *r, struct md_resource_wakeup *wake) {
    if (!r || !r->files.table) return -EINVAL;
    if (r->state!=MD_FD_RETURN_PENDING) return -EALREADY;
    int error=0;
    if (md_fd_order_state(&r->files)==MD_RESOURCE_ORDER_READY) {
        error=md_fd_order_start(&r->files);
        if (error) return error;
    }
    if (md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING) return MD_FD_RETURN_WAIT;
    if (!r->channel) {
        r->confirmed=0;
        error=md_fd_origins_channel(r->files.table,&r->endpoint,&r->channel);
        if (error==-ESTALE) {
            error=md_fd_origins_channel_candidate(r->files.table,&r->endpoint,&r->channel);
            if (error) return error;
            r->checking=1;
        }
        if (error) return error;
    }
    if (r->checking) return MD_FD_RETURN_CHECK;
    if (r->endpoint<0) { r->admission=1; return MD_FD_RETURN_ADMIT; }
    int started=md_fd_channel_output_start(r->channel,&r->channel_order,wake);
    if (started<=0) return started ? started : MD_FD_RETURN_WAIT;
    if (r->observation) error=md_fd_table_observation_begin(r->observation,r->observation_directory,r->count);
    if (!error) error=r->vector ? md_fd_channel_output_vector(r->channel,r->vector,r->count,&r->request)
        : md_fd_channel_output_send(r->channel,r->source,&r->request);
    if (error) return error;
    r->state=MD_FD_RETURN_QUEUED; return MD_FD_RETURN_READY;
}
int md_fd_return_try_single(struct md_fd_return *r) {
    /* Installation precedes copying the FD word. A terminal stop between
     * them must not strand an unpublished FD in a surviving peer's table. */
    if (!r->admission || r->state!=MD_FD_RETURN_PENDING || r->endpoint>=0
            || r->count!=1 || r->delivery.capacity || !md_fd_origins_exclusive(&r->files)) return 0;
    /* ADDFD cannot install O_PATH. Keep that exact open description on
     * the kernel SCM_RIGHTS path. */
    int flags=fcntl(r->vector[0],F_GETFL);
    if (flags<0 || (flags&O_PATH)) return 0;
    r->state=MD_FD_RETURN_SINGLE;
    return 1;
}
int md_fd_return_observed(struct md_fd_return *r, const struct md_fd_channel_observation *observation) {
    if (!r || !r->checking || md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING) return -EINVAL;
    int error=md_fd_channel_resolve(r->channel,r->files.table,r->endpoint,observation);
    if (error) return error;
    md_fd_channel_release(r->channel); r->channel=NULL; r->endpoint=-1; r->checking=0;
    return 0;
}
int md_fd_return_mailbox(struct md_fd_return *r,uint64_t *name) {
    if (!r || !r->admission || r->vector || r->channel || r->mailbox_plus_one || r->state!=MD_FD_RETURN_PENDING
            || md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING) return -EPERM;
    if (!md_fd_origins_exclusive(&r->files)) {
        /* A dying caller cannot retire temporary endpoints in a shared table. */
        r->state=MD_FD_RETURN_HELPER; *name=0; return 0;
    }
    int fd=md_fd_inbox_mailbox(name);
    if (fd<0) return fd;
    r->mailbox_plus_one=(unsigned)fd+1;
    return 0;
}
int md_fd_return_offer(struct md_fd_return *r,pid_t recipient,uint64_t cookie) {
    if (!r || !cookie || !r->mailbox_plus_one || r->state!=MD_FD_RETURN_PENDING) return -EPERM;
    int socket=(int)(r->mailbox_plus_one-1);
    int error=md_fd_inbox_deliver(socket,recipient,cookie,r->source);
    if (error==MD_FD_INBOX_NEEDS_SLOT) return error;
    md_fd_inbox_close(socket); r->mailbox_plus_one=0;
    if (!error) r->state=MD_FD_RETURN_QUEUED;
    return error;
}
int md_fd_return_slot_available(const struct md_fd_return *r) {
    if ((r->state!=MD_FD_RETURN_HELPER && !(r->state==MD_FD_RETURN_PENDING && r->mailbox_plus_one))
            || r->channel || r->vector
            || r->delivery.capacity!=1 || md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING)
        return 0;
    /* Never offer the source again if the kernel already installed it. */
    int number;
    return md_fd_receipt_read(r->delivery.receipt,1,&number)==0;
}
int md_fd_return_take_slot(struct md_fd_return *r,struct md_fd_order *files,struct md_fd_origin_update *update) {
    if (!md_fd_return_slot_available(r)) return -EINVAL;
    int error=md_fd_order_move(&r->files,files);
    if (error) return error;
    *update=r->update;
    r->update=(struct md_fd_origin_update){0};
    return release(r);
}
int md_fd_return_finish(struct md_fd_return *r, long received, uint64_t token) {
    if (!r || !r->files.table || received < -4095) return -EINVAL;
    int result=received<0 ? (int)received : -EPROTO;
    if (r->state==MD_FD_RETURN_DIRECT || (r->state==MD_FD_RETURN_SINGLE && r->confirmed)) {
        /* Kernel installation has already settled, without a channel packet. */
        if (!received) result=0;
    } else if (md_fd_settled_needs_publication(r->state==MD_FD_RETURN_QUEUED,r->delivery.capacity)) {
        int count=md_fd_delivery_publish(&r->delivery);
        if (count<0) result=count;
        else if (count) {
            /* Never lose an installed caller-owned FD because a later guest
             * acknowledgement failed. Publication does not turn a vector's
             * native output error into success; scalar opens return that FD. */
            if (!r->vector) {
                result=r->number;
                if (r->activation) {
                    int error=md_fd_activation_take(r->activation,&r->files,result);
                    if (error) result=error;
                }
            }
            else if (received==(long)sizeof(uint64_t) && token==r->request) result=0;
        } else if (received==(long)sizeof(uint64_t) && token==r->request
                && (r->vector || (r->delivery.receipt->message.msg_flags&MSG_CTRUNC))) result=r->vector ? 0 : -EMFILE;
    } else if (r->state==MD_FD_RETURN_QUEUED && r->vector) {
        if (received==(long)sizeof(uint64_t) && token==r->request) result=0;
    }
    int error=release(r);
    return result<0 && error ? error : result;
}
int md_fd_return_cancel(struct md_fd_return *r) {
    if (!r) return -EINVAL;
    int error=0;
    if (md_fd_settled_needs_publication(r->state==MD_FD_RETURN_QUEUED,r->delivery.capacity)) {
        int count=md_fd_delivery_publish(&r->delivery);
        if (count<0) error=count;
    }
    int ended=release(r); return error ? error : ended;
}
