#include "fd_capture.h"
#include "fd_inbox.h"
#include "task_descriptor.h"
#include <errno.h>
#include <unistd.h>

int md_fd_capture_native(pid_t actor,int *process,const int *numbers,unsigned count,struct md_received_fds **out) {
    if (!process || !numbers || !count || count>MD_FD_CAPTURE_MAX || !out || *out) return -EINVAL;
    struct md_received_fds *received=NULL;
    int error=md_received_fds_reserve(&received,count);
    for (unsigned i=0;!error && i<count;++i) {
        int fd=md_task_descriptor_copy(actor,numbers[i],process);
        if (fd<0) error=fd;
        else received->fds[received->count++]=fd;
    }
    if (error) {
        md_received_fds_release(received);
        return md_task_descriptor_needs_export(error) ? 0 : error;
    }
    *out=received;
    return 1;
}

void md_fd_capture_cancel(struct md_fd_capture *c) {
    if (c->sender) close(c->listener);
    md_fd_channel_capture_cancel(&c->packet);
    md_received_fds_release(c->result);
    md_fd_channel_release(c->channel);
    *c=(struct md_fd_capture){0};
}
int md_fd_capture_once(struct md_fd_capture *c,pid_t sender,struct md_fd_capture_frame *out) {
    if (sender<=0 || c->channel || c->result) return -EINVAL;
    int error=md_received_fds_reserve(&c->result,1);
    if (error) return error;
    c->listener=md_fd_inbox_publish(&out->inbox);
    if (c->listener<0) {
        error=c->listener;
        md_fd_capture_cancel(c);
        return error;
    }
    c->sender=sender; c->count=1;
    return MD_FD_CAPTURE_ONCE;
}
int md_fd_capture_progress(struct md_fd_capture *c, struct md_fd_origins *files, pid_t group,
        unsigned count,enum md_fd_capture_mode mode,struct md_fd_capture_frame *out) {
    if (!count || count>MD_FD_CAPTURE_MAX || c->packet.channel || c->sender || (c->count && c->count!=count)) return -EINVAL;
    if (c->result && c->result->count==count) return 0;
    int error=0;
    if (!c->result) {
        error=md_received_fds_reserve(&c->result,count);
        if (error) return error;
        c->count=count; c->endpoint=-1;
    }
    if (!c->channel) {
        c->confirmed=0;
        error=md_fd_origins_channel(files,&c->endpoint,&c->channel);
        if (error==-ESTALE) {
            error=md_fd_origins_channel_candidate(files,&c->endpoint,&c->channel);
            if (!error) c->checking=1;
        }
        if (!error && !c->channel) error=md_fd_channel_new(&c->channel);
        if (error) return error;
    }
    unsigned offset=c->result->count;
    *out=(struct md_fd_capture_frame){.endpoint=c->endpoint,.offset=offset};
    if (c->checking) return MD_FD_CAPTURE_CHECK;
    if (c->endpoint<0) return MD_FD_CAPTURE_ADMIT;
    if (c->result->truncated) return 0;
    unsigned n=md_fd_capture_chunk(count-offset);
    error=md_fd_channel_capture_vector_begin(c->channel,group,n,c->result,mode,&c->packet);
    if (error) return error;
    out->count=n; out->token=c->packet.request;
    return MD_FD_CAPTURE_SEND;
}
int md_fd_capture_observed(struct md_fd_capture *c, struct md_fd_origins *files, const struct md_fd_capture_frame *f) {
    if (!c->checking || !c->channel || f->endpoint!=c->endpoint) return -EINVAL;
    int error=md_fd_channel_resolve(c->channel,files,c->endpoint,&f->observation);
    if (!error) { md_fd_channel_release(c->channel); c->channel=NULL; c->endpoint=-1; c->checking=0; }
    return error;
}
int md_fd_capture_admit(struct md_fd_capture *c,struct md_fd_origins *files,const struct md_fd_channel_gate *gate) {
    if (!c->channel || c->checking || c->packet.channel) return -EPERM;
    return md_fd_channel_admit_input(&c->channel,files,&c->endpoint,&c->confirmed,gate,NULL);
}
int md_fd_capture_sent(struct md_fd_capture *c,long sent) {
    if (sent<0) return (int)sent;
    if (c->sender) {
        if (sent) return -EPROTO;
        int fd=md_fd_inbox_take(c->listener,c->sender);
        c->sender=0;
        if (fd<0) return fd;
        c->result->fds[c->result->count++]=fd;
        return 0;
    }
    if (!c->packet.channel) return -EINVAL;
    if (sent!=sizeof(uint64_t)) return -EPROTO;
    return md_fd_channel_capture_vector_finish(&c->packet);
}
struct md_received_fds *md_fd_capture_take(struct md_fd_capture *c) {
    if (!c->result || (!c->result->truncated && c->result->count!=c->count) || c->packet.channel) return NULL;
    struct md_received_fds *result=c->result; c->result=NULL;
    md_fd_capture_cancel(c); return result;
}
