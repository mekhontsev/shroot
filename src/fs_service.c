#define _GNU_SOURCE
#include "fd_exchange.h"
#include "event_wait.h"
#include "fs_service.h"
#include "directory_cursor.h"
#include "mount_propagation.h"
#include "fs_engine.h"
#include "fs_continuation.h"
#include "image_catalogue.h"
#include "inode_watch.h"
#include "ipc_credentials.h"
#include "shm_bridge.h"
#include "ofd_order.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/eventfd.h>
#include "event_signal.h"
#include <unistd.h>

#ifdef MD_FS_TESTING
static void (*observer)(enum md_fs_checkpoint, const struct md_fs_packet *, void *);
static void *observation;
void md_fs_observe(void (*fn)(enum md_fs_checkpoint, const struct md_fs_packet *, void *), void *context) {
    observer = fn; observation = context;
}
#define OBSERVE(stage, packet) do { if (observer) observer(stage, packet, observation); } while (0)
#else
#define OBSERVE(stage, packet) ((void)0)
#endif

enum {
    POLL_LISTENER, POLL_STOP, POLL_WORK, POLL_NOTIFICATION, POLL_WATCH,
    POLL_EXCHANGE, POLL_CURSOR, POLL_IPC, POLL_SHM, BASE, SLOTS=32
};
int md_fs_listener_bind(const char *name) {
    struct sockaddr_un address;
    long length = md_fs_address(name, &address); if (length < 0) return (int)length;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;
    if (bind(fd, (struct sockaddr *)&address, (socklen_t)length)) {
        int r = -errno; close(fd); return r;
    }
    return fd;
}
int md_fs_listener_activate(int fd) {
    return listen(fd,SLOTS) ? -errno : 0;
}
int md_fs_listen(const char *name) {
    int fd=md_fs_listener_bind(name);
    if (fd<0) return fd;
    int error=md_fs_listener_activate(fd);
    if (error) { close(fd); return error; }
    return fd;
}
static int valid(const struct md_fs_packet *q, size_t size, const struct md_fs_rights *rights) {
    if (size < offsetof(struct md_fs_packet, data) || q->magic != MD_FS_MAGIC
            || q->version != MD_FS_VERSION || q->descriptors > 3 || (q->cwd & ~q->descriptors)
            || (q->cwd && !q->exchange) || q->value_size>MD_FS_VALUE_MAX || q->actor <= 0
            || !q->length[0] || !q->length[1] || q->length[0] > PATH_MAX || q->length[1] > PATH_MAX
            || size != offsetof(struct md_fs_packet, data) + q->length[0] + q->length[1] + q->value_size
            || rights->count != ((q->descriptors & ~q->cwd) & 1)
                + (((q->descriptors & ~q->cwd) >> 1) & 1)) return -EPROTO;
    const char *a = q->data, *b = a + q->length[0];
    if (a[q->length[0]-1] || b[q->length[1]-1]
            || memchr(a, 0, q->length[0]-1) || memchr(b, 0, q->length[1]-1)) return -EPROTO;
    struct md_fs_request request={.operation=q->operation,.flags=q->flags,.mode=q->mode,
        .directory={q->descriptors&1 ? 0 : -1,q->descriptors&2 ? 0 : -1},
        .object={q->object[0][0] ? q->object[0] : NULL,q->object[1][0] ? q->object[1] : NULL},
        .path={a,b},.capacity=q->capacity,.offset=q->offset,.resolve=q->resolve,.attributes=q->attributes,
        .value=b+q->length[1],.value_size=q->value_size};
    if (q->cwd & md_fs_operation_data_inputs(q->operation)) return -EINVAL;
    return md_fs_request_validate(&request);
}
static int capture_result(const struct md_fs_result *result,struct md_fs_reply *out,struct md_fs_rights *output) {
    out->info=result->info; out->size=result->size; out->position=result->position;
    out->host_path=result->host_path; out->proc_namespace=result->proc_namespace;
    out->open_completion=result->open_completion.kind;
    if (result->fd>=0) output->fd[output->count++]=result->fd;
    if (result->open_completion.kind==MD_OPEN_PIPE) output->fd[output->count++]=result->open_completion.control;
    return result->error;
}
static int dispatch(struct md_fs_context *context, const struct md_fs_packet *q,
        const struct md_fs_rights *input, struct md_fs_reply *out, struct md_fs_rights *output,
        struct md_fd_exchange *exchange, struct md_fs_anchor **origin,struct md_fs_continuation **continuation) {
    struct md_fs_request request = {.actor = q->actor, .peer = context->peer, .operation = q->operation, .flags = q->flags, .mode = q->mode,
        .capacity = q->capacity, .offset = q->offset, .resolve = q->resolve, .attributes = q->attributes,
        .directory = {MD_INODE_ROOT, MD_INODE_ROOT}, .path = {q->data, q->data + q->length[0]},
        .object={q->object[0][0] ? q->object[0] : NULL,q->object[1][0] ? q->object[1] : NULL},
        .value=q->data+q->length[0]+q->length[1],.value_size=q->value_size};
    unsigned index = 0;
    for (unsigned i=0;i<2;++i) {
        request.origin[i]=md_fd_exchange_input(exchange,i);
        if (q->cwd & (1U<<i)) request.directory[i]=md_fs_anchor_fd(request.origin[i]);
        else if (q->descriptors & (1U<<i)) {
            int fd=input->fd[index++];
            /* The authenticated exchange captures the same table turn as
             * SCM_RIGHTS. Path operations use its retained dentry, not a typed
             * provider's carrier; data operations still need the actual OFD. */
            int pin=md_fs_anchor_fd(request.origin[i]);
            request.directory[i]=pin>=0 && !(md_fs_operation_data_inputs(q->operation)&(1U<<i))
                ? pin : fd;
        }
    }
    struct md_fs_result result;
    struct md_fs_output buffer = {.data = out->data,
        .capacity = md_fs_reply_capacity(q->operation),
        .reserve_watch=q->operation==MD_FS_WATCH_READ,
        .origin=exchange && md_fs_operation_has_origin(q->operation) ? origin : NULL,
        .slot_origin=exchange && md_fs_operation_slot_open(q->operation),
        .continuation=continuation};
    md_fs_context_execute(context, &request, &result, &buffer);
    md_fs_continuation_pending(NULL,continuation,&result);
    return capture_result(&result,out,output);
}
enum peer_phase { REQUEST, DIRECTORY, DEFERRED, REPLY, VALUE, RIGHTS, ACKNOWLEDGE, CONFIRM, RELEASE };
struct peer {
    pid_t process;
    enum peer_phase phase;
    int64_t deadline;
    int64_t timeout_ns;
    int admitted_wait;
    size_t pending_request_size;
    struct md_fs_reply reply;
    size_t reply_position;
    struct md_fs_rights output;
    struct md_fs_context context;
    struct md_fs_continuation *continuation;
    struct md_fd_exchange *exchange;
    int watch_reader;
    struct md_fs_request directory;
    struct md_ofd_order cursor;
    int directory_fd, directory_reserved;
    int64_t directory_position;
};
static int directory_finish(struct peer *peer, int copied) {
    int error=0;
    if (peer->directory_reserved && copied)
        error=md_directory_seek_exact(peer->directory_fd,peer->directory_position);
    peer->directory_reserved=0;
    if (peer->cursor.owner) {
        int ended=md_ofd_order_release(&peer->cursor);
        if (!error) error=ended;
    }
    if (peer->directory_fd>=0) close(peer->directory_fd);
    peer->directory_fd=-1;
    return error;
}
static int directory_progress(struct peer *peer) {
    if (peer->cursor.owner) {
        if (md_ofd_order_state(&peer->cursor)!=MD_RESOURCE_ORDER_READY) return 0;
        peer->reply.error=md_ofd_order_start(&peer->cursor);
    }
    if (!peer->reply.error) {
        struct md_fs_output output={.data=peer->reply.data,.capacity=md_fs_reply_capacity(peer->directory.operation),
            .directory_position=peer->directory.operation==MD_FS_GETDENTS ? &peer->directory_position : NULL,
            .continuation=&peer->continuation};
        struct md_fs_result result;
        md_fs_context_execute(&peer->context,&peer->directory,&result,&output);
        if (md_fs_continuation_pending(NULL,&peer->continuation,&result)) { peer->phase=DEFERRED; return 0; }
        peer->reply.error=result.error; peer->reply.size=result.size; peer->reply.position=result.position;
        peer->reply.host_path=result.host_path; peer->reply.proc_namespace=result.proc_namespace;
        peer->directory_reserved=output.directory_position && !result.error && !result.host_path;
        const struct md_fs_packet observed={.operation=peer->directory.operation};
        OBSERVE(MD_FS_AFTER_DISPATCH,&observed);
        (void)observed;
    }
    if (!peer->directory_reserved) {
        int error=directory_finish(peer,0);
        if (!peer->reply.error) peer->reply.error=error;
    }
    peer->phase=REPLY; return 1;
}
static void reply_finish(struct peer *peer) {
    struct md_fs_reply *reply=&peer->reply;
    if (reply->error) {
        md_fs_close_rights(&peer->output);
        reply->size=reply->host_path=reply->open_completion=0;
        reply->proc_namespace=0; reply->position=0;
    }
    reply->descriptors=peer->output.count;
    reply->receipt=peer->output.count && md_fd_exchange_receipt(peer->exchange)>=0;
}
static int continuation_progress(struct peer *peer) {
    struct md_fs_continuation *previous=peer->continuation;
    int ready=previous->ready(previous);
    if (!ready) return 0;
    unsigned operation=previous->request.operation;
    struct md_fs_anchor *origin=NULL;
    struct md_fs_output output={.data=peer->reply.data,
        .capacity=md_fs_reply_capacity(operation),
        .origin=peer->exchange && md_fs_operation_has_origin(operation) ? &origin : NULL,
        .slot_origin=peer->exchange && md_fs_operation_slot_open(operation),
        .directory_position=operation==MD_FS_GETDENTS ? &peer->directory_position : NULL,
        .continuation=&peer->continuation};
    struct md_fs_result result={.fd=-1,.error=ready<0 ? ready : 0};
    peer->continuation=NULL;
    if (ready>0) md_fs_context_resume(&peer->context,previous,&result,&output);
    if (md_fs_continuation_pending(previous,&peer->continuation,&result)) {
        md_fs_anchor_release(origin); return 0;
    }
    peer->reply.error=capture_result(&result,&peer->reply,&peer->output);
    peer->directory_reserved=output.directory_position && !result.error && !result.host_path;
    if (peer->directory_fd>=0 && !peer->directory_reserved) {
        int error=directory_finish(peer,0); if (!peer->reply.error) peer->reply.error=error;
    }
    /* Directory requests offered their FD-free exchange at admission. */
    if (peer->exchange && !md_fs_operation_cursor(operation)) {
        int error=md_fd_exchange_offer(peer->exchange,origin,peer->output.count);
        if (error) peer->reply.error=error;
    }
    md_fs_anchor_release(origin); reply_finish(peer); peer->phase=REPLY;
    const struct md_fs_packet observed={.operation=operation};
    OBSERVE(MD_FS_AFTER_DISPATCH,&observed); (void)observed;
    return 1;
}
static int admit_wait(struct pollfd *,struct peer *);
/* Return 1 with a captured request, 0 on backpressure, -1 on disconnect.
 * A first-use authority can block on another owner or synchronous store IO. */
static int receive_request(struct md_filesystem *fs,struct pollfd *fd,struct peer *peer,
        struct md_fs_packet *packet,struct md_fs_rights *input) {
    struct md_fs_reply *reply = &peer->reply;
    if (peer->pending_request_size) {
        if (admit_wait(fd,peer)) return -1;
        if (!peer->admitted_wait) return 0;
        memcpy(packet,reply->data,peer->pending_request_size);
        peer->pending_request_size=0; *input=peer->output; peer->output.count=0;
        return 1;
    }
    long n=md_fs_receive(fd->fd,packet,sizeof(*packet),input);
    if (n==-EAGAIN || n==-EINTR) return 0;
    if (!n) { md_fs_close_rights(input); return -1; }
    memset(reply,0,offsetof(struct md_fs_reply,data));
    reply->magic=MD_FS_MAGIC; reply->version=MD_FS_VERSION;
    reply->error=n<0 ? -EPROTO : valid(packet,(size_t)n,input);
    if (!reply->error) reply->error=md_fs_context_begin(fs,packet->actor,peer->process,&peer->context);
    if (!reply->error && packet->exchange) {
        peer->exchange=md_fd_exchange_acquire(fs->exchanges,packet->exchange,packet->actor,peer->context.task.files);
        if (!peer->exchange || md_fd_exchange_cwd(peer->exchange)!=packet->cwd) reply->error=-ESTALE;
    }
    if (!reply->error && md_fs_ipc_admission_pending(fs,packet->operation)) {
        if (admit_wait(fd,peer)) { md_fs_close_rights(input); return -1; }
        if (!peer->admitted_wait) {
            /* No reply exists yet. Keep the authenticated operands in the
             * same slot until POLLOUT; no allocation or second dispatch. */
            _Static_assert(sizeof(*packet)<=sizeof(reply->data),"request fits pending slot");
            memcpy(reply->data,packet,(size_t)n); peer->pending_request_size=(size_t)n;
            peer->output=*input; input->count=0;
            return 0;
        }
    }
    return 1;
}
static int service_request(struct md_filesystem *fs,struct pollfd *fd,
        struct peer *peer, struct md_resource_wakeup *wake) {
    struct md_fs_packet packet;
    struct md_fs_rights input={0};
    int received=receive_request(fs,fd,peer,&packet,&input);
    if (received<=0) return received<0;
    struct md_fs_reply *reply=&peer->reply;
    if (!reply->error) {
        OBSERVE(MD_FS_BEFORE_DISPATCH, &packet);
        struct md_fs_anchor *origin=NULL;
        if (md_fs_operation_cursor(packet.operation)) {
            peer->directory_fd=input.fd[0]; input.count=0;
            peer->directory=(struct md_fs_request){.actor=packet.actor,.peer=peer->context.peer,
                .operation=packet.operation,.directory={peer->directory_fd,-1},
                .origin={md_fd_exchange_input(peer->exchange,0),NULL},
                .flags=packet.flags,.capacity=packet.capacity,.offset=packet.offset};
            int ready=md_ofd_order_begin(fs->cursors,peer->directory_fd,packet.operation==MD_FS_GETDENTS,
                &peer->cursor,wake);
            if (ready<0) reply->error=ready;
            else peer->phase=DIRECTORY;
        } else {
            reply->error=dispatch(&peer->context,&packet,&input,reply,&peer->output,peer->exchange,&origin,&peer->continuation);
            if (peer->continuation && reply->error==MD_OPERATION_PENDING) peer->phase=DEFERRED;
        }
        if (!reply->error && packet.operation==MD_FS_WATCH_READ) {
            peer->watch_reader=input.fd[0]; input.count=0;
        }
        if (peer->exchange && peer->phase!=DEFERRED) {
            int error=md_fd_exchange_offer(peer->exchange,origin,peer->output.count);
            if (error) { md_fs_close_rights(&peer->output); reply->error=error; }
        }
        md_fs_anchor_release(origin);
        if (peer->phase!=DIRECTORY && peer->phase!=DEFERRED) OBSERVE(MD_FS_AFTER_DISPATCH, &packet);
    }
    md_fs_close_rights(&input);
    if (peer->phase==DEFERRED) return 0;
    reply_finish(peer);
    if (reply->error || peer->phase!=DIRECTORY) peer->phase = REPLY;
    return 0;
}
static int admit_wait(struct pollfd *fd,struct peer *peer) {
    if (!peer->admitted_wait) {
        const struct md_fs_deferred admission={MD_FS_MAGIC,MD_FS_VERSION,MD_OPERATION_PENDING};
        const struct md_fs_rights none={0};
        long sent=md_fs_send(fd->fd,&admission,sizeof(admission),&none);
        if (sent==-EAGAIN || sent==-EINTR) { fd->events=POLLOUT; return 0; }
        if (sent!=sizeof(admission)) return 1;
        peer->admitted_wait=1; peer->deadline=INT64_MAX;
    }
    fd->events=0; return !!(fd->revents&(POLLHUP|POLLERR));
}
static int service_peer(struct md_filesystem *fs,
        struct pollfd *fd, struct peer *peer, struct md_resource_wakeup *wake) {
    struct md_inode_store *s = fs->store;
    if (md_fd_exchange_closed(peer->exchange)) return 1;
    if (peer->phase == RELEASE) return 1;
    if (peer->phase == ACKNOWLEDGE) {
        int copied;
        struct md_fs_rights rights = {0};
        long size = md_fs_receive(fd->fd, &copied, sizeof(copied), &rights);
        unsigned count = rights.count; md_fs_close_rights(&rights);
        if (size == -EAGAIN || size == -EINTR) return 0;
        /* A missing/invalid acknowledgement leaves delivery unconfirmed. Never
         * put possibly delivered events back into another consumer's stream. */
        int rejected = size == sizeof(copied) && !count && copied < 0 && copied >= -4095;
        if (peer->directory_reserved) peer->reply.error=directory_finish(peer,!rejected);
        else {
            peer->reply.error = md_inode_watch_complete(s, peer->watch_reader, !rejected);
            close(peer->watch_reader); peer->watch_reader = -1;
        }
        if (size != sizeof(copied) || count) return 1;
        peer->phase = CONFIRM;
    }
    if (peer->phase == CONFIRM) {
        struct md_fs_rights none = {0};
        long sent = md_fs_send(fd->fd, &peer->reply.error, sizeof(peer->reply.error), &none);
        if (sent == -EAGAIN || sent == -EINTR) { fd->events = POLLOUT; return 0; }
        if (sent != sizeof(peer->reply.error)) return 1;
        peer->phase = RELEASE; fd->events = POLLIN; return 0;
    }
    if (peer->phase == REQUEST && service_request(fs,fd,peer,wake)) return 1;
    if (peer->phase==DIRECTORY && !directory_progress(peer)) return admit_wait(fd,peer);
    if (peer->phase==DEFERRED && !continuation_progress(peer)) return admit_wait(fd,peer);
    if (md_fd_exchange_closed(peer->exchange)) return 1;
    if (peer->phase==REPLY) {
        if (peer->admitted_wait) {
            long now=md_event_now(); if (now<0) return 1;
            peer->admitted_wait=0; peer->deadline=now+peer->timeout_ns;
        }
        size_t bytes=md_fs_reply_chunk(peer->reply.size);
        size_t size=offsetof(struct md_fs_reply,data)+bytes;
        struct md_fs_rights receipt={.count=1,.fd={md_fd_exchange_receipt(peer->exchange)}};
        long sent=md_fs_send(fd->fd,&peer->reply,size,peer->reply.receipt ? &receipt : &peer->output);
        if (sent==-EAGAIN || sent==-EINTR) { fd->events=POLLOUT; return 0; }
        if (sent!=(long)size) return 1;
        peer->reply_position=bytes;
        if (bytes<peer->reply.size) { peer->phase=VALUE; fd->events=POLLOUT; return 0; }
        if (peer->reply.receipt) peer->phase=RIGHTS;
    } else if (peer->phase==VALUE) {
        size_t left=peer->reply.size-peer->reply_position;
        size_t size=md_fs_reply_chunk(left);
        const struct md_fs_rights none={0};
        long sent=md_fs_send(fd->fd,peer->reply.data+peer->reply_position,size,&none);
        if (sent==-EAGAIN || sent==-EINTR) { fd->events=POLLOUT; return 0; }
        if (sent!=(long)size) return 1;
        peer->reply_position+=size;
        if (peer->reply_position<peer->reply.size) { fd->events=POLLOUT; return 0; }
    } else if (peer->phase!=RIGHTS) return 0;
    long sent=1;
    if (peer->phase==RIGHTS) {
        unsigned char byte=1;
        sent=md_fs_send(fd->fd,&byte,sizeof(byte),&peer->output);
    }
    if (sent == -EAGAIN || sent == -EINTR) { fd->events = POLLOUT; return 0; }
    if (sent != 1) return 1;
    md_fs_close_rights(&peer->output);
    /* Client close acknowledges receipt. Do not race a nonblocking SEQPACKET
     * receive with server shutdown; never redispatch a completed mutation. */
    peer->phase = peer->watch_reader >= 0 || peer->directory_reserved ? ACKNOWLEDGE : RELEASE;
    if (peer->phase==ACKNOWLEDGE) {
        long now=md_event_now();
        if (now<0) return 1;
        peer->deadline=now+peer->timeout_ns;
    }
    fd->events = POLLIN;
    OBSERVE(MD_FS_REPLY_SENT, NULL);
    return 0;
}
static void close_peer(struct md_inode_store *s, struct pollfd *fd, struct peer *peer) {
    if (peer->continuation) { peer->continuation->destroy(peer->continuation); peer->continuation=NULL; }
    directory_finish(peer,peer->phase==ACKNOWLEDGE);
    if (peer->watch_reader >= 0) {
        md_inode_watch_complete(s, peer->watch_reader, peer->phase == ACKNOWLEDGE);
        close(peer->watch_reader); peer->watch_reader = -1;
    }
    md_fs_close_rights(&peer->output);
    peer->pending_request_size=0;
    close(fd->fd); fd->fd = -1;
    md_fs_context_end(&peer->context);
    md_fd_exchange_release(peer->exchange); peer->exchange=NULL;
    OBSERVE(MD_FS_CONNECTION_CLOSED, NULL);
}
struct md_fs_service {
    struct md_filesystem *fs;
    const struct md_fs_work_source *work;
    struct md_ofd_orders *owned_cursors;
    struct md_resource_wakeup *cursor_wake, *previous_wakeup;
    struct md_fs_statistics *previous_statistics;
    unsigned timeout_ms, peer_limit;
    int paused, shared_ready;
    struct pollfd control[2], fds[BASE+SLOTS];
    struct peer peers[SLOTS];
};
int md_fs_service_open(struct md_filesystem *fs, int listener, int stop_fd,
        unsigned timeout_ms, struct md_fs_statistics *statistics, const struct md_fs_work_source *work,
        struct md_fs_service **out) {
    if (!fs || !fs->store || !out || listener<0 || stop_fd<0 || !timeout_ms || timeout_ms>60000) return -EINVAL;
    if (work && (work->fd<0 || !work->wakeup || !work->ready
            || !!work->notification_fd!=!!work->notification)) return -EINVAL;
    /* Fixed capacity, allocated once per service, never per request. */
    struct md_fs_service *service=calloc(1,sizeof(*service));
    if (!service) return -ENOMEM;
    service->fs=fs; service->work=work; service->timeout_ms=timeout_ms;
    struct pollfd *fds=service->fds;
    for (unsigned i=0;i<BASE;++i) fds[i]=(struct pollfd){.fd=-1,.events=POLLIN};
    fds[POLL_LISTENER].fd=listener;
    fds[POLL_STOP].fd=stop_fd;
    fds[POLL_WORK].fd=work ? work->fd : -1;
    fds[POLL_EXCHANGE].fd=md_fd_exchanges_pollfd(fs->exchanges);
    struct md_ofd_orders *owned=NULL;
    struct md_resource_wakeup *cursor_wake=NULL;
    int error=fs->cursors ? 0 : md_ofd_orders_new(&owned);
    if (!error && owned) fs->cursors=owned;
    if (!error && !work) {
        fds[POLL_CURSOR].fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
        if (fds[POLL_CURSOR].fd<0) error=-errno;
    }
    if (!error && work) cursor_wake=md_resource_wakeup_retain(work->wakeup);
    else if (!error) error=md_resource_wakeup_create(fds[POLL_CURSOR].fd,&cursor_wake);
    if (!error) error=md_fs_listener_activate(listener);
    if (error) {
        md_resource_wakeup_release(cursor_wake);
        if (fds[POLL_CURSOR].fd>=0) close(fds[POLL_CURSOR].fd);
        if (owned) { fs->cursors=NULL; md_ofd_orders_release(owned); }
        free(service); return error;
    }
    service->owned_cursors=owned; service->cursor_wake=cursor_wake;
    service->previous_statistics=fs->statistics;
    service->previous_wakeup=fs->wakeup;
    fs->wakeup=cursor_wake;
    md_mount_family_wakeup(fs->mounts,cursor_wake);
    fs->statistics=statistics;
    *out=service; return 0;
}
int md_fs_service_prepare(struct md_fs_service *service,struct md_fs_service_poll *wait) {
    struct md_filesystem *fs=service->fs;
    struct md_inode_store *s=fs->store;
    const struct md_fs_work_source *work=service->work;
    struct pollfd *fds=service->fds;
    struct peer *peers=service->peers;
    service->paused=work && work->paused && work->paused(work->context);
    if (service->paused) {
        if (work->prepare_wait) work->prepare_wait(work->context);
        service->control[0]=(struct pollfd){fds[POLL_STOP].fd,POLLIN,0};
        service->control[1]=(struct pollfd){work->fd,POLLIN,0};
        *wait=(struct md_fs_service_poll){service->control,2,INT64_MAX};
        return 0;
    }
    int error=md_mount_family_collect(fs);
    if (error) return error;
    long now=-1;
    int64_t nearest=INT64_MAX;
    int expired_watch=0;
    /* Peers own continuations and cursor turns: keep their addresses stable,
     * but omit all unused trailing slots from the poll and dispatch loops. */
    unsigned active=0,limit=0;
    for (unsigned i=0;i<service->peer_limit;++i) if (fds[BASE+i].fd>=0) {
        if (now<0 && peers[i].deadline!=INT64_MAX) {
            now=md_event_now(); if (now<0) return (int)now;
        }
        if (md_fd_exchange_closed(peers[i].exchange) || peers[i].deadline<=now) {
            expired_watch|=peers[i].watch_reader>=0;
            close_peer(s,&fds[BASE+i],&peers[i]);
        } else {
            if (peers[i].phase==DEFERRED || (peers[i].phase==DIRECTORY && (!peers[i].cursor.owner
                    || md_ofd_order_state(&peers[i].cursor)==MD_RESOURCE_ORDER_READY))) {
                if (service_peer(fs,&fds[BASE+i],&peers[i],service->cursor_wake))
                    close_peer(s,&fds[BASE+i],&peers[i]);
            }
            if (fds[BASE+i].fd>=0 && peers[i].deadline<nearest) nearest=peers[i].deadline;
        }
        if (fds[BASE+i].fd>=0) { ++active; limit=i+1; }
    }
    service->peer_limit=limit;
    fds[POLL_LISTENER].events=active<SLOTS ? POLLIN : 0;
    /* A worker can run before a listener is attached or after its HUP.
     * Only a live notification source can consume broker retries. */
    fds[POLL_NOTIFICATION].fd=work && work->notification_fd ? work->notification_fd(work->context) : -1;
    if (expired_watch && fds[POLL_NOTIFICATION].fd>=0) {
        error=work->notification(work->context,fs,0);
        if (error) return error;
    }
    fds[POLL_WATCH]=(struct pollfd){.fd=md_inode_watch_pollfd(s),.events=POLLIN};
    fds[POLL_IPC].fd=md_ipc_credentials_pollfd(fs->ipc);
    fds[POLL_SHM].fd=md_shm_bridge_pollfd(fs->shm_bridge);
    service->shared_ready=fds[POLL_NOTIFICATION].fd>=0 && work->prepare_wait && work->prepare_wait(work->context);
    *wait=(struct md_fs_service_poll){fds,BASE+limit,service->shared_ready ? 0 : nearest};
    return 0;
}
static int accept_peer(struct md_fs_service *service) {
    struct pollfd *fds=service->fds;
    unsigned slot=0;
    while (slot<service->peer_limit && fds[BASE+slot].fd>=0) ++slot;
    if (slot==SLOTS) return 0;
    int fd=accept4(fds[POLL_LISTENER].fd,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    if (fd<0) return errno==EAGAIN || errno==EINTR ? 0 : -errno;
    pid_t process;
    if (md_fs_peer(fd,&process)) { close(fd); return 0; }
    long now=md_event_now();
    if (now<0) { close(fd); return (int)now; }
    fds[BASE+slot]=(struct pollfd){.fd=fd,.events=POLLIN};
    if (slot==service->peer_limit) ++service->peer_limit;
    struct peer *peer=&service->peers[slot];
    peer->phase=REQUEST; peer->process=process;
    peer->watch_reader=peer->directory_fd=-1;
    peer->admitted_wait=0;
    peer->timeout_ns=(int64_t)service->timeout_ms*1000000;
    peer->deadline=now+peer->timeout_ns;
    return 0;
}
int md_fs_service_dispatch(struct md_fs_service *service) {
    struct md_filesystem *fs=service->fs;
    struct md_inode_store *s=fs->store;
    const struct md_fs_work_source *work=service->work;
    struct pollfd *fds=service->fds;
    struct peer *peers=service->peers;
    if (service->paused) {
        if (service->control[0].revents) return 1;
        if (service->control[1].revents) work->ready(work->context,fs);
        return 0;
    }
    if (fds[POLL_STOP].revents) return 1;
    int error=0;
    if (fds[POLL_SHM].revents) {
        error=md_shm_bridge_dispatch(fs->shm_bridge);
        if (error) return error;
    }
    if (fds[POLL_IPC].revents) {
        int retired=md_ipc_credentials_dispatch(fs->ipc);
        if (retired<0) return retired;
    }
    if (fds[POLL_CURSOR].revents) {
        error=md_event_acknowledge(fds[POLL_CURSOR].fd);
        if (error) return error;
    }
    if (fds[POLL_EXCHANGE].revents) {
        error=md_fd_exchanges_drain(fs->exchanges);
        if (error) return error;
    }
    int serviced_request=0;
    if (fds[POLL_WATCH].revents) {
        error=md_inode_watch_pump(s);
        if (error) return error;
    }
    if (work && fds[POLL_WORK].revents) work->ready(work->context,fs);
    if (work && fds[POLL_NOTIFICATION].revents) {
        error=work->notification(work->context,fs,fds[POLL_NOTIFICATION].revents);
        if (error) return error;
    }
    if (fds[POLL_LISTENER].revents & (POLLNVAL|POLLERR|POLLHUP)) return -EIO;
    for (unsigned i=BASE;i<BASE+service->peer_limit;++i) if (fds[i].fd>=0 && fds[i].revents) {
        serviced_request|=peers[i-BASE].phase==REQUEST || peers[i-BASE].phase==ACKNOWLEDGE;
        if (service_peer(fs,&fds[i],&peers[i-BASE],service->cursor_wake)) close_peer(s,&fds[i],&peers[i-BASE]);
    }
    if (fds[POLL_LISTENER].revents & POLLIN) {
        /* Level-triggered: a backlog stays readable. Give the admitted peer
         * a readiness turn before authenticating the next connection. */
        error=accept_peer(service);
        if (error) return error;
    }
    /* Event-driven retry on watch readiness or cancellation. Namespace
     * commits signal the native journal watch; unrelated stat/open traffic
     * must not rescan every pending reader. */
    if (fds[POLL_NOTIFICATION].fd>=0
            && (service->shared_ready || fds[POLL_WATCH].revents || fds[POLL_WORK].revents || serviced_request))
        return work->notification(work->context,fs,0);
    return 0;
}
void md_fs_service_close(struct md_fs_service *service) {
    if (!service) return;
    struct md_filesystem *fs=service->fs;
    struct pollfd *fds=service->fds;
    for (unsigned i=BASE;i<BASE+service->peer_limit;++i)
        if (fds[i].fd >= 0) close_peer(fs->store, &fds[i], &service->peers[i-BASE]);
    md_shm_bridge_close(fs->shm_bridge); fs->shm_bridge=NULL;
    md_mount_family_wakeup(fs->mounts,NULL);
    md_resource_wakeup_release(service->cursor_wake);
    if (fds[POLL_CURSOR].fd>=0) close(fds[POLL_CURSOR].fd);
    if (service->owned_cursors) { fs->cursors=NULL; md_ofd_orders_release(service->owned_cursors); }
    fs->statistics=service->previous_statistics;
    fs->wakeup=service->previous_wakeup;
    free(service);
}
int md_fs_service_run(struct md_fs_service *service) {
    int error;
    for (;;) {
        struct md_fs_service_poll wait;
        error=md_fs_service_prepare(service,&wait);
        if (error) break;
        /* EVENT_WAIT: peer, work or stop readiness. An expired deadline
         * returns to the owner; never dispatch a previous readiness snapshot. */
        long ready=wait.deadline ? md_event_wait(wait.fds,wait.count,wait.deadline)
            : md_event_poll(wait.fds,wait.count);
        if (ready==-ETIMEDOUT) continue;
        if (ready<0) { error=(int)ready; break; }
        error=md_fs_service_dispatch(service);
        if (error) break;
    }
    return error==1 ? 0 : error;
}
