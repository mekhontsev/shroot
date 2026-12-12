#define _GNU_SOURCE
#include "fd_channel.h"
#include "fd_inbox.h"
#include "fd_origins.h"
#include "notification_addfd.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct md_fd_channel {
    atomic_uint refs;
    int receive, send;
    struct md_resource_queue output;
    uint64_t sequence;
    struct md_fd_channel_capture *inputs;
};
static int channel_create(int receive,int send,struct md_fd_channel **out) {
    struct md_fd_channel *c=calloc(1,sizeof(*c));
    if (!c) return -ENOMEM;
    int error=md_resource_queue_init(&c->output);
    if (error) { free(c); return error; }
    atomic_init(&c->refs,1); c->receive=receive; c->send=send; *out=c; return 0;
}
int md_fd_channel_new(struct md_fd_channel **out) {
    if (!out || *out) return -EINVAL;
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)) return -errno;
    int yes=1;
    int error=setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)) ? -errno : channel_create(pair[0],pair[1],out);
    if (error) { close(pair[0]); close(pair[1]); }
    return error;
}
struct md_fd_channel *md_fd_channel_retain(struct md_fd_channel *c) {
    if (c) atomic_fetch_add_explicit(&c->refs,1,memory_order_relaxed);
    return c;
}
void md_fd_channel_release(struct md_fd_channel *c) {
    if (!c || atomic_fetch_sub_explicit(&c->refs,1,memory_order_acq_rel)!=1) return;
    if (c->send>=0) close(c->send);
    close(c->receive); md_resource_queue_destroy(&c->output); free(c);
}
int md_fd_channel_endpoint(const struct md_fd_channel *c) { return c ? c->send : -1; }
static int matches(const struct md_fd_channel *c,uint64_t observed) {
    uint64_t cookie=0; socklen_t length=sizeof(cookie);
    if (getsockopt(c->send,SOL_SOCKET,SO_COOKIE,&cookie,&length)) return -errno;
    if (length!=sizeof(cookie)) return -EPROTO;
    return observed==cookie;
}
int md_fd_channel_resolve(struct md_fd_channel *c, struct md_fd_origins *files, int number,
        const struct md_fd_channel_observation *observation) {
    if (!c || !observation) return -EINVAL;
    struct md_fd_channel_observation observed=*observation;
    if (observed.error==-EBADF || observed.error==-ENOTSOCK)
        return md_fd_origins_channel_resolve(files,number,c,0,0);
    if (observed.error) return observed.error<0 && observed.error>=-4095 ? observed.error : -EPROTO;
    if (!observed.cookie || observed.length!=sizeof(observed.cookie) || (observed.flags&~FD_CLOEXEC)) return -EPROTO;
    int same=matches(c,observed.cookie);
    return same<0 ? same : md_fd_origins_channel_resolve(files,number,c,same,observed.flags);
}
static int install_endpoint(struct md_fd_channel *c,struct md_fd_origins *files,
        const struct md_fd_channel_gate *gate) {
    struct md_fd_origin_update update={0};
    int error=md_fd_origins_prepare_channel(files,c,FD_CLOEXEC,&update);
    if (error) return error;
    struct seccomp_notif_addfd add={.id=gate->notification,.flags=gate->checked ? 0 : SECCOMP_ADDFD_FLAG_SEND,
        .srcfd=md_fd_channel_endpoint(c),.newfd_flags=O_CLOEXEC};
    int installed=md_notification_addfd(gate->listener,&add);
    md_fd_origins_finish(&update,installed);
    return installed;
}
static int channel_reply(const struct md_fd_channel_gate *gate,long value) {
    struct seccomp_notif_resp reply={.id=gate->notification,.val=value};
    int sent;
    do { sent=ioctl(gate->listener,SECCOMP_IOCTL_NOTIF_SEND,&reply); } while (sent<0 && errno==EINTR);
    return sent<0 && errno!=ENOENT && errno!=EINPROGRESS ? -errno : 0;
}
int md_fd_channel_admit_input(struct md_fd_channel **slot,struct md_fd_origins *files,int *endpoint,int *confirmed,
        const struct md_fd_channel_gate *gate,struct md_fd_channel_capture *reserved) {
    if (!slot || !*slot) return -EINVAL;
    if (!gate || gate->inbox!=MD_FD_CHANNEL_JOIN)
        return md_fd_channel_admit(*slot,files,endpoint,confirmed,gate);
    if (gate->recipient<=0 || gate->slot>INT_MAX) return -EINVAL;
    struct md_fd_channel *c=*slot;
    int number=(int)gate->slot;
    if (*confirmed) {
        int same=matches(c,gate->cookie);
        return number==*endpoint && same==1 ? channel_reply(gate,number) : -ESTALE;
    }
    if (!gate->cookie && c->send>=0) {
        if (*endpoint!=number || c->inputs!=reserved || (reserved &&
                (reserved->next || reserved->input.count || reserved->channel!=c))) return -ESTALE;
        struct sockaddr_un address; socklen_t length;
        int listener=md_fd_inbox_listen(&address,&length);
        if (listener<0) return listener;
        struct md_fd_channel *next=NULL;
        int error=channel_create(listener,-1,&next);
        if (error) { close(listener); return error; }
        /* accept failed in the guest; the old endpoint never arrived. Do
         * not change the identity of an object observed by another table. */
        error=md_fd_origins_channel_resolve(files,number,c,0,0);
        if (error) { md_fd_channel_release(next); return error; }
        md_fd_channel_release(c); *slot=c=next; *endpoint=-1;
    }
    if (c->send>=0) return -EPROTO;
    if (!gate->cookie) {
        long name=md_fd_inbox_name(c->receive);
        return name<0 ? (int)name : channel_reply(gate,name);
    }
    int pair[2];
    int error=md_fd_inbox_joined(c->receive,gate->recipient,pair);
    if (error) return error;
    int yes=1; uint64_t cookie; socklen_t length=sizeof(cookie);
    if (getsockopt(pair[1],SOL_SOCKET,SO_COOKIE,&cookie,&length)) error=-errno;
    else if (length!=sizeof(cookie) || cookie!=gate->cookie) error=-ESTALE;
    else if (setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))) error=-errno;
    struct md_fd_origin_update update={0};
    if (!error) error=md_fd_origins_prepare_channel(files,c,FD_CLOEXEC,&update);
    if (error) { close(pair[0]); close(pair[1]); return error; }
    close(c->receive); c->receive=pair[0]; c->send=pair[1];
    /* A direct export can reserve its token before cold admission. Keep the
     * exact lease alive on the old channel until the new pair is verified. */
    if (reserved) {
        struct md_fd_channel *old=reserved->channel;
        old->inputs=NULL; c->inputs=reserved; c->sequence=reserved->request;
        reserved->channel=md_fd_channel_retain(c); md_fd_channel_release(old);
    }
    md_fd_origins_finish(&update,number); *endpoint=number; *confirmed=1;
    return channel_reply(gate,number);
}
static int inbox_admit(struct md_fd_channel *c,struct md_fd_origins *files,int *endpoint,int *confirmed,
        const struct md_fd_channel_gate *gate) {
    if (!gate->inbox) return channel_reply(gate,MD_FD_INBOX_REQUIRED);
    if (gate->slot>INT_MAX) return -EINVAL;
    int number=(int)gate->slot;
    if (*endpoint<0) {
        if (gate->cookie) return -EPROTO;
        struct md_fd_origin_update update={0};
        int error=md_fd_origins_prepare_channel(files,c,FD_CLOEXEC,&update);
        if (error) return error;
        error=md_fd_inbox_offer(gate->inbox,gate->recipient,md_fd_channel_endpoint(c));
        if (error) { md_fd_origins_finish(&update,-1); return error; }
        md_fd_origins_channel_pending(&update,number);
        *endpoint=number;
    }
    if (*endpoint!=number) return -EPROTO;
    if (!gate->cookie) return channel_reply(gate,((long)getpid()<<32)|number);
    if (!*confirmed) {
        int same=matches(c,gate->cookie);
        if (same<=0) return same ? same : -ESTALE;
        int error=md_fd_origins_channel_resolve(files,number,c,1,FD_CLOEXEC);
        if (error) return error;
        *confirmed=1;
    }
    int error=channel_reply(gate,number);
    return error ? error : number;
}
int md_fd_channel_admit(struct md_fd_channel *c,struct md_fd_origins *files,int *endpoint,int *confirmed,
        const struct md_fd_channel_gate *gate) {
    if (!gate) return *confirmed ? *endpoint : -ENODATA;
    if (gate->recipient) return inbox_admit(c,files,endpoint,confirmed,gate);
    if (*endpoint<0) {
        int installed=install_endpoint(c,files,gate);
        if (installed<0) return installed;
        *endpoint=installed; *confirmed=gate->checked;
    } else if (!gate->checked || !*confirmed) {
        return -EPERM;
    }
    if (gate->checked) {
        int error=channel_reply(gate,*endpoint);
        if (error) return error;
    }
    return *endpoint;
}
int md_fd_channel_output_start(struct md_fd_channel *c, struct md_resource_order *order,
        struct md_resource_wakeup *wake) {
    if (!c || !order) return -EINVAL;
    if (!order->queue) {
        int ready=md_resource_order_begin(&c->output,order,wake);
        if (ready<=0) return ready;
    } else if (order->queue!=&c->output) return -EINVAL;
    if (md_resource_order_state(order)==MD_RESOURCE_ORDER_QUEUED) return 0;
    int error=md_resource_order_start(order);
    return error ? error : 1;
}
int md_fd_channel_output_vector(struct md_fd_channel *c, const int *fds, unsigned count, uint64_t *request) {
    if (!c || !fds || !count || count>253 || !request) return -EINVAL;
    for (unsigned i=0;i<count;++i) if (fds[i]<0) return -EINVAL;
    if (c->sequence==UINT64_MAX) return -EOVERFLOW;
    uint64_t id=++c->sequence;
    struct iovec vector={&id,sizeof(id)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))]; } control;
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
        .msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
    memset(&control,0,message.msg_controllen);
    struct cmsghdr *h=CMSG_FIRSTHDR(&message);
    h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(count*sizeof(int));
    memcpy(CMSG_DATA(h),fds,count*sizeof(int));
    ssize_t n;
    do n=sendmsg(c->receive,&message,MSG_NOSIGNAL|MSG_DONTWAIT); while (n<0 && errno==EINTR);
    if (n<0) return -errno;
    if (n!=sizeof(id)) return -EIO;
    *request=id; return 0;
}
int md_fd_channel_output_send(struct md_fd_channel *c, int fd, uint64_t *request) {
    return md_fd_channel_output_vector(c,&fd,1,request);
}
int md_fd_channel_arm_handoff(struct md_fd_channel *c,int events,uint64_t key) {
    int flags=fcntl(c->send,F_GETFL);
    if (flags<0 || fcntl(c->send,F_SETFL,flags&~O_NONBLOCK)) return -errno;
    int error=md_fd_handoff_arm(c->receive,events,key);
    if (error) return error;
    int queued;
    if (ioctl(c->send,FIONREAD,&queued)) return -errno;
    return queued==MD_FD_CHANNEL_MARKER ? 0 : -EOPNOTSUPP;
}
int md_fd_handoff_arm(int fd,int events,uint64_t key) {
    /* With one packet large enough to remove write readiness, its dequeue
     * wakes the sender even though the receiver is still inside recvmmsg. */
    static const char marker[MD_FD_CHANNEL_MARKER]={1};
    int size=sizeof(marker);
    if (setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&size,sizeof(size))) return -errno;
    ssize_t n=send(fd,marker,sizeof(marker),MSG_NOSIGNAL|MSG_DONTWAIT);
    if (n!=size) return n<0 ? -errno : -EIO;
    struct pollfd sender={fd,POLLOUT,0};
    if (poll(&sender,1,0)<0) return -errno;
    if (sender.revents) return -EOPNOTSUPP;
    struct epoll_event event={.events=EPOLLOUT|EPOLLONESHOT,.data.u64=key};
    return epoll_ctl(events,EPOLL_CTL_ADD,fd,&event) ? -errno : 0;
}
int md_fd_handoff_consumed(int fd) {
    /* A disconnect also wakes EPOLLOUT. It does not authorize closing
     * the receiver's number, which may no longer name this socket. */
    struct pollfd sender={fd,POLLOUT|POLLRDHUP,0};
    if (poll(&sender,1,0)<0) return -errno;
    return sender.revents==POLLOUT ? 0 : -EIO;
}
int md_fd_channel_marker_consumed(struct md_fd_channel *c) {
    int queued;
    if (ioctl(c->send,FIONREAD,&queued)) return -errno;
    return queued ? -EIO : 0;
}
static int output_retire(struct md_fd_channel *c,uint64_t request) {
    if (!c || !request) return -EINVAL;
    /* A return turn offers one seqpacket. No ancillary buffer: the kernel
     * releases any unreceived rights without installing scratch FDs. */
    uint64_t id;
    ssize_t n;
    do n=recv(c->send,&id,sizeof(id),MSG_DONTWAIT|MSG_TRUNC); while (n<0 && errno==EINTR);
    if (n<0) return errno==EAGAIN ? 0 : -errno;
    if (!n) return 0; /* Nothing left to retire after read shutdown. */
    return n==sizeof(id) && id==request ? 0 : -EPROTO;
}
int md_fd_channel_output_end(struct md_fd_channel *c,struct md_resource_order *order,uint64_t request) {
    if (!order || !order->queue) return 0;
    if (!c || order->queue!=&c->output) return -EINVAL;
    int running=md_resource_order_cancel(order);
    if (running<=0) return running;
    int error=request ? output_retire(c,request) : 0;
    int ended=md_resource_order_complete(order);
    return error ? error : ended;
}
void md_fd_channel_input_close(struct md_fd_channel_input *message) {
    for (unsigned i=0;i<message->count;++i) close(message->fd[i]);
    message->count=0;
}
struct input_vector { uint64_t request; pid_t peer; unsigned count; int fd[253]; };
static void close_vector(struct input_vector *v) {
    for (unsigned i=0;i<v->count;++i) close(v->fd[i]);
    v->count=0;
}
static int read_input(struct md_fd_channel *c, struct input_vector *out) {
    if (!c || !out) return -EINVAL;
    *out=(struct input_vector){0};
    struct iovec vector={&out->request,sizeof(out->request)};
    union { struct cmsghdr align;
        char bytes[CMSG_SPACE(253*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))]; } control;
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
        .msg_control=control.bytes,.msg_controllen=sizeof(control)};
    ssize_t n;
    do n=recvmsg(c->receive,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); while (n<0 && errno==EINTR);
    if (n<0) return errno==EAGAIN ? 0 : -errno;
    if (!n && !message.msg_controllen) return -EPIPE;
    int invalid=n!=sizeof(out->request) || !out->request || (message.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
    for (struct cmsghdr *h=CMSG_FIRSTHDR(&message);h;h=CMSG_NXTHDR(&message,h)) {
        if (h->cmsg_level!=SOL_SOCKET) { invalid=1; continue; }
        size_t size=h->cmsg_len-CMSG_LEN(0);
        if (h->cmsg_type==SCM_RIGHTS) {
            if (size%sizeof(int)) invalid=1;
            for (size_t i=0;i<size/sizeof(int);++i) {
                int fd; memcpy(&fd,CMSG_DATA(h)+i*sizeof(fd),sizeof(fd));
                if (out->count<253) out->fd[out->count++]=fd;
                else { close(fd); invalid=1; }
            }
        } else if (h->cmsg_type==SCM_CREDENTIALS && size==sizeof(struct ucred) && !out->peer) {
            struct ucred peer; memcpy(&peer,CMSG_DATA(h),sizeof(peer));
            out->peer=peer.pid;
            if (peer.pid<=0 || peer.uid!=getuid()) invalid=1;
        } else invalid=1;
    }
    if (!out->peer || !out->count) invalid=1;
    if (invalid) { close_vector(out); return -EPROTO; }
    return 1;
}
static int dispatch_inputs(struct md_fd_channel *c) {
    for (;;) {
        struct input_vector input;
        int result=read_input(c,&input);
        if (result==-EPROTO) continue;
        if (result<=0) return result;
        struct md_fd_channel_capture *r=c->inputs;
        while (r && r->request!=input.request) r=r->next;
        if (r && !r->input.count && r->peer==input.peer && r->expected==input.count) {
            r->input.request=input.request; r->input.peer=input.peer; r->input.count=input.count;
            memcpy(r->vector ? r->vector : r->input.fd,input.fd,input.count*sizeof(int));
            input.count=0;
        }
        close_vector(&input);
    }
}
static void release_capture(struct md_fd_channel_capture *r) {
    struct md_fd_channel *c=r->channel;
    struct md_fd_channel_capture **p=&c->inputs;
    while (*p && *p!=r) p=&(*p)->next;
    if (*p) *p=r->next;
    for (unsigned i=0;i<r->input.count;++i) close((r->vector ? r->vector : r->input.fd)[i]);
    *r=(struct md_fd_channel_capture){0};
    md_fd_channel_release(c);
}
int md_fd_channel_capture_vector_begin(struct md_fd_channel *c, pid_t peer, unsigned count,
        int *vector, struct md_fd_channel_capture *r) {
    if (!c || !r || r->channel || peer<=0 || !count || count>(vector ? 253U : 2U)) return -EINVAL;
    if (c->sequence==UINT64_MAX) return -EOVERFLOW;
    *r=(struct md_fd_channel_capture){.channel=md_fd_channel_retain(c),.request=++c->sequence,
        .peer=peer,.expected=count,.next=c->inputs,.vector=vector};
    c->inputs=r; return 0;
}
int md_fd_channel_capture_begin(struct md_fd_channel *c, pid_t peer, unsigned count,
        struct md_fd_channel_capture *r) {
    return md_fd_channel_capture_vector_begin(c,peer,count,NULL,r);
}
int md_fd_channel_capture_vector_finish(struct md_fd_channel_capture *r) {
    if (!r || !r->channel || !r->vector) return -EINVAL;
    int result=dispatch_inputs(r->channel);
    if (!result && !r->input.count) result=-EPROTO;
    if (!result) r->input.count=0;
    release_capture(r); return result;
}
int md_fd_channel_capture_finish(struct md_fd_channel_capture *r, struct md_fd_channel_input *out) {
    if (!r || !r->channel || r->vector || !out) return -EINVAL;
    *out=(struct md_fd_channel_input){0};
    int result=dispatch_inputs(r->channel);
    if (!result && !r->input.count) result=-EPROTO;
    if (!result) { *out=r->input; r->input.count=0; }
    release_capture(r); return result;
}
void md_fd_channel_capture_cancel(struct md_fd_channel_capture *r) {
    if (!r || !r->channel) return;
    dispatch_inputs(r->channel);
    release_capture(r);
}
