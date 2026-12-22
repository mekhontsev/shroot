#define _GNU_SOURCE
#include "fs_wire.h"
#include "socket_control.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>

long md_fs_address(const char *name, struct sockaddr_un *out) {
    if (!name || !*name) return -EINVAL;
    memset(out, 0, sizeof(*out)); out->sun_family = AF_UNIX;
    size_t n = 0;
    while (name[n]) {
        if (n + 1 >= sizeof(out->sun_path)) return -ENAMETOOLONG;
        out->sun_path[n+1] = name[n]; ++n;
    }
    return offsetof(struct sockaddr_un, sun_path) + 1 + n;
}
extern long md_fd_inbox_getsockopt(int,int,int,void *,socklen_t *);
long md_fs_peer(int socket, pid_t *pid) {
    struct ucred cred; unsigned size = sizeof(cred);
    long r=md_fd_inbox_getsockopt(socket,SOL_SOCKET,SO_PEERCRED,&cred,&size);
    if (r < 0) return r;
    if (size!=sizeof(cred) || cred.uid!=(unsigned)RAW0(geteuid)) return -EACCES;
    if (pid) *pid=cred.pid;
    return 0;
}
long md_fs_private_peer(int socket) {
    int value; unsigned size=sizeof(value);
    long r=RAW5(getsockopt,socket,SOL_SOCKET,SO_DOMAIN,&value,&size);
    if (r<0) return r;
    if (size!=sizeof(value) || value!=AF_UNIX) return -EAFNOSUPPORT;
    size=sizeof(value); r=RAW5(getsockopt,socket,SOL_SOCKET,SO_TYPE,&value,&size);
    if (r<0) return r;
    if (size!=sizeof(value) || value!=SOCK_SEQPACKET) return -EPROTOTYPE;
    long flags=RAW3(fcntl,socket,F_GETFL,0), descriptor=RAW3(fcntl,socket,F_GETFD,0);
    if (flags<0 || descriptor<0) return flags<0 ? flags : descriptor;
    if (!(flags&O_NONBLOCK) || !(descriptor&FD_CLOEXEC)) return -EINVAL;
    pid_t pid;
    r=md_fs_peer(socket,&pid);
    return r<0 ? r : pid>0 ? pid : -EACCES;
}
void md_fs_close_rights(struct md_fs_rights *rights) {
    for (unsigned i = 0; i < rights->count; ++i) RAW1(close, rights->fd[i]);
    rights->count = 0;
}
long md_fs_send(int socket, const void *data, size_t size, const struct md_fs_rights *rights) {
    if (rights->count > MD_FS_MAX_FDS) return -EINVAL;
    return md_fs_send_fds(socket,data,size,rights->fd,rights->count);
}
long md_fs_send_fds(int socket, const void *data, size_t size, const int *fds, unsigned count) {
    return md_fs_send_fds_to(socket,NULL,0,data,size,fds,count);
}
long md_fs_send_fds_to(int socket,const struct sockaddr_un *address,socklen_t length,
        const void *data,size_t size,const int *fds,unsigned count) {
    if (count>MD_FD_RECEIPT_MAX || (count && !fds)) return -EINVAL;
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(count * sizeof(int))];
    memset(control,0,sizeof(control));
    struct iovec io = {(void *)data, size};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1,.msg_name=(void *)address,.msg_namelen=length};
    if (count) {
        size_t n = count * sizeof(int);
        msg.msg_control = control; msg.msg_controllen = CMSG_SPACE(n);
        struct cmsghdr *c = (struct cmsghdr *)control;
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(n);
        memcpy(CMSG_DATA(c), fds, n);
    }
    return RAW3(sendmsg, socket, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
}
long md_fs_receive(int socket, void *data, size_t size, struct md_fs_rights *rights) {
    return md_fs_receive_fds(socket,data,size,rights->fd,MD_FS_MAX_FDS,&rights->count);
}
/* Test capacity before releasing any installed prefix. Never turn a full
 * private descriptor table into a guest-visible short control message. */
static int short_delivery(int socket) {
    long slot=RAW3(fcntl,socket,F_DUPFD_CLOEXEC,0);
    if (slot<0) return (int)slot;
    RAW1(close,slot);
    return MD_RIGHTS_STRIPPED;
}
static long receive_fds(int socket,void *data,size_t size,int *fds,unsigned capacity,
        unsigned *count,int flags,struct md_fs_input_sender *sender) {
    if (!count || capacity>MD_FD_RECEIPT_MAX || (capacity && !fds)) return -EINVAL;
    *count=0;
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(capacity*sizeof(int))+
        (sender ? CMSG_SPACE(sizeof(struct ucred)) : 0)];
    struct iovec io = {data, size};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control)};
    long r = RAW3(recvmsg, socket, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT | flags);
    if (r < 0) return r;
    if (sender && !r && !msg.msg_controllen) return -EPIPE;
    pid_t peer=0;
    int invalid = (msg.msg_flags&MSG_TRUNC) || (!sender && (msg.msg_flags&MSG_CTRUNC));
    size_t offset = 0; unsigned received=0;
    while (offset + sizeof(struct cmsghdr) <= msg.msg_controllen) {
        struct cmsghdr *c = (struct cmsghdr *)(control + offset);
        if (c->cmsg_len < CMSG_LEN(0) || c->cmsg_len > msg.msg_controllen - offset) { invalid = 1; break; }
        size_t n = c->cmsg_len - CMSG_LEN(0);
        int rights=c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS;
        if (rights) {
            if (n%sizeof(int)) invalid=1;
        } else if (sender && !peer && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_CREDENTIALS
                && n==sizeof(struct ucred)) {
            struct ucred cred; memcpy(&cred,CMSG_DATA(c),sizeof(cred));
            if (cred.pid<=0 || cred.uid!=(uid_t)RAW0(getuid)) invalid=1;
            peer=cred.pid;
        } else invalid=1;
        /* Even a rejected control (notably SCM_PIDFD) can install an FD.
         * Keep parsing after errors so later rights are also retired. */
        unsigned installed=md_socket_control_fds(c);
        for (unsigned i=0;i<installed;++i) {
            int fd; memcpy(&fd,CMSG_DATA(c)+i*sizeof(int),sizeof(fd));
            if (rights && received<capacity) fds[received++]=fd;
            else { RAW1(close,fd); invalid=1; }
        }
        offset += CMSG_ALIGN(c->cmsg_len);
    }
    if (invalid || (sender && !peer)) {
        for (unsigned i=0;i<received;++i) RAW1(close,fds[i]);
        return -EPROTO;
    }
    if (sender) *sender=(struct md_fs_input_sender){peer,
        msg.msg_flags&MSG_CTRUNC ? short_delivery(socket) : MD_RIGHTS_TRANSFERABLE};
    *count=received;
    return r;
}
long md_fs_receive_fds(int socket, void *data, size_t size, int *fds, unsigned capacity, unsigned *count) {
    return receive_fds(socket,data,size,fds,capacity,count,0,NULL);
}
long md_fs_receive_inputs(int socket,void *data,size_t size,int *fds,unsigned capacity,
        unsigned *count,struct md_fs_input_sender *sender) {
    if (!sender) return -EINVAL;
    return receive_fds(socket,data,size,fds,capacity,count,0,sender);
}
long md_fs_peek_fds(int socket, void *data, size_t size, int *fds, unsigned capacity, unsigned *count) {
    return receive_fds(socket,data,size,fds,capacity,count,MSG_PEEK,NULL);
}
static int transferable_right(int fd) {
    int pair[2];
    long r=RAW4(socketpair,AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair);
    if (r<0) return (int)r;
    char byte=1;
    /* A socket pair already proves two slots. Reuse the sender's slot for
     * the receive and retire this right before testing another carrier. */
    r=md_fs_send_fds(pair[0],&byte,1,&fd,1);
    RAW1(close,pair[0]);
    int result=MD_RIGHTS_TRANSFERABLE;
    if (r==1) {
        int received; unsigned installed=0;
        r=md_fs_receive_fds(pair[1],&byte,1,&received,1,&installed);
        if (installed) RAW1(close,received);
        if (r==-EPROTO || (r==1 && !installed)) result=short_delivery(pair[1]);
    }
    RAW1(close,pair[1]);
    if (result!=MD_RIGHTS_TRANSFERABLE) return result;
    if (r==-EACCES || r==-EPERM) return MD_RIGHTS_DENIED;
    return r==1 && byte==1 ? MD_RIGHTS_TRANSFERABLE : r<0 ? (int)r : -EIO;
}
int md_fs_rights_transferable(const int *fds,unsigned count) {
    if (!count || count>MD_FS_MAX_FDS || !fds) return -EINVAL;
    for (unsigned i=0;i<count;++i) {
        int result=transferable_right(fds[i]);
        if (result!=MD_RIGHTS_TRANSFERABLE) return result;
    }
    return MD_RIGHTS_TRANSFERABLE;
}
