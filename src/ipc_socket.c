#define _GNU_SOURCE
#include "ipc_credentials.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>

static int option(int fd,int name,int *value) {
    socklen_t size=sizeof(*value);
    if (getsockopt(fd,SOL_SOCKET,name,value,&size)) return -errno;
    return size==sizeof(*value) ? 0 : -EPROTO;
}

static int unix_type(int fd) {
    int domain,type;
    int error=option(fd,SO_DOMAIN,&domain);
    if (error) return error;
    if (domain!=AF_UNIX) return -EAFNOSUPPORT;
    error=option(fd,SO_TYPE,&type);
    if (error) return error;
    if (type!=SOCK_STREAM && type!=SOCK_SEQPACKET && type!=SOCK_DGRAM) return -EPROTOTYPE;
    return type;
}

int md_ipc_socket_cookie(int fd,uint64_t *cookie) {
    socklen_t size=sizeof(*cookie);
    if (getsockopt(fd,SOL_SOCKET,SO_COOKIE,cookie,&size)) return -errno;
    return size==sizeof(*cookie) && *cookie ? 0 : -EPROTO;
}

int md_ipc_socket_identify(int fd,struct md_ipc_socket_key *out) {
    int type=unix_type(fd);
    if (type<0) return type;
    uint64_t cookie;
    int error=md_ipc_socket_cookie(fd,&cookie);
    if (error) return error;
    *out=(struct md_ipc_socket_key){.cookie=cookie,.type=type};
    return 0;
}

int md_ipc_carrier_cookie(int fd,uint64_t *cookie) {
    int type=unix_type(fd);
    if (type<0) return type;
    return type==SOCK_SEQPACKET ? md_ipc_socket_cookie(fd,cookie) : -EPROTOTYPE;
}

int md_ipc_right_classify(int fd,int inspect) {
    int type=unix_type(fd);
    /* A captured O_PATH description is valid for SCM_RIGHTS, but socket
     * operations on it return EBADF. It cannot be a private packet. */
    if (type==-EBADF) {
        int flags=fcntl(fd,F_GETFL);
        if (flags<0) return -errno;
        if (flags&O_PATH) return MD_IPC_RIGHT_OTHER;
    }
    if (type==-ENOTSOCK || type==-EAFNOSUPPORT || type==-EPROTOTYPE) return MD_IPC_RIGHT_OTHER;
    if (type<0) return type;
    if (!inspect || type!=SOCK_SEQPACKET) return MD_IPC_RIGHT_SOCKET;
    /* A private packet is queued before the right is sent. Even a peek
     * can consume a pending socket error. Observe readiness without waiting. */
    struct pollfd packet={.fd=fd,.events=POLLIN};
    if (poll(&packet,1,0)<0) return -errno;
    if (packet.revents&POLLNVAL) return -EBADF;
    if (!(packet.revents&POLLIN) || (packet.revents&POLLERR)) return MD_IPC_RIGHT_SOCKET;
    /* MSG_PEEK advances an application's explicit peek cursor. Private
     * packets always use the kernel's default, stateless mode. */
    int offset;
    int error=option(fd,SO_PEEK_OFF,&offset);
    if (error) return error;
    return offset<0 ? MD_IPC_RIGHT_PACKET : MD_IPC_RIGHT_SOCKET;
}
