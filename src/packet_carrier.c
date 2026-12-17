#define _GNU_SOURCE
#include "packet_carrier.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

int md_packet_carrier_open(struct md_packet_carrier *c,int type,enum md_packet_prefix prefix) {
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)) return -errno;
    int receiver=-1;
    if ((type&SOCK_NONBLOCK) || !fcntl(pair[0],F_SETFL,0))
        receiver=fcntl(pair[0],F_DUPFD_CLOEXEC,3);
    if (receiver<0) {
        int error=-errno;
        close(pair[0]); close(pair[1]); return error;
    }
    *c=(struct md_packet_carrier){.peer=pair[1],.receiver=receiver,.prefix=prefix};
    return pair[0];
}
void md_packet_carrier_close(struct md_packet_carrier *c) {
    close(c->peer); close(c->receiver);
    md_socket_filter_clear(&c->filter);
}
static int send_packet(int peer,const struct md_network_packet *header,const struct md_packet_body *body) {
    static const struct md_network_packet kernel={0};
    struct iovec vectors[]={{(void *)(header ? header : &kernel),sizeof(*header)},
        {(void *)body->data,body->size},{(void *)body->tail,body->tail_size}};
    struct msghdr message={.msg_iov=vectors,.msg_iovlen=body->tail_size ? 3 : 2};
    return sendmsg(peer,&message,MSG_DONTWAIT|MSG_NOSIGNAL)<0 ? -errno : 0;
}
int md_packet_reply(int peer,const void *data,size_t size) {
    return send_packet(peer,NULL,&(struct md_packet_body){.data=data,.size=size});
}
int md_packet_notify(int peer,const struct md_network_packet *header,const struct md_packet_body *body,int *overflow) {
    int error=send_packet(peer,header,body);
    if (error && error!=-ECONNREFUSED && overflow) *overflow=1;
    return error;
}
int md_packet_carrier_option(long nr,const unsigned long *a,int netlink) {
    if (nr!=SYS_setsockopt && nr!=SYS_getsockopt) return 0;
    if (a[1]==SOL_NETLINK) return netlink && a[2]==NETLINK_PKTINFO;
    return a[1]==SOL_SOCKET && (a[2]==SO_ATTACH_FILTER || a[2]==SO_DETACH_FILTER
        || a[2]==SO_LOCK_FILTER || (netlink && a[2]==SO_PASSCRED));
}
long md_packet_carrier_sockopt(struct md_packet_carrier *c,long nr,const unsigned long *a,
        void *data,size_t capacity,size_t size) {
    if (a[1]==SOL_NETLINK || a[2]==SO_PASSCRED) {
        unsigned bit=a[1]==SOL_NETLINK ? MD_NETWORK_PACKET_INFO : MD_NETWORK_PACKET_CREDENTIALS;
        int value;
        if (nr==SYS_getsockopt) {
            if (capacity<sizeof(value)) return -EINVAL;
            value=!!(c->options&bit);
            memcpy(data,&value,sizeof(value)); return sizeof(value);
        }
        if (size<sizeof(value)) return -EINVAL;
        memcpy(&value,data,sizeof(value));
        if (value) c->options|=bit; else c->options&=~bit;
        return 0;
    }
    if (nr==SYS_setsockopt) {
        if (a[2]==SO_ATTACH_FILTER)
            return md_socket_filter_attach(&c->filter,c->receiver,data,size,c->prefix);
        if (a[2]==SO_DETACH_FILTER) return md_socket_filter_detach(&c->filter,c->receiver);
        return setsockopt(c->receiver,SOL_SOCKET,SO_LOCK_FILTER,data,(socklen_t)size) ? -errno : 0;
    }
    if (a[2]==SO_GET_FILTER) {
        size_t bytes=c->filter.count*sizeof(*c->filter.code);
        if (bytes>capacity) return -ENOSPC;
        if (bytes) memcpy(data,c->filter.code,bytes);
        return (long)bytes;
    }
    socklen_t length=(socklen_t)capacity;
    return getsockopt(c->receiver,SOL_SOCKET,(int)a[2],data,&length) ? -errno : (long)length;
}
