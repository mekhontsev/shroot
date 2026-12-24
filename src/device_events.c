#define _GNU_SOURCE
#include "device_events.h"
#include "netlink_socket.h"
#include "packet_carrier.h"
#include "fd_selector.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

struct subscription {
    struct md_fd_object object;
    struct md_device_events *bus;
    struct subscription *next;
    struct md_packet_carrier carrier;
    int type,error;
    uint32_t port;
    struct md_netlink_groups groups;
};
struct md_device_events {
    atomic_uint references;
    pthread_mutex_t lock;
    struct subscription *subscribers;
    uint64_t sequence;
    uint32_t next_port;
    int stopped;
};
struct udev_header {
    char prefix[8];
    uint32_t magic,header_size,offset,size,subsystem,devtype,tags_hi,tags_lo;
};
struct md_device_events *md_device_events_new(void) {
    struct md_device_events *b=calloc(1,sizeof(*b)); if (!b) return NULL;
    atomic_init(&b->references,1);
    int error=pthread_mutex_init(&b->lock,NULL);
    if (error) { free(b); errno=error; return NULL; }
    return b;
}
struct md_device_events *md_device_events_retain(struct md_device_events *b) {
    if (b) atomic_fetch_add_explicit(&b->references,1,memory_order_relaxed);
    return b;
}
void md_device_events_release(struct md_device_events *b) {
    if (!b || atomic_fetch_sub_explicit(&b->references,1,memory_order_acq_rel)!=1) return;
    pthread_mutex_destroy(&b->lock); free(b);
}
void md_device_events_stop(struct md_device_events *b) {
    if (!b) return;
    pthread_mutex_lock(&b->lock); b->stopped=1;
    for (struct subscription *s=b->subscribers;s;s=s->next) shutdown(s->carrier.peer,SHUT_RDWR);
    pthread_mutex_unlock(&b->lock);
}
static void destroy(struct md_fd_object *object) {
    struct subscription *s=(void *)object;
    pthread_mutex_lock(&s->bus->lock);
    struct subscription **p=&s->bus->subscribers;
    while (*p && *p!=s) p=&(*p)->next;
    if (*p) *p=s->next;
    pthread_mutex_unlock(&s->bus->lock);
    md_packet_carrier_close(&s->carrier); md_device_events_release(s->bus); free(s);
}
static const struct md_fd_object_type type={.destroy=destroy,.selectors=1U<<MD_FD_SELECTOR_PROC};
int md_device_events_is(const struct md_fd_object *object) { return object && object->type==&type; }
int md_device_events_socket(struct md_device_events *b,int flags,struct md_fd_object **out,int *fd) {
    if (!b) return -EPROTONOSUPPORT;
    if (flags&~(SOCK_NONBLOCK|SOCK_CLOEXEC|15)) return -EINVAL;
    int base=flags&15;
    if (base!=SOCK_DGRAM && base!=SOCK_RAW) return -ESOCKTNOSUPPORT;
    struct subscription *s=calloc(1,sizeof(*s)); if (!s) return -ENOMEM;
    int guest=md_packet_carrier_open(&s->carrier,flags,MD_PACKET_EVENT);
    if (guest<0) { free(s); return guest; }
    md_fd_object_init(&s->object,&type); s->bus=md_device_events_retain(b); s->type=base;
    pthread_mutex_lock(&b->lock); s->next=b->subscribers; b->subscribers=s;
    if (b->stopped) shutdown(s->carrier.peer,SHUT_RDWR);
    pthread_mutex_unlock(&b->lock);
    *fd=guest; *out=&s->object; return 0;
}
static uint32_t hash(const char *text) {
    /* udev's wire filter is MurmurHash2 with seed zero, not a host ABI hash. */
    size_t n=strlen(text); uint32_t h=(uint32_t)n;
    while (n>=4) {
        uint32_t k; memcpy(&k,text,4); k*=0x5bd1e995U; k^=k>>24; k*=0x5bd1e995U;
        h=(h*0x5bd1e995U)^k; text+=4; n-=4;
    }
    uint32_t tail=0; for (size_t i=0;i<n;++i) tail|=(uint32_t)(unsigned char)text[i]<<(8*i);
    if (n) { h^=tail; h*=0x5bd1e995U; }
    h^=h>>13; h*=0x5bd1e995U; return h^(h>>15);
}
int md_device_events_publish(struct md_device_events *b,const char *action,const char *path,
        const char *subsystem,const char *properties,size_t size) {
    char packet[8192];
    if (!b || !action || !path || !subsystem || (size && !properties)) return -EINVAL;
    if (size>sizeof(packet)-sizeof(struct udev_header)) return -EMSGSIZE;
    if (size && properties[size-1]) return -EINVAL;
    struct udev_header h={.prefix="libudev",.magic=htonl(0xfeedcafe),.header_size=sizeof(h),
        .offset=sizeof(h),.subsystem=htonl(hash(subsystem)),.tags_hi=UINT32_MAX,.tags_lo=UINT32_MAX};
    for (size_t offset=0;offset<size;offset+=strlen(properties+offset)+1)
        if (!strncmp(properties+offset,"DEVTYPE=",8)) {
            h.devtype=htonl(hash(properties+offset+8));
            break;
        }
    int prefix=snprintf(packet,sizeof(packet),"%s@%s",action,path);
    if (prefix<0 || (size_t)prefix>=sizeof(packet)) return -EMSGSIZE;
    char *fields=packet+prefix+1;
    size_t available=sizeof(packet)-(size_t)prefix-1;
    pthread_mutex_lock(&b->lock);
    int n=snprintf(fields,available,"ACTION=%s%cDEVPATH=%s%cSUBSYSTEM=%s%cSEQNUM=%llu",
        action,0,path,0,subsystem,0,(unsigned long long)++b->sequence);
    if (n<0 || (size_t)n+1+size>available || sizeof(h)+(size_t)n+1+size>sizeof(packet)) {
        pthread_mutex_unlock(&b->lock); return -EMSGSIZE;
    }
    h.size=(uint32_t)n+1+(uint32_t)size;
    /* Both wire formats share the property list. The private group word
     * survives payload truncation by the socket filter or the reader. */
    uint32_t group;
    struct iovec parts[]={{&group,sizeof(group)},{0},{fields,(size_t)n+1},{(void *)properties,size}};
    struct msghdr message={.msg_iov=parts,.msg_iovlen=size ? 4 : 3};
    for (struct subscription *s=b->subscribers;s && !b->stopped;s=s->next) {
        for (group=1;group<=2;++group) if (s->groups.mask&(1U<<(group-1))) {
            parts[1]=group==1 ? (struct iovec){packet,(size_t)prefix+1} : (struct iovec){&h,sizeof(h)};
            if (sendmsg(s->carrier.peer,&message,MSG_DONTWAIT|MSG_NOSIGNAL)<0)
                s->error=errno==EAGAIN ? ENOBUFS : errno;
        }
    }
    pthread_mutex_unlock(&b->lock); return 0;
}
static int port_used(void *registry,uint32_t port) {
    struct md_device_events *b=registry;
    for (struct subscription *s=b->subscribers;s;s=s->next) if (s->port==port) return 1;
    return 0;
}
long md_device_events_call(struct md_fd_object *object,long nr,const unsigned long *a,
        void *data,size_t capacity,size_t size,pid_t pid) {
    if (!md_device_events_is(object)) return -EBADF;
    struct subscription *s=(void *)object; struct md_device_events *b=s->bus;
    long result=-EOPNOTSUPP;
    pthread_mutex_lock(&b->lock);
    if (md_packet_carrier_option(nr,a,1))
        result=md_packet_carrier_sockopt(&s->carrier,nr,a,data,capacity,size);
    else if (nr==SYS_bind) {
        result=-EINVAL;
        if (size>=sizeof(struct sockaddr_nl) && size<=sizeof(struct sockaddr_storage)) {
            const struct sockaddr_nl *address=data;
            if (address->nl_family!=AF_NETLINK) result=-EAFNOSUPPORT;
            else if (address->nl_groups&~3U) result=-EPERM;
            else {
                result=md_netlink_bind_port(&s->port,address->nl_pid,pid,&b->next_port,port_used,b);
                if (!result) md_netlink_groups_bind(&s->groups,address->nl_groups);
            }
        }
    } else if (nr==SYS_getsockname && capacity>=sizeof(struct sockaddr_nl)) {
        struct sockaddr_nl address={.nl_family=AF_NETLINK,.nl_pid=s->port,.nl_groups=s->groups.mask};
        memcpy(data,&address,sizeof(address)); result=sizeof(address);
    } else if (nr==SYS_getsockopt && capacity>=4) {
        int value=0; result=sizeof(value);
        if (a[1]==SOL_NETLINK && a[2]==NETLINK_LIST_MEMBERSHIPS) {
            value=(int)s->groups.mask; result=s->groups.bytes;
        }
        else if (a[1]!=SOL_SOCKET) result=-ENOPROTOOPT;
        else switch (a[2]) {
        case SO_DOMAIN: value=AF_NETLINK; break;
        case SO_TYPE: value=s->type; break;
        case SO_PROTOCOL: value=NETLINK_KOBJECT_UEVENT; break;
        case SO_ERROR: value=s->error; s->error=0; break;
        default: result=-ENOPROTOOPT; break;
        }
        if (result>0) memcpy(data,&value,4);
    } else if (nr==SYS_setsockopt && a[1]==SOL_NETLINK) {
        if (size<sizeof(int)) result=-EINVAL;
        else if (a[2]!=NETLINK_ADD_MEMBERSHIP && a[2]!=NETLINK_DROP_MEMBERSHIP) result=-ENOPROTOOPT;
        else {
            int group; memcpy(&group,data,sizeof(group));
            if (group<1 || group>2) result=-EPERM;
            else {
                md_netlink_groups_update(&s->groups,group,a[2]==NETLINK_ADD_MEMBERSHIP);
                result=0;
            }
        }
    } else if (nr==SYS_read || nr==SYS_readv || nr==SYS_recvfrom || nr==SYS_recvmsg) {
        result=s->error ? -s->error : (int)s->carrier.options;
        s->error=0;
    } else if (nr==SYS_write || nr==SYS_writev || nr==SYS_sendmsg || nr==SYS_sendto) result=-EPERM;
    pthread_mutex_unlock(&b->lock); return result;
}
