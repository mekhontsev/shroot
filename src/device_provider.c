#define _GNU_SOURCE
#include "device_provider.h"
#include "event_wait.h"
#include "file_permissions.h"
#include "linux_abi.h"
#include <linux/magic.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/un.h>

enum { ADD=1, REMOVE, READY, RESULT, OPEN_RW, OPEN_RO };
struct device {
    atomic_uint refs;
    struct md_device_provider *provider;
    struct device *next;
    uint32_t id;
    int removed;
    struct stat identity;
    void *publication;
};
struct md_device_provider {
    atomic_uint refs;
    pthread_mutex_t lock;
    pthread_t monitor;
    int channel;
    uint32_t last;
    struct device *devices;
    struct md_device_publisher publisher;
};

static void drop(struct md_device_provider *s) {
    if (atomic_fetch_sub_explicit(&s->refs,1,memory_order_acq_rel)!=1) return;
    pthread_mutex_destroy(&s->lock);
    free(s);
}
static void *retain(void *context) {
    struct device *d=context;
    atomic_fetch_add_explicit(&d->refs,1,memory_order_relaxed);
    return d;
}
static void release(void *context) {
    struct device *d=context;
    if (atomic_fetch_sub_explicit(&d->refs,1,memory_order_acq_rel)!=1) return;
    drop(d->provider);
    free(d);
}
static int metadata(void *context,struct stat *st) {
    struct device *d=context;
    *st=(struct stat){.st_mode=S_IFCHR|0666,.st_rdev=d->identity.st_rdev,.st_dev=makedev(0,99),
        .st_ino=0x10000+d->id,.st_nlink=1,.st_blksize=getpagesize()};
    return 0;
}
static int access_device(void *context,const struct md_identity *identity,unsigned mode) {
    struct stat st; metadata(context,&st);
    return md_file_permissions(&st,mode,identity);
}
static int open_device(void *,int);
static const struct md_control_file_ops node_ops={
    .retain=retain,.release=release,.stat=metadata,.access=access_device,
    .open_native=open_device,.filesystem=TMPFS_MAGIC
};

static int inspect(int fd,struct stat *st) {
    int flags=fcntl(fd,F_GETFL);
    if (flags<0 || fstat(fd,st)) return -errno;
    return !S_ISCHR(st->st_mode) || (flags&O_PATH) ? -ENODEV : flags;
}
static int add(struct md_device_provider *s,uint32_t id,int fd) {
    if (id<=s->last || fd<0) return -EPROTO;
    struct stat st;
    int flags=inspect(fd,&st);
    if (flags<0) return flags;
    if ((flags&O_ACCMODE)==O_WRONLY) return -EACCES;
    struct device *d=calloc(1,sizeof(*d));
    if (!d) return -ENOMEM;
    atomic_init(&d->refs,1);
    atomic_fetch_add_explicit(&s->refs,1,memory_order_relaxed);
    d->provider=s; d->identity=st; d->id=id;
    int error=s->publisher.add(s->publisher.context,(struct md_control_file){&node_ops,d},fd,&d->publication);
    if (error) { release(d); return error; }
    s->last=id;
    d->next=s->devices; s->devices=d;
    return 0;
}
static void withdraw(struct md_device_provider *s,struct device **link) {
    struct device *d=*link;
    *link=d->next;
    d->removed=1;
    s->publisher.remove(d->publication);
    release(d);
}

/* The monitor and an in-flight open take turns reading the same stream.
 * Only wait for a first byte without the lock when there is no request.
 * The bounded remainder handles split frames and ancillary data at any byte. */
static int receive(int channel,unsigned char frame[5],int *fd,int64_t deadline) {
    size_t used=0;
    while (used<5) {
        struct iovec io={frame+used,5-used};
        union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control;
        struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,
            .msg_controllen=CMSG_LEN(sizeof(int))};
        ssize_t n=recvmsg(channel,&m,MSG_CMSG_CLOEXEC);
        if (n<0 && errno==EINTR) continue;
        if (n<0 && errno==EAGAIN) {
            if (!used && !deadline) return -EAGAIN;
            int error=(int)md_event_wait_fd(channel,POLLIN,deadline);
            if (error) return error;
            continue;
        }
        if (n<=0) return n<0 ? -errno : -ENODEV;
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);
        if (c) {
            if (c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS
                    || c->cmsg_len!=CMSG_LEN(sizeof(int))) return -EPROTO;
            int right;
            memcpy(&right,CMSG_DATA(c),sizeof(right));
            if (*fd>=0) { close(right); return -EPROTO; }
            *fd=right;
        }
        if (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) return -EPROTO;
        if (!deadline) deadline=md_event_now()+5000000000LL;
        used+=(size_t)n;
    }
    return 0;
}
static int dispatch(struct md_device_provider *s,unsigned expected,int *result,int64_t deadline) {
    for (;;) {
        unsigned char frame[5];
        int fd=-1;
        int error=receive(s->channel,frame,&fd,deadline);
        if (!error) {
            uint32_t value; memcpy(&value,frame+1,sizeof(value));
            if (frame[0]==ADD) error=add(s,value,fd);
            else if (frame[0]==REMOVE && fd<0) {
                struct device **link=&s->devices;
                while (*link && (*link)->id!=value) link=&(*link)->next;
                if (!*link) return -EPROTO;
                withdraw(s,link);
            } else if (expected==READY && frame[0]==READY && !value && fd<0) return 0;
            else if (expected==RESULT && frame[0]==RESULT && value<=4095 && (fd>=0)==(!value)) {
                *result=value ? -(int)value : fd;
                return 0;
            } else error=-EPROTO;
        }
        if (fd>=0) close(fd);
        if (error || !expected) return error;
        if (md_event_now()>=deadline) return -ETIMEDOUT;
    }
}
static int open_device(void *context,int flags) {
    struct device *d=context;
    if ((flags&MD_O_ACCMODE)==O_WRONLY) return -EACCES;
    if (flags&~(MD_O_ACCMODE|MD_O_LARGEFILE|O_NOCTTY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|O_EXCL))
        return -EOPNOTSUPP;
    struct md_device_provider *s=d->provider;
    pthread_mutex_lock(&s->lock);
    int fd=-ENODEV,error=0;
    if (!d->removed) {
        unsigned char frame[5]={(flags&MD_O_ACCMODE)==O_RDWR ? OPEN_RW : OPEN_RO};
        memcpy(frame+1,&d->id,sizeof(d->id));
        ssize_t n;
        do { n=send(s->channel,frame,sizeof(frame),MSG_NOSIGNAL); } while (n<0 && errno==EINTR);
        /* EVENT_WAIT: one open reply; lifecycle changes may precede it.
         * Never replay a lost request, even when the path has reappeared. */
        error=n<0 ? -errno : n!=sizeof(frame) ? -EPIPE
            : dispatch(s,RESULT,&fd,md_event_now()+5000000000LL);
        if (error) shutdown(s->channel,SHUT_RDWR);
        else if (d->removed && fd>=0) { close(fd); fd=-ENODEV; }
    }
    pthread_mutex_unlock(&s->lock);
    if (error) return error==-EPIPE ? -ENODEV : error;
    if (fd<0) return fd;
    struct stat st;
    int actual=inspect(fd,&st);
    if (actual<0) error=actual;
    else if (st.st_dev!=d->identity.st_dev || st.st_ino!=d->identity.st_ino
            || st.st_rdev!=d->identity.st_rdev) error=-ESTALE;
    else if ((actual&O_ACCMODE)!=(flags&MD_O_ACCMODE)) error=-EACCES;
    else if (((actual^flags)&O_NONBLOCK)
            && fcntl(fd,F_SETFL,(actual&~O_NONBLOCK)|(flags&O_NONBLOCK))) error=-errno;
    if (error) { close(fd); return error; }
    return fd;
}
static void retire(struct md_device_provider *s) {
    while (s->devices) withdraw(s,&s->devices);
}
static void *monitor(void *context) {
    struct md_device_provider *s=context;
    for (;;) {
        /* EVENT_WAIT: lifecycle change or shutdown. An open may drain
         * the frame first, in which case the nonblocking read retries. */
        int error=(int)md_event_wait_fd(s->channel,POLLIN,INT64_MAX);
        pthread_mutex_lock(&s->lock);
        if (!error) error=dispatch(s,0,NULL,0);
        if (error && error!=-EAGAIN) {
            shutdown(s->channel,SHUT_RDWR);
            retire(s);
            pthread_mutex_unlock(&s->lock);
            return NULL;
        }
        pthread_mutex_unlock(&s->lock);
    }
}
int md_device_provider_start(const char *endpoint,const struct md_device_publisher *publisher,
        struct md_device_provider **out) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    size_t length=strlen(endpoint);
    if (!length || length>=sizeof(address.sun_path)) return -EINVAL;
    memcpy(address.sun_path+1,endpoint,length);
    struct md_device_provider *s=calloc(1,sizeof(*s));
    if (!s) return -ENOMEM;
    atomic_init(&s->refs,1);
    s->publisher=*publisher;
    int error=pthread_mutex_init(&s->lock,NULL);
    if (error) { free(s); return -error; }
    s->channel=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (s->channel<0 || connect(s->channel,(void *)&address,offsetof(struct sockaddr_un,sun_path)+length+1))
        error=-errno;
    if (!error) error=dispatch(s,READY,NULL,md_event_now()+5000000000LL);
    if (!error) error=-pthread_create(&s->monitor,NULL,monitor,s);
    if (error) {
        retire(s);
        if (s->channel>=0) close(s->channel);
        drop(s);
    } else *out=s;
    return error;
}
void md_device_provider_stop(struct md_device_provider *s) {
    if (!s) return;
    shutdown(s->channel,SHUT_RDWR);
    pthread_join(s->monitor,NULL);
    close(s->channel);
    drop(s);
}
