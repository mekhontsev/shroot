#define _GNU_SOURCE
#include "shm_residency.h"
#include "descriptor_path.h"
#include "event_wait.h"
#include "fd_cleanup.h"
#include "fs_wire.h"
#include "raw.h"
#include <errno.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>

struct pin {
    void *base;
    size_t size;
    int lease,watch;
};
struct resident {
    int events;
    size_t count,capacity;
    struct pin *pins;
};

static int linked(int fd) {
    struct stat st;
    long r;
    do { r=RAW2(fstat,fd,&st); } while (r==-EINTR);
    return r<0 ? (int)r : st.st_nlink!=0;
}

static void release(struct resident *s,size_t i) {
    struct pin *p=&s->pins[i];
    /* Closing the lease wakes a synchronous unlock. Retire the VMA first. */
    if (RAW2(munmap,p->base,p->size)<0) RAW1(exit_group,1);
    RAW2(inotify_rm_watch,s->events,p->watch);
    RAW1(close,p->lease);
    *p=s->pins[--s->count];
}

static int acquire(struct resident *s,int body,int lease,size_t size) {
    if (s->events<0) {
        s->events=(int)RAW1(inotify_init1,IN_CLOEXEC|IN_NONBLOCK);
        if (s->events<0) return s->events;
    }
    if (s->count==s->capacity) {
        size_t capacity=s->capacity ? 2*s->capacity : 32;
        long p=RAW6(mmap,0,capacity*sizeof(struct pin),PROT_READ|PROT_WRITE,
            MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (p<0) return (int)p;
        if (s->pins) {
            memcpy((void *)p,s->pins,s->count*sizeof(struct pin));
            RAW2(munmap,s->pins,s->capacity*sizeof(struct pin));
        }
        s->capacity=capacity; s->pins=(struct pin *)p;
    }
    char path[64];
    md_descriptor_path(path,0,lease);
    long watch=RAW3(inotify_add_watch,s->events,path,IN_ATTRIB|IN_DELETE_SELF);
    if (watch<0) return (int)watch;
    long address=RAW6(mmap,0,size,PROT_READ,MAP_SHARED,body,0);
    long r=address<0 ? address : RAW2(mlock,address,size);
    if (!r) r=RAW2(flock,lease,LOCK_EX|LOCK_NB);
    if (!r) {
        int live=linked(lease);
        if (live<=0) r=live ? live : -ECANCELED;
    }
    if (r<0) {
        if (address>=0) RAW2(munmap,address,size);
        RAW2(inotify_rm_watch,s->events,watch);
        return (int)r;
    }
    s->pins[s->count++]=(struct pin){(void *)address,size,lease,(int)watch};
    return 0;
}

static int request(struct resident *s,int channel) {
    int fds[MD_PIN_RIGHTS];
    unsigned count=0;
    size_t size;
    long n;
    do { n=md_fs_receive_fds(channel,&size,sizeof(size),fds,MD_PIN_RIGHTS,&count); } while (n==-EINTR);
    if (n!=sizeof(size) || count!=MD_PIN_RIGHTS) {
        while (count) RAW1(close,fds[--count]);
        return -EIO;
    }
    int error=acquire(s,fds[MD_PIN_BODY],fds[MD_PIN_LEASE],size);
    RAW1(close,fds[MD_PIN_BODY]);
    if (error) RAW1(close,fds[MD_PIN_LEASE]);
    do { n=md_fs_send_fds(fds[MD_PIN_REPLY],&error,sizeof(error),NULL,0); } while (n==-EINTR);
    RAW1(close,fds[MD_PIN_REPLY]);
    return 0;
}

static int serve(int channel) {
    struct resident s={.events=-1};
    do {
        struct pollfd fds[]={{channel,POLLIN,0},{s.events,POLLIN,0}};
        /* EVENT_WAIT: a new lock, launch shutdown or a retired lease. */
        if (md_event_wait(fds,2,INT64_MAX)<0) return 1;
        if (fds[1].revents) {
            /* Watches name individual files, not a directory's children. */
            struct inotify_event event;
            long n=RAW3(read,s.events,&event,sizeof(event));
            if (n==-EINTR || n==-EAGAIN) continue;
            if (n!=sizeof(event)) return 1;
            if (!(event.mask&IN_IGNORED)) {
                /* An event selects candidates; only the retained inode's
                 * link count decides, including after queue overflow. */
                for (size_t i=s.count;i>0;--i) {
                    struct pin *p=&s.pins[i-1];
                    if ((event.wd==p->watch || (event.mask&IN_Q_OVERFLOW)) && linked(p->lease)<=0)
                        release(&s,i-1);
                }
            }
        }
        if (fds[0].revents && request(&s,channel)) {
            RAW1(close,channel); channel=-1;
        }
    } while (s.count);
    return 0;
}

int md_shm_resident_start(int channel) {
    long child=RAW5(clone,SIGCHLD,0,0,0,0);
    if (child) return (int)child;
    if (md_close_fds_except(0,&channel,1,MD_FD_CLEANUP_PROC)<0 || RAW0(setsid)<0)
        RAW1(exit_group,1);
    RAW2(prctl,PR_SET_NAME,"shroot-shm");
    RAW1(chdir,"/");
    RAW1(exit_group,serve(channel));
    __builtin_unreachable();
}
