#define _GNU_SOURCE
#include "host_open.h"
#include "linux_abi.h"
#include "pty_events.h"
#include "pty_device.h"
#include "file_open.h"
#include "fs_anchor.h"
#include "inode_watch.h"
#include "watch_source.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

enum { BUCKETS=64, NATIVE=1, TRACKED=2 };
struct terminal {
    struct terminal *next;
    struct md_fd_identity backing;
    uint64_t id;
    unsigned references;
    int pin,retired,uncertain;
};
struct md_pty_events {
    atomic_uint references;
    pthread_mutex_t lock;
    struct terminal *buckets[BUCKETS];
    struct md_watch_source *source;
    uint64_t next_id;
    int mode;
};
struct description {
    struct md_fd_object object;
    struct md_fs_anchor *origin;
    struct md_pty_events *owner;
    struct terminal *terminal;
    int master,published,flags;
};
static unsigned bucket(struct md_fd_identity id) { return (id.device^id.inode)%BUCKETS; }
static struct terminal *find(struct md_pty_events *p,struct md_fd_identity id) {
    for (struct terminal *t=p->buckets[bucket(id)];t;t=t->next)
        if (md_fd_identity_same(t->backing,id) && !t->retired) return t;
    return NULL;
}
void md_pty_events_release(struct md_pty_events *p) {
    if (!p || atomic_fetch_sub_explicit(&p->references,1,memory_order_acq_rel)!=1) return;
    md_watch_source_emit(p->source,0,IN_UNMOUNT,0,NULL,0);
    md_watch_source_release(p->source);
    pthread_mutex_destroy(&p->lock); free(p);
}
static void emit(struct description *d,unsigned event) {
    if (!d->terminal->uncertain)
        md_watch_source_emit(d->owner->source,d->terminal->id,event,0,NULL,0);
}
static void destroy(struct md_fd_object *object) {
    struct description *d=(void *)object;
    struct md_pty_events *p=d->owner;
    struct terminal *t=d->terminal;
    pthread_mutex_lock(&p->lock);
    if (d->master) {
        t->retired=1;
        emit(d,IN_DELETE_SELF);
    } else if (d->published) emit(d,(d->flags&MD_O_ACCMODE)==O_RDONLY ? IN_CLOSE_NOWRITE : IN_CLOSE_WRITE);
    if (!--t->references) {
        struct terminal **link=&p->buckets[bucket(t->backing)];
        while (*link!=t) link=&(*link)->next;
        *link=t->next; close(t->pin); free(t);
    }
    pthread_mutex_unlock(&p->lock);
    md_fs_anchor_release(d->origin); free(d); md_pty_events_release(p);
}
static void published(struct md_fd_object *object) {
    struct description *d=(void *)object;
    pthread_mutex_lock(&d->owner->lock);
    if (!d->published) {
        d->published=1;
        if (!d->master) emit(d,IN_OPEN);
    }
    pthread_mutex_unlock(&d->owner->lock);
}
static struct md_fs_anchor *origin(struct md_fd_object *object) {
    return ((struct description *)object)->origin;
}
static void lost(struct md_fd_object *object) {
    struct description *d=(void *)object;
    pthread_mutex_lock(&d->owner->lock);
    if (!d->terminal->uncertain) {
        /* An untracked alias cannot establish final-close semantics. Retire
         * the watch, not the terminal; never invent a close or a deletion. */
        emit(d,IN_IGNORED); d->terminal->uncertain=1;
    }
    pthread_mutex_unlock(&d->owner->lock);
}
static int export_begin(struct md_fd_object *object) { (void)object; return 0; }
static void export_end(struct md_fd_object *object,int escaped) { if (escaped) lost(object); }
static const struct md_fd_object_type type={.destroy=destroy,.origin=origin,.published=published,.portable_origin=1,
    .alias_lost=lost,.export_begin=export_begin,.export_end=export_end};

/* Registration alone does not establish that opening the peer by ioctl
 * generates IN_OPEN, or that lookup pins are invisible. Never unlock the
 * caller's master to find out. */
static int native_peer_events(int watch) {
    int master=open("/dev/ptmx",O_RDWR|O_CLOEXEC|O_NOCTTY);
    if (master<0) return 0;
    unsigned number;
    int ok=0,unlock=0;
    if (ioctl(master,TIOCGPTN,&number) || ioctl(master,TIOCSPTLCK,&unlock)) goto done;
    char path[64]; snprintf(path,sizeof(path),"/dev/pts/%u",number);
    int pin=open(path,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin<0) goto done;
    int wd=md_inode_watch_native_pin(watch,pin,0);
    close(pin);
    if (wd<0) goto done;
    pin=open(path,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin<0) goto done;
    close(pin);
    struct inotify_event event;
    if (read(watch,&event,sizeof(event))>=0 || errno!=EAGAIN) goto done;
    int peer=ioctl(master,TIOCGPTPEER,(unsigned long)(O_RDONLY|O_CLOEXEC|O_NOCTTY));
    if (peer<0) goto done;
    close(peer);
    ok=read(watch,&event,sizeof(event))==sizeof(event) && event.wd==wd && event.mask==IN_OPEN
        && read(watch,&event,sizeof(event))==sizeof(event) && event.wd==wd && event.mask==IN_CLOSE_NOWRITE;
done:
    close(master);
    return ok;
}
static int admit(struct md_pty_events *p) {
    if (p->mode) return 0;
    int watch=inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
    if (watch>=0) {
        int native=native_peer_events(watch);
        close(watch);
        if (native) { p->mode=NATIVE; return 0; }
    }
    int r=md_watch_source_new(&p->source);
    if (!r) p->mode=TRACKED;
    return r;
}
int md_pty_events_open(struct md_pty_events **owner,int fd,struct md_fs_anchor *anchor,
        int flags,const struct md_open_completion *completion,struct md_fd_object **out) {
    if (!anchor || (flags&O_PATH) || *out) return 0;
    int plan=completion->kind==MD_OPEN_PLAN;
    if ((plan ? completion->mode : md_fs_anchor_kind(anchor))!=S_IFCHR) return 0;
    if (*owner && (*owner)->mode==NATIVE) return 0;
    struct md_fd_identity backing;
    int master=0;
    if (plan) {
        /* The caller has not opened anything yet. Match the retained pin
         * against a live slave; only publication can emit IN_OPEN. */
        if (!*owner) return 0;
        backing=completion->backing;
    } else {
        struct stat st;
        if (fstat(fd,&st)) return -errno;
        master=md_pty_master(&st);
        if (!master && !md_pty_slave(&st,NULL)) return 0;
        if (master && completion->kind==MD_OPEN_CALLER) return 0;
        backing=md_fd_identity(&st);
    }
    int pin=-1;
    if (master) {
        unsigned number;
        if (ioctl(fd,TIOCGPTN,&number)) return -errno;
        char path[64]; snprintf(path,sizeof(path),"/dev/pts/%u",number);
        pin=open(path,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (pin<0) return -errno;
        struct stat st;
        if (fstat(pin,&st)) { int error=-errno; close(pin); return error; }
        backing=md_fd_identity(&st);
    }
    if (!*owner && master) {
        struct md_pty_events *p=calloc(1,sizeof(*p));
        if (!p) { close(pin); return -ENOMEM; }
        atomic_init(&p->references,1);
        int error=pthread_mutex_init(&p->lock,NULL);
        if (error) { close(pin); free(p); return -error; }
        *owner=p;
    }
    struct md_pty_events *p=*owner;
    if (!p) return 0;
    int error=master ? admit(p) : 0;
    if (error || p->mode!=TRACKED) { if (pin>=0) close(pin); return error; }
    struct description *d=calloc(1,sizeof(*d));
    if (!d) { if (pin>=0) close(pin); return -ENOMEM; }
    pthread_mutex_lock(&p->lock);
    struct terminal *t=find(p,backing);
    if (master && !t) {
        t=calloc(1,sizeof(*t));
        if (!t) error=-ENOMEM;
        else {
            unsigned b=bucket(backing);
            *t=(struct terminal){.next=p->buckets[b],.backing=backing,
                .id=++p->next_id,.pin=pin};
            p->buckets[b]=t; pin=-1;
        }
    }
    if (t && !error) {
        ++t->references;
        md_fd_object_init(&d->object,&type);
        d->origin=md_fs_anchor_retain(anchor); d->owner=p; d->terminal=t;
        d->master=master; d->flags=flags;
        atomic_fetch_add_explicit(&p->references,1,memory_order_relaxed);
        *out=&d->object;
    } else free(d);
    pthread_mutex_unlock(&p->lock);
    if (pin>=0) close(pin);
    return error;
}
int md_pty_events_watch(struct md_pty_events *p,struct md_inode_store *store,
        int instance,int object,unsigned mask) {
    if (!p || p->mode!=TRACKED) return -EOPNOTSUPP;
    struct stat st;
    if (fstat(object,&st)) return -errno;
    pthread_mutex_lock(&p->lock);
    struct terminal *t=find(p,md_fd_identity(&st));
    int r=t && !t->uncertain
        ? md_inode_watch_add_backed_provider(store,instance,p->source,t->id,st.st_mode,mask,
            object,IN_OPEN|IN_CLOSE|IN_DELETE_SELF) : -EOPNOTSUPP;
    pthread_mutex_unlock(&p->lock);
    return r;
}
