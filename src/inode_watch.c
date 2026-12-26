#define _GNU_SOURCE
#include "inode_watch.h"
#include "fd_object.h"
#include "fd_selector.h"
#include "inode_internal.h"
#include "inode_publication.h"
#include "private_stage.h"
#include "host_open.h"
#include "watch_queue.h"
#include "watch_source.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <unistd.h>

static const unsigned data_events[]={IN_ACCESS,IN_MODIFY,IN_ATTRIB,IN_OPEN,IN_CLOSE_WRITE,IN_CLOSE_NOWRITE};
struct logical_interest {
    unsigned subscriptions,mask;
    unsigned users[sizeof(data_events)/sizeof(*data_events)];
};
enum { PROVIDER_EVENT_BUDGET=16384 };
struct subscription {
    struct subscription *next;
    int wd, native, native_kind, detached;
    ino_t watched_inode;
    unsigned mask,provider_events,private_self,private_child;
    char object[33];
    int64_t after;
    struct watch_source *source;
    struct provider_source *provider;
    struct md_watch_interest *interest;
    struct md_user_charge *charge;
    uint64_t provider_object,provider_after;
};
struct instance {
    struct md_fd_object object;
    struct instance *next;
    struct subscription *subscriptions;
    struct md_watch_queue *queue;
    struct md_user_charge *charge;
    dev_t device;
    ino_t inode;
    int last_wd;
};
enum publication_phase { PUBLICATION_IDLE, PUBLICATION_RESERVE, PUBLICATION_BODY, PUBLICATION_SCAN };
struct watch_source {
    struct watch_source *next;
    struct md_inode_store *store;
    int owned, native, presence, database, control;
    enum publication_phase publishing;
    int sources[MDI_SOURCES];
    int64_t cursor;
    unsigned subscriptions;
    struct logical_interest logical;
    unsigned birth_cookie,private_stage,private_directory,private_body;
    struct mdi_publication_watch promotion;
    char probing[33], pending_close[33], private_pin[33];
    ino_t private_pin_inode;
};
struct md_inode_watches {
    struct instance *instances;
    struct watch_source *sources;
    int epoll;
    struct provider_source *providers;
};
struct provider_source {
    struct provider_source *next;
    struct md_watch_source *source;
    struct md_watch_listener *listener;
    unsigned subscriptions;
};
static atomic_uint queue_limit=16384;
unsigned md_inode_watch_queue_limit(void) {
    return atomic_load_explicit(&queue_limit,memory_order_relaxed);
}
int md_inode_watch_set_queue_limit(unsigned limit) {
    if (limit>INT_MAX) return -EINVAL;
    atomic_store_explicit(&queue_limit,limit,memory_order_relaxed);
    return 0;
}
static int epoll_add(int epoll, int fd, unsigned events) {
    struct epoll_event event = {.events = events, .data.fd = fd};
    return epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) ? -errno : 0;
}
static int source_ready(const struct epoll_event *events,int count,int fd) {
    for (int i=0;i<count;++i) if (events[i].data.fd==fd && (events[i].events&EPOLLIN)) return 1;
    return 0;
}
static int watch_path(int native, int fd, const char *name, unsigned mask) {
    char path[NAME_MAX+33+48];
    int error=md_descriptor_at(path,sizeof(path),0,fd,name);
    if (error) return error;
    int wd = inotify_add_watch(native, path, mask);
    return wd < 0 ? -errno : wd;
}
int md_inode_watch_native_pin(int native,int object,unsigned lookup) {
    return watch_path(native,object,"",IN_ALL_EVENTS|IN_MASK_ADD|(lookup&IN_ONLYDIR));
}
static int journal_end(struct md_inode_store *s, int64_t *end) {
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_EVENT_END, &q);
    if (!r) {
        int rc = mdi_step(s, q);
        if (rc == SQLITE_ROW) *end = sqlite3_column_int64(q, 0);
        else r = mdi_sql_failure(rc);
    }
    return mdi_query_release(q, r);
}
static struct instance *find_observed(struct md_inode_store *s,int fd,const struct stat *observed) {
    struct stat st;
    if (!s->watches) return NULL;
    if (!observed) {
        if (fstat(fd,&st)) return NULL;
        observed=&st;
    }
    if (!S_ISSOCK(observed->st_mode)) return NULL;
    for (struct instance *i = s->watches->instances; i; i = i->next)
        if (observed->st_dev==i->device && observed->st_ino==i->inode) return i;
    return NULL;
}
static struct instance *find(struct md_inode_store *s,int fd) {
    return find_observed(s,fd,NULL);
}
struct md_fd_object *md_inode_watch_object(struct md_inode_store *s, int fd) {
    struct instance *i=find(s,fd);
    return i ? &i->object : NULL;
}
static void retire_native(struct md_inode_watches *w, struct watch_source *source, int wd) {
    if (wd<0 || wd==source->database || wd==source->control) return;
    for (struct instance *i = w->instances; i; i = i->next)
        for (struct subscription *p = i->subscriptions; p; p = p->next)
            if (p->source==source && p->native == wd) return;
    for (unsigned n=0;n<source->store->lifetime->source_limit;++n)
        if (source->sources[n]==wd) return;
    inotify_rm_watch(source->native,wd);
}
static int valid_mask(unsigned mask) {
    unsigned valid=IN_ALL_EVENTS|IN_UNMOUNT|IN_IGNORED|IN_Q_OVERFLOW|IN_ISDIR
        |IN_ONESHOT|IN_ONLYDIR|IN_DONT_FOLLOW|IN_EXCL_UNLINK|IN_MASK_ADD|IN_MASK_CREATE;
    return (mask&IN_ALL_EVENTS) && !(mask&~valid)
        && !((mask&IN_MASK_ADD) && (mask&IN_MASK_CREATE));
}
static void drop_watch(struct md_inode_watches *w,struct watch_source *source,int *slot) {
    int wd=*slot;
    *slot=-1;
    retire_native(w,source,wd);
}
static void logical_source_stop(struct md_inode_watches *w,struct watch_source *source) {
    for (unsigned n=0;n<source->store->lifetime->source_limit;++n)
        drop_watch(w,source,&source->sources[n]);
    drop_watch(w,source,&source->database);
    drop_watch(w,source,&source->control);
    if (source->presence>=0) close(source->presence);
    source->presence=-1; source->publishing=PUBLICATION_IDLE; source->birth_cookie=0;
    source->probing[0]=source->pending_close[0]=source->private_pin[0]=0;
}
static int logical_source_start(struct watch_source *source) {
    int root=source->store->lifetime->root;
    source->presence=openat(root,"watch.lock",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (source->presence<0 || flock(source->presence,LOCK_SH|LOCK_NB)) return -errno;
    source->database=watch_path(source->native,root,"namespace.db-wal",IN_MODIFY);
    if (source->database<0) return source->database;
    source->control=watch_path(source->native,root,"",IN_CREATE|IN_MOVED_FROM);
    return source->control<0 ? source->control : 0;
}
/* Do not overwrite a live wd on failure. Expanding a mask requires every
 * backing; shrinking it can safely leave a superset for publish() to filter. */
static int data_watches(struct md_inode_watches *w,struct watch_source *source,
        unsigned previous,unsigned data) {
    struct md_inode_store *s=source->store;
    for (unsigned n=0;n<s->lifetime->source_limit;++n) {
        int dir=n ? s->lifetime->sources[n] : s->objects;
        if (dir<0) continue;
        int *slot=&source->sources[n];
        if (n && !data) {
            if (*slot>=0) drop_watch(w,source,slot);
            continue;
        }
        if (*slot>=0 && previous==data) continue;
        unsigned mask=data|(n ? 0 : IN_CREATE|IN_MOVED_FROM|IN_MOVED_TO);
        /* Identify private open/close pairs even for a close-only reader. */
        if (!n && (data&IN_CLOSE_NOWRITE)) mask|=IN_OPEN;
        int wd=watch_path(source->native,dir,"",mask);
        if (wd>=0) *slot=wd;
        else if (!(previous&~data)) return wd;
    }
    return 0;
}
/* O_PATH can generate data notifications on some kernels. Probe a private
 * store file once, with a separate queue; never consume a subscriber event.
 * If the probe cannot run, use the observable-pin discipline. */
int mdi_path_pin_events(struct md_inode_store *s) {
    if (s->path_pin_events) return s->path_pin_events;
    int fd=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    if (fd<0) return s->path_pin_events=1;
    int bytes=0;
    int wd=watch_path(fd,s->watch_presence,"",IN_OPEN|IN_CLOSE_NOWRITE);
    int pin=wd<0 ? -1 : openat(s->lifetime->root,"watch.lock",O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin>=0) close(pin);
    int visible=pin<0 || ioctl(fd,FIONREAD,&bytes) || bytes;
    close(fd);
    return s->path_pin_events=visible ? 1 : -1;
}
static int logical_interest_change(struct md_inode_watches *w,struct watch_source *source,
        unsigned previous,unsigned next) {
    struct logical_interest interest=source->logical;
    if (!previous) ++interest.subscriptions;
    if (!next) --interest.subscriptions;
    unsigned before=0,after=0;
    for (unsigned i=0;i<sizeof(data_events)/sizeof(*data_events);++i) {
        unsigned bit=data_events[i];
        if (interest.users[i]) before|=bit;
        if (previous&bit) --interest.users[i];
        if (next&bit) ++interest.users[i];
        if (interest.users[i]) after|=bit;
    }
    if (!interest.subscriptions) logical_source_stop(w,source);
    else {
        /* Install new bits before dropping old ones, even for replacement.
         * A lifetime can acquire new lower directories between registrations. */
        int r=source->logical.subscriptions ? 0 : logical_source_start(source);
        unsigned combined=before|after;
        if (!r && next && (!source->logical.subscriptions || after))
            r=data_watches(w,source,before,combined);
        if (r) {
            if (!source->logical.subscriptions) logical_source_stop(w,source);
            else if (combined!=before) data_watches(w,source,combined,before);
            return r;
        }
        if (combined!=after) data_watches(w,source,combined,after);
    }
    interest.mask=after;
    source->logical=interest;
    return 0;
}
static unsigned interest(const struct subscription *p,unsigned mask) {
    return p->detached ? mask|IN_CLOSE : mask;
}
static int link_subscription(struct instance *i,struct subscription *p) {
    if (p->source) {
        ++p->source->subscriptions;
        /* The first logical subscriber starts at its own snapshot. */
        if (*p->object && p->source->logical.subscriptions==1) p->source->cursor=p->after;
    }
    if (p->provider) ++p->provider->subscriptions;
    p->wd=++i->last_wd;
    p->next=i->subscriptions; i->subscriptions=p;
    return p->wd;
}
static void unlink_subscription(struct md_inode_watches *w,struct subscription **link) {
    struct subscription *p=*link;
    struct watch_source *source=p->source;
    *link=p->next;
    if (source) {
        --source->subscriptions;
        retire_native(w,source,p->native);
        if (*p->object) logical_interest_change(w,source,interest(p,p->mask),0);
    }
    if (p->provider) {
        --p->provider->subscriptions;
        md_watch_listener_forget(p->provider->listener,p->interest);
    }
    md_user_charge_release(p->charge,MD_USER_INOTIFY_WATCHES);
    free(p);
}
static void destroy(struct md_fd_object *object) { free(object); }
static const struct md_fd_object_type watch_type={
    .destroy=destroy,.selectors=1U<<MD_FD_SELECTOR_WATCH,.rediscoverable=1
};
static void free_instance(struct md_inode_watches *w, struct instance *i) {
    while (i->subscriptions) unlink_subscription(w,&i->subscriptions);
    epoll_ctl(w->epoll, EPOLL_CTL_DEL, md_watch_queue_lifetime(i->queue), NULL);
    md_watch_queue_destroy(i->queue);
    md_user_charge_release(i->charge,MD_USER_INOTIFY_INSTANCES);
    /* An annotation can outlive the last reader, but must never pin the
     * queue, subscriptions or quota after kernel hangup. */
    md_fd_object_release(&i->object);
}
static void source_close(struct watch_source *p) {
    if (p->native>=0) close(p->native);
    if (p->presence>=0) close(p->presence);
    if (p->owned) md_inode_store_close(p->store);
    free(p);
}
static void source_collect(struct md_inode_watches *w) {
    struct watch_source **link=&w->sources;
    while (*link) {
        struct watch_source *p=*link;
        if (!p->owned || p->subscriptions) link=&p->next;
        else { *link=p->next; source_close(p); }
    }
    struct provider_source **provider=&w->providers;
    while (*provider) {
        struct provider_source *p=*provider;
        if (p->subscriptions) provider=&p->next;
        else { *provider=p->next; md_watch_source_unsubscribe(p->listener); free(p); }
    }
}
void md_inode_watch_close(struct md_inode_store *s) {
    struct md_inode_watches *w = s->watches;
    if (!w) return;
    while (w->instances) {
        struct instance *next = w->instances->next;
        free_instance(w, w->instances); w->instances = next;
    }
    while (w->sources) {
        struct watch_source *p=w->sources; w->sources=p->next;
        source_close(p);
    }
    while (w->providers) {
        struct provider_source *p=w->providers; w->providers=p->next;
        md_watch_source_unsubscribe(p->listener); free(p);
    }
    if (w->epoll >= 0) close(w->epoll);
    free(w); s->watches = NULL;
}
static int source_get(struct md_inode_store *owner, struct md_inode_store *store, struct watch_source **out) {
    struct md_inode_watches *w=owner->watches;
    for (struct watch_source *p=w->sources;p;p=p->next)
        if (md_inode_lifetime_same(p->store->lifetime,store->lifetime)) { *out=p; return 0; }
    struct watch_source *p=calloc(1,sizeof(*p));
    if (!p) return -ENOMEM;
    p->native=p->presence=p->database=p->control=-1;
    for (unsigned i=0;i<MDI_SOURCES;++i) p->sources[i]=-1;
    int r=0;
    if (md_inode_lifetime_same(store->lifetime,owner->lifetime)) p->store=owner;
    /* A mounted source shares the worker's connection. A second connection
     * would try to acquire the walk's gate again during registration. */
    else { p->store=md_inode_store_retain(store); p->owned=1; }
    if ((p->native=inotify_init1(IN_NONBLOCK|IN_CLOEXEC))<0) r=-errno;
    if (!r) r=epoll_add(w->epoll,p->native,EPOLLIN);
    if (r) source_close(p);
    else { p->next=w->sources; w->sources=p; *out=p; }
    return r;
}
static int start(struct md_inode_store *s) {
    if (s->watches) return 0;
    struct md_inode_watches *w=calloc(1,sizeof(*w));
    if (!w) return -ENOMEM;
    w->epoll=epoll_create1(EPOLL_CLOEXEC);
    if (w->epoll<0) { int r=-errno; free(w); return r; }
    s->watches=w;
    return 0;
}
int md_inode_watch_open(struct md_inode_store *s, int flags, struct md_fd_object **out) {
    if (flags & ~(IN_NONBLOCK | IN_CLOEXEC)) return -EINVAL;
    int r = md_inode_watch_pump(s);
    if (!r) r = start(s);
    if (r) return r;
    struct md_inode_watches *w = s->watches;
    struct instance *i = calloc(1, sizeof(*i));
    if (!i) { if (!w->instances) md_inode_watch_close(s); return -ENOMEM; }
    int fd = -1;
    r = md_user_charge_acquire(s->identity ? s->identity->user_namespace : NULL,
        s->identity ? s->identity->uid.real : 0,MD_USER_INOTIFY_INSTANCES,&i->charge);
    if (r==-ENOSPC) r=-EMFILE;
    if (!r) r = md_watch_queue_create(md_inode_watch_queue_limit(), flags, &i->queue, &fd);
    struct stat st;
    if (!r && fstat(fd, &st)) r = -errno;
    if (!r) r = epoll_add(w->epoll, md_watch_queue_lifetime(i->queue), 0);
    if (r) {
        if (fd >= 0) close(fd);
        md_watch_queue_destroy(i->queue);
        md_user_charge_release(i->charge,MD_USER_INOTIFY_INSTANCES); free(i);
        if (!w->instances) md_inode_watch_close(s);
        return r;
    }
    md_fd_object_init(&i->object,&watch_type);
    if (out) *out=md_fd_object_retain(&i->object);
    i->device = st.st_dev; i->inode = st.st_ino;
    i->next = w->instances; w->instances = i;
    return fd;
}
static int remove_subscription(struct md_inode_watches *w, struct instance *i, struct subscription **link) {
    struct subscription *p = *link;
    int r = md_watch_queue_emit(i->queue, p->wd, IN_IGNORED, 0, NULL);
    unlink_subscription(w,link);
    return r == -EPIPE ? 0 : r;
}
static int publish(struct md_inode_watches *w, struct instance *i, struct subscription **link,
        unsigned mask, unsigned cookie, const char *name) {
    struct subscription *p = *link;
    int r = 0, delivered = !!((p->mask & mask & IN_ALL_EVENTS) || (mask & IN_UNMOUNT));
    if (delivered) r = md_watch_queue_emit(i->queue, p->wd, mask, cookie, name);
    if (r==-EPIPE) r=0;
    if (mask & (IN_DELETE_SELF | IN_IGNORED | IN_UNMOUNT) || (delivered && (p->mask & IN_ONESHOT))) {
        int removed = remove_subscription(w, i, link);
        return r ? r : removed;
    }
    return r == -EPIPE ? 0 : r;
}
static int detached_body(const struct mdi_node *node) {
    return node->kind==S_IFREG && !node->attached && !node->native && !node->shared && !node->source;
}
/* A private catalogue body survives unlink until maintenance. Check its
 * kernel opens only on last unlink and subsequent close, with CLOSE armed
 * before checking. The end marker orders retirement after already queued IO.
 * Markers and checks are serialized across all observers by store admission. */
static int check_detached(struct watch_source *source,const char *id) {
    struct md_inode_store *s=source->store;
    struct mdi_node node;
    if (mdi_node(s,id,&node) || !detached_body(&node)) return 0;
    char begin[6+33]="probe.",end[5+33]="gone.";
    memcpy(begin+6,node.backing,33);
    memcpy(end+5,id,33);
    if (mdi_watch_marker(s,begin)) return 0;
    int busy=mdi_backing_check_unused(s,node.backing)==-EBUSY;
    return !mdi_watch_marker(s,busy ? "probe.end" : end);
}
static int finish_detached(struct md_inode_watches *w,struct watch_source *source,const char *id) {
    if (!strcmp(source->pending_close,id)) source->pending_close[0]=0;
    for (struct instance *i=w->instances;i;i=i->next) {
        struct subscription **link=&i->subscriptions;
        while (*link) {
            struct subscription *p=*link;
            if (p->source==source && p->detached && !strcmp(p->object,id)) {
                int r=publish(w,i,link,IN_DELETE_SELF,0,NULL);
                if (r) return r;
            } else link=&p->next;
        }
    }
    return 0;
}
/* Keep one pending identity per source. A batch of closes on one inode
 * needs one liveness observation, independent of the number of readers. */
static int flush_close(struct md_inode_watches *w,struct watch_source *source) {
    if (!*source->pending_close) return 0;
    char id[33];
    memcpy(id,source->pending_close,sizeof(id));
    source->pending_close[0]=0;
    return check_detached(source,id) ? 0 : finish_detached(w,source,id);
}
static int queue_close(struct md_inode_watches *w,struct watch_source *source,const char *id) {
    if (!source->logical.subscriptions || !strcmp(source->pending_close,id)) return 0;
    int r=flush_close(w,source);
    if (!r) memcpy(source->pending_close,id,33);
    return r;
}
static int overflow(struct md_inode_watches *w,struct watch_source *source,int logical) {
    for (struct instance *i = w->instances; i; i = i->next) {
        struct subscription *p=i->subscriptions;
        while (p && (p->source!=source || (logical && !*p->object))) p=p->next;
        if (!p) continue;
        int r = md_watch_queue_emit(i->queue, -1, IN_Q_OVERFLOW, 0, NULL);
        if (r && r != -EPIPE) return r;
    }
    return 0;
}
static int journal(struct md_inode_watches *w, struct watch_source *source,int64_t through) {
    struct md_inode_store *s=source->store;
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_EVENT_SCAN, &q);
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 1, source->cursor));
    while (!r) {
        int rc = mdi_step(s, q);
        if (rc != SQLITE_ROW) { r = mdi_sql_error(rc); break; }
        int64_t sequence = sqlite3_column_int64(q, 0);
        if (sequence>through) break;
        if (sequence != source->cursor + 1) r = overflow(w,source,1);
        int named=sqlite3_column_bytes(q,1)!=0;
        char target[33],name[NAME_MAX+1];
        if (!r) r=mdi_read_id(q,named ? 1 : 2,target);
        if (!r && named) r=mdi_read_name(q,3,name);
        if (r) break;
        unsigned mask = (unsigned)sqlite3_column_int64(q, 4);
        unsigned cookie = (unsigned)sqlite3_column_int64(q, 5);
        if (mask & IN_MOVED_FROM) cookie = (unsigned)((sequence - 1) % UINT32_MAX + 1);
        int detached=0;
        for (struct instance *i = w->instances; i && !r; i = i->next) {
            struct subscription **link = &i->subscriptions;
            while (*link && !r) {
                struct subscription *p = *link;
                if (p->source==source && sequence > p->after && !strcmp(p->object,target)) {
                    if (mask==IN_DELETE_SELF && !p->detached
                            && !logical_interest_change(w,source,p->mask,p->mask|IN_CLOSE))
                        p->detached=detached=1;
                    else r=publish(w,i,link,mask,cookie,named ? name : NULL);
                }
                if (*link == p) link = &p->next;
            }
        }
        if (!r && detached) r=queue_close(w,source,target);
        source->cursor = sequence;
    }
    return mdi_query_release(q, r);
}
static int private_pair(unsigned *pending,unsigned mask) {
    if (mask&IN_OPEN) { *pending=1; return 1; }
    if ((mask&IN_CLOSE_NOWRITE) && *pending) { *pending=0; return 1; }
    return 0;
}
static int private_open_event(struct subscription *p,const struct mdi_publication_watch *opening,
        const struct inotify_event *event) {
    /* During descent the same watch can see an open on itself and on its
     * child before either closes. Only the previous edge may still close. */
    int previous=(event->mask&IN_CLOSE_NOWRITE) && opening->ancestor;
    if (!event->len)
        return (p->watched_inode==opening->child || (previous && p->watched_inode==opening->directory))
            && private_pair(&p->private_self,event->mask);
    return ((p->watched_inode==opening->directory && !strcmp(event->name,opening->name)) ||
            (previous && p->watched_inode==opening->ancestor && !strcmp(event->name,opening->parent_name)))
        && private_pair(&p->private_child,event->mask);
}
static int native_event(struct md_inode_watches *w, struct watch_source *backend, const struct inotify_event *event) {
    struct md_inode_store *s=backend->store;
    if (event->mask & IN_Q_OVERFLOW) {
        backend->publishing=PUBLICATION_IDLE; backend->birth_cookie=0;
        backend->probing[0]=backend->private_pin[0]=0;
        return overflow(w,backend,0);
    }
    if (event->wd==backend->control) {
        if (event->mask&IN_MOVED_FROM) {
            backend->birth_cookie=event->len && md_stage_name(event->name,MDI_STAGE_PREFIX) ? event->cookie : 0;
            backend->private_stage=1;
            return 0;
        }
        if (event->len && !strncmp(event->name,"probe.",6)) {
            if (md_hex_id(event->name+6)) memcpy(backend->probing,event->name+6,33);
            else backend->probing[0]=0;
        }
        if (event->len && !strncmp(event->name,"gone.",5) && md_hex_id(event->name+5)) {
            backend->probing[0]=0;
            return finish_detached(w,backend,event->name+5);
        }
        if (event->len) {
            char object[33];
            ino_t inode=0;
            int pin=mdi_publication_pin_marker(event->name,object,&inode);
            if (pin==1) {
                memcpy(backend->private_pin,object,sizeof(object));
                backend->private_pin_inode=inode;
                return 0;
            }
            if (pin==2) { backend->private_pin[0]=0; return 0; }
        }
        if (event->len && mdi_publication_marker(&backend->promotion,event->name)) {
            /* A sibling batch holds one open parent across body markers. */
            if (backend->publishing!=PUBLICATION_BODY) backend->private_directory=0;
            backend->publishing=*backend->promotion.object ? PUBLICATION_BODY : PUBLICATION_SCAN;
            backend->private_body=0;
        }
        if (event->len && !strcmp(event->name,"publication-v1.begin")) backend->publishing=PUBLICATION_RESERVE;
        if (event->len && !strcmp(event->name,"publication-v1.end")) backend->publishing=PUBLICATION_IDLE;
        if (backend->logical.subscriptions && event->len && !strncmp(event->name,"events.",7)) {
            char *end; errno=0;
            long long sequence=strtoll(event->name+7,&end,10);
            if (!errno && !*end && sequence>0) return journal(w,backend,sequence);
        }
        return 0;
    }
    if (event->wd == backend->database) return 0;
    if (event->wd==backend->sources[0] && (event->mask&IN_MOVED_FROM)) {
        backend->birth_cookie=event->cookie;
        backend->private_stage=0;
        return 0;
    }
    /* A private stage moved into objects is copy-up, not a guest open.
     * Catalogue births move within objects. Native births end at a parent. */
    int birth=(event->mask&IN_MOVED_TO) && event->cookie && event->cookie==backend->birth_cookie
        && !(backend->private_stage && event->wd==backend->sources[0]);
    if (event->mask&(IN_MOVED_FROM|IN_MOVED_TO)) backend->birth_cookie=0;
    int r = 0;
    int source = -1;
    const struct mdi_publication_watch *opening=backend->publishing==PUBLICATION_BODY &&
        (event->mask&(IN_OPEN|IN_CLOSE_NOWRITE)) ? &backend->promotion : NULL;
    if (backend->logical.subscriptions)
        for (unsigned i=0;i<s->lifetime->source_limit;++i)
            if (event->wd==backend->sources[i]) { source=(int)i; break; }
    if (source >= 0) {
        unsigned mask=event->mask;
        if ((mask&IN_CLOSE_NOWRITE) && *backend->private_pin && event->len>=33 &&
                !strcmp(event->name,backend->private_pin)) return 0;
        if (mask&IN_MOVED_TO) {
            if (!birth || backend->publishing) return 0;
            mask=IN_OPEN;
        }
        if (event->len<33 || !md_hex_id(event->name)) return 0;
        if (!source && backend->publishing==PUBLICATION_SCAN && (mask&IN_ISDIR) &&
                !strcmp(backend->promotion.parent,event->name) &&
                ((mask&IN_ACCESS) || private_pair(&backend->private_directory,mask))) return 0;
        if (!source && opening) {
            if (!strcmp(opening->parent,event->name) && private_pair(&backend->private_directory,mask)) return 0;
            if (!strcmp(opening->object,event->name) && private_pair(&backend->private_body,mask)) return 0;
        }
        if ((event->mask&IN_OPEN) && !(backend->logical.mask&IN_OPEN)) return 0;
        if (!source && (mask&(IN_OPEN|IN_CLOSE_NOWRITE)) && !strcmp(backend->probing,event->name)) return 0;
        sqlite3_stmt *object = NULL;
        r = mdi_query_acquire(s, MDI_BACKING_OBJECT, &object);
        if (!r) r = mdi_bind_id(object, 1, event->name);
        if (!r) r = mdi_sql_error(sqlite3_bind_int(object, 2, source));
        char id[33] = {0};
        int directory=0;
        if (!r) {
            int rc = mdi_step(s, object);
            if (rc == SQLITE_ROW) {
                r=mdi_read_id(object,0,id);
                directory=sqlite3_column_int(object,1)==S_IFDIR;
            }
            else if (rc != SQLITE_DONE) r = mdi_sql_failure(rc);
        }
        r = mdi_query_release(object, r);
        if (r || !*id) return r;
        /* Directory attributes are published by the logical mutation. Native
         * timestamps also change for child namespace operations, with no
         * corresponding parent MODIFY/ATTRIB notification in Linux. */
        if (directory) mask&=~(IN_MODIFY|IN_ATTRIB);
        if (!mask || (mask==IN_ISDIR)) return 0;
        if ((event->mask&IN_CREATE) || birth) {
            /* Allocation opens its backing before catalogue commit. Publish
             * the committed birth at this position, before that native OPEN,
             * without draining later mutations ahead of native names. */
            sqlite3_stmt *query=NULL;
            r=mdi_query_acquire(s,MDI_EVENT_BIRTH,&query);
            if (!r) r=mdi_bind_id(query,1,id);
            if (!r) r=mdi_sql_error(sqlite3_bind_int64(query,2,backend->cursor));
            int64_t sequence=0;
            if (!r) {
                int next=mdi_step(s,query);
                if (next==SQLITE_ROW) sequence=sqlite3_column_int64(query,0);
                else if (next!=SQLITE_DONE) r=mdi_sql_failure(next);
            }
            r=mdi_query_release(query,r);
            if (!r && sequence) r=journal(w,backend,sequence);
            if (r || !birth) return r;
        }
        /* Virtual subscriptions follow logical objects across copy-up. Watching
         * the retained backing directory observes the first write even before
         * another namespace owner processes the publication commit. */
        int detached=0;
        for (struct instance *i = w->instances; i && !r; i = i->next) {
            struct subscription **link = &i->subscriptions;
            while (*link && !r) {
                struct subscription *p = *link;
                if (p->source==backend && !p->native_kind && !strcmp(p->object,id)) {
                    if (p->detached && (mask&IN_CLOSE)) detached=1;
                    r=publish(w,i,link,mask,0,NULL);
                }
                if (*link == p) link = &p->next;
            }
        }
        if (!r && detached) return queue_close(w,backend,id);
        /* Resolve aliases once per native event, not once per subscription. */
        sqlite3_stmt *q = NULL;
        if (!r) r = mdi_query_acquire(s, MDI_EVENT_NAMES, &q);
        if (!r) r = mdi_bind_id(q, 1, event->name);
        if (!r) r = mdi_sql_error(sqlite3_bind_int(q, 2, source));
        while (!r) {
            int rc = mdi_step(s, q);
            if (rc != SQLITE_ROW) { r = mdi_sql_error(rc); break; }
            char parent[33],name[NAME_MAX+1];
            r=mdi_read_id(q,0,parent);
            if (!r) r=mdi_read_name(q,1,name);
            for (struct instance *i = w->instances; i && !r; i = i->next) {
                struct subscription **link = &i->subscriptions;
                while (*link && !r) {
                    struct subscription *p = *link;
                    if (p->source==backend && !strcmp(p->object, parent)) r = publish(w, i, link, mask, 0, name);
                    if (*link == p) link = &p->next;
                }
            }
        }
        return mdi_query_release(q, r);
    }
    for (struct instance *i = w->instances; i && !r; i = i->next) {
        struct subscription **link = &i->subscriptions;
        while (*link && !r) {
            struct subscription *p = *link;
            if (p->source==backend && p->native == event->wd) {
                /* The gate serializes namespace writers, not retained-FD IO.
                 * Publication hides its physical move but never guest data IO. */
                unsigned mask=event->mask;
                if ((mask&IN_CLOSE_NOWRITE) && !event->len && *backend->private_pin &&
                        p->watched_inode==backend->private_pin_inode) mask=0;
                if (p->provider) mask&=IN_ALL_EVENTS&~p->provider_events;
                else if (opening && *p->object && private_open_event(p,opening,event)) mask=0;
                else if (p->native_kind) {
                    /* The store takes over self events at publication. A
                     * directory still owns the kernel watch on child names. */
                    if (backend->publishing && (mask&IN_MOVE_SELF)) {
                        if (p->native_kind!=S_IFDIR) drop_watch(w,backend,&p->native);
                        p->native_kind=0;
                        mask=0;
                    }
                } else if (*p->object) {
                    if (!event->len) mask=0;
                    else if (backend->publishing) mask&=~(IN_CREATE|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO);
                }
                if (mask && birth && *p->object) {
                    r=publish(w,i,link,IN_CREATE,0,event->name);
                    if (!r && *link==p) r=publish(w,i,link,IN_OPEN,0,event->name);
                } else if (mask) r=publish(w,i,link,mask,event->cookie,event->len ? event->name : NULL);
            }
            if (*link == p) link = &p->next;
        }
    }
    return r;
}
static int drain_native(struct md_inode_watches *w, struct watch_source *source, size_t budget) {
    union { struct inotify_event align; char bytes[65536]; } buffer;
    int r = 0;
    while (budget && !r) {
        ssize_t size = read(source->native, buffer.bytes, sizeof(buffer.bytes));
        if (size < 0) { if (errno != EAGAIN && errno != EINTR) r = -errno; break; }
        if (!size) { r = -EIO; break; }
        for (size_t pos = 0; pos < (size_t)size && !r;) {
            struct inotify_event *e = (struct inotify_event *)(buffer.bytes + pos);
            r = native_event(w, source, e);
            pos += sizeof(*e) + e->len;
        }
        if (!r && *source->pending_close) r=flush_close(w,source);
        budget = (size_t)size >= budget ? 0 : budget - (size_t)size;
    }
    return r;
}
static int subscribed_to(const struct instance *i,const struct watch_source *source,
        const struct provider_source *provider) {
    for (const struct subscription *p=i ? i->subscriptions : NULL;p;p=p->next)
        if (source ? p->source==source : p->provider==provider) return 1;
    return 0;
}
static int pump(struct md_inode_store *s,struct instance **selected) {
    struct md_inode_watches *w = s->watches;
    if (!w) return 0;
    /* Bounded dispatch batch, independent of the configurable user quota. */
    struct epoll_event events[128];
    int n = epoll_wait(w->epoll, events, 128, 0);
    if (n < 0) {
        if (errno != EINTR) return -errno;
        n = 0; /* The reader and its queue still exist without a readiness sample. */
    }
    for (int j = 0; j < n; ++j) if (events[j].events & (EPOLLERR | EPOLLHUP)) {
        struct instance **link = &w->instances;
        while (*link && md_watch_queue_lifetime((*link)->queue) != events[j].data.fd) link = &(*link)->next;
        if (*link) {
            struct instance *i=*link;
            if (selected && *selected==i) *selected=NULL;
            *link=i->next;
            free_instance(w,i);
        }
    }
    if (!w->instances) { md_inode_watch_close(s); return 0; }
    struct instance *target=selected ? *selected : NULL;
    for (struct watch_source *p=w->sources;p;p=p->next) {
        /* WAL changes wake the same native source even if a writer dies before
         * publishing its marker. Idle sources need no catalogue snapshot. */
        if (!source_ready(events,n,p->native)) {
            if (!subscribed_to(target,p,NULL)) continue;
            /* A forwarded source may already hold records before its readiness
             * reaches epoll. Only an explicit reader queries that source. */
            int bytes=0;
            if (ioctl(p->native,FIONREAD,&bytes)) return -errno;
            if (!bytes) continue;
        }
        if (!p->logical.subscriptions) {
            int r=drain_native(w,p,4*65536);
            if (r) return r;
            continue;
        }
        int r=mdi_begin(p->store,0);
        if (r) return r;
        /* Level-triggered readiness retains the remainder; transactions never
         * span another backing store or an unbounded native writer burst. */
        r=drain_native(w,p,4*65536);
        int backlog=0;
        if (!r && ioctl(p->native,FIONREAD,&backlog)) r=-errno;
        /* An owner may die after COMMIT but before its stream marker. Only
         * catch up once earlier queued native events have been consumed. */
        if (!r && !backlog) r=journal(w,p,INT64_MAX);
        if (!r && *p->pending_close) r=flush_close(w,p);
        r=mdi_finish(p->store,r);
        if (r) return r;
    }
    for (struct provider_source *p=w->providers;p;p=p->next) {
        if (!source_ready(events,n,md_watch_listener_descriptor(p->listener))
                && !subscribed_to(target,NULL,p)) continue;
        struct md_watch_event event;
        for (unsigned budget=0;budget<PROVIDER_EVENT_BUDGET && md_watch_listener_next(p->listener,&event);++budget) {
            if (event.mask&IN_Q_OVERFLOW) {
                for (struct instance *i=w->instances;i;i=i->next) {
                    struct subscription *s=i->subscriptions;
                    while (s && s->provider!=p) s=s->next;
                    if (s) { int error=md_watch_queue_emit(i->queue,-1,IN_Q_OVERFLOW,0,NULL);
                        if (error) return error; }
                }
                continue;
            }
            for (struct instance *i=w->instances;i;i=i->next) {
                struct subscription **link=&i->subscriptions;
                while (*link) {
                    struct subscription *sub=*link;
                    if (sub->provider==p && sub->provider_after<event.sequence
                            && (sub->provider_object==event.object || (event.mask&IN_UNMOUNT))
                            && !(event.unlinked && (sub->mask&IN_EXCL_UNLINK))) {
                        int error=publish(w,i,link,event.mask,event.cookie,*event.name ? event.name : NULL);
                        if (error) return error;
                    }
                    if (*link==sub) link=&sub->next;
                }
            }
        }
    }
    source_collect(w);
    return 0;
}
int md_inode_watch_pump(struct md_inode_store *s) { return pump(s,NULL); }
int md_inode_watch_pollfd(struct md_inode_store *s) { return s->watches ? s->watches->epoll : -1; }
/* Registration excludes already queued native data. Snapshot the finite
 * backlog so writers cannot extend registration indefinitely. */
static int drain_snapshot(struct md_inode_watches *w,struct watch_source *source) {
    int backlog;
    if (ioctl(source->native,FIONREAD,&backlog)) return -errno;
    return drain_native(w,source,(size_t)backlog);
}
static int new_subscription(struct instance *i,unsigned mask,struct subscription **out) {
    if (i->last_wd==INT_MAX) return -ENOSPC;
    struct subscription *p=calloc(1,sizeof(*p));
    if (!p) return -ENOMEM;
    int r=md_user_charge_add(i->charge,MD_USER_INOTIFY_WATCHES);
    if (r) { free(p); return r; }
    p->charge=i->charge; p->mask=mask; p->native=-1;
    *out=p;
    return 0;
}
static struct subscription *subscription_for(struct instance *i,struct watch_source *source,
        const struct mdi_node *node,int native) {
    for (struct subscription *p=i->subscriptions;p;p=p->next) {
        if (p->source!=source || p->provider) continue;
        if (node ? !strcmp(p->object,node->id) : !*p->object && p->native==native) return p;
    }
    return NULL;
}
static int watch_node(struct watch_source *source,const struct mdi_node *node,int object) {
    int directory=object<0 ? mdi_backing_directory(source->store,node) : object;
    if (directory<0) return directory;
    return watch_path(source->native,directory,object<0 ? node->backing : "",
        IN_ALL_EVENTS|IN_MASK_ADD|(node->kind==S_IFDIR ? IN_ONLYDIR : 0)|(object<0 ? IN_DONT_FOLLOW : 0));
}
struct watch_target {
    enum { WATCH_FD, WATCH_STORE_PATH, WATCH_STORE_NODE, WATCH_NATIVE_CHILD } kind;
    int fd;
    const char *path;
    const struct mdi_node *node;
};
static int subscribe(struct md_inode_watches *w,struct watch_source *source,struct instance *i,
        struct md_inode_store *selected,struct watch_target target,unsigned mask) {
    struct md_inode_store *s=source->store;
    const struct mdi_node *node=target.node;
    int borrowed=target.kind==WATCH_STORE_NODE;
    if (borrowed && (!node || s!=selected || !s->read_depth)) return -EINVAL;
    int gated=!borrowed && (target.kind!=WATCH_NATIVE_CHILD || source->logical.subscriptions);
    int r=0;
    if (gated && (r=mdi_begin(s,0))) return r;

    /* Keep selection, permission, backlog and registration in one snapshot.
     * Attached leaves already have the ID that catalogue publication will use. */
    struct mdi_node watched;
    if (target.kind!=WATCH_NATIVE_CHILD) {
        const struct md_identity *previous=s->identity;
        s->identity=selected->identity;
        if (!borrowed) {
            r=target.kind==WATCH_FD ? mdi_fd(s,target.fd,&watched)
                : mdi_walk_node(s,target.fd,target.path,mask&IN_DONT_FOLLOW ? MDI_NOFOLLOW : MDI_FOLLOW,&watched,NULL);
            if (target.kind==WATCH_FD && r==-EXDEV) r=0;
            else if (!r) node=&watched;
        }
        if (node)
            r=(mask&IN_ONLYDIR) && node->kind!=S_IFDIR ? -ENOTDIR : mdi_permission(s,node,R_OK,0,NULL);
        s->identity=previous;
    }
    if (!r) r=drain_snapshot(w,source);
    int native=-1;
    if (!r && !node) {
        /* Only the kernel wd identifies a foreign object. Never follow a
         * substituted final symlink after mount resolution. */
        native=target.kind==WATCH_NATIVE_CHILD ? watch_path(source->native,target.fd,target.path,
            IN_ALL_EVENTS|IN_MASK_ADD|(mask&IN_ONLYDIR)|IN_DONT_FOLLOW)
            : md_inode_watch_native_pin(source->native,target.fd,mask);
        if (native<0) r=native;
    }
    struct subscription *p=r ? NULL : subscription_for(i,source,node,native);
    if (p) {
        if (gated && (r=mdi_finish(s,0))) return r;
        if (mask&IN_MASK_CREATE) return -EEXIST;
        if (mask&IN_MASK_ADD) mask|=p->mask;
        if (node && (r=logical_interest_change(w,source,interest(p,p->mask),interest(p,mask)))) return r;
        p->mask=mask;
        return p->wd;
    }
    if (!r) r=new_subscription(i,mask,&p);
    if (!r && node) {
        memcpy(p->object,node->id,sizeof(p->object));
        p->native_kind=node->native ? node->kind : 0;
        p->watched_inode=node->inode;
        /* An FD may be first observed after its last name was removed. */
        p->detached=detached_body(node);
        r=journal_end(s,&p->after);
        if (!r && (node->native || node->kind==S_IFDIR)) {
            native=watch_node(source,node,target.kind==WATCH_FD ? target.fd : -1);
            if (native<0) r=native;
        }
        if (!r) r=logical_interest_change(w,source,0,interest(p,mask));
    }
    int registered=!r && node;
    if (gated) r=mdi_finish(s,r);
    if (r) {
        if (native>=0) retire_native(w,source,native);
        if (registered) logical_interest_change(w,source,interest(p,mask),0);
        if (p) { md_user_charge_release(p->charge,MD_USER_INOTIFY_WATCHES); free(p); }
        return r;
    }
    p->source=source; p->native=native;
    return link_subscription(i,p);
}
static int add(struct md_inode_store *owner,struct md_inode_store *selected,int fd,
        struct watch_target target,unsigned mask) {
    if (!valid_mask(mask)) return -EINVAL;
    /* A mounted lookup drains before entering its read scope. Never pump
     * unrelated stores while holding that scope's admission lock. */
    int r=target.kind==WATCH_STORE_NODE ? 0 : md_inode_watch_pump(owner);
    if (r) return r;
    struct instance *i=find(owner,fd);
    if (!i) return -EINVAL;
    struct watch_source *source;
    r=source_get(owner,selected,&source);
    if (r) return r;
    r=subscribe(owner->watches,source,i,selected,target,mask);
    if (r<0 && source->owned && !source->subscriptions) source_collect(owner->watches);
    return r;
}
int md_inode_watch_add_from(struct md_inode_store *owner, struct md_inode_store *selected,
        int fd, int object, unsigned mask) {
    return add(owner,selected,fd,(struct watch_target){.kind=WATCH_FD,.fd=object},mask);
}
int md_inode_watch_add_node(struct md_inode_store *owner,struct md_inode_store *selected,
        int fd,const struct mdi_node *node,unsigned mask) {
    return add(owner,selected,fd,(struct watch_target){.kind=WATCH_STORE_NODE,.node=node},mask);
}
int md_inode_watch_add(struct md_inode_store *s, int fd, int object, unsigned mask) {
    return md_inode_watch_add_from(s,s,fd,object,mask);
}
int md_inode_watch_add_path(struct md_inode_store *s,int instance,int directory,const char *path,unsigned mask) {
    if (!path) return -EINVAL;
    return add(s,s,instance,(struct watch_target){.kind=WATCH_STORE_PATH,.fd=directory,.path=path},mask);
}
int md_inode_watch_add_native(struct md_inode_store *s,int instance,int parent,const char *name,unsigned mask) {
    if (!name || !*name || strchr(name,'/') || !strcmp(name,".") || !strcmp(name,"..")) return -EINVAL;
    return add(s,s,instance,(struct watch_target){.kind=WATCH_NATIVE_CHILD,.fd=parent,.path=name},mask);
}
int md_inode_watch_add_provider(struct md_inode_store *owner,int fd,struct md_watch_source *source,
        uint64_t object,unsigned mode,unsigned mask) {
    return md_inode_watch_add_backed_provider(owner,fd,source,object,mode,mask,-1,IN_ALL_EVENTS);
}
/* The provider owns identity, lifetime and a fixed set of events. A real
 * carrier may supply the rest without gaining a second guest wd or quota.
 * Drain before finding a subscription: delivery may retire a oneshot. */
int md_inode_watch_add_backed_provider(struct md_inode_store *owner,int fd,struct md_watch_source *source,
        uint64_t object,unsigned mode,unsigned mask,int carrier,unsigned provider_events) {
    if (!source || !valid_mask(mask)) return -EINVAL;
    if ((mask&IN_ONLYDIR) && !S_ISDIR(mode)) return -ENOTDIR;
    int error=md_inode_watch_pump(owner);
    if (error) return error;
    struct instance *i=find(owner,fd);
    if (!i) return -EINVAL;
    struct md_inode_watches *w=owner->watches;
    struct watch_source *backend=NULL;
    if (mask&IN_ALL_EVENTS&~provider_events) {
        error=source_get(owner,owner,&backend);
        if (!error) error=drain_snapshot(w,backend);
        if (error) return error;
    }
    struct provider_source *p=w->providers;
    while (p && p->source!=source) p=p->next;
    for (struct subscription *s=i->subscriptions;p && s;s=s->next) {
        if (s->provider!=p || s->provider_object!=object) continue;
        if (mask&IN_MASK_CREATE) return -EEXIST;
        if (backend && !s->source) {
            int wd=md_inode_watch_native_pin(backend->native,carrier,0);
            if (wd<0) { source_collect(w); return wd; }
            s->source=backend; s->native=wd;
            ++backend->subscriptions;
        }
        s->mask=mask&IN_MASK_ADD ? s->mask|mask : mask;
        md_watch_listener_update(p->listener,s->interest,s->mask&(provider_events|IN_EXCL_UNLINK));
        if (!(s->mask&IN_ALL_EVENTS&~provider_events) && s->source) {
            drop_watch(w,s->source,&s->native);
            --s->source->subscriptions;
            s->source=NULL;
        }
        return s->wd;
    }
    struct subscription *sub;
    error=new_subscription(i,mask,&sub);
    if (error) return error;
    if (!p) {
        p=calloc(1,sizeof(*p));
        if (!p) { error=-ENOMEM; goto fail; }
        error=md_watch_source_subscribe(source,&p->listener);
        if (!error) error=epoll_add(w->epoll,md_watch_listener_descriptor(p->listener),EPOLLIN);
        if (error) { md_watch_source_unsubscribe(p->listener); free(p); goto fail; }
        p->source=source; p->next=w->providers; w->providers=p;
    }
    if (backend) {
        int wd=md_inode_watch_native_pin(backend->native,carrier,0);
        if (wd<0) { error=wd; goto fail; }
        sub->source=backend; sub->native=wd;
    }
    error=md_watch_listener_admit(p->listener,object,mask&(provider_events|IN_EXCL_UNLINK),
        &sub->interest,&sub->provider_after);
    if (error) goto fail;
    sub->provider_events=provider_events;
    sub->provider=p; sub->provider_object=object;
    return link_subscription(i,sub);
fail:
    if (sub->source) retire_native(w,sub->source,sub->native);
    source_collect(w);
    md_user_charge_release(sub->charge,MD_USER_INOTIFY_WATCHES); free(sub); return error;
}
int md_inode_watch_remove(struct md_inode_store *s, int fd, int wd) {
    int r = md_inode_watch_pump(s);
    if (r) return r;
    struct instance *i = find(s, fd);
    if (!i) return -EINVAL;
    struct subscription **link = &i->subscriptions;
    while (*link && (*link)->wd != wd) link = &(*link)->next;
    r=*link ? remove_subscription(s->watches, i, link) : -EINVAL;
    source_collect(s->watches);
    return r;
}
int md_inode_watch_query(struct md_inode_store *s,int fd,const struct stat *observed,
        enum md_watch_query query,int64_t *value) {
    struct instance *i=find_observed(s,fd,observed);
    if (!i) return 0;
    if (query==MD_WATCH_INSTANCE) { *value=1; return 1; }
    /* A real reservation pumps again. Only an empty queue needs a fresh
     * source sample before declining a read without exporting its reader. */
    if (query!=MD_WATCH_READABLE || !md_watch_queue_bytes(i->queue)) {
        int error=pump(s,&i);
        if (error || !i) return error ? error : -EINVAL;
    }
    if (query==MD_WATCH_READABLE) {
        int ready=md_watch_queue_readable(i->queue);
        if (ready<0) return ready;
        *value=ready;
    } else *value=(int64_t)md_watch_queue_bytes(i->queue);
    return 1;
}
ssize_t md_inode_watch_bytes(struct md_inode_store *s, int fd) {
    int64_t bytes=0;
    int found=md_inode_watch_query(s,fd,NULL,MD_WATCH_BYTES,&bytes);
    return found>0 ? bytes : found ? found : -EINVAL;
}
ssize_t md_inode_watch_read(struct md_inode_store *s, int fd, void *data, size_t capacity,
        int (*deliver)(void *, const void *, size_t), void *context) {
    struct instance *i=find(s,fd);
    int r=pump(s,&i);
    if (r) return r;
    return i ? md_watch_queue_read(i->queue, fd, data, capacity, deliver, context) : -EINVAL;
}
ssize_t md_inode_watch_reserve(struct md_inode_store *s, int fd, void *data, size_t capacity) {
    struct instance *i=find(s,fd);
    if (!i) return 0;
    int r=pump(s,&i);
    if (r) return r;
    return i ? md_watch_queue_reserve(i->queue, fd, data, capacity) : -EINVAL;
}
int md_inode_watch_complete(struct md_inode_store *s, int fd, int delivered) {
    struct instance *i = find(s, fd);
    return i ? md_watch_queue_complete(i->queue, delivered) : -EINVAL;
}
