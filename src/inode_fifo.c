#define _GNU_SOURCE
#include "host_open.h"
#include "inode_internal.h"
#include "inode_fifo.h"
#include "private_tree.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

struct fifo_pin { char channel[33]; int fd,published; struct fifo_pin *next; };
struct fifo_source { int source; struct md_inode_store *store; struct mdi_fifo_owner *custody; struct fifo_source *next; };
struct mdi_fifo_owner { atomic_uint refs; char id[33]; int lease, detached; struct md_inode_lifetime *lifetime;
    struct fifo_pin *pins; struct fifo_source *sources; };

static int owner(struct md_inode_store *s) {
    if (s->fifos) return 0;
    struct mdi_fifo_owner *o = calloc(1, sizeof(*o));
    if (!o) return -ENOMEM;
    atomic_init(&o->refs,1);
    o->lease = -1;
    int r = mdi_random_id(o->id);
    char name[48]; snprintf(name, sizeof(name), "fifo-%s", o->id);
    if (!r && (o->lease = openat(s->lifetime->root, name, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600)) < 0)
        r = -errno;
    if (!r && flock(o->lease, LOCK_EX | LOCK_NB)) r = -errno;
    if (r) { if (o->lease >= 0) md_discard_open_file(s->lifetime->root,name,o->lease); free(o); }
    /* Attached custody borrows its owning store. Retaining it here would make
     * an idle storage cache keep its own mounted view alive indefinitely. */
    else { o->lifetime=s->lifetime; s->fifos = o; }
    return r;
}
/* A live kernel lock, not a PID alone, authorizes a persisted pin route. */
static int live(struct md_inode_store *s, const char *id) {
    if (s->fifos && !strcmp(id, s->fifos->id)) return 1;
    char name[48]; snprintf(name, sizeof(name), "fifo-%s", id);
    int fd = openat(s->lifetime->root, name, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -errno;
    int r = flock(fd, LOCK_EX | LOCK_NB) ? (errno == EWOULDBLOCK ? 1 : -errno) : 0;
    close(fd); return r;
}
int mdi_fifo_descriptor(struct md_inode_store *s, const struct stat *st, struct mdi_node *node) {
    sqlite3_stmt *q = NULL;
    int r=mdi_query_acquire(s,MDI_FIFO_DESCRIPTOR,&q);
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 1, (sqlite3_int64)st->st_dev));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 2, (sqlite3_int64)st->st_ino));
    if (!r) r=mdi_bind_id(q,3,s->lifetime->scope);
    while (!r) {
        int rc = mdi_step(s, q);
        if (rc != SQLITE_ROW) { r = rc == SQLITE_DONE ? -EXDEV : mdi_sql_failure(rc); break; }
        char id[33];
        r=mdi_read_id(q,1,id);
        if (r) break;
        int active=live(s,id);
        if (active < 0) { r = active; break; }
        if (active) { r=mdi_column_node(s,q,0,node); break; }
    }
    return mdi_query_release(q,r);
}
int md_inode_fifo_channel(struct md_inode_store *s,const struct stat *st,char channel[33]) {
    memset(channel,0,33);
    if (!S_ISFIFO(st->st_mode)) return 0;
    int r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node node;
    r=mdi_fifo_descriptor(s,st,&node);
    if (!r) r=mdi_channel(s,&node,channel,NULL);
    if (r==-EXDEV) r=0;
    return mdi_finish(s,r);
}
struct stale_pin { char owner[33]; struct stale_pin *next; };
static int publish_pin(struct md_inode_store *s,const char *channel,int seed,struct fifo_pin **slot) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT owner,pid,descriptor,device,inode FROM fifo_pins WHERE channel=?1",&q);
    if (!r) r=mdi_bind_id(q,1,channel);
    int pin=-1;
    struct stat identity;
    if (!r && seed>=0) {
        pin=fcntl(seed,F_DUPFD_CLOEXEC,0);
        if (pin<0) r=-errno;
        else if (fstat(pin,&identity)) r=-errno;
        else if (!S_ISFIFO(identity.st_mode)) r=-ESTALE;
    }
    struct stale_pin *stale=NULL;
    while (!r) {
        int rc=mdi_step(s,q);
        if (rc==SQLITE_DONE) break;
        if (rc!=SQLITE_ROW) { r=mdi_sql_failure(rc); break; }
        char id[33];
        r=mdi_read_id(q,0,id);
        if (r) break;
        int active=live(s,id);
        if (active<0) { r=active; break; }
        if (!active) {
            struct stale_pin *p=calloc(1,sizeof(*p));
            if (!p) { r=-ENOMEM; break; }
            memcpy(p->owner,id,33); p->next=stale; stale=p;
            continue;
        }
        if (pin<0) {
            char path[64];
            sqlite3_int64 pid=sqlite3_column_int64(q,1),fd=sqlite3_column_int64(q,2);
            if (pid<=0 || pid>INT_MAX || fd<0 || fd>INT_MAX) { r=-ESTALE; break; }
            md_descriptor_path(path,(unsigned)pid,(unsigned)fd);
            pin=open(path,O_PATH|O_CLOEXEC);
            if (pin<0) { if (errno==ENOENT) continue; r=-errno; break; }
            if (fstat(pin,&identity)) { r=-errno; break; }
        }
        if (!S_ISFIFO(identity.st_mode) || identity.st_dev!=(dev_t)sqlite3_column_int64(q,3)
                || identity.st_ino!=(ino_t)sqlite3_column_int64(q,4)) r=-ESTALE;
    }
    sqlite3_finalize(q); q=NULL;
    if (!r && stale) r=mdi_prepare(s,"DELETE FROM fifo_pins WHERE channel=?1 AND owner=?2",&q);
    while (stale) {
        struct stale_pin *p=stale; stale=p->next;
        if (!r) r=mdi_bind_id(q,1,channel);
        if (!r) r=mdi_bind_id(q,2,p->owner);
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        r=mdi_query_release(q,r);
        free(p);
    }
    sqlite3_finalize(q); q=NULL;
    if (!r && pin<0) {
        int ends[2];
        if (pipe2(ends,O_CLOEXEC)) r=-errno;
        else {
            char path[64]; md_descriptor_path(path,0,ends[0]);
            pin=open(path,O_PATH|O_CLOEXEC);
            if (pin<0 || fstat(pin,&identity)) r=-errno;
            close(ends[0]); close(ends[1]);
        }
    }
    struct fifo_pin *p=r ? NULL : calloc(1,sizeof(*p));
    if (!r && !p) r=-ENOMEM;
    if (!r) r=mdi_prepare(s,"INSERT INTO fifo_pins VALUES(?1,?2,?3,?4,?5,?6)",&q);
    if (!r) r=mdi_bind_id(q,1,channel);
    if (!r) r=mdi_bind_id(q,2,s->fifos->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,3,getpid()));
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,4,pin));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,5,(sqlite3_int64)identity.st_dev));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,6,(sqlite3_int64)identity.st_ino));
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    sqlite3_finalize(q);
    if (r) { if (pin>=0) close(pin); free(p); return r; }
    memcpy(p->channel,channel,sizeof(p->channel));
    p->fd=pin;
    *slot=p;
    return 0;
}
/* An unsuccessful COMMIT can leave a route visible. Keep its path-only pin
 * alive, but resolve the outcome under the gate before reusing that pin. */
static int reconcile_pin(struct md_inode_store *s,struct fifo_pin **slot) {
    struct fifo_pin *p=*slot;
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT descriptor FROM fifo_pins WHERE channel=?1 AND owner=?2",&q);
    if (!r) r=mdi_bind_id(q,1,p->channel);
    if (!r) r=mdi_bind_id(q,2,s->fifos->id);
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) {
            *slot=p->next;
            close(p->fd); free(p);
        } else if (next!=SQLITE_ROW) r=mdi_sql_failure(next);
        else if (sqlite3_column_int(q,0)!=p->fd) r=-ESTALE;
        else p->published=1;
    }
    sqlite3_finalize(q);
    return r;
}
static int retain_pin(struct md_inode_store *s,const char *channel,int seed) {
    struct fifo_pin **slot=&s->fifos->pins;
    while (*slot && strcmp((*slot)->channel,channel)) slot=&(*slot)->next;
    if (!*slot || !(*slot)->published) {
        int r=mdi_runtime_begin(s);
        if (r) return r;
        if (*slot) r=reconcile_pin(s,slot);
        struct fifo_pin *created=NULL;
        if (!r && (!*slot || strcmp((*slot)->channel,channel))) r=publish_pin(s,channel,seed,&created);
        int committed;
        r=mdi_commit_owned(s,r,&committed);
        if (created) {
            created->published=committed;
            created->next=*slot;
            *slot=created;
        }
        if (r) return r;
        if (created) return created->fd;
    }
    if (seed>=0) {
        struct stat expected,actual;
        if (fstat(seed,&expected) || fstat((*slot)->fd,&actual)) return -errno;
        if (actual.st_dev!=expected.st_dev || actual.st_ino!=expected.st_ino) return -ESTALE;
    }
    return (*slot)->fd;
}
static int source_store(struct md_inode_store *s,int source,struct md_inode_store **out) {
    if (!source) { *out=s; return 0; }
    for (struct fifo_source *p=s->fifos->sources;p;p=p->next)
        if (p->source==source) { *out=p->store; return 0; }
    int root=openat(s->lifetime->source_leases[source],".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (root<0) return -errno;
    struct stat st;
    int r=fstat(root,&st) ? -errno : 0;
    if (!r && flock(root,LOCK_SH|LOCK_NB)) r=errno==EWOULDBLOCK ? -EBUSY : -errno;
    struct md_inode_lifetime *life=r ? NULL : mdi_lifetime_new(root,&st);
    if (!r && !life) r=-ENOMEM;
    struct fifo_source *p=r ? NULL : calloc(1,sizeof(*p));
    if (!r && !p) r=-ENOMEM;
    if (!r) r=md_inode_store_reconnect(life,&p->store);
    if (life) md_inode_lifetime_release(life); else close(root);
    if (r) { free(p); return r; }
    p->source=source; p->next=s->fifos->sources; s->fifos->sources=p;
    *out=p->store; return 0;
}
static int retain_channel(struct md_inode_store *s,const char *channel,int source,int seed,
        int *control_root) {
    struct md_inode_store *canonical=NULL;
    int r=source ? md_inode_operation_window_pause(s) : 0;
    if (!r) r=owner(s);
    if (!r) r=source_store(s,source,&canonical);
    if (r) return r;
    /* Never nest store transactions. The canonical owner publishes before
     * the projection can make the same stream reachable through its lease. */
    if (canonical!=s) {
        r=owner(canonical);
        if (r) return r;
        seed=retain_pin(canonical,channel,seed);
        if (seed<0) return seed;
    }
    if (control_root) *control_root=canonical->lifetime->root;
    return retain_pin(s,channel,seed);
}
int mdi_fifo_finish(struct md_inode_store *s,const struct mdi_node *node,int flags,uint64_t dentry,
        struct md_open_completion *completion) {
    char channel[33]; int source=0;
    struct stat st;
    int r=mdi_backing_stat(s,node,&st);
    if (!r) r=mdi_channel(s,node,channel,&source);
    if (!r && (flags&O_DSYNC)) s->sync_requested=1;
    r=mdi_finish(s,r);
    if (r) return r;
    int root=-1;
    int pin=retain_channel(s,channel,source,-1,&root);
    if (pin<0) return pin;
    char state[48]; snprintf(state,sizeof(state),"fifo-state-%s",channel);
    /* Rendezvous bookkeeping is outside watched backing objects. */
    int control=openat(root,state,O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if (control<0) return -errno;
    if (fstat(control,&st)) r=-errno;
    if (!r && !st.st_size && ftruncate(control,8)) r=-errno;
    if (!r && st.st_size && st.st_size!=8) r=-EIO;
    int out=-1;
    if (!r && (out=fcntl(pin,F_DUPFD_CLOEXEC,0))<0) r=-errno;
    if (r) { close(control); return r; }
    *completion=(struct md_open_completion){.kind=MD_OPEN_PIPE,.control=control,.dentry=dentry};
    return out;
}
static struct mdi_fifo_owner *detach(struct md_inode_store *s) {
    struct mdi_fifo_owner *o=s->fifos;
    s->fifos=NULL;
    if (o) { md_inode_lifetime_retain(o->lifetime); o->detached=1; }
    if (o) for (struct fifo_source *p=o->sources;p;p=p->next) {
        p->custody=detach(p->store); md_inode_store_close(p->store); p->store=NULL;
    }
    return o;
}
struct mdi_fifo_owner *md_inode_fifo_retain(struct md_inode_store *s) {
    struct mdi_fifo_owner *o=s ? s->fifos : NULL;
    if (o) atomic_fetch_add_explicit(&o->refs,1,memory_order_relaxed);
    return o;
}
int md_inode_fifo_adopt(struct md_inode_lifetime *life,const char channel[33],int fd,
        struct mdi_fifo_owner **out) {
    if (!life || !out || *out || !md_hex_id(channel)) return -EINVAL;
    struct md_inode_store *s=NULL;
    int r=md_inode_store_reconnect(life,&s),source=0;
    if (!r) {
        r=mdi_begin(s,0);
        if (!r) {
            struct mdi_node node;
            r=mdi_channel_node(s,channel,&node,&source);
            if (r==-ENOENT) r=-ESTALE;
            if (!r && node.kind!=S_IFIFO) r=-EPROTO;
            r=mdi_finish(s,r);
        }
    }
    if (!r) {
        int pin=retain_channel(s,channel,source,fd,NULL);
        if (pin<0) r=pin;
    }
    if (!r) *out=detach(s);
    md_inode_store_close(s); return r;
}
void md_inode_fifo_release(struct mdi_fifo_owner *o) {
    if (!o || atomic_fetch_sub_explicit(&o->refs,1,memory_order_acq_rel)!=1) return;
    while (o->pins) { struct fifo_pin *p=o->pins; o->pins=p->next; close(p->fd); free(p); }
    while (o->sources) {
        struct fifo_source *p=o->sources; o->sources=p->next;
        md_inode_store_close(p->store); md_inode_fifo_release(p->custody); free(p);
    }
    char name[48]; snprintf(name,sizeof(name),"fifo-%s",o->id);
    md_discard_open_file(o->lifetime->root,name,o->lease);
    if (o->detached) md_inode_lifetime_release(o->lifetime);
    free(o);
}
void mdi_fifo_close(struct md_inode_store *s) {
    struct mdi_fifo_owner *o = s->fifos;
    if (!o) return;
    /* Live descriptor origins retain channel custody, not this evictable
     * SQLite connection. Keep their leased routes until the final release. */
    if (atomic_load_explicit(&o->refs,memory_order_acquire)>1) {
        md_inode_fifo_release(detach(s)); return;
    }
    if (!mdi_runtime_begin(s)) {
        sqlite3_stmt *q = NULL;
        int r = mdi_prepare(s, "DELETE FROM fifo_pins WHERE owner=?1", &q);
        if (!r) r = mdi_bind_id(q, 1, o->id);
        if (!r) r = mdi_sql_error(mdi_step(s, q));
        sqlite3_finalize(q); mdi_commit(s, r);
    }
    md_inode_fifo_release(o); s->fifos = NULL;
}
