#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_publication.h"
#include "inode_native.h"
#include "inode_leaf.h"
#include "host_open.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum { MEMBERSHIP_BUCKETS=1023 };
struct live_state {
    atomic_uint flags;
    atomic_uint membership[MEMBERSHIP_BUCKETS];
};
struct mdi_publication { struct live_state *state; int inspect; };
/* Keep the exact name even at NAME_MAX. A long component needs one tail
 * marker; both arrive before any observable opens on the same queue. */
#define WATCH_START "publication-v1.begin."
#define WATCH_TAIL "publication-v1.name."
#define WATCH_PIN "publication-v1.pin."
#define WATCH_UNPIN "publication-v1.unpin"
int mdi_publication_pin_marker(const char *name,char object[33],ino_t *inode) {
    if (!strcmp(name,WATCH_UNPIN)) return 2;
    if (strncmp(name,WATCH_PIN,sizeof(WATCH_PIN)-1)) return 0;
    const char *fields=name+sizeof(WATCH_PIN)-1;
    if (strlen(fields)!=48 || !md_hex_id_field(fields)) return 0;
    char *end;
    errno=0;
    unsigned long long value=strtoull(fields+32,&end,16);
    if (errno || *end) return 0;
    memcpy(object,fields,32); object[32]=0;
    *inode=(ino_t)value;
    return 1;
}
static int close_path_pin(struct md_inode_store *s,int fd,const char *object,ino_t inode,int watched) {
    if (!watched || mdi_path_pin_events(s)<0) { close(fd); return 0; }
    char marker[sizeof(WATCH_PIN)+32+16];
    snprintf(marker,sizeof(marker),WATCH_PIN "%.32s%016" PRIx64,object,(uint64_t)inode);
    int r=mdi_watch_marker(s,marker);
    close(fd);
    int end=mdi_watch_marker(s,WATCH_UNPIN);
    return r ? r : end;
}
static int watch_start(struct md_inode_store *s,const char *backing,ino_t inode,const struct mdi_publication_entry *p) {
    char marker[NAME_MAX+1];
    int n=snprintf(marker,sizeof(marker),WATCH_START "%.32s%.32s%016" PRIx64 "%016" PRIx64,
        backing,p->object,(uint64_t)inode,(uint64_t)p->inode);
    if (n<0 || n>=NAME_MAX) return -EIO;
    size_t take=strlen(p->name);
    if (take>(size_t)(NAME_MAX-n)) take=NAME_MAX-n;
    memcpy(marker+n,p->name,take); marker[n+take]=0;
    int r=mdi_watch_marker(s,marker);
    if (!r && p->name[take]) {
        strcpy(marker,WATCH_TAIL);
        strcat(marker,p->name+take);
        r=mdi_watch_marker(s,marker);
    }
    return r;
}
int mdi_publication_marker(struct mdi_publication_watch *watch,const char *name) {
    if (!strncmp(name,WATCH_START,sizeof(WATCH_START)-1)) {
        const char *fields=name+sizeof(WATCH_START)-1;
        if (md_hex_id(fields)) {
            *watch=(struct mdi_publication_watch){0};
            memcpy(watch->parent,fields,33);
            return 1;
        }
        if (strlen(fields)<=96 || !md_hex_id_field(fields) || !md_hex_id_field(fields+32)
                || !md_hex_id_field(fields+64)) return 0;
        memcpy(watch->parent,fields,32); memcpy(watch->object,fields+32,32);
        char number[17]={0};
        memcpy(number,fields+64,16); watch->directory=strtoull(number,NULL,16);
        memcpy(number,fields+80,16); watch->child=strtoull(number,NULL,16);
        strcpy(watch->name,fields+96);
        return 1;
    }
    if (!strncmp(name,WATCH_TAIL,sizeof(WATCH_TAIL)-1)) {
        const char *tail=name+sizeof(WATCH_TAIL)-1;
        if (*watch->name && strlen(watch->name)+strlen(tail)<=NAME_MAX) strcat(watch->name,tail);
    }
    return 0;
}
static int watch_end(struct md_inode_store *s) {
    return mdi_watch_marker(s,"publication-v1.end");
}
_Static_assert(ATOMIC_INT_LOCK_FREE==2 && sizeof(atomic_uint)==4,"shared publication marker");
/* All writers hold the store gate. Only pending work matters on cold admission. */
enum { PENDING=1u, GENERATION=2u };
static void set_pending(struct md_inode_store *s,unsigned pending) {
    atomic_uint *state=&s->publication->state->flags;
    unsigned value=atomic_load_explicit(state,memory_order_relaxed);
    atomic_store_explicit(state,(value&~PENDING)|pending,memory_order_release);
}
int mdi_publication_scan(struct md_inode_store *s,const struct mdi_node *parent,
        int (*visit)(const char *,void *),void *context) {
    if (parent->native) return -EINVAL;
    if (parent->mode<0) return 0;
    int watched=s->write_transaction ? s->recording : mdi_watch_present(s);
    if (watched<0) return watched;
    if (!watched) return mdi_leaf_list(s,parent,visit,context);
    char marker[sizeof(WATCH_START)+32]=WATCH_START;
    memcpy(marker+sizeof(WATCH_START)-1,parent->backing,33);
    set_pending(s,1);
    int r=mdi_watch_marker(s,marker);
    if (!r) r=mdi_leaf_list(s,parent,visit,context);
    int end=watch_end(s);
    if (!end) set_pending(s,0);
    return end ? end : r;
}
static unsigned generation(unsigned state) {
    return state/GENERATION==UINT_MAX/GENERATION ? 0 : state/GENERATION+1;
}
unsigned mdi_directory_generation(const struct md_inode_store *s) {
    return s->publication ? generation(atomic_load_explicit(&s->publication->state->flags,memory_order_acquire)) : 0;
}
/* A split read arms its physical parent's bucket. All projections of that
 * directory see the same changes. A collision costs a fresh scan, never
 * stale names. Readers that die leave at most one unnecessary invalidation. */
unsigned mdi_directory_read_ahead(struct md_inode_store *s,ino_t parent) {
    if (!s->publication) return 0;
    atomic_uint *slot=&s->publication->state->membership[parent%MEMBERSHIP_BUCKETS];
    unsigned value=atomic_load_explicit(slot,memory_order_acquire);
    if (value>=UINT_MAX-1) return 0;
    if (!(value&1u)) atomic_store_explicit(slot,value+1,memory_order_release);
    return value|1u;
}
void mdi_membership_changing(struct md_inode_store *s,ino_t parent) {
    if (!s->publication) return;
    atomic_uint *slot=&s->publication->state->membership[parent%MEMBERSHIP_BUCKETS];
    unsigned value=atomic_load_explicit(slot,memory_order_relaxed);
    if ((value&1u) && value!=UINT_MAX) atomic_store_explicit(slot,value+1,memory_order_release);
}
void mdi_directory_changing(struct md_inode_store *s) {
    /* Announce before the host operation: a dead writer cannot leave a
     * stale route valid. Saturation disables reuse instead of wrapping. */
    if (!s->publication) return;
    atomic_uint *state=&s->publication->state->flags;
    unsigned value=atomic_load_explicit(state,memory_order_relaxed);
    if (generation(value)) atomic_store_explicit(state,value+GENERATION,memory_order_release);
}
#ifndef MD_INODE_TESTING
enum { MD_PUBLICATION_INTENT, MD_PUBLICATION_MOVED, MD_PUBLICATION_CATALOGUED, MD_PUBLICATION_STAGED };
#endif
static void observed(struct md_inode_store *s,int point) {
#ifdef MD_INODE_TESTING
    if (s->observe) s->observe(point,s->context);
#else
    (void)s; (void)point;
#endif
}
/* A NULL parent refers only to the immediately preceding directory in
 * the same intent. All roots retain an FK to an existing catalogue object. */
static int load(struct md_inode_store *s,struct mdi_publication_entry **batch,size_t *count) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT object,parent,name,device,inode,uid,gid,mode,kind,parent_sec,parent_nsec,child_sec,child_nsec "
        ",(SELECT count(*) FROM native_publication) FROM native_publication ORDER BY slot",&q);
    size_t i=0;
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) { r=!i ? -ENOENT : i==*count ? 0 : -EIO; break; }
        else if (next!=SQLITE_ROW) r=mdi_sql_failure(next);
        else {
            if (!i) {
                sqlite3_int64 n=sqlite3_column_int64(q,13);
                if (n<1 || n>NAME_MAX) { r=-EIO; break; }
                *count=(size_t)n;
                *batch=calloc(*count,sizeof(**batch));
                if (!*batch) { r=-ENOMEM; break; }
            }
            if (i>=*count) { r=-EIO; break; }
            struct mdi_publication_entry *p=*batch+i++;
            r=mdi_read_id(q,0,p->object);
            if (!r && sqlite3_column_type(q,1)==SQLITE_NULL) {
                if (i==1 || p[-1].kind!=S_IFDIR) { r=-EIO; break; }
                strcpy(p->parent,p[-1].object);
            } else if (!r) r=mdi_read_id(q,1,p->parent);
            if (!r) r=mdi_read_name(q,2,p->name);
            if ((dev_t)sqlite3_column_int64(q,3)!=s->volume) r=-ESTALE;
            p->device=s->lifetime->device; p->inode=(ino_t)sqlite3_column_int64(q,4);
            sqlite3_int64 uid=sqlite3_column_int64(q,5),gid=sqlite3_column_int64(q,6),mode=sqlite3_column_int64(q,7);
            if (uid<0 || uid>=UINT32_MAX || gid<0 || gid>=UINT32_MAX || mode<0 || mode>07777) r=-EIO;
            p->uid=(uint32_t)uid; p->gid=(uint32_t)gid; p->mode=(mode_t)mode;
            p->kind=sqlite3_column_int(q,8);
            if (!mdi_native_kind(p->kind)) r=-EIO;
            p->parent_mtime=(struct timespec){sqlite3_column_int64(q,9),sqlite3_column_int64(q,10)};
            if (p->parent_mtime.tv_nsec<0 || p->parent_mtime.tv_nsec>=1000000000) r=-EIO;
            p->child_mtime=(struct timespec){sqlite3_column_int64(q,11),sqlite3_column_int64(q,12)};
            if (p->child_mtime.tv_nsec<0 || p->child_mtime.tv_nsec>=1000000000) r=-EIO;
        }
    }
    sqlite3_finalize(q); return r;
}
static int bind_intent(struct md_inode_store *s,sqlite3_stmt *q,const struct mdi_publication_entry *p,int nested) {
    int r=mdi_bind_id(q,1,p->object);
    if (!r) r=nested ? mdi_sql_error(sqlite3_bind_null(q,2)) : mdi_bind_id(q,2,p->parent);
    if (!r) r=mdi_bind_name(q,3,p->name);
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,4,(sqlite3_int64)s->volume));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,5,(sqlite3_int64)p->inode));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,6,p->uid));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,7,p->gid));
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,8,(int)p->mode));
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,9,(int)p->kind));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,10,p->parent_mtime.tv_sec));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,11,p->parent_mtime.tv_nsec));
    if (!r && p->kind==S_IFDIR) r=mdi_sql_error(sqlite3_bind_int64(q,12,p->child_mtime.tv_sec));
    if (!r && p->kind==S_IFDIR) r=mdi_sql_error(sqlite3_bind_int64(q,13,p->child_mtime.tv_nsec));
    return r;
}
static int commit(struct md_inode_store *s,int r) {
    if (!r) r=mdi_sql(s,"COMMIT");
    if (r) mdi_sql(s,"ROLLBACK");
    return r;
}
/* The intent always describes a complete catalogue entry. For the inverse
 * move, detach that entry in the same commit: ordinary recovery can rebuild
 * it from either location, with no second journal or recovery protocol. */
static int record(struct md_inode_store *s,const struct mdi_publication_entry *p,size_t count,int withdraw) {
    set_pending(s,1);
    int r=mdi_sql(s,"BEGIN IMMEDIATE");
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_prepare(s,"INSERT INTO native_publication VALUES(NULL,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",&q);
    for (size_t i=0;!r && i<count;++i) {
        r=bind_intent(s,q,p+i,i && !strcmp(p[i].parent,p[i-1].object));
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        if (i+1<count) r=mdi_query_release(q,r);
    }
    sqlite3_finalize(q);
    if (!r && withdraw) r=mdi_sql(s,
        "DELETE FROM names WHERE object IN (SELECT object FROM native_publication);"
        "DELETE FROM file_paths WHERE object IN (SELECT object FROM native_publication);"
        "DELETE FROM backings WHERE object IN (SELECT object FROM native_publication);"
        "DELETE FROM objects WHERE object IN (SELECT object FROM native_publication)");
    r=commit(s,r);
    if (!r) observed(s,MD_PUBLICATION_INTENT);
    return r;
}
static int complete(struct md_inode_store *s,int r) {
    if (!r) r=mdi_sql(s,"DELETE FROM native_publication");
    if (!r) observed(s,MD_PUBLICATION_STAGED);
    r=commit(s,r);
    if (!r) observed(s,MD_PUBLICATION_CATALOGUED);
    return r;
}
static int parent_directory(struct md_inode_store *s,const struct mdi_publication_entry *p,struct mdi_node *parent,
        struct timespec *mtime,int marker) {
    int r=mdi_node(s,p->parent,parent);
    if (!r && (parent->kind!=S_IFDIR || parent->source || !parent->attached)) r=-ESTALE;
    if (!r && marker) r=watch_start(s,parent->backing,parent->inode,p);
    struct stat st;
    if (r) return r;
    int fd=openat(s->objects,parent->backing,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -errno;
    r=mdi_backing_fstat(parent,fd,&st);
    if (!r) *mtime=st.st_mtim;
    if (r) close(fd);
    return r ? r : fd;
}
static int matches(const struct stat *st,const struct mdi_publication_entry *p) {
    return (st->st_mode&S_IFMT)==p->kind && st->st_dev==p->device && st->st_ino==p->inode &&
        (p->kind==S_IFDIR ? st->st_nlink>=2 : st->st_nlink==1);
}
static int named(int directory,const char *name,struct stat *st) {
    if (!fstatat(directory,name,st,AT_SYMLINK_NOFOLLOW)) return 1;
    return errno==ENOENT ? 0 : -errno;
}
/* Moving a directory can update its own mtime when ".." is rewritten.
 * Never reset file times: a retained writer may have changed them. */
static int sync_child(struct md_inode_store *s,const struct mdi_publication_entry *p,int dir,const char *name) {
    int fd=openat(dir,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -errno;
    struct stat st;
    int r=fstat(fd,&st) ? -errno : !matches(&st,p) ? -ESTALE : 0;
    if (!r) r=st.st_mtim.tv_sec!=p->child_mtime.tv_sec || st.st_mtim.tv_nsec!=p->child_mtime.tv_nsec
        ? mdi_sync_mtime(s,fd,p->child_mtime) : mdi_sync(s,fd);
    close(fd);
    return r;
}
static int sync_parent(struct md_inode_store *s,const struct mdi_publication_entry *p,int directory,
        int moved,struct timespec mtime) {
    /* Recovery may find the move already done but the timestamp not restored.
     * The move never changes atime; do not overwrite a concurrent read. */
    if (moved || mtime.tv_sec!=p->parent_mtime.tv_sec || mtime.tv_nsec!=p->parent_mtime.tv_nsec)
        return mdi_sync_mtime(s,directory,p->parent_mtime);
    return mdi_sync(s,directory);
}
/* Every group retains exactly one verified parent. Its entry times and the
 * backing root need a single durability barrier, not one per sibling. */
static int publish_entry(struct md_inode_store *s,const struct mdi_publication_entry *p,
        const struct mdi_node *parent,int directory,int continued,int watched,int *moved) {
    /* An interrupted move may already be at its destination. Otherwise
     * NOREPLACE makes an extra target lookup both redundant and weaker. */
    struct stat st;
    int source=named(directory,p->name,&st);
    int present=source ? source : named(s->objects,p->object,&st);
    if (present<0) return present;
    if (!present || !matches(&st,p)) return -ESTALE;
    int r=0;
    if (source) {
        if (p->kind==S_IFDIR) mdi_directory_changing(s);
        r=(int)md_host_rename(directory,p->name,s->objects,p->object,RENAME_NOREPLACE);
        if (r) return r==-EEXIST ? -ESTALE : r;
        *moved=1;
    }
    observed(s,MD_PUBLICATION_MOVED);
    /* Check the new name before commit. Continued directories are verified
     * as the next parent; regular files are verified at attribute import. */
    if (p->kind==S_IFDIR && !continued) r=sync_child(s,p,s->objects,p->object);
    if (p->kind==S_IFLNK) {
        if (fstatat(s->objects,p->object,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
        if (!matches(&st,p)) return -ESTALE;
    }
    if (r) return r;
    struct mdi_node node;
    /* A different view of the same store can recover the original intent. */
    r=mdi_register_object(s,p->object,p->kind,p->mode,p->uid,p->gid,&st,parent->id,parent->scope,&node);
    if (!r && p->kind==S_IFREG) {
        int fd=mdi_backing_open(s,&node,O_PATH);
        r=fd<0 ? fd : mdi_leaf_import_attributes(s,&node,fd);
        if (fd>=0) {
            int closed=close_path_pin(s,fd,p->object,p->inode,watched);
            if (!r) r=closed;
        }
    }
    if (!r) r=mdi_add_name(s,p->parent,p->name,p->object);
    if (!r && p->kind==S_IFREG) r=mdi_overlay_publish_leaf(s,parent,&node,p->name);
    return r;
}
static int publish(struct md_inode_store *s,const struct mdi_publication_entry *batch,size_t count,
        int watched,int recovering) {
    int r=mdi_sql(s,"BEGIN IMMEDIATE");
    for (size_t i=0;!r && i<count;) {
        const struct mdi_publication_entry *first=batch+i;
        struct mdi_node parent;
        struct timespec mtime;
        int marker=watched && (recovering || count>1);
        int directory=parent_directory(s,first,&parent,&mtime,marker);
        if (directory<0) { r=directory; break; }
        int moved=0;
        do {
            const struct mdi_publication_entry *p=batch+i++;
            if (marker && p!=first) r=watch_start(s,parent.backing,parent.inode,p);
            if (!r) r=publish_entry(s,p,&parent,directory,i<count && !strcmp(batch[i].parent,p->object),watched,&moved);
        } while (!r && i<count && !strcmp(first->parent,batch[i].parent));
        if (!r) r=sync_parent(s,first,directory,moved,mtime);
        close(directory);
    }
    if (!r) r=mdi_sync(s,s->objects);
    r=complete(s,r);
    if (!r && watched) r=watch_end(s);
    return r;
}
static int by_parent(const void *a,const void *b) {
    const struct mdi_publication_entry *left=a,*right=b;
    return strcmp(left->parent,right->parent);
}
/* Capture all names before the first move. Each parent needs only one FD
 * at a time and one timestamp restoration and barrier per batch. */
static int batch_directories(struct md_inode_store *s,struct mdi_publication_entry *batch,size_t count,int move) {
    int r=0;
    for (size_t i=0;!r && i<count;) {
        struct mdi_publication_entry *first=batch+i;
        struct mdi_node owner;
        struct timespec mtime;
        int directory=parent_directory(s,first,&owner,&mtime,0);
        if (directory<0) return directory;
        do {
            struct mdi_publication_entry *p=batch+i++;
            if (!move) {
                struct stat st;
                r=named(directory,p->name,&st);
                if (r>0) r=-EEXIST;
                p->parent_mtime=mtime;
            } else {
                struct stat st;
                if (fstatat(s->objects,p->object,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
                else if (!matches(&st,p)) r=-ESTALE;
                if (!r && p->kind==S_IFDIR) mdi_directory_changing(s);
                if (!r) r=(int)md_host_rename(s->objects,p->object,directory,p->name,RENAME_NOREPLACE);
                if (!r && p->kind==S_IFDIR) r=sync_child(s,p,directory,p->name);
            }
        } while (!r && i<count && !strcmp(batch[i].parent,first->parent));
        if (!r && move) r=sync_parent(s,first,directory,1,mtime);
        close(directory);
    }
    return r;
}
int mdi_publication_compact(struct md_inode_store *s,struct mdi_publication_entry *batch,size_t count) {
    if (!s->exclusive || !s->locked || !sqlite3_get_autocommit(s->db)) return -EDEADLK;
    qsort(batch,count,sizeof(*batch),by_parent);
    int r=batch_directories(s,batch,count,0);
    if (!r) r=record(s,batch,count,1);
    if (!r) r=batch_directories(s,batch,count,1);
    if (!r) r=mdi_sync(s,s->objects);
    if (r) return r;
    observed(s,MD_PUBLICATION_MOVED);
    r=complete(s,mdi_sql(s,"BEGIN IMMEDIATE"));
    if (!r) set_pending(s,0);
    return r;
}
int mdi_publication_pending(const struct md_inode_store *s) {
    return s->publication && (atomic_load_explicit(&s->publication->state->flags,memory_order_acquire)&PENDING);
}
int mdi_publication_recover(struct md_inode_store *s) {
    if (!s->locked || !sqlite3_get_autocommit(s->db) || !s->publication) return -EDEADLK;
    struct mdi_publication_entry *batch=NULL;
    size_t count=0;
    int r=load(s,&batch,&count);
    if (r==-ENOENT) {
        if (!s->publication->inspect && mdi_publication_pending(s)) {
            r=watch_end(s);
            if (r) return r;
            set_pending(s,0);
        }
        return 0;
    }
    if (r || s->publication->inspect) { free(batch); return r ? r : -EBUSY; }
    if (s->readonly) { free(batch); return -EIO; }
    set_pending(s,1);
    if (!s->lifetime->temporary) r=mdi_sql(s,"PRAGMA synchronous=FULL");
    if (!r) r=publish(s,batch,count,1,1);
    free(batch);
    if (!r) set_pending(s,0);
    int restore=mdi_sql(s,s->lifetime->temporary ? "PRAGMA synchronous=OFF" : "PRAGMA synchronous=NORMAL");
    return r ? r : restore;
}
int mdi_publication_open(struct md_inode_store *s,int prepare,int exclusive) {
    if (!s->locked || s->publication) return -EINVAL;
    int fd=openat(s->lifetime->root,"publication-v1.state",
        O_RDWR|O_CLOEXEC|O_NOFOLLOW|(prepare && exclusive ? O_CREAT : 0),0600);
    if (fd<0) return -errno;
    struct stat st;
    int r=fstat(fd,&st) ? -errno : 0;
    if (!r && (!S_ISREG(st.st_mode) || st.st_nlink!=1 || (st.st_mode&0777)!=0600)) r=-ESTALE;
    /* A committed schema upgrade can be interrupted before this live hint
     * is prepared. Keep the pending word, extend only without other users,
     * and recover from the journal even when that word is clear. */
    if (!r && st.st_size!=sizeof(struct live_state)) {
        if (st.st_size && st.st_size!=sizeof(atomic_uint)) r=-EIO;
        else if (!prepare || !exclusive) r=-EBUSY;
        else if (ftruncate(fd,sizeof(struct live_state))) r=-errno;
    }
    struct mdi_publication *p=r ? NULL : calloc(1,sizeof(*p));
    if (!r && !p) r=-ENOMEM;
    if (!r) {
        p->state=mmap(NULL,sizeof(*p->state),PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
        if (p->state==MAP_FAILED) r=-errno;
        p->inspect=!prepare;
    }
    close(fd);
    if (r) { free(p); return r; }
    s->publication=p;
    /* The mapping is a live-process hint, not a durable journal. Cold admission
     * always reads the authoritative intent, even after a power cycle. */
    return mdi_publication_recover(s);
}
void mdi_publication_close(struct md_inode_store *s) {
    if (!s->publication) return;
    munmap(s->publication->state,sizeof(*s->publication->state));
    free(s->publication); s->publication=NULL;
}
/* One preflight for a path from an anchor or a closed list of siblings.
 * Catch conflicts before the durable decision. Only a chain needs the
 * previous body as its next parent. */
static int prepare(struct md_inode_store *s,const struct mdi_node *parent,
        struct mdi_publication_entry *batch,size_t count,int chain,int watched) {
    int directory=-1,r=0;
    const struct mdi_publication_entry *pin=NULL;
    for (size_t i=0;!r && i<count;++i) {
        struct mdi_publication_entry *p=batch+i;
        int nested=chain && i,continued=chain && i+1<count;
        struct mdi_node ignored;
        struct stat st;
        strcpy(p->parent,nested ? p[-1].object : parent->id);
        if (!nested) {
            r=mdi_catalogue_lookup(s,parent->id,p->name,&ignored);
            if (r!=-ENOENT) { if (!r) r=-EEXIST; break; }
            r=0;
        }
        /* For siblings, obtain the type without opening an unknown object.
         * A watch marker needs the inode before even the first private open. */
        if (!chain || (watched && continued)) {
            char path[NAME_MAX+34];
            if (!i) r=mdi_native_child(path,sizeof(path),parent->backing,p->name);
            if (!r && fstatat(i ? directory : s->objects,i ? p->name : path,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
            if (r) break;
            p->inode=st.st_ino;
            if (!chain) {
                p->kind=st.st_mode&S_IFMT;
                if (!mdi_native_kind(p->kind)) { r=-EIO; break; }
            }
        }
        p->device=s->lifetime->device;
        if (watched) {
            r=mdi_leaf_id(s->volume,p->inode,parent->scope,p->object);
            if (!r) r=watch_start(s,nested ? p[-1].object : parent->backing,nested ? p[-1].inode : parent->inode,p);
            if (r) break;
        }
        if (!i) {
            directory=parent_directory(s,p,&ignored,&p->parent_mtime,0);
            if (directory<0) return directory;
        } else p->parent_mtime=nested ? p[-1].child_mtime : batch->parent_mtime;
        int flags=(p->kind==S_IFLNK ? O_PATH : O_RDONLY)|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
        int fd=openat(directory,p->name,flags|(p->kind==S_IFDIR ? O_DIRECTORY : 0));
        if (fd<0) { r=-errno; break; }
        if (fstat(fd,&st)) r=-errno;
        if (!r && !watched) {
            if (continued) p->inode=st.st_ino;
            r=mdi_leaf_id(s->volume,p->inode,parent->scope,p->object);
        }
        if (!r && !matches(&st,p)) r=-ESTALE;
        if (!r && p->kind==S_IFREG) r=mdi_native_project(s->file_owner,fd,&st,NULL);
        else if (!r) mdi_owner_project(s->tree_owner,&st);
        if (!r) {
            p->uid=st.st_uid; p->gid=st.st_gid; p->mode=st.st_mode&07777; p->child_mtime=st.st_mtim;
            r=mdi_node(s,p->object,&ignored);
            if (r==-ENOENT) {
                r=named(s->objects,p->object,&st);
                if (r>0) r=-EEXIST;
            } else if (!r) r=-EEXIST;
        }
        if (!r && p->kind!=S_IFLNK) r=mdi_sync(s,fd);
        if (!r && !i) r=mdi_sync(s,directory);
        if (continued) {
            int closed=pin ? close_path_pin(s,directory,pin->object,pin->inode,watched)
                : (close(directory),0);
            if (!r) r=closed;
            pin=NULL;
            directory=fd;
            if (!r && watched) {
                directory=openat(fd,".",O_PATH|O_CLOEXEC|O_DIRECTORY);
                if (directory<0) r=-errno;
                else pin=p;
                close(fd);
            }
        } else close(fd);
    }
    if (directory>=0) {
        int closed=pin ? close_path_pin(s,directory,pin->object,pin->inode,watched)
            : (close(directory),0);
        if (!r) r=closed;
    }
    return r;
}
static int promote(struct md_inode_store *s,const struct mdi_node *parent,
        struct mdi_publication_entry *batch,size_t count,int chain) {
    if (!s->publication || !s->locked || s->directory_sync_batch
            || s->read_depth>1 || sqlite3_total_changes64(s->db)!=s->operation_changes) return -EDEADLK;
    /* A read-only guest mount may still need publication for exec. */
    if (s->readonly || s->publication->inspect) return -EROFS;
    if (!parent || parent->kind!=S_IFDIR || parent->source || parent->native
            || !parent->attached || strcmp(parent->scope,s->lifetime->scope)) return -EINVAL;
    int watched=s->write_transaction ? s->recording : mdi_watch_present(s);
    if (watched<0) return watched;
    /* A killed reader must not leave the watch stream inside a hidden
     * operation, even if it dies before the intent reaches SQLite. */
    if (watched) set_pending(s,1);
    int r=prepare(s,parent,batch,count,chain,watched);
    if (r) {
        if (watched && !watch_end(s)) set_pending(s,0);
        return r;
    }
    int write=s->write_transaction;
    if (!sqlite3_get_autocommit(s->db)) r=mdi_sql(s,"ROLLBACK");
    if (!r && !s->lifetime->temporary) r=mdi_sql(s,"PRAGMA synchronous=FULL");
    if (!r) r=record(s,batch,count,0);
    if (!r) r=publish(s,batch,count,watched,0);
    if (!r) set_pending(s,0);
    int restore=mdi_sql(s,s->lifetime->temporary ? "PRAGMA synchronous=OFF" : "PRAGMA synchronous=NORMAL");
    if (!r) r=restore;
    restore=write ? mdi_sql(s,"BEGIN IMMEDIATE") : 0;
    if (!r) r=restore;
    s->operation_changes=sqlite3_total_changes64(s->db);
    return r;
}
int mdi_publication_children(struct md_inode_store *s,const struct mdi_node *parent,
        struct mdi_publication_entry *batch,size_t count) {
    if (!count || count>MDI_PUBLICATION_BATCH) return -EINVAL;
    return promote(s,parent,batch,count,0);
}
int mdi_publication_promote(struct md_inode_store *s,const struct mdi_node *parent,
        const char *path,const struct stat *expected,struct mdi_node *out) {
    if (!expected || !out || !mdi_native_kind(expected->st_mode&S_IFMT)) return -EINVAL;
    if (expected->st_dev!=s->lifetime->device) return -EXDEV;
    if (!path) return -EFAULT;
    if (strnlen(path,NAME_MAX+1)>NAME_MAX) return -ENAMETOOLONG;
    size_t count=1;
    for (const char *p=path;*p;++p) count+=*p=='/';
    struct mdi_publication_entry single;
    struct mdi_publication_entry *batch=count==1 ? &single : malloc(count*sizeof(*batch));
    if (!batch) return -ENOMEM;
    int r=0;
    for (size_t i=0;!r && i<count;++i) {
        size_t n=strcspn(path,"/");
        struct mdi_publication_entry *p=batch+i;
        memcpy(p->name,path,n); p->name[n]=0;
        r=mdi_name_valid(p->name);
        p->kind=i+1<count ? S_IFDIR : expected->st_mode&S_IFMT;
        if (i+1<count) path+=n+1;
    }
    struct mdi_publication_entry *last=batch+count-1;
    last->inode=expected->st_ino;
    if (!r) r=promote(s,parent,batch,count,1);
    if (!r) r=mdi_node(s,last->object,out);
    if (batch!=&single) free(batch);
    return r;
}
