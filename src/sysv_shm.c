#define _GNU_SOURCE
#include "sysv_shm.h"
#include "ipc_database.h"
#include "ipc_permissions.h"
#include "ipc_pid.h"
#include "private_tree.h"
#include "shm_residency.h"
#include "fs_wire.h"
#include "task_status.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct md_shm {
    struct md_ipc_database database;
    uint64_t namespace_id;
    atomic_uint references;
    struct md_user_namespace *user_namespace;
    /* Transaction-local work, recorded by the mutation that retires state. */
    enum { KEEP, CHECK_REFS, CHECK_OWNERS } reclaim;
};
struct md_shm_mapping {
    struct md_shm_mapping *next;
    struct md_shm_space *space;
    struct md_shm *authority;
    int segment;
    uint64_t attachment;
    uintptr_t address;
    uintptr_t base;
    size_t size;
};
struct md_shm_space { unsigned references, pending; uint64_t id; struct md_shm_mapping *maps; };
static uint64_t spaces, attachments;
static int exec_sql(struct md_shm *s, const char *text) { return md_ipc_database_exec(&s->database,text); }
static int query(struct md_shm *s, const char *text, sqlite3_stmt **q) {
    return md_ipc_database_query(&s->database,text,q);
}
static void body(char *out, size_t size, int id) { snprintf(out, size, "segment-%d", id); }
static void pin_name(char name[64],int id) { snprintf(name,64,"pin-%d",id); }
/* The row is an accounting reservation, not evidence that pages are locked.
 * The resident publishes its exclusive lease only after mlock succeeds. */
enum pin_operation { PIN_OBSERVE, PIN_CLAIM, PIN_RETIRE };
static int pin_lease(int directory,int segment,enum pin_operation operation) {
    char name[64]; pin_name(name,segment);
    int fd=openat(directory,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return errno==ENOENT ? 0 : -errno;
    int r=0,retire=operation==PIN_RETIRE;
    if (retire && unlinkat(directory,name,0)<0 && errno!=ENOENT) r=-errno;
    if (!r) {
        /* EVENT_WAIT: unlink wakes the holder. Its lease is released after
         * munmap or by process death, before this quota can be reused. */
        while (flock(fd,LOCK_EX|(retire ? 0 : LOCK_NB))) {
            if (errno==EINTR) continue;
            r=!retire && errno==EWOULDBLOCK ? 1 : -errno;
            break;
        }
    }
    if (!r && operation==PIN_CLAIM && unlinkat(directory,name,0)<0 && errno!=ENOENT) r=-errno;
    close(fd); return r;
}
static int prepare_refs(struct md_shm *s,sqlite3_stmt **q) {
    return query(s,"INSERT INTO refs(owner,space,segment,n) VALUES(?1,?2,?3,?4) "
        "ON CONFLICT(owner,space,segment) DO UPDATE SET n=n+excluded.n",q);
}
static int adjust_refs(sqlite3_stmt *q,int64_t owner,uint64_t space,int segment,int delta) {
    sqlite3_bind_int64(q,1,owner); sqlite3_bind_int64(q,2,space);
    sqlite3_bind_int(q,3,segment); sqlite3_bind_int(q,4,delta);
    int r=md_database_result(md_database_step(q));
    sqlite3_reset(q);
    return r;
}
static int refs(struct md_shm *s,int64_t owner,uint64_t space,int segment,int delta) {
    if (delta<0 && !s->reclaim) s->reclaim=CHECK_REFS;
    sqlite3_stmt *q=NULL;
    int r=prepare_refs(s,&q);
    if (!r) r=adjust_refs(q,owner,space,segment,delta);
    sqlite3_finalize(q); return r;
}
/* Mutations need only canonical metadata. A public query projects the
 * observer-specific fields from the same row, without a second lookup. */
static int segment_row(struct md_shm *s,int id,int visible,sqlite3_stmt **out,struct shmid64_ds *st) {
    int r=query(s,visible ?
        "SELECT info,(SELECT coalesce(sum(n),0) FROM refs WHERE segment=?1),"
        "creator_pids,last_pids,EXISTS(SELECT 1 FROM pins WHERE segment=?1) "
        "FROM segments WHERE id=?1 AND namespace=?2" :
        "SELECT info,(SELECT coalesce(sum(n),0) FROM refs WHERE segment=?1) "
        "FROM segments WHERE id=?1 AND namespace=?2",out);
    if (r) return r;
    sqlite3_stmt *q=*out;
    sqlite3_bind_int(q,1,id); sqlite3_bind_int64(q,2,s->namespace_id);
    int step=md_database_step(q);
    if (step!=SQLITE_ROW) return step==SQLITE_DONE ? -EINVAL : step;
    if (sqlite3_column_bytes(q,0)!=sizeof(*st)) return -EIO;
    memcpy(st,sqlite3_column_blob(q,0),sizeof(*st));
    st->shm_nattch=sqlite3_column_int64(q,1);
    return 0;
}
static int load(struct md_shm *s,int id,struct shmid64_ds *out) {
    sqlite3_stmt *q=NULL;
    int r=segment_row(s,id,0,&q,out);
    sqlite3_finalize(q); return r;
}
static int expired(const struct shmid64_ds *st) {
    /* Removal after a dead external lease is already effective, even if the
     * next maintenance transaction has not collected its backing file yet. */
    return (st->shm_perm.mode&01000) && !st->shm_nattch;
}
static int load_live(struct md_shm *s,int id,struct shmid64_ds *out) {
    int error=load(s,id,out);
    return !error && expired(out) ? -EINVAL : error;
}
static int save(struct md_shm *s,int id,const struct shmid64_ds *info,int update_pid,const struct md_pid_identity *process) {
    sqlite3_stmt *q = NULL;
    int r = query(s,update_pid ? "UPDATE segments SET info=?2,key=?3,removed=?4,last_pids=?5 WHERE id=?1"
        : "UPDATE segments SET info=?2,key=?3,removed=?4 WHERE id=?1",&q);
    if (!r) {
        sqlite3_bind_int(q,1,id); sqlite3_bind_blob(q,2,info,sizeof(*info),SQLITE_STATIC);
        sqlite3_bind_int(q,3,info->shm_perm.key); sqlite3_bind_int(q,4,!!(info->shm_perm.mode & 01000));
        if (update_pid) r=md_ipc_pid_bind(q,5,process);
        if (!r) r = md_database_result(md_database_step(q));
    }
    sqlite3_finalize(q); return r;
}
static int visible_metadata(struct md_shm *s,int segment,const struct md_identity *id,
        const struct md_pid_identity *observer,unsigned cmd,struct shmid64_ds *st) {
    sqlite3_stmt *q=NULL;
    int r=segment_row(s,segment,1,&q,st);
    if (!r && expired(st)) r=-EINVAL;
    if (!r && cmd!=SHM_STAT_ANY) r=md_ipc_perm_access(s->user_namespace,id,&st->shm_perm,4);
    if (!r) {
        int creator=md_ipc_pid_visible(q,2,observer,st->shm_cpid);
        int last=md_ipc_pid_visible(q,3,observer,st->shm_lpid);
        if (creator<0 || last<0) r=creator<0 ? creator : last;
        else { st->shm_cpid=creator; st->shm_lpid=last; }
    }
    if (!r && sqlite3_column_int(q,4)) {
        int live=pin_lease(s->database.directory,segment,PIN_OBSERVE);
        if (live<0) r=live;
        else if (live) st->shm_perm.mode|=02000; /* SHM_LOCKED */
    }
    if (!r) md_ipc_perm_visible(id,&st->shm_perm);
    sqlite3_finalize(q); return r;
}
static int collect(struct md_shm *s) {
    if (s->reclaim==CHECK_OWNERS) {
        int r=exec_sql(s,"UPDATE segments SET removed=1,key=0 WHERE namespace!=0 AND namespace NOT IN (SELECT namespace FROM owners)");
        if (r) return r;
    }
    return exec_sql(s,"DELETE FROM refs WHERE n=0;"
        "INSERT OR IGNORE INTO garbage SELECT id FROM segments WHERE removed=1 "
        "AND NOT EXISTS(SELECT 1 FROM refs WHERE segment=id AND n>0);"
        "DELETE FROM segments WHERE id IN (SELECT id FROM garbage)");
}
/* Delete data only after its logical removal commits. Interrupted cleanup is
 * replayable; a failed transaction cannot resurrect a segment without its bytes. */
static int forget_garbage(struct md_shm *s) {
    return exec_sql(s,"DELETE FROM pins WHERE segment IN (SELECT id FROM garbage); DELETE FROM garbage");
}
static int collect_bodies(struct md_shm *s) {
    sqlite3_stmt *q = NULL;
    int r = query(s,"SELECT id,EXISTS(SELECT 1 FROM pins WHERE segment=id) FROM garbage",&q);
    if (!r) {
        int step;
        while ((step = md_database_step(q)) == SQLITE_ROW) {
            int segment=sqlite3_column_int(q,0);
            if (sqlite3_column_int(q,1) && (r=pin_lease(s->database.directory,segment,PIN_RETIRE))) break;
            char name[64]; body(name,sizeof(name),segment);
            if (unlinkat(s->database.directory,name,0) && errno != ENOENT) { r = -errno; break; }
        }
        if (!r && step<0) r=step;
    }
    sqlite3_finalize(q);
    if (!r) r=forget_garbage(s);
    return r;
}
static int remove_owner(void *context,int64_t id) {
    struct md_shm *s=context;
    s->reclaim=CHECK_OWNERS;
    const char *statements[]={"DELETE FROM refs WHERE owner=?1","DELETE FROM owners WHERE owner=?1"};
    int r=0;
    for (unsigned i=0;i<2 && !r;++i) {
        sqlite3_stmt *q=NULL;
        r=query(s,statements[i],&q);
        if (!r) { sqlite3_bind_int64(q,1,id); r=md_database_result(md_database_step(q)); }
        sqlite3_finalize(q);
    }
    return r;
}
static int dead_owners(struct md_shm *s) {
    return md_ipc_database_reap(&s->database,remove_owner,s);
}
static int begin(struct md_shm *s) {
    int r=md_ipc_database_begin(&s->database);
    if (r) return r;
    s->reclaim=KEEP;
    r=dead_owners(s);
    if (r) { md_ipc_database_commit(&s->database,r); md_ipc_database_unlock(&s->database); }
    return r;
}
static int commit(struct md_shm *s,int error) {
    int garbage=0;
    if (!error && s->reclaim) {
        error=collect(s);
        garbage=sqlite3_changes(s->database.handle);
    }
    error=md_ipc_database_commit(&s->database,error);
    /* A committed attachment must reach its owner. Failed reclamation is
     * replayable, not a reason to report a rollback after publication. */
    if (!error && garbage) collect_bodies(s);
    return error;
}
static int finish(struct md_shm *s,int error) {
    error=commit(s,error);
    md_ipc_database_unlock(&s->database); return error;
}
static int recover_body(int directory,const char *name,void *context) {
    int pin=!strncmp(name,"pin-",4);
    if (!pin && strncmp(name,"segment-",8)) return 0;
    const char *number=name+(pin ? 4 : 8);
    if (*number<'1' || *number>'9') return 0;
    char *end;
    long id=strtol(number,&end,10);
    if (*end || id>INT_MAX) return 0;
    sqlite3_stmt *q=context;
    int r=md_database_result(sqlite3_bind_int(q,1,(int)id));
    if (r) return r;
    int step=md_database_step(q);
    sqlite3_reset(q);
    if (step==SQLITE_DONE && pin) return pin_lease(directory,(int)id,PIN_RETIRE);
    if (step==SQLITE_DONE && unlinkat(directory,name,0) && errno!=ENOENT) return -errno;
    return md_database_result(step);
}
int md_shm_open(const char *store, uint64_t namespace_id, struct md_user_namespace *owner, struct md_shm **out) {
    *out = NULL;
    struct md_shm *s = calloc(1,sizeof(*s));
    if (!s) return -ENOMEM;
    atomic_init(&s->references,1); s->namespace_id=namespace_id;
    s->user_namespace=md_user_namespace_retain(owner);
    int r=md_ipc_database_open(&s->database,store,"shm","segments.db");
    if (!r) r = exec_sql(s,
        "CREATE TABLE IF NOT EXISTS segments(id INTEGER PRIMARY KEY AUTOINCREMENT,key INTEGER,removed INTEGER,info BLOB,namespace INTEGER NOT NULL);"
        "CREATE UNIQUE INDEX IF NOT EXISTS segment_key ON segments(namespace,key) WHERE key!=0 AND removed=0;"
        "CREATE TABLE IF NOT EXISTS owners(owner INTEGER PRIMARY KEY,namespace INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS garbage(id INTEGER PRIMARY KEY);"
        "CREATE TABLE IF NOT EXISTS pins(segment INTEGER PRIMARY KEY,uid INTEGER NOT NULL,bytes INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS refs(owner INTEGER,space INTEGER,segment INTEGER,n INTEGER,PRIMARY KEY(owner,space,segment));"
        "CREATE INDEX IF NOT EXISTS refs_segment ON refs(segment);");
    if (!r) r = exec_sql(s,"BEGIN IMMEDIATE");
    if (!r) r=md_ipc_database_blob_column(&s->database,"segments","creator_pids");
    if (!r) r=md_ipc_database_blob_column(&s->database,"segments","last_pids");
    if (!r) r=md_ipc_database_boot(&s->database,
        "DELETE FROM refs; DELETE FROM owners; UPDATE segments SET removed=1;");
    if (!r) r = dead_owners(s);
    if (!r) { s->reclaim=CHECK_OWNERS; r=collect(s); }
    sqlite3_stmt *segments=NULL;
    if (!r) r=query(s,"SELECT 1 FROM segments WHERE id=?1",&segments);
    r=md_ipc_database_admit(&s->database,namespace_id,r,recover_body,segments);
    sqlite3_finalize(segments);
    /* A complete post-commit scan covers both garbage and never-registered bodies. */
    if (!r) r=forget_garbage(s);
    md_ipc_database_unlock(&s->database);
    if (r) md_shm_close(s); else *out = s;
    return r;
}
struct md_shm *md_shm_retain(struct md_shm *s) {
    if (s) atomic_fetch_add_explicit(&s->references,1,memory_order_relaxed);
    return s;
}
void md_shm_close(struct md_shm *s) {
    if (!s || atomic_fetch_sub_explicit(&s->references,1,memory_order_acq_rel)!=1) return;
    if (s->database.admitted && !begin(s)) finish(s,remove_owner(s,s->database.owner));
    md_ipc_database_close(&s->database);
    md_user_namespace_release(s->user_namespace);
    free(s);
}
struct md_shm_space *md_shm_space_new(void) {
    struct md_shm_space *m = calloc(1,sizeof(*m));
    if (m) { m->references = 1; m->id = ++spaces; }
    return m;
}
struct md_shm_space *md_shm_space_fork(struct md_shm_space *old, int shared) {
    if (shared) { ++old->references; return old; }
    struct md_shm_space *m = md_shm_space_new();
    if (!m || !old->maps) return m;
    int r = 0;
    struct md_shm_mapping *pending=NULL;
    for (struct md_shm_mapping *a = old->maps; !r && a; a = a->next) {
        struct md_shm_mapping *b = malloc(sizeof(*b));
        if (!b) { r = -ENOMEM; break; }
        *b=*a; b->space=m; b->next=pending; pending=b;
    }
    /* Publish a namespace's mappings only after its complete reference batch
     * commits. Failure leaves the remaining candidates unowned. */
    while (!r && pending) {
        struct md_shm *s=pending->authority;
        r=begin(s);
        if (r) break;
        sqlite3_stmt *q=NULL;
        r=prepare_refs(s,&q);
        for (struct md_shm_mapping *p=pending; !r && p; p=p->next)
            if (p->authority==s) r=adjust_refs(q,s->database.owner,m->id,p->segment,1);
        sqlite3_finalize(q);
        r=finish(s,r);
        if (r) break;
        struct md_shm_mapping **link=&pending;
        while (*link) {
            struct md_shm_mapping *p=*link;
            if (p->authority!=s) { link=&p->next; continue; }
            *link=p->next; p->next=m->maps; m->maps=p; md_shm_retain(s);
        }
    }
    while (pending) { struct md_shm_mapping *next=pending->next; free(pending); pending=next; }
    if (r) {
        md_shm_space_release(&m);
    }
    return m;
}
int md_shm_space_used(const struct md_shm_space *m) { return m && (m->maps || m->pending); }
int md_shm_space_release(struct md_shm_space **owner) {
    struct md_shm_space *m=*owner;
    *owner=NULL;
    if (!m || --m->references) return 0;
    int r = 0;
    while (m->maps) {
        struct md_shm *s=m->maps->authority;
        md_shm_retain(s);
        int error=begin(s);
        if (!error) {
            sqlite3_stmt *q=NULL;
            error=query(s,"DELETE FROM refs WHERE owner=?1 AND space=?2",&q);
            if (!error) {
                sqlite3_bind_int64(q,1,s->database.owner); sqlite3_bind_int64(q,2,m->id);
                error=md_database_result(md_database_step(q));
            }
            if (!s->reclaim) s->reclaim=CHECK_REFS;
            sqlite3_finalize(q); error=finish(s,error);
        }
        if (!r) r=error;
        struct md_shm_mapping **link=&m->maps;
        while (*link) {
            struct md_shm_mapping *p=*link;
            if (p->authority!=s) { link=&p->next; continue; }
            *link=p->next; free(p); md_shm_close(s);
        }
        md_shm_close(s);
    }
    free(m); return r;
}
int md_shm_abort(struct md_shm_mapping **pending) {
    struct md_shm_mapping *p = *pending;
    if (!p) return 0;
    struct md_shm *s=p->authority;
    int r = begin(s);
    if (!r) r = finish(s,refs(s,s->database.owner,p->space->id,p->segment,-1));
    --p->space->pending;
    free(p); *pending = NULL; md_shm_close(s); return r;
}
size_t md_shm_pending_size(const struct md_shm_mapping *pending) {
    return pending ? pending->size : 0;
}
int md_shm_intersects(const struct md_shm_space *m, uintptr_t address, size_t size) {
    if (!size) return 0;
    uintptr_t end = size > UINTPTR_MAX-address ? UINTPTR_MAX : address+size;
    for (const struct md_shm_mapping *p = m->maps; p; p = p->next)
        if (p->address < end && p->address+p->size > address) return 1;
    return 0;
}
int md_shm_unmapped(struct md_shm_space *m,uintptr_t address,size_t size,pid_t pid,const struct md_pid_identity *process) {
    if (!size || !m->maps) return 0;
    uintptr_t end = size > UINTPTR_MAX-address ? UINTPTR_MAX : address+size;
    int r = 0;
    struct md_shm_mapping **link = &m->maps;
    while (!r && *link) {
        struct md_shm_mapping *p = *link;
        uintptr_t stop = p->address+p->size;
        if (p->address >= end || stop <= address) { link = &p->next; continue; }
        /* Trimming one edge changes neither the reference count nor the
         * segment timestamps. Only a split or final fragment needs SQL. */
        if (p->address<address && stop<=end) {
            p->size=address-p->address; link=&p->next; continue;
        }
        if (p->address>=address && stop>end) {
            p->address=end; p->size=stop-end; link=&p->next; continue;
        }
        struct md_shm *s=p->authority;
        r=begin(s); if (r) break;
        struct md_shm_mapping *right=NULL;
        if (p->address < address) {
            right = malloc(sizeof(*right));
            if (!right) { r = finish(s,-ENOMEM); break; }
            *right = *p; right->address = end; right->size = stop-end;
            r = refs(s,s->database.owner,m->id,p->segment,1);
        } else {
            struct shmid64_ds st;
            r = refs(s,s->database.owner,m->id,p->segment,-1);
            if (!r) r = load(s,p->segment,&st);
            if (!r) { st.shm_dtime = time(NULL); st.shm_lpid = pid; r = save(s,p->segment,&st,1,process); }
        }
        r=finish(s,r);
        if (r) { free(right); break; }
        if (right) { p->size=address-p->address; p->next=right; md_shm_retain(s); link=&right->next; }
        else { *link=p->next; free(p); md_shm_close(s); }
    }
    return r;
}
long md_shm_detach(struct md_shm_space *m,unsigned op,uintptr_t address,pid_t pid,
        const struct md_pid_identity *process) {
    if (op==MD_SHM_DETACH_ADDRESS) {
        /* Linux starts at the lowest surviving VMA whose offset implies this
         * base. List order can change on fork, and bases can be reused. */
        uintptr_t first=0;
        for (struct md_shm_mapping *p=m->maps;p;p=p->next)
            if (p->base==address && (!first || p->address<first)) first=p->address;
        return first ? (long)first : -EINVAL;
    }
    struct md_shm_mapping *p=m->maps;
    while (p && p->address!=address) p=p->next;
    if (!p) return -EINVAL;
    if (op==MD_SHM_DETACH_SIZE) return (long)p->size;
    if (op!=MD_SHM_DETACHED) return -EINVAL;
    uint64_t attachment=p->attachment;
    int error=md_shm_unmapped(m,address,p->size,pid,process);
    if (error) return error;
    for (p=m->maps;p;p=p->next) if (p->attachment==attachment) return p->address;
    return 0;
}
static int permission(const struct md_shm *s, const struct md_identity *id, const struct shmid64_ds *st, unsigned mode) {
    return md_ipc_perm_access(s->user_namespace,id,&st->shm_perm,mode);
}
static size_t backing_size(uint64_t size) {
    size_t mask=(size_t)getpagesize()-1;
    return size>LONG_MAX-mask ? 0 : (size+mask)&~mask;
}
static int open_backing(struct md_shm *s,int segment,size_t length,int readonly,int *out) {
    char name[64]; body(name,sizeof(name),segment);
    int fd=openat(s->database.directory,name,(readonly ? O_RDONLY : O_RDWR)|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return -errno;
    struct stat attr;
    int r=0;
    if (fstat(fd,&attr)) r=-errno;
    else if (!length || !S_ISREG(attr.st_mode) || attr.st_size!=(off_t)length) r=-EIO;
    if (r) close(fd); else *out=fd;
    return r;
}
static int open_body(struct md_shm *s,const struct md_identity *id,const struct shmid64_ds *st,
        int segment,int readonly,int executable,int *out) {
    int r=permission(s,id,st,(readonly ? 4 : 6)|executable);
    return r ? r : open_backing(s,segment,backing_size(st->shm_segsz),readonly,out);
}
/* The initiating real UID pays the charge, even if IPC_SET transfers the
 * segment. Multiple launches share the executor ceiling in this store. */
static int pin_budget(sqlite3_stmt *q,int directory,int segment,uint32_t uid,
        rlim_t available,rlim_t limit,int verify) {
    int step;
    while ((step=md_database_step(q))==SQLITE_ROW) {
        int current=sqlite3_column_int(q,0);
        if (current==segment) continue;
        if (verify) {
            int live=pin_lease(directory,current,PIN_OBSERVE);
            if (live<0) return live;
            if (!live) continue;
        }
        size_t bytes=sqlite3_column_int64(q,2);
        int charged=sqlite3_column_int64(q,1)==uid;
        if (bytes>available || (charged && bytes>limit)) return -ENOMEM;
        available-=bytes;
        if (charged) limit-=bytes;
    }
    return md_database_result(step);
}
static int reserve_pin(struct md_shm *s,int segment,uint32_t uid,size_t size,rlim_t limit) {
    struct rlimit host;
    if (getrlimit(RLIMIT_MEMLOCK,&host)) return -errno;
    if (!host.rlim_cur) return -EPERM;
    if (!size || size>host.rlim_cur || size>limit) return -ENOMEM;
    rlim_t available=host.rlim_cur-size;
    limit-=size;
    sqlite3_stmt *q=NULL;
    int r=query(s,"SELECT segment,uid,bytes FROM pins",&q);
    if (!r) {
        /* Reservations are an upper bound even after holder death. Only a
         * refusal needs to inspect other segments' physical leases. */
        r=pin_budget(q,s->database.directory,segment,uid,available,limit,0);
        if (r==-ENOMEM) {
            sqlite3_reset(q);
            r=pin_budget(q,s->database.directory,segment,uid,available,limit,1);
        }
    }
    sqlite3_finalize(q); q=NULL;
    if (!r) r=query(s,"INSERT OR REPLACE INTO pins VALUES(?1,?2,?3)",&q);
    if (!r) {
        sqlite3_bind_int(q,1,segment); sqlite3_bind_int64(q,2,uid); sqlite3_bind_int64(q,3,size);
        r=md_database_result(md_database_step(q));
    }
    sqlite3_finalize(q); return r;
}
static int forget_pin(struct md_shm *s,int segment) {
    sqlite3_stmt *q=NULL;
    int r=query(s,"DELETE FROM pins WHERE segment=?1",&q);
    if (!r) { sqlite3_bind_int(q,1,segment); r=md_database_result(md_database_step(q)); }
    sqlite3_finalize(q); return r;
}
static int publish_pin(int directory,int segment,int channel,int data,size_t size) {
    char name[64]; pin_name(name,segment);
    int lease=openat(directory,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if (lease<0) return -errno;
    /* A queued request survives a previous reader's idle exit. Its own
     * reply endpoint dies with the reader that actually took the FDs. */
    int reply[2];
    if (socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,reply)) {
        int error=-errno; close(lease); return error;
    }
    int error=0;
    long n;
    int fds[MD_PIN_RIGHTS]={[MD_PIN_BODY]=data,[MD_PIN_LEASE]=lease,[MD_PIN_REPLY]=reply[1]};
    do { n=md_fs_send_fds(channel,&size,sizeof(size),fds,MD_PIN_RIGHTS); } while (n==-EINTR);
    close(lease); close(reply[1]);
    if (n!=sizeof(size)) error=n<0 ? (int)n : -EIO;
    else {
        /* EVENT_WAIT: the dedicated owner finishes mlock or loses its
         * channel. A lost acknowledgement must not replay the request. */
        ssize_t got;
        do { got=recv(reply[0],&error,sizeof(error),MSG_TRUNC); } while (got<0 && errno==EINTR);
        if (got!=sizeof(error)) error=got<0 ? -errno : -EIO;
    }
    close(reply[0]); return error;
}
static int change_pin(struct md_shm *s,int segment,const struct md_identity *id,
        unsigned cmd,int channel,size_t size,rlim_t limit) {
    int directory=s->database.directory;
    if (cmd==SHM_UNLOCK) {
        int r=pin_lease(directory,segment,PIN_RETIRE);
        return r ? r : forget_pin(s,segment);
    }
    int live=pin_lease(directory,segment,PIN_CLAIM);
    if (live) return live<0 ? live : 0;
    if (channel<0) return -ENOTSUP;
    int fd=-1;
    int r=open_backing(s,segment,size,1,&fd);
    if (r) return r;
    r=reserve_pin(s,segment,id->uid.real,size,limit);
    if (!r) {
        r=publish_pin(directory,segment,channel,fd,size);
        if (r) {
            pin_lease(directory,segment,PIN_RETIRE);
            forget_pin(s,segment);
        }
    }
    close(fd);
    return r;
}
int md_shm_residency(struct md_shm *s,const struct md_identity *id,int segment,unsigned cmd,
        pid_t caller,int channel) {
    if (segment<0 || (cmd!=SHM_LOCK && cmd!=SHM_UNLOCK)) return -EINVAL;
    int r=begin(s);
    if (r) return r;
    struct shmid64_ds st;
    r=load_live(s,segment,&st);
    if (r) return finish(s,r);
    int privileged=md_identity_capable_in(id,s->user_namespace,CAP_IPC_LOCK);
    if (!privileged && id->uid.effective!=st.shm_perm.uid && id->uid.effective!=st.shm_perm.cuid)
        return finish(s,-EPERM);
    struct rlimit limit={.rlim_cur=RLIM_INFINITY};
    if (cmd==SHM_LOCK && !md_identity_capable_in(id,NULL,CAP_IPC_LOCK)) {
        r=(int)md_task_limit(caller,RLIMIT_MEMLOCK,&limit);
        if (r || (!privileged && !limit.rlim_cur)) return finish(s,r ? r : -EPERM);
    }
    /* A dead export may release the last charged page. Commit that cleanup
     * before charging a new lock, retaining the gate through publication.
     * No SQL transaction spans a wait for the physical mapping. */
    r=commit(s,0);
    if (!r) r=change_pin(s,segment,id,cmd,channel,backing_size(st.shm_segsz),limit.rlim_cur);
    md_ipc_database_unlock(&s->database);
    return r;
}
static int attached(struct md_shm *s,int segment,struct shmid64_ds *st,pid_t pid,
        const struct md_pid_identity *process) {
    st->shm_atime=time(NULL); st->shm_lpid=pid;
    return save(s,segment,st,1,process);
}
/* Query only, never on a mapping or IPC_STAT path. mincore observes the
 * regular backing's page cache without populating it or reading guest bytes. */
static int resident_pages(struct md_shm *s,int segment,size_t size,unsigned long *total) {
    int fd=-1;
    int error=open_backing(s,segment,size,1,&fd);
    if (error) return error;
    unsigned char vector[1024];
    size_t page=(size_t)getpagesize(),batch=sizeof(vector)*page;
    for (size_t offset=0;!error && offset<size;) {
        size_t length=size-offset<batch ? size-offset : batch;
        void *mapping=mmap(NULL,length,PROT_NONE,MAP_SHARED,fd,(off_t)offset);
        if (mapping==MAP_FAILED) { error=-errno; break; }
        if (mincore(mapping,length,vector)) error=-errno;
        else for (size_t i=0;i<length/page;++i) *total+=vector[i]&1;
        if (munmap(mapping,length) && !error) error=-errno;
        offset+=length;
    }
    close(fd); return error;
}
static int inventory(struct md_shm *s,unsigned cmd,void *out,int *highest) {
    /* A segment id is also its stable (possibly sparse) enumeration slot.
     * Exclude uncollected removals from the same transactional view as STAT. */
    const char *live=" FROM segments WHERE namespace=?1 AND (removed=0 OR EXISTS"
        "(SELECT 1 FROM refs WHERE segment=segments.id AND n>0))";
    char sql[256];
    snprintf(sql,sizeof(sql),"%s%s",cmd==IPC_INFO ? "SELECT coalesce(max(id),0)" : "SELECT id,info",live);
    sqlite3_stmt *q=NULL;
    int error=query(s,sql,&q);
    if (error) return error;
    sqlite3_bind_int64(q,1,s->namespace_id);
    size_t page=(size_t)getpagesize();
    struct shm_info info={0};
    int step;
    while ((step=md_database_step(q))==SQLITE_ROW) {
        int segment=sqlite3_column_int(q,0);
        if (segment>*highest) *highest=segment;
        if (cmd==IPC_INFO) continue;
        struct shmid64_ds st;
        if (sqlite3_column_bytes(q,1)!=sizeof(st)) { error=-EIO; break; }
        memcpy(&st,sqlite3_column_blob(q,1),sizeof(st));
        size_t size=backing_size(st.shm_segsz);
        if (!size) { error=-EIO; break; }
        if (ULONG_MAX-info.shm_tot<size/page) { error=-EOVERFLOW; break; }
        ++info.used_ids; info.shm_tot+=size/page;
        error=resident_pages(s,segment,size,&info.shm_rss);
        if (error) break;
    }
    if (!error && step!=SQLITE_DONE) error=md_database_result(step);
    sqlite3_finalize(q);
    if (!error && cmd==SHM_INFO) *(struct shm_info *)out=info;
    if (!error && cmd==IPC_INFO) *(struct shminfo64 *)out=(struct shminfo64){
        .shmmin=1,.shmmax=LONG_MAX-(page-1),.shmmni=INT_MAX,.shmseg=INT_MAX,.shmall=ULONG_MAX};
    return error;
}
long md_shm_query(struct md_shm *s,const struct md_identity *id,const struct md_pid_identity *process,
        int number,unsigned cmd,void *out) {
    if (number<0 || !out || !md_shm_query_size(cmd)) return -EINVAL;
    int error=begin(s), result=0;
    if (error) return error;
    if (cmd==IPC_INFO || cmd==SHM_INFO) error=inventory(s,cmd,out,&result);
    else {
        struct shmid64_ds st;
        error=visible_metadata(s,number,id,process,cmd,&st);
        if (!error) {
            *(struct shmid64_ds *)out=st;
            result=cmd==IPC_STAT ? 0 : number;
        }
    }
    error=finish(s,error);
    return error ? error : result;
}
int md_shm_export(struct md_shm *s,const struct md_identity *id,pid_t pid,const struct md_pid_identity *process,int segment,
        int readonly,int descriptors[2],uint64_t *size) {
    descriptors[0]=descriptors[1]=-1; *size=0;
    if (readonly!=0 && readonly!=1) return -EINVAL;
    int error=begin(s),data=-1,lease=-1;
    int64_t owner=0;
    if (error) return error;
    struct shmid64_ds st={0};
    error=load_live(s,segment,&st);
    if (!error) error=open_body(s,id,&st,segment,readonly,0,&data);
    if (!error) {
        lease=md_ipc_database_lease(&s->database,&owner);
        if (lease<0) error=lease;
    }
    if (!error) error=md_ipc_database_register(&s->database,owner,s->namespace_id);
    if (!error) error=refs(s,owner,0,segment,1);
    if (!error) error=attached(s,segment,&st,pid,process);
    error=finish(s,error);
    if (error) {
        if (data>=0) close(data);
        md_ipc_database_discard_lease(&s->database,owner,lease);
    } else {
        descriptors[0]=data; descriptors[1]=lease; *size=st.shm_segsz;
    }
    return error;
}
long md_shm_call(struct md_shm *s, struct md_shm_space *m, struct md_shm_mapping **pending,
        const struct md_identity *id,pid_t pid,const struct md_pid_identity *process,unsigned op,const unsigned long a[4],struct shmid64_ds *info) {
    if (op == MD_SHM_ABORT) return md_shm_abort(pending);
    if (op == MD_SHM_STAT) return md_shm_query(s,id,process,(int)a[0],IPC_STAT,info);
    if (op == MD_SHM_ATTACHED) {
        struct md_shm_mapping *p = *pending;
        if (!p || p->space != m || !a[0] || a[0]>UINTPTR_MAX-p->size) return -EINVAL;
        struct md_shm *authority=p->authority;
        int error=begin(authority);
        if (error) return error;
        struct shmid64_ds st;
        error=load(authority,p->segment,&st);
        if (!error) error=attached(authority,p->segment,&st,pid,process);
        error=finish(authority,error);
        if (error) return error;
        p->attachment=++attachments;
        --m->pending;
        p->address = p->base = a[0]; p->next = m->maps; m->maps = p; *pending = NULL; return 0;
    }
    if (op==MD_SHM_OPEN) {
        if (!m || !pending) return -EINVAL;
        if (*pending) return -EBUSY;
    }
    struct md_shm_mapping *candidate=NULL;
    int r = begin(s), fd = -1;
    long result = 0;
    if (r) return r;
    int segment = (int)a[0];
    struct shmid64_ds st = {0};
    if (op == MD_SHM_GET) {
        int key = (int)a[0], flags = (int)a[2];
        uint64_t size = a[1];
        if (flags & ~(0777|IPC_CREAT|IPC_EXCL|SHM_NORESERVE)) r = -ENOTSUP;
        sqlite3_stmt *q = NULL;
        if (!r && key) r = query(s,"SELECT id FROM segments WHERE key=?1 AND key!=0 AND removed=0 AND namespace=?2",&q);
        segment = 0;
        if (!r && key) { sqlite3_bind_int(q,1,key); sqlite3_bind_int64(q,2,s->namespace_id); int rc = md_database_step(q);
            if (rc == SQLITE_ROW) segment = sqlite3_column_int(q,0); else if (rc<0) r=rc; }
        sqlite3_finalize(q); q = NULL;
        if (!r && segment) {
            r = load(s,segment,&st);
            if (!r && (flags & (IPC_CREAT|IPC_EXCL)) == (IPC_CREAT|IPC_EXCL)) r = -EEXIST;
            if (!r && size > st.shm_segsz) r = -EINVAL;
            if (!r) r = permission(s,id,&st,md_ipc_get_mode(flags));
        } else if (!r) {
            if (key && !(flags & IPC_CREAT)) r = -ENOENT;
            else if (!backing_size(size)) r = -EINVAL;
            if (!r) r = query(s,"INSERT INTO segments(key,removed,info,namespace,creator_pids) VALUES(?1,0,?2,?3,?4)",&q);
            st.shm_perm=md_ipc_perm_new(id,key,flags);
            st.shm_segsz = size; st.shm_ctime = time(NULL); st.shm_cpid = pid;
            if (!r) { sqlite3_bind_int(q,1,key); sqlite3_bind_blob(q,2,&st,sizeof(st),SQLITE_STATIC);
                sqlite3_bind_int64(q,3,s->namespace_id); r=md_ipc_pid_bind(q,4,process);
                if (!r) r = md_database_result(md_database_step(q)); }
            sqlite3_finalize(q);
            if (!r) {
                sqlite3_int64 next = sqlite3_last_insert_rowid(s->database.handle);
                if (next <= 0 || next > INT_MAX) r = -ENOSPC; else segment = (int)next;
            }
            if (!r) {
                char name[64]; body(name,sizeof(name),segment);
                fd = openat(s->database.directory,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
                if (fd < 0) r = -errno;
                else if (ftruncate(fd,(off_t)backing_size(size))) r = -errno;
            }
        }
        result = segment;
    } else {
        r = load_live(s,segment,&st);
        if (!r && op == MD_SHM_OPEN) {
            r=open_body(s,id,&st,segment,a[1]&SHM_RDONLY,!!(a[1]&SHM_EXEC),&fd);
            if (!r && !(candidate=malloc(sizeof(*candidate)))) r=-ENOMEM;
            if (!r) r=refs(s,s->database.owner,m->id,segment,1);
            result=fd;
        } else if (!r && (op == MD_SHM_SET || op == MD_SHM_REMOVE)) {
            r=md_ipc_perm_owner(s->user_namespace,id,&st.shm_perm);
            if (!r) {
                if (op == MD_SHM_SET) {
                    r=md_ipc_perm_set(id,&st.shm_perm,(uint32_t)a[1],a[1]>>32,a[2]);
                    st.shm_ctime = time(NULL);
                } else {
                    st.shm_perm.mode |= 01000; st.shm_perm.key = IPC_PRIVATE;
                    if (!s->reclaim) s->reclaim=CHECK_REFS;
                }
                if (!r) r = save(s,segment,&st,0,NULL);
            }
        } else if (!r) r = -ENOTSUP;
    }
    if (op==MD_SHM_GET && fd>=0) {
        r=commit(s,r);
        if (r) {
            char name[64]; body(name,sizeof(name),segment);
            md_discard_open_file(s->database.directory,name,fd);
        } else close(fd);
        md_ipc_database_unlock(&s->database);
        return r ? r : result;
    }
    r=finish(s,r);
    if (r) {
        free(candidate);
        if (fd>=0) close(fd);
        return r;
    }
    if (candidate) {
        *candidate=(struct md_shm_mapping){.space=m,.segment=segment,.authority=md_shm_retain(s),
            .size=backing_size(st.shm_segsz)};
        ++m->pending;
        *pending=candidate;
    }
    return result;
}
