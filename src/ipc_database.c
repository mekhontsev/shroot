#define _GNU_SOURCE
#include "ipc_database.h"
#include "ipc_storage.h"
#include "private_tree.h"
#include "host_random.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

int md_ipc_database_exec(struct md_ipc_database *d,const char *text) {
    return md_database_error(d->handle,sqlite3_exec(d->handle,text,NULL,NULL,NULL));
}
int md_ipc_database_query(struct md_ipc_database *d,const char *text,sqlite3_stmt **q) {
    return md_database_error(d->handle,sqlite3_prepare_v2(d->handle,text,-1,q,NULL));
}
int md_ipc_database_blob_column(struct md_ipc_database *d,const char *table,const char *column) {
    if (!d->locked) return -EINVAL;
    sqlite3_stmt *q=NULL;
    int r=md_ipc_database_query(d,"SELECT 1 FROM pragma_table_info(?1) WHERE name=?2",&q);
    int found=0;
    if (!r) r=md_database_result(sqlite3_bind_text(q,1,table,-1,SQLITE_STATIC));
    if (!r) r=md_database_result(sqlite3_bind_text(q,2,column,-1,SQLITE_STATIC));
    if (!r) {
        int step=md_database_step(q);
        found=step==SQLITE_ROW;
        if (!found && step!=SQLITE_DONE) r=md_database_result(step);
    }
    sqlite3_finalize(q);
    if (!r && !found) {
        char *sql=sqlite3_mprintf("ALTER TABLE \"%w\" ADD COLUMN \"%w\" BLOB",table,column);
        r=sql ? md_ipc_database_exec(d,sql) : -ENOMEM;
        sqlite3_free(sql);
    }
    return r;
}
static void owner_name(char name[64],int64_t id) { snprintf(name,64,"owner-%016llx",(long long)id); }
int md_ipc_database_lease(struct md_ipc_database *d,int64_t *owner) {
    if (!d->locked) return -EINVAL;
    int r=md_random_bytes(owner,sizeof(*owner));
    if (r) return r;
    *owner&=INT64_MAX;
    char name[64]; owner_name(name,*owner);
    int fd=openat(d->directory,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
    if (fd<0) return -errno;
    if (flock(fd,LOCK_EX|LOCK_NB)) {
        int error=-errno;
        md_ipc_database_discard_lease(d,*owner,fd); return error;
    }
    return fd;
}
void md_ipc_database_discard_lease(struct md_ipc_database *d,int64_t owner,int fd) {
    if (fd<0) return;
    char name[64]; owner_name(name,owner);
    md_discard_open_file(d->directory,name,fd);
}
/* Both IPC stores use an INTEGER PRIMARY KEY (the SQLite rowid) for the
 * owner, independently of the column name used by their foreign keys. */
int md_ipc_database_register(struct md_ipc_database *d,int64_t owner,uint64_t namespace_id) {
    if (!d->locked) return -EINVAL;
    sqlite3_stmt *q=NULL;
    int r=md_ipc_database_query(d,"INSERT INTO owners(rowid,namespace) VALUES(?1,?2)",&q);
    if (!r) r=md_database_result(sqlite3_bind_int64(q,1,owner));
    if (!r) r=md_database_result(sqlite3_bind_int64(q,2,(int64_t)namespace_id));
    if (!r) r=md_database_result(md_database_step(q));
    sqlite3_finalize(q); return r;
}
struct admission {
    sqlite3_stmt *registered;
    int (*recover)(int,const char *,void *);
    void *context;
};
static int recover_entry(int directory,const char *name,void *opaque) {
    struct admission *a=opaque;
    if (strncmp(name,"owner-",6)) return a->recover ? a->recover(directory,name,a->context) : 0;
    if (strlen(name+6)!=16 || strspn(name+6,"0123456789abcdef")!=16 || name[6]>'7') return 0;
    int64_t owner=(int64_t)strtoull(name+6,NULL,16);
    int r=md_database_result(sqlite3_bind_int64(a->registered,1,owner));
    if (r) return r;
    int step=md_database_step(a->registered);
    sqlite3_reset(a->registered);
    if (step!=SQLITE_DONE) return md_database_result(step);
    int fd=openat(directory,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return errno==ENOENT ? 0 : -errno;
    if (flock(fd,LOCK_EX|LOCK_NB)) r=errno==EWOULDBLOCK ? 0 : -errno;
    else if (md_name_retained(directory,name,fd) && unlinkat(directory,name,0) && errno!=ENOENT) r=-errno;
    close(fd); return r;
}
int md_ipc_database_admit(struct md_ipc_database *d,uint64_t namespace_id,int error,
        int (*recover)(int,const char *,void *),void *context) {
    if (!d->handle) return error ? error : -EINVAL;
    if (!error) error=md_ipc_database_register(d,d->owner,namespace_id);
    error=md_ipc_database_commit(d,error);
    if (error) return error;
    d->admitted=1;
    struct admission a={.recover=recover,.context=context};
    int r=md_ipc_database_query(d,"SELECT 1 FROM owners WHERE rowid=?1",&a.registered);
    if (!r) r=md_directory_each(d->directory,recover_entry,&a);
    sqlite3_finalize(a.registered);
    return r;
}
static int lock(struct md_ipc_database *d) {
    if (d->locked) return -EBUSY;
    /* EVENT_WAIT: the preceding authority releases its transaction gate;
     * interruption fails admission, and process death releases kernel locks. */
    if (flock(d->gate,LOCK_EX)) return -errno;
    d->locked=1; return 0;
}
void md_ipc_database_unlock(struct md_ipc_database *d) {
    if (d->locked) { flock(d->gate,LOCK_UN); d->locked=0; }
}
int md_ipc_database_begin(struct md_ipc_database *d) {
    int r=lock(d);
    if (r) return r;
    r=md_ipc_database_exec(d,"BEGIN IMMEDIATE");
    if (r) md_ipc_database_unlock(d);
    return r;
}
int md_ipc_database_commit(struct md_ipc_database *d,int error) {
    if (!error) error=md_ipc_database_exec(d,"COMMIT");
    if (error) md_ipc_database_exec(d,"ROLLBACK");
    return error;
}
int md_ipc_database_open(struct md_ipc_database *d,const char *store,const char *kind,const char *name) {
    *d=(struct md_ipc_database){.directory=-1,.gate=-1,.lease=-1};
    if (!name || !*name || strchr(name,'/') || !strcmp(name,".") || !strcmp(name,"..")) return -EINVAL;
    d->directory=md_ipc_storage_open(store,kind);
    int r=d->directory<0 ? d->directory : 0;
    if (!r && (d->gate=openat(d->directory,"gate",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600))<0) r=-errno;
    if (!r) r=lock(d);
    if (!r) {
        int fd=md_ipc_database_lease(d,&d->owner);
        if (fd<0) r=fd; else d->lease=fd;
    }
    if (!r) r=md_database_open(d->directory,name,1,&d->handle);
    if (!r) r=md_ipc_database_exec(d,"PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;"
        "CREATE TABLE IF NOT EXISTS metadata(name TEXT PRIMARY KEY,value TEXT);");
    if (r) md_ipc_database_close(d);
    return r;
}
void md_ipc_database_close(struct md_ipc_database *d) {
    if (d->handle) sqlite3_close(d->handle);
    md_ipc_database_unlock(d);
    md_ipc_database_discard_lease(d,d->owner,d->lease);
    if (d->gate>=0) close(d->gate);
    if (d->directory>=0) close(d->directory);
    *d=(struct md_ipc_database){.directory=-1,.gate=-1,.lease=-1};
}
int md_ipc_database_boot(struct md_ipc_database *d,const char *reset) {
    char boot[64];
    int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC);
    if (fd<0) return -errno;
    ssize_t n;
    do { n=read(fd,boot,sizeof(boot)-1); } while (n<0 && errno==EINTR);
    int r=n<0 ? -errno : n==0 || n==sizeof(boot)-1 ? -EIO : 0;
    close(fd);
    if (r) return r;
    boot[n]=0;
    sqlite3_stmt *q=NULL; int changed=1;
    r=md_ipc_database_query(d,"SELECT value FROM metadata WHERE name='boot'",&q);
    if (!r) {
        int step=md_database_step(q);
        if (step==SQLITE_ROW) {
            const char *old=(const char *)sqlite3_column_text(q,0);
            if (!old) r=-EIO; else changed=strcmp(old,boot)!=0;
        } else if (step!=SQLITE_DONE) r=md_database_result(step);
    }
    sqlite3_finalize(q); q=NULL;
    if (!r && changed) {
        r=md_ipc_database_exec(d,reset);
        if (!r) r=md_ipc_database_query(d,"INSERT OR REPLACE INTO metadata VALUES('boot',?1)",&q);
        if (!r) r=md_database_result(sqlite3_bind_text(q,1,boot,-1,SQLITE_STATIC));
        if (!r) r=md_database_result(md_database_step(q));
        sqlite3_finalize(q);
    }
    return r;
}
int md_ipc_database_reap(struct md_ipc_database *d,int (*remove)(void *,int64_t),void *context) {
    if (!d->locked) return -EINVAL;
    sqlite3_stmt *q=NULL;
    int r=md_ipc_database_query(d,"SELECT rowid FROM owners",&q);
    if (!r) {
        int step;
        while ((step=md_database_step(q))==SQLITE_ROW) {
            int64_t owner=sqlite3_column_int64(q,0);
            if (owner==d->owner) continue;
            char name[64]; owner_name(name,owner);
            int fd=openat(d->directory,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
            int dead=fd<0 && errno==ENOENT;
            if (fd>=0) { dead=!flock(fd,LOCK_EX|LOCK_NB); if (!dead && errno!=EWOULDBLOCK) r=-errno; }
            else if (!dead) r=-errno;
            if (!r && dead) r=remove(context,owner);
            if (!r && dead) md_ipc_database_discard_lease(d,owner,fd);
            else if (fd>=0) close(fd);
            if (r) break;
        }
        if (!r && step!=SQLITE_DONE) r=md_database_result(step);
    }
    sqlite3_finalize(q); return r;
}
