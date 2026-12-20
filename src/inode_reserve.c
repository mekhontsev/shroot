#define _GNU_SOURCE
#include "inode_internal.h"
#include "file_open.h"
#include "host_open.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

static int refill(struct md_inode_store *s) {
    char ids[MDI_RESERVE_BATCH][33];
    unsigned target=s->reserve_batch ? s->reserve_batch : MDI_RESERVE_INITIAL;
    int r=0;
    unsigned count=0;
    for (;count<target && !r;++count) {
        r=mdi_random_id(ids[count]);
        int fd=r ? -1 : openat(s->objects,ids[count],O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
        if (!r && fd<0) {
            r=-errno;
            if (count && (r==-ENOSPC || r==-EDQUOT)) { r=0; break; }
        }
        if (!r) r=mdi_sync(s,fd);
        if (fd>=0 && close(fd) && !r) r=-errno;
    }
    /* Persist every dentry before any inventory row can reach the WAL, even
     * through cache spill or an unrelated checkpoint. Failed refills orphan
     * only unpublished files; exclusive maintenance can collect them. */
    if (!r) r=mdi_sync(s,s->objects);
    for (unsigned i=0;i<count && !r;++i) {
        sqlite3_stmt *q=NULL;
        r=mdi_query_acquire(s,MDI_RESERVE_ADD,&q);
        if (!r) r=mdi_bind_id(q,1,ids[i]);
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        r=mdi_query_release(q,r);
    }
    /* Repeated depletion justifies more speculative work. A new connection
     * still consumes any durable inventory left by an earlier writer first. */
    if (!r) s->reserve_batch=count>=MDI_RESERVE_BATCH/2 ? MDI_RESERVE_BATCH : count*2;
    return r;
}
static int first(struct md_inode_store *s,char id[33]) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_RESERVE_FIRST,&q);
    if (!r) {
        int rc=mdi_step(s,q);
        if (rc==SQLITE_DONE) r=-ENOENT;
        else if (rc!=SQLITE_ROW) r=mdi_sql_failure(rc);
        else r=mdi_read_id(q,0,id);
    }
    return mdi_query_release(q,r);
}
static int clear_attributes(int fd) {
    char names[65536];
    ssize_t size=flistxattr(fd,names,sizeof(names));
    if (size<0) return errno==ENOTSUP ? 0 : -errno;
    for (ssize_t i=0;i<size;) {
        size_t n=strnlen(names+i,(size_t)(size-i));
        if (!n || n==(size_t)(size-i)) return -EIO;
        /* The host owns its SELinux label, not a previous logical guest file. */
        if (strcmp(names+i,"security.selinux") && fremovexattr(fd,names+i)) return -errno;
        i+=(ssize_t)n+1;
    }
    return 0;
}
static int claim(struct md_inode_store *s,const char *id,const struct stat *st) {
    if (!S_ISREG(st->st_mode) || st->st_nlink!=1 || st->st_dev!=s->lifetime->device) return -EIO;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_RESERVE_TAKE,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,(sqlite3_int64)s->volume));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,3,(sqlite3_int64)st->st_ino));
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    if (!r && !sqlite3_changes(s->db)) r=-EIO;
    return mdi_query_release(q,r);
}
int mdi_reserve_file(struct md_inode_store *s,char id[33],int flags,mode_t mode,struct stat *st) {
    int r=first(s,id);
    if (r==-ENOENT) { r=refill(s); if (!r) r=first(s,id); }
    if (r) return r;
    int pin=openat(s->objects,id,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin<0) return -errno;
    r=fstat(pin,st) ? -errno : claim(s,id,st);
    /* A lost, unsynced claim may reappear after power failure. Only the
     * admitted body may be reset, even if its name changes during fill. */
    if (!r && (st->st_mode&0600)!=0600) r=(int)md_host_chmod_fd(pin,0600);
    if (!r && st->st_size && !(flags&O_ACCMODE)) {
        int reset=md_open_pinned(pin,O_WRONLY|O_TRUNC);
        if (reset<0) r=reset;
        else if (close(reset)) r=-errno;
    }
    /* A procfs reopen cannot preserve the caller's O_NOFOLLOW. */
    int fd=r ? r : (flags&O_NOFOLLOW) ? mdi_open_created(s,id,flags,st)
        : md_open_pinned(pin,flags&~O_TRUNC);
    close(pin);
    if (fd<0) return fd;
    if (st->st_size && (flags&O_ACCMODE) && ftruncate(fd,0)) r=-errno;
    if (!r) r=clear_attributes(fd);
    if (!r && futimens(fd,NULL)) r=-errno;
    if (!r && (st->st_mode&07777)!=mode && fchmod(fd,mode)) r=-errno;
    if (r) close(fd);
    return r ? r : fd;
}
