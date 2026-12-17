#define _GNU_SOURCE
#include "inode_internal.h"
#include "storage_database.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/stat.h>

/* Birth time, when the filesystem exposes it, helps distinguish a directory
 * on a different filesystem with coincident inode numbers. Unlike ctime it
 * does not change on rename or ordinary writes. It is never required for IO. */
static sqlite3_int64 birth(int fd) {
    struct statx st;
    if (syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_BTIME,&st) || !(st.stx_mask&STATX_BTIME)) return 0;
    return (sqlite3_int64)((uint64_t)st.stx_btime.tv_sec*1000000000+st.stx_btime.tv_nsec);
}
int mdi_volume_check_root(struct md_inode_store *s,int enroll) {
    struct stat objects;
    if (fstat(s->objects,&objects)) return -errno;
    if (objects.st_dev!=s->lifetime->device) return -ESTALE;
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT (SELECT value FROM properties WHERE key='volume-root'),"
        "(SELECT value FROM properties WHERE key='volume-objects'),"
        "(SELECT value FROM properties WHERE key='volume-birth')",&q);
    int missing=0;
    sqlite3_int64 stamp=birth(s->objects);
    if (!r) {
        int next=mdi_step(s,q);
        if (next!=SQLITE_ROW) r=mdi_sql_failure(next);
        else {
            missing=sqlite3_column_type(q,0)==SQLITE_NULL;
            if (missing!=(sqlite3_column_type(q,1)==SQLITE_NULL)
                    || missing!=(sqlite3_column_type(q,2)==SQLITE_NULL)) r=-EIO;
            else if (!missing && ((ino_t)sqlite3_column_int64(q,0)!=s->lifetime->inode
                    || (ino_t)sqlite3_column_int64(q,1)!=objects.st_ino
                    || (stamp && sqlite3_column_int64(q,2) && stamp!=sqlite3_column_int64(q,2)))) r=-ESTALE;
        }
    }
    sqlite3_finalize(q); q=NULL;
    if (!r && missing && enroll) {
        r=mdi_prepare(s,"INSERT INTO properties VALUES('volume-root',?1),('volume-objects',?2),('volume-birth',?3)",&q);
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,1,(sqlite3_int64)s->lifetime->inode));
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,(sqlite3_int64)objects.st_ino));
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,3,stamp));
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        sqlite3_finalize(q);
    }
    return r;
}

/* A FIFO/socket can retain a directory without retaining any regular body.
 * Its channel ID belongs to the originating catalogue, not to this store. */
static int channel_witness(struct md_inode_store *s,int id,int fd,dev_t live) {
    char channel[33];
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT channel FROM inode_channels WHERE scope=?1 AND source=?2 LIMIT 1",&q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,id));
    if (!r) {
        int next=mdi_step(s,q);
        r=next==SQLITE_ROW ? mdi_read_id(q,0,channel) : next==SQLITE_DONE ? -ENODATA : mdi_sql_failure(next);
    }
    sqlite3_finalize(q); q=NULL;
    if (r) return r;
    int parent=openat(fd,"..",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (parent<0) return -errno;
    sqlite3 *db=NULL;
    r=md_database_open_readonly(parent,"namespace.db",&db);
    if (!r) r=md_database_error(db,sqlite3_prepare_v2(db,
        "SELECT o.backing,o.inode FROM inode_channels c JOIN objects o ON o.object=c.object "
        "WHERE c.channel=?1 AND c.source=0 AND o.source=0 LIMIT 1",-1,&q,NULL));
    if (!r) r=mdi_bind_id(q,1,channel);
    if (!r) {
        int next=md_database_step(q);
        if (next!=SQLITE_ROW) r=next==SQLITE_DONE ? -ESTALE : next;
        else {
            char name[33]; struct stat backing;
            r=mdi_read_id(q,0,name);
            if (!r && (fstatat(fd,name,&backing,AT_SYMLINK_NOFOLLOW) || !S_ISREG(backing.st_mode)
                    || backing.st_dev!=live || backing.st_ino!=(ino_t)sqlite3_column_int64(q,1))) r=-ESTALE;
        }
    }
    sqlite3_finalize(q); sqlite3_close(db); close(parent);
    return r;
}

/* If neither the kernel number nor an admitted volume authenticates an old
 * source row, check a distinct persisted backing in the pinned directory.
 * The normal same-volume reboot never needs this query. */
int mdi_volume_source(struct md_inode_store *s,int id,int fd,dev_t label,const struct stat *st) {
    dev_t known;
    if (!mdi_volume_live(s,label,&known) && known==st->st_dev) return 0;
    if (label==s->volume && label!=st->st_dev) return -ESTALE;
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT backing,device,inode FROM backings WHERE scope=?1 AND source=?2 LIMIT 1",&q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,id));
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) {
            dev_t canonical;
            if (mdi_volume_label(s,st->st_dev,&canonical)) canonical=label;
            r=channel_witness(s,id,fd,st->st_dev);
            if (r==-ENODATA) r=label==st->st_dev && label==canonical ? 0 : -ESTALE;
            if (!r) r=mdi_volume_admit(s,canonical,st->st_dev);
        } else if (next!=SQLITE_ROW) r=mdi_sql_failure(next);
        else {
            char name[33]; struct stat backing;
            r=mdi_read_id(q,0,name);
            dev_t body=(dev_t)sqlite3_column_int64(q,1);
            if (!r && ((body!=label && label!=st->st_dev && st->st_dev!=s->lifetime->device)
                    || fstatat(fd,name,&backing,AT_SYMLINK_NOFOLLOW) || !S_ISREG(backing.st_mode)
                    || backing.st_dev!=st->st_dev || backing.st_ino!=(ino_t)sqlite3_column_int64(q,2))) r=-ESTALE;
            if (!r) r=mdi_volume_admit(s,body,st->st_dev);
        }
    }
    sqlite3_finalize(q);
    return r;
}

int mdi_volume_label(const struct md_inode_store *s,dev_t live,dev_t *label) {
    if (live==s->lifetime->device) { *label=s->volume; return 0; }
    for (unsigned i=0;i<s->lifetime->external_count;++i)
        if (s->lifetime->external[i].live==live) { *label=s->lifetime->external[i].label; return 0; }
    return -EXDEV;
}
int mdi_volume_live(const struct md_inode_store *s,dev_t label,dev_t *live) {
    if (label==s->volume) { *live=s->lifetime->device; return 0; }
    for (unsigned i=0;i<s->lifetime->external_count;++i)
        if (s->lifetime->external[i].label==label) { *live=s->lifetime->external[i].live; return 0; }
    return -ESTALE;
}
dev_t mdi_volume_new(const struct md_inode_store *s,dev_t live) {
    dev_t label;
    if (!mdi_volume_label(s,live,&label)) return label;
    label=live;
    dev_t used;
    while (!mdi_volume_live(s,label,&used)) ++label;
    return label;
}
int mdi_volume_admit(struct md_inode_store *s,dev_t label,dev_t live) {
    dev_t known;
    if (!mdi_volume_live(s,label,&known)) return known==live ? 0 : -ESTALE;
    if (!mdi_volume_label(s,live,&known)) return -ESTALE;
    if (s->lifetime->external_count>=MDI_SOURCES) return -EOVERFLOW;
    int r=mdi_source_changing(s,0);
    if (r) return r;
    void *p=realloc(s->lifetime->external,(s->lifetime->external_count+1)*sizeof(*s->lifetime->external));
    if (!p) return -ENOMEM;
    s->lifetime->external=p;
    s->lifetime->external[s->lifetime->external_count++]=(struct mdi_volume){label,live};
    mdi_cache_invalidate(s);
    return 0;
}
int mdi_volume_open(struct md_inode_store *s) {
    /* This local directory already anchors every format-17 catalogue. Its
     * indexed row fixes the volume label; the pinned directory fixes st_dev. */
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT b.device,b.inode FROM backings b JOIN objects o ON o.object=b.object "
        "WHERE b.scope='" MDI_ROOT "' AND b.backing='" MDI_ROOT "' AND b.source=0 AND b.object=b.scope "
        "AND o.kind=16384 AND o.parent=o.object",&q);
    if (!r) {
        int next=mdi_step(s,q);
        if (next!=SQLITE_ROW) r=next==SQLITE_DONE ? -ESTALE : mdi_sql_failure(next);
        else {
            struct stat st;
            if (fstatat(s->objects,MDI_ROOT,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
            else if (!S_ISDIR(st.st_mode) || st.st_dev!=s->lifetime->device
                    || st.st_ino!=(ino_t)sqlite3_column_int64(q,1)) r=-ESTALE;
            else s->volume=(dev_t)sqlite3_column_int64(q,0);
        }
    }
    sqlite3_finalize(q);
    return r;
}
