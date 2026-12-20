#define _GNU_SOURCE
#include "inode_internal.h"
#include "directory_cursor.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Cookies remain in the shared directory OFD, including across cold SCM
 * transfer. Small native cookies encode directly; large opaque filesystem
 * cookies use a store-wide mapping, never a process-local cursor. Keep the
 * public offset below INT32_MAX: f2fs bounds directory seeks by its maximum
 * file size even though the OFD itself has a signed 64-bit position. */
#define NATIVE_BASE (INT64_C(1)<<30)
#define NATIVE_DIRECT (INT64_C(1)<<29)
#define NATIVE_MAPPED (NATIVE_BASE+NATIVE_DIRECT)
static int cookie(struct md_inode_store *s,const char *parent,int64_t value,int encode,int64_t *out) {
    if (encode && value<0) return -EIO;
    if (encode && value<NATIVE_DIRECT) { *out=NATIVE_BASE+value; return 0; }
    if (!encode && value<NATIVE_MAPPED) { *out=value-NATIVE_BASE; return 0; }
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,encode
        ? "SELECT cookie FROM native_cookies WHERE parent=?1 AND position=?2"
        : "SELECT position FROM native_cookies WHERE parent=?1 AND cookie=?2",&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,encode ? value : value-NATIVE_MAPPED));
    if (!r) {
        int rc=mdi_step(s,q);
        if (rc!=SQLITE_ROW) r=rc==SQLITE_DONE ? -ENOENT : mdi_sql_failure(rc);
        else {
            int64_t n=sqlite3_column_int64(q,0);
            if (n<0 || (encode && n>=INT32_MAX-NATIVE_MAPPED)) r=-EOVERFLOW;
            else *out=encode ? NATIVE_MAPPED+n : n;
        }
    }
    sqlite3_finalize(q);
    if (r==-ENOENT && encode) {
        r=mdi_prepare(s,"INSERT INTO native_cookies(parent,position) VALUES(?1,?2)",&q);
        if (!r) r=mdi_bind_id(q,1,parent);
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,value));
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        sqlite3_finalize(q);
        if (!r) {
            int64_t n=sqlite3_last_insert_rowid(s->db);
            if (n<=0 || n>=INT32_MAX-NATIVE_MAPPED) r=-EOVERFLOW;
            else *out=NATIVE_MAPPED+n;
        }
    }
    return r==-ENOENT ? -EINVAL : r;
}
static int directory(struct md_inode_store *s, int fd, struct mdi_node *node, int require_attached) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -errno;
    if (flags & O_PATH) return -EBADF;
    if (require_attached && s->statistics) ++s->statistics->membership_queries;
    int r=mdi_fd(s,fd,node);
    if (r) return r;
    if (node->kind!=S_IFDIR) return -ENOTDIR;
    return require_attached && !node->attached ? -ENOENT : 0;
}
struct directory_page {
    char *data;
    size_t capacity,used;
    int64_t offset;
    int full;
};
static void append_entry(struct directory_page *page,const char *name,size_t length,
        uint64_t inode,int64_t next,uint8_t type) {
    size_t n=md_directory_record_write(page->data+page->used,page->capacity-page->used,
        name,length,inode,next,type);
    if (n) {
        page->used+=n;
        page->offset=next;
    }
    page->full=!n || page->capacity-page->used<md_directory_record_size(1);
}
static int catalogue_entries(struct md_inode_store *s,const struct mdi_node *node,struct directory_page *page) {
    while (page->offset<2) {
        struct mdi_node parent;
        uint64_t inode=node->logical_inode;
        if (page->offset && strcmp(node->id,mdi_root(s))) {
            int r=mdi_node(s,node->parent,&parent);
            if (r) return r;
            inode=parent.logical_inode;
        }
        append_entry(page,page->offset ? ".." : ".",page->offset ? 2 : 1,inode,page->offset+1,DT_DIR);
        if (page->full) return 0;
    }
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_READDIR,&q);
    if (!r) r=mdi_bind_id(q,1,node->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,page->offset-2));
    while (!r && !page->full) {
        int rc=mdi_step(s,q);
        if (rc==SQLITE_DONE) break;
        if (rc!=SQLITE_ROW) { r=mdi_sql_failure(rc); break; }
        const char *name;
        int length=mdi_borrow_name(q,1,&name);
        if (length<0) { r=length; break; }
        int64_t key=sqlite3_column_int64(q,0);
        if (key<=page->offset-2 || key>=NATIVE_BASE-2) { r=-EOVERFLOW; break; }
        append_entry(page,name,(size_t)length,(uint64_t)sqlite3_column_int64(q,2),key+2,
            md_directory_record_type(sqlite3_column_int(q,3)));
    }
    return mdi_query_release(q,r);
}
static int native_entries(struct md_inode_store *s,const struct mdi_node *node,int fd,
        struct directory_page *page) {
    unsigned char buffer[16384] __attribute__((aligned(8)));
    /* A catalogue-only page still accesses the directory. Let the kernel own
     * atime and notify all observers; no physical name belongs in that page. */
    if (page->full || node->mode<0)
        return syscall(SYS_getdents64,fd,buffer,md_directory_record_size(NAME_MAX))<0 ? -errno : 0;
    for (;;) {
        /* Look ahead only far enough to skip the physical dots and decide
         * whether the next leaf fits, even for an empty guest buffer. */
        size_t want=page->capacity-page->used+2*md_directory_record_size(2)+md_directory_record_size(NAME_MAX);
        ssize_t count=syscall(SYS_getdents64,fd,buffer,want<sizeof(buffer) ? want : sizeof(buffer));
        if (count<=0) return count<0 ? -errno : 0;
        for (size_t at=0;at<(size_t)count;) {
            struct md_directory_entry entry;
            size_t length=md_directory_record_read(buffer+at,(size_t)count-at,&entry);
            if (!length || length>NAME_MAX) return -EIO;
            const char *name=(const char *)buffer+at+offsetof(struct md_directory_entry,name);
            at+=entry.size;
            if (!strcmp(name,".") || !strcmp(name,"..")) continue;
            int regular=entry.type==DT_REG;
            if (entry.type==DT_UNKNOWN) {
                struct stat st;
                if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
                regular=S_ISREG(st.st_mode);
            }
            if (!regular) return -EIO;
            /* Do not allocate a persistent cookie for an undeliverable name. */
            if (page->capacity-page->used<md_directory_record_size(length)) { page->full=1; return 0; }
            int64_t next;
            int r=cookie(s,node->id,entry.next,1,&next);
            if (r) return r;
            append_entry(page,name,length,entry.inode,next,DT_REG);
            if (page->full) return 0;
        }
    }
}
int64_t md_inode_seekdir(struct md_inode_store *s, int fd, int64_t offset, int whence) {
    if (whence != SEEK_SET && whence != SEEK_CUR) return -EINVAL;
    int r = mdi_begin(s, 0); if (r) return r;
    struct mdi_node node; r = directory(s, fd, &node, 0);
    r = mdi_finish(s, r);
    if (r) return r;
    off_t result = lseek(fd, offset, whence);
    return result < 0 ? -errno : result;
}
static ssize_t read_entries(struct md_inode_store *s, int fd, void *out, size_t capacity,
        int (*deliver)(void *, const void *, size_t), void *context, int64_t *next) {
    if (!out) return -EFAULT;
    if (capacity > INT_MAX) return -EINVAL;
    int r = mdi_begin(s, 0); if (r) return r;
    struct mdi_node node;
    r = directory(s, fd, &node, 1);
    struct directory_page page={.data=out,.capacity=capacity};
    if (!r && (page.offset=lseek(fd,0,SEEK_CUR))<0) r=-errno;
    const int64_t before=page.offset;
    int64_t position=0;
    if (!r && before<NATIVE_BASE) r=catalogue_entries(s,&node,&page);
    else if (!r && node.mode>=0) r=cookie(s,node.id,before,0,&position);
    if (!r) {
        /* Borrow the ordered OFD, never reopen a watched directory. Its
         * physical position must not escape into delivery or cancellation. */
        if (position!=before) r=md_directory_seek_exact(fd,position);
        if (!r) r=native_entries(s,&node,fd,&page);
        int restore=md_directory_seek_exact(fd,before);
        if (restore) r=restore;
        if (!r && page.full && !page.used) r=-EINVAL;
    }
    r = mdi_finish(s, r);
    if (!r && deliver) r=deliver(context,out,page.used);
    if (!r && next) *next=page.offset;
    else if (!r && page.used) r=md_directory_seek_exact(fd,page.offset);
    return r ? r : (ssize_t)page.used;
}
ssize_t md_inode_getdents_prepare(struct md_inode_store *s, int fd, void *out, size_t capacity, int64_t *next) {
    if (!next) return -EINVAL;
    return read_entries(s,fd,out,capacity,NULL,NULL,next);
}
ssize_t md_inode_getdents_deliver(struct md_inode_store *s, int fd, void *out, size_t capacity,
        int (*deliver)(void *, const void *, size_t), void *context) {
    return read_entries(s,fd,out,capacity,deliver,context,NULL);
}
ssize_t md_inode_getdents(struct md_inode_store *s, int fd, void *out, size_t capacity) {
    return md_inode_getdents_deliver(s, fd, out, capacity, NULL, NULL);
}
