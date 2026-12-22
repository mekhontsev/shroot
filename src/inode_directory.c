#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "directory_cursor.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The verified directory OFD carries the public position even across cold
 * SCM transfer. F2FS needs offsets below INT32_MAX. */
#define NATIVE_BASE (INT64_C(1)<<30)
/* A direct cookie denotes the end of one hash bucket. Only an intermediate
 * position inside a collision needs the existing large-cookie mapping. */
#define BUCKET_SHIFT 34
#define NATIVE_DIRECT (INT64_C(1)<<(63-BUCKET_SHIFT))
#define NATIVE_MAPPED (NATIVE_BASE+NATIVE_DIRECT)
#define NATIVE_END (INT32_MAX-INT64_C(1))
static int mapped_cookie(struct md_inode_store *s,const char *parent,int64_t value,int encode,int64_t *out) {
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
            if (n<0 || (encode && n>=NATIVE_END-NATIVE_MAPPED)) r=-EOVERFLOW;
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
            if (n<=0 || n>=NATIVE_END-NATIVE_MAPPED) r=-EOVERFLOW;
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
/* A published leaf still belongs to the leaf pass. Use the same identity as
 * publication (also in upper/merged views), never the location of its body.
 * The name orders entries, since several links may share an inode. */
struct leaf_entry {
    uint64_t inode;
    uint64_t key;
    char *name;
};
struct name_block {
    struct name_block *next;
    size_t used;
    char data[8192];
};
struct mdi_directory_batch {
    struct name_block *names;
    struct leaf_entry *entries;
    size_t count,capacity,bytes;
    struct mdi_directory_version version;
    int watch;
};
static void mark_version(struct md_inode_store *s,const struct mdi_node *node,struct mdi_directory_version *v) {
    v->epoch=mdi_cache_epoch(s);
    if (!v->epoch) return;
    strcpy(v->parent,node->id);
    v->children=mdi_cache_dependency(s,MDI_DEP_CHILDREN,node->id,32,NULL,0);
}
static int current(struct md_inode_store *s,const struct mdi_node *node,const struct mdi_directory_version *v) {
    return !s->connection_owner && v->epoch && v->epoch==mdi_cache_epoch(s) && !strcmp(v->parent,node->id)
        && mdi_cache_dependencies_current(s,&v->children,1);
}
static void release_entries(struct mdi_directory_batch *batch) {
    while (batch->names) {
        struct name_block *block=batch->names;
        batch->names=block->next;
        free(block);
    }
    free(batch->entries);
}
void mdi_directory_batch_destroy(struct md_inode_store *s) {
    struct mdi_directory_batch *batch=s->directory_batch;
    if (!batch) return;
    close(batch->watch);
    release_entries(batch);
    free(batch);
    s->directory_batch=NULL;
}
/* Read-ahead is disposable. The store gate covers the scan and watch
 * registration. Any notification (including overflow), SQL mutation or
 * inability to verify the batch sends the reader through fresh enumeration. */
static void retain_batch(struct md_inode_store *s,const struct mdi_node *node,int fd,
        struct mdi_directory_batch *batch) {
    if (s->connection_owner || !mdi_cache_epoch(s) || batch->bytes>4*1024*1024) return;
    int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    if (watch<0) return;
    char path[64];
    snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
    if (inotify_add_watch(watch,path,IN_CREATE|IN_DELETE|IN_MOVE|IN_DELETE_SELF|IN_MOVE_SELF)<0) {
        close(watch); return;
    }
    struct mdi_directory_batch *saved=malloc(sizeof(*saved));
    if (!saved) { close(watch); return; }
    *saved=*batch;
    *batch=(struct mdi_directory_batch){0};
    saved->watch=watch;
    mark_version(s,node,&saved->version);
    mdi_directory_batch_destroy(s);
    s->directory_batch=saved;
}
static struct mdi_directory_batch *cached_batch(struct md_inode_store *s,const struct mdi_node *node) {
    struct mdi_directory_batch *batch=s->directory_batch;
    if (!batch || s->connection_owner) return NULL;
    char event[sizeof(struct inotify_event)+NAME_MAX+1];
    if (current(s,node,&batch->version)
            && read(batch->watch,event,sizeof(event))<0 && errno==EAGAIN) return batch;
    mdi_directory_batch_destroy(s);
    return NULL;
}
static int collect(struct mdi_directory_batch *batch,const char *name,size_t length,uint64_t inode) {
    if (batch->count==batch->capacity) {
        size_t count=batch->capacity ? 2*batch->capacity : 32;
        void *items=realloc(batch->entries,count*sizeof(*batch->entries));
        if (!items) return -ENOMEM;
        batch->entries=items;
        batch->capacity=count;
    }
    if (!batch->names || length+1>sizeof(batch->names->data)-batch->names->used) {
        struct name_block *block=malloc(sizeof(*block));
        if (!block) return -ENOMEM;
        block->used=0; block->next=batch->names; batch->names=block;
    }
    char *copy=batch->names->data+batch->names->used;
    memcpy(copy,name,length); copy[length]=0;
    batch->names->used+=length+1;
    uint64_t hash=UINT64_C(14695981039346656037);
    for (size_t i=0;i<length;++i) hash=(hash^(unsigned char)name[i])*UINT64_C(1099511628211);
    hash=(hash^(hash>>32))*UINT64_C(0x9e3779b185ebca87);
    batch->entries[batch->count++]=(struct leaf_entry){inode,hash&INT64_MAX,copy};
    batch->bytes+=sizeof(struct leaf_entry)+length+1;
    return 0;
}
static int compare_entry(const void *a,const void *b) {
    const struct leaf_entry *left=a,*right=b;
    return left->key!=right->key ? (left->key<right->key ? -1 : 1) : strcmp(left->name,right->name);
}
static void sort_entries(struct leaf_entry *items,size_t count) {
    if (count>24) { qsort(items,count,sizeof(*items),compare_entry); return; }
    for (size_t i=1;i<count;++i) {
        struct leaf_entry item=items[i];
        size_t j=i;
        while (j && compare_entry(&items[j-1],&item)>0) { items[j]=items[j-1]; --j; }
        items[j]=item;
    }
}
static int order_entries(struct mdi_directory_batch *batch) {
    /* Distribute broad directories by the high bits of the same stable key.
     * A skewed bucket falls back to comparison sort, never quadratic work. */
    const size_t count=batch->count;
    struct leaf_entry *sorted=count>=128 ? malloc(count*sizeof(*sorted)) : NULL;
    if (sorted) {
        enum { bits=10, shift=63-bits };
        size_t ends[1<<bits]={0};
        for (size_t i=0;i<count;++i) ++ends[batch->entries[i].key>>shift];
        size_t start=0;
        for (size_t i=0;i<(1<<bits);++i) {
            size_t n=ends[i]; ends[i]=start; start+=n;
        }
        for (size_t i=0;i<count;++i) {
            struct leaf_entry item=batch->entries[i];
            sorted[ends[item.key>>shift]++]=item;
        }
        free(batch->entries);
        batch->entries=sorted;
        start=0;
        for (size_t i=0;i<(1<<bits);++i) {
            sort_entries(sorted+start,ends[i]-start);
            start=ends[i];
        }
    } else sort_entries(batch->entries,count);
    for (size_t i=1;i<batch->count;++i) {
        uint64_t last=batch->entries[i-1].key;
        if (batch->entries[i].key<=last) {
            if (last==INT64_MAX) return -EOVERFLOW;
            batch->entries[i].key=last+1;
        }
    }
    return 0;
}
static int leaf_page(struct md_inode_store *s,const struct mdi_node *node,struct directory_page *page,
        const struct mdi_directory_batch *batch) {
    size_t first=0,limit=batch->count;
    if (page->offset>=NATIVE_BASE) {
        int64_t after;
        if (page->offset<NATIVE_MAPPED)
            after=(int64_t)(((uint64_t)(page->offset-NATIVE_BASE+1)<<BUCKET_SHIFT)-1);
        else {
            int r=mapped_cookie(s,node->id,page->offset,0,&after);
            if (r) return r;
        }
        while (first<limit) {
            size_t mid=first+(limit-first)/2;
            if (batch->entries[mid].key<=(uint64_t)after) first=mid+1;
            else limit=mid;
        }
    }
    for (size_t i=first;!page->full && i<batch->count;++i) {
        const struct leaf_entry *item=batch->entries+i;
        size_t length=strlen(item->name);
        uint64_t bucket=item->key>>BUCKET_SHIFT;
        int64_t next=NATIVE_BASE+bucket;
        if (i+1==batch->count) next=NATIVE_END;
        else if (batch->entries[i+1].key>>BUCKET_SHIFT==bucket) {
            if (page->capacity-page->used<md_directory_record_size(length)) { page->full=1; break; }
            int r=mapped_cookie(s,node->id,item->key,1,&next);
            if (r) return r;
        }
        append_entry(page,item->name,length,item->inode,next,DT_REG);
    }
    return 0;
}
static int catalogue_entries(struct md_inode_store *s,const struct mdi_node *node,
        struct directory_page *page,struct mdi_directory_batch *batch,int64_t through) {
    sqlite3_stmt *q=NULL;
    char prefix[33];
    int r=mdi_leaf_id(s->volume,0,node->scope,prefix);
    if (!r) r=mdi_query_acquire(s,MDI_READDIR,&q);
    if (!r) r=mdi_bind_id(q,1,node->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,through ? 0 : page->offset-2));
    while (!r && !page->full) {
        int rc=mdi_step(s,q);
        if (rc==SQLITE_DONE) break;
        if (rc!=SQLITE_ROW) { r=mdi_sql_failure(rc); break; }
        int64_t key=sqlite3_column_int64(q,0);
        if (through && key>through) break;
        uint64_t inode=sqlite3_column_int64(q,2);
        mode_t kind=sqlite3_column_int(q,3);
        int leaf=0;
        const unsigned char *object=kind==S_IFREG ? sqlite3_column_text(q,4) : NULL;
        if (kind==S_IFREG && (!object || sqlite3_column_bytes(q,4)!=32)) { r=-EIO; break; }
        if (object && !memcmp(prefix,object,16)) {
            char id[33];
            r=mdi_leaf_id(s->volume,inode,node->scope,id);
            if (r) break;
            leaf=!memcmp(id,object,32);
        }
        if (through && !leaf) continue;
        const char *name;
        int length=mdi_borrow_name(q,1,&name);
        if (length<0) { r=length; break; }
        if (leaf) r=collect(batch,name,(size_t)length,inode);
        else if (key<=page->offset-2 || key>=NATIVE_BASE-2) r=-EOVERFLOW;
        else append_entry(page,name,(size_t)length,inode,key+2,md_directory_record_type(kind));
    }
    return mdi_query_release(q,r);
}
static int native_entries(struct mdi_directory_batch *batch,int fd) {
    unsigned char buffer[16384] __attribute__((aligned(8)));
    for (;;) {
        ssize_t count=syscall(SYS_getdents64,fd,buffer,sizeof(buffer));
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
            int r=collect(batch,name,length,entry.inode);
            if (r) return r;
        }
    }
}
static int read_page(struct md_inode_store *s,const struct mdi_node *node,int fd,
        struct directory_page *page) {
    while (page->offset<2) {
        struct mdi_node parent;
        uint64_t inode=node->logical_inode;
        if (page->offset && strcmp(node->id,mdi_root(s))) {
            int r=mdi_node(s,node->parent,&parent);
            if (r) return r;
            inode=parent.logical_inode;
        }
        append_entry(page,page->offset ? ".." : ".",page->offset ? 2 : 1,inode,page->offset+1,DT_DIR);
        if (page->full) break;
    }
    /* A leaf end position is independent of the current storage split. It
     * still performs the physical directory access, but needs no new scan. */
    int ended=page->offset==NATIVE_END;
    struct mdi_directory_batch local={0};
    int64_t start=page->offset;
    struct mdi_directory_batch *batch=!ended && start>=NATIVE_BASE ? cached_batch(s,node) : NULL;
    int r=0;
    if (!ended && !page->full && !batch) {
        /* A contiguous prefix with no deferred names needs no second scan.
         * The memo is about SQL rows only, not about native membership. */
        int clean=start<=2 || (start<NATIVE_BASE && s->directory_prefix.through>=start
            && current(s,node,&s->directory_prefix.version));
        if (start<NATIVE_BASE) r=catalogue_entries(s,node,page,&local,0);
        if (!r && clean && !local.count && page->offset>2) {
            mark_version(s,node,&s->directory_prefix.version);
            s->directory_prefix.through=page->offset;
        }
        if (!r && !page->full && !clean)
            r=catalogue_entries(s,node,page,&local,start>=NATIVE_BASE ? INT64_MAX : start-2);
    }
    if (!r && (ended || batch || page->full || node->mode<0)) {
        /* Preserve the kernel's directory access notification and atime. */
        char buffer[sizeof(struct md_directory_entry)+NAME_MAX+8];
        if (syscall(SYS_getdents64,fd,buffer,sizeof(buffer))<0) r=-errno;
    } else if (!r) r=native_entries(&local,fd);
    if (!r && !ended && !page->full) {
        if (!batch) { batch=&local; r=order_entries(batch); }
        if (!r) r=leaf_page(s,node,page,batch);
        if (!r && batch==&local && page->used && page->offset>=NATIVE_BASE && page->offset!=NATIVE_END)
            retain_batch(s,node,fd,&local);
        if (!r && batch!=&local && (!page->used || page->offset==NATIVE_END)) mdi_directory_batch_destroy(s);
    }
    release_entries(&local);
    return r;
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
    if (!r) {
        /* Borrow the ordered OFD, never reopen a watched directory. Its
         * physical position must not escape into delivery or cancellation. */
        if (before) r=md_directory_seek_exact(fd,0);
        if (!r) r=read_page(s,&node,fd,&page);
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
