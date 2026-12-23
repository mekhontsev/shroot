#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "file_capability.h"
#include "host_open.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

struct import_frame {
    DIR *source;
    struct stat initial;
    struct mdi_node target;
    /* A new private directory needs a catalogue identity only on
     * encountering its first exception. The FD owns all ordinary IO. */
    char route[NAME_MAX+34];
    int source_fd, destination;
    unsigned acls;
    size_t path_bytes;
    struct import_frame *parent;
};
struct importer {
    struct md_inode_store *store;
    const struct md_inode_import_limits *limits;
    struct md_inode_import_result result;
    sqlite3_stmt *lookup, *insert;
    _Alignas(struct md_acl) unsigned char buffer[65536];
};
static int same(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode
        && a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_size == b->st_size
        && a->st_nlink == b->st_nlink && a->st_mtim.tv_sec == b->st_mtim.tv_sec
        && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec && a->st_ctim.tv_sec == b->st_ctim.tv_sec
        && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static int attributes(int fd,const char *symlink_path,unsigned *acls,unsigned char *capability,size_t *size) {
    char names[256];
    ssize_t n=symlink_path ? llistxattr(symlink_path,names,sizeof(names)) : flistxattr(fd,names,sizeof(names));
    if (n<0) return errno==ERANGE ? -ENOTSUP : -errno;
    for (size_t offset=0;offset<(size_t)n;) {
        const char *name=names+offset;
        size_t length=strnlen(name,(size_t)n-offset);
        if (length==(size_t)n-offset) return -EIO;
        offset+=length+1;
        if (!strcmp(name,"security.selinux")) continue;
        unsigned kind=md_acl_kind(name);
        if (kind && acls) *acls|=kind;
        else if (capability && !strcmp(name,MD_FILE_CAPABILITY_NAME)) {
            ssize_t bytes=fgetxattr(fd,name,capability,MD_FILE_CAPABILITY_MAX);
            if (bytes<0) return -errno;
            if (!md_file_capability_valid(capability,bytes)) return -EINVAL;
            *size=(size_t)bytes;
        } else return -ENOTSUP;
    }
    return 0;
}
static int native_metadata(struct importer *i,int fd,const struct stat *source) {
    if (!i->limits->preserve_ownership && fchmod(fd,source->st_mode&01777)) return -errno;
    struct timespec times[2]={source->st_atim,source->st_mtim};
    return futimens(fd,times) ? -errno : 0;
}
static int metadata(struct importer *i,const struct mdi_node *node,int source,int destination,
        const struct stat *st,unsigned acls) {
    int r=0;
    if (!node) {
        if (acls || !i->limits->preserve_ownership) return -EIO;
    } else if (i->limits->preserve_ownership)
        r=mdi_metadata(i->store,node,st->st_uid,st->st_gid,st->st_mode&07777);
    else if (node->kind==S_IFIFO)
        r=mdi_metadata(i->store,node,node->uid,node->gid,st->st_mode&01777);
    if (!r && destination>=0) {
        r=native_metadata(i,destination,st);
        if (!r) r=mdi_sync(i->store,destination);
    }
    if (r || !acls) return r;
    if (!i->limits->preserve_ownership) return -ENOTSUP;
    for (unsigned kind=MD_ACL_ACCESS;kind<=MD_ACL_DEFAULT;kind++) {
        if (!(acls&kind)) continue;
        const char *name=kind==MD_ACL_ACCESS ? MD_ACL_ACCESS_NAME : MD_ACL_DEFAULT_NAME;
        ssize_t size=fgetxattr(source,name,i->buffer,sizeof(i->buffer));
        if (size<0) return errno==ENODATA ? -ESTALE : -errno;
        r=mdi_acl_store(i->store,node,kind,i->buffer,(size_t)size);
        if (r) return r;
    }
    return 0;
}
static int overlap(int descendant, const struct stat *start, const struct stat *ancestor) {
    int fd = descendant;
    struct stat current = *start;
    int r = 0;
    for (;;) {
        struct stat parent;
        if (current.st_dev == ancestor->st_dev && current.st_ino == ancestor->st_ino) { r = -EINVAL; break; }
        int next = openat(fd, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (next < 0) { r = -errno; break; }
        if (fstat(next, &parent)) { r = -errno; close(next); break; }
        if (fd != descendant) close(fd);
        fd = next;
        if (current.st_dev == parent.st_dev && current.st_ino == parent.st_ino) break;
        current = parent;
    }
    if (fd != descendant) close(fd);
    return r;
}
/* The same inode can be exposed through multiple mounts even when st_nlink
 * is one. Keep its snapshot until this transaction ends. */
static int origin(struct importer *i, const struct stat *st, char object[NAME_MAX+34], int insert) {
    sqlite3_stmt *q = insert ? i->insert : i->lookup;
    int r = mdi_sql_error(sqlite3_bind_int64(q, 1, (sqlite3_int64)st->st_dev));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 2, (sqlite3_int64)st->st_ino));
    if (!r && insert) r = mdi_sql_error(sqlite3_bind_blob(q,3,object,strlen(object),SQLITE_STATIC));
    if (!r && insert) r = mdi_sql_error(sqlite3_bind_blob(q, 4, st, sizeof(*st), SQLITE_STATIC));
    if (!r) {
        int rc = mdi_step(i->store, q);
        if (insert) r = rc == SQLITE_DONE ? 0 : mdi_sql_failure(rc);
        else if (rc == SQLITE_DONE) r = -ENOENT;
        else if (rc != SQLITE_ROW) r = mdi_sql_failure(rc);
        else {
            struct stat original;
            const void *snapshot = sqlite3_column_blob(q, 1);
            if (!snapshot || sqlite3_column_bytes(q, 1) != sizeof(original)) r = -EIO;
            else {
                memcpy(&original, snapshot, sizeof(original));
                if (!same(st, &original)) r = -ESTALE;
                else {
                    int n=sqlite3_column_bytes(q,0);
                    const void *value=sqlite3_column_blob(q,0);
                    if (!value || n<32 || n>=NAME_MAX+34 || memchr(value,0,n)) r=-EIO;
                    else { memcpy(object,value,n); object[n]=0; }
                }
            }
        }
    }
    return mdi_query_release(q,r);
}
static int push(struct import_frame **stack, int source, int destination,
        const struct stat *st, const struct mdi_node *node,const char *route,size_t path_bytes,unsigned acls) {
    struct import_frame *frame = calloc(1, sizeof(*frame));
    if (!frame) return -ENOMEM;
    frame->source = fdopendir(source);
    if (!frame->source) { int r = -errno; free(frame); return r; }
    frame->initial = *st; frame->source_fd = source; frame->destination = destination;
    if (route) strcpy(frame->route,route);
    else frame->target=*node;
    frame->acls=acls; frame->path_bytes = path_bytes; frame->parent = *stack; *stack = frame;
    return 0;
}
static void pop(struct import_frame **stack) {
    struct import_frame *frame = *stack; *stack = frame->parent;
    closedir(frame->source); if (frame->destination >= 0) close(frame->destination);
    free(frame);
}
struct file_copy {
    struct importer *importer;
    int source;
    const struct stat *st;
};
static int copy_file(int destination,const void *context) {
    const struct file_copy *copy=context;
    struct importer *i=copy->importer;
    int r=mdi_copy_data(copy->source,destination,copy->st->st_size,i->buffer,sizeof(i->buffer));
    return r ? r : native_metadata(i,destination,copy->st);
}
static int catalogue_parent(struct importer *i,struct import_frame *frame) {
    if (!*frame->route) return 0;
    int r=mdi_leaf_import_resolve(i->store,frame->route,&frame->target,0);
    if (!r) *frame->route=0;
    return r;
}
/* The already visible destination root cannot be rolled back by SQLite.
 * Stage native names only below this transaction's own new directories. */
static int private_child(struct importer *i,struct import_frame *frame,const char *name,
        const struct stat *st,char route[NAME_MAX+34]) {
    struct md_inode_store *s=i->store;
    if (frame->destination<0 || !i->limits->preserve_ownership || !s->native_files || s->identity) return 0;
    mode_t kind=st->st_mode&S_IFMT;
    if (kind!=S_IFREG && !mdi_native_tree_eligible(s->tree_owner,kind,st->st_uid,st->st_gid,st->st_mode&07777))
        return 0;
    const char *parent=*frame->route ? frame->route : frame->target.backing;
    if (mdi_native_child(route,NAME_MAX+34,parent,name)) {
        /* An alias may already have published a prefix. Resolve the
         * current anchor only on overflow, using the retained directory. */
        int r=mdi_fd(s,frame->destination,&frame->target);
        if (!r) r=mdi_leaf_anchor_import(s,&frame->target,name);
        if (r) return r;
        if (frame->target.native) strcpy(frame->route,frame->target.backing);
        else *frame->route=0;
        r=mdi_native_child(route,NAME_MAX+34,frame->target.backing,name);
        if (r) return r;
    }
    return 1;
}
static int open_source(int parent,const char *name,const struct stat *expected) {
    int flags=S_ISDIR(expected->st_mode) ? O_DIRECTORY : O_NONBLOCK;
    int fd=openat(parent,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|flags);
    if (fd<0) return -errno;
    struct stat actual;
    int r=fstat(fd,&actual) ? -errno : !same(expected,&actual) ? -ESTALE : 0;
    if (r) close(fd);
    return r ? r : fd;
}
static int regular_file(struct file_copy *copy,struct import_frame *frame,const char *name,
        int explicit_attributes,struct mdi_node *node,char route[NAME_MAX+34]) {
    struct importer *i=copy->importer;
    const struct stat *st=copy->st;
    if (st->st_size<0 || (uint64_t)st->st_size>i->limits->bytes-i->result.bytes) return -EFBIG;
    int direct=explicit_attributes ? 0 : private_child(i,frame,name,st,route);
    if (direct<0) return direct;
    int r;
    if (direct) {
        int fd=mdi_native_import_file(i->store->file_owner,frame->destination,name,
            st->st_uid,st->st_gid,st->st_mode&07777,true);
        if (fd<0) return fd;
        r=copy_file(fd,copy);
        if (!r) r=mdi_sync(i->store,fd);
        if (close(fd) && !r) r=-errno;
    } else r=mdi_allocate_filled(i->store,NULL,node,copy_file,copy);
    if (!r) i->result.bytes+=(uint64_t)st->st_size;
    return r;
}
static int new_leaf(struct importer *i,struct import_frame *frame,const char *name,const struct stat *st,
        char object[NAME_MAX+34]) {
    int parent=frame->source_fd;
    int source=-1, destination=-1, r=0;
    struct mdi_node node;
    unsigned char capability[MD_FILE_CAPABILITY_MAX];
    size_t capability_size=0;
    unsigned acls=0;
    if (S_ISLNK(st->st_mode)) {
        char target[PATH_MAX],proc[64+NAME_MAX];
        r=md_descriptor_at(proc,sizeof(proc),0,parent,name);
        if (r) return r;
        r=attributes(-1,proc,NULL,NULL,NULL);
        if (r) return r;
        ssize_t n=readlinkat(parent,name,target,sizeof(target));
        if (n<0) return -errno;
        if ((size_t)n>=sizeof(target)) return -ENAMETOOLONG;
        target[n]=0;
        struct timespec times[2]={st->st_atim,st->st_mtim};
        int direct=private_child(i,frame,name,st,object);
        if (direct<0) return direct;
        if (direct) return symlinkat(target,frame->destination,name) ||
            utimensat(frame->destination,name,times,AT_SYMLINK_NOFOLLOW) ? -errno : 0;
        r=mdi_allocate(i->store,S_IFLNK,0600,0,target,NULL,&node,&destination);
        if (!r && utimensat(i->store->objects,node.id,times,AT_SYMLINK_NOFOLLOW)) r=-errno;
    } else {
        source=open_source(parent,name,st);
        if (source<0) return source;
        r=attributes(source,NULL,&acls,capability,&capability_size);
        if (!r && S_ISREG(st->st_mode))
            r=regular_file(&(struct file_copy){i,source,st},frame,name,acls || capability_size,&node,object);
        else if (!r) r=mdi_allocate(i->store,S_IFIFO,0600,O_RDWR,NULL,NULL,&node,&destination);
    }
    if (!r && !*object) r=metadata(i,&node,source,destination,st,acls);
    if (!r && capability_size) r=mdi_file_capability(i->store,&node,capability,capability_size);
    if (source>=0) close(source);
    if (destination>=0 && close(destination) && !r) r=-errno;
    if (!r && !*object) memcpy(object,node.id,33);
    return r;
}
static int leaf(struct importer *i,struct import_frame *frame,const char *name,const struct stat *st) {
    char object[NAME_MAX+34]={0};
    int r=origin(i,st,object,0);
    if (!r) {
        if (object[32]) {
            struct mdi_node node;
            r=mdi_leaf_import_resolve(i->store,object,&node,1);
            if (!r) memcpy(object,node.id,33);
        }
        ++i->result.aliases;
    }
    else if (r==-ENOENT) {
        r=new_leaf(i,frame,name,st,object);
        if (!r) r=origin(i,st,object,1);
    }
    struct stat after;
    if (!r && fstatat(frame->source_fd,name,&after,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r && !same(st,&after)) r=-ESTALE;
    if (r || object[32]) return r;
    r=catalogue_parent(i,frame);
    return r ? r : mdi_add_name(i->store,frame->target.id,name,object);
}
int md_inode_import_tree(struct md_inode_store *s, int source_fd,
        const struct md_inode_import_limits *limits, struct md_inode_import_result *out) {
    if (!s || !limits || !out) return -EFAULT;
    memset(out, 0, sizeof(*out));
    if (!limits->bytes || !limits->entries) return -EINVAL;
    struct stat root, storage;
    if (fstat(source_fd, &root) || fstat(s->objects, &storage)) return -errno;
    if (!S_ISDIR(root.st_mode)) return -ENOTDIR;
    int r = overlap(s->objects, &storage, &root);
    if (!r) r = overlap(source_fd, &root, &storage);
    if (r) return r;
    struct importer *i = calloc(1, sizeof(*i)); if (!i) return -ENOMEM;
    i->store = s; i->limits = limits;
    r = mdi_begin(s, 1); if (r) { free(i); return r; }
    struct mdi_node node; r = mdi_node(s, MDI_ROOT, &node);
    if (!r) { int empty = mdi_empty(s, &node); if (empty != 1) r = empty < 0 ? empty : -ENOTEMPTY; }
    if (!r) r = mdi_sql(s, "CREATE TEMP TABLE imported(device INTEGER,inode INTEGER,object BLOB,snapshot BLOB,"
        "PRIMARY KEY(device,inode)) WITHOUT ROWID");
    if (!r) r = mdi_prepare(s,"SELECT object,snapshot FROM temp.imported WHERE device=?1 AND inode=?2",&i->lookup);
    if (!r) r = mdi_prepare(s,"INSERT INTO temp.imported VALUES(?1,?2,?3,?4)",&i->insert);
    int batching=0;
    if (!r) { r=mdi_sync_batch_begin(s); batching=!r; }
    struct import_frame *stack = NULL;
    int fd = -1;
    if (!r && (fd = openat(source_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0) r = -errno;
    unsigned root_acls=0;
    if (!r) r = attributes(fd, NULL, &root_acls, NULL, NULL);
    /* Each child contributes its leading slash and name. */
    if (!r) r = push(&stack, fd, -1, &root, &node,NULL,0,root_acls);
    if (r && fd >= 0) close(fd);
    while (!r && stack) {
        errno = 0;
        struct dirent *entry = readdir(stack->source);
        if (!entry) {
            if (errno) { r = -errno; break; }
            struct stat actual;
            r=metadata(i,*stack->route ? NULL : &stack->target,stack->source_fd,stack->destination,
                &stack->initial,stack->acls);
            if (!r && fstat(stack->source_fd, &actual)) r = -errno;
            if (!r && !same(&stack->initial, &actual)) r = -ESTALE;
            pop(&stack); continue;
        }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (++i->result.entries > limits->entries) { r = -EFBIG; break; }
        size_t path_bytes = stack->path_bytes + strlen(entry->d_name)+1;
        if (path_bytes >= PATH_MAX) { r = -ENAMETOOLONG; break; }
        struct stat st;
        if (fstatat(stack->source_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW)) { r = -errno; break; }
        if (st.st_dev != root.st_dev) { r = -EXDEV; break; }
        if (((st.st_mode & 06000) && !limits->preserve_ownership)
                || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !S_ISFIFO(st.st_mode))) {
            r = -ENOTSUP; break;
        }
        if (!S_ISDIR(st.st_mode)) { r = leaf(i, stack, entry->d_name, &st); continue; }
        int child=open_source(stack->source_fd,entry->d_name,&st);
        if (child<0) { r=child; break; }
        unsigned acls=0;
        r=attributes(child,NULL,&acls,NULL,NULL);
        int destination = -1;
        char route[NAME_MAX+34];
        int direct=r || acls ? 0 : private_child(i,stack,entry->d_name,&st,route);
        if (direct<0) r=direct;
        else if (direct) {
            r=mdi_native_import_directory(stack->destination,entry->d_name,st.st_mode&07777);
            if (!r && (destination=openat(stack->destination,entry->d_name,
                    O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC))<0) r=-errno;
        } else {
            if (!r) r=catalogue_parent(i,stack);
            if (!r) r = mdi_allocate(s, S_IFDIR, 0700, 0, NULL, stack->target.id, &node, &destination);
            if (!r && fchmodat(s->objects, node.id, 0700, 0)) r = -errno;
            if (!r && (destination = openat(s->objects, node.id, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0) r = -errno;
            if (!r) r = mdi_add_name(s, stack->target.id, entry->d_name, node.id);
        }
        if (!r) r = push(&stack, child, destination, &st, &node,direct ? route : NULL,path_bytes,acls);
        if (r) { close(child); if (destination >= 0) close(destination); }
    }
    while (stack) pop(&stack);
    sqlite3_finalize(i->lookup);
    sqlite3_finalize(i->insert);
    if (!r) r = mdi_sql(s, "DROP TABLE temp.imported");
    if (batching) r=mdi_sync_batch_end(s,r);
    s->sync_requested=1;
    r = mdi_commit(s, r);
    if (!r) *out = i->result;
    free(i); return r;
}
