#define _GNU_SOURCE
#include "linux_abi.h"
#include "host_open.h"
#include "open_request.h"
#include "inode_internal.h"
#include "inode_view.h"
#include "inode_overlay.h"
#include "inode_native.h"
#include "inode_leaf.h"
#include "inode_xattr.h"
#include "storage_paths.h"
#include "private_tree.h"
#include "fd_identity.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/xattr.h>
#include <unistd.h>

int mdi_backing_directory(struct md_inode_store *s, const struct mdi_node *node) {
    int fd = node->source ? s->lifetime->sources[node->source] : s->objects;
    return fd < 0 ? -ESTALE : fd;
}
int mdi_backing_path(struct md_inode_store *s,const struct mdi_node *node,char *out,size_t size) {
    int dir=node->descriptor ? node->descriptor-1 : mdi_backing_directory(s,node);
    if (dir<0) return dir;
    int error=md_descriptor_at(out,size,0,dir,node->descriptor ? "" : node->backing);
    return error==-ENAMETOOLONG ? -ERANGE : error;
}
int mdi_backing_open(struct md_inode_store *s,const struct mdi_node *node,int flags) {
    int fd;
    if (node->descriptor) {
        return md_open_pinned(node->descriptor-1,flags);
    } else {
        int dir=mdi_backing_directory(s,node);
        if (dir<0) return dir;
        fd=openat(dir,node->backing,flags|O_NOFOLLOW|O_CLOEXEC);
    }
    return fd<0 ? -errno : fd;
}
/* A not-yet-catalogued carrier has no logical node to check against.
 * The creator's observation, not the current occupant of its name, owns it. */
int mdi_open_created(struct md_inode_store *s,const char *id,int flags,const struct stat *identity) {
    int fd=openat(s->objects,id,(flags&~(O_CREAT|O_EXCL|O_TRUNC))|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -errno;
    struct stat opened;
    int r=fstat(fd,&opened) ? -errno : 0;
    if (!r && !md_fd_identity_same(md_fd_identity(identity),md_fd_identity(&opened))) r=-ESTALE;
    if (r) close(fd);
    return r ? r : fd;
}
/* A name can select a different inode even when the caller retained a
 * valid old description. Validate the pin before opening it for data. */
int mdi_backing_pin(struct md_inode_store *s,const struct mdi_node *node,struct stat *st) {
    int fd=mdi_backing_open(s,node,O_PATH);
    if (fd<0) return fd;
    int r=mdi_backing_fstat(node,fd,st);
    if (r) close(fd);
    return r ? r : fd;
}
static int descriptor_source(struct md_inode_store *s, int fd, char *out, size_t capacity) {
    struct stat opened, named;
    if (fstat(fd,&opened)) return -errno;
    char path[PATH_MAX];
    int error=md_host_fd_name(fd,path,sizeof(path));
    if (error) return error;
    const char *name=strrchr(path,'/');
    if (!name || !md_hex_id(name+1)) return -EXDEV;
    ++name;
    for (unsigned i=0;i<s->lifetime->source_limit;++i) {
        int directory=i ? s->lifetime->sources[i] : s->objects;
        if (directory<0) continue;
        if (fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW)) {
            if (errno==ENOENT) continue;
            return -errno;
        }
        if (named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino) continue;
        error=md_descriptor_at(out,capacity,getpid(),directory,name);
        return error==-ENAMETOOLONG ? -ERANGE : error;
    }
    return -EXDEV;
}
int md_inode_descriptor_source(struct md_inode_store *s,int fd,char *out,size_t capacity,int promote) {
    int r=descriptor_source(s,fd,out,capacity);
    /* Ordinary callers can receive the exact FD without a durable publication.
     * Restricted callers may need a stable name to avoid a filtered recvmsg. */
    if (r!=-EXDEV || !promote) return r;
    r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node node;
    r=mdi_fd(s,fd,&node);
    if (r==-ENOENT) r=-EXDEV;
    if (!r && node.native && !node.attached) r=-EXDEV;
    if (!r && node.native) r=mdi_leaf_promote(s,&node);
    r=mdi_finish(s,r);
    if (r==-EROFS) r=-EXDEV;
    return r ? r : descriptor_source(s,fd,out,capacity);
}
int mdi_sources_admit(struct md_inode_store *s,int repair) {
    unsigned char relabel[MDI_SOURCES/8]={0};
    int changed=0;
    sqlite3_stmt *q = NULL;
    int r = mdi_prepare(s, "SELECT id,path,device,inode FROM sources WHERE scope=?1", &q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    while (!r) {
        int rc = mdi_step(s, q);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = mdi_sql_failure(rc); break; }
        int id = sqlite3_column_int(q, 0);
        const char *path = md_storage_source_column(q,1);
        if (id <= 0 || id >= MDI_SOURCES || !path) { r = -EIO; break; }
        int pinned=s->lifetime->sources[id]>=0;
        unsigned mask=1u<<(id%8);
        if (pinned && (s->admitted_sources[id/8]&mask)) continue;
        int fd = pinned ? s->lifetime->sources[id] : openat(s->lifetime->root, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) { r = -errno; break; }
        int lease = pinned ? s->lifetime->source_leases[id] : openat(fd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (lease < 0) r = -errno;
        if (!r && !pinned && flock(lease, LOCK_SH | LOCK_NB)) r = errno == EWOULDBLOCK ? -EBUSY : -errno;
        struct stat st;
        if (!r && fstat(fd, &st)) r = -errno;
        if (!r && st.st_ino != (ino_t)sqlite3_column_int64(q, 3))
            r = -ESTALE;
        if (!r && (!st.st_nlink || md_name_check(lease,"objects",&st))) r=-ESTALE;
        dev_t label=(dev_t)sqlite3_column_int64(q,2);
        if (!r) r=mdi_volume_source(s,id,fd,label,&st);
        if (!r && repair) {
            dev_t canonical;
            r=mdi_volume_label(s,st.st_dev,&canonical);
            if (!r && canonical!=label) {
                relabel[id/8]|=mask;
                changed=1;
            }
        }
        if (!r && !pinned) r=mdi_source_changing(s,(unsigned)id);
        if (!r) s->admitted_sources[id/8]|=mask;
        if (pinned) continue;
        if (r) { close(fd); if (lease >= 0) close(lease); }
        else mdi_lifetime_add_source(s->lifetime,id,fd,lease);
    }
    sqlite3_finalize(q); q=NULL;
    /* Only a corroborated, independently edited source row needs repair.
     * Do not change objects, backing history, or any intact source row. */
    if (!r && changed) r=mdi_prepare(s,"UPDATE sources SET device=?1 WHERE scope=?2 AND id=?3",&q);
    for (unsigned id=1;!r && changed && id<MDI_SOURCES;++id) if (relabel[id/8]&(1u<<(id%8))) {
        struct stat st; dev_t canonical;
        r=fstat(s->lifetime->sources[id],&st) ? -errno : mdi_volume_label(s,st.st_dev,&canonical);
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,1,(sqlite3_int64)canonical));
        if (!r) r=mdi_bind_id(q,2,s->lifetime->scope);
        if (!r) r=mdi_sql_error(sqlite3_bind_int(q,3,(int)id));
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        r=mdi_query_release(q,r);
    }
    sqlite3_finalize(q); return r;
}
int mdi_sources_open(struct md_inode_store *s) {
    return mdi_sources_admit(s,0);
}

int mdi_sources_prune(struct md_inode_store *s) {
    if (sqlite3_get_autocommit(s->db)) return -EINVAL;
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"DELETE FROM sources WHERE scope=?1 AND id NOT IN ("
        "SELECT source FROM backings WHERE scope=?1 AND source>0 UNION ALL "
        "SELECT source FROM inode_channels WHERE scope=?1 AND source>0) RETURNING id",&q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        int id=sqlite3_column_int(q,0);
        r=id>0 && id<MDI_SOURCES ? mdi_source_retiring(s,(unsigned)id) : -EIO;
    }
    sqlite3_finalize(q);
    return r;
}

int mdi_source_register(struct md_inode_store *s, int objects, int *id) {
    if (objects==s->objects) { *id=0; return 0; }
    struct stat st;
    if (fstat(objects, &st)) return -errno;
    struct stat local;
    if (fstat(s->objects,&local)) return -errno;
    if (st.st_dev==local.st_dev && st.st_ino==local.st_ino) { *id=0; return 0; }
    char directory[PATH_MAX], target[PATH_MAX], path[PATH_MAX];
    int r=md_storage_directory_path(s->lifetime->root,directory,sizeof(directory));
    if (!r) r=md_storage_directory_path(objects,target,sizeof(target));
    if (!r) r=md_storage_relative_path(directory,target,path,sizeof(path));
    if (r) return r;
    sqlite3_stmt *q = NULL;
    r = mdi_prepare(s, "INSERT INTO sources(id,path,device,inode,scope) VALUES("
        "coalesce((SELECT id FROM sources WHERE scope=?4 AND device=?2 AND inode=?3),"
        "(SELECT coalesce(max(id),0)+1 FROM sources WHERE scope=?4)),?1,?2,?3,?4) "
        "ON CONFLICT(scope,device,inode) DO UPDATE SET path=excluded.path RETURNING id", &q);
    if (!r) r = mdi_sql_error(sqlite3_bind_text(q, 1, path, -1, SQLITE_STATIC));
    dev_t label=mdi_volume_new(s,st.st_dev);
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 2, (sqlite3_int64)label));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 3, (sqlite3_int64)st.st_ino));
    if (!r) r=mdi_bind_id(q,4,s->lifetime->scope);
    if (!r) {
        int rc = mdi_step(s, q);
        if (rc != SQLITE_ROW) r = mdi_sql_failure(rc);
        else *id = sqlite3_column_int(q, 0);
    }
    sqlite3_finalize(q); return r ? r : mdi_volume_admit(s,label,st.st_dev);
}

int mdi_import_shared(struct md_inode_store *s, int source, const char *backing,
        struct md_fd_identity physical, struct mdi_node *node) {
    if (source < 0 || source >= MDI_SOURCES || (source && s->lifetime->sources[source] < 0)
            || !md_hex_id(backing)) return -EINVAL;
    char id[33];
    int r = mdi_random_id(id);
    dev_t label;
    if (!r) r=mdi_volume_label(s,physical.device,&label);
    sqlite3_stmt *q = NULL;
    if (!r) r = mdi_query_acquire(s, MDI_IMPORT_SHARED, &q);
    if (!r) r = mdi_bind_id(q, 1, id);
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 2, (sqlite3_int64)label));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 3, (sqlite3_int64)physical.inode));
    if (!r) r = mdi_bind_id(q, 4, backing);
    if (!r) r = mdi_sql_error(sqlite3_bind_int(q, 5, source));
    if (!r) r = mdi_bind_id(q,6,s->lifetime->scope);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    r=mdi_query_release(q,r);
    return r ? r : mdi_node(s,id,node);
}

static int copy_attributes(int source, int destination,int overlay) {
    ssize_t size = flistxattr(source, NULL, 0);
    if (size < 0) return -errno;
    if (!size) return 0;
    if (size > 65536) return -E2BIG;
    char *names = malloc((size_t)size);
    if (!names) return -ENOMEM;
    int r = flistxattr(source, names, (size_t)size) != size ? -ESTALE : 0;
    for (size_t at = 0; !r && at < (size_t)size;) {
        const char *name = names + at;
        size_t length = strnlen(name, (size_t)size-at);
        if (length == (size_t)size-at) { r = -EIO; break; }
        at += length+1;
        if (!strcmp(name, "security.selinux") || mdi_native_private_attribute(name)
                || (overlay && mdi_overlay_private_attribute(name))) continue;
        ssize_t count = fgetxattr(source, name, NULL, 0);
        if (count < 0 || count > 65536) { r = count < 0 ? -errno : -E2BIG; break; }
        void *value = malloc(count ? (size_t)count : 1);
        if (!value) { r = -ENOMEM; break; }
        if (fgetxattr(source, name, value, (size_t)count) != count) r = -ESTALE;
        if (!r && fsetxattr(destination, name, value, (size_t)count, 0)) r = -errno;
        free(value);
    }
    free(names); return r;
}
int mdi_copy_attributes(int source,int destination) { return copy_attributes(source,destination,0); }
static int replace_attributes(int source, int destination,int overlay) {
    struct stat a,b;
    if (fstat(source,&a) || fstat(destination,&b)) return -errno;
    if (a.st_dev==b.st_dev && a.st_ino==b.st_ino) return 0;
    ssize_t size=flistxattr(destination,NULL,0);
    if (size<0) return -errno;
    if (size>65536) return -E2BIG;
    char *names=size ? malloc((size_t)size) : NULL;
    if (size && !names) return -ENOMEM;
    int r=size && flistxattr(destination,names,(size_t)size)!=size ? -ESTALE : 0;
    for (size_t at=0; !r && at<(size_t)size;) {
        const char *name=names+at;
        size_t length=strnlen(name,(size_t)size-at);
        if (length==(size_t)size-at) { r=-EIO; break; }
        at+=length+1;
        if (strcmp(name,"security.selinux") && !mdi_native_private_attribute(name)
                && !(overlay && mdi_overlay_private_attribute(name))
                && fremovexattr(destination,name)) r=-errno;
    }
    free(names);
    return r ? r : copy_attributes(source,destination,overlay);
}
int mdi_replace_attributes(int source,int destination) { return replace_attributes(source,destination,0); }
int mdi_overlay_replace_attributes(int source,int destination) { return replace_attributes(source,destination,1); }
int mdi_copy_data(int source,int destination,off_t size,void *scratch,size_t capacity) {
    if (!capacity || size<0) return -EINVAL;
    unsigned char *buffer=scratch;
    for (off_t at = 0; at < size;) {
        size_t take = (uint64_t)(size-at) > capacity ? capacity : (size_t)(size-at);
        ssize_t n = pread(source, buffer, take, at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 ? -errno : -ESTALE;
        for (ssize_t written = 0; written < n;) {
            ssize_t next = pwrite(destination, buffer+written, (size_t)(n-written), at+written);
            if (next < 0 && errno == EINTR) continue;
            if (next <= 0) return next < 0 ? -errno : -EIO;
            written += next;
        }
        at += n;
    }
    return 0;
}
static int copy_bytes(struct md_inode_store *s, int source, int destination, off_t size) {
    if (!s->reflink_unavailable) {
        if (!ioctl(destination, FICLONE, source)) return 0;
        if (errno != EOPNOTSUPP && errno != ENOTTY && errno != EXDEV && errno != EINVAL
                && errno != EACCES && errno != EPERM) return -errno;
        if (errno != EXDEV) s->reflink_unavailable = 1;
    }
    unsigned char buffer[65536];
    return mdi_copy_data(source,destination,size,buffer,sizeof(buffer));
}
struct backing_copy {
    struct md_inode_store *store;
    int source;
    const struct stat *before;
};
static int copy_body(int destination,const void *context) {
    const struct backing_copy *copy=context;
    const struct stat *before=copy->before;
    int source=copy->source;
    int r=copy_bytes(copy->store,source,destination,before->st_size);
    if (!r) r=mdi_copy_attributes(source,destination);
    struct timespec times[2]={before->st_atim,before->st_mtim};
    if (!r && (fchmod(destination,before->st_mode&01777) || futimens(destination,times))) r=-errno;
    return r;
}
int mdi_clone_file(struct md_inode_store *s,const char *parent,struct mdi_node *node,
        int source,const struct stat *before) {
    return mdi_allocate_filled(s,parent,node,copy_body,&(struct backing_copy){s,source,before});
}
static int current_backing(const struct mdi_node *node, const struct stat *st) {
    return node->kind==(st->st_mode&S_IFMT)
        && st->st_dev==node->device && st->st_ino==node->inode;
}
static int bind_body(struct md_inode_store *s,struct mdi_node *to,const char *backing,dev_t device,ino_t inode) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_BIND_BODY,&q);
    if (!r) r=mdi_bind_id(q,1,backing);
    if (!r && device!=s->lifetime->device) r=-EXDEV;
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,(sqlite3_int64)s->volume));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,3,(sqlite3_int64)inode));
    if (!r) r=mdi_bind_id(q,4,to->id);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    r=mdi_query_release(q,r);
    return r ? r : mdi_node(s,to->id,to);
}
int mdi_stage_init(struct md_inode_store *s,struct mdi_stage *stage,int catalogue) {
    /* Only catalogue births publish within objects and sync that directory.
     * Private bodies share the store root and its existing orphan sweep. */
    stage->directory=catalogue ? s->objects : s->lifetime->root;
    if (catalogue) return mdi_random_id(stage->name);
    memcpy(stage->name,MDI_STAGE_PREFIX,sizeof(MDI_STAGE_PREFIX)-1);
    return mdi_random_id(stage->name+sizeof(MDI_STAGE_PREFIX)-1);
}
int mdi_copy_up(struct md_inode_store *s, struct mdi_node *node) {
    if (mdi_readonly(s)) return -EROFS;
    int mark=s->overlay ? mdi_overlay_touch(s,node) : 0;
    if (mark) return mark;
    if (!node->shared) return 0;
    if (node->kind != S_IFREG) return -EIO;
    int directory = mdi_backing_directory(s, node);
    if (directory < 0) return directory;
    int source = openat(directory, node->backing, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (source < 0) return -errno;
    struct stat before = {0}, after = {0};
    int r = fstat(source, &before) ? -errno : 0;
    if (!r && !current_backing(node,&before)) r = -ESTALE;
    struct mdi_stage stage;
    char *backing=stage.name+sizeof(MDI_STAGE_PREFIX)-1;
    if (!r) r=mdi_stage_init(s,&stage,0);
    int destination = -1;
    /* Prepare outside the watched backing directory, including the final close.
     * Publication exposes only future application IO to namespace observers. */
    if (!r && (destination = openat(stage.directory,stage.name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600)) < 0)
        r = -errno;
    if (!r) {
        r=copy_body(destination,&(struct backing_copy){s,source,&before});
        if (!r) r=mdi_sync(s,destination);
        int inspected=fstat(destination,&after);
        if (inspected && !r) r=-errno;
        if (close(destination) && !r) r=-errno;
        if (!inspected) r=md_publish_closed_file(stage.directory,stage.name,&after,s->objects,backing,r);
    }
    if (!r) r=mdi_sync(s,s->objects);
    if (!r) r=mdi_sync(s,s->lifetime->root);
    if (!r) r=bind_body(s,node,backing,after.st_dev,after.st_ino);
    close(source);
    /* Both backing names survive a failed/uncertain commit. A preexisting read
     * descriptor keeps its lower snapshot, as with overlayfs copy-up. */
    return r;
}
int mdi_bind_body(struct md_inode_store *s,const struct mdi_node *from,struct mdi_node *to) {
    if (from->source || from->shared) return -EIO;
    if (!to->source && !to->shared && to->device==from->device && to->inode==from->inode
            && !strcmp(to->backing,from->backing)) return 0;
    return bind_body(s,to,from->backing,from->device,from->inode);
}
int md_inode_store_seal(struct md_inode_store *s) {
    if (strcmp(s->lifetime->scope,MDI_ROOT)) return -EINVAL;
    if (s->readonly) return 0;
    int r = mdi_begin(s, 1);
    if (r) return r;
    r=mdi_leaf_materialize(s);
    if (!r) r=mdi_views_drain(s);
    if (!r && !s->lifetime->temporary && syncfs(s->objects)) r=-errno;
    if (!r) r = mdi_sql(s, "UPDATE properties SET value=1 WHERE key='sealed'");
    s->sync_requested=1;
    r = mdi_commit(s, r);
    if (!r) s->readonly = 1;
    return r;
}
static int reopen_access(struct md_inode_store *s,const struct mdi_node *node,const struct stat *physical,
        int flags,int mutable) {
    /* A retained FD may still name the lower backing after copy-up. */
    struct stat observed;
    int current=node->kind==S_IFREG && current_backing(node,physical) && (!(flags&O_PATH) || mutable);
    if (current) {
        observed=*physical;
        mdi_stat_project(node,&observed);
    }
    int r=mdi_open_permission(s,node,flags,current ? &observed : NULL);
    if (!r) r=mdi_landlock_object(s,node,s->image_open ? MD_LL_EXECUTE : md_landlock_open_access(flags,node->kind));
    if (!r && mutable && (flags&O_PATH) && s->identity) {
        if (!current) r=mdi_stat(s,node,&observed);
        if (!r && observed.st_uid!=s->identity->uid.fs
                && !md_identity_file_capable(s->identity,observed.st_uid,observed.st_gid,CAP_FOWNER)) r=-EPERM;
    }
    return r;
}
int md_inode_snapshot_access(struct md_inode_store *s,int fd,int flags) {
    /* Data reads use the catalogue's public mode. Executing a snapshot
     * still requires the live source's execute permission, never read access. */
    if (!s->image_open && !s->landlock) return 0;
    int r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node node;
    struct stat physical;
    r=mdi_fd_identity(s,fd,&node,&physical);
    if (!r) r=s->image_open ? reopen_access(s,&node,&physical,flags,0)
        : mdi_landlock_object(s,&node,md_landlock_open_access(flags,node.kind));
    return mdi_finish(s,r);
}
int md_inode_reopen(struct md_inode_store *s, int original, int flags, int mutable) {
    struct md_open_completion completion;
    int fd = md_inode_plan_reopen(s, original, flags, mutable, &completion, 0);
    return md_complete_open(fd, flags | O_CLOEXEC, completion);
}
int md_inode_plan_reopen(struct md_inode_store *s, int original, int flags, int mutable,
        struct md_open_completion *completion, int native_plan) {
    *completion = (struct md_open_completion){0};
    if (native_plan && (mutable || !md_open_native_plan(flags,0))) return MD_OPEN_PLAN_DECLINED;
    if (flags & ~(O_PATH | O_CLOEXEC | O_NONBLOCK | O_DIRECTORY | MD_O_LARGEFILE | MD_O_ACCMODE
            | O_APPEND | O_TRUNC | O_NOFOLLOW | O_SYNC | O_DSYNC | O_DIRECT | O_NOCTTY | O_NOATIME)) return -EINVAL;
    if ((flags & MD_O_ACCMODE) == MD_O_ACCMODE) return -EINVAL;
    if ((flags & O_TRUNC) && !(flags & MD_O_ACCMODE)) return -EINVAL;
    flags=md_open_effective_flags(flags);
    int write = mutable || (flags & (O_WRONLY | O_RDWR | O_TRUNC));
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_node node;
    struct stat physical;
    r = mdi_fd_identity(s, original, &node, &physical);
    if (!r && (flags & O_DIRECTORY) && node.kind != S_IFDIR) r = -ENOTDIR;
    if (!r) r=md_open_inode_type(node.kind,flags,s->image_open);
    if (!r && node.kind==S_IFDIR && (flags&(O_WRONLY|O_RDWR|O_TRUNC))) r=-EISDIR;
    if (!r && write && (mutable || node.kind==S_IFREG) && mdi_readonly(s)) r=-EROFS;
    int device=!r && (node.kind==S_IFCHR || node.kind==S_IFBLK) && !(flags&O_PATH);
    if (device && s->nodev) r=-EACCES;
    if (!r) r=reopen_access(s,&node,&physical,flags,mutable);
    if (!r && native_plan && !md_open_native_kind(flags,node.kind)) r=MD_OPEN_PLAN_DECLINED;
    int copy_up=!r && write && (mutable || node.kind==S_IFREG)
        && (node.shared || (s->overlay && !node.native));
    int deferred=!r && node.kind==S_IFIFO && !(flags&O_PATH);
    if (!r && s->read_depth>1 && (copy_up || deferred)) {
        completion->kind=MD_OPEN_NEEDS_WRITE;
        return mdi_finish(s,-EAGAIN);
    }
    if (copy_up) {
        r=mdi_write(s);
        if (!r) r=mdi_copy_up(s,&node);
    }
    if (!r && deferred) return mdi_fifo_finish(s,&node,flags,0,completion);
    int fd = -1;
    struct stat st;
    int directory = r ? -1 : mdi_backing_directory(s, &node);
    if (!r && directory < 0) r = directory;
    if (!r) {
        /* Recheck against the post-copy-up node. A directory can retain
         * NOFOLLOW through /proc/self/fd/N/; a regular file needs its named
         * pin for O_PATH|O_NOFOLLOW unless selected as a native leaf. */
        int ready=!device && !native_plan;
        int named_pin=(flags&(O_PATH|O_NOFOLLOW))==(O_PATH|O_NOFOLLOW) && node.descriptor!=original+1;
        int direct=node.kind==S_IFDIR || (node.kind==S_IFREG && !named_pin);
        if (ready && direct && current_backing(&node,&physical))
            fd=md_open_pinned(original,flags);
        else {
            fd=mdi_backing_pin(s,&node,&st);
            if (fd>=0 && ready) {
                int pin=fd;
                fd=md_open_pinned(pin,flags);
                close(pin);
            }
        }
        if (fd<0) r=fd;
    }
    if (!r && (flags&O_DSYNC) && (!native_plan || s->write_transaction)) s->sync_requested=1;
    r = mdi_finish(s, r);
    if (r && fd >= 0) close(fd);
    if (!r && native_plan) *completion=md_open_plan(&st);
    if (!r && node.kind==S_IFREG && (flags&(O_NOFOLLOW|O_PATH))==O_NOFOLLOW)
        completion->nofollow_diff=1;
    if (!r) completion->native_leaf=node.native;
    if (!r && device) *completion=(struct md_open_completion){.kind=MD_OPEN_DEVICE,.device=node.rdev,.mode=node.kind};
    return r ? r : fd;
}
