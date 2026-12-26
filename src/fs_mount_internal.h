#ifndef MD_FS_MOUNT_INTERNAL_H
#define MD_FS_MOUNT_INTERNAL_H
#include "fs_mounts.h"
#include "mount_policy.h"
#include "mount_namespace_internal.h"
#include "pid_namespace.h"
#include "devpts_view.h"
#include "cgroup.h"
#include "sysfs_view.h"
#include "provider_tree.h"
#include "ipc_namespace.h"
#include "mqueue_view.h"
#include "mount_source.h"
#include "proc_namespace.h"
#include "fd_identity.h"
#include "file_permissions.h"
#include "linux_abi.h"
#include <limits.h>
#include <errno.h>
#include <stdatomic.h>
#include <sys/mount.h>
#include <linux/mount.h>
#include <unistd.h>

/* Data IO retains the backing filesystem's timestamps. Atime requests are
 * compatibility hints, not per-mount timestamp guarantees. */
#define MD_FS_MOUNT_ATIME_HINTS (MS_NOATIME|MS_NODIRATIME|MS_RELATIME|MS_STRICTATIME|MS_LAZYTIME)
#define MD_FS_MOUNT_POLICY_FLAGS (MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC|MS_NOSYMFOLLOW)
#define MD_FS_MOUNT_FLAGS (MD_FS_MOUNT_POLICY_FLAGS|MD_FS_MOUNT_ATIME_HINTS)

static inline unsigned md_fs_mount_flags(unsigned flags) {
    return ((flags&MS_RDONLY) ? MD_MOUNT_READONLY : 0)
        | ((flags&MS_NOSUID) ? MD_MOUNT_NOSUID : 0)
        | ((flags&MS_NODEV) ? MD_MOUNT_NODEV : 0)
        | ((flags&MS_NOEXEC) ? MD_MOUNT_NOEXEC : 0)
        | ((flags&MS_NOSYMFOLLOW) ? MD_MOUNT_NOSYMFOLLOW : 0);
}
static inline unsigned md_fs_mount_attributes(uint64_t flags) {
    return ((flags&MOUNT_ATTR_RDONLY) ? MD_MOUNT_READONLY : 0)
        | ((flags&MOUNT_ATTR_NOSUID) ? MD_MOUNT_NOSUID : 0)
        | ((flags&MOUNT_ATTR_NODEV) ? MD_MOUNT_NODEV : 0)
        | ((flags&MOUNT_ATTR_NOEXEC) ? MD_MOUNT_NOEXEC : 0)
        | ((flags&MOUNT_ATTR_NOSYMFOLLOW) ? MD_MOUNT_NOSYMFOLLOW : 0);
}
static inline int md_view_policy_walk(const struct md_filesystem *fs,const struct md_fs_request *q) {
    unsigned flags=fs->mounts ? md_mount_policy_flags(&fs->mounts->base.policy) : 0;
    return (flags&MD_MOUNT_NOSYMFOLLOW)
        || ((flags&MD_MOUNT_NOEXEC) && q->operation==MD_FS_ACCESS && (q->mode&X_OK));
}
struct md_view_location;
struct md_landlock_scope;
void md_fs_bpf(struct md_filesystem *,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
void md_fs_landlock(struct md_filesystem *,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
int md_fs_landlock_native(struct md_filesystem *,const struct md_fs_request *,struct md_view_mount *,int fd,mode_t kind);
int md_fs_landlock_delegate(struct md_filesystem *,const struct md_fs_request *,const char *);
int md_fs_landlock_scope(struct md_filesystem *,const struct md_view_mount *,struct md_landlock_scope *);
int md_fs_proc_operation(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
    int,const struct stat *,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
int md_fs_proc_capture_open(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
    int,const struct stat *,unsigned,int,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
int md_fs_cgroup_operation(struct md_filesystem *,struct md_mount_namespace *,
    struct md_view_mount *,int fd,int parent,const char *name,const struct md_fs_request *,
    struct md_fs_result *,const struct md_fs_output *);
int md_fs_mount_file_operation(struct md_filesystem *,struct md_mount_namespace *,
    struct md_view_mount *,int,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
int md_fs_sysfs_operation(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
    int,const struct stat *,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
int md_fs_provider_operation(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
    int,const struct stat *,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
int md_fs_mqueue_operation(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
    int,const struct md_fs_request *,struct md_fs_result *,const struct md_fs_output *);
static inline const struct md_mount_namespace *md_view_file_namespace(struct md_control_file file) {
    const struct md_namespace_reference *ref=file.ops && file.ops->namespace_reference
        ? file.ops->namespace_reference(file.context) : NULL;
    return ref && ref->kind==MD_NAMESPACE_MOUNT ? ref->value.mount : NULL;
}
static inline int md_view_file_cycle(struct md_control_file file,const struct md_mount_namespace *view) {
    const struct md_mount_namespace *target=md_view_file_namespace(file);
    /* The base ID is allocated at namespace birth and never replaced. Like
     * Linux nsfs, only references to younger mount namespaces are admitted. */
    return target && view->base.id>=target->base.id;
}
int md_fs_mount_temporary(struct md_filesystem *, const struct md_fs_request *, struct md_mount_source *);
int md_fs_temporary_reconfigure(const char *,const struct md_identity *);
int md_fs_mount_overlay(struct md_filesystem *, const struct md_fs_request *, struct md_mount_source *);
int md_fs_private_mounts_parent(struct md_inode_store *);
int md_fs_provider_mount(struct md_filesystem *,struct md_provider_tree *,const char *,struct md_view_mount **);
int md_fs_sysfs_prepare(struct md_filesystem *,int live_attributes,struct md_provider_tree **);
int md_fs_proc_prepare(struct md_filesystem *);
int md_fs_proc_metric_target(const char *);
int md_fs_proc_metric_location(struct md_filesystem *,const char *,struct md_view_location *);

/* Native launch inputs and prepared filesystem sources admit data files and
 * directories only. Bind of a guest-owned special object has its own policy. */
static inline int md_view_attachment_types(mode_t source,mode_t target) {
    if (!S_ISDIR(source) && !S_ISREG(source)) return -EOPNOTSUPP;
    if (!!S_ISDIR(source)!=!!S_ISDIR(target)) return S_ISDIR(source) ? -ENOTDIR : -EISDIR;
    return S_ISDIR(source) || S_ISREG(target) ? 0 : -EINVAL;
}

enum { MD_VIEW_BUCKETS = 4096, MD_VIEW_OBJECT_LIMIT = 65536 };
static inline int md_view_base(const struct md_mount_namespace *view, const struct md_view_mount *m) {
    return !m || (view && m==&view->base);
}
static inline int md_view_inode(const struct md_view_mount *m) {
    return !m || m->backing==MD_MOUNT_INODE;
}
static inline unsigned md_view_policy_flags(const struct md_view_mount *m) {
    return m ? md_mount_policy_flags(&m->policy)
        |(m->provider ? md_provider_tree_super_flags(m->provider)
            : m->devpts ? md_mount_policy_flags(md_devpts_super_policy(m->devpts)) : 0) : 0;
}
static inline int md_view_readonly(const struct md_view_mount *m) {
    return !!(md_view_policy_flags(m)&MD_MOUNT_READONLY);
}
/* A read-only bind restricts an otherwise successful access probe. */
static inline int md_view_access_result(const struct md_view_mount *m,mode_t kind,unsigned mode,int result) {
    return !result && md_file_access_writes_storage(kind,mode) && md_view_readonly(m) ? -EROFS : result;
}
static inline int md_view_access_attributes(const struct md_view_mount *m,const struct stat *st,
        const struct md_identity *id,const struct md_fs_request *q) {
    if (!id) {
        /* A standalone probe can establish a mount denial, never a grant. */
        int denied=md_view_access_result(m,st->st_mode,q->mode,0);
        return q->mode&~7U || !denied ? -EINVAL : denied;
    }
    return md_view_access_result(m,st->st_mode,q->mode,md_file_permissions(st,q->mode,id));
}
int md_view_require_root(struct md_filesystem *,const struct md_view_location *);
static inline int md_view_nosymfollow(const struct md_view_mount *m) {
    return m && !!(md_mount_policy_flags(&m->policy)&MD_MOUNT_NOSYMFOLLOW);
}
struct md_view_object {
    struct md_view_object *next, *id_next;
    struct stat identity;
    int fd;
    /* The object key is (mount, native device, native inode), not inode alone. */
    struct md_view_mount *mount;
    char id[33], inode[33];
};
struct md_fs_mounts {
    unsigned count, objects;
    struct md_view_mount *mounts;
    struct md_view_object *table[MD_VIEW_BUCKETS];
    struct md_view_object *by_id[MD_VIEW_BUCKETS];
    /* Directory opens are not permanent mount records. Their weak entries
     * disappear on last release, possibly outside the filesystem worker. */
    pthread_mutex_t directory_lock;
    struct md_fs_anchor *directories[256];
    atomic_uint directory_count;
    /* Worker-owned, rebuildable placement index. Zero links mean no node;
     * slot+1 includes the base mount. No persistent or imported pointers. */
    struct {
        unsigned count;
        int valid;
        uint16_t buckets[1024], next[MD_FS_MOUNTS_MAX+1];
        uint64_t children[MD_FS_MOUNTS_MAX+1];
    } lookup;
};
_Static_assert(MD_FS_MOUNTS_MAX+1<=UINT16_MAX,"mount lookup slots");
void md_view_mount_lookup_changed(struct md_mount_namespace *);
/* Publish one prepared leaf in mounts[count] without changing any existing slot. */
void md_view_mount_append(struct md_mount_namespace *);
uint64_t md_view_mount_children(struct md_mount_namespace *,const struct md_view_mount *parent);
struct md_view_mount *md_view_mount_lookup(struct md_mount_namespace *,
    const struct md_view_mount *parent,const struct stat *);
/* Stable addresses for retained origins; untouched slots consume no physical
 * pages. Allocation belongs only to mount topology, never ordinary file IO. */
struct md_fs_mounts *md_view_tree_new(void);
void md_view_tree_free(struct md_fs_mounts *);
struct md_view_mount *md_view_mount_array_new(void);
void md_view_mount_array_free(struct md_view_mount *);
/* Candidate layouts can include reserved slots not yet published in count. */
static inline int md_view_mount_slot(const struct md_mount_namespace *view,const struct md_view_mount *m,unsigned count) {
    if (md_view_base(view,m)) return 0;
    if (!view || !view->tree || count>MD_FS_MOUNTS_MAX) return -ESTALE;
    uintptr_t first=(uintptr_t)view->tree->mounts, address=(uintptr_t)m;
    if (address<first || (address-first)%sizeof(*m) || (address-first)/sizeof(*m)>=count) return -ESTALE;
    return (int)((address-first)/sizeof(*m))+1;
}
int md_view_mount_vacant(const struct md_view_mount *,unsigned count,unsigned first);
static inline struct md_view_mount *md_view_mount_node(struct md_mount_namespace *view, unsigned node) {
    return node ? &view->tree->mounts[node-1] : &view->base;
}
/* Worker-only retirement. The caller excludes origins, selected roots and
 * child placements before discarding this slot and its object-cache entries. */
void md_view_mount_forget(struct md_fs_mounts *, struct md_view_mount *);
struct md_view_location {
    int parent, fd, boundary, implicit_devices;
    /* Physical metadata of this operation's selected FD, not projected inode
     * metadata. A native name operation can retain it without a child FD. */
    struct stat captured_metadata;
    int metadata_captured;
    /* A fresh private O_PATH, not a duplicate of a caller or provider FD. */
    int private_path;
    struct md_mount_namespace *view;
    struct md_view_mount *mount;
    char name[NAME_MAX+1];
};
static inline int md_view_location_take_fd(struct md_view_location *p) {
    int fd=p->fd; p->fd=-1;
    return fd;
}
static inline int md_view_location_stat(const struct md_view_location *p,struct stat *st) {
    if (p->metadata_captured) { *st=p->captured_metadata; return 0; }
    return fstat(p->fd,st) ? -errno : 0;
}
/* The operation already owns its path FDs. Only the placement must remain
 * live across suspension or collection. A zero-initialized lease is empty. */
struct md_view_lease {
    struct md_mount_namespace *view;
    struct md_view_mount *mount;
    int pin;
};
int md_view_lease_set(struct md_view_lease *,struct md_mount_namespace *,struct md_view_mount *);
void md_view_lease_clear(struct md_view_lease *);
struct md_fs_anchor {
    struct md_fd_object object;
    struct md_inode_lifetime *lifetime;
    /* NULL view retains a native provider object with no logical mount policy.
     * It is an exact path anchor, not a claim on a matching mounted inode. */
    struct md_mount_namespace *view;
    struct md_view_mount *mount;
    int fd, mount_pin, tmpfile_lease;
    dev_t device;
    ino_t inode;
    unsigned kind, native_leaf;
    /* A path description opened solely for this origin, not a duplicate
     * of an application-visible description. Unknown provenance stays false. */
    unsigned independent_path, indexed_directory;
    uint64_t dentry;
    /* Optional native data endpoint of a logical device inode. The retained
     * path descriptor above remains authoritative for metadata and names. */
    struct md_fd_identity endpoint;
    struct mdi_fifo_owner *fifo_custody;
    struct md_fs_anchor *directory_next, **directory_link;
    /* A provider-only leaf pins its real parent, never an inert carrier. */
    char *child;
};
static inline int md_view_regular_slot(const struct md_fs_anchor *p) {
    return p && p->fd<0 && p->kind==S_IFREG && !p->child && !p->endpoint.inode;
}
static inline int md_view_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}
struct md_view_mount *md_view_root_mount(struct md_filesystem *);
int md_bind_tmpfile_open(struct md_inode_store *,int,int,mode_t,int *);
int md_bind_tmpfile_parent(int store,int create);
int md_bind_tmpfile_pending(const struct md_fs_anchor *);
int md_bind_tmpfile_publish(const struct md_fs_anchor *,int,const char *);
int md_view_root_fd(struct md_filesystem *);
/* A pivot selects two distinct mounts. Only cache misses belong to the
 * candidate, until the graph update commits or fails. */
struct md_view_pivot_roots {
    struct md_fs_location before, after;
    struct md_view_object *pending[2];
    unsigned count;
};
int md_view_pivot_roots_prepare(struct md_filesystem *,const struct md_fs_anchor *from,
    const struct md_fs_anchor *to,struct md_view_pivot_roots *);
void md_view_pivot_roots_finish(struct md_filesystem *,struct md_view_pivot_roots *,int error);
int md_view_record(struct md_filesystem *, int fd, struct md_view_mount *, struct md_view_object **);
/* Physical identity from this exact FD, never a pre-open path observation. */
int md_view_record_stat(struct md_filesystem *,int fd,struct md_view_mount *,
    const struct stat *,struct md_view_object **);
/* Worker-borrowed registry entry, not proof of a named dentry. */
struct md_view_object *md_view_recorded(struct md_fs_mounts *,const struct stat *,const struct md_view_mount *);
int md_view_backing_contains(struct md_filesystem *,const struct md_view_mount *,int root,int object);
int md_view_identity(struct md_filesystem *, int fd, struct md_view_object **);
int md_view_path(struct md_filesystem *, int fd, struct md_view_mount *, char *, size_t);
/* NULL requests a reachable path. A display request may have no recorded
 * open, e.g. when the caller supplied just a directory descriptor. */
struct md_view_dentry { uint64_t id; int native_birth; };
int md_view_dentry_path(struct md_filesystem *,int,struct md_view_mount *,const struct md_view_dentry *,char *,size_t);
/* One path-rendering operation may resolve several objects against this root.
 * It retains no descriptors or locks and must not outlive that operation. */
struct md_view_path_root { struct md_view_mount *boundary; int scoped; char path[PATH_MAX]; };
int md_view_path_root(struct md_filesystem *,struct md_view_path_root *);
int md_view_native_link(struct md_filesystem *,const struct md_fs_anchor *,const struct stat *,const char *,char *,size_t);
int md_view_path_at(struct md_filesystem *,const struct md_view_path_root *,int,
    struct md_view_mount *,const struct md_view_dentry *,char *,size_t);
int md_view_location_path(struct md_filesystem *,const struct md_view_location *,char *,size_t);
/* Worker-only publication of an already prepared filesystem. The caller owns
 * mount authorization; failure keeps the source and destination unchanged. */
int md_view_attach_source(struct md_filesystem *, const struct md_mount_source *,
        const struct md_view_location *target, struct md_view_mount **);
struct md_mount_attachment {
    const struct md_mount_source *source;
    const struct md_view_location *target;
};
/* Atomically publish independent targets below one non-shared parent. Single
 * attachments also support detached and shared/propagated placement. */
int md_view_attach_sources(struct md_filesystem *,const struct md_mount_attachment *,
        unsigned count,struct md_view_mount **);
int md_view_mount_collect(struct md_filesystem *);
int md_view_mount_collect_detached(struct md_filesystem *);
/* Cold topology boundaries reconcile targets removed in another namespace.
 * Detachment preserves mount identities and retained origins until collection;
 * ordinary file data IO does not scan or reconstruct the mount tree. */
int md_view_mount_reconcile(struct md_filesystem *);
/* Detachment changes visibility but never moves slots or parent links.
 * The caller may reuse the verified order through the same worker turn. */
int md_view_mount_reconcile_order(struct md_filesystem *,unsigned *order);
/* Revalidate only the selected placement's ancestry. A missing ancestor
 * detaches its complete subtree, including retained foreign origins. */
int md_view_mount_reconcile_branch(struct md_filesystem *,struct md_view_mount *);
/* Recursive operations retain the same ancestry check, then inspect only
 * descendants. Namespace snapshots and copies still reconcile all mounts. */
int md_view_mount_reconcile_subtree(struct md_filesystem *,struct md_view_mount *);
int md_view_mount_detach(struct md_filesystem *, const struct md_view_mount *);
int md_view_mount_unmount(struct md_filesystem *,struct md_view_mount *,int lazy);
struct md_view_object *md_view_object(struct md_filesystem *, const char *id);
/* Internal lookup opt-in: report task-owned proc traversal to the adapter
 * before executing an operation. Never admitted as an openat2 resolve flag. */
#define MD_VIEW_TASK_PATH (UINT64_C(1)<<63)
/* Bind sources may capture an implicit provider from a retained old root. */
#define MD_VIEW_PROVIDER_SOURCE (UINT64_C(1)<<62)
/* Mount placement may cover the initial proc/dev provider's own dentry. */
#define MD_VIEW_MOUNT_TARGET (UINT64_C(1)<<61)
/* Resolve provenance only. The caller still owns fd and chooses how to pin it.
 * A validated native origin has no view; an unknown unannotated FD is -EXDEV. */
int md_view_descriptor_authority(struct md_filesystem *,int,const struct md_fs_anchor *,struct md_view_location *);
int md_view_descriptor(struct md_filesystem *, int, const struct md_fs_anchor *, struct md_view_location *);
int md_view_location_mountpoint(struct md_view_location *);
/* Native device delegation is only for unannotated inherited descriptors.
 * Attached devices must complete in the mount engine, including nodev policy. */
int md_view_task_path(struct md_filesystem *, int, const char *, const char *, uint64_t, int native_devices);
int md_view_walk(struct md_filesystem *, int base, const struct md_fs_anchor *, const char *path, int follow, int missing,
        uint64_t resolve, struct md_view_location *);
struct md_view_walk_pending;
struct mdi_node;
/* Observation callbacks borrow attributes for this walk: no mutation or
 * suspension. A native dentry request instead returns parent/name to its owner. */
struct md_view_observer {
    void *context;
    int (*complete)(void *,struct md_inode_store *,struct md_view_mount *,const struct mdi_node *,const struct stat *);
    int (*native)(void *,struct md_view_mount *,const struct stat *);
    int completed, native_dentry, native_data, inode_dentry;
};
int md_view_walk_async(struct md_filesystem *,int base,const struct md_fs_anchor *,const char *,int follow,int missing,
    uint64_t resolve,struct md_view_location *,struct md_view_observer *,struct md_view_walk_pending **);
int md_view_walk_ready(struct md_view_walk_pending *);
struct md_fs_task_input *md_view_walk_task_input(struct md_view_walk_pending *);
int md_view_walk_resume(struct md_filesystem *,struct md_view_walk_pending *,struct md_view_location *,struct md_view_observer *);
void md_view_walk_destroy(struct md_view_walk_pending *);
void md_view_location_close(struct md_view_location *);
int md_mount_id_allocate(unsigned *);
int md_view_ensure(struct md_filesystem *);
int md_view_anchor_check(struct md_filesystem *, int fd, const struct md_fs_anchor *);
struct md_fs_anchor *md_view_directory_retain(struct md_fs_mounts *,const struct md_view_mount *,
        const struct stat *);
int md_view_anchor_check_stat(struct md_filesystem *,int fd,const struct md_fs_anchor *,struct stat *physical);
/* Consumes the pin only on success. Identity and type come from the same
 * observation, including when a table slot owns the only live descriptor. */
struct md_fs_anchor *md_view_anchor_new(struct md_inode_lifetime *, struct md_mount_namespace *,
        struct md_view_mount *, int fd, struct md_fd_identity, mode_t);
struct md_fs_anchor *md_view_anchor_import(struct md_inode_lifetime *, struct md_mount_namespace *,
        struct md_view_mount *, int fd, int pin, struct md_fd_identity, mode_t);
/* Retains an already selected provider descriptor; does not resolve its name. */
int md_view_anchor_duplicate(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
        int fd,struct md_fs_anchor **);
int md_view_anchor_pin(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
        int fd,const struct stat *,struct md_fs_anchor **);
int md_view_anchor_child(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
        int parent,const struct stat *,const char *name,struct md_fs_anchor **);
void md_view_capture(struct md_filesystem *, struct md_mount_namespace *, struct md_view_mount *,
        struct md_fs_result *, const struct md_fs_output *);
void md_view_capture_open(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
        struct md_fs_result *,const struct md_fs_output *,int fd_flags);
void md_view_capture_open_from(struct md_filesystem *,struct md_mount_namespace *,struct md_view_mount *,
        struct md_fs_result *,const struct md_fs_output *,int fd_flags,const struct md_fs_anchor *);
void md_view_capture_selected(struct md_filesystem *,struct md_view_location *,
        struct md_fs_result *,const struct md_fs_output *,int fd_flags);
/* Duplicate an existing pin, otherwise strip the data description and its locks. */
int md_view_path_pin(int fd,mode_t kind,int retained);
int md_view_data_slot(struct md_inode_store *,const struct md_fs_output *,unsigned flags);
#endif
