#ifndef MD_INODE_INTERNAL_H
#define MD_INODE_INTERNAL_H
#include "inode_store.h"
#include "inode_xattr.h"
#include "fd_identity.h"
#include "hex_id.h"
#include <errno.h>
#include <limits.h>
#include <sqlite3.h>
#include "guest_identity.h"
#include "posix_acl.h"
#include "inode_lifetime.h"
#include <stdatomic.h>
#include "filesystem_kind.h"
#include "landlock_policy.h"
#include "inode_mount_boundary.h"
#include "operation_result.h"
struct md_fs_result;
struct md_fs_output;
struct md_inode_boundary {
    char *path; size_t capacity; unsigned operand;
    int mount_root, native_directory, task_capture, requires_task_capture;
    uint64_t proc_namespace, proc_link_mount;
    unsigned proc_link_descriptor; /* Optional caller-captured no-follow FD + 1. */
    struct md_fs_anchor *proc_entry;
};

#define MDI_ROOT "00000000000000000000000000000000"
#define MDI_STAGE_PREFIX ".copy-"
#define MDI_SOURCES 256
struct md_inode_lifetime {
    atomic_uint refs;
    int root, temporary;
    enum md_filesystem_kind filesystem_kind;
    struct md_user_namespace *owner;
    struct md_identity *overlay_identity;
    dev_t device;
    ino_t inode;
    char scope[33];
    int scope_lease;
    /* Slot zero denotes the local objects directory. Lower IDs may have gaps. */
    unsigned source_limit;
    struct mdi_source_update *source_update;
    struct mdi_volume { dev_t label, live; } *external;
    unsigned external_count;
    int sources[MDI_SOURCES], source_leases[MDI_SOURCES];
};
/* Consumes the validated root/lease FD only on success. */
struct md_inode_lifetime *mdi_lifetime_new(int root, const struct stat *);
/* Consumes the validated directory and its lease in an unused lower slot. */
void mdi_lifetime_add_source(struct md_inode_lifetime *,unsigned id,int objects,int lease);
int mdi_source_changing(struct md_inode_store *,unsigned added);
int mdi_source_retiring(struct md_inode_store *,unsigned id);
void mdi_sources_finish(struct md_inode_store *,int committed);
int mdi_source_exportable(const struct md_inode_lifetime *,unsigned id);
/* Share the catalogue lease, never the source set or view lease. */
int mdi_lifetime_branch(const struct md_inode_lifetime *,struct md_inode_lifetime **);
int mdi_store_open_projection(struct md_inode_store *,struct md_inode_store **);
enum mdi_query { MDI_NODE, MDI_FD, MDI_LOOKUP, MDI_DIRECTORY_NAME, MDI_READDIR,
    MDI_BEGIN_WRITE, MDI_COMMIT, MDI_ROLLBACK, MDI_EVENT, MDI_EVENT_TRIM,
    MDI_EVENT_END, MDI_EVENT_SCAN, MDI_EVENT_BIRTH, MDI_EVENT_NAMES, MDI_BACKING_OBJECT, MDI_FILE_PATH, MDI_ACL,
    MDI_OVERLAY_LINK, MDI_OVERLAY_NATIVE_NAME, MDI_DATA_VERSION, MDI_ADD_NAME, MDI_DELETE_NAME,
    MDI_RETAIN_DIRECTORY_NAME, MDI_REPARENT,
    MDI_EMPTY, MDI_CREATE_OBJECT, MDI_IMPORT_SHARED, MDI_BIND_BODY, MDI_METADATA,
    MDI_RESERVE_FIRST, MDI_RESERVE_ADD, MDI_RESERVE_TAKE,
    MDI_DENTRY_CAPTURE, MDI_DENTRY_PATH, MDI_DENTRY_BIRTH,
    MDI_SUPER_READONLY, MDI_OVERLAY_READONLY, MDI_STORED_ATTRIBUTES, MDI_XATTR_NAMES,
    MDI_DETACHED_XATTR_NAMES, MDI_XATTR_VALUES, MDI_XATTR_CLEAR,
    MDI_ACL_SET, MDI_ACL_REMOVE, MDI_CAP_GET, MDI_CAP_SET, MDI_CAP_REMOVE,
    MDI_XATTR_GET, MDI_XATTR_SET, MDI_DETACHED_XATTR_GET, MDI_DETACHED_XATTR_SET,
    MDI_CHANNEL, MDI_FIFO_DESCRIPTOR, MDI_QUERY_COUNT };
struct mdi_read_cache;
struct mdi_path_cache;
struct mdi_dependency { unsigned slot; uint64_t version; };
struct mdi_directory_version {
    char parent[33];
    uint64_t epoch;
    struct mdi_dependency children;
};
struct mdi_stat_location {
    char *path; /* Optional PATH_MAX buffer for mount lookup without a selected view. */
    int directory_only;
    dev_t device;
    ino_t inode;
    int root;
};
/* Physical directory identity only, valid under the store gate until write
 * admission. Native leaf changes do not replace directory backings. Logical
 * permissions are taken from the current node and are never memoized here. */
struct mdi_directory_check {
    uint64_t epoch;
    dev_t device;
    ino_t inode;
    int objects;
    char backing[33];
};
/* Borrowed directory FDs, scoped to one filesystem operation. Identity and type
 * cannot change while pinned; catalogue membership and permissions still can. */
struct mdi_directory_pins {
    unsigned count;
    struct { int fd; dev_t device; ino_t inode; } entries[2];
};
struct md_inode_store {
    unsigned refs;
    /* Format 17 volume labels, resolved at catalogue admission. */
    dev_t volume;
    unsigned char admitted_sources[MDI_SOURCES/8];
    struct md_inode_store *connection_owner;
    struct mdi_source_update *source_updates;
    sqlite3 *db;
    int objects, watch_presence, locked, recording, readonly, reflink_unavailable;
    int mount_readonly, super_readonly, super_checked, nodev;
    int native_files,exclusive;
    /* Immutable encodings selected before any native object is published. */
    uint64_t tree_owner,file_owner;
    int tmpfile_parent_collected;
    sqlite3_int64 super_version;
    struct md_inode_lifetime *lifetime;
    const struct md_identity *identity;
    const struct md_landlock_policy *landlock;
    const struct md_landlock_scope *landlock_scope;
    int image_open;
    const char *root_id;
    unsigned creation_mask;
    struct md_inode_boundary *boundary;
    struct mdi_mount_boundary *mount_boundary;
    struct mdi_stat_location *stat_location;
    const struct mdi_directory_pins *directory_pins;
    struct mdi_removed_parent *removed_parents;
    struct md_inode_watches *watches;
    int path_pin_events; /* zero unknown, negative silent, positive observable */
    struct mdi_fifo_owner *fifos;
    struct md_inode_statistics *statistics;
    struct mdi_overlay_writer *overlay;
    int write_transaction;
    int sync_requested;
    unsigned directory_sync_batch;
    unsigned reserve_batch;
    struct mdi_read_cache *read_cache;
    struct mdi_directory_batch *directory_batch;
    struct {
        struct mdi_directory_version version;
        int64_t through;
    } directory_prefix;
    struct mdi_path_cache *path_cache;
    int cache_checked;
    unsigned read_depth;
    int operation_window;
    int operation_window_paused;
    sqlite3_int64 locked_version;
    unsigned directory_check_count;
    uint64_t directory_check_epoch;
    struct mdi_directory_check directory_checks[256];
    sqlite3_stmt *queries[MDI_QUERY_COUNT];
    struct mdi_publication *publication;
    sqlite3_int64 operation_changes;
    sqlite3_int64 event_sequence;
#ifdef MD_INODE_TESTING
    void (*observe)(enum md_inode_checkpoint, void *);
    void *context;
#endif
};
static inline int mdi_window_retained(const struct md_inode_store *s) {
    return s->operation_window && !s->operation_window_paused;
}
static inline void mdi_directory_checks_reset(struct md_inode_store *s) {
    s->directory_check_count=0;
    ++s->directory_check_epoch;
}
static inline int mdi_readonly(const struct md_inode_store *s) {
    return s->readonly || s->mount_readonly || s->super_readonly;
}
/* The gate admits a mutation, even when it needs no catalogue transaction. */
static inline int mdi_mutation(const struct md_inode_store *s) {
    if (mdi_readonly(s)) return -EROFS;
    return s->write_transaction || (s->locked && s->read_depth==1) ? 0 : -EDEADLK;
}
int mdi_super_refresh(struct md_inode_store *, sqlite3_int64 version);
static inline const char *mdi_root(const struct md_inode_store *s) {
    return s->root_id ? s->root_id : s->lifetime->scope;
}
/* Special nodes have regular metadata carriers, distinct from their live
 * endpoints. Zero rejects a kind outside the catalogue's domain. */
static inline mode_t mdi_backing_kind(mode_t kind) {
    switch (kind) {
    case S_IFDIR: case S_IFLNK: return kind;
    case S_IFREG: case S_IFSOCK: case S_IFIFO: case S_IFCHR: case S_IFBLK: return S_IFREG;
    default: return 0;
    }
}
struct mdi_node {
    char id[33], parent[33], backing[NAME_MAX+34], scope[33];
    mode_t kind;
    dev_t device, logical_device, rdev;
    ino_t inode, logical_inode;
    nlink_t links;
    int attached, shared, source;
    int mode;
    uint32_t uid, gid;
    unsigned acl_mask;
    /* No cached native route owns a descriptor. A positive descriptor borrows fd+1 only
     * for the enclosing operation, including after unlink or pathname reuse. */
    int native, descriptor;
};
struct mdi_location {
    struct mdi_node node, parent;
    char name[NAME_MAX+1];
    int exists, special, trailing;
    /* fd+1 borrowed from this synchronous walk's caller; never retained by a birth. */
    int parent_descriptor;
};
/* Optional final native-leaf capture. The caller owns fd on success; metadata
 * and identity come from that exact descriptor, never another pathname lookup. */
struct mdi_path_pin { int fd,regular_error; struct stat physical; };
/* Borrowed physical directory, or -1. Never substitutes catalogue admission. */
int mdi_directory_pin(const struct md_inode_store *,const struct mdi_node *);
int mdi_overlay_native_name(struct md_inode_store *,const struct mdi_node *,const char *);
int mdi_overlay_publish_leaf(struct md_inode_store *,const struct mdi_node *,const struct mdi_node *,const char *);
int mdi_bind_body(struct md_inode_store *,const struct mdi_node *,struct mdi_node *);
enum mdi_overlay_transfer { MDI_INDEX_LAYER, MDI_WRITE_UPPER };
int mdi_overlay_metadata(struct md_inode_store *,struct mdi_node *,struct md_inode_store *,
    const struct mdi_node *,const struct stat *,enum mdi_overlay_transfer);
struct mdi_cache_key {
    enum mdi_query query;
    uint64_t device, inode;
    const char *id, *name;
};
struct mdi_path_name { char parent[33], name[NAME_MAX+1]; int ambiguous; };
int mdi_cache_name_get(struct md_inode_store *, const struct mdi_cache_key *, struct mdi_path_name *);
void mdi_cache_name_put(struct md_inode_store *, const struct mdi_cache_key *, const struct mdi_path_name *);
int mdi_cache_dentry_get(struct md_inode_store *, const struct mdi_location *, uint64_t *);
void mdi_cache_dentry_put(struct md_inode_store *, const struct mdi_location *, uint64_t);
/* A NULL node stores/reads only the query's result, e.g. catalogue emptiness. */
int mdi_cache_get(struct md_inode_store *, const struct mdi_cache_key *, struct mdi_node *, int *result);
struct mdi_directory_route {
    unsigned generation;
    char backing[NAME_MAX+34],parent[33];
};
const struct mdi_directory_route *mdi_cache_route_get(struct md_inode_store *,const struct stat *);
void mdi_cache_route_put(struct md_inode_store *,const struct mdi_node *,const struct mdi_node *anchor);
void mdi_cache_put(struct md_inode_store *, const struct mdi_cache_key *, const struct mdi_node *, int result);
void mdi_cache_invalidate(struct md_inode_store *);
void mdi_cache_rolled_back(struct md_inode_store *);
void mdi_cache_snapshot(struct md_inode_store *, sqlite3_int64 version);
enum mdi_dependency_kind { MDI_DEP_OBJECT, MDI_DEP_ENTRY, MDI_DEP_CHILDREN, MDI_DEP_PATH, MDI_DEP_BACKING };
uint64_t mdi_cache_epoch(const struct md_inode_store *);
struct mdi_dependency mdi_cache_dependency(struct md_inode_store *,enum mdi_dependency_kind,
    const void *,size_t,const void *,size_t);
int mdi_cache_dependencies_current(const struct md_inode_store *,const struct mdi_dependency *,unsigned);
enum { MDI_PATH_PREFIX_DEPTH=32 };
/* Only directory prefixes are remembered, never terminal entries or authority.
 * Native suffixes also depend on the shared directory generation. */
struct mdi_path_prefix { unsigned count; struct mdi_node nodes[MDI_PATH_PREFIX_DEPTH]; };
struct md_path_cursor;
int mdi_path_prefix_start(struct md_inode_store *,struct md_path_cursor *,struct mdi_node *,struct mdi_path_prefix *);
void mdi_path_prefix_put(struct md_inode_store *,const char *,size_t,const struct mdi_path_prefix *);
void mdi_path_cache_destroy(struct md_inode_store *);
void mdi_directory_batch_destroy(struct md_inode_store *);
int mdi_landlock(struct md_inode_store *,const struct mdi_node *,const struct mdi_node *,uint64_t);
int mdi_landlock_collect(struct md_inode_store *,const struct mdi_node *,const char *root,
    const struct md_landlock_policy *,uint64_t *grants);
int mdi_landlock_object(struct md_inode_store *,const struct mdi_node *,uint64_t);
/* ENTRY retains the final directory entry (unlink/rename/create). NOFOLLOW
 * retains a final symlink except when a trailing slash requires traversal. */
enum mdi_follow { MDI_FOLLOW, MDI_NOFOLLOW, MDI_ENTRY };
int mdi_sql_error(int);
int mdi_sql_failure(int);
int mdi_sql(struct md_inode_store *, const char *);
/* Publication durability follows the destination lifetime. Transient mounts
 * retain transaction rollback, but have no power-loss persistence contract. */
int mdi_sync(struct md_inode_store *, int fd);
int mdi_sync_mtime(struct md_inode_store *,int fd,struct timespec mtime);
/* The caller holds the store gate, outside a SQLite transaction. */
int mdi_checkpoint(struct md_inode_store *);
/* Unpublished construction in one writer transaction. Only the objects
 * directory is deferred; end must succeed before the caller commits. */
int mdi_sync_batch_begin(struct md_inode_store *);
int mdi_sync_batch_end(struct md_inode_store *,int result);
enum { MDI_RESERVE_INITIAL = 2, MDI_RESERVE_BATCH = 32 };
/* Claims one durable, previously unpublished physical file in this transaction.
 * No live backing is recycled. The caller still syncs its final attributes. */
int mdi_reserve_file(struct md_inode_store *,char id[33],int flags,mode_t mode,struct stat *identity);
int mdi_open_created(struct md_inode_store *,const char *id,int flags,const struct stat *identity);
int mdi_begin(struct md_inode_store *, int write);
/* Runtime custody only: no guest inode, name, attribute or content changes.
 * Channel lifetime remains writable on readonly guest mounts/superblocks. */
int mdi_runtime_begin(struct md_inode_store *);
/* Promote the sole read snapshot under its already-held exclusive store gate.
 * Never releases the gate, re-resolves the pathname, or replays an operation. */
int mdi_write(struct md_inode_store *);
int mdi_backing_write(struct md_inode_store *,const struct mdi_node *);
int mdi_prepare(struct md_inode_store *, const char *, sqlite3_stmt **);
int mdi_query_acquire(struct md_inode_store *, enum mdi_query, sqlite3_stmt **);
int mdi_query_release(sqlite3_stmt *, int result);
int mdi_read_id(sqlite3_stmt *,int column,char out[33]);
int mdi_column_node(struct md_inode_store *,sqlite3_stmt *,int column,struct mdi_node *);
/* Returns a positive byte length or a negative error. Borrow until the next step. */
int mdi_borrow_name(sqlite3_stmt *,int column,const char **);
int mdi_read_name(sqlite3_stmt *,int column,char out[NAME_MAX+1]);
int mdi_step(struct md_inode_store *, sqlite3_stmt *);
int mdi_bind_id(sqlite3_stmt *, int, const char *);
int mdi_bind_name(sqlite3_stmt *, int, const char *);
int mdi_finish(struct md_inode_store *, int);
int mdi_name_valid(const char *);
int mdi_node(struct md_inode_store *, const char *, struct mdi_node *);
/* Walk the current transaction without changing the source catalogue. */
int mdi_visit_nodes(struct md_inode_store *,
    int (*visit)(struct md_inode_store *,const struct mdi_node *,void *),void *);
int mdi_super_preserve_writer(struct md_inode_store *,struct mdi_node *);
int mdi_backing_check_unused(struct md_inode_store *,const char *);
int mdi_fd(struct md_inode_store *, int, struct mdi_node *);
/* Unprojected descriptor identity. Cached directory pins supply only device, inode and type. */
int mdi_fd_identity(struct md_inode_store *, int, struct mdi_node *, struct stat *);
int mdi_descriptor_node(struct md_inode_store *,const struct stat *,struct mdi_node *);
int mdi_backing_node(struct md_inode_store *,struct md_fd_identity,struct mdi_node *);
int mdi_leaf_link(struct md_inode_store *,const struct stat *,const char *link,
        struct mdi_node *directory,char backing[NAME_MAX+34]);
/* The caller authenticates the live regular slot under its table turn. Only
 * native name resolution needs the matching kernel link and full stat. */
int mdi_observe_regular(struct md_inode_store *s,const struct stat *physical,const char *link,
        uint64_t dentry,int native_birth,char *out,size_t size,uint64_t *logical_inode);
int mdi_observe_regular_stat(struct md_inode_store *,struct stat *,const char *proc_path,int native_birth);
int mdi_lookup(struct md_inode_store *, const struct mdi_node *parent, const char *, struct mdi_node *, struct stat *, struct mdi_path_pin *);
int mdi_catalogue_lookup(struct md_inode_store *, const char *parent, const char *, struct mdi_node *);
int mdi_stat(struct md_inode_store *, const struct mdi_node *, struct stat *);
ssize_t mdi_readlink(struct md_inode_store *,const struct mdi_node *,char *,size_t,int empty);
void mdi_stat_project(const struct mdi_node *, struct stat *);
int mdi_backing_stat(struct md_inode_store *, const struct mdi_node *, struct stat *);
int mdi_backing_fstat(const struct mdi_node *, int, struct stat *);
int mdi_fstat(struct md_inode_store *, int, struct mdi_node *, struct stat *);
int mdi_fstat_origin(struct md_inode_store *, int, struct mdi_node *, struct stat *, int native_leaf);
/* Projects the physical stat of this held FD sampled in the same store read scope. */
int mdi_fstat_observed(struct md_inode_store *,int fd,struct mdi_node *,struct stat *,int native_leaf);
/* Directory selected in the current gate, including a validated prefix. */
int mdi_access(struct md_inode_store *, const struct mdi_node *, int);
/* Optional projected attributes belong to this node in this operation only. */
int mdi_permission(struct md_inode_store *,const struct mdi_node *,int mode,int real,const struct stat *observed);
int mdi_access_probe(struct md_inode_store *,const struct mdi_node *,const struct md_fs_request *,
    const struct stat *observed,int mount_readonly);
int mdi_permission_as(struct md_inode_store *, const struct mdi_node *, int, const struct md_identity *);
int mdi_open_permission(struct md_inode_store *, const struct mdi_node *, int flags, const struct stat *observed);
int mdi_may_remove(struct md_inode_store *,const struct mdi_location *,int directory);
int mdi_sticky_as(struct md_inode_store *, const struct mdi_location *, const struct md_identity *);
int mdi_metadata(struct md_inode_store *, const struct mdi_node *, uint32_t, uint32_t, mode_t);
int mdi_copy_metadata(struct md_inode_store *,const struct mdi_node *to,const struct mdi_node *from,const struct stat *);
int mdi_device_number(struct md_inode_store *, struct mdi_node *, dev_t);
int mdi_file_capability(struct md_inode_store *, const struct mdi_node *, const void *, size_t);
int mdi_acl_store(struct md_inode_store *, const struct mdi_node *, unsigned, const void *, size_t);
int mdi_acl_permission(struct md_inode_store *, const struct mdi_node *, const struct md_identity *, unsigned);
int mdi_acl_chmod(struct md_inode_store *, const struct mdi_node *, unsigned);
int mdi_acl_inherit(struct md_inode_store *, const struct mdi_node *, const struct mdi_node *, unsigned);
/* Derive a child's access ACL and mode. Only a directory inherits a default
 * ACL as well. The caller frees the returned extended access ACL, if any. */
int mdi_acl_birth(struct md_inode_store *,const struct mdi_node *parent,const struct mdi_node *directory,
        unsigned *mode,struct md_acl **access,size_t *size);
void md_inode_acl(struct md_inode_store *, const struct md_fs_request *, struct md_fs_result *, const struct md_fs_output *);
int mdi_attributes(struct md_inode_store *, const struct mdi_node *, void *, size_t);
int mdi_stored_attributes(struct md_inode_store *, const struct mdi_node *, mdi_attribute_sink, void *);
int mdi_replace_stored_attributes(struct md_inode_store *, const struct mdi_node *,
    struct md_inode_store *, const struct mdi_node *);
int mdi_xattr_permission(struct md_inode_store *, const struct mdi_node *, const char *, int);
int mdi_xattr_permission_as(struct md_inode_store *, const struct mdi_node *, const char *, int, const struct md_identity *);
int mdi_setattr_permission(struct md_inode_store *, const struct mdi_node *, const struct md_fs_request *, const struct md_identity *);
void md_inode_xattr(struct md_inode_store *, const struct md_fs_request *, struct md_fs_result *, const struct md_fs_output *);
void md_inode_xattr_origin(struct md_inode_store *, const struct md_fs_request *, struct md_fs_result *, const struct md_fs_output *, int native_leaf);
int mdi_walk(struct md_inode_store *, int, const char *, enum mdi_follow, int missing, struct mdi_location *);
/* Existing-object queries may request the selected node, attributes, or both
 * without materializing a parent/name pair. */
int mdi_walk_node(struct md_inode_store *, int, const char *, enum mdi_follow, struct mdi_node *, struct stat *);
int mdi_walk_stat(struct md_inode_store *, int, const char *, enum mdi_follow, struct mdi_location *, struct stat *);
int mdi_path_step(struct md_inode_store *, const struct mdi_node *, const char *,
        const char *tail, uint64_t resolve, struct mdi_node *, struct stat *, struct mdi_path_pin *);
int mdi_host_boundary(struct md_inode_store *, const char *parent, const char *name, const char *tail, uint64_t resolve);
int mdi_walk_resolved(struct md_inode_store *, int, const char *, enum mdi_follow, int missing,
        uint64_t resolve, struct mdi_location *);
int mdi_walk_pinned(struct md_inode_store *, int, const char *, enum mdi_follow, int missing,
        uint64_t resolve, struct mdi_location *, struct mdi_path_pin *,int regular_error);
int mdi_location_path(struct md_inode_store *, const struct mdi_location *, char *, size_t);
int mdi_node_path(struct md_inode_store *, const struct mdi_node *, char *, size_t);
int mdi_dentry_capture(struct md_inode_store *,const struct mdi_location *,uint64_t *);
int mdi_dentry_move(struct md_inode_store *,uint64_t,const char *,const char *);
int mdi_parent_writable(struct md_inode_store *, const struct mdi_node *);
int mdi_ancestor(struct md_inode_store *, const char *ancestor, const char *child);
int mdi_add_name(struct md_inode_store *, const char *parent, const char *name, const char *object);
int mdi_delete_name(struct md_inode_store *, const char *parent, const char *name);
int mdi_unlink_name(struct md_inode_store *,const struct mdi_location *);
int mdi_reparent(struct md_inode_store *, const struct mdi_node *, const char *parent);
int mdi_empty(struct md_inode_store *, const struct mdi_node *);
struct mdi_birth_attributes {
    uint32_t uid,gid;
    mode_t mode;
    int inherit;
};
int mdi_birth_attributes(struct md_inode_store *,const struct mdi_node *parent,
        mode_t kind,mode_t requested,struct mdi_birth_attributes *);
int mdi_allocate(struct md_inode_store *, mode_t kind, mode_t mode, int flags, const char *target,
        const char *parent, struct mdi_node *, int *fd);
/* First catalogue mutation after walking a guest name. Admit its parent
 * before allocating a body or changing rows in the caller's transaction. */
int mdi_allocate_child(struct md_inode_store *,struct mdi_node *parent,mode_t kind,
        mode_t mode,int flags,const char *target,struct mdi_node *,int *fd);
/* Build an unpublished regular file. The writer borrows the FD; allocation
 * owns synchronization, registration and close, including failed writes. */
typedef int (*mdi_fill)(int fd, const void *context);
int mdi_allocate_filled(struct md_inode_store *,const char *parent,struct mdi_node *,mdi_fill,const void *);
int mdi_copy_data(int source,int destination,off_t size,void *buffer,size_t capacity);
int mdi_allocate_root(struct md_inode_store *, struct mdi_node *);
int mdi_commit(struct md_inode_store *, int);
/* Publication ownership follows the SQL commit, even if event/sync retirement fails. */
int mdi_commit_owned(struct md_inode_store *,int,int *committed);
int mdi_register_object(struct md_inode_store *,const char *id,mode_t,int,uint32_t,uint32_t,
        const struct stat *,const char *parent,const char *scope,struct mdi_node *);
int mdi_random_id(char [33]);
/* Borrow the directory from the store through publication or discard. */
struct mdi_stage { int directory; char name[sizeof(MDI_STAGE_PREFIX)+32]; };
int mdi_stage_init(struct md_inode_store *,struct mdi_stage *,int catalogue);
int mdi_store_properties(struct md_inode_store *);
/* Called within the namespace write transaction, before exposing any writable
 * descriptor. Native data IO remains outside the namespace after this point. */
int mdi_copy_up(struct md_inode_store *, struct mdi_node *);
int mdi_copy_attributes(int source, int destination);
int mdi_clone_file(struct md_inode_store *,const char *parent,struct mdi_node *,int source,const struct stat *);
int mdi_replace_attributes(int source, int destination);
int mdi_overlay_replace_attributes(int source, int destination);
int mdi_sources_open(struct md_inode_store *);
/* Final source mutation in an unpublished scope's writer transaction. */
int mdi_sources_prune(struct md_inode_store *);
int mdi_sources_admit(struct md_inode_store *,int repair);
int mdi_volume_open(struct md_inode_store *);
int mdi_volume_check_root(struct md_inode_store *,int enroll);
int mdi_volume_source(struct md_inode_store *,int id,int fd,dev_t label,const struct stat *);
int mdi_volume_admit(struct md_inode_store *,dev_t label,dev_t live);
int mdi_volume_label(const struct md_inode_store *,dev_t live,dev_t *);
int mdi_volume_live(const struct md_inode_store *,dev_t label,dev_t *);
dev_t mdi_volume_new(const struct md_inode_store *,dev_t live);
/* Caller owns exclusive maintenance or an unpublished store. No live lower
 * store or ordinary open description may depend on untracked physical bodies. */
int mdi_discard_untracked_backings(struct md_inode_store *);
int mdi_retire_detached_objects(struct md_inode_store *);
int mdi_source_register(struct md_inode_store *, int objects, int *source);
/* Register a regular body already observed under the source lease. A guest
 * stat projects logical device/inode and cannot supply its physical key. */
static inline struct md_fd_identity mdi_physical_id(const struct mdi_node *node) {
    return (struct md_fd_identity){node->device,node->inode};
}
int mdi_import_shared(struct md_inode_store *, int source, const char *backing,
    struct md_fd_identity physical, struct mdi_node *);
int mdi_backing_directory(struct md_inode_store *, const struct mdi_node *);
int mdi_backing_open(struct md_inode_store *, const struct mdi_node *, int flags);
int mdi_backing_pin(struct md_inode_store *,const struct mdi_node *,struct stat *);
int mdi_backing_path(struct md_inode_store *, const struct mdi_node *, char *, size_t);
/* Consumes the outermost lookup scope before acquiring any channel lease. */
int mdi_fifo_finish(struct md_inode_store *,const struct mdi_node *,int flags,uint64_t dentry,
    struct md_open_completion *);
int mdi_channel(struct md_inode_store *, const struct mdi_node *, char [33], int *source);
int mdi_channel_node(struct md_inode_store *,const char channel[33],struct mdi_node *,int *source);
int mdi_channel_copy(struct md_inode_store *, const struct mdi_node *, struct md_inode_store *, const struct mdi_node *);
int mdi_fifo_descriptor(struct md_inode_store *, const struct stat *, struct mdi_node *);
void mdi_fifo_close(struct md_inode_store *);
int mdi_event(struct md_inode_store *, const char *parent, const struct mdi_node *,
        const char *name, unsigned mask, unsigned *cookie);
int mdi_removed_event(struct md_inode_store *, const struct mdi_location *, int parent_event);
int mdi_watch_marker(struct md_inode_store *,const char *);
int mdi_path_pin_events(struct md_inode_store *);
int mdi_watch_present(struct md_inode_store *);
int mdi_events_committed(struct md_inode_store *);
#endif
