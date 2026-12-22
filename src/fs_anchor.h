#ifndef MD_FS_ANCHOR_H
#define MD_FS_ANCHOR_H
#include "fd_object.h"

/* Worker-produced path provenance, not an open-file-description mirror. Pins
 * the mount view, file identity and backing-store lifetime, not its SQLite
 * connection; the kernel owns data IO and locks. Process-local pointers never
 * cross RPC; private peers use the explicit origin-transfer contract. */
struct md_fs_anchor;
struct md_fs_info;
struct md_mount_namespace;
struct md_mount_namespace *md_fs_anchor_view(const struct md_fs_anchor *);
struct md_fd_object *md_fs_anchor_object(struct md_fs_anchor *);
/* The object itself is an anchor; do not consult a provider's path origin. */
struct md_fs_anchor *md_fs_anchor_direct(struct md_fd_object *);
struct md_fs_anchor *md_fs_anchor_from_object(struct md_fd_object *);
struct md_fs_anchor *md_fs_anchor_retain(struct md_fs_anchor *);
void md_fs_anchor_release(struct md_fs_anchor *);
/* Borrowed O_PATH descriptor, never data IO. A regular file placed with
 * its live table slot can have no independent descriptor (-1). */
int md_fs_anchor_fd(const struct md_fs_anchor *);
/* The authenticated table slot, not a private pin, holds this regular inode. */
int md_fs_anchor_regular_slot(const struct md_fs_anchor *);
/* The unpublished birth is owned exclusively by the pending table update.
 * The application now owns the data file; retire its temporary lookup pin
 * before the staged name becomes observable. */
void md_fs_anchor_finish_birth(struct md_fs_anchor *);
/* Immutable type when captured; zero means unknown, never a guessed type. */
unsigned md_fs_anchor_kind(const struct md_fs_anchor *);
/* Immutable lookup bits to XOR with the live kernel status flags. */
unsigned md_fs_anchor_status_difference(const struct md_fs_anchor *);
/* A single native data identity; excludes synthetic children and alternate carriers. */
unsigned md_fs_anchor_carrier_kind(const struct md_fd_object *);
/* Provider-only child: the pin identifies its parent, not a data inode. */
int md_fs_anchor_virtual(const struct md_fs_anchor *);
/* An inode-store directory cannot enumerate the caller's live FD table. */
int md_fs_anchor_stored_directory(const struct md_fs_anchor *);
struct md_inode_store;
int md_fs_anchor_native_leaf(const struct md_fs_anchor *,const struct md_inode_store *,int fd);
/* Live mount policy under the caller's already retained provenance. */
unsigned md_fs_anchor_policy(const struct md_fs_anchor *);
/* Metadata effects on an ordinary writable host attachment need no provider
 * mutation. The caller still owns the FD-table turn and native result. */
int md_fs_anchor_native_metadata(const struct md_fs_anchor *);
/* An unprojected regular file whose authenticated slot owns its identity. */
int md_fs_anchor_native_slot(const struct md_fs_anchor *,struct md_fs_info *);
struct md_cgroup_view;
/* Borrowed provider identity, pinned by this anchor's mount lifetime. */
struct md_cgroup_view *md_fs_anchor_cgroup(const struct md_fs_anchor *);
struct md_procfs_policy;
const struct md_procfs_policy *md_fs_anchor_proc_policy(const struct md_fs_anchor *);
/* Add placement identity to provider metadata without exposing its carrier. */
void md_fs_anchor_mount_info(const struct md_fs_anchor *,struct md_fs_info *);
int md_fs_anchor_same(const struct md_fs_anchor *, const struct md_fs_anchor *);
/* Object identity only, not authority to associate an arbitrary FD with a view.
 * Callers establish that association before checking the actual kernel object. */
int md_fs_anchor_check_fd(const struct md_fs_anchor *, int);
int md_fs_anchor_proc_directory_id(const struct md_fs_anchor *,int,uint64_t *,uint64_t *);
#endif
