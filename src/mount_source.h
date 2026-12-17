#ifndef MD_MOUNT_SOURCE_H
#define MD_MOUNT_SOURCE_H
#include "mount_instance.h"
struct md_filesystem;
struct md_fs_request;
struct md_inode_store;
struct md_task_snapshot;
/* Only provider inputs cross from fsopen to CREATE. Path resolution still
 * belongs to the configuring task, not a synthetic task snapshot. */
struct md_mount_scope {
    struct md_pid_namespace *pid;
    struct md_cgroup_member *cgroup;
    struct md_cgroup_namespace *cgroup_namespace;
    struct md_network_namespace *network;
    struct md_ipc_namespace *ipc;
};
struct md_mount_scope md_mount_scope_borrow(const struct md_task_snapshot *,unsigned type);
/* An unplaced filesystem owns its root and provider, not a mount namespace.
 * Both mount ABIs attach this same prepared source through the mount engine. */
struct md_mount_source {
    int fd;
    unsigned policy;
    enum md_mount_backing backing;
    struct md_inode_lifetime *storage;
    struct md_pid_namespace *pid;
    struct md_devpts *devpts;
    struct md_cgroup_view *cgroup;
    struct md_sysfs *sysfs;
    struct md_provider_tree *provider;
    struct md_ipc_namespace *ipc;
};
/* Borrow the prepared source. A provider may supply its directory lease
 * directly at startup; only the provider retains that open description. */
int md_mount_source_pin(struct md_mount_endpoint **,const struct md_mount_source *);
void md_mount_source_close(struct md_mount_source *);
/* Consumes the freshly prepared inode root, including on failure. */
int md_mount_source_inode(struct md_inode_store *,int root,int readonly,struct md_mount_source *);
/* The actor supplies the opener's namespaces, independently of the task
 * resolving paths. Returned policy contains only intrinsic mount constraints. */
int md_mount_source_create(struct md_filesystem *,const struct md_fs_request *,
    const struct md_mount_scope *,struct md_mount_source *);
#endif
