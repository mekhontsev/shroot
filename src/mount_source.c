#define _GNU_SOURCE
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "procfs_view.h"
#include "fuse_view.h"
#include "render_device.h"
#include "binfmt.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

struct md_mount_scope md_mount_scope_borrow(const struct md_task_snapshot *actor,unsigned type) {
    struct md_mount_scope scope={0};
    if (!actor) return scope;
    switch (type) {
    case MD_FS_MOUNT_PROC: scope.pid=md_pid_identity_namespace(actor->pid); break;
    case MD_FS_MOUNT_CGROUP: case MD_FS_MOUNT_CGROUP2:
        scope.cgroup=actor->cgroup; scope.cgroup_namespace=actor->cgroup_namespace; break;
    case MD_FS_MOUNT_SYSFS: scope.network=actor->network; break;
    case MD_FS_MOUNT_MQUEUE: scope.ipc=actor->ipc; break;
    }
    return scope;
}
int md_mount_source_pin(struct md_mount_endpoint **out,const struct md_mount_source *s) {
    int lease=s->provider ? md_provider_tree_root(s->provider) : s->devpts ? md_devpts_root(s->devpts) : -1;
    /* A prepared path may name the same directory with different status
     * flags. Only replace the provider's own borrowed lease, never that pin. */
    int fd=s->fd==lease && lease>=0 ? openat(lease,".",O_PATH|O_DIRECTORY|O_CLOEXEC)
        : fcntl(s->fd,F_DUPFD_CLOEXEC,3);
    return md_mount_endpoint_take(out,fd);
}
void md_mount_source_close(struct md_mount_source *s) {
    if (s->fd>=0) close(s->fd);
    md_inode_lifetime_release(s->storage);
    md_pid_namespace_release(s->pid);
    md_devpts_release(s->devpts);
    md_cgroup_release(s->cgroup);
    md_sysfs_release(s->sysfs);
    md_provider_tree_release(s->provider);
    md_ipc_namespace_release(s->ipc);
    *s=(struct md_mount_source){.fd=-1};
}
int md_mount_source_inode(struct md_inode_store *store,int root,int readonly,struct md_mount_source *out) {
    if (root<0) return root;
    int r=readonly ? md_inode_store_reconfigure(store,1) : 0;
    if (r) { close(root); return r; }
    *out=(struct md_mount_source){.fd=root,.backing=MD_MOUNT_INODE,
        .storage=md_inode_lifetime_retain(store->lifetime),
        .policy=store->readonly ? MD_MOUNT_READONLY : 0};
    return 0;
}
static int sysfs_source(struct md_filesystem *fs,const struct md_fs_request *q,struct md_network_namespace *network,
        struct md_mount_source *out) {
    if (q->flags&~MD_FS_MOUNT_FLAGS) return -EOPNOTSUPP;
    if (q->value_size && (q->value_size!=1 || *(const char *)q->value)) return -EOPNOTSUPP;
    if (!network) return -EOPNOTSUPP;
    if (!md_identity_capable_in(fs->store->identity,md_network_namespace_owner(network),CAP_SYS_ADMIN)) return -EPERM;
    int parent=md_fs_private_mounts_parent(fs->store);
    if (parent<0) return parent;
    struct md_mount_source s={.fd=-1,.backing=MD_MOUNT_SYSFS,
        .policy=MD_MOUNT_NOSUID|MD_MOUNT_NODEV|MD_MOUNT_NOEXEC};
    s.sysfs=md_sysfs_new(parent,network,fs->store->identity);
    int error=errno; close(parent); errno=error;
    if (!s.sysfs) return -errno;
    if (fs->render_device.ops) {
        int r=md_render_device_sysfs(fs->render_device,md_sysfs_root(s.sysfs));
        if (r) { md_mount_source_close(&s); return r; }
    }
    s.provider=md_provider_tree_retain(md_sysfs_provider(s.sysfs));
    int policy=md_mount_policy_set(md_provider_tree_super_policy(s.provider),q->flags&MS_RDONLY ? MD_MOUNT_READONLY : 0);
    if (policy) { md_mount_source_close(&s); return policy; }
    s.fd=openat(md_sysfs_root(s.sysfs),".",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (s.fd<0) { int r=-errno; md_mount_source_close(&s); return r; }
    *out=s; return 0;
}
static int mqueue_source(struct md_filesystem *fs,const struct md_fs_request *q,struct md_ipc_namespace *ipc,
        struct md_mount_source *out) {
    if (q->flags&~MD_FS_MOUNT_FLAGS) return -EOPNOTSUPP;
    if (q->value_size && (q->value_size!=1 || *(const char *)q->value)) return -EOPNOTSUPP;
    if (!ipc) return -EOPNOTSUPP;
    if (!md_identity_capable_in(fs->store->identity,md_ipc_namespace_owner(ipc),CAP_SYS_ADMIN)) return -EPERM;
    int parent=md_fs_private_mounts_parent(fs->store);
    if (parent<0) return parent;
    struct md_mqueue_view *view=md_ipc_namespace_queues(ipc,parent);
    int error=errno; close(parent); errno=error;
    if (!view) return -errno;
    int fd=md_mqueue_open_root(view);
    if (fd<0) return fd;
    *out=(struct md_mount_source){.fd=fd,.backing=MD_MOUNT_MQUEUE,
        .policy=(q->flags&MS_RDONLY ? MD_MOUNT_READONLY : 0)|MD_MOUNT_NOSUID|MD_MOUNT_NODEV|MD_MOUNT_NOEXEC,
        .ipc=md_ipc_namespace_retain(ipc)};
    return 0;
}
int md_mount_source_create(struct md_filesystem *fs,const struct md_fs_request *q,
        const struct md_mount_scope *scope,struct md_mount_source *out) {
    if (q->mode==MD_FS_MOUNT_BINFMT) {
        if (q->flags&~MD_FS_MOUNT_FLAGS) return -EOPNOTSUPP;
        if (q->value_size && (q->value_size!=1 || *(const char *)q->value)) return -EINVAL;
        int parent=md_fs_private_mounts_parent(fs->store);
        if (parent<0) return parent;
        struct md_mount_source s={.fd=-1,.backing=MD_MOUNT_PROVIDER,
            .policy=MD_MOUNT_NOSUID|MD_MOUNT_NODEV|MD_MOUNT_NOEXEC};
        int error=md_binfmt_mount(fs->binfmt,parent,fs->store->identity,q->flags&MS_RDONLY,&s.provider);
        close(parent);
        if (!error) {
            s.fd=openat(md_provider_tree_root(s.provider),".",O_PATH|O_DIRECTORY|O_CLOEXEC);
            if (s.fd<0) error=-errno;
        }
        if (error) md_mount_source_close(&s); else *out=s;
        return error;
    }
    if (q->mode==MD_FS_MOUNT_TMPFS || q->mode==MD_FS_MOUNT_RAMFS) return md_fs_mount_temporary(fs,q,out);
    if (q->mode==MD_FS_MOUNT_OVERLAY) return md_fs_mount_overlay(fs,q,out);
    if (q->mode==MD_FS_MOUNT_SYSFS) return sysfs_source(fs,q,scope->network,out);
    if (q->mode==MD_FS_MOUNT_MQUEUE) return mqueue_source(fs,q,scope->ipc,out);
    if (q->mode==MD_FS_MOUNT_FUSE) return md_fuse_view_source(fs,q,out);
    int devpts=q->mode==MD_FS_MOUNT_DEVPTS;
    int cgroup=q->mode==MD_FS_MOUNT_CGROUP || q->mode==MD_FS_MOUNT_CGROUP2;
    if (!devpts && !cgroup && q->mode!=MD_FS_MOUNT_PROC) return -ENODEV;
    if (q->flags&~MD_FS_MOUNT_FLAGS) return -ENOTSUP;
    struct md_pid_namespace *pid=scope->pid;
    if (!devpts && !cgroup && !md_identity_capable_in(fs->store->identity,md_pid_namespace_owner(pid),CAP_SYS_ADMIN)) return -EPERM;
    if (cgroup && !scope->cgroup) return -EOPNOTSUPP;
    if (cgroup && !md_identity_capable_in(fs->store->identity,
            md_cgroup_namespace_owner(scope->cgroup_namespace),CAP_SYS_ADMIN)) return -EPERM;
    struct md_mount_source s={.fd=-1,
        .backing=devpts ? MD_MOUNT_DEVPTS : cgroup ? MD_MOUNT_CGROUP : MD_MOUNT_PROC,
        .policy=MD_MOUNT_NOSUID|MD_MOUNT_NOEXEC|(devpts ? 0 : MD_MOUNT_NODEV)};
    if (cgroup && (q->flags&MS_RDONLY)) s.policy|=MD_MOUNT_READONLY;
    if (devpts || cgroup) {
        int parent=md_fs_private_mounts_parent(fs->store);
        if (parent<0) return parent;
        if (devpts) s.devpts=md_devpts_new(parent,q->value_size ? q->value : NULL,fs->store->identity);
        else s.cgroup=md_cgroup_mount(scope->cgroup,parent,q->mode==MD_FS_MOUNT_CGROUP,fs->store->identity,
            scope->cgroup_namespace,q->value_size ? q->value : NULL);
        int error=errno; close(parent); errno=error;
        if ((devpts && !s.devpts) || (cgroup && !s.cgroup)) return -errno;
        if (devpts) {
            int r=md_mount_policy_set(md_devpts_super_policy(s.devpts),q->flags&MS_RDONLY ? MD_MOUNT_READONLY : 0);
            if (r) { md_mount_source_close(&s); return r; }
        }
    } else {
        s.pid=md_pid_namespace_retain(pid);
        int parent=md_fs_private_mounts_parent(fs->store);
        if (parent<0) { md_mount_source_close(&s); return parent; }
        s.provider=md_procfs_new(parent,q->value_size ? q->value : NULL,fs->store->identity,NULL);
        int error=errno; close(parent);
        if (!s.provider) { md_mount_source_close(&s); return -error; }
        md_provider_tree_set_owner(s.provider,md_pid_namespace_owner(pid));
        int r=md_mount_policy_set(md_provider_tree_super_policy(s.provider),q->flags&MS_RDONLY ? MD_MOUNT_READONLY : 0);
        if (r) { md_mount_source_close(&s); return r; }
    }
    s.fd=devpts ? openat(md_devpts_root(s.devpts),".",O_PATH|O_DIRECTORY|O_CLOEXEC)
        : cgroup ? md_cgroup_open_root(s.cgroup,scope->cgroup_namespace)
        : openat(md_provider_tree_root(s.provider),".",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (s.fd<0) { int r=-errno; md_mount_source_close(&s); return r; }
    *out=s; return 0;
}
