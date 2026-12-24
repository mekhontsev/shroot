#define _GNU_SOURCE
#include "sealed_manifest.h"
#include "proc_namespace.h"
#include "task_resources.h"
#include "fs_anchor.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>

int md_namespace_native(enum md_namespace_kind kind,const struct md_task_resources *r) {
    if (kind<MD_NAMESPACE_USER || kind>MD_NAMESPACE_CGROUP) return 0;
    struct md_namespace_reference ref={.kind=kind};
    if (!r || !(r->host_namespaces&md_namespace_reference_type(&ref))) return 0;
    if (kind==MD_NAMESPACE_PID) return !md_pid_identity_namespace(r->pid);
    if (kind==MD_NAMESPACE_PID_CHILDREN) return !r->pid_children;
    return 1;
}
int md_namespace_borrow(enum md_namespace_kind kind, const struct md_task_resources *r,
        struct md_user_namespace *user,struct md_namespace_reference *out) {
    if (!r) return -ENOENT;
    if (kind<MD_NAMESPACE_USER || kind>MD_NAMESPACE_CGROUP) return -EINVAL;
    if (md_namespace_native(kind,r)) return -EXDEV;
    struct md_namespace_reference ref={.kind=kind};
    /* NULL denotes the initial user/PID namespace, not an initial mount
     * namespace. Only a filesystem provider owns a logical mount tree. */
    switch (kind) {
    case MD_NAMESPACE_USER: ref.value.user=user; break;
    case MD_NAMESPACE_MOUNT:
        if (!r->mounts) return -ENOENT;
        ref.value.mount=r->mounts; break;
    case MD_NAMESPACE_UTS:
        if (!r->uts) return -ENOENT;
        ref.value.uts=r->uts; break;
    case MD_NAMESPACE_IPC:
        if (!r->ipc) return -ENOENT;
        ref.value.ipc=r->ipc; break;
    case MD_NAMESPACE_PID: ref.value.pid=md_pid_identity_namespace(r->pid); break;
    case MD_NAMESPACE_PID_CHILDREN:
        if (!md_pid_namespace_initialized(r->pid_children)) return -ENOENT;
        ref.value.pid=r->pid_children; ref.kind=MD_NAMESPACE_PID; break;
    case MD_NAMESPACE_NETWORK:
        if (!r->network) return -ENOENT;
        ref.value.network=r->network; break;
    case MD_NAMESPACE_CGROUP:
        if (!r->cgroup_namespace) return -ENOENT;
        ref.value.cgroup=r->cgroup_namespace; break;
    default: return -EINVAL;
    }
    *out=ref;
    return 0;
}
static struct md_namespace_reference namespace_copy(const struct md_namespace_reference *ref) {
    struct md_namespace_reference next=*ref;
    switch (ref->kind) {
    case MD_NAMESPACE_USER: md_user_namespace_retain(next.value.user); break;
    case MD_NAMESPACE_MOUNT: md_mount_namespace_retain(next.value.mount); break;
    case MD_NAMESPACE_UTS: md_uts_namespace_retain(next.value.uts); break;
    case MD_NAMESPACE_IPC: md_ipc_namespace_retain(next.value.ipc); break;
    case MD_NAMESPACE_PID: case MD_NAMESPACE_PID_CHILDREN: md_pid_namespace_retain(next.value.pid); break;
    case MD_NAMESPACE_NETWORK: md_network_namespace_retain(next.value.network); break;
    case MD_NAMESPACE_CGROUP: md_cgroup_namespace_retain(next.value.cgroup); break;
    }
    return next;
}
void md_namespace_reference_release(struct md_namespace_reference *ref) {
    switch (ref->kind) {
    case MD_NAMESPACE_USER: md_user_namespace_release(ref->value.user); break;
    case MD_NAMESPACE_MOUNT: md_mount_namespace_release(ref->value.mount); break;
    case MD_NAMESPACE_UTS: md_uts_namespace_release(ref->value.uts); break;
    case MD_NAMESPACE_IPC: md_ipc_namespace_release(ref->value.ipc); break;
    case MD_NAMESPACE_PID: case MD_NAMESPACE_PID_CHILDREN: md_pid_namespace_release(ref->value.pid); break;
    case MD_NAMESPACE_NETWORK: md_network_namespace_release(ref->value.network); break;
    case MD_NAMESPACE_CGROUP: md_cgroup_namespace_release(ref->value.cgroup); break;
    }
    *ref=(struct md_namespace_reference){0};
}
void md_namespace_reference_stat(const struct md_namespace_reference *ref, struct stat *out) {
    uint64_t inode=0;
    switch (ref->kind) {
    case MD_NAMESPACE_USER: inode=md_user_namespace_inode(ref->value.user); break;
    case MD_NAMESPACE_MOUNT: inode=md_mount_namespace_inode(ref->value.mount); break;
    case MD_NAMESPACE_UTS: inode=md_uts_namespace_inode(ref->value.uts); break;
    case MD_NAMESPACE_IPC: inode=md_ipc_namespace_inode(ref->value.ipc); break;
    case MD_NAMESPACE_PID: case MD_NAMESPACE_PID_CHILDREN: inode=md_pid_namespace_inode(ref->value.pid); break;
    case MD_NAMESPACE_NETWORK: inode=md_network_namespace_inode(ref->value.network); break;
    case MD_NAMESPACE_CGROUP: inode=md_cgroup_namespace_inode(ref->value.cgroup); break;
    }
    *out=(struct stat){.st_dev=UINT32_C(0xfffe0000)+(unsigned)ref->kind,
        .st_ino=inode,.st_mode=S_IFREG|0444,.st_nlink=1,.st_blksize=getpagesize()};
}
unsigned long md_namespace_reference_type(const struct md_namespace_reference *ref) {
    static const unsigned long types[]={CLONE_NEWUSER,CLONE_NEWNS,CLONE_NEWUTS,CLONE_NEWIPC,CLONE_NEWPID,CLONE_NEWPID,CLONE_NEWNET,CLONE_NEWCGROUP};
    return types[ref->kind];
}
const struct md_user_namespace *md_namespace_reference_owner(const struct md_namespace_reference *ref) {
    switch (ref->kind) {
    case MD_NAMESPACE_USER: return md_user_namespace_parent(ref->value.user);
    case MD_NAMESPACE_MOUNT: return md_mount_namespace_owner(ref->value.mount);
    case MD_NAMESPACE_UTS: return md_uts_namespace_owner(ref->value.uts);
    case MD_NAMESPACE_IPC: return md_ipc_namespace_owner(ref->value.ipc);
    case MD_NAMESPACE_PID: case MD_NAMESPACE_PID_CHILDREN: return md_pid_namespace_owner(ref->value.pid);
    case MD_NAMESPACE_NETWORK: return md_network_namespace_owner(ref->value.network);
    case MD_NAMESPACE_CGROUP: return md_cgroup_namespace_owner(ref->value.cgroup);
    }
    return NULL;
}
int md_namespace_reference_related(const struct md_namespace_reference *ref,
        const struct md_user_namespace *caller, const struct md_pid_namespace *pid,
        int parent, struct md_namespace_reference *out) {
    if (parent && ref->kind!=MD_NAMESPACE_USER && ref->kind!=MD_NAMESPACE_PID) return -EINVAL;
    if (ref->kind==MD_NAMESPACE_USER && !ref->value.user) return -EPERM;
    const struct md_user_namespace *owner=md_namespace_reference_owner(ref);
    if (!md_user_namespace_contains(caller,owner)) return -EPERM;
    if (parent && ref->kind==MD_NAMESPACE_PID) {
        if (!ref->value.pid || !md_pid_namespace_contains(pid,md_pid_namespace_parent(ref->value.pid))) return -EPERM;
        *out=(struct md_namespace_reference){.kind=MD_NAMESPACE_PID,
            .value.pid=md_pid_namespace_retain(md_pid_namespace_parent(ref->value.pid))};
        return 0;
    }
    *out=(struct md_namespace_reference){.kind=MD_NAMESPACE_USER,
        .value.user=md_user_namespace_retain((struct md_user_namespace *)owner)};
    return 0;
}

struct namespace_file {
    atomic_uint references;
    struct md_namespace_reference namespace;
    struct md_fs_anchor *origin;
    int carrier;
};
static void *file_retain(void *context) {
    struct namespace_file *f=context;
    atomic_fetch_add_explicit(&f->references,1,memory_order_relaxed); return f;
}
static void file_release(void *context) {
    struct namespace_file *f=context;
    if (atomic_fetch_sub_explicit(&f->references,1,memory_order_acq_rel)!=1) return;
    close(f->carrier); md_fs_anchor_release(f->origin);
    md_namespace_reference_release(&f->namespace); free(f);
}
static const struct md_namespace_reference *file_reference(void *context) {
    return &((struct namespace_file *)context)->namespace;
}
static struct md_fs_anchor *file_origin(void *context) {
    return ((struct namespace_file *)context)->origin;
}
static int file_stat(void *context,struct stat *out) {
    md_namespace_reference_stat(file_reference(context),out); return 0;
}
static int file_access(void *context,const struct md_identity *id,unsigned mode) {
    (void)context; (void)id;
    return mode&~(R_OK|W_OK|X_OK) ? -EINVAL : mode&(W_OK|X_OK) ? -EACCES : 0;
}
static int file_descriptor(void *context,int flags) {
    struct namespace_file *f=context;
    return md_sealed_carrier_descriptor(f->carrier,flags);
}
static void *file_at(void *context,struct md_fs_anchor *origin) {
    struct namespace_file *old=context;
    if (!origin && !old->origin) return file_retain(old);
    struct namespace_file *f=calloc(1,sizeof(*f));
    if (!f) return NULL;
    f->carrier=fcntl(old->carrier,F_DUPFD_CLOEXEC,3);
    if (f->carrier<0) { int error=errno; free(f); errno=error; return NULL; }
    atomic_init(&f->references,1); f->namespace=namespace_copy(&old->namespace);
    f->origin=md_fs_anchor_retain(origin); return f;
}
static const struct md_control_file_ops file_ops={
    .retain=file_retain,.release=file_release,.stat=file_stat,.access=file_access,
    .filesystem=NSFS_MAGIC,.nonseekable=1,.descriptor=file_descriptor,
    .namespace_reference=file_reference,.at=file_at,.origin=file_origin
};
struct md_control_file md_namespace_file_new(const struct md_namespace_reference *ref) {
    struct namespace_file *f=calloc(1,sizeof(*f));
    if (!f) return (struct md_control_file){0};
    f->carrier=md_sealed_carrier("namespace",NULL);
    if (f->carrier<0) {
        int error=-f->carrier;
        free(f); errno=error; return (struct md_control_file){0};
    }
    atomic_init(&f->references,1); f->namespace=namespace_copy(ref);
    return (struct md_control_file){&file_ops,f};
}
