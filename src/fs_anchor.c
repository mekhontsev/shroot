#define _GNU_SOURCE
#include "fs_mount_internal.h"
#include "inode_lifetime.h"
#include "inode_fifo.h"
#include "mount_graph.h"
#include "temporary_directory.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct md_fs_anchor **directory_bucket(struct md_fs_mounts *tree,dev_t device,ino_t inode) {
    return &tree->directories[(inode^device)%(sizeof(tree->directories)/sizeof(*tree->directories))];
}
static void directory_publish(struct md_fs_anchor *p) {
    struct md_fs_mounts *tree=p->view->tree;
    struct md_fs_anchor **head=directory_bucket(tree,p->device,p->inode);
    pthread_mutex_lock(&tree->directory_lock);
    p->indexed_directory=1;
    p->directory_link=head;
    p->directory_next=*head;
    if (*head) (*head)->directory_link=&p->directory_next;
    *head=p;
    atomic_fetch_add_explicit(&tree->directory_count,1,memory_order_relaxed);
    pthread_mutex_unlock(&tree->directory_lock);
}
struct md_fs_anchor *md_view_directory_retain(struct md_fs_mounts *tree,const struct md_view_mount *mount,
        const struct stat *st) {
    pthread_mutex_lock(&tree->directory_lock);
    struct md_fs_anchor *p=*directory_bucket(tree,st->st_dev,st->st_ino);
    for (;p;p=p->directory_next)
        if (p->mount==mount && p->device==st->st_dev && p->inode==st->st_ino
                && md_fd_object_try_retain(&p->object)) break;
    pthread_mutex_unlock(&tree->directory_lock);
    return p;
}
static void destroy(struct md_fd_object *object) {
    struct md_fs_anchor *p=(void *)object;
    if (p->indexed_directory) {
        struct md_fs_mounts *tree=p->view->tree;
        pthread_mutex_lock(&tree->directory_lock);
        *p->directory_link=p->directory_next;
        if (p->directory_next) p->directory_next->directory_link=p->directory_link;
        atomic_fetch_sub_explicit(&tree->directory_count,1,memory_order_relaxed);
        pthread_mutex_unlock(&tree->directory_lock);
    }
    if (p->fd>=0) close(p->fd);
    if (p->mount_pin>=0) close(p->mount_pin);
    if (p->tmpfile_lease>=0) md_temporary_directory_release(p->tmpfile_lease);
    md_inode_fifo_release(p->fifo_custody);
    if (p->mount && atomic_fetch_sub_explicit(&p->mount->anchors,1,memory_order_acq_rel)==1)
        md_mount_family_retire(p->view);
    md_mount_namespace_release(p->view);
    md_inode_lifetime_release(p->lifetime); free(p->child); free(p);
}
static const struct md_fd_object_type type={.destroy=destroy};
struct md_fd_object *md_fs_anchor_object(struct md_fs_anchor *p) { return p ? &p->object : NULL; }
struct md_fs_anchor *md_fs_anchor_from_object(struct md_fd_object *p) {
    return !p ? NULL : p->type==&type ? (void *)p : p->type->origin ? p->type->origin(p) : NULL;
}
struct md_fs_anchor *md_fs_anchor_retain(struct md_fs_anchor *p) {
    md_fd_object_retain(md_fs_anchor_object(p)); return p;
}
void md_fs_anchor_release(struct md_fs_anchor *p) { md_fd_object_release(md_fs_anchor_object(p)); }
int md_fs_anchor_fd(const struct md_fs_anchor *p) { return p ? p->fd : -1; }
void md_fs_anchor_finish_birth(struct md_fs_anchor *p) {
    if (p && p->independent_path && p->kind==S_IFREG && p->fd>=0) {
        close(p->fd); p->fd=-1; p->independent_path=0;
    }
}
unsigned md_fs_anchor_kind(const struct md_fs_anchor *p) { return p ? p->kind : 0; }
unsigned md_fs_anchor_carrier_kind(const struct md_fd_object *object) {
    if (!object || object->type!=&type) return 0;
    const struct md_fs_anchor *p=(const void *)object;
    return !p->child && !p->endpoint.inode ? p->kind : 0;
}
int md_fs_anchor_virtual(const struct md_fs_anchor *p) { return p && p->child; }
int md_fs_anchor_native_leaf(const struct md_fs_anchor *p,const struct md_inode_store *s,int fd) {
    return p && p->native_leaf && md_inode_lifetime_same(p->lifetime,md_inode_store_lifetime(s))
        && (p->fd>=0 ? fd==p->fd : !md_fs_anchor_check_fd(p,fd));
}
unsigned md_fs_anchor_policy(const struct md_fs_anchor *p) {
    if (!p || !p->view) return 0;
    const struct md_view_mount *mount=p->mount ? p->mount : &p->view->base;
    return md_view_policy_flags(mount);
}
int md_fs_anchor_native_metadata(const struct md_fs_anchor *p) {
    return p && p->tmpfile_lease<0 && !p->child && p->mount && p->mount->backing==MD_MOUNT_NATIVE
        && !md_view_readonly(p->mount);
}
int md_fs_anchor_native_slot(const struct md_fs_anchor *p,struct md_fs_info *out) {
    if (!p || p->fd>=0 || p->kind!=S_IFREG || !p->mount || p->mount->backing!=MD_MOUNT_NATIVE
            || p->mount->provider || p->mount->file.ops || p->tmpfile_lease>=0) return 0;
    if (out) {
        out->inode=p->inode; out->device=p->device;
        md_fs_anchor_mount_info(p,out);
    }
    return 1;
}
struct md_cgroup_view *md_fs_anchor_cgroup(const struct md_fs_anchor *p) {
    return p && p->mount ? p->mount->cgroup : NULL;
}
void md_fs_anchor_mount_info(const struct md_fs_anchor *p,struct md_fs_info *info) {
    if (!p || !p->mount) return;
    md_fs_info_mount(info,p->mount->id,
        !p->child && p->device==p->mount->native.st_dev && p->inode==p->mount->native.st_ino);
}
int md_fs_anchor_same(const struct md_fs_anchor *a, const struct md_fs_anchor *b) {
    return a && b && a->view==b->view && a->mount==b->mount
        && a->device==b->device && a->inode==b->inode
        && a->dentry==b->dentry && a->native_leaf==b->native_leaf
        && (a->child && b->child ? !strcmp(a->child,b->child) : a->child==b->child)
        && md_inode_lifetime_same(a->lifetime,b->lifetime);
}
struct md_mount_namespace *md_fs_anchor_view(const struct md_fs_anchor *p) {
    return p ? p->view : NULL;
}
static int check_fd(const struct md_fs_anchor *p, int fd,struct stat *physical) {
    if (!p || fd<0) return -EINVAL;
    /* The retained anchor owns this descriptor until its final release. Only
     * a separately supplied descriptor needs a kernel identity check. */
    if (fd==p->fd) return physical && fstat(fd,physical) ? -errno : 0;
    if (p->child) return -ESTALE;
    struct stat st;
    if (!physical) physical=&st;
    if (fstat(fd,physical)) return -errno;
    return (physical->st_dev==p->device && physical->st_ino==p->inode)
        || (p->endpoint.inode && physical->st_dev==p->endpoint.device && physical->st_ino==p->endpoint.inode)
        ? 0 : -ESTALE;
}
int md_fs_anchor_check_fd(const struct md_fs_anchor *p, int fd) {
    return check_fd(p,fd,NULL);
}
static struct md_fs_anchor *create(struct md_inode_lifetime *lifetime,
        struct md_mount_namespace *view, struct md_view_mount *mount, int fd, int pin, dev_t device, ino_t inode) {
    if (!mount && view) mount=&view->base;
    struct md_fs_anchor *p=calloc(1,sizeof(*p));
    if (!p) return NULL;
    md_fd_object_init(&p->object,&type);
    p->lifetime=md_inode_lifetime_retain(lifetime); p->view=md_mount_namespace_retain(view);
    p->mount=mount; p->fd=fd; p->mount_pin=pin; p->device=device; p->inode=inode;
    p->tmpfile_lease=-1;
    if (mount) atomic_fetch_add_explicit(&mount->anchors,1,memory_order_relaxed);
    return p;
}
struct md_fs_anchor *md_view_anchor_new(struct md_inode_lifetime *lifetime,
        struct md_mount_namespace *view, struct md_view_mount *mount, int fd, dev_t device, ino_t inode) {
    if (!mount && view) mount=&view->base;
    int pin=-1;
    if (mount && md_mount_graph_foreign(view)) {
        pin=md_mount_graph_acquire_pin(view,mount);
        if (pin<0) { errno=-pin; return NULL; }
    }
    struct md_fs_anchor *p=create(lifetime,view,mount,fd,pin,device,inode);
    if (!p && pin>=0) { int error=errno; close(pin); errno=error; }
    return p;
}
struct md_fs_anchor *md_view_anchor_import(struct md_inode_lifetime *lifetime,
        struct md_mount_namespace *view, struct md_view_mount *mount, int fd, int pin,
        dev_t device, ino_t inode) {
    int r=md_mount_graph_check_pin(view,pin);
    if (r) { errno=-r; return NULL; }
    return create(lifetime,view,mount,fd,pin,device,inode);
}
int md_view_anchor_check_stat(struct md_filesystem *fs,int fd,const struct md_fs_anchor *p,struct stat *physical) {
    if (!md_inode_lifetime_same(md_inode_store_lifetime(fs->store),p->lifetime)) return -ESTALE;
    return check_fd(p,fd,physical);
}
int md_view_anchor_check(struct md_filesystem *fs, int fd, const struct md_fs_anchor *p) {
    return md_view_anchor_check_stat(fs,fd,p,NULL);
}
int md_view_anchor_duplicate(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int fd,struct md_fs_anchor **out) {
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    return md_view_anchor_pin(fs,view,mount,fd,&st,out);
}
int md_view_anchor_pin(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int fd,const struct stat *st,struct md_fs_anchor **out) {
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,3);
    if (copy<0) return -errno;
    struct md_fs_anchor *origin=md_view_anchor_new(md_inode_store_lifetime(fs->store),
        view,mount,copy,st->st_dev,st->st_ino);
    if (!origin) { int error=-errno; close(copy); return error; }
    origin->kind=st->st_mode&S_IFMT;
    *out=origin; return 0;
}
int md_view_anchor_child(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int parent,const struct stat *metadata,const char *name,struct md_fs_anchor **out) {
    if (!name || !*name || strchr(name,'/') || !strcmp(name,".") || !strcmp(name,"..")) return -EINVAL;
    int copy=fcntl(parent,F_DUPFD_CLOEXEC,3);
    if (copy<0) return -errno;
    struct md_fs_anchor *p=md_view_anchor_new(md_inode_store_lifetime(fs->store),view,mount,copy,
        metadata->st_dev,metadata->st_ino);
    if (!p) { int error=-errno; close(copy); return error; }
    p->child=strdup(name); p->kind=S_IFREG;
    if (!p->child) { md_fs_anchor_release(p); return -ENOMEM; }
    *out=p; return 0;
}
int md_view_path_pin(int fd,mode_t kind,int retained) {
    if (retained || S_ISLNK(kind)) return fcntl(fd,F_DUPFD_CLOEXEC,3);
    char proc[64]; md_descriptor_path(proc,0,(unsigned)fd);
    return open(proc,O_PATH|O_CLOEXEC);
}
void md_view_capture_open_from(struct md_filesystem *fs, struct md_mount_namespace *view,
        struct md_view_mount *mount, struct md_fs_result *out, const struct md_fs_output *output,
        int fd_flags,const struct md_fs_anchor *source) {
    if (out->error || out->fd<0 || !output || !output->origin) return;
    int r=0;
    if (!view && mount) r=-EINVAL;
    if (!mount && view) mount=&view->base;
    int transfer=out->open_completion.kind==MD_OPEN_PLAN;
    struct stat st={0};
    if (transfer) {
        st.st_dev=out->open_completion.backing_device;
        st.st_ino=out->open_completion.backing_inode;
        st.st_mode=out->open_completion.mode;
    } else if (!r && fstat(out->fd,&st)) r=-errno;
    int data_path=out->open_completion.kind==MD_OPEN_READY && !(fd_flags&O_PATH)
        && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode));
    /* A data reopen needs a new application OFD, not a second private pin.
     * A copy-up may have selected a different backing inode. Never borrow
     * a public path description, or carry a typed endpoint across a reopen. */
    int same_source=!r && data_path && source && !source->endpoint.inode
            && source->view==view && source->mount==mount && source->device==st.st_dev && source->inode==st.st_ino
            && md_inode_lifetime_same(source->lifetime,md_inode_store_lifetime(fs->store));
    if (same_source && (source->independent_path || (source->fd<0 && output->slot_origin))) {
        *output->origin=md_fs_anchor_retain((struct md_fs_anchor *)source);
        return;
    }
    int fd=-1;
    if (!r && transfer) fd=out->fd;
    else if (!r && !(output->slot_origin && view && data_path && S_ISREG(st.st_mode)
            && ((fd_flags&O_CREAT) || same_source)
            && (md_view_inode(mount) || (mount->backing==MD_MOUNT_NATIVE && !mount->provider)))) {
        /* A pending open can return a carrier, not the requested description. */
        fd=md_view_path_pin(out->fd,st.st_mode,(fd_flags&O_PATH) && out->open_completion.kind==MD_OPEN_READY);
        if (fd<0) r=-errno;
    }
    struct md_fs_anchor *p=r ? NULL : md_view_anchor_new(md_inode_store_lifetime(fs->store),
        view,mount,fd,st.st_dev,st.st_ino);
    if (!r && !p) r=-errno;
    if (r) {
        if (fd>=0 && !transfer) close(fd);
        close(out->fd); out->fd=-1; out->error=r;
        if (out->open_completion.kind==MD_OPEN_PIPE) close(out->open_completion.control);
        out->open_completion=(struct md_open_completion){0};
        return;
    }
    p->kind=st.st_mode&S_IFMT;
    p->native_leaf=out->open_completion.native_leaf;
    p->dentry=out->open_completion.dentry;
    /* Inode data plans transfer a private lookup pin. Native mount plans
     * can instead duplicate a walker's description of unknown provenance. */
    p->independent_path=(fd>=0 && data_path)
        || (transfer && !(fd_flags&O_PATH) && S_ISREG(st.st_mode) && md_view_inode(mount));
    if (p->kind==S_IFDIR && fd>=0 && view && view->tree && mount->backing==MD_MOUNT_NATIVE
            && !mount->provider && !mount->file.ops && !mount->cgroup) directory_publish(p);
    *output->origin=p;
    if (transfer) out->fd=-1;
}
void md_view_capture_open(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,struct md_fs_result *out,const struct md_fs_output *output,int fd_flags) {
    md_view_capture_open_from(fs,view,mount,out,output,fd_flags,NULL);
}
void md_view_capture(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,struct md_fs_result *out,const struct md_fs_output *output) {
    md_view_capture_open(fs,view,mount,out,output,0);
}
