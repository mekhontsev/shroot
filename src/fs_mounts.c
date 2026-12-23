#define _GNU_SOURCE
#include "host_open.h"
#include "binfmt.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "linux_abi.h"
#include "mount_topology.h"
#include "fs_storage.h"
#include "mount_source.h"
#include "fuse_view.h"
#include "procfs_view.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "host_random.h"
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>

struct md_view_mount *md_view_root_mount(struct md_filesystem *fs) {
    return fs->native_root ? fs->native_root->mount : !fs->mounts ? NULL
        : fs->store->root_id ? &fs->mounts->base : fs->mounts->root;
}
int md_view_root_fd(struct md_filesystem *fs) {
    struct md_view_mount *mount=md_view_root_mount(fs);
    int source=fs->native_root ? fs->native_root->fd
        : !md_view_base(fs->mounts,mount) ? md_mount_fd(mount->source) : -1;
    if (source<0) return md_inode_open(fs->store,MD_INODE_ROOT,"/",O_PATH|O_DIRECTORY|O_CLOEXEC,0);
    int fd=fcntl(source,F_DUPFD_CLOEXEC,3); return fd<0 ? -errno : fd;
}
static int beneath(const char *path, const char *parent) {
    size_t n = strlen(parent);
    if (n == 1 && parent[0] == '/') return path[0] == '/';
    return !strncmp(path, parent, n) && (!path[n] || path[n] == '/');
}
static unsigned bucket(const struct stat *st) {
    return (unsigned)(st->st_ino ^ (st->st_dev * 2654435761U)) % MD_VIEW_BUCKETS;
}
static unsigned id_bucket(const char *id) {
    unsigned hash = 2166136261U;
    for (unsigned i=0; id[i]; ++i) hash = (hash ^ (unsigned char)id[i]) * 16777619U;
    return hash % MD_VIEW_BUCKETS;
}
struct md_view_object *md_view_object(struct md_filesystem *fs, const char *id) {
    if (!md_mount_namespace_attached(fs->mounts) || !id) return NULL;
    for (struct md_view_object *p=fs->mounts->tree->by_id[id_bucket(id)]; p; p=p->id_next)
        if (!strcmp(p->id,id)) return p;
    return NULL;
}
struct md_view_object *md_view_recorded(struct md_fs_mounts *m,const struct stat *st,const struct md_view_mount *mount) {
    for (struct md_view_object *p = m->table[bucket(st)]; p; p = p->next)
        if (p->mount==mount && md_view_same(&p->identity, st)) return p;
    return NULL;
}
static void publish_record(struct md_fs_mounts *m,struct md_view_object *p) {
    unsigned b=bucket(&p->identity);
    p->next=m->table[b]; m->table[b]=p; ++m->objects;
    b=id_bucket(p->id); p->id_next=m->by_id[b]; m->by_id[b]=p;
}
static int record(struct md_filesystem *fs,int fd,struct md_view_mount *mount,const struct stat *metadata,
        int retained,struct md_view_object **out,struct md_view_pivot_roots *roots) {
    struct stat st=*metadata;
    struct md_fs_mounts *m = fs->mounts->tree;
    struct md_view_object *p = md_view_recorded(m,&st,mount);
    if (p) { *out = p; return 0; }
    if (m->objects+(roots ? roots->count : 0)>=MD_VIEW_OBJECT_LIMIT) return -ENFILE;
    p = calloc(1, sizeof(*p));
    if (!p) return -ENOMEM;
    /* A registry pin outlives the guest open. Sharing that description
     * would postpone its final close until the entire view is retired. */
    p->fd=md_view_path_pin(fd,st.st_mode,retained);
    if (p->fd < 0) { int r = -errno; free(p); return r; }
    if (md_view_inode(mount)) {
        struct md_inode_store *store;
        int r=md_fs_storage_get(fs,mount,&store);
        if (!r) r=md_inode_object_id(store,fd,p->inode);
        if (r) { close(p->fd); free(p); return r; }
    }
    int error=md_random_id(p->id);
    if (error) { close(p->fd); free(p); return error; }
    p->identity = st; p->mount = mount;
    if (roots) roots->pending[roots->count++]=p;
    else publish_record(m,p);
    *out = p; return 0;
}
int md_view_record(struct md_filesystem *fs,int fd,struct md_view_mount *mount,struct md_view_object **out) {
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    return record(fs,fd,mount,&st,0,out,NULL);
}
int md_view_record_stat(struct md_filesystem *fs,int fd,struct md_view_mount *mount,
        const struct stat *st,struct md_view_object **out) {
    return record(fs,fd,mount,st,0,out,NULL);
}
static int identify(struct md_filesystem *fs,int fd,const struct stat *st,struct md_view_object **out) {
    *out = NULL;
    if (fd < 0 || !md_mount_namespace_attached(fs->mounts)) return -EXDEV;
    struct stat observed;
    if (!st) {
        if (fstat(fd,&observed)) return -errno;
        st=&observed;
    }
    struct md_fs_mounts *m = fs->mounts->tree;
    struct md_view_object *p = NULL;
    for (struct md_view_object *entry=m->table[bucket(st)]; entry; entry=entry->next) {
        if (!md_view_same(&entry->identity,st)) continue;
        /* An unannotated FD cannot choose between identical native objects
         * reached through different mounts, even if their policies agree. */
        if (p) return -ENOTSUP;
        p=entry;
    }
    if (p) { *out = p; return 0; }
    /* Admit inherited/native descriptors only when their current dentry is in
     * an explicitly attached tree. Registered identities survive unlink/rename. */
    char path[PATH_MAX], root[PATH_MAX];
    int r = md_host_fd_name(fd, path, sizeof(path));
    if (r) return r;
    struct md_view_mount *mount=NULL;
    for (unsigned i = 0; i < m->count; ++i) {
        if (m->mounts[i].detached || !m->mounts[i].id) continue;
        if (m->mounts[i].backing==MD_MOUNT_NATIVE) {
            r = md_host_fd_name(md_mount_fd(m->mounts[i].source), root, sizeof(root));
            if (r) return r;
            if (!beneath(path, root)) continue;
        } else if (!m->mounts[i].devpts || !S_ISDIR(st->st_mode) || !md_view_same(&m->mounts[i].native,st)) continue;
        if (mount) return -ENOTSUP;
        mount=&m->mounts[i];
    }
    return mount ? md_view_record_stat(fs,fd,mount,st,out) : -EXDEV;
}
int md_view_identity(struct md_filesystem *fs,int fd,struct md_view_object **out) {
    return identify(fs,fd,NULL,out);
}
int md_view_backing_path(struct md_filesystem *fs, int fd, const struct md_view_mount *mount,
        char *out, size_t size) {
    if (mount && mount->backing==MD_MOUNT_PROC) return md_procfs_guest_path(mount,fd,out,size);
    if (mount && mount->provider) return md_provider_tree_path(mount->provider,fd,NULL,out,size);
    if (mount && mount->devpts) {
        char name[32]; int r=md_devpts_name(mount->devpts,fd,name,sizeof(name));
        if (r) return r;
        int n=snprintf(out,size,"/%s",!strcmp(name,".") ? "" : name);
        return n<0 || (size_t)n>=size ? -ERANGE : 0;
    }
    if (!md_view_inode(mount)) return md_host_fd_name(fd,out,size);
    struct md_fs_storage_scope scope;
    int r=md_fs_storage_enter(fs,mount,&scope);
    if (r) return r;
    scope.store->root_id=NULL;
    r=md_inode_path(scope.store,fd,out,size);
    md_fs_storage_leave(&scope); return r;
}
int md_view_backing_contains(struct md_filesystem *fs,const struct md_view_mount *mount,int root,int object) {
    if (md_view_inode(mount)) {
        struct md_fs_storage_scope scope;
        int r=md_fs_storage_enter(fs,mount,&scope);
        if (r) return r;
        r=md_inode_contains(scope.store,root,object);
        md_fs_storage_leave(&scope); return r;
    }
    struct stat a,b;
    if (fstat(root,&a) || fstat(object,&b)) return -errno;
    if (md_view_same(&a,&b)) return 1;
    if (!S_ISDIR(a.st_mode)) return 0;
    char parent[PATH_MAX],child[PATH_MAX];
    int r=md_view_backing_path(fs,root,mount,parent,sizeof(parent));
    if (!r) r=md_view_backing_path(fs,object,mount,child,sizeof(child));
    return r ? r : beneath(child,parent);
}
static int backing_dentry_path(struct md_filesystem *fs,int fd,struct md_view_mount *m,
        uint64_t dentry,int native_birth,char *out,size_t size) {
    if ((!dentry && !native_birth) || !md_view_inode(m)) return md_view_backing_path(fs,fd,m,out,size);
    struct md_fs_storage_scope scope;
    int r=md_fs_storage_enter(fs,m,&scope);
    if (r) return r;
    scope.store->root_id=NULL;
    r=md_inode_dentry_path(scope.store,fd,dentry,native_birth,out,size);
    md_fs_storage_leave(&scope); return r;
}
struct observed_link { const struct stat *st; const char *path; };
static int observed_inode(struct md_filesystem *fs,const struct md_fs_anchor *origin,
        const struct stat *st,const char *link,char *out,size_t size,uint64_t *ino) {
    struct md_fs_storage_scope scope;
    int r=md_fs_storage_enter(fs,origin->mount,&scope);
    if (r) return r;
    scope.store->root_id=NULL;
    r=mdi_observe_regular(scope.store,st,link,origin->dentry,origin->native_leaf,out,size,ino);
    md_fs_storage_leave(&scope);
    return r;
}
int md_fs_slot_info(struct md_filesystem *fs,const struct md_fs_anchor *origin,struct md_fs_info *out,
        uint64_t *native_inode) {
    if (!origin || origin->fd>=0 || origin->kind!=S_IFREG) return -ESTALE;
    *native_inode=origin->inode;
    if (md_fs_anchor_native_slot(origin,out)) return 0;
    if (!md_view_inode(origin->mount)) return -ESTALE;
    struct stat identity={.st_dev=origin->device,.st_ino=origin->inode,.st_mode=S_IFREG};
    int r=observed_inode(fs,origin,&identity,NULL,NULL,0,&out->inode);
    if (!r) md_fs_anchor_mount_info(origin,out);
    return r;
}
int md_fs_slot_stat(struct md_filesystem *fs,const struct md_fs_anchor *origin,struct stat *st,
        const char *proc_path) {
    if (!origin || origin->fd>=0 || origin->kind!=S_IFREG || !origin->mount || origin->child
            || origin->endpoint.inode || origin->tmpfile_lease>=0) return MD_FS_HOST_PATH;
    if (!S_ISREG(st->st_mode) || st->st_dev!=origin->device || st->st_ino!=origin->inode) return -ESTALE;
    if (md_fs_anchor_native_slot(origin,NULL)) return 0;
    if (!md_view_inode(origin->mount) || origin->mount->provider || origin->mount->file.ops) return MD_FS_HOST_PATH;
    struct md_fs_storage_scope scope;
    int r=md_fs_storage_enter(fs,origin->mount,&scope);
    if (!r) {
        r=mdi_observe_regular_stat(scope.store,st,proc_path,origin->native_leaf && !origin->dentry);
        md_fs_storage_leave(&scope);
    }
    return r==-EXDEV ? MD_FS_HOST_PATH : r;
}
static int location_path(struct md_filesystem *fs, int fd, struct md_view_mount *m,const struct observed_link *link,
        const struct md_view_mount *boundary,uint64_t dentry,int native_birth,char *out, size_t size) {
    if (!m) m=&fs->mounts->base;
    /* Prepend each backing-relative suffix once. Mount depth must not consume
     * worker stack or repeatedly copy the already-composed descendant path. */
    char root[PATH_MAX], path[PATH_MAX], suffix[PATH_MAX];
    size_t begin=sizeof(suffix)-1;
    suffix[begin]=0;
    for (;;) {
        if (m==&fs->mounts->base && !m->source) {
            int r=backing_dentry_path(fs,fd,m,dentry,native_birth,path,sizeof(path));
            if (r) return r;
            break;
        }
        /* A retained root still names its subtree after detach. Children
         * detached below that boundary have no reachable pathname. */
        if (m->detached && m!=boundary) return -ENOENT;
        struct stat st;
        int getattr=1;
        if (link) st=*link->st;
        else if (fstat(fd,&st)) {
            if (errno!=ENOENT || m->backing!=MD_MOUNT_PROC) return -errno;
            /* A departed task is not this mount's root. The retained proc
             * dentry still supplies its name; compose it under the same root. */
            getattr=0;
        }
        if (m==boundary) {
            if (getattr && !st.st_nlink) return -ENOENT;
            int r=backing_dentry_path(fs,fd,m,dentry,native_birth,path,sizeof(path));
            if (r) return r;
            break;
        }
        /* Mount roots use their covered dentry; file binds need no backing
         * name reconstruction and empty overmounts add no path component. */
        if (!getattr || !md_view_same(&st,&m->native)) {
            if (getattr && !st.st_nlink) return -ENOENT;
            int r=md_view_backing_path(fs,md_mount_fd(m->source),m,root,sizeof(root));
            if (!r && !link) r=backing_dentry_path(fs,fd,m,dentry,native_birth,path,sizeof(path));
            if (r) return r;
            const char *child=link ? link->path : path;
            if (!beneath(child,root)) return -EXDEV;
            const char *part=!strcmp(child,root) ? "" : child+(strlen(root)==1 ? 0 : strlen(root));
            size_t length=strlen(part);
            if (length>begin) return -ERANGE;
            begin-=length; memcpy(suffix+begin,part,length);
        }
        if (!m->parent) { strcpy(path,"/"); break; }
        fd=md_mount_fd(m->target); m=m->parent; dentry=0; native_birth=0; link=NULL;
    }
    size_t prefix=!strcmp(path,"/") && suffix[begin]=='/' ? 0 : strlen(path);
    size_t length=sizeof(suffix)-1-begin;
    if (prefix+length>=size) return -ERANGE;
    memcpy(out,path,prefix); memcpy(out+prefix,suffix+begin,length+1);
    return 0;
}
int md_view_native_link(struct md_filesystem *fs,const struct md_fs_anchor *origin,
        const struct stat *st,const char *path,char *out,size_t size) {
    /* A proc link already supplied the native leaf's name and identity under
     * the table turn. Compose its mount suffix without opening the leaf. */
    if (origin->view!=fs->mounts || fs->native_root || fs->store->root_id) return MD_FS_HOST_PATH;
    if (md_view_inode(origin->mount) && md_view_base(origin->view,origin->mount)) {
        int r=observed_inode(fs,origin,st,path,out,size,NULL);
        return r==-EXDEV ? MD_FS_HOST_PATH : r;
    }
    if (!md_fs_anchor_native_slot(origin,NULL) || !origin->mount->source) return MD_FS_HOST_PATH;
    struct observed_link link={st,path};
    int r=location_path(fs,-1,origin->mount,&link,NULL,0,0,out,size);
    return r==-EXDEV ? MD_FS_HOST_PATH : r;
}
int md_view_path(struct md_filesystem *fs, int fd, struct md_view_mount *m, char *out, size_t size) {
    return md_view_dentry_path(fs,fd,m,0,0,out,size);
}
int md_view_dentry_path(struct md_filesystem *fs,int fd,struct md_view_mount *m,
        uint64_t dentry,int native_birth,char *out,size_t size) {
    struct md_view_path_root root;
    int r=md_view_path_root(fs,&root);
    return r ? r : md_view_path_at(fs,&root,fd,m,dentry,native_birth,out,size);
}
int md_view_path_root(struct md_filesystem *fs,struct md_view_path_root *root) {
    root->boundary=fs->native_root ? fs->native_root->mount : NULL;
    root->scoped=fs->native_root || fs->store->root_id;
    if (!root->scoped) return 0;
    int root_fd=fs->native_root ? fs->native_root->fd
        : md_inode_open(fs->store,MD_INODE_ROOT,"/",O_PATH|O_DIRECTORY|O_CLOEXEC,0);
    if (root_fd<0) return root_fd;
    const char *selected=fs->store->root_id;
    /* Source and covered dentries belong to their backing filesystem. Apply
     * the process root only after composing the complete mount-tree path. */
    fs->store->root_id=NULL;
    int r=location_path(fs,root_fd,root->boundary,NULL,root->boundary,0,0,root->path,sizeof(root->path));
    fs->store->root_id=selected;
    if (!fs->native_root) close(root_fd);
    return r;
}
int md_view_path_at(struct md_filesystem *fs,const struct md_view_path_root *root,int fd,
        struct md_view_mount *m,uint64_t dentry,int native_birth,char *out,size_t size) {
    if (!root->scoped) return location_path(fs,fd,m,NULL,NULL,dentry,native_birth,out,size);
    if (root->boundary) {
        struct md_view_mount *ancestor=m;
        while (ancestor && ancestor!=root->boundary) ancestor=ancestor->parent;
        if (!ancestor) return -ENOENT;
    }
    const char *selected=fs->store->root_id;
    fs->store->root_id=NULL;
    char path[PATH_MAX];
    int r=location_path(fs,fd,m,NULL,root->boundary,dentry,native_birth,path,sizeof(path));
    fs->store->root_id=selected;
    if (!r && !beneath(path,root->path)) r = -ENOENT;
    if (!r) {
        const char *relative = !strcmp(path,root->path) ? "/" : path+(strlen(root->path)==1 ? 0 : strlen(root->path));
        if (strlen(relative)>=size) r=-ERANGE;
        else strcpy(out,relative);
    }
    return r;
}
int md_view_location_path(struct md_filesystem *fs,const struct md_view_location *location,char *out,size_t size) {
    if (location->view!=fs->mounts) return -ENOENT;
    /* A named lookup selects a dentry, not an arbitrary alias of its inode. */
    if (location->parent<0 || !strcmp(location->name,"."))
        return md_view_path(fs,location->fd,location->mount,out,size);
    int error=md_view_path(fs,location->parent,location->mount,out,size);
    if (!error) {
        size_t length=strlen(out);
        int n=snprintf(out+length,size-length,"%s%s",length==1 ? "" : "/",location->name);
        if (n<0 || (size_t)n>=size-length) error=-ERANGE;
    }
    return error;
}
static int mounted_root(struct md_filesystem *fs,struct md_view_object *p,struct md_fs_location *out) {
    if (md_view_inode(p->mount)) {
        struct md_inode_store *store;
        int r=md_fs_storage_get(fs,p->mount,&store);
        if (!r && store==fs->store) r=md_inode_root_id(store,p->fd,p->inode);
        if (r) return r;
    }
    out->mount=p->mount->id;
    memcpy(out->object,p->id,sizeof(out->object));
    return 0;
}
int md_fs_root_location(struct md_filesystem *fs,const struct md_fs_anchor *origin,struct md_fs_location *out) {
    *out=(struct md_fs_location){0};
    if (!origin || !origin->view) return -EXDEV;
    if (origin->view!=fs->mounts) return -ESTALE;
    if (origin->child || origin->kind!=S_IFDIR) return -ENOTDIR;
    int error=md_view_anchor_check(fs,origin->fd,origin);
    if (error) return error;
    if (md_view_base(fs->mounts,origin->mount) && !fs->mounts->base.source) {
        error=md_inode_root_id(fs->store,origin->fd,out->object);
        if (!error && !strcmp(out->object,MDI_ROOT)) out->object[0]=0;
        return error;
    }
    /* The pin proves identity and type. Re-inspecting a protected proc inode
     * from this worker can be denied even after guest access was admitted. */
    struct stat st={.st_dev=origin->device,.st_ino=origin->inode,.st_mode=origin->kind};
    struct md_view_object *p=NULL;
    error=record(fs,origin->fd,origin->mount,&st,1,&p,NULL);
    return error ? error : mounted_root(fs,p,out);
}
static int capture_root(struct md_filesystem *fs, int fd, const struct md_fs_anchor *origin,
        struct md_fs_location *out,struct md_view_pivot_roots *roots) {
    *out = (struct md_fs_location){0};
    if (origin) {
        if (origin->child) return -ENOTDIR;
        int error=md_view_anchor_check(fs,fd,origin);
        if (error) return error;
        if (origin->view && origin->view!=fs->mounts) return -ESTALE;
    }
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
    struct md_view_object *p = NULL;
    /* Once materialized, the base keeps explicit location identities even if
     * it becomes root again. Empty initial roots must not depend on cache hits. */
    int r = origin ? (origin->view && (!md_view_base(fs->mounts,origin->mount) || fs->mounts->base.source)
        ? record(fs,fd,origin->mount,&st,0,&p,roots) : -EXDEV)
        : identify(fs,fd,&st,&p);
    if (!r && md_view_base(fs->mounts,p->mount) && !fs->mounts->base.source) r=-EXDEV;
    if (!r) {
        if (md_view_inode(p->mount)) {
            struct md_fs_request access={.operation=MD_FS_ACCESS,.directory={fd,-1},.mode=X_OK,.flags=MD_AT_EACCESS};
            struct md_fs_storage_scope scope;
            r=md_fs_storage_enter(fs,p->mount,&scope);
            if (!r) { r=md_inode_metadata(scope.store,&access); md_fs_storage_leave(&scope); }
            if (r) return r;
        } else if (syscall(SYS_faccessat2,fd,"",X_OK,AT_EMPTY_PATH|MD_AT_EACCESS)) return -errno;
        return mounted_root(fs,p,out);
    }
    if (r!=-EXDEV) return r;
    struct md_fs_request access={.operation=MD_FS_ACCESS,.directory={fd,-1},.mode=X_OK,.flags=MD_AT_EACCESS};
    r=md_inode_metadata(fs->store,&access);
    if (!r) r=md_inode_root_id(fs->store,fd,out->object);
    if (!r && !strcmp(out->object,MDI_ROOT)) out->object[0]=0;
    if (r==-EXDEV && fs->mounts && !roots) {
        /* A caller-captured native directory is already an admitted authority.
         * Retain it as a detached root, not a second filesystem path policy. */
        if (syscall(SYS_faccessat2,fd,"",X_OK,AT_EMPTY_PATH|MD_AT_EACCESS)) return -errno;
        struct md_mount_source source={.fd=fd,.backing=MD_MOUNT_NATIVE};
        r=md_mount_native_policy(fd,&source.policy);
        struct statfs type;
        if (!r && fstatfs(fd,&type)) r=-errno;
        /* Captured proc roots use the same caller-aware component walker as
         * mounted proc, not a native suffix that can bypass the new root. */
        if (!r && type.f_type==PROC_SUPER_MAGIC) source.backing=MD_MOUNT_PROC;
        struct md_view_mount *mount=NULL;
        if (!r) r=md_view_attach_source(fs,&source,NULL,&mount);
        if (!r) r=md_view_record_stat(fs,fd,mount,&st,&p);
        if (!r) { out->mount=mount->id; memcpy(out->object,p->id,sizeof(out->object)); }
    }
    return r;
}
int md_fs_root_capture(struct md_filesystem *fs,int fd,const struct md_fs_anchor *origin,
        struct md_fs_location *out) {
    return capture_root(fs,fd,origin,out,NULL);
}
int md_view_pivot_roots_prepare(struct md_filesystem *fs,const struct md_fs_anchor *from,
        const struct md_fs_anchor *to,struct md_view_pivot_roots *roots) {
    int r=capture_root(fs,from->fd,from,&roots->before,roots);
    return r ? r : capture_root(fs,to->fd,to,&roots->after,roots);
}
void md_view_pivot_roots_finish(struct md_filesystem *fs,struct md_view_pivot_roots *roots,int error) {
    for (unsigned i=0;i<roots->count;++i) {
        struct md_view_object *p=roots->pending[i];
        if (error) { close(p->fd); free(p); }
        else publish_record(fs->mounts->tree,p);
    }
    roots->count=0;
}
int md_fs_root_select(struct md_filesystem *fs, const struct md_fs_location *root) {
    struct md_view_object *selected=NULL;
    const char *id=root->object[0] ? root->object : NULL;
    if (root->mount) {
        selected=md_view_object(fs,root->object);
        if (!selected || selected->mount->id!=root->mount) return -ESTALE;
        id=NULL;
        if (md_view_inode(selected->mount)) {
            struct md_inode_store *store;
            int r=md_fs_storage_get(fs,selected->mount,&store);
            if (r) return r;
            if (store==fs->store) id=selected->inode;
        }
    }
    fs->native_root=selected;
    fs->store->root_id=id;
    return 0;
}
int md_fs_root_is_mount_root(struct md_filesystem *fs, const struct md_fs_location *root) {
    if (!fs->mounts) return -EINVAL;
    if (!root->mount) return fs->mounts->root==&fs->mounts->base
        && (!root->object[0] || !strcmp(root->object,MDI_ROOT));
    struct md_view_object *p=md_view_object(fs,root->object);
    if (!p || p->mount->id!=root->mount) return -ESTALE;
    return p->mount==fs->mounts->root && md_view_same(&p->identity,&p->mount->native);
}
int md_fs_mounts_join_context(struct md_filesystem *fs, struct md_guest_domain *context) {
    if (!fs->mounts || !context) return -EINVAL;
    struct md_filesystem selected=*fs;
    selected.native_root=NULL;
    const char *previous=fs->store->root_id;
    fs->store->root_id=NULL;
    struct md_view_location root={.fd=-1,.parent=-1};
    int r=md_view_walk(&selected,AT_FDCWD,NULL,"/",1,0,0,&root);
    struct md_fs_anchor *origin=NULL;
    struct md_fs_location location;
    if (!r) r=md_view_anchor_duplicate(fs,fs->mounts,root.mount,root.fd,&origin);
    if (!r) r=md_fs_root_capture(&selected,root.fd,origin,&location);
    if (!r) r=md_domain_set_root(context,&location);
    if (!r) r=md_domain_set_cwd(context,origin);
    if (!r) md_domain_bind_mounts(context,fs->mounts);
    md_fs_anchor_release(origin); md_view_location_close(&root);
    fs->store->root_id=previous; return r;
}
void md_fs_mounts_close(struct md_filesystem *fs) {
    md_binfmt_registry_destroy(fs->binfmt); fs->binfmt=NULL;
    md_mount_namespace_release(fs->mounts);
    fs->mounts = NULL; fs->native_root = NULL;
    md_fs_storage_prune(fs->storage);
}
int md_fs_mount_contents(struct md_filesystem *fs,const char *path,const void *bytes,size_t size) {
    if (!path || path[0]!='/' || !bytes || !size) return -EINVAL;
    struct md_view_location target;
    int error=md_view_walk(fs,MD_INODE_ROOT,NULL,path,1,0,0,&target);
    if (error) return error;
    /* O_TMPFILE is reopenable under Android's shell policy, unlike a memfd.
     * No name or inode record survives this launch, including an abrupt exit. */
    int fd=md_inode_temporary(fs->store);
    if (fd<0) error=fd;
    size_t written=0;
    while (!error && written<size) {
        ssize_t count=pwrite(fd,(const char *)bytes+written,size-written,(off_t)written);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) error=count<0 ? -errno : -EIO;
        else written+=(size_t)count;
    }
    if (!error && fchmod(fd,0444)) error=-errno;
    if (!error) {
        struct md_mount_source source={.fd=fd,.policy=MD_MOUNT_READONLY|MD_MOUNT_NOEXEC|MD_MOUNT_NOSUID|MD_MOUNT_NODEV};
        error=md_view_attach_source(fs,&source,&target,NULL);
    }
    if (fd>=0) close(fd);
    md_view_location_close(&target);
    return error;
}
static int reserved_target(const char *path) {
    return beneath(path,"/dev") || beneath(path,"/proc") || beneath(path,"/sys");
}
/* External providers may need a whole mountpoint (e.g. /mnt/android/Work).
 * Create only below verified inode-store directories, never through a bind,
 * a symlink, a provider or a reserved kernel filesystem. */
static int external_target(struct md_filesystem *fs,const char *target,struct md_view_location *out) {
    size_t size=strlen(target);
    if (size<2 || size>=PATH_MAX) return size>=PATH_MAX ? -ENAMETOOLONG : -EINVAL;
    char path[PATH_MAX]; memcpy(path,target,size+1);
    struct md_view_location parent;
    int error=md_view_walk(fs,MD_INODE_ROOT,NULL,"/",1,0,0,&parent);
    if (error) return error;
    for (char *name=path+1;;) {
        char *end=strchr(name,'/'); if (end) *end=0;
        if (!*name || !strcmp(name,".") || !strcmp(name,"..")) { error=-EINVAL; break; }
        struct md_view_location child;
        error=md_view_walk(fs,parent.fd,NULL,name,0,0,0,&child);
        if (error==-ENOENT) {
            error=md_inode_mkdir(fs->store,parent.fd,name,0755);
            if (!error || error==-EEXIST) error=md_view_walk(fs,parent.fd,NULL,name,0,0,0,&child);
        }
        if (error) break;
        md_view_location_close(&parent); parent=child;
        struct stat st;
        if (!md_view_base(fs->mounts,parent.mount)) { error=-EXDEV; break; }
        error=md_view_location_stat(&parent,&st);
        if (error) break;
        if (!S_ISDIR(st.st_mode)) { error=-ENOTDIR; break; }
        if (!end) { *out=parent; return 0; }
        *end='/'; name=end+1;
    }
    md_view_location_close(&parent); return error;
}
static int attachment_target(struct md_filesystem *fs,const struct md_fs_attachment *entry,
        mode_t mode,int metric,struct md_view_location *out) {
    if (metric) return md_fs_proc_metric_location(fs,entry->target,out);
    if (reserved_target(entry->target)) return -EINVAL;
    if (entry->flags&MD_FS_ATTACHMENT_FUSE) return external_target(fs,entry->target,out);
    int create=entry->flags&MD_FS_ATTACHMENT_CREATE;
    int dir=S_ISDIR(mode);
    int error=md_view_walk(fs,MD_INODE_ROOT,NULL,entry->target,1,create ? (dir ? 2 : 1) : 0,0,out);
    if (error || out->fd>=0) return error;
    /* Check the resolved parent before creating anything, including when an
     * ordinary-looking target follows a symlink into a reserved filesystem. */
    char path[PATH_MAX];
    error=md_view_path(fs,out->parent,out->mount,path,sizeof(path));
    if (!error && reserved_target(path)) error=-EINVAL;
    struct md_fs_anchor *origin=NULL;
    if (!error) error=md_view_anchor_duplicate(fs,out->view,out->mount,out->parent,&origin);
    if (!error) {
        struct md_fs_request request={.operation=dir ? MD_FS_MKDIR : MD_FS_MKNOD,
            .directory={out->parent,-1},.origin={origin,NULL},.path={out->name,NULL},.mode=dir ? 0755 : S_IFREG|0644};
        struct md_fs_result result;
        md_fs_execute(fs,&request,&result,NULL);
        error=result.error;
    }
    struct md_view_location created;
    if (!error || error==-EEXIST) error=md_view_walk(fs,out->parent,origin,out->name,0,0,0,&created);
    md_fs_anchor_release(origin); md_view_location_close(out);
    if (!error) *out=created;
    return error;
}
struct attachment_path { char *name; unsigned order; };

/* A subtree must be contiguous: "/a" < "/a/b" < "/a!", even for non-ASCII names. */
static int path_before(const char *a,const char *b) {
    while (*a && *a==*b) { ++a; ++b; }
    if (!*a || !*b) return !*a && *b;
    if (*a=='/' || *b=='/') return *a=='/';
    return (unsigned char)*a<(unsigned char)*b;
}
static unsigned attachment_conflict(const struct attachment_path *paths,unsigned count,
        const char *name,int source,unsigned *position) {
    unsigned lo=0,hi=count;
    while (lo<hi) {
        unsigned mid=(lo+hi)/2;
        if (path_before(paths[mid].name,name)) lo=mid+1;
        else hi=mid;
    }
    *position=lo;
    /* Sources are disjoint, so only the predecessor can cover this name.
     * A target may nest below an existing mount but cannot hide one. */
    if (source && lo && beneath(name,paths[lo-1].name)) return paths[lo-1].order;
    unsigned first=count;
    while (lo<count && beneath(paths[lo].name,name)) {
        if (paths[lo].order<first) first=paths[lo].order;
        ++lo;
    }
    return first;
}
static int remember_path(struct attachment_path *paths,unsigned count,unsigned pos,const char *name) {
    char *copy=strdup(name);
    if (!copy) return -ENOMEM;
    memmove(paths+pos+1,paths+pos,(count-pos)*sizeof(*paths));
    paths[pos]=(struct attachment_path){copy,count};
    return 0;
}
int md_fs_mounts_open(struct md_filesystem *fs, const struct md_fs_attachment *entries, unsigned count) {
    if (fs->mounts || count > MD_FS_MOUNTS_MAX) return -EINVAL;
    fs->mounts = md_mount_namespace_new();
    if (!fs->mounts) return -errno;
    fs->binfmt=md_binfmt_registry_new();
    if (!fs->binfmt) { md_fs_mounts_close(fs); return -ENOMEM; }
    if (!count) return 0;
    struct md_fs_mounts *tree = md_view_tree_new();
    if (!tree) { md_fs_mounts_close(fs); return -ENOMEM; }
    fs->mounts->tree = tree;
    /* A startup layout is built by one owner. Resolve each retained path once
     * for overlap checks, rather than rewalking all previous entries per bind. */
    unsigned capacity=count-1;
    struct attachment_path *paths=capacity ? calloc(2*capacity,sizeof(*paths)) : NULL;
    if (capacity && !paths) { md_fs_mounts_close(fs); return -ENOMEM; }
    int r = 0;
    struct md_view_mount *pending=NULL;
    unsigned failed=0;
    int proc_ready=0;
    for (unsigned i = 0; i < count && !r; ++i) {
        const struct md_fs_attachment *entry = &entries[i];
        failed=i;
        int external=!!(entry->flags&MD_FS_ATTACHMENT_FUSE);
        if (!md_attachment_option(entry->flags) || !entry->source || !entry->target
                || (entry->source[0]!='/' && !(external && entry->source[0]=='@'))
                || entry->target[0]!='/') { r=-EINVAL; break; }
        int metric=md_fs_proc_metric_target(entry->target);
        if (metric) {
            if (entry->flags & (MD_FS_ATTACHMENT_STORE|MD_FS_ATTACHMENT_FUSE)) { r=-EINVAL; break; }
            if (!proc_ready) r=md_fs_proc_prepare(fs);
            if (r) break;
            proc_ready=1;
        }
        if (tree->count>=MD_FS_MOUNTS_MAX) { r=-ENOSPC; break; }
        struct md_view_mount *m=pending=&tree->mounts[tree->count];
        m->generation=1;
        unsigned policy=entry->flags & MD_FS_ATTACHMENT_READONLY ? MD_MOUNT_READONLY : 0;
        if (metric) policy|=MD_MOUNT_READONLY|MD_MOUNT_NOSUID|MD_MOUNT_NODEV|MD_MOUNT_NOEXEC;
        r=md_mount_policy_set(&m->policy,policy);
        if (!r && metric) r=md_mount_policy_lock(&m->policy);
        if (r) break;
        if (external) {
            struct md_mount_source source={.fd=-1};
            r=md_fuse_external_source(fs,entry->source,&source);
            if (r) break;
            m->provider=source.provider; m->backing=source.backing;
            r=md_mount_endpoint_take(&m->source,source.fd);
            if (!r) r=md_mount_policy_set(&m->policy,md_mount_policy_flags(&m->policy)|source.policy);
            if (!r) r=md_mount_policy_lock(&m->policy);
            if (r) break;
        } else if(entry->flags&MD_FS_ATTACHMENT_STORE) {
            struct md_inode_store *store=NULL;
            r=md_inode_store_open(entry->source,0,&store);
            if(!r) {
                int fd=md_inode_open(store,MD_INODE_ROOT,"/",O_PATH|O_DIRECTORY|O_CLOEXEC,0);
                r=fd<0 ? fd : md_mount_endpoint_take(&m->source,fd);
                if (!r) {
                    m->backing=MD_MOUNT_INODE;
                    m->storage=md_inode_lifetime_retain(md_inode_store_lifetime(store));
                }
                md_inode_store_close(store);
            }
            if(r) break;
        } else {
            r=md_mount_endpoint_take(&m->source,open(entry->source,O_PATH|O_CLOEXEC|O_NOFOLLOW));
            if (r) break;
        }
        if (fstat(md_mount_fd(m->source),&m->native)) { r=-errno; break; }
        if (!S_ISDIR(m->native.st_mode) && !S_ISREG(m->native.st_mode)) { r=-EOPNOTSUPP; break; }
        if (metric && !S_ISREG(m->native.st_mode)) { r=-EINVAL; break; }
        struct md_view_location target_location;
        r=attachment_target(fs,entry,m->native.st_mode,metric,&target_location);
        if (r) break;
        r=md_view_location_stat(&target_location,&m->guest);
        if (!r) {
            r=md_mount_endpoint_take(&m->target,target_location.fd);
            target_location.fd=-1;
        }
        m->parent = target_location.mount;
        md_view_location_close(&target_location);
        if (!r) r=md_mount_id_allocate(&m->id);
        if (r) break;
        char source[PATH_MAX], target[PATH_MAX];
        r = md_host_fd_name(md_mount_fd(m->source), source, sizeof(source));
        if (!r) r=md_view_attachment_types(m->native.st_mode,m->guest.st_mode);
        if (!r) r = md_view_path(fs, md_mount_fd(m->target), m->parent, target, sizeof(target));
        if (!r && metric && (!m->parent || m->parent->backing!=MD_MOUNT_PROC
                || strcmp(target,entry->target))) r=-EINVAL;
        if (!r && (!strcmp(target,"/") || (!metric && reserved_target(target)))) r=-EINVAL;
        if (!r && paths) {
            unsigned from,to;
            unsigned a=attachment_conflict(paths,i,source,1,&from);
            unsigned b=attachment_conflict(paths+capacity,i,target,0,&to);
            if (a<i || b<i) r=a<=b ? -EXDEV : -EBUSY;
            else if (i<capacity) {
                r=remember_path(paths,i,from,source);
                if (!r) r=remember_path(paths+capacity,i,to,target);
            }
        }
        if (!r) { md_view_mount_append(fs->mounts); pending=NULL; }
    }
    if (pending) md_view_mount_close(pending);
    if (r && entries[failed].source && entries[failed].target)
        fprintf(stderr,"Shroot attachment %s -> %s: %s\n",entries[failed].source,entries[failed].target,strerror(-r));
    for (unsigned i=0;i<2*capacity;++i) free(paths[i].name);
    free(paths);
    if (r) md_fs_mounts_close(fs);
    return r;
}

int md_fs_mounts_copy_cwd(struct md_mount_namespace *source, struct md_mount_namespace *copy,
        const struct md_fs_anchor *cwd, struct md_fs_anchor **out) {
    if (!source || !copy || !out || *out) return -EINVAL;
    if (!cwd || cwd->view!=source) {
        *out=md_fs_anchor_retain((struct md_fs_anchor *)cwd); return 0;
    }
    struct md_view_mount *mount=&copy->base;
    if (!md_view_base(source,cwd->mount)) {
        int slot=md_view_mount_slot(source,cwd->mount,source->tree ? source->tree->count : 0);
        if (slot<=0 || !copy->tree || (unsigned)slot>copy->tree->count) return -ESTALE;
        mount=md_view_mount_node(copy,(unsigned)slot);
        if (!mount->id || mount->generation!=cwd->mount->generation) return -ESTALE;
    }
    int fd=fcntl(cwd->fd,F_DUPFD_CLOEXEC,3);
    if (fd<0) return -errno;
    struct md_fs_anchor *p=md_view_anchor_new(cwd->lifetime,copy,mount,fd,
        (struct md_fd_identity){cwd->device,cwd->inode},cwd->kind);
    if (!p) { int r=-errno; close(fd); return r; }
    p->dentry=cwd->dentry;
    *out=p; return 0;
}
int md_fs_mounts_copy(struct md_filesystem *fs, const struct md_fs_location *root,
        struct md_mount_namespace **out, struct md_fs_location *copied_root) {
    if (!fs->mounts || !root || !out || !copied_root) return -EINVAL;
    struct md_fs_mounts *source=fs->mounts->tree;
    unsigned count=source ? source->count : 0;
    unsigned order[count+1];
    int valid=md_view_mount_reconcile_order(fs,order);
    if (valid) return valid;
    /* A namespace file would reverse bind ownership. Exclude its whole
     * branch once, parent first, but allocate new IDs in original slot order. */
    unsigned char excluded[count+1];
    for (unsigned n=0;n<=count;++n) {
        unsigned i=order[n];
        const struct md_view_mount *m=md_view_mount_node(fs->mounts,i);
        if (md_mount_links_foreign(&m->links)) return -EXDEV;
        excluded[i]=!m->id || (m->parent && excluded[md_view_mount_slot(fs->mounts,m->parent,count)])
            || md_view_file_namespace(m->file);
        if (excluded[i] && (!i || m==fs->mounts->root)) return -ESTALE;
    }
    struct md_view_object *origin=NULL;
    if (root->mount) {
        origin=md_view_object(fs,root->object);
        if (!origin || origin->mount->id!=root->mount) return -ESTALE;
        int slot=md_view_mount_slot(fs->mounts,origin->mount,count);
        if (slot<0 || excluded[slot]) return -ESTALE;
    }
    struct md_mount_namespace *copy=md_mount_namespace_new();
    if (!copy) return -errno;
    md_mount_namespace_set_owner(copy,md_mount_namespace_owner(fs->mounts));
    atomic_store_explicit(&copy->managed_paths,md_mount_namespace_managed_paths(fs->mounts),memory_order_relaxed);
    copy->base.policy.local=md_mount_policy_flags(&fs->mounts->base.policy);
    copy->base.locked=fs->mounts->base.locked;
    copy->base.root_providers=fs->mounts->base.root_providers;
    copy->base.transport=fs->mounts->base.transport;
    copy->base.links=md_mount_links_copy(&fs->mounts->base.links);
    int r=0;
    if (count) {
        copy->tree=md_view_tree_new();
        if (!copy->tree) r=-ENOMEM;
    }
    for (unsigned i=0; !r && i<count; ++i) {
        const struct md_view_mount *a=&source->mounts[i];
        struct md_view_mount *b=&copy->tree->mounts[i];
        if (excluded[i+1]) {
            *b=(struct md_view_mount){.detached=1,.generation=a->generation};
            ++copy->tree->count;
            continue;
        }
        struct md_view_mount *parent=!a->parent ? NULL : md_view_base(fs->mounts,a->parent)
            ? &copy->base : &copy->tree->mounts[a->parent-source->mounts];
        ++copy->tree->count;
        r=md_view_mount_clone(b,a,parent,a->generation);
        b->detached=a->detached; b->transport=a->transport;
        if (b->detached) atomic_store_explicit(&copy->detached_mounts,1,memory_order_relaxed);
    }
    if (!r && fs->mounts->base.source) {
        const struct md_view_mount *a=&fs->mounts->base;
        copy->base.native=a->native; copy->base.guest=a->guest; copy->base.detached=a->detached;
        copy->base.parent=a->parent ? &copy->tree->mounts[a->parent-source->mounts] : NULL;
        copy->base.source=md_mount_endpoint_retain(a->source);
        copy->base.target=md_mount_endpoint_retain(a->target);
    }
    if (!r && fs->mounts->root!=&fs->mounts->base)
        copy->root=&copy->tree->mounts[fs->mounts->root-source->mounts];
    struct md_fs_location selected=*root;
    if (!r && origin) {
        struct md_filesystem candidate={.store=fs->store,.storage=fs->storage,.mounts=copy};
        struct md_view_mount *mount=origin->mount==&fs->mounts->base ? &copy->base
            : &copy->tree->mounts[origin->mount-source->mounts];
        struct md_view_object *object;
        r=record(&candidate,origin->fd,mount,&origin->identity,1,&object,NULL);
        if (!r) {
            selected.mount=mount->id;
            memcpy(selected.object,object->id,sizeof(selected.object));
        }
    }
    if (r) md_mount_namespace_release(copy);
    else {
        md_mount_family_join(copy,fs->mounts);
        md_mount_family_retire(copy);
        *out=copy; *copied_root=selected;
    }
    return r;
}
