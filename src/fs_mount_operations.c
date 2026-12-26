#define _GNU_SOURCE
#include "host_open.h"
#include "open_request.h"
#include "fs_mount_internal.h"
#include "fs_native.h"
#include "file_permissions.h"
#include "pty_device.h"
#include "inode_internal.h"
#include "inode_watch.h"
#include "image_catalogue.h"
#include "fs_storage.h"
#include "linux_abi.h"
#include "procfs_view.h"
#include "filesystem_ioctl.h"
#include "fs_continuation.h"
#include "fuse_view.h"
#include "temporary_directory.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/inotify.h>
#include <linux/openat2.h>
#include <linux/magic.h>
#include <sys/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void inode(struct md_filesystem *, struct md_mount_namespace *, struct md_view_mount *,
        const struct md_fs_request *, struct md_fs_result *, const struct md_fs_output *);
static int writable(unsigned flags) {
    return !(flags & O_PATH) && (flags & (MD_O_ACCMODE | O_TRUNC | O_CREAT));
}
static int native_access(const struct md_view_mount *mount,int fd,mode_t kind,const struct md_fs_request *q) {
    if (q->flags & ~(AT_SYMLINK_NOFOLLOW | MD_AT_EACCESS) || q->mode & ~(R_OK | W_OK | X_OK)) return -EINVAL;
    if (syscall(SYS_faccessat2,fd,"",q->mode,AT_EMPTY_PATH|q->flags)) return -errno;
    if (!(q->mode&W_OK) || !md_view_readonly(mount)) return 0;
    if (!(kind&S_IFMT)) {
        struct stat st;
        if (fstat(fd,&st)) return -errno;
        kind=st.st_mode;
    }
    return md_file_special(kind) ? 0 : -EROFS;
}
static int native_utimens(int dir,const char *name,const struct timespec times[2],int flags) {
    if (!utimensat(dir,name,times,flags)) return 0;
    int error=-errno;
    if (error!=-EINVAL || !(flags&AT_EMPTY_PATH)) return error;
    /* With valid times and an impossible FD, supported flags reach EBADF.
     * Do not retry an object-specific EINVAL or a host denial. */
    if (!utimensat(-1,"",NULL,flags) || errno!=EINVAL) return error;
    /* Follow only the proc magic link to the held object, even when that
     * object is itself a symlink. Never look up its original name again. */
    char path[64]; md_descriptor_path(path,0,(unsigned)dir);
    return utimensat(AT_FDCWD,path,times,0) ? -errno : 0;
}
static int device_open(const struct md_view_mount *mount, int flags, mode_t mode) {
    return !(flags&O_PATH) && (S_ISCHR(mode) || S_ISBLK(mode))
        && (md_mount_policy_flags(&mount->policy)&MD_MOUNT_NODEV) ? -EACCES : 0;
}
static int execute_access(const struct md_view_mount *mount, int fd, unsigned mode, mode_t kind) {
    if (!(mode&X_OK) || !mount || !(md_mount_policy_flags(&mount->policy)&MD_MOUNT_NOEXEC)) return 0;
    if (!(kind&S_IFMT)) {
        struct stat st;
        if (fstat(fd,&st)) return -errno;
        kind=st.st_mode;
    }
    return S_ISREG(kind) ? -EACCES : 0;
}
static int reopen_admitted(struct md_filesystem *fs,struct md_mount_namespace *view,
        int fd, struct md_view_mount *mount,const struct stat *metadata,int flags,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    int opened=md_reopen_file(fd,flags,metadata,&out->open_completion);
    if ((opened==-EACCES || opened==-EPERM || opened==-ENOENT) && mount->backing==MD_MOUNT_PROC) {
        if (md_fs_proc_capture_open(fs,view,mount,fd,metadata,(unsigned)flags,opened,q,out,output)) return out->error;
        /* Proc access depends on the caller's task and dumpability. Retain
         * the admitted object and mount; complete the kernel open in that
         * caller, through the same ownership path as controlling terminals. */
        return md_open_caller_pin(fd,metadata->st_mode,&out->open_completion);
    }
    return opened;
}
static int reopen(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_object *p, int flags, int mutable,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    if (mutable && md_view_readonly(p->mount)) return -EROFS;
    struct stat st;
    if (fstat(p->fd,&st)) return -errno;
    if (md_view_readonly(p->mount) && writable(flags) && !md_file_special(st.st_mode)) return -EROFS;
    int error=device_open(p->mount,flags,st.st_mode);
    return error ? error : reopen_admitted(fs,view,p->fd,p->mount,&st,flags,q,out,output);
}
static void result_stat(struct md_fs_result *out, int fd, const struct md_view_mount *mount) {
    struct stat st;
    if (fstat(fd, &st)) out->error = -errno;
    else {
        md_fs_stat_info(&st, &out->info);
        md_fs_info_mount(&out->info,mount->id,md_view_same(&st,&mount->native));
    }
}
static int record(struct md_filesystem *fs, int fd, struct md_view_mount *mount,
        struct md_fs_result *out, int named) {
    if (fd < 0) return -errno;
    struct md_view_object *object;
    int r = named ? md_view_record(fs,fd,mount,&object) : 0;
    if (r) close(fd); else out->fd = fd;
    return r;
}
static int terminal_peer_open(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int fd,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    if (q->operation!=MD_FS_IOCTL || !md_filesystem_ioctl_opens(q->mode)
            || !mount) return 0;
    if (!mount->devpts && mount->backing!=MD_MOUNT_NATIVE) {
        if (!mount->provider) return 0;
        struct stat native;
        if (fstat(fd,&native)) { out->error=-errno; return 1; }
        /* A provider can expose an actual host PTY alongside synthetic
         * carriers. Only the real master has a kernel-selected peer. */
        if (!md_pty_master(&native)) return 0;
    }
    /* Kernel-selected peer, with provenance independent of the path used to
     * obtain the master. Native mounts and private devpts share publication. */
    int opened=ioctl(fd,TIOCGPTPEER,q->flags|O_NOCTTY|O_CLOEXEC);
    if (opened<0) { out->error=-errno; return 1; }
    struct stat st;
    int error=0;
    if (mount->devpts) error=fstat(opened,&st) ? -errno : md_devpts_project(mount->devpts,&st);
    if (error) { close(opened); out->error=error; return 1; }
    out->fd=opened;
    if (!(q->flags&(O_PATH|O_NOCTTY))) out->open_completion.kind=MD_OPEN_CALLER;
    md_view_capture(fs,view,mount,out,output);
    return 1;
}
static int devpts_operation(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int fd,const struct stat *physical,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    if (!mount || !mount->devpts) return 0;
    const struct md_identity *id=fs->store->identity;
    int r=0;
    struct stat carrier;
    if (!physical && (q->operation==MD_FS_STAT || q->operation==MD_FS_FSTAT
            || q->operation==MD_FS_OPEN || q->operation==MD_FS_REOPEN || q->operation==MD_FS_ACCESS)) {
        if (fstat(fd,&carrier)) { out->error=-errno; return 1; }
        physical=&carrier;
    }
    switch (q->operation) {
    case MD_FS_STATFS:
        md_fs_statfs_result(fd,md_mount_policy_flags(&mount->policy),NULL,out,output);
        if (!out->error) ((struct md_fs_statfs *)output->data)->type=DEVPTS_SUPER_MAGIC;
        break;
    case MD_FS_STAT: case MD_FS_FSTAT: {
        struct stat st=*physical;
        r=md_devpts_project(mount->devpts,&st);
        if (!r) {
            md_fs_stat_info(&st,&out->info);
            md_fs_info_mount(&out->info,mount->id,md_view_same(physical,&mount->native));
        }
        break;
    }
    case MD_FS_ACCESS:
        if (!id || (q->flags&~(AT_SYMLINK_NOFOLLOW|MD_AT_EACCESS))) r=-EINVAL;
        else {
            struct stat st=*physical;
            r=md_devpts_project(mount->devpts,&st);
            if (!r) r=md_view_access_attributes(mount,&st,id,q);
        }
        break;
    case MD_FS_CHMOD:
        r=md_view_readonly(mount) ? -EROFS : md_devpts_chmod(mount->devpts,fd,q->mode,id); break;
    case MD_FS_CHOWN:
        r=md_view_readonly(mount) ? -EROFS : md_devpts_chown(mount->devpts,fd,q->attributes.uid,q->attributes.gid,id); break;
    case MD_FS_OPEN: case MD_FS_REOPEN: {
        if (writable(q->flags) && md_view_readonly(mount) && !md_file_special(physical->st_mode)) { r=-EROFS; break; }
        if (!(q->flags&O_PATH) && (q->flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) { r=-EEXIST; break; }
        r=device_open(mount,q->flags,physical->st_mode); if (r) break;
        r=md_devpts_open(mount->devpts,fd,physical,q->flags,id,output && output->native_open_plan,
            &out->open_completion);
        if (r>=0) { out->fd=r; r=0; md_view_capture_open(fs,view,mount,out,output,q->flags); }
        break;
    }
    case MD_FS_MKDIR: case MD_FS_CREATE: case MD_FS_MKNOD: case MD_FS_SYMLINK:
    case MD_FS_UNLINK: case MD_FS_RENAME: case MD_FS_LINK: case MD_FS_UTIMENS:
        r=-EPERM; break;
    default: return 0;
    }
    if (r) out->error=r;
    return 1;
}
struct directory_context { struct md_filesystem *fs; struct md_view_mount *mount; };
static ssize_t directory_entries(void *context, int fd, void *data, size_t count) {
    struct directory_context *c=context;
    struct md_view_mount *mount=c->mount;
    if (mount->backing==MD_MOUNT_PROC) return md_procfs_getdents(c->fs,mount,fd,data,count);
    if (mount->devpts) return md_devpts_getdents(mount->devpts,fd,data,count);
    if (mount->sysfs) {
        int error=md_sysfs_refresh(mount->sysfs);
        if (error) return error;
    }
    if (mount->provider) return md_provider_tree_getdents(mount->provider,fd,data,count);
    ssize_t n=syscall(SYS_getdents64,fd,data,count);
    return n<0 ? -errno : n;
}
static int virtual_operation(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int fd,int parent,const char *name,const struct stat *metadata,
        const struct md_fs_request *q,struct md_fs_result *out,const struct md_fs_output *output) {
    return md_fs_mount_file_operation(fs,view,mount,fd,q,out,output)
        || md_fs_proc_operation(fs,view,mount,fd,metadata,q,out,output)
        || devpts_operation(fs,view,mount,fd,metadata,q,out,output)
        || md_fs_cgroup_operation(fs,view,mount,fd,parent,name,q,out,output)
        || md_fs_sysfs_operation(fs,view,mount,fd,metadata,q,out,output)
        || md_fs_provider_operation(fs,view,mount,fd,metadata,q,out,output)
        || md_fs_mqueue_operation(fs,view,mount,fd,q,out,output);
}
static void mount_metadata(const struct md_view_mount *mount,int fd,const struct stat *metadata,
        const struct md_fs_request *q,struct md_fs_result *out) {
    if (!mount || out->error || !(q->mode&MD_FS_STAT_MOUNT)
            || (q->operation!=MD_FS_STAT && q->operation!=MD_FS_FSTAT)
            || (out->info.attributes_mask&STATX_ATTR_MOUNT_ROOT)) return;
    struct stat st;
    if (!metadata && fstat(fd,&st)) out->error=-errno;
    else md_fs_info_mount(&out->info,mount->id,md_view_same(metadata ? metadata : &st,&mount->native));
}
static int anchor_path(struct md_filesystem *fs,const struct md_fs_anchor *origin,int fd,void *data,size_t capacity) {
    if (!data || !capacity) return -ERANGE;
    if (origin->tmpfile_lease>=0) {
        int pending=md_bind_tmpfile_pending(origin);
        if (pending<0) return pending;
        if (pending) {
            int n=snprintf(data,capacity,"#%llu (deleted)",(unsigned long long)origin->inode);
            return n<0 || (size_t)n>=capacity ? -ERANGE : 0;
        }
    }
    struct md_view_dentry entry={origin->dentry,origin->native_leaf};
    int error=md_view_dentry_path(fs,fd,origin->mount,&entry,data,capacity);
    if (!error && origin->child) {
        char *path=data;
        size_t length=strlen(path);
        int n=snprintf(path+length,capacity-length,"%s%s",
            length && path[length-1]=='/' ? "" : "/",origin->child);
        if (n<0 || (size_t)n>=capacity-length) error=-ERANGE;
    }
    return error;
}
/* A selected link cannot accept mode bits. A read-only mount wins first,
 * but an immutable provider is not itself a read-only mount. */
static int chmod_link(const struct md_view_mount *mount) {
    return md_view_readonly(mount) ? -EROFS : -EOPNOTSUPP;
}
static int descriptor(struct md_filesystem *fs, const struct md_fs_request *q,
        struct md_fs_result *out, const struct md_fs_output *output) {
    const struct md_fs_anchor *origin=q->origin[0];
    if (origin && q->operation==MD_FS_FSTAT && q->control.ops) {
        struct stat st;
        out->error=md_fs_proc_control_stat(fs,q->control,&st);
        if (!out->error) {
            md_fs_stat_info(&st,&out->info); md_fs_anchor_mount_info(origin,&out->info);
        }
        return 1;
    }
    if (origin && origin->child) {
        if (q->operation!=MD_FS_PATH) { out->error=-EOPNOTSUPP; return 1; }
        if (!output || !output->data || !output->capacity) { out->error=-ERANGE; return 1; }
        out->error=anchor_path(fs,origin,origin->fd,output->data,output->capacity);
        if (!out->error) out->size=strlen(output->data)+1;
        return 1;
    }
    if (origin && q->operation==MD_FS_ACCESS) {
        int error=execute_access(origin->mount,q->directory[0],q->mode,origin->kind);
        if (error) { out->error=error; return 1; }
    }
    if (origin && md_view_inode(origin->mount)
            && !(!md_view_base(origin->view,origin->mount) && q->operation==MD_FS_OBJECT_ID)) return 0;
    struct md_filesystem owner=*fs;
    if (origin) owner.mounts=origin->view;
    struct md_view_object *p = NULL;
    struct md_view_object retained={0};
    int r=0;
    if (origin) {
        retained.fd=origin->fd>=0 ? origin->fd : q->directory[0];
        retained.mount=origin->mount; p=&retained;
        if (q->operation==MD_FS_OBJECT_ID) r=md_view_record(&owner,q->directory[0],origin->mount,&p);
    } else r=md_view_identity(fs,q->directory[0],&p);
    if (r == -EXDEV) return 0;
    if (r) { out->error = r; return 1; }
    if (!md_view_inode(p->mount) && (r=md_fs_landlock_native(fs,q,p->mount,q->directory[0],
            origin ? origin->kind : p->identity.st_mode))) {
        out->error=r; return 1;
    }
    if (q->operation==MD_FS_CHMOD && S_ISLNK(origin ? origin->kind : p->identity.st_mode)) {
        out->error=chmod_link(p->mount);
        return 1;
    }
    if (terminal_peer_open(fs,owner.mounts,p->mount,q->directory[0],q,out,output)) return 1;
    if (q->operation==MD_FS_IOCTL && p->mount->backing!=MD_MOUNT_NATIVE
            && !(p->mount->devpts && md_filesystem_ioctl_opens(q->mode))) {
        out->error=-ENOTTY; return 1;
    }
    if ((p->mount->provider && md_fs_fuse_operation(fs,q,&(struct md_view_location){
                .fd=q->directory[0],.parent=-1,.view=owner.mounts,.mount=p->mount},NULL,out,output))
            || virtual_operation(fs,owner.mounts,p->mount,q->directory[0],-1,NULL,NULL,q,out,output)) {
        mount_metadata(p->mount,q->directory[0],NULL,q,out); return 1;
    }
    if (!origin && q->operation==MD_FS_ACCESS
            && (r=execute_access(p->mount,q->directory[0],q->mode,p->identity.st_mode))) {
        out->error=r; return 1;
    }
    if (md_view_inode(p->mount) && q->operation!=MD_FS_OBJECT_ID && q->operation!=MD_FS_PATH) {
        inode(fs,owner.mounts,p->mount,q,out,output);
        return 1;
    }
    size_t capacity = output ? output->capacity : 0;
    void *data = output ? output->data : NULL;
    switch (q->operation) {
    case MD_FS_SOCKET_ADDRESS:
        /* This FD is borrowed; the resolved destination must own its pin. */
        if (!(q->flags&MD_FS_SOCKET_PIN)) r=-EXDEV;
        else if ((out->fd=fcntl(q->directory[0],F_DUPFD_CLOEXEC,0))<0) r=-errno;
        break;
    case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_UTIMENS:
    case MD_FS_SYNC: case MD_FS_IOCTL:
        /* Task-side operations must use the original description. Do not
         * infer this handoff from an errno returned by a provider. */
        if (md_view_readonly(p->mount) && q->operation!=MD_FS_SYNC
                && (q->operation!=MD_FS_IOCTL || md_filesystem_ioctl_writes(q->mode))) r=-EROFS;
        else { out->host_fd=1; r=-EXDEV; }
        break;
    case MD_FS_SETCAP: case MD_FS_REMOVECAP: case MD_FS_SETACL: case MD_FS_REMOVEACL:
        r = md_view_readonly(p->mount) ? -EROFS : -EXDEV; break;
    case MD_FS_GETCAP: case MD_FS_GETACL: r = -EXDEV; break;
    case MD_FS_ACCESS:
        r=native_access(p->mount,p->fd,origin ? origin->kind : p->identity.st_mode,q);
        break;
    case MD_FS_XATTR_OBJECT:
        r = md_view_readonly(p->mount) && (q->mode==MD_FS_XATTR_SET || q->mode==MD_FS_XATTR_REMOVE)
            ? -EROFS : -EXDEV; break;
    case MD_FS_FSTAT:
        result_stat(out,q->directory[0],p->mount);
        if (!out->error && origin && origin->tmpfile_lease>=0) {
            int pending=md_bind_tmpfile_pending(origin);
            if (pending<0) out->error=pending;
            else if (pending) out->info.links=0;
        }
        break;
    case MD_FS_STATFS: md_fs_statfs_result(q->directory[0],md_mount_policy_flags(&p->mount->policy),NULL,out,output); break;
    case MD_FS_READLINK: {
        if (!data || !capacity) { r=-EINVAL; break; }
        ssize_t n=p->mount->backing==MD_MOUNT_PROC
            ? md_procfs_readlink(fs,p->mount,q->directory[0],data,capacity,MD_PROC_LINK_TEXT)
            : readlinkat(q->directory[0],"",data,capacity);
        if (n<0) r=p->mount->backing==MD_MOUNT_PROC ? (int)n : -errno; else out->size=(size_t)n;
        break;
    }
    case MD_FS_REOPEN:
        r = reopen(fs,owner.mounts,p, (int)q->flags, !!(q->mode&MD_FS_REOPEN_MUTABLE),q,out,output);
        if (r >= 0) {
            out->fd=r; r=0;
            if (origin && origin->tmpfile_lease>=0 && output && output->origin)
                *output->origin=md_fs_anchor_retain((struct md_fs_anchor *)origin);
            else md_view_capture_open_from(fs,owner.mounts,p->mount,out,output,q->flags,origin);
        }
        break;
    case MD_FS_OBJECT_ID:
        if (!data || capacity < sizeof(p->id)) r = -ERANGE;
        else { memcpy(data, p->id, sizeof(p->id)); out->size = sizeof(p->id); }
        break;
    case MD_FS_PATH:
        if (!data || !capacity) r = -ERANGE;
        else if (owner.mounts!=fs->mounts) r=-ENOENT;
        else {
            const struct md_view_dentry entry={0};
            r=md_view_dentry_path(fs,q->directory[0],p->mount,
                q->mode==MD_FS_PATH_DISPLAY ? &entry : NULL,data,capacity);
            if (!r) out->size = strlen(data)+1;
        }
        break;
    case MD_FS_SEEKDIR: md_fs_directory_seek(q,out); break;
    case MD_FS_GETDENTS: {
        struct directory_context context={&owner,p->mount};
        md_fs_directory_read(q,out,output,directory_entries,&context);
        break;
    }
    default: return 0;
    }
    if (r) out->error = r;
    return 1;
}
static int has_path(unsigned operation) {
    switch (operation) {
    case MD_FS_CREATE: case MD_FS_OPEN: case MD_FS_MKDIR: case MD_FS_MKNOD: case MD_FS_SYMLINK:
    case MD_FS_READLINK: case MD_FS_LINK: case MD_FS_UNLINK: case MD_FS_RENAME:
    case MD_FS_STAT: case MD_FS_STATFS: case MD_FS_REALPATH: case MD_FS_OPEN_IMAGE: case MD_FS_WATCH_PATH:
    case MD_FS_SOCKET_BIND: case MD_FS_SOCKET_ADDRESS:
    case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_UTIMENS: case MD_FS_ACCESS:
        return 1;
    default: return 0;
    }
}
static int follow(const struct md_fs_request *q) {
    switch (q->operation) {
    case MD_FS_WATCH_PATH: return !(q->flags&IN_DONT_FOLLOW);
    case MD_FS_OPEN: case MD_FS_OPEN_IMAGE:
        return (q->flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) ? -1 : !(md_fs_lookup_flags(q) & O_NOFOLLOW);
    case MD_FS_STAT: case MD_FS_ACCESS:
    case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_UTIMENS:
        return !(q->flags & AT_SYMLINK_NOFOLLOW);
    case MD_FS_LINK: return !!(q->flags & AT_SYMLINK_FOLLOW);
    case MD_FS_CREATE: case MD_FS_MKDIR: case MD_FS_MKNOD: case MD_FS_SYMLINK:
    case MD_FS_UNLINK: case MD_FS_RENAME: case MD_FS_SOCKET_BIND: return -1;
    case MD_FS_READLINK: return 0;
    default: return 1;
    }
}
static int missing(const struct md_fs_request *q) {
    if (q->operation == MD_FS_MKDIR) return 2;
    return q->operation == MD_FS_CREATE || q->operation == MD_FS_MKNOD || q->operation == MD_FS_SYMLINK
        || q->operation == MD_FS_SOCKET_BIND || (q->operation == MD_FS_OPEN && (q->flags & O_CREAT));
}
static int requires_absence(const struct md_fs_request *q) {
    return q->operation==MD_FS_MKDIR || q->operation==MD_FS_MKNOD
        || q->operation==MD_FS_SYMLINK || q->operation==MD_FS_CREATE
        || (q->operation==MD_FS_OPEN && !(q->flags&O_PATH)
            && (q->flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL));
}
static int location_exists(const struct md_view_location *location) {
    return location->fd>=0 || location->metadata_captured;
}
static int mutates(const struct md_fs_request *q, const struct md_view_location *location) {
    switch (q->operation) {
    case MD_FS_CREATE: case MD_FS_MKDIR: case MD_FS_MKNOD: case MD_FS_SYMLINK: case MD_FS_LINK:
    case MD_FS_UNLINK: case MD_FS_RENAME: case MD_FS_SOCKET_BIND:
    case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_UTIMENS:
        return 1;
    case MD_FS_OPEN: return writable(q->flags&~(location_exists(location) ? O_CREAT : 0));
    default: return 0;
    }
}
static int mounted_root(const struct md_view_location *p) {
    if (p->fd < 0 || !p->mount) return 0;
    struct stat st;
    return !md_view_location_stat(p,&st) && md_view_same(&st,&p->mount->native);
}
static int selected_operation(unsigned operation) {
    switch (operation) {
    case MD_FS_CREATE: case MD_FS_OPEN: case MD_FS_OPEN_IMAGE: case MD_FS_STAT: case MD_FS_STATFS:
    case MD_FS_ACCESS: case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_UTIMENS: case MD_FS_READLINK:
    case MD_FS_SOCKET_ADDRESS:
        return 1;
    default: return 0;
    }
}
/* A directory has no hardlink alias to capture. For a non-creating read
 * or path open, the selected FD supplies its identity, not its permissions. */
static int selected_directory_open(const struct md_fs_request *q,const struct md_view_location *a) {
    return q->operation==MD_FS_OPEN && S_ISDIR(a->captured_metadata.st_mode)
        && !(q->flags&~(O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|MD_O_LARGEFILE));
}
static void inode(struct md_filesystem *fs, struct md_mount_namespace *view, struct md_view_mount *mount,
        const struct md_fs_request *q, struct md_fs_result *out, const struct md_fs_output *output) {
    int foreign=view!=fs->mounts;
    if (foreign && (q->operation==MD_FS_PATH || q->operation==MD_FS_REALPATH || q->operation==MD_FS_OPEN_IMAGE)) {
        *out=(struct md_fs_result){.fd=-1,.error=-ENOENT}; return;
    }
    struct md_filesystem owner=*fs; owner.mounts=view; owner.inode_mount=mount;
    /* A root in another tree cannot clamp relative inode traversal. The worker
     * owns this borrowed context and restores it before handling another call. */
    struct md_fs_storage_scope scope;
    int r=md_fs_storage_enter(fs,mount,&scope);
    if (r) { *out=(struct md_fs_result){.fd=-1,.error=r}; return; }
    owner.selected_store=scope.store;
    if (foreign) scope.store->root_id=NULL;
    md_fs_inode_execute(&owner,q,out,output);
    md_fs_storage_leave(&scope);
}
static void inode_selected(struct md_filesystem *fs, const struct md_fs_request *q,
        const struct md_view_location *a, struct md_fs_result *out, const struct md_fs_output *output) {
    struct md_fs_request local=*q;
    local.directory[0]=a->fd; local.path[0]=NULL; local.origin[0]=NULL;
    local.directory[1]=-1; local.path[1]=NULL; local.origin[1]=NULL; local.resolve=0;
    if (q->operation==MD_FS_STAT) local.operation=MD_FS_FSTAT;
    if (q->operation==MD_FS_OPEN || q->operation==MD_FS_CREATE || q->operation==MD_FS_OPEN_IMAGE) {
        unsigned flags=q->operation==MD_FS_CREATE ? O_RDWR|O_CREAT|O_EXCL
            : q->operation==MD_FS_OPEN_IMAGE ? O_RDONLY|O_CLOEXEC : q->flags;
        /* O_TMPFILE creates inside the selected directory; it does not reopen
         * that directory. Keep creation flags/mode and the provider's errno. */
        if (!(flags&O_PATH) && (flags&MD_O_TMPFILE_BIT)) {
            local.operation=MD_FS_OPEN; local.path[0]=".";
            inode(fs,a->view,a->mount,&local,out,output);
            return;
        }
        if (!(flags&O_PATH) && (flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) {
            out->error=-EEXIST; return;
        }
        if (!(flags&O_PATH) && (flags&O_CREAT)) {
            struct stat st;
            if ((out->error=md_view_location_stat(a,&st))) return;
            if (S_ISDIR(st.st_mode)) { out->error=-EISDIR; return; }
        }
        /* Reopen checks the logical type and X_OK on the selected source. */
        if (q->operation==MD_FS_OPEN_IMAGE
                && (!output || !output->data || output->capacity<sizeof(struct md_image_identity))) {
            out->error=-ERANGE; return;
        }
        local.operation=MD_FS_REOPEN; local.flags=flags&~(O_CREAT|O_EXCL); local.mode=0;
    }
    inode(fs,a->view,a->mount,&local,out,output);
    /* The selected FD preserves the object, not the caller's path syntax.
     * readlink(non-link) is EINVAL; readlinkat(fd, "") is ENOENT. */
    if (q->operation==MD_FS_READLINK && out->error==-ENOENT) {
        struct stat st;
        if (!md_view_location_stat(a,&st) && !S_ISLNK(st.st_mode)) out->error=-EINVAL;
    }
    if (out->error || q->operation!=MD_FS_OPEN_IMAGE) return;
    struct md_image_identity *identity=output->data;
    struct md_filesystem owner=*fs; owner.mounts=a->view;
    struct md_view_object *object=NULL;
    int r=a->view!=fs->mounts ? -ENOENT : md_view_record(&owner,a->fd,a->mount,&object);
    if (!r) r=md_view_location_path(fs,a,identity->path,sizeof(identity->path));
    if (!r) {
        memcpy(identity->object,object->id,sizeof(identity->object));
        out->size=offsetof(struct md_image_identity,path)+strlen(identity->path)+1;
    } else {
        close(out->fd); out->fd=-1; out->error=r;
        if (output->origin) { md_fs_anchor_release(*output->origin); *output->origin=NULL; }
    }
}
/* Return one only for a lost create race, before any open effect. */
static int native(struct md_filesystem *fs, const struct md_fs_request *q,
        struct md_view_location *a, struct md_view_location *b,
        struct md_fs_result *out, const struct md_fs_output *output) {
    int policy=md_fs_landlock_native(fs,q,a->mount,a->fd,a->metadata_captured ? a->captured_metadata.st_mode : 0);
    if (policy) { out->error=policy; return 0; }
    if (virtual_operation(fs,a->view,a->mount,a->fd,a->parent,a->name,
            a->metadata_captured ? &a->captured_metadata : NULL,q,out,output)) return 0;
    int r = 0;
    struct md_filesystem owner=*fs; owner.mounts=a->view;
    void *data = output ? output->data : NULL;
    size_t capacity = output ? output->capacity : 0;
    switch (q->operation) {
    case MD_FS_SOCKET_ADDRESS:
        /* The walk owns a close-on-exec pin already. */
        if (!(q->flags&MD_FS_SOCKET_PIN)) r=-EOPNOTSUPP;
        else if (a->fd<0) r=-EBADF;
        else out->fd=md_view_location_take_fd(a);
        break;
    case MD_FS_CHMOD:
        r=(int)md_host_chmod_fd(a->fd,q->mode);
        break;
    case MD_FS_CHOWN: case MD_FS_UTIMENS: {
        int dir=a->fd<0 ? a->parent : a->fd;
        const char *name=a->fd<0 ? a->name : "";
        int flags=AT_SYMLINK_NOFOLLOW|(a->fd<0 ? 0 : AT_EMPTY_PATH);
        if (q->operation==MD_FS_CHOWN) {
            if (fchownat(dir,name,q->attributes.uid,q->attributes.gid,flags)) r=-errno;
        } else {
            const struct timespec times[2]={{q->attributes.seconds[0],q->attributes.nanos[0]},
                {q->attributes.seconds[1],q->attributes.nanos[1]}};
            r=native_utimens(dir,name,times,flags);
        }
        break;
    }
    case MD_FS_ACCESS:
        r=native_access(a->mount,a->fd,a->metadata_captured ? a->captured_metadata.st_mode : 0,q);
        break;
    case MD_FS_CREATE: case MD_FS_OPEN: case MD_FS_OPEN_IMAGE: {
        int flags = q->operation == MD_FS_CREATE ? O_RDWR | O_CREAT | O_EXCL
            : q->operation == MD_FS_OPEN_IMAGE ? O_RDONLY : (int)q->flags;
        if (flags & ~(MD_O_ACCMODE | O_CLOEXEC | O_APPEND | O_TRUNC | O_NOFOLLOW | O_DIRECTORY | O_PATH
                | O_CREAT | O_EXCL | O_NONBLOCK | O_NOCTTY | MD_O_LARGEFILE | O_SYNC | O_DSYNC | O_DIRECT | O_NOATIME | MD_O_TMPFILE_BIT)) { r = -ENOTSUP; break; }
        if ((flags & MD_O_ACCMODE) == MD_O_ACCMODE) { r = -EINVAL; break; }
        if (q->operation == MD_FS_OPEN_IMAGE && (!data || capacity < sizeof(struct md_image_identity))) { r = -ERANGE; break; }
        if (((flags & O_TRUNC) && !(flags & MD_O_ACCMODE))
                || ((flags & O_CREAT) && (flags & O_DIRECTORY))) { r = -EINVAL; break; }
        if ((flags & O_CREAT) && (q->mode & ~01777)) { r = -ENOTSUP; break; }
        struct stat existing;
        if (a->fd>=0 && (r=md_view_location_stat(a,&existing))) break;
        if (a->fd<0 && a->metadata_captured) existing=a->captured_metadata;
        if (a->fd>=0 && (r=device_open(a->mount,flags,existing.st_mode))) break;
        if (flags&MD_O_TMPFILE_BIT) {
            if (!(flags&O_DIRECTORY) || !(flags&MD_O_ACCMODE)) { r=-EINVAL; break; }
            if (output && output->native_open_plan) { r=MD_OPEN_PLAN_DECLINED; break; }
            int lease=-1;
            if (!(flags&O_EXCL) && (!output || !output->origin || a->mount->backing!=MD_MOUNT_NATIVE)) {
                r=-EOPNOTSUPP; break;
            }
            int fd=md_bind_tmpfile_open(fs->store,a->fd,flags,q->mode&~q->attributes.creation_mask,&lease);
            r=fd<0 ? fd : record(&owner,fd,a->mount,out,!output || !output->origin);
            if (!r) md_view_capture(fs,a->view,a->mount,out,output);
            if (lease>=0) {
                if (r || out->error) md_temporary_directory_release(lease);
                else (*output->origin)->tmpfile_lease=lease;
            }
            break;
        }
        int slot=a->fd>=0 && (S_ISDIR(existing.st_mode) || S_ISREG(existing.st_mode))
            && a->mount->backing==MD_MOUNT_NATIVE && !a->mount->provider
            && md_view_data_slot(fs->store,output,flags);
        if (output && output->native_open_plan) {
            /* The walker pins the exact native object and its mount policy.
             * Data-open effects belong to the caller, just as for inode plans.
             * No creation, typed endpoint or provider operation is speculative. */
            if (slot || a->fd<0 || !md_open_native_kind(flags,existing.st_mode)) { r=MD_OPEN_PLAN_DECLINED; break; }
            if ((flags&O_CREAT) && S_ISDIR(existing.st_mode)) { r=-EISDIR; break; }
            out->open_completion=md_open_plan(&existing);
            out->fd=md_view_location_take_fd(a);
            md_view_capture(fs,a->view,a->mount,out,output);
            break;
        }
        int fd;
        if (a->fd<0 && a->metadata_captured) {
            if ((flags&O_EXCL) && (flags&O_CREAT)) { r=-EEXIST; break; }
            if ((flags&O_CREAT) && S_ISDIR(existing.st_mode)) { r=-EISDIR; break; }
            fd=openat(a->parent,a->name,(flags&~(O_CREAT|O_EXCL))|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
            if (fd<0) { r=-errno; break; }
            struct stat opened;
            r=fstat(fd,&opened) ? -errno : !md_view_same(&opened,&existing) ? -ESTALE : 0;
            if (r) { close(fd); break; }
            if (!(flags&O_NONBLOCK)) {
                int status=fcntl(fd,F_GETFL);
                if (status<0 || fcntl(fd,F_SETFL,status&~O_NONBLOCK)) { r=-errno; close(fd); break; }
            }
            out->open_completion=(struct md_open_completion){.kind=MD_OPEN_READY,.slot_data=1,
                .backing=md_fd_identity(&opened),.mode=opened.st_mode&S_IFMT,
                .nofollow_diff=!(flags&O_NOFOLLOW)};
        } else if (a->fd<0) {
            if (!(flags&O_CREAT)) { r=-ENOENT; break; }
            /* An unobserved winner may be a symlink, device or blocking FIFO.
             * Never open it under the authorization for an absent name. */
            fd=openat(a->parent,a->name,flags|O_EXCL|O_CLOEXEC,q->mode&~q->attributes.creation_mask);
            if (fd<0) {
                r=-errno;
                if (r==-EEXIST && !(flags&O_EXCL)) return 1;
                break;
            }
        } else {
            if ((flags&O_CREAT) && S_ISDIR(existing.st_mode)) { r=-EISDIR; break; }
            if (q->operation==MD_FS_OPEN_IMAGE && (r=md_open_image_type(existing.st_mode))) break;
            /* Only the walk's pin still identifies the checked object. */
            if (!slot && output && output->caller_open && md_open_native_kind(flags,existing.st_mode)) {
                out->open_completion=md_open_caller(existing.st_mode);
                fd=md_view_location_take_fd(a);
            } else fd=reopen_admitted(fs,a->view,a->fd,a->mount,&existing,
                (flags&~(O_CREAT|O_EXCL))|O_CLOEXEC,q,out,output);
            if (fd<0) { r=fd; break; }
        }
        /* Captured opens retain mount identity in their lifetime-bound anchor.
         * Only anonymous transports and explicit object/image IDs need a
         * view-lifetime registry pin. Image admission records its ID below. */
        int named=q->operation!=MD_FS_OPEN_IMAGE && (!output || !output->origin);
        r=record(&owner,fd,a->mount,out,named);
        if (!r && q->operation == MD_FS_OPEN_IMAGE) {
            struct stat st;
            if (fstat(fd, &st)) r = -errno;
            else r=md_open_image_type(st.st_mode);
            struct md_view_object *object;
            if (!r) r=md_view_record_stat(&owner,fd,a->mount,&st,&object);
            struct md_image_identity *identity = data;
            if (!r && a->view!=fs->mounts) r=-ENOENT;
            if (!r) r = md_view_path(fs, fd, a->mount, identity->path, sizeof(identity->path));
            if (!r) { memcpy(identity->object, object->id, sizeof(identity->object)); out->size = offsetof(struct md_image_identity, path)+strlen(identity->path)+1; }
            if (r) { close(out->fd); out->fd = -1; }
        }
        if (!r) md_view_capture_selected(fs,a,out,output,flags);
        break;
    }
    case MD_FS_STAT:
        if (q->flags & ~AT_SYMLINK_NOFOLLOW) r = -EINVAL;
        else if (a->metadata_captured) {
            md_fs_stat_info(&a->captured_metadata,&out->info);
            md_fs_info_mount(&out->info,a->mount->id,md_view_same(&a->captured_metadata,&a->mount->native));
        }
        else result_stat(out, a->fd, a->mount);
        break;
    case MD_FS_STATFS:
        md_fs_statfs_result(a->fd,md_mount_policy_flags(&a->mount->policy),NULL,out,output);
        break;
    case MD_FS_REALPATH:
        if (!data || !capacity) r = -ERANGE;
        else if (a->view!=fs->mounts) r=-ENOENT;
        else { r = md_view_path(fs, a->fd, a->mount, data, capacity); if (!r) out->size = strlen(data)+1; }
        break;
    case MD_FS_READLINK: {
        if (!data || !capacity) { r=-EINVAL; break; }
        ssize_t n = a->mount->backing==MD_MOUNT_PROC ? md_procfs_readlink(fs,a->mount,a->fd,data,capacity,MD_PROC_LINK_TEXT)
            : readlinkat(a->fd, "", data, capacity);
        if (n < 0) r=a->mount->backing==MD_MOUNT_PROC ? (int)n : -errno; else out->size = (size_t)n;
        /* This branch resolved a nonempty pathname; descriptor-only requests
         * retain the kernel's empty-path errno in descriptor(). */
        if (r==-ENOENT) {
            struct stat st;
            if (!md_view_location_stat(a,&st) && !S_ISLNK(st.st_mode)) r=-EINVAL;
        }
        break;
    }
    case MD_FS_MKDIR: if (mkdirat(a->parent, a->name, q->mode&~q->attributes.creation_mask)) r = -errno; break;
    case MD_FS_MKNOD:
        if ((q->mode&S_IFMT)==S_IFCHR || (q->mode&S_IFMT)==S_IFBLK) r=-EPERM;
        else if (mknodat(a->parent,a->name,q->mode&~q->attributes.creation_mask,0)) r=-errno;
        break;
    case MD_FS_SYMLINK: if (symlinkat(q->path[1], a->parent, a->name)) r = -errno; break;
    case MD_FS_UNLINK: if (unlinkat(a->parent, a->name, (int)q->flags)) r = -errno; break;
    case MD_FS_RENAME: r=(int)md_host_rename(a->parent,a->name,b->parent,b->name,q->flags); break;
    case MD_FS_LINK:
        if (q->origin[0] && q->origin[0]->tmpfile_lease>=0 && q->path[0] && !*q->path[0])
            r=md_bind_tmpfile_publish(q->origin[0],b->parent,b->name);
        else if (q->flags & ~AT_SYMLINK_FOLLOW) r = -EINVAL;
        else if (linkat(a->parent, a->name, b->parent, b->name, 0)) r = -errno;
        break;
    default: r = -EOPNOTSUPP; break;
    }
    if (r) out->error = r;
    return 0;
}
/* For a relative directory lookup the retained pin supplies the scope root.
 * The inode walker consumes resolve unchanged. An observed mount crossing
 * still returns to the view walker before the result is opened. */
static int pinned_directory_lookup(const struct md_fs_request *q) {
    const struct md_fs_anchor *base=q->origin[0];
    return q->operation==MD_FS_OPEN && (q->flags&(O_PATH|O_DIRECTORY))==(O_PATH|O_DIRECTORY)
        && q->path[0] && *q->path[0] && *q->path[0]!='/'
        && base && base->mount && !base->child && base->kind==S_IFDIR
        && base->fd==q->directory[0];
}
static int local_inode_view(struct md_filesystem *fs, const struct md_fs_request *q) {
    /* Temporary-file support belongs to the selected filesystem. The inode
     * provider cannot reject it before the path crosses a native mount. */
    if (q->operation==MD_FS_OPEN && !(q->flags&O_PATH) && (q->flags&MD_O_TMPFILE_BIT)) return 0;
    /* View object IDs are not inode-store IDs, even without a path crossing. */
    if (q->operation==MD_FS_OPEN_OBJECT && md_mount_namespace_attached(fs->mounts)) return 0;
    if (fs->native_root || (q->resolve && !pinned_directory_lookup(q)) || (fs->mounts
            && (fs->mounts->root!=&fs->mounts->base || fs->mounts->base.source))) return 0;
    if (md_view_policy_walk(fs,q)) return 0;
    for (unsigned i=0;i<2;++i) {
        const struct md_fs_anchor *p=q->origin[i];
        if (p && (p->view!=fs->mounts || !md_view_base(p->view,p->mount))) return 0;
    }
    return 1;
}
static int local_inode_execute(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    const struct md_fs_anchor *p=q->origin[0];
    if (q->operation==MD_FS_FSTAT && !(q->mode&~(MD_FS_STAT_CANONICAL|MD_FS_STAT_MOUNT_ROOT))
            && md_view_regular_slot(p)
            && md_view_inode(p->mount) && !q->origin[1] && (!q->path[0] || !*q->path[0]) && !q->control.ops
            && !fs->images && !fs->selected_store && !fs->store->stat_location) {
        /* A regular file in the base view cannot be its root. Check and
         * project the same live FD under the gate, including after promotion. */
        struct stat st;
        struct mdi_node node;
        int fd=q->directory[0], begin=mdi_begin(fs->store,0);
        int check=md_view_anchor_check_stat(fs,fd,p,&st);
        if (begin) { out->error=begin; return check; }
        int r=check ? check : mdi_fstat_observed(fs->store,fd,&node,&st,p->native_leaf);
        out->error=mdi_finish(fs->store,r);
        if (!out->error) {
            md_fs_stat_info(&st,&out->info);
            if (q->mode&MD_FS_STAT_MOUNT_ROOT) md_fs_info_mount(&out->info,0,0);
        }
        return check;
    }
    for (unsigned i=0;i<2;++i) {
        const struct md_fs_anchor *p=q->origin[i];
        if (!p || (q->path[i] && *q->path[i]
                && (q->directory[i]==MD_INODE_ROOT || q->path[i][0]=='/'))) continue;
        int error=md_view_anchor_check(fs,q->directory[i],p);
        if (error) return error;
    }
    md_fs_inode_execute(fs,q,out,output);
    return 0;
}
static int base_mount_contains(void *context,uint64_t device,uint64_t inode) {
    struct md_mount_namespace *view=context;
    struct stat identity={.st_dev=device,.st_ino=inode};
    return md_view_mount_lookup(view,&view->base,&identity)!=NULL;
}
struct path_operation {
    struct md_fs_continuation base;
    struct md_view_walk_pending *walk;
    struct md_view_location first;
    struct md_view_lease lease;
    unsigned operand,create_raced;
};
struct observation {
    struct md_filesystem *fs;
    const struct md_fs_request *request;
    struct md_fs_result *result;
    const struct md_fs_output *output;
};
static int observe_native(void *context,struct md_view_mount *mount,const struct stat *st) {
    struct observation *o=context;
    if (o->request->operation!=MD_FS_STAT) return -EEXIST;
    if (o->request->flags&~AT_SYMLINK_NOFOLLOW) return -EINVAL;
    md_fs_stat_info(st,&o->result->info);
    md_fs_info_mount(&o->result->info,mount->id,md_view_same(st,&mount->native));
    return 0;
}
/* Read-only completion borrows the walk's admitted inode. It must not start
 * another lookup, retain that inode, or mutate the store under its read scope. */
static int observe_inode(void *context,struct md_inode_store *store,struct md_view_mount *mount,
        const struct mdi_node *node,const struct stat *physical) {
    struct observation *o=context;
    const struct md_fs_request *q=o->request;
    struct md_fs_result *out=o->result;
    switch (q->operation) {
    case MD_FS_WATCH_PATH: {
        /* Closing even an O_PATH pin can notify the new watch. Subscribe
         * to the selected inode without manufacturing a file description. */
        int wd=md_inode_watch_add_node(o->fs->store,store,q->directory[1],node,q->flags);
        if (wd<0) return wd;
        out->position=wd;
        return 0;
    }
    case MD_FS_READLINK: {
        ssize_t n=mdi_readlink(store,node,o->output ? o->output->data : NULL,
            o->output ? o->output->capacity : 0,0);
        if (n<0) return (int)n;
        out->size=(size_t)n; return 0;
    }
    case MD_FS_STAT: {
        if ((q->flags&~AT_SYMLINK_NOFOLLOW) || (q->mode&~(MD_FS_STAT_MOUNT|MD_FS_STAT_CANONICAL))) return -EINVAL;
        struct stat st=*physical;
        mdi_stat_project(node,&st);
        if (store==o->fs->store) md_catalogue_stat_project(o->fs->images,&st);
        md_fs_stat_info(&st,&out->info);
        if (q->mode&MD_FS_STAT_MOUNT)
            md_fs_info_mount(&out->info,mount->id,mount->source
                ? md_view_same(physical,&mount->native) : !strcmp(node->id,store->lifetime->scope));
        return 0;
    }
    case MD_FS_ACCESS: {
        if (q->flags&~(AT_SYMLINK_NOFOLLOW|MD_AT_EACCESS)) return -EINVAL;
        if ((q->mode&X_OK) && node->kind==S_IFREG
                && (md_mount_policy_flags(&mount->policy)&MD_MOUNT_NOEXEC)) return -EACCES;
        struct stat st;
        const struct stat *observed=NULL;
        if (physical->st_dev==node->device && physical->st_ino==node->inode) {
            st=*physical;
            mdi_stat_project(node,&st);
            observed=&st;
        }
        return mdi_access_probe(store,node,q,observed,(q->mode&W_OK) && md_view_readonly(mount));
    }
    default: return -EINVAL;
    }
}
static void mounts_execute(struct md_filesystem *,const struct md_fs_request *,
    struct md_fs_result *,const struct md_fs_output *,struct path_operation *);
static int path_ready(struct md_fs_continuation *base) {
    return md_view_walk_ready(((struct path_operation *)base)->walk);
}
static void path_destroy(struct md_fs_continuation *base) {
    struct path_operation *p=(void *)base;
    md_view_walk_destroy(p->walk);
    md_view_location_close(&p->first);
    md_view_lease_clear(&p->lease);
    md_fs_continuation_clear(base); free(p);
}
static void path_resume(struct md_fs_continuation *base,struct md_filesystem *fs,
        struct md_fs_result *out,const struct md_fs_output *output) {
    mounts_execute(fs,&base->request,out,output,(void *)base);
}
static int path_suspend(const struct md_fs_request *q,const struct md_fs_output *output,
        struct path_operation *resume,struct md_view_walk_pending *walk,
        struct md_view_location *a,unsigned operand,unsigned create_raced) {
    int error=0;
    struct path_operation *p=resume;
    if (!p) {
        p=calloc(1,sizeof(*p));
        if (!p) error=-ENOMEM;
        else {
            p->first=(struct md_view_location){.fd=-1,.parent=-1};
            error=md_fs_continuation_capture(&p->base,q);
            if (error) { free(p); p=NULL; }
            else {
                p->base.ready=path_ready; p->base.resume=path_resume; p->base.destroy=path_destroy;
            }
        }
    }
    /* The walker owns the pending operand. Only a completed first path
     * needs a separate lease while looking up the second name. */
    if (!error && operand) error=md_view_lease_set(&p->lease,a->view,a->mount);
    if (error) {
        if (p && !resume) path_destroy(&p->base);
        md_view_walk_destroy(walk); return error;
    }
    p->first=*a; p->walk=walk; p->operand=operand; p->create_raced=create_raced;
    p->base.task_input=md_view_walk_task_input(walk);
    *a=(struct md_view_location){.fd=-1,.parent=-1};
    *output->continuation=&p->base;
    return MD_OPERATION_PENDING;
}
static void mounts_execute(struct md_filesystem *fs, const struct md_fs_request *q,
        struct md_fs_result *out, const struct md_fs_output *output,struct path_operation *resume) {
    *out = (struct md_fs_result){.fd=-1};
    unsigned create_raced=resume && resume->create_raced;
    if (resume) goto paths;
    int fd_link=q->operation==MD_FS_LINK && q->path[0] && !*q->path[0];
    if (fd_link) {
        const struct md_fs_anchor *o=q->origin[0];
        int err=q->flags&~(AT_EMPTY_PATH|AT_SYMLINK_FOLLOW) ? -EINVAL : 0;
        if (!err && q->mode!=MD_FS_LINK_PROC_FD && (!(q->flags&AT_EMPTY_PATH)
                || !fs->store->identity || !md_identity_capable(fs->store->identity,CAP_DAC_READ_SEARCH)))
            err=-ENOENT;
        if (!err && (!o || o->tmpfile_lease<0)) err=-EOPNOTSUPP;
        if (!err) err=md_view_anchor_check(fs,q->directory[0],o);
        if (err) { out->error=err; return; }
    }
    if (q->operation==MD_FS_PATH && q->mode==MD_FS_PATH_DISPLAY && q->origin[0]
            && q->origin[0]->view) {
        int fd=q->origin[0]->fd>=0 ? q->origin[0]->fd : q->directory[0];
        out->error=md_view_anchor_check(fs,q->directory[0],q->origin[0]);
        if (!out->error && (!output || !output->data)) out->error=-EINVAL;
        if (!out->error) {
            if (q->origin[0]->view==fs->mounts) {
                out->error=anchor_path(fs,q->origin[0],fd,output->data,output->capacity);
                if (out->error!=-ENOENT) {
                    if (!out->error) out->size=strlen(output->data)+1;
                    return;
                }
            }
            /* proc magic-link text is descriptive, not a path lookup grant.
             * Retained objects outside the new root still have a guest name. */
            struct md_filesystem owner=*fs;
            owner.mounts=q->origin[0]->view; owner.native_root=NULL;
            struct md_view_object detached={0};
            for (struct md_view_mount *m=q->origin[0]->mount;m;m=m->parent) {
                if (m->detached) {
                    detached=(struct md_view_object){.fd=md_mount_fd(m->source),.mount=m};
                    owner.native_root=&detached;
                    break;
                }
            }
            const char *root=fs->store->root_id;
            fs->store->root_id=NULL;
            out->error=anchor_path(&owner,q->origin[0],fd,output->data,output->capacity);
            fs->store->root_id=root;
            if (!out->error) out->size=strlen(output->data)+1;
        }
        return;
    }
    /* A same-view inode origin does not introduce a mount crossing. Let the
     * inode engine perform its one authoritative walk after origin validation. */
    if (!fd_link && local_inode_view(fs,q)) {
        struct mdi_mount_boundary guard={.context=fs->mounts,.contains=base_mount_contains,
            .filter=md_view_mount_children(fs->mounts,fs->mounts ? &fs->mounts->base : NULL)};
        struct mdi_mount_boundary *previous=fs->store->mount_boundary;
        fs->store->mount_boundary=guard.filter ? &guard : NULL;
        int check=local_inode_execute(fs,q,out,output);
        fs->store->mount_boundary=previous;
        if (check) { out->error=check; return; }
        /* The inode transaction rejected the crossing before any mutation.
         * Readonly admission can precede its walk; a child mount may still be
         * writable. Resolve that rejection before applying the base policy. */
        if (!guard.crossed && (out->error!=-EXDEV
                && !(out->error==MD_FS_HOST_PATH && md_mount_namespace_managed_paths(fs->mounts))
                && !(out->error==-EROFS && guard.filter))) return;
        *out=(struct md_fs_result){.fd=-1};
    } else if (q->operation==MD_FS_WATCH_PATH) {
        /* The local path already did this before discovering a crossing. */
        int error=md_inode_watch_pump(fs->store);
        if (error) { out->error=error; return; }
    }
    int pause_error=md_inode_operation_window_pause(fs->store);
    if (pause_error) { out->error=pause_error; return; }
    if (q->operation==MD_FS_XATTR) {
        md_fs_xattr_path(fs,q,out,output);
        return;
    }
    if (fd_link) goto paths;
    if (q->operation == MD_FS_OPEN_OBJECT) {
        struct md_view_object *p=md_view_object(fs,q->path[0]);
        if (p) {
            if (md_fuse_view_matches(p->mount->provider)) { out->error=-EOPNOTSUPP; return; }
            if (writable(q->flags)) { out->error = -EACCES; return; }
            if (md_view_inode(p->mount)) {
                struct md_fs_request local={.operation=MD_FS_REOPEN,.directory={p->fd,-1},.flags=q->flags};
                inode(fs,fs->mounts,p->mount,&local,out,output); return;
            }
            struct stat st;
            if (fstat(p->fd, &st)) { out->error = -errno; return; }
            if (!S_ISREG(st.st_mode)) { out->error = -EINVAL; return; }
            int policy=md_fs_landlock_native(fs,q,p->mount,p->fd,st.st_mode);
            if (policy) { out->error=policy; return; }
            int fd=reopen_admitted(fs,fs->mounts,p->fd,p->mount,&st,(int)q->flags,q,out,output);
            if (fd < 0) out->error = fd; else out->fd = fd;
            md_view_capture_open(fs,fs->mounts,p->mount,out,output,q->flags);
            return;
        }
    }
    if (!has_path(q->operation) || !q->path[0] || !*q->path[0]) {
        if (q->origin[0]) {
            int error=md_view_anchor_check(fs,q->directory[0],q->origin[0]);
            if (error) { out->error=error; return; }
            if (q->operation==MD_FS_PATH && q->origin[0]->view!=fs->mounts) {
                out->error=-ENOENT; return;
            }
        }
        switch (q->operation) {
        case MD_FS_WATCH_CONTAINS: case MD_FS_WATCH_BYTES: case MD_FS_WATCH_READ: case MD_FS_WATCH_REMOVE:
            /* Watch instances belong to the launch store. The FD being
             * queried can come from any mount, even one without an inode store. */
            inode(fs,fs->mounts,NULL,q,out,output); return;
        case MD_FS_FSTAT: case MD_FS_STATFS: case MD_FS_SYNC: case MD_FS_IOCTL: case MD_FS_PATH: case MD_FS_REOPEN: case MD_FS_GETDENTS: case MD_FS_READLINK:
        case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_ACCESS: case MD_FS_UTIMENS:
        case MD_FS_GETCAP: case MD_FS_SETCAP: case MD_FS_REMOVECAP:
        case MD_FS_GETACL: case MD_FS_SETACL: case MD_FS_REMOVEACL: case MD_FS_XATTR_OBJECT:
        case MD_FS_SEEKDIR: case MD_FS_OBJECT_ID: case MD_FS_SOCKET_ADDRESS:
            if (descriptor(fs, q, out, output)) return;
        }
        if (q->operation==MD_FS_PATH && fs->native_root && !q->origin[0]) {
            char inode[33];
            int known=md_inode_object_id(fs->store,q->directory[0],inode);
            /* An unannotated inode cannot choose a bind alias. A native
             * provider FD remains task-owned across pivot_root, however. */
            out->error=known ? known : -ENOENT;
            if (known==-EXDEV) out->host_fd=md_fs_descriptor_fallback(q);
            return;
        }
        const struct md_fs_anchor *origin=q->origin[0];
        if (origin && origin->mount && q->operation==MD_FS_PATH) {
            *out=(struct md_fs_result){.fd=-1};
            out->error=!output || !output->data ? -EINVAL
                : md_view_path(fs,q->directory[0],origin->mount,output->data,output->capacity);
            if (!out->error) out->size=strlen(output->data)+1;
            return;
        }
        /* Leave EXDEV to the caller: fdinfo already captures native identity
         * on its retained FD, while ordinary stat uses the native adapter. */
        inode(fs,origin ? origin->view : fs->mounts,origin ? origin->mount : NULL,q,out,output);
        return;
    }
paths:;
    struct md_view_location a = {.parent=-1,.fd=-1}, b = {.parent=-1,.fd=-1};
    struct observation observation={fs,q,out,output};
    int inspect=q->operation==MD_FS_STAT || q->operation==MD_FS_READLINK || q->operation==MD_FS_ACCESS
        || q->operation==MD_FS_WATCH_PATH;
    int exclusive=requires_absence(q);
    /* These native commands consume a dentry. A followed attribute mutation
     * or object-specific policy continues to require the selected child FD. */
    int nofollow_attr=q->flags==AT_SYMLINK_NOFOLLOW && (q->operation==MD_FS_UTIMENS || q->operation==MD_FS_CHOWN);
    int native_data=q->operation==MD_FS_OPEN && !fs->store->landlock && output
        && md_view_data_slot(fs->store,output,q->flags);
    int dentry=!fs->store->landlock && (native_data || q->operation==MD_FS_UNLINK || q->operation==MD_FS_RENAME
        || q->operation==MD_FS_WATCH_PATH || nofollow_attr);
    int inode_dentry=q->operation==MD_FS_OPEN;
    struct md_view_observer observer={.context=&observation,.complete=inspect ? observe_inode : NULL,
        .inode_dentry=inode_dentry,.native_data=native_data,
        .native=q->operation==MD_FS_STAT || exclusive ? observe_native : NULL,.native_dentry=dentry};
    struct md_view_observer *observer_ptr=inspect || exclusive || dentry || inode_dentry ? &observer : NULL;
    struct md_view_walk_pending *pending=NULL;
    unsigned operand=0;
    if (resume) {
        a=resume->first; pending=resume->walk; operand=resume->operand;
        resume->first=(struct md_view_location){.fd=-1,.parent=-1}; resume->walk=NULL;
    }
    int pair = q->operation == MD_FS_LINK || q->operation == MD_FS_RENAME;
    /* A proc alias is task-owned for metadata and mutation as well as opens.
     * Never resolve self/fd against the filesystem worker's descriptor table. */
    uint64_t resolve=q->resolve|MD_VIEW_TASK_PATH;
    int r=0;
    if (!operand && q->operation==MD_FS_LINK && q->path[0] && !*q->path[0]) {
        const struct md_fs_anchor *o=q->origin[0];
        a.view=o->view; a.mount=o->mount;
        a.fd=fcntl(o->fd,F_DUPFD_CLOEXEC,3);
        if (a.fd<0) r=-errno;
    } else if (!operand) {
        r=pending ? md_view_walk_resume(fs,pending,&a,observer_ptr)
            : md_view_walk_async(fs,q->directory[0],q->origin[0],q->path[0],
                follow(q),missing(q),resolve,&a,observer_ptr,output && output->continuation ? &pending : NULL);
        if (r==MD_OPERATION_PENDING) goto suspended;
        md_view_walk_destroy(pending); pending=NULL;
        if (observer.completed) {
            if (r) out->error=r;
            md_view_location_close(&a); md_view_location_close(&b);
            return;
        }
    }
    struct md_fs_request open;
    if (!r && q->operation==MD_FS_WATCH_PATH) {
        if (a.fd<0 && a.metadata_captured) {
            int wd=md_inode_watch_add_native(fs->store,q->directory[1],a.parent,a.name,q->flags);
            if (wd<0) out->error=wd; else out->position=wd;
            md_view_location_close(&a);
            return;
        }
        /* Provider and mount-root watches need the selected object's
         * descriptor and origin, including across provider suspension. */
        open=*q;
        open.operation=MD_FS_OPEN;
        open.flags=O_PATH|O_CLOEXEC|(q->flags&IN_DONT_FOLLOW ? O_NOFOLLOW : 0);
        open.directory[1]=-1; open.origin[1]=NULL;
        q=&open;
    }
    /* Only providers that can return a pin without opening the endpoint
     * may handle plans. They must decline before any data-open effect. */
    if (!r && output && output->native_open_plan && !md_view_inode(a.mount)
            && a.mount->backing!=MD_MOUNT_NATIVE && !a.mount->devpts) r=MD_OPEN_PLAN_DECLINED;
    if (!r && pair) {
        operand=1;
        struct md_view_observer *destination=dentry ? &observer : NULL;
        r=pending ? md_view_walk_resume(fs,pending,&b,destination)
            : md_view_walk_async(fs,q->directory[1],q->origin[1],q->path[1],-1,1,MD_VIEW_TASK_PATH,
                &b,destination,output && output->continuation ? &pending : NULL);
        if (r==MD_OPERATION_PENDING) goto suspended;
        md_view_walk_destroy(pending); pending=NULL;
        if (r==MD_FS_HOST_PATH && fs->store->boundary) fs->store->boundary->operand=1;
    }
    if (!r && pair && (a.view != b.view || a.mount != b.mount)) r = -EXDEV;
    if (!r && exclusive && location_exists(&a)) r=-EEXIST;
    if (!r && q->operation==MD_FS_CHMOD && a.metadata_captured && S_ISLNK(a.captured_metadata.st_mode))
        r=chmod_link(a.mount);
    if (!r && mutates(q,&a) && a.mount && md_view_readonly(a.mount)) {
        r=-EROFS;
        if (q->operation==MD_FS_OPEN && a.fd>=0) {
            struct md_fs_request stat={.operation=MD_FS_FSTAT,.directory={a.fd,-1}};
            struct md_fs_result result={.fd=-1};
            if (md_view_inode(a.mount)) inode(fs,a.view,a.mount,&stat,&result,NULL);
            else if (!md_fs_mount_file_operation(fs,a.view,a.mount,a.fd,&stat,&result,NULL)
                    && !md_fs_provider_operation(fs,a.view,a.mount,a.fd,
                        a.metadata_captured ? &a.captured_metadata : NULL,&stat,&result,NULL))
                result_stat(&result,a.fd,a.mount);
            if (result.error) r=result.error;
            else if (md_file_special(result.info.mode)) r=0;
        }
    }
    if (!r && (q->operation == MD_FS_UNLINK || q->operation == MD_FS_RENAME)
            && (mounted_root(&a) || (pair && mounted_root(&b)))) r = -EBUSY;
    /* Access probes inspect permissions, not the provider's ability to create
     * arbitrary nodes. Data opens and typed sysfs mutations belong to their owner.
     * Generic private-tree mutations must be rejected before native dispatch. */
    if (!r && mutates(q,&a) && q->operation!=MD_FS_ACCESS && q->operation!=MD_FS_OPEN && q->operation!=MD_FS_REOPEN
            && a.mount && a.mount->provider && !a.mount->sysfs) {
        int readonly=md_provider_tree_readonly(a.mount->provider,a.fd>=0 ? a.fd : a.parent);
        if (readonly) r=readonly<0 ? readonly : -EROFS;
        if (!r && pair && b.mount && b.mount->provider) {
            readonly=md_provider_tree_readonly(b.mount->provider,b.fd>=0 ? b.fd : b.parent);
            if (readonly) r=readonly<0 ? readonly : -EROFS;
        }
    }
    if (!r && q->operation==MD_FS_ACCESS)
        r=execute_access(a.mount,a.fd,q->mode,a.metadata_captured ? a.captured_metadata.st_mode : 0);
    if (!r && q->operation==MD_FS_REALPATH) {
        out->error=!output || !output->data ? -EINVAL
            : a.view!=fs->mounts ? -ENOENT : md_view_path(fs,a.fd,a.mount,output->data,output->capacity);
        if (!out->error) out->size=strlen(output->data)+1;
    } else if (!r && a.mount && a.mount->provider && md_fs_fuse_operation(fs,q,&a,pair ? &b : NULL,out,output)) {
        /* The provider retains the exact resolved objects before suspension. */
    } else if (!r && !md_view_inode(a.mount)) {
        if (native(fs,q,&a,&b,out,output)) {
            md_view_location_close(&a);
            if (create_raced) { out->error=-EAGAIN; return; }
            create_raced=1;
            goto paths;
        }
    } else if (!r && ((q->operation==MD_FS_OPEN_IMAGE && !md_view_base(a.view,a.mount))
            || (a.fd>=0 && (selected_directory_open(q,&a)
                || (!strcmp(a.name,".") && selected_operation(q->operation)))))) {
        inode_selected(fs,q,&a,out,output);
    } else if (!r) {
        struct md_fs_request local = *q;
        local.directory[0] = a.parent; local.path[0] = a.name; local.resolve = 0;
        if (pair) { local.directory[1] = b.parent; local.path[1] = b.name; }
        inode(fs,a.view,a.mount,&local,out,output);
    } else out->error = r;
    mount_metadata(a.mount,a.fd,a.metadata_captured ? &a.captured_metadata : NULL,q,out);
    md_view_location_close(&a); md_view_location_close(&b);
    return;
suspended:
    out->error=path_suspend(q,output,resume,pending,&a,operand,create_raced);
    md_view_location_close(&a); md_view_location_close(&b);
}
void md_fs_mounts_execute(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    mounts_execute(fs,q,out,output,NULL);
}
