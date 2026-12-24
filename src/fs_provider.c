#define _GNU_SOURCE
#include "fs_mount_internal.h"
#include "startup_progress.h"
#include "fs_control.h"
#include "file_permissions.h"
#include "host_fs_view.h"
#include "sysfs_uevent.h"
#include "inode_internal.h"
#include "linux_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int md_fs_provider_mount(struct md_filesystem *fs,struct md_provider_tree *tree,const char *path,
        struct md_view_mount **out) {
    struct md_view_location location={.fd=-1,.parent=-1};
    int error=md_view_walk(fs,AT_FDCWD,NULL,path,1,0,MD_VIEW_MOUNT_TARGET,&location);
    struct md_mount_source source={.fd=md_provider_tree_root(tree),.backing=MD_MOUNT_PROVIDER,.provider=tree,
        .policy=MD_MOUNT_NOSUID|MD_MOUNT_NOEXEC};
    if (!error) {
        md_startup_enter(fs->startup,"provider attachment");
        error=md_view_attach_source(fs,&source,&location,out);
    }
    md_view_location_close(&location); return error;
}
int md_fs_provider_operation(struct md_filesystem *fs,struct md_mount_namespace *view,
        struct md_view_mount *mount,int fd,const struct stat *selected,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    if (!mount || !mount->provider) return 0;
    switch (q->operation) {
    case MD_FS_CREATE: case MD_FS_MKDIR: case MD_FS_MKNOD: case MD_FS_SYMLINK:
    case MD_FS_UNLINK: case MD_FS_LINK: case MD_FS_RENAME: case MD_FS_CHMOD:
    case MD_FS_CHOWN: case MD_FS_UTIMENS: case MD_FS_SETCAP: case MD_FS_REMOVECAP:
    case MD_FS_SETACL: case MD_FS_REMOVEACL: case MD_FS_SOCKET_BIND:
        out->error=-EROFS; return 1;
    default: break;
    }
    if (q->operation==MD_FS_STATFS) {
        md_fs_statfs_result(fd,md_view_policy_flags(mount),NULL,out,output);
        unsigned long type=0;
        if (!out->error) out->error=md_provider_tree_filesystem_at(mount->provider,fd,&type);
        if (!out->error && type) ((struct md_fs_statfs *)output->data)->type=type;
        return 1;
    }
    /* A descriptor request has no walk. Observe its carrier once, separately
     * from the metadata a typed node presents to the guest. */
    int query=q->operation==MD_FS_STAT || q->operation==MD_FS_FSTAT;
    struct stat carrier,st;
    if (query && !selected) {
        if (fstat(fd,&carrier)) { out->error=-errno; return 1; }
        selected=&carrier;
    }
    struct md_control_file file={0};
    int opening=q->operation==MD_FS_OPEN || q->operation==MD_FS_REOPEN;
    int managed=query ? md_host_fs_stat(mount->provider,fd,selected,&st) : 0;
    if (!managed) managed=md_provider_tree_control(mount->provider,fd,selected,&file);
    if (!managed) managed=md_sysfs_uevent(mount->provider,fs->device_events,fd,
        selected,&st,q->flags,opening ? &file : NULL);
    if (managed<0) { out->error=managed; return 1; }
    if (query) {
        if (!managed && q->operation==MD_FS_STAT && (q->flags&~AT_SYMLINK_NOFOLLOW)) out->error=-EINVAL;
        if (file.ops) out->error=file.ops->stat(file.context,&st);
        if (!out->error) {
            md_fs_stat_info(managed ? &st : selected,&out->info);
            md_fs_info_mount(&out->info,mount->id,md_view_same(selected,&mount->native));
        }
        md_control_file_release(file);
        return 1;
    }
    if (!managed) {
        int write_open=opening && !(q->flags&O_PATH) && (q->flags&(MD_O_ACCMODE|O_TRUNC));
        int write_xattr=q->operation==MD_FS_XATTR_OBJECT
            && (q->mode==MD_FS_XATTR_SET || q->mode==MD_FS_XATTR_REMOVE);
        if (write_open || write_xattr) {
            int readonly=md_provider_tree_readonly(mount->provider,fd);
            if (readonly) { out->error=readonly<0 ? readonly : -EROFS; return 1; }
        }
        return 0;
    }
    int result=0,handled=1;
    const struct md_identity *id=fs->store->identity;
    switch (q->operation) {
    case MD_FS_ACCESS: {
        if (file.ops) result=md_fs_control_access(file,mount,id,q);
        else if (q->flags&~(AT_SYMLINK_NOFOLLOW|MD_AT_EACCESS)) result=-EINVAL;
        else result=md_view_access_attributes(mount,&st,id,q);
        break;
    }
    case MD_FS_OPEN: case MD_FS_REOPEN: {
        unsigned flags=q->flags;
        result=file.ops->stat(file.context,&st);
        if (result) break;
        int device=S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode);
        if (!(flags&O_PATH) && device
                && (md_mount_policy_flags(&mount->policy)&MD_MOUNT_NODEV)) { result=-EACCES; break; }
        if (!(flags&O_PATH) && (flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) { result=-EEXIST; break; }
        /* Lookup resolved the device; shell redirection neither creates nor truncates it. */
        if (device) flags&=~(O_CREAT|O_TRUNC);
        if (flags&O_DIRECTORY || ((flags&O_TRUNC) && !S_ISREG(st.st_mode))
                || (flags&MD_O_ACCMODE)==MD_O_ACCMODE) { result=-EINVAL; break; }
        if (!(flags&O_PATH) && (flags&(MD_O_ACCMODE|O_TRUNC)) && md_view_readonly(mount)
                && !device) { result=-EROFS; break; }
        int native=file.ops->open_native && !(flags&O_PATH);
        if (!native && (!output || !output->control)) { out->requires_control=1; result=-EOPNOTSUPP; break; }
        struct md_fs_anchor *origin=NULL;
        result=md_view_anchor_pin(fs,view,mount,fd,selected,&origin);
        if (result) break;
        if (native) {
            unsigned mode=(flags&MD_O_ACCMODE)==O_WRONLY ? W_OK
                : (flags&MD_O_ACCMODE)==O_RDWR ? R_OK|W_OK : R_OK;
            result=file.ops->access(file.context,id,mode);
            if (!result) {
                int opened=file.ops->open_native(file.context,(int)flags);
                result=md_fs_control_publish(opened,(struct md_control_file){0},origin,id,(int)flags,out,output);
            }
        } else {
            int copy=fcntl(fd,F_DUPFD_CLOEXEC,3);
            result=md_fs_control_publish(copy<0 ? -errno : copy,file,origin,id,(int)flags,out,output);
        }
        md_fs_anchor_release(origin); break;
    }
    case MD_FS_GETCAP: case MD_FS_GETACL: result=-ENODATA; break;
    case MD_FS_XATTR_OBJECT:
        result=q->mode==MD_FS_XATTR_LIST ? 0 : q->mode==MD_FS_XATTR_GET ? -ENODATA : -EROFS;
        break;
    case MD_FS_PATH: case MD_FS_OBJECT_ID: handled=0; break;
    default: result=-EOPNOTSUPP; break;
    }
    md_control_file_release(file);
    if (result) out->error=result;
    return handled;
}
