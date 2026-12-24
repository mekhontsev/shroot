#define _GNU_SOURCE
#include "device_files.h"
#include "fs_mount_internal.h"
#include "file_write.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int md_device_directory(int root,const char *path) {
    char copy[PATH_MAX];
    if (strlen(path)>=sizeof(copy)) return -ENAMETOOLONG;
    strcpy(copy,path);
    for (char *p=copy;;++p) if (*p=='/' || !*p) {
        char end=*p; *p=0;
        if (mkdirat(root,copy,0755) && errno!=EEXIST) return -errno;
        *p=end; if (!end) return 0;
    }
}
int md_device_text(int root,const char *path,const char *format,...) {
    char text[2048]; va_list args; va_start(args,format);
    int length=vsnprintf(text,sizeof(text),format,args); va_end(args);
    if (length<0 || (size_t)length>=sizeof(text)) return -EOVERFLOW;
    return md_device_bytes(root,path,text,(size_t)length);
}
int md_device_bytes(int root,const char *path,const void *data,size_t size) {
    int fd=openat(root,path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0644);
    if (fd<0) return -errno;
    return md_file_write_close(fd,data,size);
}
int md_device_link(int root,const char *target,const char *path) {
    return symlinkat(target,root,path) ? -errno : 0;
}

int md_fs_udev_prepare(struct md_filesystem *fs,struct md_provider_tree **out) {
    int parent=md_fs_private_mounts_parent(fs->store);
    if (parent<0) return parent;
    struct md_provider_tree *udev=md_provider_tree_new(parent,-1,NULL,0,NULL,NULL);
    int error=udev ? 0 : -errno;
    close(parent);
    if (error) return error;
    int root=md_provider_tree_root(udev);
    error=md_device_directory(root,"data");
    /* libudev subscribes to the launch's multicast group only when the
     * device manager is present. This is not a udevadm command socket. */
    if (!error) error=md_device_bytes(root,"control","",0);
    const char *dirs[]={"/run","/run/udev"};
    struct md_fs_context preparation={.filesystem=fs};
    for (unsigned i=0;i<2 && !error;++i) {
        struct md_fs_request q={.operation=MD_FS_MKDIR,.directory={AT_FDCWD,AT_FDCWD},.path={dirs[i],NULL},.mode=0755};
        struct md_fs_result result; md_fs_context_execute(&preparation,&q,&result,NULL);
        if (result.error && result.error!=-EEXIST) error=result.error;
    }
    if (!error) error=md_fs_provider_mount(fs,udev,"/run/udev",NULL);
    if (error) md_provider_tree_release(udev);
    else *out=udev;
    return error;
}
