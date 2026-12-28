#define _GNU_SOURCE
#include "fs_engine.h"
#include "fs_open_result.h"
#include "render_device.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Installed driver-specific profiles also required access to their native GPU.
 * Preserve that prerequisite only for those profiles, including after restore. */
static int render_profile(struct md_filesystem *fs,enum md_render_sync *sync) {
    struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
        .path={"/etc/shroot/render-node",NULL},.flags=O_RDONLY|O_CLOEXEC|O_NONBLOCK};
    struct md_fs_result out;
    md_fs_view_execute(fs,&q,&out,NULL);
    struct stat st;
    int fd=md_fs_take_regular(&out,&st);
    if (fd<0) return 0;
    char profile[32];
    ssize_t length;
    do length=read(fd,profile,sizeof(profile)); while (length<0 && errno==EINTR);
    close(fd);
    if (length<=0 || length!=st.st_size || (size_t)length>=sizeof(profile) || memchr(profile,0,length))
        return 0;
    profile[length]=0;
    if (!strcmp(profile,"dma-buf-sync-file-v1\n")) *sync=MD_RENDER_SYNC_FILE;
    else if (!strcmp(profile,"dma-buf-completion-v1\n")) *sync=MD_RENDER_COMPLETION;
    else {
        if (!strcmp(profile,"turnip\n")) *sync=MD_RENDER_SYNC_FILE;
        else if (!strcmp(profile,"turnip-completion-v1\n")) *sync=MD_RENDER_COMPLETION;
        else return 0;
        int gpu=open("/dev/kgsl-3d0",O_RDWR|O_CLOEXEC);
        if (gpu<0) return -errno;
        close(gpu);
    }
    return 1;
}
int md_fs_render_prepare(struct md_filesystem *fs,const char *provider) {
    if (provider && !md_render_provider_valid(provider)) return -EINVAL;
    enum md_render_sync sync;
    int result=render_profile(fs,&sync);
    if (result>0) result=md_render_device_admit(&fs->render_device,sync,provider);
    if (result<0) fprintf(stderr,"Shroot: render-node unavailable: %s; retaining existing graphics path\n",strerror(-result));
    return 0;
}
