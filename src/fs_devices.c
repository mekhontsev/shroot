#define _GNU_SOURCE
#include "device_tree.h"
#include "fuse_device.h"
#include "kmsg_device.h"
#include "network_tun.h"
#include "render_device.h"
#include "fs_mount_internal.h"
#include "inode_lifetime.h"
#include "inode_internal.h"
#include "startup_progress.h"
#include "file_open.h"
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

static int portable_nodes(struct md_filesystem *fs,struct md_provider_tree *dev,int parent,
        const struct md_startup_progress *progress,int *pins,struct md_inode_store **out) {
    md_startup_enter(progress,"device store");
    int error=md_inode_store_transient(parent,md_mount_namespace_owner(fs->mounts),out);
    if (error) return error;
    md_inode_store_lifetime(*out)->filesystem_kind=MD_FILESYSTEM_TMPFS;
    md_startup_enter(progress,"device nodes");
    error=md_inode_operation_window_begin(*out);
    if (error) return error;
    const char *path; uint64_t device;
    for (unsigned i=0;!error && md_open_device_node(i,&path,&device);++i) {
        pins[i]=md_inode_device_pin(*out,MD_INODE_ROOT,path+5,S_IFCHR|0666,device);
        if (pins[i]<0) error=pins[i];
        else md_startup_enter(progress,path);
    }
    int end=md_inode_operation_window_end(*out);
    if (!error) error=end;
    if (!error) md_startup_enter(progress,"device placeholders");
    for (unsigned i=0;!error && md_open_device_node(i,&path,&device);++i)
        error=md_provider_placeholder(md_provider_tree_root(dev),path+5,0600);
    return error;
}
static int attach_nodes(struct md_filesystem *fs,struct md_view_mount *dev,struct md_inode_store *store,
        const struct md_mount_source *shm,const struct md_mount_source *pts,unsigned nodes,const int *pins,const struct md_startup_progress *progress) {
    const char *path; uint64_t device;
    unsigned count=nodes+2;
    struct md_mount_source sources[count];
    struct md_view_location targets[count];
    struct md_mount_attachment items[count];
    for (unsigned i=0;i<count;++i) {
        sources[i]=(struct md_mount_source){.fd=-1,.backing=MD_MOUNT_INODE,
            .storage=md_inode_store_lifetime(store),.policy=MD_MOUNT_NOSUID|MD_MOUNT_NOEXEC};
        targets[i]=(struct md_view_location){.view=fs->mounts,.mount=dev,.fd=-1,.parent=-1};
        items[i]=(struct md_mount_attachment){&sources[i],&targets[i]};
    }
    sources[nodes]=*shm;
    sources[nodes+1]=*pts;
    for (unsigned i=0;i<nodes;++i) sources[i].fd=pins[i];
    int error=0;
    /* These dentries belong to the private upper just published as /dev.
     * No guest lookup or lower-provider fallback is involved in placing them. */
    if (!error) md_startup_enter(progress,"device targets");
    for (unsigned i=0;!error && i<count;++i) {
        const char *name=i==nodes+1 ? "pts" : "shm";
        if (md_open_device_node(i,&path,&device)) name=path+5;
        targets[i].fd=openat(md_mount_fd(dev->source),name,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (targets[i].fd<0) error=-errno;
    }
    if (!error) {
        md_startup_enter(progress,"device mount publication");
        error=md_view_attach_sources(fs,items,count,NULL);
    }
    for (unsigned i=0;i<count;++i) {
        md_view_location_close(&targets[i]);
    }
    return error;
}
int md_fs_devices_prepare(struct md_filesystem *fs,int hide_native_input,const struct md_identity *login,struct md_provider_tree **out) {
    const struct md_startup_progress *progress=fs->startup;
    *out=NULL;
    int parent=md_fs_private_mounts_parent(fs->store);
    if (parent<0) return parent;
    struct md_provider_tree *dev=md_device_tree_new(parent,hide_native_input);
    struct md_inode_store *nodes=NULL;
    int error=dev ? 0 : -errno;
    unsigned count=0; const char *path; uint64_t device;
    while (md_open_device_node(count,&path,&device)) ++count;
    int pins[count ? count : 1];
    for (unsigned i=0;i<count;++i) pins[i]=-1;
    if (!error) error=portable_nodes(fs,dev,parent,progress,pins,&nodes);
    struct md_mount_source pts={.fd=-1,.backing=MD_MOUNT_DEVPTS,.policy=MD_MOUNT_NOSUID|MD_MOUNT_NOEXEC};
    if (!error) {
        const struct md_identity root={0};
        pts.devpts=md_devpts_new(parent,"mode=0600,ptmxmode=0666",&root);
        if (!pts.devpts) error=-errno;
        else if ((pts.fd=openat(md_devpts_root(pts.devpts),".",O_PATH|O_DIRECTORY|O_CLOEXEC))<0) error=-errno;
        for (int fd=0;login && !error && fd<3;++fd)
            error=md_devpts_inherit_terminal(pts.devpts,fd,login->uid.fs,login->gid.fs);
    }
    close(parent);
    struct md_control_file fuse={0};
    if (!error) md_startup_enter(progress,"device controls");
    if (!error) error=md_fuse_device_node(&fuse);
    if (!error) error=md_device_tree_publish(dev,"fuse",fuse);
    md_control_file_release(fuse);
    struct md_control_file tun={0};
    if (!error) error=md_tun_device_node(&tun);
    if (!error) error=md_device_tree_publish(dev,"net/tun",tun);
    md_control_file_release(tun);
    struct md_control_file kmsg={0};
    if (!error) error=md_kmsg_device_node(&kmsg);
    if (!error) error=md_device_tree_publish(dev,"kmsg",kmsg);
    md_control_file_release(kmsg);
    if (!error && fs->render_device.ops) {
        char path[32]; snprintf(path,sizeof(path),"dri/renderD%u",md_render_device_minor(fs->render_device));
        if (mkdirat(md_provider_tree_root(dev),"dri",0755)) error=-errno;
        if (!error) error=md_device_tree_publish(dev,path,fs->render_device);
    }
    /* /dev/shm keeps its inode namespace, independently of device discovery. */
    struct md_view_location shm={.fd=-1,.parent=-1};
    if (!error) md_startup_enter(progress,"device mounts");
    if (!error) error=md_view_walk(fs,-1,NULL,"/dev/shm",1,0,0,&shm);
    if (!error && !md_view_inode(shm.mount)) error=-EOPNOTSUPP;
    struct md_mount_source source={.fd=shm.fd,.backing=MD_MOUNT_INODE,
        .storage=shm.mount && shm.mount->storage ? shm.mount->storage : md_inode_store_lifetime(fs->store)};
    struct md_view_mount *mounted=NULL;
    if (!error) {
        md_startup_enter(progress,"device provider mount");
        error=md_fs_provider_mount(fs,dev,"/dev",&mounted);
    }
    if (!error) md_startup_enter(progress,"device attachments");
    if (!error) error=attach_nodes(fs,mounted,nodes,&source,&pts,count,pins,progress);
    md_mount_source_close(&pts);
    for (unsigned i=0;i<count;++i) if (pins[i]>=0) close(pins[i]);
    if (!error) md_startup_enter(progress,"device store release");
    md_view_location_close(&shm);
    md_inode_store_close(nodes);
    if (error) md_provider_tree_release(dev); else *out=dev;
    return error;
}
