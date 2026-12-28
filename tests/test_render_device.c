#define _GNU_SOURCE
#include "render_device.h"
#include "fs_engine.h"
#include "control_ioctl.h"
#include "fs_wire.h"
#include "received_fds.h"
#include "../include/shroot_render.h"
#include "private_tree.h"
#include "test_close_fault.h"
#include "test_fd_count.h"
#include <assert.h>
#include "../src/drm_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <unistd.h>

static int failure, calls, descriptors[32], count, bridge_error, node_error, all_nodes;
static int gpu_error, gpu_opens;
static int probe_fd=-1, probe_stats, stat_error;
int __real_fstat(int,struct stat *);
int __wrap_fstat(int fd,struct stat *st) {
    if (fd==probe_fd) {
        ++probe_stats;
        if (stat_error) { errno=stat_error; return -1; }
    }
    return __real_fstat(fd,st);
}
static const char *profile;
void md_fs_view_execute(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    (void)fs;
    assert(!output && q->operation==MD_FS_OPEN && !strcmp(q->path[0],"/etc/shroot/render-node"));
    *out=(struct md_fs_result){.fd=-1};
    if (!profile) { out->error=-ENOENT; return; }
    out->fd=memfd_create("render-node",MFD_CLOEXEC);
    assert(out->fd>=0 && write(out->fd,profile,strlen(profile))==(ssize_t)strlen(profile));
    assert(lseek(out->fd,0,SEEK_SET)==0);
}
int __real_stat(const char *,struct stat *);
int __wrap_stat(const char *path,struct stat *st) {
    if (strncmp(path,"/dev/dri/renderD",15)) return __real_stat(path,st);
    if (node_error && (all_nodes || !strcmp(path,"/dev/dri/renderD128"))) {
        errno=node_error; return -1;
    }
    errno=ENOENT; return -1;
}
static int tracked(int fd) { assert(fd>=0 && count<32); descriptors[count++]=fd; return fd; }
int __wrap_open(const char *path,int flags,...) {
    (void)flags;
    assert(!strcmp(path,"/dev/kgsl-3d0") || !strcmp(path,"/dev/dma_heap/system"));
    if (!strcmp(path,"/dev/kgsl-3d0")) {
        ++gpu_opens;
        if (gpu_error) { errno=gpu_error; return -1; }
    }
    if (++calls==failure) { errno=EACCES; return -1; }
    return tracked(memfd_create("render-probe-test",MFD_CLOEXEC));
}
int __wrap_ioctl(int fd,unsigned long command,...) {
    assert(fd>=0);
    va_list ap; va_start(ap,command); void *argument=va_arg(ap,void *); va_end(ap);
    if (++calls==failure) { errno=ENOTTY; return -1; }
    if (command==DMA_BUF_IOCTL_EXPORT_SYNC_FILE && bridge_error) { errno=bridge_error; return -1; }
    if (command==DMA_BUF_IOCTL_SYNC) {
        assert(((struct dma_buf_sync *)argument)->flags==UINT64_MAX);
        errno=EINVAL; return -1;
    }
    if (command==DMA_HEAP_IOCTL_ALLOC) {
        struct dma_heap_allocation_data *a=argument;
        assert(a->len==4096 && a->fd_flags==(O_RDWR|O_CLOEXEC));
        probe_fd=tracked(memfd_create("buffer",MFD_CLOEXEC));
        a->fd=(unsigned)probe_fd;
    } else if (command==DMA_BUF_IOCTL_EXPORT_SYNC_FILE) {
        struct dma_buf_export_sync_file *a=argument;
        assert(a->flags==DMA_BUF_SYNC_RW);
        a->fd=tracked(eventfd(1,EFD_CLOEXEC));
    } else {
        assert(command==DMA_BUF_IOCTL_IMPORT_SYNC_FILE);
        struct dma_buf_import_sync_file *a=argument;
        assert(a->flags==DMA_BUF_SYNC_WRITE && fcntl(a->fd,F_GETFD)>=0);
    }
    return 0;
}
static void closed(void) {
    for (int i=0;i<count;++i) assert(fcntl(descriptors[i],F_GETFD)==-1 && errno==EBADF);
    count=0; calls=0; probe_fd=-1; probe_stats=0;
}
static void check_profile(const char *name,int expected,int legacy) {
    struct md_filesystem fs={0};
    profile=name; gpu_opens=0;
    assert(!md_fs_render_prepare(&fs,NULL));
    assert(!probe_stats);
    assert(md_render_device_is_node(fs.render_device)==expected);
    assert(gpu_opens==legacy);
    if (!expected && !legacy && !bridge_error) assert(!calls);
    md_control_file_release(fs.render_device);
    closed();
}
static void profiles(void) {
    check_profile(NULL,0,0);
    check_profile("unknown\n",0,0);
    check_profile("dma-buf-completion-v1\nextra",0,0);
    check_profile("turnip\n",1,1);
    check_profile("turnip-completion-v1\n",1,1);
    gpu_error=EACCES;
    check_profile("turnip\n",0,1);
    check_profile("turnip-completion-v1\n",0,1);
    check_profile("dma-buf-sync-file-v1\n",1,0);
    check_profile("dma-buf-completion-v1\n",1,0);
    gpu_error=0;
    bridge_error=ENOTTY;
    check_profile("turnip\n",0,1);
    check_profile("turnip-completion-v1\n",1,1);
    check_profile("dma-buf-sync-file-v1\n",0,0);
    check_profile("dma-buf-completion-v1\n",1,0);
    bridge_error=EACCES;
    check_profile("dma-buf-completion-v1\n",0,0);
    bridge_error=0;

    struct md_filesystem fs={0};
    char invalid[sizeof(((struct sockaddr_un *)0)->sun_path)+1];
    memset(invalid,'x',sizeof(invalid)-1); invalid[sizeof(invalid)-1]=0;
    profile=NULL;
    assert(md_fs_render_prepare(&fs,"")==-EINVAL);
    assert(md_fs_render_prepare(&fs,invalid)==-EINVAL);
    assert(!md_fs_render_prepare(&fs,"queue") && !fs.render_device.ops && !calls);
    profile="dma-buf-sync-file-v1\n";
    bridge_error=EPERM;
    assert(!md_fs_render_prepare(&fs,"queue") && !fs.render_device.ops && !probe_stats);
    closed(); bridge_error=0;
    stat_error=EACCES;
    assert(!md_fs_render_prepare(&fs,"queue") && probe_stats==1);
    assert(md_render_device_is_node(fs.render_device) && !md_render_device_has_queue(fs.render_device));
    struct md_control_ioctl spec;
    assert(fs.render_device.ops->ioctl_spec(fs.render_device.context,SHROOT_RENDER_ALLOC,&spec)==-ENOTTY);
    md_control_file_release(fs.render_device);
    closed(); stat_error=0;
}
enum file_fault { NONE, SHORT, INTERRUPT, NO_PROGRESS, CLOSE_ERROR, BOTH_ERRORS };
static enum file_fault fault;
ssize_t __real_write(int,const void *,size_t);
ssize_t __wrap_write(int fd,const void *data,size_t size) {
    enum file_fault current=fault;
    fault=NONE;
    if (current==SHORT) return __real_write(fd,data,1);
    if (current==INTERRUPT) { errno=EINTR; return -1; }
    if (current==NO_PROGRESS) return 0;
    if (current==CLOSE_ERROR || current==BOTH_ERRORS) md_test_close_fd=fd;
    if (current==BOTH_ERRORS) { errno=ENOSPC; return -1; }
    return __real_write(fd,data,size);
}
static void attribute(int dir,const char *name,const char *expected) {
    char data[256];
    int fd=openat(dir,name,O_RDONLY|O_CLOEXEC);
    assert(fd>=0 && read(fd,data,sizeof(data))==(ssize_t)strlen(expected));
    assert(!memcmp(data,expected,strlen(expected)) && !close(fd));
}
static void discovery(int root,unsigned number,int queued) {
    const char *slot="bus/pci/devices/0000:00:02.0";
    int pci=openat(root,slot,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    if (!queued) {
        assert(pci==-1 && errno==ENOENT);
        assert(faccessat(root,"bus/pci",F_OK,0)==-1 && errno==ENOENT);
        char path[80];
        snprintf(path,sizeof(path),"dev/char/226:%u/device/uevent",number);
        attribute(root,path,"MODALIAS=platform:shroot-gpu\n");
        return;
    }
    assert(pci>=0 && faccessat(root,"bus/platform",F_OK,0)==-1 && errno==ENOENT);
    attribute(pci,"class","0x038000\n");
    attribute(pci,"vendor","0x5348\n");
    attribute(pci,"device","0x5254\n");
    attribute(pci,"revision","0x01\n");
    attribute(pci,"subsystem_vendor","0x5348\n");
    attribute(pci,"subsystem_device","0x5254\n");
    struct stat device,node,actual;
    assert(!fstat(pci,&device));
    assert(!fstatat(root,"bus/pci",&actual,0));
    struct stat subsystem;
    assert(!fstatat(pci,"subsystem",&subsystem,0) && subsystem.st_ino==actual.st_ino);
    char path[128],text[64];
    snprintf(path,sizeof(path),"drm/renderD%u",number);
    assert(!fstatat(pci,path,&node,0));
    snprintf(path,sizeof(path),"class/drm/renderD%u",number);
    assert(!fstatat(root,path,&actual,0) && actual.st_ino==node.st_ino);
    snprintf(path,sizeof(path),"dev/char/226:%u",number);
    int drm=openat(root,path,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    assert(drm>=0 && !fstat(drm,&actual) && actual.st_ino==node.st_ino);
    snprintf(text,sizeof(text),"226:%u\n",number);
    attribute(drm,"dev",text);
    assert(!fstatat(drm,"device",&actual,0) && actual.st_ino==device.st_ino);
    assert(!fstatat(pci,"driver/0000:00:02.0",&actual,0) && actual.st_ino==device.st_ino);
    assert(!fstatat(root,"bus/pci/drivers/shroot/0000:00:02.0",&actual,0) && actual.st_ino==device.st_ino);
    assert(!close(drm) && !close(pci));
}
static void sysfs(struct md_control_file file,enum file_fault inject,int expected) {
    char name[]="render-sysfs-XXXXXX";
    assert(mkdtemp(name));
    int root=openat(AT_FDCWD,name,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    assert(root>=0);
    const char *dirs[]={"bus","class","devices","dev","dev/char"};
    for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);++i) assert(!mkdirat(root,dirs[i],0700));
    fault=inject;
    int error=md_render_device_sysfs(file,root);
    assert(md_test_close_fd<0 && !fault);
    if (!error) discovery(root,md_render_device_minor(file),md_render_device_has_queue(file));
    assert(!close(root) && !md_private_tree_discard(AT_FDCWD,name));
    if (error!=expected) fprintf(stderr,"sysfs fault %d: got %d expected %d\n",inject,error,expected);
    assert(error==expected);
}
static int receipt(int peer,struct shroot_render_request request,int original) {
    struct shroot_render_request observed;
    int received=-1;
    unsigned count=0;
    assert(md_fs_receive_fds(peer,&observed,sizeof(observed),&received,1,&count)==sizeof(observed));
    assert(!memcmp(&request,&observed,sizeof(request)));
    assert(count==(unsigned)(original>=0));
    if (count) {
        struct stat a,b;
        assert(original!=received && !fstat(original,&a) && !fstat(received,&b));
        assert(a.st_dev==b.st_dev && a.st_ino==b.st_ino);
    }
    return received;
}
static void queues(void) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    int n=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"render-test-%d",getpid());
    int listener=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    assert(listener>=0 && !bind(listener,(void *)&address,offsetof(struct sockaddr_un,sun_path)+1+n));
    struct md_filesystem fs={0};
    profile="dma-buf-completion-v1\n";
    assert(!md_fs_render_prepare(&fs,address.sun_path+1) && probe_stats==1);
    struct md_control_file file=fs.render_device;
    const struct md_control_file_ops *ops=file.ops;
    struct md_control_ioctl spec;
    assert(md_render_device_has_queue(file));
    sysfs(file,NONE,0);
    sysfs(file,CLOSE_ERROR,-EIO);
    struct md_control_file one={0},two={0};
    struct shroot_render_request request={SHROOT_RENDER_COMMANDS,0,4096,0};
    assert(!ops->ioctl_spec(file.context,SHROOT_RENDER_ALLOC,&spec));
    assert(md_control_ioctl_size(&spec)==sizeof(request) && (spec.direction&MD_CONTROL_RETURN_FD));
    spec.direction|=MD_CONTROL_OUT;
    assert(md_control_ioctl_size(&spec)==-EPROTO);
    assert(ops->ioctl_open(file.context,NULL,SHROOT_RENDER_ALLOC,&request,sizeof(request),&one)<0 && !one.ops);
    assert(!listen(listener,2));
    assert(!ops->ioctl_open(file.context,NULL,SHROOT_RENDER_ALLOC,&request,sizeof(request),&one));
    assert(!ops->ioctl_open(file.context,NULL,SHROOT_RENDER_ALLOC,&request,sizeof(request),&two));
    assert(one.ops && one.ops==two.ops && one.context!=two.context);
    int peer=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    int other=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    assert(peer>=0 && other>=0);
    int fd=one.ops->descriptor(one.context,O_RDWR);
    assert(fd>=0 && (fcntl(fd,F_GETFD)&FD_CLOEXEC));
    int received=receipt(peer,request,fd);
    assert(ftruncate(received,0)==-1 && errno==EPERM);
    assert(!close(received));
    int second=two.ops->descriptor(two.context,O_RDWR);
    assert(second>=0 && !close(receipt(other,request,second)) && !close(second));
    assert(ops->ioctl_spec(file.context,SHROOT_RENDER_SUBMIT_QUEUE,&spec)==-ENOTTY);
    assert(one.ops->ioctl_spec(one.context,SHROOT_RENDER_ALLOC,&spec)==-ENOTTY);
    assert(!one.ops->ioctl_spec(one.context,SHROOT_RENDER_ATTACH,&spec));
    assert(spec.direction==(MD_CONTROL_IN|MD_CONTROL_FD));
    struct shroot_render_attachment input={.fd=123,.bytes=4096};
    struct md_received_fds *captured=calloc(1,sizeof(*captured)+sizeof(int));
    assert(captured);
    captured->count=1; captured->fds[0]=fd;
    struct md_control_actor actor={.descriptor_number=input.fd,.descriptor=captured};
    assert(one.ops->ioctl(one.context,&actor,SHROOT_RENDER_ATTACH,0,&input,sizeof(input))==-EINVAL);
    free(captured);
    assert(!close(fd));
    md_control_file_release(file);
    struct md_control_file alias=md_control_file_retain(one);
    md_control_file_release(one);
    assert(!alias.ops->ioctl(alias.context,NULL,SHROOT_RENDER_SUBMIT_QUEUE,0,NULL,0));
    receipt(peer,(struct shroot_render_request){.kind=SHROOT_RENDER_SUBMIT},-1);
    md_control_file_release(alias);
    assert(recv(peer,&request,sizeof(request),0)==0);
    assert(!two.ops->ioctl(two.context,NULL,SHROOT_RENDER_SUBMIT_QUEUE,0,NULL,0));
    receipt(other,(struct shroot_render_request){.kind=SHROOT_RENDER_SUBMIT},-1);
    md_control_file_release(two);
    assert(!close(peer) && !close(other) && !close(listener));
    closed();
}
int main(void) {
    md_test_prepare_fd_export();
    profiles();
    for (failure=1;failure<=4;++failure) {
        struct md_control_file f={0};
        assert(md_render_device_admit(&f,MD_RENDER_SYNC_FILE,NULL)<0 && !f.ops);
        assert(calls==failure);
        closed();
    }
    failure=0;
    struct md_control_file f={0};
    assert(md_render_device_admit(&f,MD_RENDER_COMPLETION,NULL)==0 && calls==4 && md_render_device_is_node(f));
    sysfs(f,NONE,0);
    sysfs(f,CLOSE_ERROR,-EIO);
    sysfs(f,SHORT,0);
    sysfs(f,INTERRUPT,0);
    sysfs(f,NO_PROGRESS,-EIO);
    sysfs(f,BOTH_ERRORS,-ENOSPC);
    struct stat st;
    assert(!f.ops->stat(f.context,&st) && S_ISCHR(st.st_mode) && st.st_rdev==makedev(226,128));
    struct md_control_ioctl spec;
    assert(!f.ops->ioctl_spec(f.context,DRM_IOCTL_VERSION,&spec));
    long size=md_control_ioctl_size(&spec);
    assert(size>(long)sizeof(struct drm_version) && size<=MD_CONTROL_IOCTL_MAX);
    _Alignas(struct drm_version) unsigned char data[512]={0};
    assert(size<=(long)sizeof(data));
    struct drm_version *version=(void *)data;
    version->name=(char *)1; version->name_len=SIZE_MAX;
    assert(f.ops->ioctl(f.context,NULL,DRM_IOCTL_VERSION,1,data,(size_t)size-1)==-EINVAL);
    assert(f.ops->ioctl(f.context,NULL,DRM_IOCTL_GET_CAP,1,data,(size_t)size)==-ENOTTY);
    assert(!f.ops->ioctl(f.context,NULL,DRM_IOCTL_VERSION,1,data,(size_t)size));
    assert(version->version_major==1 && version->name==(char *)1 && version->name_len==6);
    assert(!memcmp(data+sizeof(*version),"shroot",6));
    assert(f.ops->ioctl_spec(f.context,DRM_IOCTL_GET_CAP,&spec)==-ENOTTY);
    assert(f.ops->access(f.context,NULL,X_OK)==-EACCES);
    assert(!f.ops->access(f.context,NULL,R_OK|W_OK));
    int fd=f.ops->descriptor(f.context,O_RDWR); assert(fd>=0); close(fd);
    assert(!md_render_device_has_queue(f));
    assert(f.ops->ioctl_spec(f.context,SHROOT_RENDER_ALLOC,&spec)==-ENOTTY);
    md_control_file_release(f); closed();
    queues();

    for (unsigned i=0;i<2;++i) {
        node_error=(int[]){EACCES,EPERM}[i];
        f=(struct md_control_file){0};
        assert(!md_render_device_admit(&f,MD_RENDER_SYNC_FILE,NULL) && md_render_device_minor(f)==129);
        assert(!f.ops->stat(f.context,&st) && st.st_rdev==makedev(226,129));
        sysfs(f,NONE,0);
        md_control_file_release(f); closed();
        assert(!md_render_device_admit(&f,MD_RENDER_SYNC_FILE,"provider") && md_render_device_minor(f)==129);
        assert(md_render_device_has_queue(f));
        sysfs(f,NONE,0);
        md_control_file_release(f); closed();
        all_nodes=1;
        f=(struct md_control_file){0};
        assert(md_render_device_admit(&f,MD_RENDER_SYNC_FILE,NULL)==-node_error && !f.ops && !calls);
        closed(); all_nodes=0;
    }
    node_error=EIO;
    f=(struct md_control_file){0};
    assert(md_render_device_admit(&f,MD_RENDER_SYNC_FILE,NULL)==-EIO && !f.ops && !calls);
    closed(); node_error=0;

    for (unsigned i=0;i<3;++i) {
        bridge_error=(int[]){ENOTTY,ENOSYS,EPERM}[i];
        f=(struct md_control_file){0};
        assert(md_render_device_admit(&f,MD_RENDER_SYNC_FILE,NULL)==-bridge_error && !f.ops); closed();
        int error=md_render_device_admit(&f,MD_RENDER_COMPLETION,NULL);
        if (bridge_error==EPERM) assert(error==-EPERM && !f.ops);
        else { assert(!error && md_render_device_is_node(f)); md_control_file_release(f); }
        closed();
    }

    struct md_control_ioctl s={.size=16,.direction=MD_CONTROL_IN|MD_CONTROL_OUT};
    assert(md_control_ioctl_size(&s)==16);
    struct md_control_ioctl constant={.size=4,.direction=MD_CONTROL_OUT|MD_CONTROL_CONST,.value=0x12345678};
    unsigned output=0;
    assert(md_control_ioctl_size(&constant)==4 && md_control_ioctl_constant(&constant,&output));
    assert(output==0x12345678);
    constant.direction|=MD_CONTROL_IN;
    assert(md_control_ioctl_size(&constant)==-EPROTO);
    constant.direction=MD_CONTROL_OUT|MD_CONTROL_CONST; constant.size=9;
    assert(md_control_ioctl_size(&constant)==-EPROTO);
    s.fields=1; assert(md_control_ioctl_size(&s)==-EPROTO);
    s.direction|=MD_CONTROL_INDIRECT;
    s.field[0]=(struct md_control_ioctl_field){0,8,32,MD_CONTROL_OUT};
    assert(md_control_ioctl_size(&s)==48);
    s.field[0].pointer=9; assert(md_control_ioctl_size(&s)==-EPROTO);
    s.field[0].pointer=0; s.field[0].length=UINT32_MAX; assert(md_control_ioctl_size(&s)==-EPROTO);
    s.field[0].length=8; s.field[0].capacity=UINT32_MAX; assert(md_control_ioctl_size(&s)==-EPROTO);
    s.field[0].capacity=32; s.fields=MD_CONTROL_IOCTL_FIELDS+1; assert(md_control_ioctl_size(&s)==-EPROTO);
    puts("PASS render admission failure cleanup, typed discovery and bounded ioctl layout");
    return 0;
}
