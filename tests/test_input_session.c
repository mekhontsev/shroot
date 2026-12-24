#define _GNU_SOURCE
#include "input_session.h"
#include "input_devices.h"
#include "fs_mount_internal.h"
#include "fs_storage.h"
#include "event_wait.h"
#include "task_registry.h"
#include "device_events.h"
#include "device_files.h"
#include "device_provider.h"
#include "device_tree.h"
#include "usb_session.h"
#include "sysfs_view.h"
#include "mount_graph.h"
#include "inode_internal.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include "test_fd_flags.h"
#include "test_fd_count.h"
#include <linux/joystick.h>
#include <linux/mount.h>
#include <linux/netlink.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>

struct server { int listener,connection,ready; pthread_t thread; };
static void write_all(int fd,const void *data,size_t size) {
    const char *p=data;
    while (size) { ssize_t n=send(fd,p,size,MSG_NOSIGNAL); assert(n>0); p+=n; size-=(size_t)n; }
}
static void send_frame(int fd,unsigned type,const void *payload,size_t size) {
    uint32_t header[]={0x4d444750,1,type,0,(uint32_t)size};
    write_all(fd,header,sizeof(header)); if (size) write_all(fd,payload,size);
}
static int input_listener(char *name,size_t size) {
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(fd>=0);
    int n=snprintf(name,size,"md-input-fixture-%d",getpid());
    struct sockaddr_un address={.sun_family=AF_UNIX};
    assert(n>0 && (size_t)n<size && (size_t)n<sizeof(address.sun_path));
    memcpy(address.sun_path+1,name,n);
    assert(!bind(fd,(void *)&address,offsetof(struct sockaddr_un,sun_path)+n+1));
    assert(!listen(fd,1)); return fd;
}
void md_test_input_guest(int argc,char **argv) {
    char name[64];
    int listener=input_listener(name,sizeof(name));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        char *args[argc+3];
        args[0]=argv[0]; args[1]="--gamepad-endpoint"; args[2]=name;
        memcpy(args+3,argv+1,argc*sizeof(*args));
        execv(args[0],args); _exit(127);
    }
    /* EVENT_WAIT: the supervisor connects before publishing /dev/uinput. */
    assert(md_event_wait_fd(listener,POLLIN,md_event_now()+30000000000LL)>=0);
    int connection=accept4(listener,NULL,NULL,SOCK_CLOEXEC); assert(connection>=0);
    close(listener);
    send_frame(connection,5,NULL,0);
    int status;
    assert(waitpid(pid,&status,0)==pid);
    close(connection);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
}
static void add_controller(int fd) {
    struct md_input_description d={.name="Gamepad fixture",.id={.bustype=6,.vendor=0x45e,.product=0xb20},.rumble=1};
    d.keys[BTN_A/8]|=1U<<(BTN_A%8); d.axes[ABS_X/8]|=1U<<(ABS_X%8);
    d.abs[ABS_X]=(struct input_absinfo){.minimum=-32767,.maximum=32767};
    send_frame(fd,1,&d,sizeof(d));
}
static void *serve(void *context) {
    struct server *s=context;
    s->connection=accept4(s->listener,NULL,NULL,SOCK_CLOEXEC); assert(s->connection>=0);
    add_controller(s->connection); send_frame(s->connection,5,NULL,0);
    uint64_t one=1; assert(write(s->ready,&one,8)==8); return NULL;
}
static int capture(void *context,const struct md_control_file_ops *ops,void *node,const struct md_identity *id,int flags,
        struct md_fs_anchor *origin) {
    (void)id; (void)origin;
    struct md_control_file *file=context;
    void *opened=(flags&O_PATH) || !ops->open ? ops->retain(node) : ops->open(node,&(struct md_control_opener){.identity=id},flags);
    if (!opened) return -errno;
    *file=(struct md_control_file){ops,opened}; return 0;
}
static struct md_fs_result request(struct md_filesystem *fs,unsigned operation,const char *path,unsigned flags,
        struct md_control_file *file,struct md_fs_anchor **anchor) {
    struct md_fs_request q={.operation=operation,.flags=flags,.directory={-1,-1},.path={path,NULL}};
    struct md_fs_output output={.control=capture,.control_context=file,.origin=anchor};
    struct md_fs_result result; md_fs_execute(fs,&q,&result,&output); return result;
}
struct device_server { int listener,probe_only; };
static void device_frame(int client,unsigned char type,unsigned char value,const char *path,int extra) {
    unsigned char frame[]={type,value,0,0,0};
    if (!path) { write_all(client,frame,sizeof(frame)); return; }
    int fd=open(path,O_RDWR|O_CLOEXEC); assert(fd>=0);
    int pair[]={fd,fd};
    unsigned size=extra ? sizeof(pair) : sizeof(fd);
    struct iovec io={frame,sizeof(frame)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(pair))]; } buffer={0};
    struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=buffer.bytes,.msg_controllen=CMSG_SPACE(size)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);
    c->cmsg_type=SCM_RIGHTS; c->cmsg_level=SOL_SOCKET; c->cmsg_len=CMSG_LEN(size);
    memcpy(CMSG_DATA(c),pair,size);
    assert(sendmsg(client,&message,MSG_NOSIGNAL)==sizeof(frame));
    close(fd);
}
static void *serve_device(void *context) {
    struct device_server *server=context;
    int client=accept4(server->listener,NULL,NULL,SOCK_CLOEXEC);
    assert(client>=0);
    device_frame(client,1,1,"/dev/null",0);
    if (!server->probe_only) {
        device_frame(client,1,2,"/dev/zero",0);
        device_frame(client,3,0,NULL,0);
        const unsigned char expected[]={1,1,1,1,1,1,2,3,3};
        for (unsigned i=0;i<sizeof(expected);++i) {
            unsigned char frame[5];
            assert(recv(client,frame,sizeof(frame),MSG_WAITALL)==sizeof(frame));
            assert(frame[0]==(i==2 ? 6 : 5) && frame[1]==expected[i]);
            if (i==3) { device_frame(client,4,EACCES,NULL,0); continue; }
            if (i==5) {
                /* A late success must not reauthorize a replaced device. */
                device_frame(client,2,1,NULL,0);
                device_frame(client,1,3,"/dev/null",0);
            }
            device_frame(client,4,0,i==4 || i==6 ? "/dev/zero" : "/dev/null",i==8);
        }
    }
    unsigned char extra;
    assert(!read(client,&extra,1));
    close(client);
    return NULL;
}
struct publication { struct md_provider_tree *tree; const char *name; };
static int add_device(void *context,struct md_control_file file,int probe,void **out) {
    struct stat st; assert(!fstat(probe,&st));
    struct publication *p=(struct publication *)context+(st.st_rdev==makedev(1,5));
    *out=p;
    return md_device_tree_publish(p->tree,p->name,file);
}
static void remove_device(void *context) {
    struct publication *p=context;
    assert(md_device_tree_remove(p->tree,p->name)==1);
}
static void native_device(struct md_filesystem *fs) {
    char name[64];
    struct device_server endpoint={.listener=input_listener(name,sizeof(name))};
    pthread_t server;
    assert(!pthread_create(&server,NULL,serve_device,&endpoint));
    struct md_fs_result root=request(fs,MD_FS_STAT,"/",0,NULL,NULL),changed;
    assert(!root.error);
    struct md_fs_request mode={.operation=MD_FS_CHMOD,.directory={-1,-1},.path={"/",NULL},.mode=0755};
    md_fs_execute(fs,&mode,&changed,NULL); assert(!changed.error);
    struct md_identity id=md_identity_new(1000,1000);
    fs->store->identity=&id;
    struct md_control_file pin={0};
    struct publication nodes[]={{fs->devices,"test-device"},{fs->devices,"peer-device"}};
    struct md_device_publisher publisher={.context=nodes,.add=add_device,.remove=remove_device};
    struct md_device_provider *provider=NULL;
    assert(!md_device_provider_start(name,&publisher,&provider));
    const char *path="/dev/test-device";
    struct md_fs_result st=request(fs,MD_FS_STAT,path,0,NULL,NULL);
    assert(!st.error && S_ISCHR(st.info.mode) && st.info.rdev==makedev(1,3));
    struct md_fs_result meta=request(fs,MD_FS_OPEN,path,O_PATH,&pin,NULL);
    assert(!meta.error && meta.fd>=0 && pin.ops);
    struct md_fs_result a=request(fs,MD_FS_OPEN,path,O_RDWR|O_NONBLOCK,NULL,NULL);
    struct md_fs_result b=request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL);
    assert(!a.error && !b.error && a.fd>=0 && b.fd>=0);
    assert((fcntl(a.fd,F_GETFL)&O_NONBLOCK) && !(fcntl(b.fd,F_GETFL)&O_NONBLOCK));
    assert(fcntl(a.fd,F_GETFD)&FD_CLOEXEC);
    assert(request(fs,MD_FS_OPEN,path,O_RDONLY,NULL,NULL).error==-EACCES);
    assert(request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL).error==-EACCES);
    assert(request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL).error==-ESTALE);
    assert(request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL).error==-ENODEV);
    assert(pin.ops->open_native(pin.context,O_RDWR)==-ENODEV);
    struct md_fs_result peer=request(fs,MD_FS_OPEN,"/dev/peer-device",O_RDWR,NULL,NULL);
    assert(!peer.error && !close(peer.fd));
    struct md_fs_result fresh=request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL);
    assert(!fresh.error && !close(fresh.fd));
    assert(request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL).error==-EPROTO);
    assert(!pthread_join(server,NULL));
    md_device_provider_stop(provider);
    assert(request(fs,MD_FS_STAT,path,0,NULL,NULL).error==-ENOENT);
    assert(pin.ops->open_native(pin.context,O_RDWR)==-ENODEV);
    assert(write(a.fd,"x",1)==1 && write(b.fd,"y",1)==1);
    close(a.fd); close(b.fd); close(meta.fd); close(endpoint.listener);
    md_control_file_release(pin);
    fs->store->identity=NULL; md_identity_release(&id);
    mode.mode=root.info.mode&07777;
    md_fs_execute(fs,&mode,&changed,NULL); assert(!changed.error);
    puts("PASS device admission: independent OFDs, metadata, mode, denial, identity, extra rights, detach");
}
static void reject_non_usb(struct md_device_files *files) {
    unsigned before=md_test_open_fds();
    char name[64];
    struct device_server endpoint={.listener=input_listener(name,sizeof(name)),.probe_only=1};
    pthread_t server;
    assert(!pthread_create(&server,NULL,serve_device,&endpoint));
    struct md_device_provider *usb=NULL;
    assert(md_usb_session_start(name,files,&usb)==-ENODEV && !usb);
    assert(!pthread_join(server,NULL));
    close(endpoint.listener);
    assert(md_test_open_fds()==before);
}
static void initial_sysfs(struct md_filesystem *fs) {
    const char *dirs[]={"/sys/block","/sys/bus","/sys/dev/block","/sys/dev/char","/sys/fs/cgroup"};
    for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);++i) {
        struct md_fs_result st=request(fs,MD_FS_STAT,dirs[i],0,NULL,NULL);
        if (st.error) fprintf(stderr,"initial sysfs %s: %d\n",dirs[i],st.error);
        assert(!st.error && S_ISDIR(st.info.mode));
    }
    assert(request(fs,MD_FS_STAT,"/sys/devices/platform",0,NULL,NULL).error==-ENOENT);
    assert(request(fs,MD_FS_OPEN,"/sys/devices/system/cpu/possible",O_WRONLY,NULL,NULL).error==-EROFS);
    assert(request(fs,MD_FS_OPEN,"/sys/devices/system/cpu/possible",O_RDONLY|O_TRUNC,NULL,NULL).error==-EROFS);
    assert(!md_inode_symlink(fs->store,"/sys/devices/system/cpu/possible",-1,"/cpu-alias"));
    struct md_fs_result alias=request(fs,MD_FS_OPEN,"/cpu-alias",O_RDONLY,NULL,NULL);
    assert(!alias.error && alias.fd>=0); close(alias.fd);
    assert(!md_inode_unlink(fs->store,-1,"/cpu-alias",0));
    struct md_fs_result ordinary=request(fs,MD_FS_CREATE,"/ordinary",0,NULL,NULL);
    assert(!ordinary.error && ordinary.fd>=0); close(ordinary.fd);
    struct md_inode_statistics stats={0}; md_inode_measure(fs->store,&stats);
    struct md_fs_context context={.filesystem=fs};
    struct md_fs_request stat={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/ordinary",NULL}};
    assert(md_fs_context_operation_window(&context,&stat,0)==fs->store);
    for (unsigned i=0;i<32;++i) assert(!request(fs,MD_FS_STAT,"/ordinary",0,NULL,NULL).error);
    assert(!stats.walk_components && !stats.walk_materializations);
    md_inode_measure(fs->store,NULL);
    assert(!request(fs,MD_FS_UNLINK,"/ordinary",0,NULL,NULL).error);
    assert(request(fs,MD_FS_UNLINK,"/sys",AT_REMOVEDIR,NULL,NULL).error==-EBUSY);
    /* Another namespace may rename the covered dentry. Admission uses its
     * inode identity, never the old spelling of the pathname. */
    assert(!md_inode_rename(fs->store,-1,"/sys",-1,"/moved-sys",0));
    alias=request(fs,MD_FS_OPEN,"/moved-sys/devices/system/cpu/possible",O_RDONLY,NULL,NULL);
    assert(!alias.error && alias.fd>=0); close(alias.fd);
    assert(!md_inode_rename(fs->store,-1,"/moved-sys",-1,"/sys",0));
    struct md_mount_graph_parcel parcel={0};
    assert(!md_mount_graph_check_export(fs->mounts));
    assert(!md_mount_graph_export(fs->mounts,fs->store->lifetime->root,&parcel));
    struct md_mount_namespace *imported=NULL;
    assert(!md_mount_graph_import(&parcel,&imported));
    struct md_filesystem foreign=*fs; foreign.mounts=imported;
    alias=request(&foreign,MD_FS_OPEN,"/sys/devices/system/cpu/possible",O_RDONLY,NULL,NULL);
    assert(!alias.error && alias.fd>=0); close(alias.fd);
    assert(request(&foreign,MD_FS_STAT,"/sys/devices/platform",0,NULL,NULL).error==-ENOENT);
    assert(request(&foreign,MD_FS_OPEN,"/sys/devices/system/cpu/possible",O_WRONLY,NULL,NULL).error==-EROFS);
    md_mount_namespace_release(imported);
    puts("PASS initial sysfs without input, inode fast path, symlink, rename and graph custody");
}
static void mount_request(struct md_filesystem *fs,unsigned mode,unsigned flags,
        const char *target,const char *source) {
    struct md_fs_request q={.operation=MD_FS_MOUNT,.mode=mode,.flags=flags,
        .directory={-1,-1},.path={target,source}};
    struct md_fs_result r; md_fs_execute(fs,&q,&r,NULL);
    if (r.error) fprintf(stderr,"mount %s from %s: %d\n",target,source ? source : "-",r.error);
    assert(!r.error);
}
static void shared_memory(struct md_filesystem *fs,const char *path) {
    struct md_fs_result r=request(fs,MD_FS_OPEN,path,O_RDWR,NULL,NULL);
    if (r.error) fprintf(stderr,"shared memory %s: %d\n",path,r.error);
    assert(!r.error && r.fd>=0);
    char bytes[2]; assert(read(r.fd,bytes,2)==2 && !memcmp(bytes,"ok",2)); close(r.fd);
}
static void initial_devices(struct md_filesystem *fs) {
    struct md_identity identity=md_identity_new(0,0);
    fs->store->identity=&identity;
    const char *dirs[]={"/devices-copy","/devices-again","/devices-flat","/memory-source","/dev/shm/nested"};
    for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);++i)
        assert(!md_inode_mkdir(fs->store,-1,dirs[i],0755));
    const char *files[]={"/dev/shm/sentinel","/memory-source/sentinel"};
    for (unsigned i=0;i<2;++i) {
        int fd=md_inode_open(fs->store,-1,files[i],O_CREAT|O_RDWR,0600);
        assert(fd>=0 && write(fd,"ok",2)==2); close(fd);
    }
    mount_request(fs,MD_FS_MOUNT_BIND,MS_BIND,"/dev/shm/nested","/memory-source");
    mount_request(fs,MD_FS_MOUNT_BIND,MS_BIND|MS_REC,"/devices-copy","/dev");
    shared_memory(fs,"/devices-copy/shm/sentinel");
    shared_memory(fs,"/devices-copy/shm/nested/sentinel");
    mount_request(fs,MD_FS_MOUNT_BIND,MS_BIND,"/devices-copy/pts","/memory-source");
    mount_request(fs,MD_FS_MOUNT_BIND,MS_BIND|MS_REC,"/devices-again","/devices-copy");
    shared_memory(fs,"/devices-again/shm/sentinel");
    shared_memory(fs,"/devices-again/shm/nested/sentinel");
    shared_memory(fs,"/devices-again/pts/sentinel");
    struct md_fs_result r=request(fs,MD_FS_OPEN,"/devices-copy/null",O_WRONLY,NULL,NULL);
    assert(!r.error && r.fd>=0 && write(r.fd,"ok",2)==2); close(r.fd);
    mount_request(fs,MD_FS_MOUNT_BIND,MS_BIND,"/devices-flat","/dev");
    assert(request(fs,MD_FS_STAT,"/devices-flat/shm/sentinel",0,NULL,NULL).error==-ENOENT);
    assert(request(fs,MD_FS_STAT,"/devices-flat/shm/nested",0,NULL,NULL).error==-ENOENT);
    struct md_fs_anchor *detached=NULL;
    struct md_fs_request clone={.operation=MD_FS_OPEN_TREE,.mode=OPEN_TREE_CLONE|AT_RECURSIVE,
        .directory={-1,-1},.path={"/dev",NULL}};
    md_fs_execute(fs,&clone,&r,&(struct md_fs_output){.origin=&detached});
    assert(!r.error && r.fd>=0 && detached);
    assert(md_test_status_flags(r.fd)&O_PATH);
    struct md_fs_request retained={.operation=MD_FS_OPEN,.flags=O_RDONLY,
        .directory={r.fd,-1},.origin={detached,NULL},.path={"shm/sentinel",NULL}};
    int root=r.fd; md_fs_execute(fs,&retained,&r,NULL);
    assert(!r.error && r.fd>=0); char bytes[2];
    assert(read(r.fd,bytes,2)==2 && !memcmp(bytes,"ok",2)); close(r.fd);
    close(root); md_fs_anchor_release(detached); assert(!md_view_mount_collect(fs));
    struct md_mount_graph_parcel parcel={0};
    assert(!md_mount_graph_check_export(fs->mounts));
    assert(!md_mount_graph_export(fs->mounts,fs->store->lifetime->root,&parcel));
    struct md_mount_namespace *imported=NULL;
    assert(!md_mount_graph_import(&parcel,&imported));
    struct md_filesystem foreign=*fs; foreign.mounts=imported;
    shared_memory(&foreign,"/devices-copy/shm/sentinel");
    shared_memory(&foreign,"/devices-copy/shm/nested/sentinel");
    shared_memory(&foreign,"/devices-again/shm/nested/sentinel");
    shared_memory(&foreign,"/devices-again/pts/sentinel");
    mount_request(fs,MD_FS_MOUNT_BIND,MS_BIND,"/devices-copy/null","/memory-source/sentinel");
    assert(md_mount_graph_check_export(fs->mounts)==-EOPNOTSUPP);
    assert(md_mount_graph_export(fs->mounts,fs->store->lifetime->root,&parcel)==-EOPNOTSUPP);
    assert(request(&foreign,MD_FS_STAT,"/devices-copy/null",0,NULL,NULL).error==-EOPNOTSUPP);
    shared_memory(fs,"/devices-copy/null");
    mount_request(fs,MD_FS_MOUNT_UMOUNT,MNT_DETACH,"/devices-copy/null",NULL);
    assert(!md_view_mount_collect(fs));
    assert(!md_mount_graph_check_export(fs->mounts));
    shared_memory(&foreign,"/devices-again/shm/sentinel");
    md_mount_namespace_release(imported);
    mount_request(fs,MD_FS_MOUNT_UMOUNT,MNT_DETACH,"/devices-copy",NULL);
    mount_request(fs,MD_FS_MOUNT_UMOUNT,MNT_DETACH,"/devices-again",NULL);
    mount_request(fs,MD_FS_MOUNT_UMOUNT,MNT_DETACH,"/devices-flat",NULL);
    mount_request(fs,MD_FS_MOUNT_UMOUNT,MNT_DETACH,"/dev/shm/nested",NULL);
    assert(!md_view_mount_collect(fs));
    fs->store->identity=NULL; md_identity_release(&identity);
    puts("PASS implicit dev recursive bind, guest shm, nested mounts and graph custody");
}
static ssize_t receive_udev(int fd,char *data,size_t size) {
    uint32_t group=0;
    struct iovec parts[]={{&group,sizeof(group)},{data,size}};
    struct msghdr message={.msg_iov=parts,.msg_iovlen=2};
    ssize_t n=recvmsg(fd,&message,MSG_DONTWAIT);
    if (n<0) return n;
    assert(group==2 && n>(ssize_t)sizeof(group) && !(message.msg_flags&MSG_TRUNC));
    return n-(ssize_t)sizeof(group);
}
/* IN_OPEN also reports O_PATH on some hosts. Count the carrier's actual
 * data opens, including an attempt that failed before publishing a file. */
static _Thread_local unsigned *data_open_count;
int __real_md_open_pinned(int,int);
int __wrap_md_open_pinned(int fd,int flags) {
    if (data_open_count && !(flags&O_PATH)) ++*data_open_count;
    return __real_md_open_pinned(fd,flags);
}
static struct md_control_file sysfs_trigger(struct md_filesystem *fs,int monitor) {
    const char *path="/sys/class/input/event0/uevent";
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    fs->store->identity=&root;
    unsigned opens=0; data_open_count=&opens;
    struct md_fs_result st=request(fs,MD_FS_STAT,path,0,NULL,NULL);
    int page=getpagesize();
    assert(!st.error && st.info.mode==(S_IFREG|0644) && !st.info.uid && st.info.size==page);
    assert(st.info.block_size==(unsigned)page);
    assert(!opens);
    struct md_fs_request access={.operation=MD_FS_ACCESS,.mode=W_OK,.directory={-1,-1},.path={path,NULL}};
    md_fs_execute(fs,&access,&st,NULL); assert(!st.error);
    fs->store->identity=&user;
    md_fs_execute(fs,&access,&st,NULL); assert(st.error==-EACCES);
    fs->store->identity=&root;
    assert(!opens);
    struct md_control_file file={0};
    struct md_fs_result pin=request(fs,MD_FS_OPEN,path,O_PATH,&file,NULL);
    struct stat attr;
    assert(!pin.error && pin.fd>=0 && file.ops && !file.ops->stat(file.context,&attr));
    assert(attr.st_mode==(S_IFREG|0644) && attr.st_size==page && attr.st_blksize==page);
    close(pin.fd); md_control_file_release(file); file=(struct md_control_file){0};
    assert(!opens);
    mount_request(fs,MD_FS_MOUNT_REMOUNT,MS_REMOUNT|MS_BIND|MS_RDONLY,"/sys",NULL);
    assert(request(fs,MD_FS_OPEN,path,O_WRONLY,&file,NULL).error==-EROFS && !file.ops);
    assert(!opens);
    mount_request(fs,MD_FS_MOUNT_REMOUNT,MS_REMOUNT|MS_BIND|MS_NODEV,"/sys",NULL);
    struct md_fs_result opened=request(fs,MD_FS_OPEN,path,O_RDWR|O_TRUNC,&file,NULL);
    if (opened.error) fprintf(stderr,"uevent open: %d\n",opened.error);
    assert(!opened.error && opened.fd>=0 && file.ops); close(opened.fd);
    assert(opens==1); data_open_count=NULL;
    char original[512],after[512],packet[4096];
    struct md_control_actor actor={.identity=&root};
    long bytes=file.ops->read(file.context,&actor,original,sizeof(original),0);
    assert(bytes>0 && memmem(original,(size_t)bytes,"DEVNAME=input/event0\n",21));
    assert(file.ops->access(file.context,&user,W_OK)==-EACCES);
    assert(!file.ops->access(file.context,&user,R_OK));
    struct md_control_actor unprivileged={.identity=&user};
    assert(file.ops->write(file.context,&unprivileged,"change",6,0)==-EACCES);
    assert(file.ops->write(file.context,&actor,"change\0forged",13,0)==-EINVAL);
    for (unsigned i=0;i<2;++i) {
        assert(file.ops->write(file.context,&actor,"change\n",7,i*7)==7);
        ssize_t n=receive_udev(monitor,packet,sizeof(packet));
        assert(n>40 && !memcmp(packet,"libudev",8));
        assert(memmem(packet,(size_t)n,"ACTION=change",14));
        assert(memmem(packet,(size_t)n,"SUBSYSTEM=input",16));
        assert(memmem(packet,(size_t)n,"DEVPATH=/devices/virtual/input/input0/event0",43));
        assert(memmem(packet,(size_t)n,"DEVNAME=input/event0",20));
        assert(memmem(packet,(size_t)n,"SYNTH_UUID=0",sizeof("SYNTH_UUID=0")));
    }
    static const char synthetic[]="change 01234567-89ab-cdef-0123-456789abcdef KEY=Value";
    assert(file.ops->write(file.context,&actor,synthetic,sizeof(synthetic),0)==sizeof(synthetic));
    ssize_t n=receive_udev(monitor,packet,sizeof(packet));
    static const char uuid[]="SYNTH_UUID=01234567-89ab-cdef-0123-456789abcdef";
    assert(n>0 && memmem(packet,(size_t)n,uuid,sizeof(uuid)));
    assert(memmem(packet,(size_t)n,"SYNTH_ARG_KEY=Value",sizeof("SYNTH_ARG_KEY=Value")));
    assert(file.ops->write(file.context,&actor,"change invalid",14,0)==-EINVAL);
    assert(file.ops->read(file.context,&actor,after,sizeof(after),0)==bytes && !memcmp(original,after,(size_t)bytes));
    assert(request(fs,MD_FS_OPEN,"/sys/class/input/event0/dev",O_WRONLY,NULL,NULL).error==-EROFS);
    fs->store->identity=NULL; md_identity_release(&root); md_identity_release(&user);
    return file;
}
static void controller_events(int fd,int added) {
    const char *names[]={"DEVNAME=/dev/input/event0","DEVNAME=/dev/input/js0"};
    const char *action=added ? "ACTION=add" : "ACTION=remove";
    for (unsigned i=0;i<2;++i) {
        /* EVENT_WAIT: both views must report the same lifecycle transition. */
        long result=md_event_wait_fd(fd,POLLIN,md_event_now()+2000000000LL);
        if (result) fprintf(stderr,"missing %s %s: %ld\n",action,names[i],result);
        assert(!result);
        char notification[4096]; ssize_t n=receive_udev(fd,notification,sizeof(notification));
        assert(n>40 && !memcmp(notification,"libudev",8));
        assert(memmem(notification,(size_t)n,action,strlen(action)+1));
        assert(memmem(notification,(size_t)n,names[i],strlen(names[i])+1));
    }
}
static void controller_gone(struct md_filesystem *fs) {
    const char *paths[]={"/dev/input/event0","/dev/input/js0","/sys/class/input/input0",
        "/sys/class/input/event0","/sys/class/input/js0","/sys/devices/virtual/input/input0",
        "/sys/dev/char/13:64","/sys/dev/char/13:0","/run/udev/data/c13:64","/run/udev/data/c13:0"};
    for (unsigned i=0;i<sizeof(paths)/sizeof(*paths);++i) {
        struct md_fs_result r=request(fs,MD_FS_STAT,paths[i],AT_SYMLINK_NOFOLLOW,NULL,NULL);
        if (r.error!=-ENOENT) fprintf(stderr,"controller not retired: %s (%d)\n",paths[i],r.error);
        assert(r.error==-ENOENT);
    }
}
void md_test_input_session(const char *path) {
    alarm(30); setbuf(stdout,NULL);
    struct md_inode_store *store=NULL; assert(!md_inode_store_open(path,1,&store));
    assert(!md_inode_runtime_prepare(store));
    int made=md_inode_mkdir(store,-1,"/sys",0755); assert(!made || made==-EEXIST);
    struct md_fs_storage_cache storage={0};
    struct md_filesystem fs={.store=store,.storage=&storage}; assert(!md_fs_mounts_open(&fs,NULL,0));
    struct md_input_session *session=NULL;
    struct md_provider_tree *sysfs=NULL;
    assert(!md_fs_sysfs_prepare(&fs,0,&sysfs));
    initial_sysfs(&fs);
    initial_devices(&fs);
    assert(!md_fs_devices_prepare(&fs,MD_DEVICE_INPUT|MD_DEVICE_USB,NULL,&fs.devices));
    native_device(&fs);
    struct md_device_events *bus=md_device_events_new(); assert(bus);
    fs.device_events=bus;
    struct md_device_files fileset={.dev=fs.devices,.sys=sysfs,.events=bus};
    assert(!md_input_session_start(NULL,&fileset,&session) && !session);
    fs.tasks=md_task_registry_create(); assert(fs.tasks);
    assert(!md_fs_udev_prepare(&fs,&fileset.udev));
    md_task_registry_destroy(fs.tasks); fs.tasks=NULL;
    assert(!request(&fs,MD_FS_STAT,"/run/udev/control",0,NULL,NULL).error);
    struct server server={.connection=-1,.ready=eventfd(0,EFD_CLOEXEC)};
    char name[64]; server.listener=input_listener(name,sizeof(name));
    assert(server.ready>=0 && !pthread_create(&server.thread,NULL,serve,&server));
    int wake=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(wake>=0);
    struct md_input_launch launch={.endpoint=name,.wake_fd=wake};
    int error=md_input_session_start(&launch,&fileset,&session);
    if (error) fprintf(stderr,"input startup: %d (%s)\n",error,strerror(-error));
    assert(!error); assert(!pthread_join(server.thread,NULL));
    struct md_fs_result st=request(&fs,MD_FS_STAT,"/dev/input/event0",0,NULL,NULL);
    assert(!st.error && S_ISCHR(st.info.mode) && major(st.info.rdev)==13 && minor(st.info.rdev)==64);
    struct md_control_file file={0}; struct md_fs_anchor *origin=NULL;
    struct md_fs_result opened=request(&fs,MD_FS_OPEN,"/dev/input/event0",O_RDWR|O_NONBLOCK,&file,&origin);
    assert(!opened.error && opened.fd>=0 && file.ops && origin); close(opened.fd);
    char name_read[128]={0};
    assert(file.ops->ioctl(file.context,NULL,EVIOCGNAME(sizeof(name_read)),0,name_read,sizeof(name_read))>0);
    assert(!strcmp(name_read,"Gamepad fixture"));
    char physical[128],sys_physical[128]={0};
    assert(file.ops->ioctl(file.context,NULL,EVIOCGPHYS(sizeof(physical)),0,physical,sizeof(physical))>0);
    struct md_fs_result physical_file=request(&fs,MD_FS_OPEN,"/sys/class/input/event0/device/phys",O_RDONLY,NULL,NULL);
    assert(!physical_file.error && physical_file.fd>=0);
    ssize_t physical_size=read(physical_file.fd,sys_physical,sizeof(sys_physical)-1);
    assert(physical_size>0 && !close(physical_file.fd) && sys_physical[physical_size-1]=='\n');
    sys_physical[physical_size-1]=0;
    assert(!strcmp(physical,sys_physical));
    uint64_t drain; while (read(wake,&drain,8)==8) { }
    struct { uint16_t type,code; int32_t value; } event={EV_KEY,BTN_A,1};
    send_frame(server.connection,3,&event,sizeof(event));
    /* EVENT_WAIT: producer publication wakes the descriptor owner. */
    assert(md_event_wait_fd(wake,POLLIN,md_event_now()+1000000000LL)>=0);
    struct input_event events[8]; long count=file.ops->read(file.context,NULL,events,sizeof(events),0);
    assert(count==2*(long)sizeof(*events) && events[0].code==BTN_A && events[0].value==1 && events[1].type==EV_SYN);
    file.ops->read_commit(file.context,(size_t)count);
    const char *files[]={"/sys/class/input/event0/device/name","/sys/dev/char/13:64/dev","/run/udev/data/c13:64"};
    for (unsigned i=0;i<3;++i) {
        struct md_fs_result info=request(&fs,MD_FS_OPEN,files[i],O_RDONLY,NULL,NULL);
        if (info.error) fprintf(stderr,"open %s: %d\n",files[i],info.error);
        assert(!info.error && info.fd>=0); char bytes[512]; assert(read(info.fd,bytes,sizeof(bytes))>0); close(info.fd);
    }
    struct md_fs_result bad=request(&fs,MD_FS_OPEN,"/sys/class/input/event0/dev",O_WRONLY,NULL,NULL);
    assert(bad.error==-EROFS);
    bad=request(&fs,MD_FS_UNLINK,"/dev/input/event0",0,NULL,NULL); assert(bad.error==-EROFS);
    const char *empty_dirs[]={"/sys/block","/sys/bus","/sys/dev/block"};
    for (unsigned i=0;i<sizeof(empty_dirs)/sizeof(*empty_dirs);++i) {
        struct md_fs_result info=request(&fs,MD_FS_OPEN,empty_dirs[i],O_RDONLY|O_DIRECTORY,NULL,NULL);
        assert(!info.error && info.fd>=0);
        DIR *dir=fdopendir(info.fd); assert(dir);
        struct dirent *entry;
        errno=0;
        while ((entry=readdir(dir))) assert(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."));
        assert(!errno && !closedir(dir));
    }
    const char *host_only[]={"/sys/devices/platform","/sys/bus/pci","/sys/class/drm"};
    for (unsigned i=0;i<sizeof(host_only)/sizeof(*host_only);++i) {
        struct md_fs_result hidden=request(&fs,MD_FS_STAT,host_only[i],0,NULL,NULL);
        assert(hidden.error==-ENOENT);
    }
    assert(md_sysfs_host_visible("/devices") && md_sysfs_host_visible("/devices/system"));
    assert(md_sysfs_host_visible("/devices/system/cpu/cpu0/topology/core_id"));
    assert(md_sysfs_host_visible("/devices/system/node/node0/cpulist"));
    assert(!md_sysfs_host_visible("/devices/system/cpux") && !md_sysfs_host_visible("/devices/system/memory"));
    const char *cpu_path="/sys/devices/system/cpu/possible";
    int native=open(cpu_path,O_RDONLY|O_CLOEXEC); assert(native>=0);
    struct md_control_file cpu_control={0};
    struct md_fs_result cpu=request(&fs,MD_FS_OPEN,cpu_path,O_RDONLY,&cpu_control,NULL);
    assert(!cpu.error && cpu.fd>=0 && !cpu_control.ops);
    char host_cpu[4096],guest_cpu[4096];
    ssize_t host_size=read(native,host_cpu,sizeof(host_cpu));
    assert(host_size>0 && read(cpu.fd,guest_cpu,sizeof(guest_cpu))==host_size);
    assert(!memcmp(host_cpu,guest_cpu,(size_t)host_size));
    struct stat host_stat,guest_stat;
    assert(!fstat(native,&host_stat) && !fstat(cpu.fd,&guest_stat));
    assert(host_stat.st_dev==guest_stat.st_dev && host_stat.st_ino==guest_stat.st_ino);
    close(native); close(cpu.fd);
    bad=request(&fs,MD_FS_OPEN,cpu_path,O_RDWR,NULL,NULL); assert(bad.error==-EROFS);
    bad=request(&fs,MD_FS_OPEN,cpu_path,O_RDONLY|O_TRUNC,NULL,NULL); assert(bad.error==-EROFS);
    bad=request(&fs,MD_FS_UNLINK,cpu_path,0,NULL,NULL); assert(bad.error==-EROFS);
    struct md_fs_result shared=request(&fs,MD_FS_OPEN,"/dev/shm/gamepad-test",O_CREAT|O_RDWR,NULL,NULL);
    assert(!shared.error && shared.fd>=0); assert(write(shared.fd,"ok",2)==2); close(shared.fd);
    struct md_fs_result null=request(&fs,MD_FS_OPEN,"/dev/null",O_WRONLY,NULL,NULL);
    if (null.error) fprintf(stderr,"null: %d host=%u\n",null.error,null.host_path);
    assert(!null.error && null.fd>=0); assert(write(null.fd,"ok",2)==2); close(null.fd);
    md_control_file_release(file); file=(struct md_control_file){0};
    md_fs_anchor_release(origin); origin=NULL;
    struct md_fs_result js=request(&fs,MD_FS_OPEN,"/dev/input/js0",O_RDONLY|O_NONBLOCK,&file,&origin);
    /* Release the independently captured open description below. */
    assert(!js.error); close(js.fd);
    md_control_file_release(file); md_fs_anchor_release(origin);
    struct md_fd_object *monitor=NULL; int monitor_fd=-1;
    assert(!md_device_events_socket(bus,SOCK_RAW|SOCK_NONBLOCK,&monitor,&monitor_fd));
    struct sockaddr_nl address_nl={.nl_family=AF_NETLINK,.nl_groups=2};
    unsigned long args[6]={0};
    unsigned long membership[6]={0,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP};
    int group[2]={2,0};
    assert(md_device_events_call(monitor,SYS_setsockopt,membership,group,sizeof(group),1,getpid())==-EINVAL);
    assert(!md_device_events_call(monitor,SYS_setsockopt,membership,group,sizeof(group),sizeof(group),getpid()));
    assert(md_device_events_publish(bus,"change","/devices/test","test",NULL,1)==-EINVAL);
    assert(md_device_events_publish(bus,"change","/devices/test","test","",SIZE_MAX)==-EMSGSIZE);
    assert(!md_device_events_publish(bus,"change","/devices/test","test",NULL,0));
    char first[256];
    assert(receive_udev(monitor_fd,first,sizeof(first))>0 && !memcmp(first,"libudev",8));
    union { struct sockaddr_nl nl; struct sockaddr_storage storage; } padded={.nl.nl_family=AF_NETLINK};
    assert(!md_device_events_call(monitor,SYS_bind,args,&padded,sizeof(padded),sizeof(padded),getpid()));
    assert(md_device_events_call(monitor,SYS_bind,args,&address_nl,sizeof(address_nl),sizeof(address_nl),getpid())==-EINVAL);
    address_nl.nl_pid=(uint32_t)getpid();
    assert(!md_device_events_call(monitor,SYS_bind,args,&address_nl,sizeof(address_nl),sizeof(address_nl),getpid()));
    struct md_control_file trigger=sysfs_trigger(&fs,monitor_fd);
    send_frame(server.connection,2,NULL,0);
    controller_events(monitor_fd,0);
    controller_gone(&fs);
    assert(md_device_events_call(monitor,SYS_getsockname,args,&address_nl,sizeof(address_nl),0,getpid())==sizeof(address_nl));
    assert(address_nl.nl_groups==2 && address_nl.nl_pid==(unsigned)getpid());
    add_controller(server.connection);
    controller_events(monitor_fd,1);
    assert(!request(&fs,MD_FS_STAT,"/dev/input/event0",0,NULL,NULL).error);
    struct stat retired;
    assert(trigger.ops->stat(trigger.context,&retired)==-ENODEV);
    puts("PASS explicit removal and same-slot replacement; disconnecting transport");
    close(server.connection); close(server.listener); close(server.ready);
    controller_events(monitor_fd,0);
    controller_gone(&fs);
    md_input_session_stop(session); close(wake);
    reject_non_usb(&fileset);
    md_provider_tree_release(fileset.udev);
    md_provider_tree_release(fs.devices); fs.devices=NULL;
    assert(trigger.ops->stat(trigger.context,&retired)==-ENODEV);
    md_control_file_release(trigger);
    md_provider_tree_release(sysfs);
    char notification[4096];
    assert(receive_udev(monitor_fd,notification,sizeof(notification))<0 && errno==EAGAIN);
    assert(!md_device_events_publish(bus,"change","/devices/virtual/test","test",NULL,0));
    ssize_t n=receive_udev(monitor_fd,notification,sizeof(notification));
    assert(n>40 && memmem(notification,(size_t)n,"SUBSYSTEM=test",15));
    md_device_events_stop(bus); md_device_events_release(bus);
    close(monitor_fd); md_fd_object_release(monitor);
    md_fs_mounts_close(&fs); md_fs_storage_close(&storage); md_inode_store_close(store);
    puts("PASS input transport, discovery, controlled opens, sysfs composition and cleanup");
    puts("PASS sysfs uevent: authoritative properties, repeated triggers, DAC, readonly mounts, nodev and unplug lifetime");
}
