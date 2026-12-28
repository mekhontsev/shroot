#define _GNU_SOURCE
#include <assert.h>
#include "../src/drm_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static int version(int fd) {
    struct stat st; assert(!fstat(fd,&st) && S_ISCHR(st.st_mode) && major(st.st_rdev)==226);
    struct drm_version v={0}; assert(!ioctl(fd,DRM_IOCTL_VERSION,&v) && v.name_len==6);
    char name[8]; memset(name,'x',sizeof(name));
    v.name=name; v.name_len=3;
    assert(!ioctl(fd,DRM_IOCTL_VERSION,&v) && v.name_len==6 && !memcmp(name,"shrxxxxx",8));
    v.name_len=sizeof(name);
    assert(!ioctl(fd,DRM_IOCTL_VERSION,&v) && v.name_len==6 && !memcmp(name,"shrootxx",8));
    int minor_version=v.version_minor;
    char date[10],desc[8];
    memset(date,'x',sizeof(date)); memset(desc,'x',sizeof(desc));
    v.date=date; v.date_len=sizeof(date); v.desc=desc; v.desc_len=4;
    assert(!ioctl(fd,DRM_IOCTL_VERSION,&v));
    assert(v.name==name && v.date==date && v.desc==desc);
    assert(v.date_len==8 && !memcmp(date,"20261019xx",sizeof(date)));
    assert(v.desc_len==strlen("Shroot DMA-BUF discovery") && !memcmp(desc,"Shroxxxx",sizeof(desc)));
    v.date=NULL; v.date_len=SIZE_MAX; v.desc=(void *)1; v.desc_len=0;
    assert(!ioctl(fd,DRM_IOCTL_VERSION,&v) && v.date_len==8 && v.desc_len>0);
    v.desc=NULL;
    v.name=(void *)1; v.name_len=6;
    assert(ioctl(fd,DRM_IOCTL_VERSION,&v)==-1 && errno==EFAULT);
    assert(ioctl(fd,DRM_IOCTL_VERSION,(void *)1)==-1 && errno==EFAULT);
    assert(ioctl(fd,DRM_IOCTL_GET_CAP,&v)==-1 && errno==ENOTTY);
    assert(write(fd,"x",1)==-1 && errno==EINVAL);
    return minor_version;
}
int main(int argc,char **argv) {
    assert(argc==2);
    int fd=open(argv[1],O_RDWR|O_CLOEXEC); assert(fd>=0);
    struct stat st; assert(!fstat(fd,&st)); unsigned number=minor(st.st_rdev);
    int queued=version(fd);
    assert(queued==0 || queued==1);
    int alias=fcntl(fd,F_DUPFD_CLOEXEC,0); assert(alias>=0);
    assert(version(alias)==queued); assert(!close(alias));
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));
    char data=1,control[CMSG_SPACE(sizeof(int))]={0};
    struct iovec io={&data,1};
    struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg); c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS;
    c->cmsg_len=CMSG_LEN(sizeof(int)); memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    assert(sendmsg(pair[0],&msg,0)==1);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(fd); close(pair[0]);
        memset(control,0,sizeof(control)); assert(recvmsg(pair[1],&msg,MSG_CMSG_CLOEXEC)==1);
        c=CMSG_FIRSTHDR(&msg); assert(c && c->cmsg_type==SCM_RIGHTS);
        int received; memcpy(&received,CMSG_DATA(c),sizeof(received));
        assert(version(received)==queued); close(received); close(pair[1]); _exit(0);
    }
    int status; assert(waitpid(child,&status,0)==child && status==0);
    close(pair[0]); close(pair[1]); close(fd);
    char target[]="/tmp/render-bind-XXXXXX";
    fd=mkstemp(target); assert(fd>=0); close(fd);
    assert(!unshare(CLONE_NEWNS));
    assert(!mount(argv[1],target,NULL,MS_BIND,NULL));
    fd=open(target,O_RDWR); assert(fd>=0 && version(fd)==queued);
    assert(!umount2(target,MNT_DETACH)); assert(version(fd)==queued); close(fd); unlink(target);
    assert(!unshare(CLONE_NEWNET));
    assert(!mount("sysfs","/sys","sysfs",0,NULL));
    char path[128]; snprintf(path,sizeof(path),"/sys/dev/char/226:%u/device/drm/renderD%u",number,number);
    assert(!access(path,F_OK));
    snprintf(path,sizeof(path),"/sys/dev/char/226:%u/device/uevent",number);
    char event[256]={0}; fd=open(path,O_RDONLY); assert(fd>=0);
    assert(read(fd,event,sizeof(event)-1)>0);
    close(fd);
    if (queued) {
        assert(strstr(event,"DRIVER=shroot\n") && strstr(event,"PCI_ID=5348:5254\n") &&
            strstr(event,"PCI_SLOT_NAME=0000:00:02.0\n"));
        snprintf(path,sizeof(path),"/sys/bus/pci/drivers/shroot/0000:00:02.0/drm/renderD%u/dev",number);
        unsigned dev_major,dev_minor;
        FILE *dev=fopen(path,"r");
        assert(dev && fscanf(dev,"%u:%u",&dev_major,&dev_minor)==2 && !fclose(dev));
        assert(dev_major==226 && dev_minor==number);
    } else {
        assert(!strcmp(event,"MODALIAS=platform:shroot-gpu\n"));
        assert(access("/sys/bus/pci",F_OK)==-1 && errno==ENOENT);
    }
    assert(!umount2("/sys",MNT_DETACH));
    puts("PASS render ioctl pointers, truncated output, SCM_RIGHTS, fork, bind lifetime and fresh sysfs");
    return 0;
}
