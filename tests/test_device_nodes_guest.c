#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include "../src/statx_abi.h"
#include "test_fd_flags.h"
#include <linux/capability.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static void same(int fd,const struct stat *expected) {
    struct stat st;
    assert(!fstat(fd,&st));
    if (st.st_dev!=expected->st_dev || st.st_ino!=expected->st_ino
            || st.st_rdev!=expected->st_rdev || st.st_mode!=expected->st_mode)
        fprintf(stderr,"device fd=%d actual=%llu:%llu/%llu/%o expected=%llu:%llu/%llu/%o\n",fd,
            (unsigned long long)st.st_dev,(unsigned long long)st.st_ino,(unsigned long long)st.st_rdev,st.st_mode,
            (unsigned long long)expected->st_dev,(unsigned long long)expected->st_ino,
            (unsigned long long)expected->st_rdev,expected->st_mode);
    assert(st.st_dev==expected->st_dev && st.st_ino==expected->st_ino
        && st.st_rdev==expected->st_rdev && st.st_mode==expected->st_mode);
    assert(!fstatat(fd,"",&st,AT_EMPTY_PATH) && st.st_ino==expected->st_ino
        && st.st_dev==expected->st_dev && st.st_rdev==expected->st_rdev && st.st_mode==expected->st_mode);
    struct md_statx x;
    assert(!syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_BASIC_STATS,&x));
    assert(x.stx_ino==expected->st_ino && x.stx_mode==expected->st_mode
        && makedev(x.stx_dev_major,x.stx_dev_minor)==expected->st_dev
        && makedev(x.stx_rdev_major,x.stx_rdev_minor)==expected->st_rdev);
}
static void full_io(int fd) {
    char data[65553];
    memset(data,1,sizeof(data));
    assert(read(fd,data,sizeof(data))==sizeof(data));
    for (unsigned i=0;i<sizeof(data);++i) assert(!data[i]);
    assert(write(fd,"x",1)<0 && errno==ENOSPC);
    assert(write(fd,"",0)<0 && errno==ENOSPC);
    assert(pwrite(fd,"x",1,19)<0 && errno==ENOSPC);
    struct iovec iov[2]={{data,3},{data+3,5}};
    assert(writev(fd,iov,2)<0 && errno==ENOSPC);
    memset(data,1,8); assert(readv(fd,iov,2)==8);
    for (unsigned i=0;i<8;++i) assert(!data[i]);
    assert(pread(fd,data,8,31)==8);
    assert(lseek(fd,99,SEEK_SET)==0 && lseek(fd,-99,SEEK_CUR)==0 && lseek(fd,99,SEEK_END)==0);
    struct pollfd p={.fd=fd,.events=POLLIN|POLLOUT};
    assert(poll(&p,1,0)==1 && p.revents==(POLLIN|POLLOUT));
}
static void send_device(int socket,int fd) {
    char byte='x';
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))]={0};
    struct iovec iov={&byte,1};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg); c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS;
    c->cmsg_len=CMSG_LEN(sizeof(fd)); memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    assert(sendmsg(socket,&msg,0)==1);
}
static int receive_device(int socket) {
    char byte;
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))];
    struct iovec iov={&byte,1};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    /* EVENT_WAIT: one device description; the fixture deadline bounds a missing sender. */
    assert(recvmsg(socket,&msg,0)==1 && byte=='x' && !(msg.msg_flags&MSG_CTRUNC));
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    assert(c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS
        && c->cmsg_len==CMSG_LEN(sizeof(int)) && !CMSG_NXTHDR(&msg,c));
    int received; memcpy(&received,CMSG_DATA(c),sizeof(received));
    return received;
}
static void device_transfer(int fd,int copy,const struct stat *st) {
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,pair));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!close(pair[0]) && !close(fd));
        if (copy>=0) assert(!close(copy));
        int received=receive_device(pair[1]);
        same(received,st);
        if (st->st_rdev==makedev(1,7)) full_io(received);
        else assert(write(received,"x",1)==1);
        assert(!close(received) && !close(pair[1])); _exit(0);
    }
    assert(!close(pair[1])); send_device(pair[0],fd); assert(!close(pair[0]));
    int status;
    /* EVENT_WAIT: exact receiver exit; the test alarm bounds failure. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
}

static uint64_t device_mount(int fd,const char *path) {
    struct md_statx st={0};
    assert(!syscall(SYS_statx,fd,path,*path ? 0 : AT_EMPTY_PATH,STATX_BASIC_STATS|STATX_MNT_ID,&st));
    assert((st.stx_mask&STATX_MNT_ID) && st.stx_mnt_id);
    return st.stx_mnt_id;
}

static void typed_bind(void) {
    assert(!mknod("fuse",S_IFREG|0600,0));
    assert(!mount("/dev/fuse","fuse",NULL,MS_BIND,NULL));
    uint64_t selected=device_mount(AT_FDCWD,"fuse");
    assert(selected!=device_mount(AT_FDCWD,"/dev/fuse"));
    int pair[2],pins[6];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    for (int i=0;i<6;i+=3) {
        pins[i]=open("fuse",(i ? O_RDWR : O_PATH)|O_CLOEXEC); assert(pins[i]>=0);
        pins[i+1]=dup(pins[i]); assert(pins[i+1]>=0);
        send_device(pair[0],pins[i]);
        pins[i+2]=receive_device(pair[1]);
    }
    assert(!close(pair[0]) && !close(pair[1]));
    for (int i=0;i<6;++i) assert(device_mount(pins[i],"")==selected);
    assert(!umount2("fuse",MNT_DETACH));
    assert(device_mount(AT_FDCWD,"fuse")!=selected);
    /* A new bind at the same name must not take over previously opened descriptions. */
    assert(!mount("/dev/fuse","fuse",NULL,MS_BIND,NULL));
    assert(device_mount(AT_FDCWD,"fuse")!=selected);
    for (int i=0;i<6;++i) {
        assert(device_mount(pins[i],"")==selected && !close(pins[i]));
    }
    assert(!umount2("fuse",MNT_DETACH) && !unlink("fuse"));
}

static void pin_device(const char *path,const struct stat *expected,int remount) {
    for (int i=0;i<2;++i) {
        int pin=open(path,O_PATH|O_CLOEXEC|(i ? O_NOFOLLOW : 0));
        assert(pin>=0 && (md_test_status_flags(pin)&O_PATH) && fcntl(pin,F_GETFD)==FD_CLOEXEC);
        same(pin,expected);
        if (remount) {
            char proc[64]; snprintf(proc,sizeof(proc),"/proc/self/fd/%d",pin);
            assert(!mount(NULL,proc,NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
            assert(!mount(NULL,proc,NULL,MS_BIND|MS_REMOUNT,NULL));
        }
        assert(!close(pin));
    }
}

static void bind_device(const char *root,const char *name) {
    char source[64],proc[64];
    snprintf(source,sizeof(source),"/dev/%s",name);
    struct stat original,bound;
    assert(!stat(source,&original) && S_ISCHR(original.st_mode));
    pin_device(source,&original,0);
    if (!strcmp(name,"full")) {
        int fd=open(source,O_RDWR|O_NOCTTY); assert(fd>=0);
        full_io(fd); assert(!close(fd));
    }
    assert(!mknod(name,S_IFREG|0600,0));
    int target=open(name,O_PATH); assert(target>=0);
    snprintf(proc,sizeof(proc),"/proc/self/fd/%d",target);
    assert(!mount(source,proc,NULL,MS_BIND,NULL) && !close(target));
    assert(!stat(name,&bound) && S_ISCHR(bound.st_mode) && bound.st_rdev==original.st_rdev);
    pin_device(name,&bound,1);

    char *path;
    int size=asprintf(&path,"%s/%s",root,name);
    assert(size>0 && !symlink(path,"link"));
    int link=open("link",O_PATH|O_NOFOLLOW); struct stat st;
    assert(link>=0 && !fstat(link,&st) && S_ISLNK(st.st_mode));
    char *value=malloc(size+1); assert(value);
    assert(readlinkat(link,"",value,size+1)==size && !memcmp(path,value,size));
    free(value); free(path);
    assert(!close(link) && !unlink("link"));

    /* This launch has no controlling terminal. Only the tty mount is under test. */
    if (strcmp(name,"tty")) {
        int fd=open(name,O_RDWR|O_NOCTTY); assert(fd>=0);
        same(fd,&bound);
        char data[8];
        if (!strcmp(name,"null")) {
            assert(write(fd,"discard",7)==7 && read(fd,data,sizeof(data))==0);
        } else if (!strcmp(name,"full")) full_io(fd);
        else {
            memset(data,1,sizeof(data));
            assert(read(fd,data,sizeof(data))==sizeof(data));
            if (!strcmp(name,"zero")) assert(!memcmp(data,(char[8]){0},sizeof(data)));
        }
        assert(!close(fd));
    }
}

static void creation_authority(void) {
    assert(prctl(PR_CAPBSET_READ,CAP_MKNOD,0,0,0)==1);
    const mode_t kinds[]={S_IFCHR,S_IFBLK};
    const dev_t devices[]={makedev(1,3),makedev(7,0)};
    struct stat st;
    for (unsigned i=0;i<2;++i) {
        assert(!mknod("logical",kinds[i]|0600,devices[i]));
        assert(!stat("logical",&st) && (st.st_mode&S_IFMT)==kinds[i] && st.st_rdev==devices[i]);
        assert(!unlink("logical"));
    }
    assert(!mknod("regular",S_IFREG|0600,0) && !stat("regular",&st) && S_ISREG(st.st_mode));
    assert(!mknod("fifo",S_IFIFO|0600,0) && !stat("fifo",&st) && S_ISFIFO(st.st_mode));
    assert(!unlink("regular") && !unlink("fifo") && !chmod(".",0777));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!setuid(123));
        assert(!mknod("writable",S_IFREG|0600,0) && !unlink("writable"));
        assert(mknod("unprivileged",S_IFCHR|0600,makedev(1,3))<0 && errno==EPERM);
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: the launcher deadline bounds the permission probe. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
}

int test_device_bind_guest(const char *base) {
    assert(!unshare(CLONE_NEWNS));
    char *root;
    assert(asprintf(&root,"%s/devices-XXXXXX",base)>0 && mkdtemp(root) && !chdir(root));
    typed_bind();
    const char *names[]={"full","null","zero","random","urandom","tty"};
    for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) bind_device(root,names[i]);
    int retained=open("null",O_RDWR); assert(retained>=0);
    assert(!mount(NULL,"null",NULL,MS_BIND|MS_REMOUNT|MS_NODEV,NULL));
    assert(open("null",O_RDWR)<0 && errno==EACCES);
    int path=open("null",O_PATH); assert(path>=0 && !close(path));
    for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
        struct stat st;
        assert(!umount2(names[i],MNT_DETACH) && !stat(names[i],&st) && S_ISREG(st.st_mode));
        assert(!unlink(names[i]));
    }
    char byte;
    assert(write(retained,"x",1)==1 && read(retained,&byte,1)==0 && !close(retained));
    creation_authority();
    assert(!chdir("/") && !rmdir(root));
    free(root);
    puts("PASS guest device binds: retained mounts, proc-FD remounts, SCM_RIGHTS, IO, nodev and creation authority");
    return 0;
}

int test_device_nodes_guest(void) {
    alarm(45);
    assert(!unshare(CLONE_NEWNS));
    assert(!mkdir("/tmp/devices",0700));
    assert(!mount("none","/tmp/devices","tmpfs",0,NULL));
    const char *root="/tmp/devices";
    assert(!chdir(root));
    assert(!mknod("null",S_IFCHR|0666,makedev(1,3)));
    struct stat original;
    assert(!stat("null",&original) && S_ISCHR(original.st_mode) && original.st_rdev==makedev(1,3));
    int fd=open("null",O_RDWR|O_CLOEXEC); if (fd<0) perror("logical null open"); assert(fd>=0);
    same(fd,&original);
    char data[32]; assert(read(fd,data,sizeof(data))==0 && write(fd,"test",4)==4);
    int copy=dup(fd); assert(copy>=0); same(copy,&original);
    assert(!link("null","alias") && !rename("null","renamed"));
    assert(!unlink("renamed"));
    same(fd,&original);
    char path[64]; snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
    int again=open(path,O_RDWR); assert(again>=0); same(again,&original); close(again);
    device_transfer(fd,copy,&original);
    assert(!fchmod(fd,0600)); assert(!stat("alias",&original) && (original.st_mode&0777)==0600);
    same(copy,&original);
    assert(!mknod("zero",S_IFCHR|0666,makedev(1,5)));
    int zero=open("zero",O_RDONLY); assert(zero>=0);
    memset(data,1,sizeof(data)); assert(read(zero,data,sizeof(data))==sizeof(data));
    for (unsigned i=0;i<sizeof(data);++i) assert(!data[i]);
    close(zero);
    assert(!mknod("full",S_IFCHR|0666,makedev(1,7)));
    int full=open("full",O_RDWR|O_NOFOLLOW); assert(full>=0);
    int full_path=open("full",O_PATH|O_CLOEXEC); assert(full_path>=0);
    struct stat full_st;
    assert(!stat("full",&full_st)); same(full,&full_st); full_io(full);
    int full_copy=dup(full); assert(full_copy>=0); full_io(full_copy); close(full_copy);
    assert(!link("full","full-alias"));
    snprintf(path,sizeof(path),"/proc/self/fd/%d",full);
    again=open(path,O_RDWR); assert(again>=0); same(again,&full_st); full_io(again); close(again);
    device_transfer(full,-1,&full_st);
    assert(!fchmod(full,0600)); assert(!stat("full-alias",&full_st)); same(full,&full_st);
    assert(!unlink("full")); full_io(full);
    same(full_path,&full_st);
    close(full_path);
    int canonical=open("/dev/full",O_RDWR|O_NOFOLLOW); assert(canonical>=0);
    full_io(canonical); close(canonical);
    assert(!mknod("unknown",S_IFCHR|0600,makedev(240,123)));
    assert(open("unknown",O_RDONLY)<0 && errno==ENXIO);
    int unknown=open("unknown",O_PATH); assert(unknown>=0); close(unknown);
    assert(!mknod("block",S_IFBLK|0600,makedev(8,0)));
    assert(open("block",O_RDONLY)<0 && errno==ENXIO);
    assert(!mknod("whiteout",S_IFCHR|0600,0));
    assert(!stat("whiteout",&original) && S_ISCHR(original.st_mode) && !original.st_rdev);
    assert(open("whiteout",O_RDONLY)<0 && errno==ENXIO);
    assert(!mount(NULL,root,NULL,MS_REMOUNT|MS_NODEV,NULL));
    assert(open("alias",O_RDONLY)<0 && errno==EACCES);
    assert(open("full-alias",O_RDONLY)<0 && errno==EACCES);
    full_io(full); close(full);
    int pin=open("alias",O_PATH); assert(pin>=0); close(pin);
    assert(write(fd,"x",1)==1); close(fd); close(copy);
    assert(!mount(NULL,root,NULL,MS_REMOUNT,NULL));
    assert(!chmod(root,0777));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!setuid(1234));
        assert(open("full-alias",O_RDONLY)<0 && errno==EACCES);
        assert(mknod("forbidden",S_IFCHR|0666,makedev(1,3))<0 && errno==EPERM);
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: the alarm bounds the unprivileged child's exit. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!chdir("/") && !umount2(root,0) && !rmdir(root));
    puts("PASS guest device nodes: native IO, metadata, aliases, SCM_RIGHTS, unknown devices, permissions and nodev");
    return 0;
}
