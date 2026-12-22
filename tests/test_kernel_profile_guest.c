#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/close_range.h>
#include <pthread.h>
#include "../src/statx_abi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

struct socket_table_case { int shared[2],other[2],split; };
static void *socket_table_worker(void *arg) {
    struct socket_table_case *c=arg;
    int fd=c->shared[0];
    if (c->split) {
        assert(!syscall(SYS_close_range,(unsigned)fd,(unsigned)fd,CLOSE_RANGE_UNSHARE));
        assert(dup3(c->other[0],fd,O_CLOEXEC)==fd);
    }
    char byte;
    struct iovec iov={&byte,1};
    union { struct cmsghdr header; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=&control,.msg_controllen=sizeof(control)};
    assert(recvmsg(fd,&msg,MSG_DONTWAIT)==1 && byte==(c->split ? 'b' : 'a') && !msg.msg_controllen);
    msg.msg_controllen=sizeof(control);
    control.header=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(fd)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    memcpy(CMSG_DATA(&control.header),&fd,sizeof(fd));
    assert(sendmsg(fd,&msg,MSG_NOSIGNAL)==1);
    return NULL;
}
static void socket_table_capture(int split) {
    struct socket_table_case c={.split=split};
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,c.shared));
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,c.other));
    assert(send(c.shared[1],"a",1,0)==1 && send(c.other[1],"b",1,0)==1);
    pthread_t worker;
    assert(!pthread_create(&worker,NULL,socket_table_worker,&c) && !pthread_join(worker,NULL));
    char byte;
    struct iovec iov={&byte,1};
    union { struct cmsghdr header; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=&control,.msg_controllen=sizeof(control)};
    int peer=split ? c.other[1] : c.shared[1];
    assert(recvmsg(peer,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC)==1 && byte==(split ? 'b' : 'a'));
    struct cmsghdr *h=CMSG_FIRSTHDR(&msg);
    assert(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd,CMSG_DATA(h),sizeof(fd));
    assert(fcntl(fd,F_GETFD)==FD_CLOEXEC && send(fd,"x",1,0)==1);
    assert(recv(peer,&byte,1,MSG_DONTWAIT)==1 && byte=='x');
    assert(recv(split ? c.shared[0] : c.other[0],&byte,1,MSG_DONTWAIT)==1 && byte==(split ? 'a' : 'b'));
    close(fd);
    for (unsigned i=0;i<2;++i) { close(c.shared[i]); close(c.other[i]); }
}

/* A secure loader repairs standard descriptors before main. Service channels
 * must not take the first hole, or a later one, even for O_PATH results. */
struct cold_request { const char *path; int flags,fd; };
static void *cold_open_peer(void *context) {
    struct cold_request *request=context;
    request->fd=open(request->path,request->flags);
    if (request->fd<0) _exit(100+errno);
    return NULL;
}
static void cold_open(unsigned first,int flags,int shared) {
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        assert(!syscall(SYS_close_range,first,~0U,0));
        for (unsigned i=first;i<5;++i) {
            int mode=flags&O_PATH ? O_PATH : i ? O_RDONLY : O_WRONLY;
            struct cold_request request={i ? "/dev/null" : "/dev/full",mode|O_NOFOLLOW|flags,-1};
            if (shared && i==first) {
                /* The next open must find the slot immediately after the
                 * peer's file, not a helper socket left after thread exit. */
                pthread_t peer;
                assert(!pthread_create(&peer,NULL,cold_open_peer,&request));
                assert(!pthread_join(peer,NULL));
            } else cold_open_peer(&request);
            int fd=request.fd;
            if (fd!=(int)i) _exit(fd<80 ? 10+fd : 90);
            struct stat st;
            assert(fcntl(fd,F_GETFD)==(flags&O_CLOEXEC ? FD_CLOEXEC : 0));
            assert((fcntl(fd,F_GETFL)&(O_ACCMODE|O_PATH))==mode);
            assert(!fstat(fd,&st));
            assert(S_ISCHR(st.st_mode) && st.st_rdev==makedev(1,i ? 3 : 7));
        }
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: the fixture alarm bounds child termination. */
    assert(waitpid(pid,&status,0)==pid);
    if (status) fprintf(stderr,"cold open first=%u flags=%#x shared=%d status=%#x exit=%d\n",
        first,flags,shared,status,WEXITSTATUS(status));
    assert(!status);
}

int test_cold_open(void) {
    for (unsigned first=0;first<=3;++first) cold_open(first,0,0);
    cold_open(3,O_PATH|O_CLOEXEC,0);
    cold_open(0,O_PATH,0);
    cold_open(3,O_PATH|O_CLOEXEC,1);
    cold_open(0,O_PATH,1);
    puts("PASS cold open: lowest slots, flags and retained devices across thread exit");
    return 0;
}

int test_kernel_profile_guest(void) {
    alarm(30);
    assert(!getenv("SHROOT_TEST_KERNEL_PROFILE"));
    assert(!prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0));
    test_cold_open();
    socket_table_capture(0);
    socket_table_capture(1);
    const char *path="/tmp/kernel-profile-file";
    int fd=open(path,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    int copy=dup(fd); assert(copy>=0 && !fcntl(copy,F_GETFD));
    assert(!syscall(SYS_close_range,(unsigned)copy,(unsigned)copy,CLOSE_RANGE_CLOEXEC));
    assert(fcntl(copy,F_GETFD)==FD_CLOEXEC && !close(copy));
    assert(!syscall(452 /* fchmodat2 */,AT_FDCWD,path,0640,0));
    struct stat value; assert(!fstat(fd,&value) && (value.st_mode&0777)==0640);
    assert(!syscall(452,fd,"",0600,AT_EMPTY_PATH));
    assert(!fstat(fd,&value) && (value.st_mode&0777)==0600);
    close(fd); assert(!unlink(path));
    int process=(int)syscall(SYS_pidfd_open,getpid(),0); assert(process>=0);
    int ns=ioctl(process,0xff09 /* PIDFD_GET_USER_NAMESPACE */,0); assert(ns>=0);
    close(ns); close(process);
    struct md_statx metadata;
    assert(!syscall(SYS_statx,AT_FDCWD,"/",0,STATX_BASIC_STATS|STATX_MNT_ID|0x4000,&metadata));
    assert((metadata.stx_mask&STATX_MNT_ID) && !(metadata.stx_mask&0x4000));
    /* Guest filters must remain independent of the host test filter. */
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        execl("/bin/test","test","kernel-profile-child",NULL); _exit(127);
    }
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS kernel profile guest: metadata, namespaces, statx and independent no_new_privs");
    return 0;
}
int test_kernel_profile_child(void) {
    assert(!getenv("SHROOT_TEST_KERNEL_PROFILE"));
    assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
    return 0;
}
