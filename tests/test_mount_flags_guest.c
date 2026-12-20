#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static void remount(const char *path, unsigned long flags) {
    assert(!mount(NULL,path,NULL,MS_REMOUNT|MS_BIND|flags,NULL));
}
static void drop_identity(void) {
    assert(!setgroups(0,NULL));
    assert(!setresgid(1000,1000,1000) && !setresuid(1000,1000,1000));
}
static void elevated(int fd, int expected, const char *path) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        drop_identity();
        char value[32]; snprintf(value,sizeof(value),"%d",expected);
        char *argv[]={"test","mount-flags","identity",value,NULL};
        char *envp[]={NULL};
        if (fd>=0) syscall(SYS_execveat,fd,"",argv,envp,AT_EMPTY_PATH);
        else execve(path,argv,envp);
        perror("mount flags exec"); _exit(1);
    }
    /* EVENT_WAIT: exact child completion; the fixture alarm bounds a missing
     * exec or exit without interpreting delay as successful admission. */
    int status; assert(waitpid(child,&status,0)==child);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
}
static void nosuid(void) {
    assert(!chmod("/",0755) && !chmod("/bin",0755) && !chmod("/bin/test",0755));
    assert(!mkdir("/alias",0755));
    assert(!mount("/bin","/alias",NULL,MS_BIND,NULL));
    const char *attribute="user.image-source";
    assert(!setxattr("/bin/test",attribute,"elf",3,0));
    int retained=open("/alias/test",O_RDONLY);
    if (retained<0) perror("open admitted ELF through bind");
    assert(retained>=0);
    char value[3];
    assert(fgetxattr(retained,attribute,value,sizeof(value))==3 && !memcmp(value,"elf",3));
    assert(!removexattr("/bin/test",attribute));
    assert(fgetxattr(retained,attribute,value,sizeof(value))<0 && errno==ENODATA);
    /* A sealed copy fixes the bytes, not permission to execute its source. */
    assert(!chmod("/bin/test",0644));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        drop_identity();
        char *args[]={"test","mount-flags","identity","0",NULL}, *envp[]={NULL};
        assert(execve("/bin/test",args,envp)==-1 && errno==EACCES);
        assert(execve("/alias/test",args,envp)==-1 && errno==EACCES);
        assert(syscall(SYS_execveat,retained,"",args,envp,AT_EMPTY_PATH)==-1 && errno==EACCES);
        _exit(37);
    }
    /* EVENT_WAIT: only the original image can report all three denials. */
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==37);
    assert(!chmod("/bin/test",0111));
    elevated(retained,0,NULL);
    assert(!chmod("/bin/test",0755));
    puts("PASS admitted ELF: live execute permission across path, mount alias and retained FD");
    elevated(-1,0,"/alias/test");
    remount("/alias",MS_NOSUID);
    elevated(-1,1000,"/alias/test");
    elevated(retained,1000,NULL);
    elevated(-1,0,"/bin/test");
    remount("/alias",0);
    elevated(retained,0,NULL);
    remount("/",MS_NOSUID);
    elevated(-1,1000,"/bin/test");
    elevated(-1,0,"/alias/test");
    remount("/",0);
    close(retained); assert(!umount2("/alias",0));
    puts("PASS nosuid: admitted ELF, path/fd exec, live remount and independent bind policy");
}
static void nodev(void) {
    int original=open("/attached/null",O_RDWR); assert(original>=0);
    int path=open("/attached/null",O_PATH); assert(path>=0);
    char link[64]; snprintf(link,sizeof(link),"/proc/self/fd/%d",path);
    remount("/attached",MS_NODEV);
    assert(open("/attached/null",O_RDONLY)<0 && errno==EACCES);
    assert(open(link,O_RDWR)<0 && errno==EACCES);
    int still_path=open("/attached/null",O_PATH); assert(still_path>=0); close(still_path);
    assert(write(original,"x",1)==1);
    char byte; assert(!read(original,&byte,1));
    assert(!mkdir("/device-alias",0755));
    assert(!mount("/attached","/device-alias",NULL,MS_BIND,NULL));
    assert(open("/device-alias/null",O_RDWR)<0 && errno==EACCES);
    remount("/device-alias",0);
    int alias=open("/device-alias/null",O_RDWR); assert(alias>=0); close(alias);
    assert(open("/attached/null",O_RDWR)<0 && errno==EACCES);
    remount("/attached",0);
    int reopened=open(link,O_RDWR); assert(reopened>=0); close(reopened);
    close(path); close(original); assert(!umount2("/device-alias",0));
    assert(!rmdir("/device-alias"));
    puts("PASS nodev: path, O_PATH, proc reopen, retained IO and independent bind policy");
}
static void denied_writer(const char *file,int flags,int expected) {
    int fd=open(file,flags,0600), error=errno;
    if (fd>=0 || error!=expected)
        fprintf(stderr,"open %s (0x%x): fd=%d errno=%d expected=%d\n",file,flags,fd,error,expected);
    assert(fd<0 && error==expected);
}
static void readonly_creation(const char *root, const char *file, const char *absent) {
    int pin=open(file,O_PATH|O_CLOEXEC); assert(pin>=0);
    char link[64]; snprintf(link,sizeof(link),"/proc/self/fd/%d",pin);
    denied_writer(file,O_WRONLY,EACCES);
    remount(root,MS_RDONLY);
    assert(mkdir(root,0755)<0 && errno==EEXIST);
    assert(symlink("unused",file)<0 && errno==EEXIST);
    assert(mkfifo(file,0600)<0 && errno==EEXIST);
    assert(open(file,O_CREAT|O_EXCL|O_RDONLY,0600)<0 && errno==EEXIST);
    denied_writer(file,O_CREAT|O_EXCL|O_WRONLY,EEXIST);
    denied_writer(file,O_WRONLY,EROFS);
    denied_writer(file,O_CREAT|O_RDWR,EROFS);
    denied_writer(link,O_WRONLY,EROFS);
    int fd=open(file,O_CREAT|O_RDONLY,0600); assert(fd>=0);
    int other=open(link,O_RDONLY); assert(other>=0);
    char byte;
    assert(read(fd,&byte,1)==1 && byte==0x7f);
    assert(lseek(other,0,SEEK_CUR)==0);
    assert((fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDONLY);
    assert((fcntl(other,F_GETFL)&O_ACCMODE)==O_RDONLY);
    close(fd); close(other);
    assert(open(absent,O_CREAT|O_RDONLY,0600)<0 && errno==EROFS);
    assert(mkdir(absent,0755)<0 && errno==EROFS);
    assert(open(absent,O_RDONLY)<0 && errno==ENOENT);
    remount(root,0);
    denied_writer(link,O_WRONLY,EACCES);
    close(pin);
}
static void path_open_flags(void) {
    const unsigned flags=O_PATH|O_CREAT|O_EXCL|O_TRUNC;
    const char *path="/alias/probe-link";
    int fd=syscall(SYS_openat,AT_FDCWD,path,flags,0600);
    assert(fd>=0 && fcntl(fd,F_GETFL)==O_PATH);
    struct stat target,pin;
    assert(!stat("/bin/probe",&target) && !fstat(fd,&pin));
    assert(target.st_ino==pin.st_ino && target.st_dev==pin.st_dev && pin.st_size==1);
    close(fd);
    fd=syscall(SYS_openat,AT_FDCWD,path,flags|O_NOFOLLOW,0600);
    assert(fd>=0 && !fstat(fd,&pin) && S_ISLNK(pin.st_mode)); close(fd);
    assert(syscall(SYS_openat,AT_FDCWD,"/alias/missing",flags,0600)<0 && errno==ENOENT);
    struct open_how how={.flags=flags};
    assert(syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof(how))<0 && errno==EINVAL);
    puts("PASS path opens: ignored creation flags, final symlink and strict openat2");
}
static void readonly_access(void) {
    int file=open("/bin/probe",O_CREAT|O_EXCL|O_WRONLY,0600);
    assert(file>=0 && write(file,"x",1)==1); close(file);
    assert(!symlink("probe","/bin/probe-link"));
    assert(!mkfifo("/bin/pipe",0600));
    assert(!mount("/bin","/alias",NULL,MS_BIND,NULL));
    int pin=open("/alias/probe",O_PATH|O_CLOEXEC);
    assert(pin>=0 && !syscall(SYS_faccessat2,pin,"",W_OK,AT_EMPTY_PATH));
    remount("/alias",MS_RDONLY);
    path_open_flags();
    assert(!access("/bin/probe",W_OK) && !access("/alias/probe",R_OK));
    assert(!access("/alias/pipe",W_OK));
    assert(access("/alias/probe",W_OK)<0 && errno==EROFS);
    assert(access("/alias",W_OK)<0 && errno==EROFS);
    assert(syscall(SYS_faccessat2,pin,"",W_OK,AT_EMPTY_PATH)<0 && errno==EROFS);
    remount("/alias",0);
    assert(!syscall(SYS_faccessat2,pin,"",W_OK,AT_EMPTY_PATH));
    remount("/",MS_RDONLY);
    assert(access("/bin/probe",W_OK)<0 && errno==EROFS);
    assert(!access("/alias/probe",W_OK) && !access("/bin/pipe",W_OK));
    remount("/",0);
    close(pin);
    assert(!umount2("/alias",0));
    assert(!unlink("/bin/pipe") && !unlink("/bin/probe-link") && !unlink("/bin/probe"));
    puts("PASS write access: base/bind policy, retained O_PATH across remount and FIFO exception");
}
static void device_remount(void) {
    const char *devices[]={"/dev/fuse","/dev/kmsg"};
    const char *target="/control-alias";
    for (unsigned i=0;i<sizeof(devices)/sizeof(*devices);++i) {
        int placeholder=open(target,O_CREAT|O_EXCL|O_WRONLY,0600); assert(placeholder>=0); close(placeholder);
        assert(!mount(devices[i],target,NULL,MS_BIND,NULL));
        int fd=open(target,O_PATH|O_CLOEXEC); assert(fd>=0);
        struct stat st; assert(!fstat(fd,&st) && st.st_blksize==getpagesize());
        char link[64]; snprintf(link,sizeof(link),"/proc/self/fd/%d",fd);
        const char *copy="/control-copy";
        placeholder=open(copy,O_CREAT|O_EXCL|O_WRONLY,0600); assert(placeholder>=0); close(placeholder);
        assert(!mount(link,copy,NULL,MS_BIND,NULL));
        for (unsigned indirect=0;indirect<2;++indirect) {
            const char *path=indirect ? link : target;
            int result=mount(NULL,path,NULL,MS_REMOUNT|MS_BIND|MS_RDONLY|MS_NOSUID|MS_NODEV,NULL);
            if (result) fprintf(stderr,"device remount %s via %s: %s\n",devices[i],path,strerror(errno));
            assert(!result);
            int opened=open(target,O_RDWR), error=errno;
            if (opened>=0 || error!=EACCES) fprintf(stderr,"device nodev %s: fd=%d error=%d\n",devices[i],opened,error);
            assert(opened<0 && error==EACCES);
            remount(path,MS_RDONLY);
            assert(!access(target,W_OK));
            assert(open(target,O_RDWR|O_CREAT|O_EXCL,0600)<0 && errno==EEXIST);
            opened=open(target,O_RDWR|O_CREAT|O_TRUNC,0600); assert(opened>=0); close(opened);
            remount(path,0);
        }
        close(fd); assert(!umount2(target,0)); assert(!unlink(target));
        fd=open(copy,O_RDWR); assert(fd>=0); close(fd);
        assert(!umount2(copy,0)); assert(!unlink(copy));
    }
    puts("PASS control device remount: pathname, O_PATH/proc alias and bind retain mount policy");
}
static void readonly(void) {
    readonly_access();
    readonly_creation("/","/bin/test","/absent-root-node");
    assert(!mount("/bin","/alias",NULL,MS_BIND,NULL));
    readonly_creation("/alias","/alias/test","/alias/absent-node");
    assert(!umount2("/alias",0));
    puts("PASS readonly create: existing-name errors, read-only O_CREAT and absent-node rejection on base/bind");
}
static void noexec(void) {
    assert(!mount("/bin","/alias",NULL,MS_BIND,NULL));
    int retained=open("/alias/test",O_RDONLY); assert(retained>=0);
    size_t page=(size_t)getpagesize();
    void *allowed=mmap(NULL,page,PROT_READ,MAP_PRIVATE,retained,0); assert(allowed!=MAP_FAILED);
    remount("/alias",MS_NOEXEC);
    assert(access("/alias/test",X_OK)<0 && errno==EACCES);
    assert(!access("/alias",X_OK));
    assert(!access("/bin/test",X_OK));
    char *argv[]={"test",NULL}, *envp[]={NULL};
    assert(execve("/alias/test",argv,envp)<0 && errno==EACCES);
    assert(syscall(SYS_execveat,retained,"",argv,envp,AT_EMPTY_PATH)<0 && errno==EACCES);
    assert(mmap(NULL,page,PROT_READ|PROT_EXEC,MAP_PRIVATE,retained,0)==MAP_FAILED && errno==EPERM);
    void *blocked=mmap(NULL,3*page,PROT_READ,MAP_PRIVATE,retained,0); assert(blocked!=MAP_FAILED);
    assert(mprotect(blocked,page,PROT_READ|PROT_EXEC)<0 && errno==EACCES);
    assert(!mprotect(allowed,page,PROT_READ|PROT_EXEC));
    remount("/alias",0);
    assert(mprotect(blocked,page,PROT_READ|PROT_EXEC)<0 && errno==EACCES);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(mprotect(blocked,page,PROT_READ|PROT_EXEC)<0 && errno==EACCES);
        assert(!munmap(blocked,3*page)); _exit(0);
    }
    /* EVENT_WAIT: exact child completion; alarm cancels a stalled fork. */
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(mprotect(blocked,page,PROT_EXEC)<0 && errno==EACCES);
    void *middle=(char *)blocked+page;
    assert(mmap(middle,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0)==middle);
    assert(!mprotect(middle,page,PROT_READ|PROT_EXEC));
    assert(mprotect(blocked,page,PROT_EXEC)<0 && errno==EACCES);
    assert(mprotect((char *)blocked+2*page,page,PROT_EXEC)<0 && errno==EACCES);
    void *destination=mmap(NULL,page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); assert(destination!=MAP_FAILED);
    assert(mremap(blocked,page,page,MREMAP_MAYMOVE|MREMAP_FIXED,destination)==destination);
    assert(mprotect(destination,page,PROT_EXEC)<0 && errno==EACCES);
    assert(!munmap(destination,page));
    assert(!munmap(middle,2*page) && !munmap(allowed,page));
    void *next=mmap(NULL,page,PROT_READ|PROT_EXEC,MAP_PRIVATE,retained,0); assert(next!=MAP_FAILED);
    assert(!munmap(next,page));
    close(retained); assert(!umount2("/alias",0));
    remount("/",MS_NOEXEC);
    assert(access("/bin/test",X_OK)<0 && errno==EACCES);
    assert(execve("/bin/test",argv,envp)<0 && errno==EACCES);
    remount("/",0);
    puts("PASS noexec: exec/access, retained FD, mmap/mprotect, remount, fork, split/replacement and mremap");
}
enum { RIGHTS_MAX=253 };
static ssize_t send_rights(int socket,const int *fds,unsigned count) {
    union { struct cmsghdr align; char bytes[CMSG_SPACE(RIGHTS_MAX*sizeof(int))]; } control={0};
    assert(count && count<=RIGHTS_MAX);
    char byte='r';
    struct iovec data={&byte,1};
    struct msghdr message={.msg_iov=&data,.msg_iovlen=1,
        .msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS; header->cmsg_len=CMSG_LEN(count*sizeof(int));
    memcpy(CMSG_DATA(header),fds,count*sizeof(int));
    return sendmsg(socket,&message,0);
}
/* A host may admit O_PATH yet discard that right on receipt. Compare the
 * actual attachment with its native control, including a usable prefix. */
static void attachment_rights(const char *path,int expected) {
    int channel[2],p[2],directory=open(path,O_PATH|O_DIRECTORY|O_CLOEXEC);
    assert(directory>=0 && !socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK,0,channel));
    assert(!pipe2(p,O_NONBLOCK|O_CLOEXEC));
    int truncated=-1;
    const unsigned counts[]={1,3,RIGHTS_MAX,1};
    for (unsigned round=0;round<sizeof(counts)/sizeof(*counts);++round) {
        int fds[RIGHTS_MAX];
        unsigned count=counts[round];
        for (unsigned i=0;i<count;++i) fds[i]=p[1];
        unsigned prefix=round==0 ? 0 : 1;
        if (prefix<count) fds[prefix]=directory;
        if (count==RIGHTS_MAX) {
            /* Even an undeliverable prefix must not hide an invalid final FD. */
            fds[count-1]=-1;
            assert(send_rights(channel[0],fds,count)==-1 && errno==EBADF);
            fds[count-1]=p[1];
        }
        assert(send_rights(channel[0],fds,count)==1);
        for (int peek=1;peek>=0;--peek) {
            union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(fds))]; } control={0};
            char byte=0;
            struct iovec data={&byte,1};
            struct msghdr message={.msg_iov=&data,.msg_iovlen=1,
                .msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
            assert(recvmsg(channel[1],&message,MSG_CMSG_CLOEXEC|(peek ? MSG_PEEK : 0))==1 && byte=='r');
            if (truncated<0) {
                truncated=!!(message.msg_flags&MSG_CTRUNC);
                assert(expected<0 || truncated==expected);
            }
            int cut=prefix<count && truncated;
            assert(!!(message.msg_flags&MSG_CTRUNC)==cut && !(message.msg_flags&MSG_TRUNC));
            unsigned accepted=cut ? prefix : count;
            struct cmsghdr *h=CMSG_FIRSTHDR(&message);
            if (!accepted) { assert(!h && !message.msg_controllen); continue; }
            assert(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS
                && h->cmsg_len==CMSG_LEN(accepted*sizeof(int)) && !CMSG_NXTHDR(&message,h));
            for (unsigned i=0;i<accepted;++i) {
                int fd; memcpy(&fd,CMSG_DATA(h)+i*sizeof(fd),sizeof(fd));
                assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
                if (fds[i]==directory) {
                    struct stat a,b; assert(!fstat(fd,&a) && !fstat(directory,&b));
                    int flags=fcntl(fd,F_GETFL);
                    assert(a.st_dev==b.st_dev && a.st_ino==b.st_ino && flags>=0 && (flags&O_PATH));
                } else assert(write(fd,"p",1)==1 && read(p[0],&byte,1)==1 && byte=='p');
                assert(!close(fd));
            }
        }
    }
    close(directory); close(p[1]); close(channel[0]); close(channel[1]);
    char byte; assert(!read(p[0],&byte,1)); close(p[0]);
    printf("PASS mount rights: truncated=%d, prefix, peek and reuse\n",truncated);
}
static void noexec_transfer(void) {
    assert(!mount("/bin","/alias",NULL,MS_BIND,NULL));
    remount("/alias",MS_NOEXEC);
    int fd=open("/alias/test",O_RDONLY); assert(fd>=0);
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t child=fork(); assert(child>=0);
    char byte='r';
    if (!child) {
        close(channel[0]); close(fd);
        assert(!unshare(CLONE_NEWNS));
        remount("/alias",0);
        assert(!access("/alias/test",X_OK));
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        };
        struct sock_fprog filter={.len=sizeof(code)/sizeof(*code),.filter=code};
        assert(!prctl(PR_SET_DUMPABLE,0) && !prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
        assert(syscall(SYS_getppid)<0 && errno==EACCES);
        assert(write(channel[1],&byte,1)==1);
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
        struct iovec data={&byte,1};
        struct msghdr message={.msg_iov=&data,.msg_iovlen=1,
            .msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
        /* EVENT_WAIT: sender publishes an origin from the other mount view;
         * the fixture alarm cancels a missing message, not namespace setup. */
        ssize_t received=recvmsg(channel[1],&message,MSG_CMSG_CLOEXEC);
        if (received!=1 || (message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)))
            fprintf(stderr,"noexec receive: result=%zd errno=%d flags=%x\n",received,errno,message.msg_flags);
        assert(received==1 && !(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));
        struct cmsghdr *header=CMSG_FIRSTHDR(&message);
        assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_RIGHTS
            && header->cmsg_len==CMSG_LEN(sizeof(int)));
        memcpy(&fd,CMSG_DATA(header),sizeof(fd));
        /* EVENT_WAIT: sender has detached the mount and closed its descriptor. */
        assert(read(channel[1],&byte,1)==1 && byte=='g');
        size_t page=(size_t)getpagesize();
        assert(mmap(NULL,page,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,0)==MAP_FAILED && errno==EPERM);
        void *blocked=mmap(NULL,page,PROT_READ,MAP_PRIVATE,fd,0); assert(blocked!=MAP_FAILED);
        close(fd);
        assert(mprotect(blocked,page,PROT_READ|PROT_EXEC)<0 && errno==EACCES);
        assert(!munmap(blocked,page));
        fd=open("/alias/test",O_RDONLY); assert(fd>=0);
        void *allowed=mmap(NULL,page,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,0); assert(allowed!=MAP_FAILED);
        assert(!munmap(allowed,page)); close(fd); close(channel[1]); _exit(0);
    }
    close(channel[1]);
    /* EVENT_WAIT: child has an independent mount policy and installed filter;
     * the fixture alarm bounds a missing readiness event. */
    assert(read(channel[0],&byte,1)==1);
    assert(send_rights(channel[0],&fd,1)==1);
    close(fd);
    int detached=umount2("/alias",MNT_DETACH);
    if (detached) perror("noexec detach");
    assert(!detached);
    assert(write(channel[0],"g",1)==1); close(channel[0]);
    /* EVENT_WAIT: receiver checks mapping policy after transfer; alarm bounds failure. */
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS noexec transfer: protected filtered receiver, independent mount, SCM_RIGHTS and detached origin");
}
int test_mount_flags_guest(int argc, char **argv) {
    setbuf(stdout,NULL); alarm(60);
    if (argc==4 && !strcmp(argv[2],"identity")) {
        assert(getuid()==1000 && geteuid()==(uid_t)atoi(argv[3]));
        return 0;
    }
    if (argc==3 && !strcmp(argv[2],"native")) { attachment_rights("/dev",-1); return 0; }
    nosuid(); nodev(); device_remount(); readonly(); noexec(); noexec_transfer();
    attachment_rights("/attached",argc==3 ? atoi(argv[2]) : -1);
    assert(!rmdir("/alias"));
    puts("PASS guest mount flags"); return 0;
}
