#define _GNU_SOURCE
#include "test_filter_count.h"
#include "test_fd_count.h"
#include "test_fd_capacity.h"
#include "test_watch_record.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include "test_fd_flags.h"
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <poll.h>
#include <sched.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "watch line=%d %s errno=%d\n", __LINE__, #x, errno); exit(1); } } while (0)
static char buffer[65536];
static ssize_t events(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    /* EVENT_WAIT: actual inotify readability; expiry fails the fixture. */
    CHECK(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN));
    ssize_t n = read(fd, buffer, sizeof(buffer));
    CHECK(n > 0); return n;
}
static int single(const void *data, size_t size, unsigned mask, const char *name) {
    struct md_test_watch_event e;
    if (!md_test_watch_single(data,size,&e)) {
        size_t at=0;
        while (md_test_watch_next(data,size,&at,&e))
            fprintf(stderr,"expected single %#x, got wd=%d mask=%#x name=%s\n",mask,e.wd,e.mask,e.name);
        CHECK(0);
    }
    CHECK(e.mask == mask && !e.cookie && !strcmp(e.name, name ? name : ""));
    CHECK(mask == IN_Q_OVERFLOW ? e.wd == -1 : e.wd > 0);
    return e.wd;
}
static int one(int fd, unsigned mask, const char *name) {
    size_t n = (size_t)events(fd);
    return single(buffer, n, mask, name);
}
static void create(const char *name) {
    int fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0600); CHECK(fd >= 0); CHECK(!close(fd));
}
static void empty_queue(int fd,const char *path,const char *phase) {
    ssize_t n=read(fd,buffer,sizeof(buffer));
    if (n>0) {
        struct md_test_watch_event event;
        size_t at=0;
        while (md_test_watch_next(buffer,n,&at,&event))
            fprintf(stderr,"%s: %s produced wd=%d mask=%#x\n",path,phase,event.wd,event.mask);
    }
    CHECK(n==-1 && errno==EAGAIN);
}
static void check_open_status(int file,int flags) {
    int status=md_test_status_flags(file);
    CHECK((status&(O_ACCMODE|O_NOFOLLOW|O_NONBLOCK))==flags);
    char path[64];
    snprintf(path,sizeof(path),"/proc/self/fdinfo/%d",file);
    int info=open(path,O_RDONLY|O_CLOEXEC); CHECK(info>=0);
    CHECK(md_test_fdinfo_flags(info)==(unsigned)status);
    CHECK(!close(info));
}
static void registration(const char *path) {
    create(path);
    int fd=inotify_init1(IN_NONBLOCK|IN_CLOEXEC); CHECK(fd>=0);
    int wd=inotify_add_watch(fd,path,IN_CLOSE_NOWRITE); CHECK(wd>0);
    empty_queue(fd,path,"registration");
    CHECK(inotify_add_watch(fd,path,IN_MASK_ADD|IN_CLOSE_WRITE|IN_OPEN)==wd);
    empty_queue(fd,path,"mask update");
    CHECK(inotify_add_watch(fd,path,IN_MASK_CREATE|IN_CLOSE)==-1 && errno==EEXIST);
    empty_queue(fd,path,"failed registration");
    CHECK(open(path,O_CREAT|O_EXCL|O_WRONLY,0600)==-1 && errno==EEXIST);
    empty_queue(fd,path,"exclusive create of an existing file");
    for (unsigned i=0;i<8;i++) {
        int flags=(i&1 ? O_WRONLY : O_RDONLY)|(i&2 ? O_NOFOLLOW : 0);
        int file=open(path,flags|O_CLOEXEC|(i&4 ? O_CREAT : 0),0600); CHECK(file>=0);
        CHECK(one(fd,IN_OPEN,NULL)==wd);
        int alias=dup(file); CHECK(alias>=0 && !close(file));
        empty_queue(fd,path,"open and nonfinal close");
        check_open_status(alias,flags);
        CHECK(!fcntl(alias,F_SETFL,O_NONBLOCK));
        check_open_status(alias,flags|O_NONBLOCK);
        empty_queue(fd,path,"status queries");
        CHECK(!close(alias) && one(fd,i&1 ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE,NULL)==wd);
        empty_queue(fd,path,"event consumption");
    }
    CHECK(inotify_add_watch(fd,path,IN_CLOSE_NOWRITE|IN_ONESHOT)==wd);
    empty_queue(fd,path,"one-shot registration");
    int file=open(path,O_RDONLY); CHECK(file>=0);
    empty_queue(fd,path,"one-shot open");
    CHECK(!close(file));
    size_t n=events(fd),at=0;
    struct md_test_watch_event e;
    CHECK(md_test_watch_next(buffer,n,&at,&e) && e.wd==wd && e.mask==IN_CLOSE_NOWRITE);
    if (at==n) { n=events(fd); at=0; }
    CHECK(md_test_watch_next(buffer,n,&at,&e) && e.wd==wd && e.mask==IN_IGNORED && at==n);
    CHECK(!close(fd) && !unlink(path));
}
static void one_close_per_watch(int watch,int parent,int child,const char *name,unsigned mask) {
    size_t length=(size_t)events(watch),at=0;
    unsigned seen=0,count=0;
    struct md_test_watch_event event;
    while (md_test_watch_next(buffer,length,&at,&event)) {
        CHECK(event.mask==mask && !event.cookie);
        if (event.wd==parent) { CHECK(!strcmp(event.name,name)); seen|=1; }
        else { CHECK(event.wd==child && !event.name[0]); seen|=2; }
        CHECK(++count<=2);
    }
    CHECK(at==length && seen==3 && count==2);
}
static void retained_open_before_watch(const char *directory) {
    char path[PATH_MAX];
    CHECK(snprintf(path,sizeof(path),"%s/file",directory)<(int)sizeof(path));
    int created=open(path,O_CREAT|O_EXCL|O_RDWR,0600);
    CHECK(created>=0 && !close(created));
    int file=open(path,O_RDONLY|O_CLOEXEC);
    CHECK(file>=0);
    int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    CHECK(watch>=0);
    int parent=inotify_add_watch(watch,directory,IN_CLOSE_NOWRITE);
    int wd=inotify_add_watch(watch,path,IN_CLOSE_NOWRITE);
    CHECK(parent>0 && wd>0 && parent!=wd);
    empty_queue(watch,path,"registration after open");
    CHECK(!close(file));
    one_close_per_watch(watch,parent,wd,"file",IN_CLOSE_NOWRITE);
    empty_queue(watch,path,"close after registration");
    CHECK(!close(watch));
    char subdir[PATH_MAX];
    CHECK(snprintf(subdir,sizeof(subdir),"%s/dir",directory)<(int)sizeof(subdir));
    CHECK(!mkdir(subdir,0700));
    int opened=open(subdir,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    CHECK(opened>=0);
    watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    CHECK(watch>=0);
    parent=inotify_add_watch(watch,directory,IN_CLOSE_NOWRITE);
    wd=inotify_add_watch(watch,subdir,IN_CLOSE_NOWRITE);
    CHECK(parent>0 && wd>0 && parent!=wd);
    empty_queue(watch,subdir,"directory registration after open");
    CHECK(!close(opened));
    one_close_per_watch(watch,parent,wd,"dir",IN_CLOSE_NOWRITE|IN_ISDIR);
    empty_queue(watch,subdir,"directory close after registration");
    CHECK(!close(watch) && !unlink(path) && !rmdir(subdir));
}
static void watch_pins(const char *attached) {
    char directory[]="/tmp/watch-pin-XXXXXX";
    CHECK(mkdtemp(directory));
    retained_open_before_watch(directory);
    CHECK(!rmdir(directory));
    if (attached) {
        char parent[PATH_MAX];
        CHECK(snprintf(parent,sizeof(parent),"%s/watch-pin-XXXXXX",attached)<(int)sizeof(parent));
        CHECK(mkdtemp(parent));
        int fd=open(parent,O_PATH|O_DIRECTORY|O_CLOEXEC);
        CHECK(fd>=0);
        retained_open_before_watch(parent);
        CHECK(!close(fd) && !rmdir(parent));
    }
}
static int watch_registration(const char *attached) {
    watch_pins(attached);
    if (attached) {
        char path[PATH_MAX];
        CHECK(snprintf(path,sizeof(path),"%s/observed",attached)<(int)sizeof(path));
        registration(path);
    }
    CHECK(!unshare(CLONE_NEWNS));
    CHECK(!mkdir("/tmp/ram",0700) && !mkdir("/tmp/alias",0700));
    CHECK(!mount("tmpfs","/tmp/ram","tmpfs",0,"mode=0700"));
    CHECK(!mount("/tmp/ram","/tmp/alias",NULL,MS_BIND,NULL));
    registration("/tmp/ram/file");
    registration("/tmp/alias/file");
    registration("/tmp/regular");
    CHECK(!umount2("/tmp/alias",MNT_DETACH) && !umount2("/tmp/ram",MNT_DETACH));
    CHECK(!rmdir("/tmp/alias") && !rmdir("/tmp/ram"));
    puts("PASS watch registration: store, tmpfs, bind and final close");
    return 0;
}
static int exec_watch(int fd, int round, int expected) {
    one(fd, IN_CREATE, "exec-event");
    CHECK(!unlink("exec-event"));
    /* Exec may close infrastructure and change the lowest free slot. Reuse an
     * exact selector to test filter retention, not the incidental FD layout. */
    int transient = fcntl(fd,F_DUPFD_CLOEXEC,64); CHECK(transient == 64);
    CHECK(!close(transient));
    int count=filters();
    if (expected && count!=expected)
        fprintf(stderr,"watch exec round=%d filters=%d expected=%d transient=%d\n",round,count,expected,transient);
    if (expected) CHECK(count == expected);
    if (!round) {
        CHECK(!close(fd));
        printf("PASS inherited watch across 64 execs: %s\n",count==FILTER_COUNT_UNAVAILABLE
            ? "active filters (host count unavailable)" : "stable filter count");
        return 0;
    }
    create("exec-event");
    char descriptor[24], remaining[24], installed[24];
    snprintf(descriptor, sizeof(descriptor), "%d", fd);
    snprintf(remaining, sizeof(remaining), "%d", round - 1);
    snprintf(installed, sizeof(installed), "%d", count);
    execl("/bin/watch", "watch", "exec", descriptor, remaining, installed, (char *)NULL);
    CHECK(0); return 1;
}
static volatile sig_atomic_t interrupted;
static volatile sig_atomic_t signal_writer = -1;
static void signal_handler(int number) {
    int saved = errno;
    (void)number; interrupted++;
    if (signal_writer >= 0 && write(signal_writer, "x", 1) != 1) _exit(1);
    errno = saved;
}
struct reader { int fd, wd; char name[16]; };
static void *read_thread(void *context) {
    struct reader *r = context;
    char event[32]; CHECK(read(r->fd, event, sizeof(event)) == 32);
    struct md_test_watch_event e;
    CHECK(md_test_watch_single(event, sizeof(event), &e));
    CHECK(e.wd == r->wd && e.mask == IN_CREATE && !e.cookie && strlen(e.name) < sizeof(r->name));
    strcpy(r->name, e.name); return NULL;
}
static void transfer_fds(int socket, const int *fds, unsigned count, char value) {
    CHECK(count && count<=3);
    union { struct cmsghdr align; char bytes[CMSG_SPACE(3*sizeof(int))]; } control = {0};
    struct iovec vector = {&value, 1};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1, .msg_control = control.bytes,
        .msg_controllen = CMSG_SPACE(count*sizeof(int))};
    struct cmsghdr *h = CMSG_FIRSTHDR(&message);
    h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(count*sizeof(int));
    memcpy(CMSG_DATA(h), fds, count*sizeof(int)); CHECK(sendmsg(socket, &message, 0) == 1);
}
static void transfer(int socket, int fd) { transfer_fds(socket,&fd,1,1); }
static void receive_fds(int socket, int *fds, unsigned count, int batch, char expected) {
    CHECK(count && count<=3);
    union { struct cmsghdr align; char bytes[CMSG_SPACE(3*sizeof(int))]; } control = {0};
    char value=0; struct iovec vector = {&value, 1};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1, .msg_control = control.bytes,
        .msg_controllen = CMSG_SPACE(count*sizeof(int))};
    if (batch) {
        struct mmsghdr messages[] = {{.msg_hdr = message}};
        CHECK(recvmmsg(socket, messages, 1, MSG_CMSG_CLOEXEC, NULL) == 1 && messages[0].msg_len == 1);
        message = messages[0].msg_hdr;
    } else CHECK(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == 1);
    struct cmsghdr *h = CMSG_FIRSTHDR(&message);
    CHECK(value==expected && !(message.msg_flags&MSG_CTRUNC) && message.msg_controllen==CMSG_SPACE(count*sizeof(int)));
    CHECK(h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(count*sizeof(int)));
    memcpy(fds,CMSG_DATA(h),count*sizeof(int));
    for (unsigned i=0;i<count;++i) CHECK(fds[i]>=0 && fcntl(fds[i],F_GETFD)==FD_CLOEXEC);
}
static int receive_fd(int socket, int batch) {
    int fd; receive_fds(socket,&fd,1,batch,1); return fd;
}
static int copy_received_watch(void) {
    char directory[]="/tmp/received-watch-XXXXXX";
    CHECK(mkdtemp(directory) && !chdir(directory));
    int pair[2]; CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        int rights[2]; CHECK(!close(pair[1]) && !socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,rights));
        int watch=inotify_init1(IN_NONBLOCK);
        CHECK(watch>=0 && inotify_add_watch(watch,".",IN_CREATE)>0);
        transfer(rights[0],watch); CHECK(!close(watch));
        int received=receive_fd(rights[1],0);
        CHECK(!close(rights[0]) && !close(rights[1]) && write(pair[0],&received,sizeof(received))==sizeof(received));
        char done; CHECK(read(pair[0],&done,1)==1);
        _exit(0);
    }
    int received=-1, status;
    CHECK(!close(pair[0]) && read(pair[1],&received,sizeof(received))==sizeof(received));
    int process=syscall(SYS_pidfd_open,child,0); CHECK(process>=0);
    int copy=syscall(SYS_pidfd_getfd,process,received,0); CHECK(copy>=0);
    CHECK(write(pair[1],"x",1)==1 && waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    create("item"); one(copy,IN_CREATE,"item");
    CHECK(!close(copy) && !close(process) && !close(pair[1]) && !unlink("item") && !chdir("/") && !rmdir(directory));
    puts("PASS pidfd copy of received inotify description after sender exit"); return 0;
}
static int guest_filters(int status) {
    /* A stdio seek within a buffered proc snapshot need not read the FD again. */
    CHECK(lseek(status,0,SEEK_SET)==0);
    size_t used=0;
    for (;;) {
        ssize_t n=read(status,buffer+used,sizeof(buffer)-1-used);
        CHECK(n>0); used+=(size_t)n;
        buffer[used]=0;
        const char *line=strstr(buffer,"\nSeccomp_filters:");
        if (line && strchr(line+1,'\n')) {
            int count=-1;
            CHECK(sscanf(line,"\nSeccomp_filters: %d",&count)==1 && count>=0);
            return count;
        }
    }
}
static void received_watch_empty(int fd) {
    struct rlimit saved=md_test_fd_receiver_limit(0);
    CHECK(fcntl(fd,F_DUPFD_CLOEXEC,0)==-1 && errno==EMFILE);
    CHECK(read(fd,buffer,sizeof(buffer))==-1 && errno==EAGAIN);
    struct iovec vec={buffer,sizeof(buffer)};
    CHECK(readv(fd,&vec,1)==-1 && errno==EAGAIN);
    CHECK(!readv(fd,&vec,0));
    CHECK(syscall(SYS_readv,fd,(void *)-1,1)==-1 && errno==EFAULT);
    int bytes=-1;
    CHECK(!ioctl(fd,FIONREAD,&bytes) && !bytes);
    CHECK(!setrlimit(RLIMIT_NOFILE,&saved));
}
static void ordinary_socket_reuse(int slot) {
    int pair[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    if (pair[1]==slot) {
        int swap=pair[0]; pair[0]=pair[1]; pair[1]=swap;
    } else if (pair[0]!=slot) {
        CHECK(dup3(pair[0],slot,O_CLOEXEC)==slot && !close(pair[0]));
    }
    int bytes=-1;
    CHECK(write(pair[1],"hello",5)==5);
    CHECK(!ioctl(slot,FIONREAD,&bytes) && bytes==5);
    CHECK(read(slot,buffer,sizeof(buffer))==5 && !memcmp(buffer,"hello",5));
    CHECK(write(pair[1],"ok",2)==2);
    CHECK(!syscall(SYS_readv,slot,NULL,0));
    CHECK(syscall(SYS_readv,slot,(void *)-1,1)==-1 && errno==EFAULT);
    struct iovec vec={buffer,2};
    CHECK(readv(slot,&vec,1)==2 && !memcmp(buffer,"ok",2));
    CHECK(!close(slot) && !close(pair[1]));
}
static int receive_filtered(void) {
    unsigned before=md_test_open_fds();
    int sockets[2],pipefd[2];
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,sockets) && !pipe2(pipefd,O_NONBLOCK|O_CLOEXEC));
    pid_t sender=fork(); CHECK(sender>=0);
    if (!sender) {
        CHECK(!close(sockets[1]) && !close(pipefd[0]));
        int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC); CHECK(watch>=0);
        CHECK(inotify_add_watch(watch,"/tmp",IN_CREATE)>0);
        int fds[]={pipefd[1],watch,pipefd[1]};
        transfer_fds(sockets[0],fds,3,1); transfer_fds(sockets[0],fds,3,2);
        CHECK(!close(watch) && !close(pipefd[1]) && !close(sockets[0])); _exit(0);
    }
    CHECK(!close(sockets[0]) && !close(pipefd[1]));
    int status; CHECK(waitpid(sender,&status,0)==sender && WIFEXITED(status) && !WEXITSTATUS(status));
    int guest=open("/proc/self/status",O_RDONLY|O_CLOEXEC); CHECK(guest>=0 && guest_filters(guest)==0);
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_seccomp,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_recvmsg,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,MSG_PEEK,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    CHECK(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
    CHECK(guest_filters(guest)==1);
    int installed=filters();
    CHECK(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program)==-1 && errno==EPERM);
    CHECK(guest_filters(guest)==1 && filters()==installed);
    union { struct cmsghdr align; char bytes[CMSG_SPACE(3*sizeof(int))]; } control={0};
    int fds[]={-1,-1,-1}; memcpy(CMSG_DATA(&control.align),fds,sizeof(fds));
    char byte=0; struct iovec vector={&byte,1};
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    int previous[1024];
    for (unsigned i=0;i<1024;++i) previous[i]=fcntl((int)i,F_GETFD);
    errno=0; CHECK(recvmsg(sockets[1],&message,MSG_CMSG_CLOEXEC|MSG_PEEK)==-1 && errno==EACCES && !byte);
    memcpy(fds,CMSG_DATA(&control.align),sizeof(fds));
    CHECK(fds[0]==-1 && fds[1]==-1 && fds[2]==-1);
    for (unsigned i=0;i<1024;++i) CHECK(fcntl((int)i,F_GETFD)==previous[i]);
    CHECK(guest_filters(guest)==1 && filters()==installed);
    int slots[4],observed[2];
    unsigned available=0;
    for (int i=0;i<1024 && available<4;++i)
        if (previous[i]<0) slots[available++]=i;
    CHECK(available==4);
    for (int round=0;round<2;++round) {
        receive_fds(sockets[1],fds,3,round,(char)(round+1));
        CHECK(fcntl(slots[3],F_GETFD)==-1 && errno==EBADF);
        /* Neither cold delivery nor reuse may take an application slot. */
        for (unsigned i=0;i<3;++i) CHECK(fds[i]==slots[i]);
        observed[round]=filters();
        if (!round) {
            /* Only the inotify FD may need a selector at its destination. */
            CHECK(observed[0]==installed || observed[0]==installed+1);
        } else CHECK(observed[1]==observed[0]);
        CHECK(guest_filters(guest)==1);
        received_watch_empty(fds[1]);
        int queued=-1;
        CHECK(!ioctl(fds[1],FIONREAD,&queued) && !queued);
        CHECK(fcntl(slots[3],F_GETFD)==-1 && errno==EBADF);
        CHECK(read(fds[1],buffer,sizeof(buffer))==-1 && errno==EAGAIN);
        CHECK(fcntl(slots[3],F_GETFD)==-1 && errno==EBADF);
        create("/tmp/received-event");
        struct rlimit saved;
        if (round) {
            saved=md_test_fd_receiver_limit(0);
            CHECK(fcntl(fds[1],F_DUPFD_CLOEXEC,0)==-1 && errno==EMFILE);
            CHECK(syscall(SYS_read,fds[1],(void *)-1,sizeof(buffer))==-1 && errno==EFAULT);
        }
        one(fds[1],IN_CREATE,"received-event");
        if (round) CHECK(!setrlimit(RLIMIT_NOFILE,&saved));
        CHECK(!unlink("/tmp/received-event"));
        CHECK(write(fds[0],"a",1)==1 && write(fds[2],"b",1)==1);
        char payload[2]; CHECK(read(pipefd[0],payload,sizeof(payload))==2 && !memcmp(payload,"ab",2));
        for (unsigned i=0;i<3;++i) CHECK(!close(fds[i]));
        CHECK(filters()==observed[round]);
        for (unsigned i=0;i<1024;++i) CHECK(fcntl((int)i,F_GETFD)==previous[i]);
    }
    CHECK(!close(sockets[1]));
    CHECK(read(pipefd[0],&byte,1)==0 && !close(pipefd[0]));
    CHECK(!close(guest));
    ordinary_socket_reuse(slots[1]);
    unsigned after=md_test_open_fds();
    if (after!=before) {
        fprintf(stderr,"filtered receipt: FDs %u -> %u\n",before,after);
        md_test_dump_fds();
    }
    CHECK(after==before);
    printf("PASS sandboxed receive: denied peek, watch FD %d reused, filters %d/%d/%d, guest=1, inotify events and pipe EOF\n",
        slots[1],installed,observed[0],observed[1]);
    return 0;
}
static int shared(const char *mode, const char *directory) {
    if (!strcmp(mode, "setup")) { CHECK(!mkdir(directory, 0700)); return 0; }
    CHECK(!chdir(directory));
    if (!strcmp(mode, "writer")) {
        create("payload"); CHECK(!rename("payload", "renamed")); CHECK(!unlink("renamed"));
        return 0;
    }
    CHECK(!strcmp(mode, "observer"));
    int fd = inotify_init1(IN_CLOEXEC); CHECK(fd >= 0);
    int wd = inotify_add_watch(fd, ".", IN_CREATE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE); CHECK(wd > 0);
    puts("READY"); fflush(stdout);
    unsigned masks[] = {IN_CREATE, IN_MOVED_FROM, IN_MOVED_TO, IN_DELETE};
    const char *names[] = {"payload", "payload", "renamed", "renamed"};
    unsigned seen = 0, cookie = 0;
    while (seen < 4) {
        ssize_t n = events(fd);
        for (size_t pos = 0; pos < (size_t)n;) {
            struct md_test_watch_event e;
            CHECK(md_test_watch_next(buffer, (size_t)n, &pos, &e));
            CHECK(seen < 4 && e.wd == wd && e.mask == masks[seen] && !strcmp(e.name, names[seen]));
            if (seen == 1) { cookie = e.cookie; CHECK(cookie); }
            else CHECK(e.cookie == (seen == 2 ? cookie : 0));
            seen++;
        }
    }
    CHECK(!close(fd)); puts("PASS independent launch journal"); fflush(stdout);
    return 0;
}
static void describe_data(int fd, const char *phase) {
    printf("PHASE %s\n", phase);
    for (;;) {
        ssize_t size = read(fd, buffer, sizeof(buffer));
        if (size < 0 && errno == EAGAIN) break;
        CHECK(size > 0);
        for (size_t pos = 0; pos < (size_t)size;) {
            struct md_test_watch_event e;
            CHECK(md_test_watch_next(buffer, (size_t)size, &pos, &e));
            CHECK(!(e.mask & IN_Q_OVERFLOW));
            printf("EVENT mask=%x name=%s\n", e.mask, *e.name ? e.name : "-");
        }
    }
}
static int alias_history(const char *directory) {
    CHECK(!mkdir(directory, 0700) && !chdir(directory));
    int file = open("first", O_CREAT | O_EXCL | O_RDWR, 0600); CHECK(file >= 0);
    CHECK(!link("first", "alias"));
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(fd >= 0);
    CHECK(inotify_add_watch(fd, ".", IN_MODIFY | IN_CLOSE_WRITE) > 0);
    CHECK(write(file, "a", 1) == 1); describe_data(fd, "linked-write");
    CHECK(!rename("first", "moved"));
    CHECK(write(file, "b", 1) == 1); describe_data(fd, "renamed-write");
    CHECK(!unlink("moved"));
    CHECK(write(file, "c", 1) == 1); describe_data(fd, "unlinked-open-write");
    CHECK(!close(file)); describe_data(fd, "last-close");
    CHECK(!close(fd));
    return 0;
}
static unsigned limit_read(int fd) {
    char text[32]={0}; CHECK(pread(fd,text,sizeof(text)-1,0)>0);
    errno=0; char *end; unsigned long value=strtoul(text,&end,10);
    CHECK(!errno && value<=INT_MAX && end!=text && *end=='\n' && !end[1]); return (unsigned)value;
}
static void limit_write(int fd,unsigned value) {
    char text[32]; int n=snprintf(text,sizeof(text),"%u\n",value);
    CHECK(pwrite(fd,text,n,0)==n && limit_read(fd)==value);
}
static void limit_input(int fd,unsigned original) {
    char text[129]; memset(text,' ',sizeof(text));
    text[126]='7'; text[127]='\n';
    CHECK(pwrite(fd,text,128,0)==128 && limit_read(fd)==7);
    struct iovec vectors[]={{text,64},{text+64,64}};
    text[126]='8';
    CHECK(pwritev(fd,vectors,2,0)==128 && limit_read(fd)==8);
    text[127]='x';
    CHECK(pwritev(fd,vectors,2,0)==-1 && errno==EINVAL && limit_read(fd)==8);
    CHECK(pwrite(fd,text,sizeof(text),0)==-1 && errno==E2BIG && limit_read(fd)==8);
    limit_write(fd,original);
}
static int quotas(void) {
    CHECK(!getuid());
    const char *names[]={"max_user_instances","max_user_watches","max_queued_events"};
    int limits[3]; unsigned saved[3];
    for (unsigned i=0;i<3;++i) {
        char path[128]; snprintf(path,sizeof(path),"/proc/sys/fs/inotify/%s",names[i]);
        limits[i]=open(path,O_RDWR|O_CLOEXEC); CHECK(limits[i]>=0);
        struct stat st; CHECK(!fstat(limits[i],&st) && (st.st_mode&0777)==0644);
        saved[i]=limit_read(limits[i]);
        limit_input(limits[i],saved[i]);
        const char *bad[]={"-1","2147483648","1x","1 2"," "};
        for (unsigned n=0;n<sizeof(bad)/sizeof(*bad);++n)
            CHECK(pwrite(limits[i],bad[n],strlen(bad[n]),0)==-1 && errno==EINVAL);
        CHECK(pwrite(limits[i],"99",2,1)==2 && limit_read(limits[i])==saved[i]);
    }
    limit_write(limits[0],2);
    int a=inotify_init1(IN_NONBLOCK),b=inotify_init1(IN_NONBLOCK); CHECK(a>=0 && b>=0);
    CHECK(inotify_init1(0)<0 && errno==EMFILE);
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(!unshare(CLONE_NEWNS));
        CHECK(inotify_init1(0)<0 && errno==EMFILE);
        CHECK(!setuid(1000));
        CHECK(pwrite(limits[0],"100",3,0)<0 && errno==EPERM);
        int independent=inotify_init1(0); CHECK(independent>=0);
        CHECK(!close(independent)); _exit(0);
    }
    int status; CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(!close(a) && !close(b));
    limit_write(limits[0],8);
    CHECK(!mkdir("/tmp/watch-quota",0777) && !chdir("/tmp/watch-quota"));
    limit_write(limits[2],1);
    a=inotify_init1(IN_NONBLOCK); CHECK(a>=0);
    limit_write(limits[2],0);
    b=inotify_init1(IN_NONBLOCK); CHECK(b>=0);
    limit_write(limits[1],1);
    int wd=inotify_add_watch(a,".",IN_CREATE); CHECK(wd>0);
    CHECK(inotify_add_watch(b,".",IN_CREATE)<0 && errno==ENOSPC);
    CHECK(inotify_add_watch(a,".",IN_CREATE|IN_MASK_ADD)==wd);
    limit_write(limits[1],2);
    CHECK(inotify_add_watch(b,".",IN_CREATE)>0);
    limit_write(limits[1],0);
    create("event"); one(a,IN_CREATE,"event"); one(b,IN_Q_OVERFLOW,NULL);
    CHECK(inotify_add_watch(a,"event",IN_MODIFY)<0 && errno==ENOSPC);
    CHECK(!inotify_rm_watch(a,wd));
    CHECK(!close(a) && !close(b) && !unlink("event"));
    CHECK(!chdir("/") && !rmdir("/tmp/watch-quota"));
    for (unsigned i=0;i<3;++i) { limit_write(limits[i],saved[i]); CHECK(!close(limits[i])); }
    puts("PASS guest inotify quotas: real sysctl, UID/mount sharing, FD authorization, retained queue limits");
    return 0;
}
int main(int argc, char **argv) {
    if ((argc==2 || argc==3) && !strcmp(argv[1],"pin-close")) {
        watch_pins(argv[2]);
        puts("PASS guest inotify: one close for a file and directory opened before registration");
        return 0;
    }
    if ((argc==2 || argc==3) && !strcmp(argv[1],"registration")) return watch_registration(argv[2]);
    if (argc==2 && !strcmp(argv[1],"copy-received")) return copy_received_watch();
    if (argc==2 && !strcmp(argv[1],"quotas")) return quotas();
    if (argc == 2 && !strcmp(argv[1], "receive-filtered")) return receive_filtered();
    if (argc == 3 && !strcmp(argv[1], "aliases")) return alias_history(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "protected-all")) {
        CHECK(!prctl(PR_SET_DUMPABLE, 0));
        argv[1] = argv[2]; argc = 2;
    }
    if (argc == 5 && !strcmp(argv[1], "exec"))
        return exec_watch(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    if (argc == 4 && !strcmp(argv[1], "shared")) return shared(argv[2], argv[3]);
    if (argc == 3 && !strcmp(argv[1], "protected")) {
        CHECK(!mkdir(argv[2], 0700) && !chdir(argv[2]));
        int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(fd >= 0);
        CHECK(inotify_add_watch(fd, ".", IN_CREATE) > 0);
        CHECK(!prctl(PR_SET_DUMPABLE, 0));
        create("protected");
        one(fd, IN_CREATE, "protected");
        CHECK(prctl(PR_GET_DUMPABLE) == 0);
        int nonblocking=0;
        CHECK(!ioctl(fd,FIONBIO,&nonblocking) && !(md_test_status_flags(fd)&O_NONBLOCK));
        nonblocking=1;
        CHECK(!ioctl(fd,FIONBIO,&nonblocking) && (md_test_status_flags(fd)&O_NONBLOCK));
        int bytes = -1; CHECK(!ioctl(fd, FIONREAD, &bytes) && !bytes);
        bytes=-1;
        CHECK(!syscall(SYS_ioctl,fd,(UINT64_C(1)<<32)|FIONREAD,&bytes) && !bytes);
        create("vector");
        struct iovec v = {buffer, sizeof(buffer)};
        CHECK(readv(fd, &v, 1) == 32);
        single(buffer, 32, IN_CREATE, "vector");
        CHECK(!close(fd)); puts("PASS protected read/readv/ioctl without changing dumpability"); return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "churn")) {
        int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(fd >= 0);
        int before = filters();
        for (int i = 512; i < 4096; ++i) {
            int alias = fcntl(fd, F_DUPFD_CLOEXEC, i);
            if (alias < 0) {
                fprintf(stderr, "CHURN failed descriptor=%d errno=%d filters=%d initial=%d\n", i, errno, filters(), before);
                return 1;
            }
            CHECK(alias == i && !close(alias));
        }
        CHECK(filters() <= before + 512);
        int count = filters();
        for (int i = 4096; i < 8192; ++i) {
            CHECK(dup3(fd, i, O_CLOEXEC) == i && !close(i));
        }
        CHECK(filters() == count);
        int ordinary = open("/dev/zero", O_RDONLY); CHECK(ordinary >= 0);
        char byte = 1; CHECK(read(ordinary, &byte, 1) == 1 && !byte);
        CHECK(!close(ordinary));
        CHECK(!close(fd)); printf("PASS distinct descriptor churn filters=%d initial=%d\n", filters(), before); return 0;
    }
    CHECK(argc == 2);
    CHECK(!mkdir(argv[1], 0700)); CHECK(!chdir(argv[1]));
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(fd >= 0);
    CHECK(md_test_status_flags(fd) & O_NONBLOCK); CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    int wd = inotify_add_watch(fd, ".", IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_UNMOUNT); CHECK(wd > 0);
    errno = 0; CHECK(read(fd, buffer, 0) == -1 && errno == EAGAIN);
    create("one");
    struct pollfd p = {fd, POLLIN, 0}; CHECK(poll(&p, 1, 5000) == 1);
    int available = 0; CHECK(!ioctl(fd, FIONREAD, &available) && available >= 32);
    int sink = open("/dev/null", O_WRONLY); CHECK(sink >= 0);
    CHECK(sendfile(sink, fd, NULL, 1) == -1 && errno == EINVAL); CHECK(!close(sink));
    errno = 0; CHECK(read(fd, buffer, 1) == -1 && errno == EINVAL);
    struct iovec vectors[] = {{buffer, 8}, {buffer + 8, 64}};
    errno = 0; CHECK(readv(fd, vectors, 2) == -1 && errno == EINVAL);
    errno = 0; CHECK(syscall(SYS_read, fd, (void *)1, sizeof(buffer)) == -1 && errno == EFAULT);
    CHECK(one(fd, IN_CREATE, "one") == wd);
    CHECK(!ioctl(fd, FIONREAD, &available) && !available);
    CHECK(!link("one", "two")); one(fd, IN_CREATE, "two");
    CHECK(!rename("two", "three"));
    ssize_t n = events(fd);
    size_t at = 0;
    struct md_test_watch_event a, b;
    CHECK(md_test_watch_next(buffer, (size_t)n, &at, &a));
    CHECK(md_test_watch_next(buffer, (size_t)n, &at, &b) && at == (size_t)n);
    CHECK(a.wd == wd && b.wd == wd && a.mask == IN_MOVED_FROM && b.mask == IN_MOVED_TO);
    CHECK(a.cookie && a.cookie == b.cookie && !strcmp(a.name, "two") && !strcmp(b.name, "three"));
    CHECK(!unlink("three")); one(fd, IN_DELETE, "three");
    CHECK(!mkdir("dir", 0700)); one(fd, IN_CREATE | IN_ISDIR, "dir");
    CHECK(!rmdir("dir")); one(fd, IN_DELETE | IN_ISDIR, "dir");
    puts("PASS logical directory create/link/rename/delete and exact read boundaries"); fflush(stdout);
    int copy = dup(fd); CHECK(copy >= 0); CHECK(!close(fd)); fd = copy;
    create("dup"); one(fd, IN_CREATE, "dup");
    copy = fcntl(fd, F_DUPFD_CLOEXEC, 100); CHECK(copy >= 100);
    CHECK(!close(fd)); fd = copy;
    create("fcntl"); one(fd, IN_CREATE, "fcntl");
    CHECK(dup3(fd, 120, O_CLOEXEC) == 120); CHECK(!close(fd)); fd = 120;
    create("dup3"); one(fd, IN_CREATE, "dup3");
    CHECK(!inotify_rm_watch(fd, wd)); one(fd, IN_IGNORED, NULL);
    wd = inotify_add_watch(fd, ".", IN_CREATE | IN_ONESHOT); CHECK(wd > 0);
    create("oneshot"); n = events(fd);
    CHECK(n == 48 && single(buffer, 32, IN_CREATE, "oneshot") == wd);
    CHECK(single(buffer + 32, 16, IN_IGNORED, NULL) == wd);
    CHECK(inotify_rm_watch(fd, wd) == -1 && errno == EINVAL);
    CHECK(!close(fd));
    puts("PASS dup/fcntl lifetime, explicit removal and one-shot"); fflush(stdout);
    fd = inotify_init1(IN_NONBLOCK); CHECK(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == 0);
    wd = inotify_add_watch(fd, "one", IN_MODIFY | IN_CLOSE_WRITE); CHECK(wd > 0);
    copy = open("one", O_WRONLY); CHECK(copy >= 0); CHECK(write(copy, "x", 1) == 1);
    one(fd, IN_MODIFY, NULL); CHECK(!close(copy)); one(fd, IN_CLOSE_WRITE, NULL);
    CHECK(!close(fd));
    puts("PASS native file IO events"); fflush(stdout);
    fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(fd >= 0);
    wd = inotify_add_watch(fd, "/dev/null", IN_ATTRIB); CHECK(wd > 0);
    CHECK(!inotify_rm_watch(fd, wd)); one(fd, IN_IGNORED, NULL); CHECK(!close(fd));
    puts("PASS explicitly mapped host object registration"); fflush(stdout);
    fd = inotify_init1(0); CHECK(fd >= 0);
    wd = inotify_add_watch(fd, ".", IN_CREATE); CHECK(wd > 0);
    int barrier[2]; CHECK(!pipe(barrier));
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        close(barrier[1]); char byte; CHECK(read(barrier[0], &byte, 1) == 1);
        create("fork"); _exit(0);
    }
    close(barrier[0]); CHECK(write(barrier[1], "x", 1) == 1); close(barrier[1]);
    CHECK(read(fd, buffer, sizeof(buffer)) == 32);
    CHECK(single(buffer, 32, IN_CREATE, "fork") == wd);
    int status; CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    struct sigaction action = {.sa_handler = signal_handler}; sigemptyset(&action.sa_mask);
    CHECK(!sigaction(SIGALRM, &action, NULL));
    /* Failure/cancellation bound for an intentionally empty blocking read. */
    alarm(1); CHECK(read(fd, buffer, sizeof(buffer)) == -1 && errno == EINTR);
    CHECK(interrupted == 1); alarm(0);
    action.sa_flags = SA_RESTART; CHECK(!sigaction(SIGALRM, &action, NULL));
    CHECK(!pipe(barrier)); child = fork(); CHECK(child >= 0);
    if (!child) {
        close(barrier[1]); char byte; CHECK(read(barrier[0], &byte, 1) == 1);
        create("restarted"); _exit(0);
    }
    close(barrier[0]); signal_writer = barrier[1];
    /* EVENT_WAIT: the delivered signal releases the writer, then SA_RESTART
     * must complete this same blocking read. Runner deadline bounds failure. */
    alarm(1); CHECK(read(fd, buffer, sizeof(buffer)) == 32);
    CHECK(interrupted == 2 && single(buffer, 32, IN_CREATE, "restarted") == wd);
    signal_writer = -1; close(barrier[1]); alarm(0);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    create("vector-a"); create("vector-b");
    vectors[0] = (struct iovec){buffer, 32}; vectors[1] = (struct iovec){buffer + 32, 32};
    CHECK(readv(fd, vectors, 2) == 64);
    CHECK(single(buffer, 32, IN_CREATE, "vector-a") == wd);
    CHECK(single(buffer + 32, 32, IN_CREATE, "vector-b") == wd);
    create("partial-vector"); CHECK(readv(fd, vectors, 2) == 32);
    CHECK(single(buffer, 32, IN_CREATE, "partial-vector") == wd);
    struct iovec *many = calloc(IOV_MAX, sizeof(*many)); CHECK(many);
    create("last-vector");
    CHECK(syscall(SYS_readv, fd, NULL, 0) == 0);
    CHECK(readv(fd, many, IOV_MAX) == 0);
    CHECK(syscall(SYS_readv, fd, many, (UINT64_C(1)<<32) | IOV_MAX) == 0);
    CHECK(syscall(SYS_readv, fd, many, IOV_MAX + 1) == -1 && errno == EINVAL);
    many[IOV_MAX - 1] = (struct iovec){buffer, 32};
    CHECK(readv(fd, many, IOV_MAX) == 32);
    CHECK(single(buffer, 32, IN_CREATE, "last-vector") == wd);
    free(many);
    CHECK(!close(fd));
    puts("PASS blocking fork writer, EINTR/SA_RESTART and partial readv"); fflush(stdout);
    fd = inotify_init1(0); CHECK(fd >= 0);
    wd = inotify_add_watch(fd, ".", IN_CREATE); CHECK(wd > 0);
    struct reader readers[2] = {{.fd = fd, .wd = wd}, {.fd = fd, .wd = wd}};
    pthread_t threads[2];
    CHECK(!pthread_create(&threads[0], NULL, read_thread, &readers[0]));
    CHECK(!pthread_create(&threads[1], NULL, read_thread, &readers[1]));
    create("thread-a"); create("thread-b");
    CHECK(!pthread_join(threads[0], NULL) && !pthread_join(threads[1], NULL));
    CHECK((!strcmp(readers[0].name, "thread-a") && !strcmp(readers[1].name, "thread-b"))
        || (!strcmp(readers[0].name, "thread-b") && !strcmp(readers[1].name, "thread-a")));
    CHECK(!close(fd));
    puts("PASS concurrent readers consume each event once"); fflush(stdout);
    fd = inotify_init1(IN_NONBLOCK); CHECK(fd >= 0);
    CHECK(inotify_add_watch(fd, ".", IN_CREATE) > 0);
    int sockets[2]; CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets));
    transfer(sockets[0], fd); CHECK(!close(fd));
    create("queued-rights");
    copy = open("/dev/zero", O_RDONLY); CHECK(copy == fd);
    char zero = 1; CHECK(read(copy, &zero, 1) == 1 && !zero);
    fd = receive_fd(sockets[1], 0); CHECK(fd >= 0 && fd != copy);
    one(fd, IN_CREATE, "queued-rights");
    transfer(sockets[0], fd); CHECK(!close(fd));
    create("batch-rights");
    fd = receive_fd(sockets[1], 1); CHECK(fd >= 0);
    one(fd, IN_CREATE, "batch-rights");
    CHECK(!close(sockets[0]) && !close(sockets[1]));
    int ordinary = fcntl(copy, F_DUPFD_CLOEXEC, 200); CHECK(ordinary >= 200);
    for (int i = 0; i < 10000; ++i) CHECK(read(ordinary, &zero, 1) == 1 && !zero);
    /* The selector survives watch close. FIONREAD on the reused slot must
     * query the pipe without consuming its data. */
    CHECK(!pipe(barrier) && dup3(barrier[0], copy, O_CLOEXEC) == copy);
    CHECK(!close(barrier[0]) && write(barrier[1], "ab", 2) == 2);
    available = -1;
    CHECK(!ioctl(copy, FIONREAD, &available) && available == 2);
    CHECK(read(copy, buffer, 2) == 2 && !memcmp(buffer, "ab", 2));
    CHECK(!close(barrier[1]));
    CHECK(!close(ordinary) && !close(copy) && !close(fd));
    puts("PASS queued SCM_RIGHTS lifetime, descriptor reuse and unrelated native reads"); fflush(stdout);
    child = fork(); CHECK(child >= 0);
    if (!child) {
        /* Leave the startup library's low slots free on every exec. Moving
         * its O_NOFOLLOW opens would legitimately arm another status slot. */
        int reader = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(reader >= 0);
        fd = fcntl(reader,F_DUPFD,32); CHECK(fd==32 && !close(reader));
        CHECK(inotify_add_watch(fd, ".", IN_CREATE) > 0);
        create("exec-event");
        return exec_watch(fd, 64, 0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    return 0;
}
