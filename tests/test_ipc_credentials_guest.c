#define _GNU_SOURCE
#include "native_probe.h"
#include "test_fd_capacity.h"
#include "test_fd_count.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"ipc-credentials line=%d %s errno=%d\n",__LINE__,#x,errno); exit(1); } } while (0)
struct descriptor_snapshot { unsigned total; int flags[256]; };
static struct descriptor_snapshot snapshot_descriptors(void) {
    struct descriptor_snapshot s={.total=md_test_open_fds()};
    for (unsigned i=0;i<sizeof(s.flags)/sizeof(*s.flags);++i) s.flags[i]=fcntl(i,F_GETFD);
    return s;
}
static void unchanged_descriptors(const struct descriptor_snapshot *before,int closed) {
    /* Keep direct slot checks as well as enumeration: the latter cannot
     * replace them for infrastructure descriptors hidden by a guest view. */
    CHECK(md_test_open_fds()+(closed>=0)==before->total);
    if (closed>=0) CHECK(fcntl(closed,F_GETFD)==-1 && errno==EBADF);
    unsigned changed=0;
    for (unsigned i=0;i<sizeof(before->flags)/sizeof(*before->flags);++i) {
        int flags=fcntl(i,F_GETFD);
        int expected=(int)i==closed ? -1 : before->flags[i];
        if (flags==expected) continue;
        char path[64],target[256]; snprintf(path,sizeof(path),"/proc/thread-self/fd/%u",i);
        ssize_t n=readlink(path,target,sizeof(target)-1); target[n<0 ? 0 : n]=0;
        fprintf(stderr,"descriptor fd=%u before=%d after=%d target=%s\n",i,expected,flags,target);
        ++changed;
    }
    CHECK(!changed);
}
static void peer(int fd, pid_t pid, uid_t uid, gid_t gid) {
    struct ucred c; socklen_t n=sizeof(c);
    CHECK(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&c,&n));
    if (c.pid!=pid || c.uid!=uid || c.gid!=gid) fprintf(stderr,"peer actual=%d:%u:%u expected=%d:%u:%u\n",c.pid,c.uid,c.gid,pid,uid,gid);
    CHECK(n==sizeof(c) && c.pid==pid && c.uid==uid && c.gid==gid);
}
static int child_status(pid_t pid) {
    int s;
    /* EVENT_WAIT: child exit; the guest launch deadline bounds a stuck fixture. */
    CHECK(waitpid(pid,&s,0)==pid);
    return s;
}
static void cancel_child(pid_t pid) {
    CHECK(!kill(pid,SIGKILL));
    int status=child_status(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
}
static void done(pid_t pid) {
    int s=child_status(pid);
    if (!WIFEXITED(s) || WEXITSTATUS(s)) fprintf(stderr,"child %d status=%#x\n",pid,s);
    CHECK(WIFEXITED(s) && WEXITSTATUS(s)==0);
}
static void stream(int abstract) {
    int server=socket(AF_UNIX,SOCK_STREAM,0); CHECK(server>=0);
    struct sockaddr_un a={.sun_family=AF_UNIX};
    snprintf(a.sun_path+abstract,sizeof(a.sun_path)-abstract,"%smd-ipc-%d",abstract?"":"/tmp/",getpid());
    socklen_t n=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+abstract+strlen(a.sun_path+abstract)+(abstract?0:1));
    CHECK(!bind(server,(void *)&a,n));
    if (!abstract) CHECK(!chmod(a.sun_path,0777));
    CHECK(!listen(server,4));
    int ready[2]; CHECK(!pipe(ready));
    pid_t parent=getpid(), child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(!setgid(2345) && !setuid(1234));
        int client=socket(AF_UNIX,SOCK_STREAM,0); CHECK(client>=0);
        CHECK(!connect(client,(void *)&a,n));
        peer(client,parent,0,0);
        errno=0; CHECK(connect(client,(void *)&a,n)==-1 && errno==EISCONN);
        peer(client,parent,0,0);
        struct sockaddr_un local; socklen_t length=sizeof(local);
        CHECK(!getsockname(client,(void *)&local,&length)); CHECK(length==offsetof(struct sockaddr_un,sun_path));
        CHECK(write(ready[1],"r",1)==1);
        char b; CHECK(read(client,&b,1)==1 && b=='q');
        close(client); _exit(0);
    }
    close(ready[1]); char b;
    /* EVENT_WAIT: connect has captured the listener credentials, before accept. */
    CHECK(read(ready[0],&b,1)==1);
    struct sockaddr_un accepted_name; socklen_t accepted_size=sizeof(accepted_name);
    int client=accept(server,(void *)&accepted_name,&accepted_size); CHECK(client>=0);
    CHECK(accepted_size==offsetof(struct sockaddr_un,sun_path) && accepted_name.sun_family==AF_UNIX);
    peer(client,child,1234,2345);
    CHECK(!setresuid(0,2000,0)); peer(client,child,1234,2345); CHECK(!setresuid(0,0,0));
    int copy=dup(client); CHECK(copy>=0); close(client); peer(copy,child,1234,2345);
    CHECK(write(copy,"q",1)==1); done(child);
    peer(copy,child,1234,2345);
    close(copy); close(server); close(ready[0]); if (!abstract) CHECK(!unlink(a.sun_path));
}
static void datagram_paths(int dir,const struct sockaddr_un *name,pid_t owner) {
    int server=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    int client=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    CHECK(server>=0 && client>=0 && !bind(server,(const void *)name,sizeof(*name)));
    int pin=openat(dir,"attach",O_PATH|O_CLOEXEC); CHECK(pin>=0);
    struct sockaddr_un endpoint={.sun_family=AF_UNIX};
    snprintf(endpoint.sun_path,sizeof(endpoint.sun_path),"/proc/thread-self/fd/%d",pin);
    CHECK(sendto(client,"a",1,0,(const void *)name,sizeof(*name))==1);
    struct sockaddr_un via={.sun_family=AF_UNIX};
    snprintf(via.sun_path,sizeof(via.sun_path),"/proc/thread-self/fd/%d/",pin);
    CHECK(sendto(client,"x",1,0,(void *)&via,sizeof(via))==-1 && errno==ENOTDIR);
    snprintf(via.sun_path,sizeof(via.sun_path),"/proc/%d/root/tmp/socket-moved/attach",owner);
    CHECK(sendto(client,"r",1,0,(void *)&via,sizeof(via))==1);
    int cwd=open(".",O_PATH|O_CLOEXEC|O_DIRECTORY); CHECK(cwd>=0 && !fchdir(dir));
    strcpy(via.sun_path,"/proc/thread-self/cwd/attach");
    CHECK(sendto(client,"c",1,0,(void *)&via,sizeof(via))==1);
    CHECK(!fchdir(cwd) && !close(cwd));
    struct iovec byte={(void *)"b",1};
    struct msghdr m={.msg_iov=&byte,.msg_iovlen=1,.msg_name=&endpoint,.msg_namelen=sizeof(endpoint)};
    CHECK(sendmsg(client,&m,0)==1);
    CHECK(!unlinkat(dir,"attach",0));
    struct mmsghdr batch[2]={{.msg_hdr=m},{.msg_hdr=m}};
    batch[1].msg_hdr.msg_name=(void *)name;
    CHECK(sendmmsg(client,batch,2,0)==1 && batch[0].msg_len==1);
    char data;
    for (const char *expect="arcbb";*expect;++expect)
        CHECK(recv(server,&data,1,MSG_DONTWAIT)==1 && data==*expect);
    CHECK(recv(server,&data,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    CHECK(!close(pin) && !close(server) && !close(client));
}
struct receive_slot { int sender,receiver,replacement,synchronize; };
static _Atomic int reuse_reader_phase,reuse_worker_phase,reuse_queued;
static int reuse_ready_fd=-1,reuse_go_fd=-1;
static void reuse_alarm(int sig) {
    (void)sig;
    int reader=atomic_load(&reuse_reader_phase),worker=atomic_load(&reuse_worker_phase);
    if (reader==1) write(2,"reuse timeout: reader inside recv\n",sizeof("reuse timeout: reader inside recv\n")-1);
    else if (reader==2) write(2,"reuse timeout: reader returned\n",sizeof("reuse timeout: reader returned\n")-1);
    if (worker==1) {
        if (atomic_load(&reuse_queued)) write(2,"reuse timeout: queue still nonempty\n",sizeof("reuse timeout: queue still nonempty\n")-1);
        else write(2,"reuse timeout: worker polling\n",sizeof("reuse timeout: worker polling\n")-1);
    } else if (worker==2) write(2,"reuse timeout: queue emptied\n",sizeof("reuse timeout: queue emptied\n")-1);
    else if (worker==3) write(2,"reuse timeout: descriptor replaced\n",sizeof("reuse timeout: descriptor replaced\n")-1);
    else if (worker==4) write(2,"reuse timeout: second byte sent\n",sizeof("reuse timeout: second byte sent\n")-1);
    _exit(142);
}
static void *reuse_receive_slot(void *arg) {
    struct receive_slot *s=arg;
    const char *start_pause=getenv("SHROOT_TEST_REUSE_START_PAUSE_US");
    if (start_pause) {
        char *end=NULL;
        unsigned long us=strtoul(start_pause,&end,10);
        CHECK(end!=start_pause && !*end && us<=1000000);
        const struct timespec delay={.tv_sec=us/1000000,.tv_nsec=(us%1000000)*1000};
        CHECK(!nanosleep(&delay,NULL));
    }
    /* EVENT_WAIT: WAITALL consumed the first byte and holds the original
     * description. The fixture watchdog bounds a stalled receiver. */
    atomic_store(&reuse_worker_phase,1);
    for (;;) {
        int queued;
        CHECK(!ioctl(s->receiver,FIONREAD,&queued));
        atomic_store(&reuse_queued,queued);
        if (!queued) break;
        /* This is an observation, not a workload: let the receiving thread
         * enter the kernel instead of flooding its supervisor with ioctls. */
        const struct timespec wait={.tv_nsec=1000000};
        nanosleep(&wait,NULL);
    }
    atomic_store(&reuse_worker_phase,2);
    if (reuse_ready_fd>=0) {
        char byte;
        CHECK(write(reuse_ready_fd,"r",1)==1);
        CHECK(read(reuse_go_fd,&byte,1)==1 && byte=='g');
    }
    if (s->synchronize) {
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog filter={1,code};
        CHECK(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,
            s->synchronize==1 ? SECCOMP_FILTER_FLAG_TSYNC : 0,&filter));
    }
    CHECK(dup3(s->replacement,s->receiver,O_CLOEXEC)==s->receiver);
    atomic_store(&reuse_worker_phase,3);
    const char *pause=getenv("SHROOT_TEST_REUSE_PAUSE_US");
    if (pause) {
        char *end=NULL;
        unsigned long us=strtoul(pause,&end,10);
        CHECK(end!=pause && !*end && us<=1000000);
        const struct timespec delay={.tv_sec=us/1000000,.tv_nsec=(us%1000000)*1000};
        CHECK(!nanosleep(&delay,NULL));
    }
    CHECK(write(s->sender,"b",1)==1);
    atomic_store(&reuse_worker_phase,4);
    return NULL;
}
static void receive_address_reuse(int message,unsigned spelling,int synchronize) {
    int pair[2],p[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair) && !pipe2(p,O_CLOEXEC));
    struct sockaddr_un sender={.sun_family=AF_UNIX},observed={0};
    int n=snprintf(sender.sun_path+1,sizeof(sender.sun_path)-1,"%s%032x",
        spelling==1 ? "md-guest-inode-" : "md-guest-peer-",(unsigned)getpid());
    CHECK(n>0 && (size_t)n<sizeof(sender.sun_path)-1);
    if (spelling==2) sender.sun_path[20]=0;
    if (spelling==3) ++n; /* A supplied trailing zero is part of an abstract name. */
    if (spelling==4) n=sizeof("md-guest-peer-")-1;
    socklen_t size=offsetof(struct sockaddr_un,sun_path)+1+(unsigned)n;
    CHECK(!bind(pair[0],(void *)&sender,size) && write(pair[0],"a",1)==1);
    struct receive_slot slot={pair[0],pair[1],p[0],synchronize};
    pthread_t thread; CHECK(!pthread_create(&thread,NULL,reuse_receive_slot,&slot));
    char data[2]={0};
    struct iovec iov={data,sizeof(data)};
    struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_name=&observed,.msg_namelen=sizeof(observed)};
    atomic_store(&reuse_reader_phase,1);
    ssize_t r=message ? recvmsg(pair[1],&m,MSG_WAITALL) :
        recvfrom(pair[1],data,sizeof(data),MSG_WAITALL,(void *)&observed,&m.msg_namelen);
    atomic_store(&reuse_reader_phase,2);
    if (r!=2) fprintf(stderr,"address reuse message=%d spelling=%u result=%zd errno=%d\n",message,spelling,r,errno);
    CHECK(r==2 && !memcmp(data,"ab",2));
    CHECK(m.msg_namelen==size && !memcmp(&observed,&sender,size));
    CHECK(!pthread_join(thread,NULL));
    CHECK(write(p[1],"c",1)==1 && read(pair[1],data,1)==1 && data[0]=='c');
    CHECK(!close(pair[0]) && !close(pair[1]) && !close(p[0]) && !close(p[1]));
}
static void monitor_address_reuse(const char *self,int parent) {
    int output[2]; CHECK(!pipe2(output,O_CLOEXEC));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(setsid()>=0);
        CHECK(dup2(output[1],STDOUT_FILENO)==STDOUT_FILENO);
        CHECK(dup2(output[1],STDERR_FILENO)==STDERR_FILENO);
        close(output[0]); close(output[1]);
        if (parent) execl(self,self,"--address-output","monitored",NULL);
        else execl("/bin/sh","sh","-c",
            "unset SHROOT_TEST_KERNEL_PROFILE\n\"$1\" --address-output reuse 0 0",
            "sh",self,NULL);
        _exit(127);
    }
    close(output[1]);
    int pidfd=(int)syscall(SYS_pidfd_open,child,0); CHECK(pidfd>=0);
    int ep=epoll_create1(EPOLL_CLOEXEC); CHECK(ep>=0);
    struct epoll_event event={.events=EPOLLIN,.data.u32=0};
    CHECK(!epoll_ctl(ep,EPOLL_CTL_ADD,output[0],&event));
    event.data.u32=1;
    CHECK(!epoll_ctl(ep,EPOLL_CTL_ADD,pidfd,&event));
    unsigned pending=3;
    while (pending) {
        struct epoll_event ready[2];
        int count=epoll_wait(ep,ready,2,-1); CHECK(count>0);
        for (int index=0;index<count;++index) {
            if (ready[index].data.u32==0) {
                char text[4096]; ssize_t n=read(output[0],text,sizeof(text)); CHECK(n>=0);
                if (n) CHECK(write(STDERR_FILENO,text,(size_t)n)==n);
                else { CHECK(!epoll_ctl(ep,EPOLL_CTL_DEL,output[0],NULL)); pending&=~1U; }
            } else {
                CHECK(!epoll_ctl(ep,EPOLL_CTL_DEL,pidfd,NULL)); pending&=~2U;
            }
        }
    }
    int status; CHECK(waitpid(child,&status,0)==child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status)==0);
    close(ep); close(pidfd); close(output[0]);
    puts("PASS monitored Unix address reuse");
}
static void trace_address_reuse(void) {
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
        CHECK(!raise(SIGSTOP));
        CHECK(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
        CHECK(signal(SIGALRM,reuse_alarm)!=SIG_ERR);
        alarm(20);
        receive_address_reuse(0,0,0);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child,&status,__WALL)==child);
    CHECK(WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
    CHECK(!ptrace(PTRACE_SETOPTIONS,child,NULL,
        (void *)(uintptr_t)(PTRACE_O_TRACECLONE|PTRACE_O_TRACESYSGOOD|PTRACE_O_EXITKILL)));
    CHECK(!ptrace(PTRACE_SYSCALL,child,NULL,NULL));
    for (;;) {
        pid_t tid=waitpid(-1,&status,__WALL);
        CHECK(tid>0);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (tid!=child) continue;
            CHECK(WIFEXITED(status) && WEXITSTATUS(status)==0);
            break;
        }
        CHECK(WIFSTOPPED(status));
        int signal=WSTOPSIG(status);
        int deliver=signal==SIGALRM || signal==SIGPIPE ? signal : 0;
        CHECK(signal==SIGTRAP || signal==(SIGTRAP|0x80) || signal==SIGSTOP || deliver);
        CHECK(!ptrace(PTRACE_SYSCALL,tid,NULL,(void *)(uintptr_t)deliver));
    }
    puts("PASS traced Unix address reuse");
}
static void interrupt_address_reuse(void) {
    int start[2],ready[2],go[2];
    CHECK(!pipe2(start,O_CLOEXEC) && !pipe2(ready,O_CLOEXEC) && !pipe2(go,O_CLOEXEC));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        close(start[1]); close(ready[0]); close(go[1]);
        char byte;
        CHECK(read(start[0],&byte,1)==1 && byte=='s');
        reuse_ready_fd=ready[1]; reuse_go_fd=go[0];
        CHECK(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
        CHECK(signal(SIGALRM,reuse_alarm)!=SIG_ERR);
        alarm(20);
        receive_address_reuse(0,0,0);
        _exit(0);
    }
    close(start[0]); close(ready[1]); close(go[0]);
    CHECK(!ptrace(PTRACE_SEIZE,child,NULL,
        (void *)(uintptr_t)(PTRACE_O_TRACECLONE|PTRACE_O_EXITKILL)));
    CHECK(write(start[1],"s",1)==1);
    int status;
    CHECK(waitpid(child,&status,__WALL)==child);
    CHECK(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_CLONE);
    unsigned long worker=0;
    CHECK(!ptrace(PTRACE_GETEVENTMSG,child,NULL,&worker) && worker>0);
    CHECK(!ptrace(PTRACE_CONT,child,NULL,NULL));
    CHECK(waitpid((pid_t)worker,&status,__WALL)==(pid_t)worker);
    CHECK(WIFSTOPPED(status));
    CHECK(!ptrace(PTRACE_CONT,(pid_t)worker,NULL,NULL));
    char byte;
    CHECK(read(ready[0],&byte,1)==1 && byte=='r');
    CHECK(!ptrace(PTRACE_INTERRUPT,child,NULL,NULL));
    CHECK(waitpid(child,&status,__WALL)==child);
    CHECK(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP);
    CHECK(!ptrace(PTRACE_CONT,child,NULL,NULL));
    CHECK(write(go[1],"g",1)==1);
    for (;;) {
        pid_t tid=waitpid(-1,&status,__WALL);
        CHECK(tid>0);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (tid!=(pid_t)worker) {
                CHECK(tid==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
                break;
            }
        } else {
            CHECK(WIFSTOPPED(status));
            CHECK(!ptrace(PTRACE_CONT,tid,NULL,(void *)(uintptr_t)
                (WSTOPSIG(status)==SIGALRM ? SIGALRM : 0)));
        }
    }
    close(start[1]); close(ready[0]); close(go[1]);
    puts("PASS interrupted Unix address reuse");
}
static int check_name_size(int server,int client,socklen_t expected) {
    /* With overlapping outputs the last write wins. Compare the guest
     * with the independent native control, including partial failures. */
    socklen_t alias=sizeof(sa_family_t);
    CHECK(!syscall(SYS_getsockname,server,&alias,&alias));
    CHECK(expected>sizeof(sa_family_t) && (alias==expected || alias==AF_UNIX));
    int first=alias==AF_UNIX;
    const char *order=getenv("SHROOT_TEST_ADDRESS_FIRST_WRITE");
    if (order) CHECK(!strcmp(order,first ? "length" : "address"));
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    socklen_t *readonly=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(readonly!=MAP_FAILED);
    *readonly=sizeof(sa_family_t);
    CHECK(!mprotect(readonly,page,PROT_READ));
    for (int peer=0;peer<2;++peer) {
        int nr=peer ? SYS_getpeername : SYS_getsockname,fd=peer ? client : server;
        socklen_t length=0;
        CHECK(!syscall(nr,fd,NULL,&length));
        CHECK(length==expected);
        length=1;
        CHECK(syscall(nr,fd,NULL,&length)<0);
        CHECK(errno==EFAULT && length==(first ? expected : 1));
        sa_family_t family=0;
        CHECK(syscall(nr,fd,&family,readonly)<0 && errno==EFAULT);
        CHECK(family==(first ? 0 : AF_UNIX));
    }
    CHECK(!munmap(readonly,page));
    return first;
}
static void check_received_name(int pair[2],socklen_t expected,int first) {
    for (unsigned kind=0;kind<3;++kind) for (int fault=0;fault<2;++fault) {
        char byte=0;
        struct iovec payload={&byte,1};
        struct mmsghdr batch={.msg_hdr={.msg_iov=&payload,.msg_iovlen=1}};
        struct msghdr *m=&batch.msg_hdr;
        m->msg_namelen=fault ? 1 : sizeof(sa_family_t);
        m->msg_name=fault ? (void *)1 : (void *)&m->msg_namelen;
        CHECK(send(pair[0],"v",1,0)==1);
        long result=kind==0 ? syscall(SYS_recvfrom,pair[1],&byte,1,0,m->msg_name,&m->msg_namelen)
            : kind==1 ? recvmsg(pair[1],m,0) : recvmmsg(pair[1],&batch,1,0,NULL);
        if (fault) {
            CHECK(result==-1 && errno==EFAULT);
            CHECK(m->msg_namelen==(first ? expected : 1));
        } else {
            CHECK(result==1 && m->msg_namelen==(first ? AF_UNIX : expected));
        }
        CHECK(byte=='v' && recv(pair[1],&byte,1,0)<0 && errno==EAGAIN);
    }
}
static void listener_names(void) {
    struct sockaddr_un server={.sun_family=AF_UNIX},client;
    int n=snprintf(server.sun_path+1,sizeof(server.sun_path)-1,"S-listeners-%d",getpid());
    CHECK(n>0 && (size_t)n<sizeof(server.sun_path)-1);
    socklen_t size=offsetof(struct sockaddr_un,sun_path)+1+(unsigned)n;
    client=server; client.sun_path[1]='C';
    const int types[]={SOCK_STREAM,SOCK_SEQPACKET};
    int listeners[2],clients[2];
    for (unsigned i=0;i<2;++i) {
        listeners[i]=socket(AF_UNIX,types[i]|SOCK_CLOEXEC,0);
        CHECK(listeners[i]>=0 && !bind(listeners[i],(void *)&server,size) && !listen(listeners[i],2));
    }
    int dg=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0); CHECK(dg>=0);
    CHECK(!bind(dg,(void *)&server,size));
    CHECK(listen(dg,2)<0 && (errno==EOPNOTSUPP || errno==EACCES)); /* Android may deny listen first. */
    CHECK(!close(dg));
    for (unsigned i=0;i<2;++i) {
        clients[i]=socket(AF_UNIX,types[i]|SOCK_CLOEXEC,0);
        CHECK(clients[i]>=0 && !bind(clients[i],(void *)&client,size));
        CHECK(!connect(clients[i],(void *)&server,size));
    }
    pid_t relistener=fork(); CHECK(relistener>=0);
    if (!relistener) { CHECK(!listen(listeners[1],3)); _exit(0); }
    done(relistener);
    for (unsigned i=0;i<2;++i) {
        peer(clients[i],getpid(),geteuid(),getegid());
        int accepted=accept4(listeners[i],NULL,NULL,SOCK_CLOEXEC); CHECK(accepted>=0);
        peer(accepted,getpid(),geteuid(),getegid());
        CHECK(listen(accepted,1)<0 && errno==EINVAL);
        CHECK(!close(accepted) && !close(clients[i]));
        int next=socket(AF_UNIX,types[i]|SOCK_CLOEXEC,0); CHECK(next>=0);
        CHECK(!connect(next,(void *)&server,size));
        peer(next,i ? relistener : getpid(),geteuid(),getegid());
        CHECK(!close(next) && !close(listeners[i]));
    }
}
static void socket_output(void) {
    struct sockaddr_un address={.sun_family=AF_UNIX},peer_address;
    int n=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"shroot-output-%d",getpid());
    CHECK(n>0 && (size_t)n<sizeof(address.sun_path)-1);
    socklen_t size=offsetof(struct sockaddr_un,sun_path)+1+(unsigned)n;
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    CHECK(listener>=0 && !bind(listener,(void *)&address,size) && !listen(listener,1));
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); CHECK(client>=0);
    CHECK(!connect(client,(void *)&address,size));
    int first=check_name_size(listener,client,size);
    printf("SHROOT_ADDRESS_FIRST_WRITE %s\n",first ? "length" : "address");
    int pipefd[2]; CHECK(!pipe(pipefd));
    socklen_t capacity=sizeof(peer_address);
    CHECK(accept4(pipefd[0],(void *)&peer_address,&capacity,SOCK_STREAM)<0 && errno==EINVAL);
    CHECK(accept4(pipefd[0],(void *)&peer_address,&capacity,0)<0 && errno==ENOTSOCK);
    CHECK(accept4(listener,(void *)&peer_address,&capacity,SOCK_STREAM)<0 && errno==EINVAL);
    CHECK(capacity==sizeof(peer_address) && !close(pipefd[0]) && !close(pipefd[1]));
    for (int i=0;i<2;++i) {
        int fd=i ? client : listener;
        socklen_t length=(socklen_t)-1;
        memset(&peer_address,0,sizeof(peer_address));
        CHECK((i ? getpeername(fd,(void *)&peer_address,&length) : getsockname(fd,(void *)&peer_address,&length))<0);
        CHECK(errno==EINVAL && length==(socklen_t)-1 && !peer_address.sun_family);
        length=sizeof(sa_family_t);
        CHECK(!(i ? getpeername(fd,(void *)&peer_address,&length) : getsockname(fd,(void *)&peer_address,&length)));
        CHECK(length==size && peer_address.sun_family==AF_UNIX && !peer_address.sun_path[1]);
    }
    unsigned before=md_test_open_fds();
    CHECK(accept4(listener,(void *)&peer_address,NULL,SOCK_CLOEXEC)<0 && errno==EFAULT);
    CHECK(accept4(listener,NULL,NULL,SOCK_CLOEXEC)<0 && errno==EAGAIN);
    CHECK(md_test_open_fds()==before && !close(client) && !close(listener));

    int pair[2]; CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    CHECK(!bind(pair[0],(void *)&address,size));
    check_received_name(pair,size,first);
    char byte=0;
    for (int fault=0;fault<2;++fault) {
        socklen_t length=(socklen_t)-1;
        socklen_t *capacity=fault ? NULL : &length;
        CHECK(recvfrom(pair[1],&byte,1,0,(void *)&peer_address,capacity)<0 && errno==EAGAIN);
        CHECK(send(pair[0],"v",1,0)==1);
        byte=0;
        CHECK(recvfrom(pair[1],&byte,1,0,(void *)&peer_address,capacity)<0 && errno==(fault ? EFAULT : EINVAL));
        CHECK(byte=='v' && length==(socklen_t)-1);
        CHECK(recv(pair[1],&byte,1,0)<0 && errno==EAGAIN);
    }
    CHECK(!close(pair[0]) && !close(pair[1]));
    puts("PASS Unix address output: truncation, error order, accepted and received queue consumption");
}
static void socket_paths(void) {
    CHECK(!mkdir("/tmp/socket-paths",0700));
    int dir=open("/tmp/socket-paths",O_PATH|O_DIRECTORY|O_CLOEXEC); CHECK(dir>=0);
    CHECK(!rename("/tmp/socket-paths","/tmp/socket-moved"));
    pid_t parent=getpid();
    for (unsigned foreign=0;foreign<2;++foreign) {
        pid_t child=foreign ? fork() : 0; CHECK(child>=0);
        if (!child) {
            struct sockaddr_un a={.sun_family=AF_UNIX};
            if (foreign) snprintf(a.sun_path,sizeof(a.sun_path),"/proc/%d/fd/%d/attach",parent,dir);
            else snprintf(a.sun_path,sizeof(a.sun_path),"/proc/thread-self/fd/%d/attach",dir);
            printf("socket path %s\n",a.sun_path);
            int server=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); CHECK(server>=0);
            CHECK(!bind(server,(void *)&a,sizeof(a)) && !listen(server,1));
            struct sockaddr_un observed={0}; socklen_t size=sizeof(observed);
            CHECK(!getsockname(server,(void *)&observed,&size));
            CHECK(size==offsetof(struct sockaddr_un,sun_path)+strlen(a.sun_path)+1
                && !strcmp(a.sun_path,observed.sun_path));
            int client=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); CHECK(client>=0);
            CHECK(!connect(client,(void *)&a,sizeof(a)));
            check_name_size(server,client,size);
            int accepted=accept4(server,NULL,NULL,SOCK_CLOEXEC); CHECK(accepted>=0);
            char value; CHECK(write(client,"s",1)==1 && read(accepted,&value,1)==1 && value=='s');
            CHECK(!unlinkat(dir,"attach",0));
            CHECK(!close(accepted) && !close(client) && !close(server));
            datagram_paths(dir,&a,parent);
            if (foreign) _exit(0);
        }
        if (foreign) done(child);
    }
    struct sockaddr_un a={.sun_family=AF_UNIX};
    snprintf(a.sun_path,sizeof(a.sun_path),"/proc/self/fd/%d/attach",dir);
    CHECK(!close(dir));
    int server=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); CHECK(server>=0);
    /* The reused FD is a socket, never the former directory. */
    CHECK(bind(server,(void *)&a,sizeof(a))<0 && (errno==ENOTDIR || errno==ENOENT || errno==EBADF));
    CHECK(!close(server) && !rmdir("/tmp/socket-moved"));
    puts("PASS socket paths: retained and foreign proc-FD directories, rename, original names and closed/reused descriptors");
}
static void socket_name_pair(int listener,int client,const struct sockaddr_un *address,socklen_t size) {
    for (unsigned peer=0;peer<2;++peer) {
        struct sockaddr_un observed={0}; socklen_t n=sizeof(observed);
        CHECK(!(peer ? getpeername(client,(void *)&observed,&n) : getsockname(listener,(void *)&observed,&n)));
        CHECK(n==size && !memcmp(&observed,address,size));
    }
}
static void socket_mount_paths(const char *self) {
    CHECK(!unshare(CLONE_NEWNS));
    char directory[64]; snprintf(directory,sizeof(directory),"/tmp/md-socket-mount-%d",getpid());
    CHECK(!mkdir(directory,0700));
    CHECK(!mount("none",directory,"tmpfs",0,"mode=0700"));
    struct sockaddr_un address={.sun_family=AF_UNIX};
    snprintf(address.sun_path,sizeof(address.sun_path),"%s/socket",directory);
    socklen_t size=offsetof(struct sockaddr_un,sun_path)+strlen(address.sun_path)+1;
    for (unsigned i=0;i<3;++i) {
        int types[]={SOCK_STREAM,SOCK_SEQPACKET,SOCK_DGRAM};
        int fd=socket(AF_UNIX,types[i],0); CHECK(fd>=0);
        CHECK(!bind(fd,(void *)&address,size));
        int client=socket(AF_UNIX,types[i],0); CHECK(client>=0);
        if (types[i]!=SOCK_DGRAM) CHECK(!listen(fd,1));
        CHECK(!connect(client,(void *)&address,size));
        CHECK(!unlink(address.sun_path));
        pid_t child=fork(); CHECK(child>=0);
        if (!child) {
            CHECK(!unshare(CLONE_NEWNS));
            CHECK(!umount2(directory,MNT_DETACH));
            socket_name_pair(fd,client,&address,size);
            pid_t confined=fork(); CHECK(confined>=0);
            if (!confined) {
                CHECK(!chdir(directory) && !chroot(".") && !chdir("/"));
                socket_name_pair(fd,client,&address,size);
                struct sockaddr_un local; socklen_t n=sizeof(local);
                CHECK(!getsockname(client,(void *)&local,&n));
                CHECK(n==offsetof(struct sockaddr_un,sun_path));
                _exit(0);
            }
            done(confined);
            CHECK(!fcntl(fd,F_SETFD,0));
            char number[32]; snprintf(number,sizeof(number),"%d",fd);
            execl(self,"ipc-credentials","--socket-name",number,address.sun_path,(char *)NULL);
            perror("socket-name exec");
            _exit(99);
        }
        done(child); close(client); close(fd);
    }
    CHECK(!umount(directory) && !rmdir(directory));
    puts("PASS socket names: tmpfs, unlink, detached mounts, inherited/exec descriptors and peer addresses");
}
static void send_control(int fd, const struct ucred *claim, int right, int error) {
    char data='m'; struct iovec io={&data,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(sizeof(int))]; } c={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=c.bytes,
        .msg_controllen=(claim?CMSG_SPACE(sizeof(*claim)):0)+(right>=0?CMSG_SPACE(sizeof(int)):0)};
    if (claim) {
        struct cmsghdr *h=CMSG_FIRSTHDR(&m);
        *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(*claim)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS};
        memcpy(CMSG_DATA(h),claim,sizeof(*claim));
    }
    if (right>=0) {
        struct cmsghdr *h=(void *)(c.bytes+(claim?CMSG_SPACE(sizeof(*claim)):0));
        *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
        memcpy(CMSG_DATA(h),&right,sizeof(right));
    }
    if (!error) CHECK(sendmsg(fd,&m,0)==1);
    else { errno=0; CHECK(sendmsg(fd,&m,0)==-1 && errno==error); }
}
static void send_claim(int fd, pid_t pid, uid_t uid, int right, int error) {
    send_control(fd,&(struct ucred){pid,uid,getgid()},right,error);
}
static void send_identity(int fd, uid_t uid, int right, int success) {
    send_claim(fd,getpid(),uid,right,success ? 0 : EPERM);
}
static void receive_sender(int fd, pid_t pid, uid_t uid, gid_t gid, int flags, int batch, int rights) {
    char data; struct iovec io={&data,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(sizeof(int))]; } c={0};
    struct mmsghdr m={.msg_hdr={.msg_iov=&io,.msg_iovlen=1,.msg_control=c.bytes,
        .msg_controllen=CMSG_SPACE(sizeof(struct ucred))+(rights?CMSG_SPACE(sizeof(int)):0)}};
    CHECK((batch?recvmmsg(fd,&m,1,flags,NULL):recvmsg(fd,&m.msg_hdr,flags))==1 && data=='m');
    CHECK(!batch || m.msg_len==1);
    int seen=0, descriptors=0;
    for (struct cmsghdr *h=CMSG_FIRSTHDR(&m.msg_hdr);h;h=CMSG_NXTHDR(&m.msg_hdr,h)) {
        CHECK(h->cmsg_level==SOL_SOCKET);
        if (h->cmsg_type==SCM_CREDENTIALS) {
            struct ucred value; CHECK(h->cmsg_len==CMSG_LEN(sizeof(value)));
            memcpy(&value,CMSG_DATA(h),sizeof(value));
            if (value.pid!=pid || value.uid!=uid || value.gid!=gid)
                fprintf(stderr,"sender %d:%u:%u expected %d:%u:%u\n",value.pid,value.uid,value.gid,pid,uid,gid);
            CHECK(value.pid==pid && value.uid==uid && value.gid==gid); seen++;
        } else {
            CHECK(h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(sizeof(int)));
            int right; memcpy(&right,CMSG_DATA(h),sizeof(right));
            CHECK(fcntl(right,F_GETFD)==(flags&MSG_CMSG_CLOEXEC ? FD_CLOEXEC : 0));
            peer(right,getpid(),0,0); CHECK(!close(right)); descriptors++;
        }
    }
    CHECK(seen==1 && descriptors==rights && !(m.msg_hdr.msg_flags&MSG_CTRUNC));
}
static void receive_identity(int fd, pid_t pid, uid_t uid, int flags, int batch, int rights) {
    receive_sender(fd,pid,uid,0,flags,batch,rights);
}
static volatile sig_atomic_t broken_count, broken_code, broken_pid;
static void broken_pipe(int signal, siginfo_t *info, void *context) {
    (void)context;
    if (signal==SIGPIPE) { ++broken_count; broken_code=info->si_code; broken_pid=info->si_pid; }
}
static void send_signals(int mode, int credentials) {
    int pair[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    CHECK(!shutdown(pair[1],SHUT_WR));
    struct sigaction action={.sa_sigaction=broken_pipe,.sa_flags=SA_SIGINFO};
    sigemptyset(&action.sa_mask); CHECK(!sigaction(SIGPIPE,&action,NULL));
    if (mode==2) {
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGPIPE);
        CHECK(!sigprocmask(SIG_BLOCK,&mask,NULL));
    }
    char byte='s'; struct iovec io={&byte,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))]; } control={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,
        .msg_controllen=credentials ? CMSG_SPACE(sizeof(struct ucred)) : CMSG_SPACE(sizeof(int))};
    control.align=(struct cmsghdr){.cmsg_len=credentials ? CMSG_LEN(sizeof(struct ucred)) : CMSG_LEN(sizeof(int)),
        .cmsg_level=SOL_SOCKET,.cmsg_type=credentials ? SCM_CREDENTIALS : SCM_RIGHTS};
    if (credentials) {
        struct ucred cred={getpid(),getuid(),getgid()}; memcpy(CMSG_DATA(&control.align),&cred,sizeof(cred));
    } else memcpy(CMSG_DATA(&control.align),&pair[0],sizeof(pair[0]));
    if (mode==3 || mode==4) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_sendmsg,0,4),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(unsigned)pair[1],0,2),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(uintptr_t)&m,mode==3 ? 1 : 0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPIPE)
        };
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
    }
    CHECK(sendmsg(pair[1],&m,mode==1 ? MSG_NOSIGNAL : 0)==-1 && errno==EPIPE);
    if (mode==2) {
        sigset_t pending; CHECK(!sigpending(&pending));
        CHECK(!broken_count && sigismember(&pending,SIGPIPE));
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGPIPE);
        CHECK(!sigprocmask(SIG_UNBLOCK,&mask,NULL));
    }
    /* Mode 3 rejects the original call. Mode 4 accepts it but rejects a helper's
     * replacement header; the captured host send now reaches the real EPIPE. */
    CHECK(broken_count==((mode==0 || mode==2 || mode==4) ? 1 : 0));
    if (broken_count) CHECK(broken_pid==getpid() && broken_code==SI_USER);
    close(pair[0]); close(pair[1]);
    printf("PASS %s send SIGPIPE mode=%d\n",credentials ? "credential" : "captured",mode);
}
static void send_inputs(int protected, int full) {
    int pair[2], one=1; CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    CHECK(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    CHECK(!prctl(PR_SET_DUMPABLE,0)); peer(pair[1],getpid(),0,0);
    CHECK(!prctl(PR_SET_DUMPABLE,!protected));
    int held[256], count=0;
    if (full) {
        struct rlimit limits; CHECK(!getrlimit(RLIMIT_NOFILE,&limits));
        limits.rlim_cur=128; CHECK(!setrlimit(RLIMIT_NOFILE,&limits));
        int fd;
        while ((fd=dup(pair[0]))>=0) { CHECK(count<256); held[count++]=fd; }
        CHECK(errno==EMFILE);
        send_identity(pair[1],0,pair[0],1);
        for (int i=0;i<count;++i) close(held[i]);
        receive_identity(pair[0],getpid(),0,MSG_CMSG_CLOEXEC,0,1);
    } else {
        /* A private token must not fill an invalid application input slot. */
        close(0);
        char byte='b'; struct iovec io={&byte,1};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(sizeof(int))]; } control={0};
        struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
        control.align=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(struct ucred)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS};
        struct ucred cred={getpid(),0,0}; memcpy(CMSG_DATA(&control.align),&cred,sizeof(cred));
        struct cmsghdr *h=(void *)(control.bytes+CMSG_SPACE(sizeof(cred)));
        *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
        int invalid=0; memcpy(CMSG_DATA(h),&invalid,sizeof(invalid));
        CHECK(sendmsg(pair[1],&m,MSG_NOSIGNAL)==-1 && errno==EBADF);
        CHECK(recv(pair[0],&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
        CHECK(fcntl(0,F_GETFD)==-1 && errno==EBADF);
    }
    close(pair[0]); close(pair[1]);
    printf("PASS credential send inputs protected=%d full=%d\n",protected,full);
}
enum { SEND_LIFETIME_BYTES=1024*1024 };
struct paused_send { int socket, right, protected, credentials; };
static int paused_sender(void *opaque) {
    struct paused_send *p=opaque;
    CHECK(!prctl(PR_SET_PDEATHSIG,SIGKILL));
    if (p->protected) CHECK(!prctl(PR_SET_DUMPABLE,0));
    char *bytes=malloc(SEND_LIFETIME_BYTES); CHECK(bytes); memset(bytes,'m',SEND_LIFETIME_BYTES);
    struct iovec io={bytes,SEND_LIFETIME_BYTES};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(sizeof(int))]; } control={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,
        .msg_controllen=CMSG_SPACE(sizeof(int))+(p->credentials ? CMSG_SPACE(sizeof(struct ucred)) : 0)};
    struct cmsghdr *h=&control.align;
    if (p->credentials) {
        *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(struct ucred)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS};
        struct ucred cred={getpid(),0,0}; memcpy(CMSG_DATA(h),&cred,sizeof(cred));
        h=(void *)(control.bytes+CMSG_SPACE(sizeof(cred)));
    }
    *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    memcpy(CMSG_DATA(h),&p->right,sizeof(p->right));
    CHECK(sendmsg(p->socket,&m,MSG_NOSIGNAL)==SEND_LIFETIME_BYTES);
    free(bytes);
    return 0;
}
static void receive_right(int fd) {
    char byte; struct iovec io={&byte,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    CHECK(recvmsg(fd,&m,MSG_CMSG_CLOEXEC)==1 && byte=='m' && !(m.msg_flags&MSG_CTRUNC));
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    CHECK(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS
        && h->cmsg_len==CMSG_LEN(sizeof(int)) && !CMSG_NXTHDR(&m,h));
    int right; memcpy(&right,CMSG_DATA(h),sizeof(right));
    CHECK(fcntl(right,F_GETFD)==FD_CLOEXEC);
    peer(right,getpid(),0,0); CHECK(!close(right));
}
static void prepare_rights_delivery(void) {
    /* Admit reusable return transport with an actual FD transfer. Logical
     * dumpability must not be used to select a host capture mechanism. */
    int pair[2]; CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));
    send_identity(pair[1],getuid(),pair[1],1);
    receive_right(pair[0]);
    CHECK(!close(pair[0]) && !close(pair[1]));
}
static void lifetime_pipe(int pair[2], int high) {
    CHECK(!pipe2(pair,O_CLOEXEC|O_NONBLOCK));
    if (high) {
        int writer=fcntl(pair[1],F_DUPFD_CLOEXEC,256);
        CHECK(writer>=256 && !close(pair[1]));
        pair[1]=writer;
    }
}
static void send_lifetime(int protected, int cancel, int credentials) {
    int pair[2], right[2], unrelated[2], one=1, capacity=4096;
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,right));
    lifetime_pipe(unrelated,cancel);
    if (credentials) CHECK(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    CHECK(!setsockopt(pair[1],SOL_SOCKET,SO_SNDBUF,&capacity,sizeof(capacity)));
    prepare_rights_delivery();
    size_t size=1024*1024; void *stack=malloc(size); CHECK(stack);
    struct descriptor_snapshot before=snapshot_descriptors();
    struct paused_send context={pair[1],right[0],protected,credentials};
    pid_t child=clone(paused_sender,(char *)stack+size,CLONE_FILES|SIGCHLD,&context); CHECK(child>0);
    /* EVENT_WAIT: the first payload byte proves the helper entered sendmsg.
     * Its bounded socket cannot accept the remaining megabyte until we drain it.
     * The enclosing launch deadline bounds missing delivery/cleanup. */
    if (credentials) receive_identity(pair[0],child,0,MSG_CMSG_CLOEXEC,0,1);
    else receive_right(pair[0]);
    CHECK(!close(unrelated[1]));
    char byte; CHECK(read(unrelated[0],&byte,1)==0);
    /* Table turns must be released and only captured inputs retained while
     * the syscall is blocked. Reusing the original slot cannot retarget it. */
    CHECK(dup3(unrelated[0],pair[1],O_CLOEXEC)==pair[1]);
    /* kill() requests termination. Keep the stream full until termination
     * is observed, so draining it cannot complete a still-live send. */
    if (cancel) cancel_child(child);
    size_t received=1;
    char bytes[8192]; ssize_t n;
    while ((n=read(pair[0],bytes,sizeof(bytes)))>0) {
        received+=(size_t)n;
        for (ssize_t i=0;i<n;++i) CHECK(bytes[i]=='m');
    }
    if (n || (cancel ? received>=SEND_LIFETIME_BYTES : received!=SEND_LIFETIME_BYTES)) {
        fprintf(stderr,"send lifecycle protected=%d cancel=%d credentials=%d: received=%zu read=%zd error=%d\n",
            protected,cancel,credentials,received,n,n<0 ? errno : 0);
        exit(1);
    }
    if (!cancel) done(child);
    unchanged_descriptors(&before,unrelated[1]);
    CHECK(!close(pair[0]) && !close(pair[1]) && !close(right[0]) && !close(right[1]));
    CHECK(!close(unrelated[0])); free(stack);
    printf("PASS %s send lifecycle protected=%d cancel=%d\n",credentials ? "credential" : "captured",protected,cancel);
}
static void datagram_ready(int fd) {
    /* EVENT_WAIT: routed loopback may forward the datagram asynchronously. */
    struct pollfd ready={.fd=fd,.events=POLLIN};
    CHECK(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
}
static void inet_argument_widths(void) {
    const unsigned long high=1UL<<32;
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0); CHECK(fd>=0);
    const void *fault=(const void *)1;
    CHECK(syscall(SYS_bind,fd,fault,sizeof(struct sockaddr_storage)+1)<0 && errno==EINVAL);
    CHECK(syscall(SYS_connect,fd,fault,UINT32_MAX)<0 && errno==EINVAL);
    CHECK(syscall(SYS_setsockopt,fd,SOL_SOCKET,SO_PRIORITY,fault,UINT32_MAX)<0 && errno==EINVAL);
    int priority=3;
    CHECK(!syscall(SYS_setsockopt,high|fd,high|SOL_SOCKET,high|SO_PRIORITY,&priority,high|sizeof(priority)));
    priority=0;
    socklen_t bytes=sizeof(priority);
    CHECK(!getsockopt(fd,SOL_SOCKET,SO_PRIORITY,&priority,&bytes) && priority==3);
    priority=0;
    CHECK(!syscall(SYS_getsockopt,fd,high|SOL_SOCKET,high|SO_PRIORITY,&priority,&bytes) && priority==3);
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    bytes=sizeof(address);
    CHECK(!syscall(SYS_bind,fd,&address,high|bytes));
    CHECK(!getsockname(fd,(void *)&address,&bytes) && address.sin_port);
    CHECK(!syscall(SYS_connect,fd,&address,high|bytes));
    CHECK(syscall(SYS_sendto,fd,"x",1,high|MSG_DONTWAIT,&address,high|bytes)==1);
    datagram_ready(fd);
    char byte=0;
    CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==1 && byte=='x');
    CHECK(!close(fd));
}
static void inet_rights(int family) {
    int fd=socket(family,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0); CHECK(fd>=0);
    union { struct sockaddr_in v4; struct sockaddr_in6 v6; } address={0};
    socklen_t length;
    if (family==AF_INET) {
        address.v4=(struct sockaddr_in){.sin_family=family,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        length=sizeof(address.v4);
    } else {
        address.v6=(struct sockaddr_in6){.sin6_family=family,.sin6_addr=IN6ADDR_LOOPBACK_INIT};
        length=sizeof(address.v6);
    }
    CHECK(!bind(fd,(void *)&address,length));
    CHECK(!getsockname(fd,(void *)&address,&length));
    CHECK(!connect(fd,(void *)&address,length));
    char byte='n'; struct iovec io={&byte,1};
    CHECK(send(fd,&byte,1,0)==1);
    datagram_ready(fd);
    struct sockaddr_storage source;
    struct msghdr peek={.msg_iov=&io,.msg_iovlen=1,.msg_name=&source,.msg_namelen=(socklen_t)-1};
    CHECK(recvmsg(fd,&peek,MSG_DONTWAIT)<0 && errno==EINVAL);
    peek.msg_name=NULL;
    CHECK(recvmsg(fd,&peek,MSG_PEEK)==1 && peek.msg_namelen==(socklen_t)-1);
    peek.msg_name=&source; peek.msg_namelen=sizeof(source)+64;
    CHECK(recvmsg(fd,&peek,MSG_PEEK)==1 && peek.msg_namelen==length && !memcmp(&source,&address,length));
    socklen_t invalid=(socklen_t)-1;
    byte=0;
    CHECK(recvfrom(fd,&byte,1,MSG_DONTWAIT,(void *)&source,&invalid)<0 && errno==EINVAL && byte=='n');
    CHECK(recv(fd,&byte,1,MSG_DONTWAIT)<0 && errno==EAGAIN);
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    control.align=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    memcpy(CMSG_DATA(&control.align),&fd,sizeof(fd));
    struct descriptor_snapshot before=snapshot_descriptors();
    errno=0; ssize_t sent=sendmsg(fd,&message,MSG_NOSIGNAL);
    if (sent!=1) fprintf(stderr,"non-Unix send result=%zd errno=%d\n",sent,errno);
    CHECK(sent==1);
    datagram_ready(fd);
    byte=0; ssize_t received=recvmsg(fd,&message,MSG_DONTWAIT);
    if (received!=1 || byte!='n' || message.msg_controllen)
        fprintf(stderr,"non-Unix receive result=%zd errno=%d byte=%d control=%zu flags=%#x\n",
            received,errno,byte,message.msg_controllen,message.msg_flags);
    CHECK(received==1 && byte=='n' && !message.msg_controllen);
    CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    union { struct cmsghdr align; char bytes[3*CMSG_SPACE(sizeof(int))]; } mixed={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=mixed.bytes,.msg_controllen=sizeof(mixed)};
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    *h=(struct cmsghdr){.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS,.cmsg_len=CMSG_LEN(sizeof(int))};
    int badfd=-1; memcpy(CMSG_DATA(h),&badfd,sizeof(badfd));
    h=CMSG_NXTHDR(&m,h);
    *h=(struct cmsghdr){.cmsg_level=family==AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
        .cmsg_type=family==AF_INET ? IP_TTL : IPV6_HOPLIMIT,.cmsg_len=CMSG_LEN(sizeof(int))};
    int hops=256; memcpy(CMSG_DATA(h),&hops,sizeof(hops));
    struct cmsghdr *last=CMSG_NXTHDR(&m,h);
    *last=(struct cmsghdr){.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS,.cmsg_len=CMSG_LEN(1)};
    CHECK(sendmsg(fd,&m,0)<0 && errno==EINVAL);
    hops=32; memcpy(CMSG_DATA(h),&hops,sizeof(hops));
    CHECK(sendmsg(fd,&m,0)==1);
    datagram_ready(fd); CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==1 && byte=='n');
    struct mmsghdr partial[2]={{.msg_hdr=m},{.msg_hdr=m}};
    partial[1].msg_hdr.msg_controllen=sizeof(struct cmsghdr);
    CHECK(sendmmsg(fd,partial,2,MSG_NOSIGNAL)==1 && partial[0].msg_len==1 && !partial[1].msg_len);
    datagram_ready(fd); CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==1 && byte=='n');
    CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,4,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getsockopt,0,4),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,1,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        int domain=0; socklen_t bytes=sizeof(domain);
        CHECK(getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&domain,&bytes)<0 && errno==EACCES);
        /* Guest policy sees the original register, not the decoded level. */
        CHECK(syscall(SYS_getsockopt,fd,(1UL<<32)|SOL_SOCKET,SO_DOMAIN,&domain,&bytes)<0 && errno==EPERM);
        CHECK(sendmsg(fd,&m,MSG_NOSIGNAL)==1);
        message.msg_name=&address; message.msg_namelen=length; message.msg_control=NULL;
        CHECK(sendmsg(fd,&message,MSG_NOSIGNAL)==1);
        struct mmsghdr batch[2]={{.msg_hdr=message},{.msg_hdr=message}};
        CHECK(sendmmsg(fd,batch,2,MSG_NOSIGNAL)==2 && batch[0].msg_len==1 && batch[1].msg_len==1);
        CHECK(sendto(fd,&byte,1,MSG_NOSIGNAL,(void *)&address,length)==1);
        _exit(0);
    }
    done(child);
    for (unsigned i=0;i<5;++i) { datagram_ready(fd); CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==1 && byte=='n'); }
    CHECK(recv(fd,&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    unchanged_descriptors(&before,-1);
    CHECK(!close(fd));
}
static void inet_stream_batch(void) {
    int listener=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    int sender=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    CHECK(listener>=0 && sender>=0);
    int limit=4096;
    CHECK(!setsockopt(listener,SOL_SOCKET,SO_RCVBUF,&limit,sizeof(limit)));
    CHECK(!setsockopt(sender,SOL_SOCKET,SO_SNDBUF,&limit,sizeof(limit)));
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t length=sizeof(address);
    CHECK(!bind(listener,(void *)&address,length) && !listen(listener,1));
    CHECK(!getsockname(listener,(void *)&address,&length));
    CHECK(!connect(sender,(void *)&address,length));
    int peer=accept4(listener,NULL,NULL,SOCK_CLOEXEC); CHECK(peer>=0);
    /* A short successful write ends the batch. Even a zero-byte next entry
     * must stay untouched, regardless of available space in the send queue. */
    const size_t size=512*1024;
    char *payload=calloc(1,size); CHECK(payload);
    struct iovec v[]={{payload,size},{NULL,0}};
    struct mmsghdr batch[2]={
        {.msg_hdr={.msg_iov=v,.msg_iovlen=1},.msg_len=0},
        {.msg_hdr={.msg_iov=v+1,.msg_iovlen=1},.msg_len=99}};
    long sent=syscall(SYS_sendmmsg,sender,batch,2,MSG_DONTWAIT|MSG_NOSIGNAL);
    if (sent!=1 || !batch[0].msg_len || batch[0].msg_len>=size || batch[1].msg_len!=99)
        fprintf(stderr,"TCP batch: sent=%ld lengths=%u,%u\n",sent,batch[0].msg_len,batch[1].msg_len);
    CHECK(sent==1 && batch[0].msg_len>0 && batch[0].msg_len<size && batch[1].msg_len==99);
    free(payload);
    CHECK(!close(sender) && !close(peer) && !close(listener));
}
static void nonunix_rights(void) {
    inet_argument_widths();
    inet_rights(AF_INET); inet_rights(AF_INET6);
    inet_stream_batch();
    puts("PASS non-Unix ancillary send: native payload, no rights and unchanged caller table");
}
static void send_contract(void) {
    nonunix_rights();
    for (int credentials=0;credentials<2;++credentials) for (int mode=0;mode<(credentials ? 5 : 3);++mode) {
        pid_t child=fork(); CHECK(child>=0);
        if (!child) { send_signals(mode,credentials); exit(0); }
        done(child);
    }
    for (int protected=0;protected<2;++protected) for (int full=0;full<2;++full) {
        pid_t child=fork(); CHECK(child>=0);
        if (!child) { send_inputs(protected,full); exit(0); }
        done(child);
    }
    for (int credentials=0;credentials<2;++credentials)
        for (int protected=0;protected<2;++protected) for (int cancel=0;cancel<2;++cancel)
            send_lifetime(protected,cancel,credentials);
}
struct paused_receive { int socket, protected; };
static int paused_receiver(void *opaque) {
    struct paused_receive *p=opaque;
    CHECK(!prctl(PR_SET_PDEATHSIG,SIGKILL));
    if (p->protected) CHECK(!prctl(PR_SET_DUMPABLE,0));
    char *bytes=malloc(2*SEND_LIFETIME_BYTES); CHECK(bytes);
    struct iovec io={bytes,2*SEND_LIFETIME_BYTES};
    union { struct cmsghdr align; char bytes[128]; } control={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    CHECK(recvmsg(p->socket,&m,MSG_WAITALL)==2*SEND_LIFETIME_BYTES);
    CHECK(!m.msg_controllen);
    for (unsigned i=0;i<2*SEND_LIFETIME_BYTES;++i) CHECK(bytes[i]=='r');
    free(bytes); return 0;
}
static void receive_lifetime(int protected, int cancel) {
    int pair[2], unrelated[2], capacity=4096;
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    lifetime_pipe(unrelated,cancel);
    CHECK(!setsockopt(pair[1],SOL_SOCKET,SO_SNDBUF,&capacity,sizeof(capacity)));
    prepare_rights_delivery();
    size_t size=1024*1024; void *stack=malloc(size); CHECK(stack);
    struct descriptor_snapshot before=snapshot_descriptors();
    struct paused_receive context={pair[0],protected};
    pid_t child=clone(paused_receiver,(char *)stack+size,CLONE_FILES|SIGCHLD,&context); CHECK(child>0);
    char *bytes=malloc(SEND_LIFETIME_BYTES); CHECK(bytes); memset(bytes,'r',SEND_LIFETIME_BYTES);
    /* EVENT_WAIT: a megabyte cannot fit in the bounded send buffer. Successful
     * send proves the receiver entered MSG_WAITALL and drained its first half.
     * Launch deadline bounds both the receive and exact cancellation/reaping. */
    CHECK(send(pair[1],bytes,SEND_LIFETIME_BYTES,MSG_NOSIGNAL)==SEND_LIFETIME_BYTES);
    CHECK(!close(unrelated[1]));
    char byte; CHECK(read(unrelated[0],&byte,1)==0);
    CHECK(dup3(unrelated[0],pair[0],O_CLOEXEC)==pair[0]);
    if (cancel) cancel_child(child);
    else {
        CHECK(send(pair[1],bytes,SEND_LIFETIME_BYTES,MSG_NOSIGNAL)==SEND_LIFETIME_BYTES);
        done(child);
    }
    CHECK(send(pair[1],"x",1,MSG_NOSIGNAL)==-1 && errno==EPIPE);
    unchanged_descriptors(&before,unrelated[1]);
    CHECK(!close(pair[0]) && !close(pair[1]) && !close(unrelated[0])); free(bytes); free(stack);
    printf("PASS receive lifecycle protected=%d cancel=%d\n",protected,cancel);
}
static void messages(void) {
    int pair[2], transferred[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !socketpair(AF_UNIX,SOCK_STREAM,0,transferred));
    int one=1; CHECK(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        send_identity(pair[1],0,transferred[0],1);
        CHECK(!setuid(1234));
        send_identity(pair[1],0,-1,0);
        send_identity(pair[1],1234,-1,1);
        _exit(0);
    }
    done(child); // Credentials must describe send-time identity after sender exit.
    receive_identity(pair[0],child,0,MSG_PEEK|MSG_CMSG_CLOEXEC,0,1);
    receive_identity(pair[0],child,0,MSG_CMSG_CLOEXEC,1,1);
    receive_identity(pair[0],child,1234,0,0,0);
    close(pair[0]); close(pair[1]); close(transferred[0]); close(transferred[1]);
    puts("PASS explicit message credentials: queued identity, rejected forgery, peek, recv batch, SCM_RIGHTS");
}
static void claimed_process(void) {
    int pair[2], transferred[2], one=1;
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair)
        && !socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,transferred)
        && !setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    /* No explicit claim. The receiver needs the sender's real IDs at send
     * time, not its effective IDs or the socket creator's SO_PEERCRED. */
    pid_t sender=fork(); CHECK(sender>=0);
    if (!sender) {
        CHECK(!setresgid(0,2345,0) && !setresuid(3456,1234,0));
        CHECK(getuid()==3456 && geteuid()==1234 && !getgid() && getegid()==2345);
        send_control(pair[1],NULL,transferred[0],0);
        _exit(0);
    }
    done(sender);
    receive_identity(pair[0],sender,3456,MSG_PEEK|MSG_CMSG_CLOEXEC,0,1);
    receive_identity(pair[0],sender,3456,MSG_CMSG_CLOEXEC,1,1);
    /* A plain write has no identity descriptor. Read its kernel credentials
     * while the sender is a zombie, with distinct real and effective IDs. */
    sender=fork(); CHECK(sender>=0);
    if (!sender) {
        CHECK(!setresgid(4567,2345,0) && !setresuid(3456,1234,0));
        CHECK(write(pair[1],"m",1)==1);
        _exit(0);
    }
    siginfo_t info;
    CHECK(!waitid(P_PID,sender,&info,WEXITED|WNOWAIT) && info.si_code==CLD_EXITED && !info.si_status);
    receive_sender(pair[0],sender,3456,4567,MSG_PEEK,0,0);
    receive_sender(pair[0],sender,3456,4567,0,1,0);
    done(sender);
    CHECK(!close(transferred[0]) && !close(transferred[1]));
    pid_t parent=getpid(), child=fork(); CHECK(child>=0);
    if (!child) {
        send_claim(pair[1],parent,1234,-1,0);
        send_claim(pair[1],0,0,-1,ESRCH);
        CHECK(!setuid(1234));
        send_claim(pair[1],parent,1234,-1,EPERM);
        send_claim(pair[1],getpid(),1234,-1,0);
        _exit(0);
    }
    done(child);
    receive_identity(pair[0],parent,1234,MSG_PEEK,0,0);
    receive_identity(pair[0],parent,1234,0,0,0);
    receive_identity(pair[0],child,1234,0,0,0);
    CHECK(!close(pair[0]) && !close(pair[1]));
    puts("PASS claimed process: privileged parent PID, unauthorized/missing rejection, peek and sender exit");
}
static void truncation(void) {
    int p[2], one=1; CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,p));
    CHECK(!setsockopt(p[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    const size_t capacities[]={1,sizeof(struct cmsghdr),CMSG_LEN(sizeof(struct ucred))-1,CMSG_SPACE(sizeof(struct ucred))};
    for (unsigned i=0;i<sizeof(capacities)/sizeof(*capacities);i++) {
        send_identity(p[1],0,-1,1);
        union { struct cmsghdr align; char bytes[128]; } control={0};
        char data; struct iovec io={&data,1};
        struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=capacities[i]};
        CHECK(recvmsg(p[0],&m,MSG_CMSG_CLOEXEC)==1 && data=='m');
        CHECK(m.msg_controllen<=capacities[i]);
        CHECK(!!(m.msg_flags&MSG_CTRUNC)==(capacities[i]<CMSG_LEN(sizeof(struct ucred))));
        for (struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h))
            CHECK(h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_CREDENTIALS);
    }
    for (unsigned passcred=0;passcred<2;passcred++) {
        CHECK(!setsockopt(p[0],SOL_SOCKET,SO_PASSCRED,&passcred,sizeof(passcred)));
        for (unsigned batch=0;batch<2;batch++) {
            send_identity(p[1],0,-1,1);
            char data; struct iovec io={&data,1};
            struct mmsghdr m={.msg_hdr={.msg_iov=&io,.msg_iovlen=1}};
            CHECK((batch?recvmmsg(p[0],&m,1,0,NULL):recvmsg(p[0],&m.msg_hdr,0))==1 && data=='m');
            CHECK(!m.msg_hdr.msg_controllen && !!(m.msg_hdr.msg_flags&MSG_CTRUNC)==passcred);
        }
    }
    close(p[0]); close(p[1]);
    puts("PASS ancillary truncation: no hidden descriptor publication");
}
static void bound_reuse(void) {
    int listener=socket(AF_UNIX,SOCK_STREAM,0); CHECK(listener>=0);
    struct sockaddr_un target={.sun_family=AF_UNIX}, local={.sun_family=AF_UNIX};
    snprintf(target.sun_path+1,sizeof(target.sun_path)-1,"md-ipc-reuse-server-%d",getpid());
    snprintf(local.sun_path+1,sizeof(local.sun_path)-1,"md-ipc-reuse-client-%d",getpid());
    socklen_t tn=offsetof(struct sockaddr_un,sun_path)+1+strlen(target.sun_path+1);
    socklen_t ln=offsetof(struct sockaddr_un,sun_path)+1+strlen(local.sun_path+1);
    CHECK(!bind(listener,(void *)&target,tn) && !listen(listener,4));
    int retained[2];
    for (unsigned i=0;i<2;i++) {
        CHECK(!setresuid(0,i?1234:0,0));
        int client=socket(AF_UNIX,SOCK_STREAM,0); CHECK(client>=0);
        CHECK(!bind(client,(void *)&local,ln) && !connect(client,(void *)&target,tn));
        CHECK(!setresuid(0,0,0));
        retained[i]=accept(listener,NULL,NULL); CHECK(retained[i]>=0);
        peer(retained[i],getpid(),i?1234:0,0); close(client);
    }
    peer(retained[0],getpid(),0,0); peer(retained[1],getpid(),1234,0);
    close(retained[0]); close(retained[1]); close(listener);
    puts("PASS bound-name reuse retains old connection identity");
}
static void external(const char *name,pid_t server,uid_t uid,gid_t gid) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0); CHECK(fd>=0);
    struct sockaddr_un address={.sun_family=AF_UNIX};
    CHECK(strlen(name)<sizeof(address.sun_path)-1);
    memcpy(address.sun_path+1,name,strlen(name));
    CHECK(!connect(fd,(void *)&address,offsetof(struct sockaddr_un,sun_path)+1+strlen(name)));
    if (!server) {
        CHECK(!prctl(PR_SET_DUMPABLE,0));
        struct sock_filter filter[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prctl,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog program={sizeof(filter)/sizeof(*filter),filter};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        int snapshot=open("/proc/self/mountinfo",O_RDONLY|O_CLOEXEC);
        char content[32];
        CHECK(snapshot>=0 && read(snapshot,content,sizeof(content))>0 && !close(snapshot));
    }
    peer(fd,server,uid,gid);
    send_identity(fd,0,-1,1);
    /* Guest self claims map to actual authority; forged guest claims still fail. */
    CHECK(!setgid(1234) && !setuid(1234));
    send_identity(fd,0,-1,0);
    send_identity(fd,1234,-1,1);
    int one=1; CHECK(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    CHECK(write(fd,"r",1)==1);
    char byte,control[CMSG_SPACE(sizeof(struct ucred))]={0}; struct iovec data={&byte,1};
    struct msghdr message={.msg_iov=&data,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    CHECK(recvmsg(fd,&message,0)==1 && byte=='n' && !(message.msg_flags&MSG_CTRUNC));
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    CHECK(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_CREDENTIALS);
    struct ucred cred; memcpy(&cred,CMSG_DATA(header),sizeof(cred));
    CHECK(cred.pid==server && cred.uid==uid && cred.gid==gid);
    close(fd);
}
static void peer_full_table(int protected, unsigned count) {
    gid_t *groups=malloc(65536*sizeof(*groups)), *actual=malloc(65536*sizeof(*actual));
    CHECK(groups && actual);
    for (unsigned i=0;i<count;++i) groups[i]=2*i+1;
    CHECK(!setgroups(count,groups));
    int p[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,p));
    CHECK(!setgroups(0,NULL));
    if (protected) CHECK(!prctl(PR_SET_DUMPABLE,0));
    /* Admit the table-owned input channel before exhausting application slots. */
    peer(p[0],getpid(),0,0);
    struct rlimit old=md_test_fd_limit();
    struct md_test_fd_fill fill={0};
    md_test_fd_fill(&fill,p[0]);
    long page=sysconf(_SC_PAGESIZE);
    void *bad=mmap(NULL,page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); CHECK(bad!=MAP_FAILED);
    for (unsigned repeat=0;repeat<12;++repeat) {
        peer(p[0],getpid(),0,0);
        socklen_t n=count*sizeof(*groups);
        CHECK(!getsockopt(p[0],SOL_SOCKET,SO_PEERGROUPS,actual,&n));
        CHECK(n==count*sizeof(*groups) && !memcmp(actual,groups,n));
        n=0;
        int r=getsockopt(p[0],SOL_SOCKET,SO_PEERGROUPS,bad,&n);
        CHECK(count ? r==-1 && errno==ERANGE && n==count*sizeof(*groups) : !r && !n);
        n=sizeof(struct ucred);
        CHECK(getsockopt(p[0],SOL_SOCKET,SO_PEERCRED,bad,&n)==-1 && errno==EFAULT);
        CHECK(getsockopt(p[0],SOL_SOCKET,SO_PEERCRED,actual,bad)==-1 && errno==EFAULT);
        n=(socklen_t)-1;
        CHECK(getsockopt(p[0],SOL_SOCKET,SO_PEERCRED,actual,&n)==-1 && errno==EINVAL);
        n=0; CHECK(!getsockopt(p[0],SOL_SOCKET,SO_PEERCRED,bad,&n) && !n);
        if (count) {
            n=count*sizeof(*groups);
            CHECK(getsockopt(p[0],SOL_SOCKET,SO_PEERGROUPS,bad,&n)==-1 && errno==EFAULT);
        }
        for (unsigned i=0;i<fill.count;++i) CHECK(fcntl(fill.held[i],F_GETFD)==FD_CLOEXEC);
        CHECK(fcntl(p[0],F_DUPFD_CLOEXEC,0)==-1 && errno==EMFILE);
    }
    CHECK(!munmap(bad,page));
    md_test_fd_drain(&fill);
    CHECK(!setrlimit(RLIMIT_NOFILE,&old));
    close(p[0]); close(p[1]); free(groups); free(actual);
    printf("PASS peer identity full-table: protected=%d groups=%u, snapshot and output faults\n",protected,count);
}
struct custody { int socket, receive, protected; };
static int custody_child(void *argument) {
    struct custody *c=argument;
    CHECK(!prctl(PR_SET_PDEATHSIG,SIGKILL));
    /* Modes 2/3 combine protected inspection with a filter denying sendmsg.
     * The allowed receive must not inherit a denial of an internal export. */
    if (c->protected || c->receive==2 || c->receive==3) CHECK(!prctl(PR_SET_DUMPABLE,0));
    char byte=c->receive ? 0 : 'm'; struct iovec io={&byte,1};
    union { struct cmsghdr align; char data[128]; } control={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.data,
        .msg_controllen=c->receive ? sizeof(control.data) : CMSG_SPACE(sizeof(struct ucred))};
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(struct ucred)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS};
    struct ucred cred={getpid(),getuid(),getgid()}; memcpy(CMSG_DATA(h),&cred,sizeof(cred));
    struct sock_filter send_filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_sendmsg,0,4),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(unsigned)c->socket,0,2),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(uintptr_t)&m,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_THREAD)
    };
    struct sock_filter receive_filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,c->receive==1 ? SYS_fstat : SYS_sendmsg,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_THREAD),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog filter={.len=c->receive ? sizeof(receive_filter)/sizeof(*receive_filter)
        : sizeof(send_filter)/sizeof(*send_filter),.filter=c->receive ? receive_filter : send_filter};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
    struct mmsghdr batch={.msg_hdr=m};
    ssize_t n=c->receive==3 ? recvmmsg(c->socket,&batch,1,MSG_CMSG_CLOEXEC,NULL)
        : c->receive ? recvmsg(c->socket,&m,MSG_CMSG_CLOEXEC) : sendmsg(c->socket,&m,0);
    if (c->receive==3) m=batch.msg_hdr;
    CHECK(n==1 && byte=='m');
    unsigned received=0;
    if (c->receive) for (h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h))
        if (h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS) {
            const int *fds=(const void *)CMSG_DATA(h);
            for (unsigned i=0;i<(h->cmsg_len-CMSG_LEN(0))/sizeof(int);++i) {
                CHECK(fcntl(fds[i],F_GETFD)==FD_CLOEXEC);
                CHECK(!close(fds[i])); ++received;
            }
        }
    CHECK(received==(unsigned)!!c->receive);
    return 0;
}
static void custody(int guest, int receive, int protected) {
    int pair[2], transferred[2], one=1;
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,transferred));
    CHECK(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    if (guest) prepare_rights_delivery();
    if (receive) send_identity(pair[1],getuid(),transferred[0],1);
    struct descriptor_snapshot before=snapshot_descriptors();
    struct custody c={receive ? pair[0] : pair[1],receive,protected};
    size_t size=1024*1024; void *stack=malloc(size); CHECK(stack);
    pid_t child=clone(custody_child,(char *)stack+size,CLONE_FILES|SIGCHLD,&c); CHECK(child>0);
    int status;
    /* EVENT_WAIT: exact caller exit; the launch deadline bounds missing cleanup. */
    CHECK(waitpid(child,&status,0)==child);
    CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
    unchanged_descriptors(&before,-1);
    free(stack); close(pair[0]); close(pair[1]); close(transferred[0]); close(transferred[1]);
    printf("PASS IPC caller custody receive=%d protected=%d guest=%d\n",receive,protected,guest);
}
static void origin_descriptors(const int *fds, unsigned expected, int flags) {
    for (unsigned i=0;i<expected;++i) {
        CHECK(fcntl(fds[i],F_GETFD)==(flags&MSG_CMSG_CLOEXEC ? FD_CLOEXEC : 0));
        if (i==252) { struct stat st; CHECK(!fstat(fds[i],&st) && S_ISFIFO(st.st_mode)); }
        else if (i%70) {
            int status=fcntl(fds[i],F_GETFL); CHECK(status>=0 && (status&O_PATH));
        }
        else {
            char text[7]; CHECK(pread(fds[i],text,sizeof(text),0)==sizeof(text) && !memcmp(text,"payload",7));
            CHECK(lseek(fds[i],0,SEEK_CUR)==2);
        }
    }
    if (expected>1) {
        /* A bare native directory has backing names, not the guest path. This
         * lookup requires the imported view and published descriptor origin. */
        int fd=openat(fds[1],"origin-payload",O_RDONLY); CHECK(fd>=0);
        char text[7]; CHECK(read(fd,text,sizeof(text))==sizeof(text) && !memcmp(text,"payload",7));
        CHECK(!close(fd));
    }
    for (unsigned i=0;i<expected;++i) CHECK(!close(fds[i]));
}
static void origin_rights(struct msghdr *m, unsigned expected, int flags, unsigned mode) {
    struct cmsghdr *rights=NULL; unsigned credentials=0;
    for (struct cmsghdr *h=CMSG_FIRSTHDR(m);h;h=CMSG_NXTHDR(m,h)) {
        CHECK(h->cmsg_level==SOL_SOCKET);
        if (h->cmsg_type==SCM_CREDENTIALS) {
            struct ucred c; CHECK(h->cmsg_len==CMSG_LEN(sizeof(c)));
            memcpy(&c,CMSG_DATA(h),sizeof(c));
            CHECK(c.pid>0 && c.uid==1234 && c.gid==2345); ++credentials;
        } else { CHECK(h->cmsg_type==SCM_RIGHTS && !rights); rights=h; }
    }
    CHECK(credentials==(mode==10 || mode==11 ? 1U : 0U));
    if (mode==13) {
        CHECK(rights && rights->cmsg_len==CMSG_LEN(sizeof(int)) && !(m->msg_flags&MSG_CTRUNC));
        int fd; memcpy(&fd,CMSG_DATA(rights),sizeof(fd));
        int type=0; socklen_t size=sizeof(type);
        CHECK(!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) && type==SOCK_SEQPACKET);
        CHECK(!close(fd)); return;
    }
    CHECK(!!(m->msg_flags&MSG_CTRUNC)==(expected<253));
    if (!expected) { CHECK(!rights); return; }
    CHECK(rights && rights->cmsg_len==CMSG_LEN(expected*sizeof(int)));
    int fds[253]; memcpy(fds,CMSG_DATA(rights),expected*sizeof(int));
    origin_descriptors(fds,expected,flags);
}
/* A saturated table cannot open /proc to enumerate descriptors. Check exact
 * slots, including the single permitted channel on cold admission. */
enum { CHANNEL_SLOTS=1024 };
struct channel_slots { int flags[CHANNEL_SLOTS]; };
static int slot_flags(int fd) {
    int flags=fcntl(fd,F_GETFD);
    CHECK(flags>=0 || errno==EBADF);
    return flags;
}
static void snapshot_slots(struct channel_slots *s) {
    for (int i=0;i<CHANNEL_SLOTS;++i) s->flags[i]=slot_flags(i);
}
static void check_channel(const struct channel_slots *s, unsigned expected) {
    unsigned admitted=0;
    for (int i=0;i<CHANNEL_SLOTS;++i) {
        int after=slot_flags(i);
        if (s->flags[i]==after) continue;
        CHECK(admitted<expected && s->flags[i]<0 && after==FD_CLOEXEC);
        int type=0; socklen_t size=sizeof(type);
        CHECK(!getsockopt(i,SOL_SOCKET,SO_TYPE,&type,&size) && size==sizeof(type) && type==SOCK_SEQPACKET);
        ++admitted;
    }
    CHECK(admitted==expected);
}
struct held_slots { unsigned count; int fds[CHANNEL_SLOTS]; };
static void occupy_slots(struct held_slots *s,int source,struct rlimit *previous) {
    if (previous) {
        CHECK(!getrlimit(RLIMIT_NOFILE,previous) && previous->rlim_cur>=CHANNEL_SLOTS);
        struct rlimit limit=*previous; limit.rlim_cur=CHANNEL_SLOTS;
        CHECK(!setrlimit(RLIMIT_NOFILE,&limit));
    }
    int fd;
    while ((fd=dup(source))>=0) {
        CHECK(s->count<CHANNEL_SLOTS);
        s->fds[s->count++]=fd;
    }
    CHECK(errno==EMFILE);
}
static void release_slots(struct held_slots *s,unsigned count) {
    CHECK(count<=s->count);
    while (count--) CHECK(!close(s->fds[--s->count]));
}
static void capture_channel_admission(int socket, int full);
static void admit_channel(void) {
    int fd=md_test_capture_socket(socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0));
    capture_channel_admission(fd,0);
    CHECK(!close(fd));
}
static int admit_shared_channel(void *unused) {
    (void)unused;
    struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
    admit_channel();
    return 0;
}
static void warm_shared_channel(void) {
    /* A filtered child admits one shared-table channel. The parent remains
     * unfiltered, so its subsequent IO tests ordinary channel reuse. */
    int filter=prctl(PR_GET_SECCOMP);
    size_t size=1024*1024;
    void *stack=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(stack!=MAP_FAILED);
    pid_t child=clone(admit_shared_channel,(char *)stack+size,CLONE_FILES|SIGCHLD,NULL);
    CHECK(child>=0); done(child);
    CHECK(prctl(PR_GET_SECCOMP)==filter && !munmap(stack,size));
}
static void origin_send(unsigned mode, int protected) {
    CHECK(!getenv("SHROOT_TEST_CAPTURE_FALLBACK") && !prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0));
    int warm=protected&4; protected&=1;
    if (warm) warm_shared_channel();
    CHECK(mode<16);
    int file=open("/tmp/outgoing-file",O_CREAT|O_RDWR|O_TRUNC|O_CLOEXEC,0600);
    CHECK(file>=0 && write(file,"send",4)==4 && lseek(file,1,SEEK_SET)==1);
    int directory=open("/tmp",O_PATH|O_DIRECTORY|O_CLOEXEC); CHECK(directory>=0);
    if (protected) CHECK(!prctl(PR_SET_DUMPABLE,0));
    unsigned count=mode==10 ? 0 : mode ? 253 : 1;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))+CMSG_SPACE(sizeof(int))+CMSG_SPACE(sizeof(struct ucred))]; } control={0};
    unsigned prefix=mode==3 ? 100 : count;
    control.align=(struct cmsghdr){.cmsg_len=CMSG_LEN(prefix*sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    for (unsigned i=0;i<count;++i) {
        int fd=mode==4 && i==count-1 ? -1 : i%2 ? directory : file;
        size_t offset=i<prefix ? CMSG_LEN(0)+i*sizeof(int)
            : CMSG_SPACE(prefix*sizeof(int))+CMSG_LEN(0)+(i-prefix)*sizeof(int);
        memcpy(control.bytes+offset,&fd,sizeof(fd));
    }
    if (mode==3) *(struct cmsghdr *)(control.bytes+CMSG_SPACE(prefix*sizeof(int)))=
        (struct cmsghdr){.cmsg_len=CMSG_LEN((count-prefix)*sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    char byte='s'; struct iovec io={mode==7 ? (void *)1 : &byte,1};
    struct mmsghdr messages[2]={0};
    messages[0].msg_hdr=(struct msghdr){.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,
        .msg_controllen=mode==3 ? CMSG_SPACE(prefix*sizeof(int))+CMSG_SPACE((count-prefix)*sizeof(int)) : CMSG_SPACE(count*sizeof(int))};
    if (mode==9 || mode==10 || mode==14) {
        if (!count) messages[0].msg_hdr.msg_controllen=0;
        struct cmsghdr *h=(void *)(control.bytes+messages[0].msg_hdr.msg_controllen);
        *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(struct ucred)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS};
        struct ucred cred={getpid()+(mode==14),1234,2345}; memcpy(CMSG_DATA(h),&cred,sizeof(cred));
        messages[0].msg_hdr.msg_controllen+=CMSG_SPACE(sizeof(cred));
        if (mode==14) {
            struct __user_cap_header_struct header={_LINUX_CAPABILITY_VERSION_3,0};
            struct __user_cap_data_struct caps[2];
            CHECK(!syscall(SYS_capget,&header,caps));
            caps[CAP_SYS_ADMIN/32].effective&=~(1U<<(CAP_SYS_ADMIN%32));
            CHECK(!syscall(SYS_capset,&header,caps));
        }
    } else if (mode==11 || mode==12) {
        struct cmsghdr *h=(void *)(control.bytes+messages[0].msg_hdr.msg_controllen);
        *h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(int)),.cmsg_level=mode==11 ? SOL_SOCKET : IPPROTO_IP,
            .cmsg_type=mode==11 ? 0x7fffffff : IP_TTL};
        int ttl=32; memcpy(CMSG_DATA(h),&ttl,sizeof(ttl));
        messages[0].msg_hdr.msg_controllen+=CMSG_SPACE(sizeof(ttl));
    }
    messages[1]=messages[0];
    struct held_slots held={0}; struct rlimit limit;
    if (mode==2) occupy_slots(&held,STDIN_FILENO,&limit);
    if (mode==5) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_sendmsg,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,STDIN_FILENO,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
    }
    if (mode==8 || mode==13) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getsockopt,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SO_DOMAIN,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
        int domain; socklen_t length=sizeof(domain);
        CHECK(getsockopt(STDIN_FILENO,SOL_SOCKET,SO_DOMAIN,&domain,&length)==-1 && errno==EACCES);
        if (!warm) capture_channel_admission(STDIN_FILENO,0);
    }
    if (mode==15) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_gettid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
        CHECK(syscall(SYS_gettid)==-1 && errno==EACCES);
    }
    struct channel_slots before; snapshot_slots(&before);
    int batch=mode==6 || mode==13;
    int result=batch ? sendmmsg(STDIN_FILENO,messages,2,MSG_NOSIGNAL)
        : (int)sendmsg(STDIN_FILENO,&messages[0].msg_hdr,MSG_NOSIGNAL);
    /* A send must preserve the exact slot set even when gettid is denied. */
    int expected=mode==4 ? EBADF : mode==5 ? EACCES : mode==7 ? EFAULT : mode==11 ? EINVAL : mode==14 ? EPERM : 0;
    if (expected) CHECK(result==-1 && errno==expected);
    else CHECK(result==(batch ? 2 : 1));
    check_channel(&before,0);
    if (mode==15) {
        /* Verify cold admission independently on an operation that needs it. */
        if (!warm) admit_channel();
        CHECK(syscall(SYS_gettid)==-1 && errno==EACCES);
    }
    if (mode==2) CHECK(!setrlimit(RLIMIT_NOFILE,&limit));
    release_slots(&held,held.count);
    CHECK(!close(directory) && !close(file));
    printf("PASS capsule guest sender mode=%u protected=%d\n",mode,protected);
}
static void origin_receive(unsigned mode, int protected) {
    CHECK(!getenv("SHROOT_TEST_CAPTURE_FALLBACK") && !prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0));
    int filtered=protected&2, warm=protected&4; protected&=1;
    if (warm) warm_shared_channel();
    CHECK(mode<15);
    /* Vary logical dumpability independently of native FD capture. */
    if (protected || mode==9) CHECK(!prctl(PR_SET_DUMPABLE,0));
    if (filtered) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getsockopt,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SO_DOMAIN,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
        CHECK(syscall(SYS_clone,0,0,0,0,0)==-1 && errno==EPERM);
        int domain; socklen_t size=sizeof(domain);
        CHECK(getsockopt(STDIN_FILENO,SOL_SOCKET,SO_DOMAIN,&domain,&size)==-1 && errno==EACCES);
    }
    for (unsigned pass=0;pass<(!mode || mode>=4 ? 2U : 1U);++pass) {
        union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))]; } control[2]={0};
        char bytes[2]={0}; struct iovec io[2]; struct mmsghdr m[2]={0};
        int peek=(!mode || mode>=4) && !pass;
        unsigned count=mode==3 ? 2 : 1, expected=mode==1 ? 3 : mode==2 ? 0 : 253;
        for (unsigned i=0;i<count;++i) {
            io[i]=(struct iovec){&bytes[i],1};
            m[i].msg_hdr=(struct msghdr){.msg_iov=&io[i],.msg_iovlen=1,
                .msg_control=expected ? control[i].bytes : NULL,
                .msg_controllen=expected==253 ? sizeof(control[i]) : expected ? CMSG_LEN(expected*sizeof(int)) : 0};
        }
        int flags=MSG_DONTWAIT|(peek ? MSG_PEEK : 0)|(protected ? MSG_CMSG_CLOEXEC : 0);
        size_t page=(size_t)sysconf(_SC_PAGESIZE);
        char *memory=NULL; struct msghdr *target=&m[0].msg_hdr;
        struct channel_slots before;
        struct held_slots held={0};
        struct rlimit limit={0};
        if (mode==14) {
            memory=mmap(NULL,3*page,PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            CHECK(memory!=MAP_FAILED);
            target->msg_control=memory;
        }
        if (!peek && mode>=4 && mode<10) {
            snapshot_slots(&before);
            if (mode<7) {
                memory=mmap(NULL,3*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
                CHECK(memory!=MAP_FAILED);
                if (mode==4) {
                    target->msg_control=memory+page-CMSG_LEN(3*sizeof(int));
                    CHECK(!mprotect(memory+page,page,PROT_NONE)); expected=3;
                } else if (mode==5) {
                    target->msg_control=memory+page-CMSG_LEN(0);
                    CHECK(!mprotect(memory,page,PROT_READ));
                } else {
                    target=(void *)(memory+2*page); *target=m[0].msg_hdr;
                    CHECK(!mprotect(target,page,PROT_READ));
                }
            } else if (mode<9) {
                /* Saturate table slots independently of the per-UID Unix
                 * in-flight-right quota exercised by mode 9. */
                occupy_slots(&held,STDIN_FILENO,&limit);
                expected=mode==7 ? 3 : 0;
                release_slots(&held,expected);
            } else {
                CHECK(!getrlimit(RLIMIT_NOFILE,&limit));
                expected=3;
                unsigned left=expected;
                unsigned i;
                for (i=0;i<253;++i) if (before.flags[i]<0) {
                    if (!left) break;
                    --left;
                }
                CHECK(i<253);
                struct rlimit next=limit; next.rlim_cur=i;
                CHECK(!setrlimit(RLIMIT_NOFILE,&next));
            }
        }
        int result=mode==3 ? recvmmsg(STDIN_FILENO,m,count,flags,NULL) : (int)recvmsg(STDIN_FILENO,target,flags);
        if (mode==14) CHECK(!mprotect(memory,3*page,PROT_READ|PROT_WRITE));
        int error=result<0 ? errno : 0;
        int wanted=!peek && mode==6 ? EFAULT : 0;
        if (result!=(wanted ? -1 : (int)count) || error!=wanted)
            fprintf(stderr,"origin receive mode=%u protected=%d filtered=%d pass=%u result=%d errno=%d wanted=%d flags=%x control=%zu\n",
                mode,protected,!!filtered,pass,result,error,wanted,target->msg_flags,(size_t)target->msg_controllen);
        CHECK(result==(wanted ? -1 : (int)count) && error==wanted);
        if (mode>=7 && mode<10 && !peek) CHECK(!setrlimit(RLIMIT_NOFILE,&limit));
        release_slots(&held,held.count);
        if (!peek && mode>=7 && mode<=9) {
            for (unsigned i=expected;i<253;++i) {
                int untouched; memcpy(&untouched,control[0].bytes+CMSG_LEN(0)+i*sizeof(int),sizeof(untouched));
                CHECK(!untouched);
            }
        }
        for (unsigned i=0;i<count;++i) {
            CHECK(bytes[i]=='s' && (mode!=3 || m[i].msg_len==1));
            if (!peek && (mode==5 || mode==6)) {
                int installed[253]; unsigned n=0;
                for (int fd=0;fd<CHANNEL_SLOTS;++fd) if (before.flags[fd]<0 && slot_flags(fd)>=0) {
                    CHECK(n<253); installed[n++]=(int)fd;
                }
                CHECK(n==expected); origin_descriptors(installed,n,flags);
            } else origin_rights(&m[i].msg_hdr,expected,flags,mode);
        }
        if (!peek && mode>=4 && mode<10) check_channel(&before,0);
        if (memory) CHECK(!munmap(memory,3*page));
    }
    printf("PASS capsule guest receiver mode=%u protected=%d filtered=%d\n",mode,protected,!!filtered);
}
static void addressed_receive(int socket, unsigned mode) {
    /* EVENT_WAIT: one test datagram; expiry is a failed delivery, not readiness. */
    struct pollfd ready={.fd=socket,.events=POLLIN}; CHECK(poll(&ready,1,15000)==1);
    char data=0; struct iovec io={&data,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))]; } control;
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=&control,.msg_controllen=sizeof(control)};
    ssize_t received=recvmsg(socket,&m,MSG_CMSG_CLOEXEC);
    if (received!=(mode==7 ? 0 : 1))
        fprintf(stderr,"addressed receive mode=%u socket=%d result=%zd errno=%d\n",mode,socket,received,errno);
    CHECK(received==(mode==7 ? 0 : 1));
    CHECK((mode==7 || data=='a') && !(m.msg_flags&(MSG_CTRUNC|MSG_TRUNC)));
    unsigned count=0;
    for (struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)) {
        if (h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS) continue;
        unsigned n=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);
        for (unsigned i=0;i<n;++i) {
            int fd; memcpy(&fd,(char *)CMSG_DATA(h)+i*sizeof(fd),sizeof(fd));
            struct stat st; CHECK(!fstat(fd,&st));
            if (i%2) {
                int status=fcntl(fd,F_GETFL); CHECK(S_ISDIR(st.st_mode) && status>=0 && (status&O_PATH));
            } else CHECK(S_ISCHR(st.st_mode));
            CHECK(fcntl(fd,F_GETFD)==FD_CLOEXEC && !close(fd));
        }
        count+=n;
    }
    CHECK(count==(mode==0 || mode==4 ? 0 : mode==2 ? 253 : 1));
}
static void capture_channel_admission(int socket, int full) {
    /* The native launcher denies pidfd capture. Logical dumpability is varied
     * independently; neither mode may change the required channel custody. */
    int dumpable=prctl(PR_GET_DUMPABLE);
    CHECK(dumpable>=0 && !prctl(PR_SET_DUMPABLE,0));
    struct channel_slots before; snapshot_slots(&before);
    char byte; struct iovec io={&byte,1};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1};
    CHECK(recvmsg(socket,&m,MSG_DONTWAIT)==-1 && errno==(full ? EMFILE : EAGAIN));
    check_channel(&before,!full);
    CHECK(!prctl(PR_SET_DUMPABLE,dumpable));
}
static void addressed_send(const char *path, unsigned protected, unsigned full, int local, uid_t uid, gid_t gid) {
    CHECK(!getenv("SHROOT_TEST_CAPTURE_FALLBACK") && !prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0));
    if (!strcmp(path,"addressed")) CHECK(!chdir("/attached"));
    struct sockaddr_un a={.sun_family=AF_UNIX};
    size_t namesize=strlen(path)+1;
    size_t bytes=namesize+(*path=='@' ? 2 : 0);
    CHECK(bytes<=sizeof(a.sun_path)); memcpy(a.sun_path,path,namesize);
    socklen_t length=offsetof(struct sockaddr_un,sun_path)+bytes;
    if (*path=='@') { a.sun_path[0]=0; a.sun_path[namesize]='z'; }
    int server=-1;
    if (local>0) { server=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0); CHECK(server>=0); }
    int target=-1;
    struct sockaddr_un alias={.sun_family=AF_UNIX};
    if (local<=0) {
        target=open(path,O_PATH|O_CLOEXEC); CHECK(target>=0);
        snprintf(alias.sun_path,sizeof(alias.sun_path),"/proc/self/fd/%d",target);
    }
    int socket_fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0), file=open("/dev/null",O_RDONLY|O_CLOEXEC);
    int directory=open("/dev",O_PATH|O_DIRECTORY|O_CLOEXEC); CHECK(socket_fd>=0 && file>=0 && directory>=0);
    socket_fd=md_test_capture_socket(socket_fd);
    if (protected) CHECK(!prctl(PR_SET_DUMPABLE,0));
    /* SO_DOMAIN is unavailable to the guest; custody, not a preflight guess,
     * must select the address path and ancillary transport. */
    struct sock_filter code[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getsockopt,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SO_DOMAIN,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
    struct held_slots held={0}; struct rlimit previous;
    if (full) {
        occupy_slots(&held,file,&previous);
        capture_channel_admission(socket_fd,1);
        release_slots(&held,1);
    }
    /* Any required export channel is admitted once. Every subsequent send
     * preserves this exact baseline, including a full application table. */
    capture_channel_admission(socket_fd,0);
    /* Bind can itself admit an input channel on kernels without ADDFD.
     * Exercise cold admission before setting up the local receiver. */
    if (local>0) CHECK(!bind(server,(void *)&a,length));
    for (unsigned mode=0;mode<9;++mode) {
        char byte='a'; struct iovec io={mode==6 ? (void *)1 : &byte,mode==7 ? 0 : 1};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))]; } control={0};
        unsigned rights=mode==0 || mode==4 ? 0 : mode==2 ? 253 : 1;
        size_t size=rights ? CMSG_SPACE(rights*sizeof(int)) : 0;
        control.align=(struct cmsghdr){.cmsg_len=CMSG_LEN(rights*sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
        for (unsigned i=0;i<rights;++i) { int fd=i%2 ? directory : file; memcpy(control.bytes+CMSG_LEN(0)+i*sizeof(int),&fd,sizeof(fd)); }
        if (mode==2 || mode==5 || mode==8) {
            struct cmsghdr *h=(void *)(control.bytes+size);
            *h=(struct cmsghdr){.cmsg_level=mode==8 ? IPPROTO_IP : SOL_SOCKET,
                .cmsg_type=mode==2 ? SCM_CREDENTIALS : mode==8 ? IP_TTL : 0x7fffffff,
                .cmsg_len=CMSG_LEN(mode==2 ? sizeof(struct ucred) : sizeof(int))};
            struct ucred cred={getpid(),uid,gid}; memcpy(CMSG_DATA(h),&cred,mode==2 ? sizeof(cred) : sizeof(int));
            size+=CMSG_SPACE(mode==2 ? sizeof(cred) : sizeof(int));
        }
        struct mmsghdr messages[2]={{.msg_hdr={.msg_name=&a,.msg_namelen=length,.msg_iov=&io,.msg_iovlen=1,
            .msg_control=size ? &control : NULL,.msg_controllen=size}}}; messages[1]=messages[0];
        struct channel_slots before; snapshot_slots(&before);
        long result=mode==3 ? sendmmsg(socket_fd,messages,2,MSG_NOSIGNAL) : mode==4
            ? sendto(socket_fd,&byte,1,MSG_NOSIGNAL,(void *)&a,length) : sendmsg(socket_fd,&messages[0].msg_hdr,MSG_NOSIGNAL);
        if (mode==5 || mode==6) CHECK(result==-1 && errno==(mode==5 ? EINVAL : EFAULT));
        else if (local<0) CHECK(result==-1 && errno==ECONNREFUSED);
        else CHECK(result==(mode==3 ? 2 : mode==7 ? 0 : 1));
        if (mode==4 && target>=0) {
            long pinned=sendto(socket_fd,&byte,1,MSG_NOSIGNAL,(void *)&alias,
                offsetof(struct sockaddr_un,sun_path)+strlen(alias.sun_path)+1);
            CHECK(local<0 ? pinned==-1 && errno==ECONNREFUSED : pinned==1);
        }
        check_channel(&before,0);
        if (local>0 && mode!=5 && mode!=6) {
            release_slots(&held,held.count);
            for (unsigned i=0;i<(mode==3 ? 2U : 1U);++i) addressed_receive(server,mode);
            if (full) occupy_slots(&held,file,NULL);
        }
    }
    if (full) CHECK(!setrlimit(RLIMIT_NOFILE,&previous));
    release_slots(&held,held.count);
    CHECK(!close(socket_fd) && !close(file) && !close(directory));
    if (target>=0) CHECK(!close(target));
    if (local>0) { CHECK(!close(server)); if (*path!='@') CHECK(!unlink(path)); }
    printf("PASS addressed sender protected=%u full=%u local=%d\n",protected,full,local);
}
static void addressed_fixture(const char *runner, const char *store, const char *directory) {
    alarm(180);
    int cwd=open(".",O_PATH|O_DIRECTORY|O_CLOEXEC); CHECK(cwd>=0 && !chdir(directory));
    for (unsigned type=0;type<4;++type) for (unsigned protected=0;protected<2;++protected)
            for (unsigned full=0;full<2;++full) {
        int local=type>=2, server=-1;
        const char *path="addressed";
        if (!local) {
            struct sockaddr_un a={.sun_family=AF_UNIX}; strcpy(a.sun_path,path);
            server=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
            CHECK(server>=0);
            if (bind(server,(void *)&a,offsetof(struct sockaddr_un,sun_path)+strlen(path)+1)) {
                CHECK(errno==EACCES); CHECK(!close(server));
                puts("LIMIT native socket-file creation; checking retained native path rejection instead");
                int file=open(path,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); CHECK(file>=0 && !close(file));
                server=-1; local=-1;
            }
        }
        pid_t child=fork(); CHECK(child>=0);
        if (!child) {
            char p[8],f[8],l[8],u[16],g[16]; snprintf(p,sizeof(p),"%u",protected); snprintf(f,sizeof(f),"%u",full);
            snprintf(l,sizeof(l),"%d",local); snprintf(u,sizeof(u),"%u",getuid()); snprintf(g,sizeof(g),"%u",getgid());
            execl(runner,runner,"--store",store,"--user","0:0","--bind",directory,"/attached","--deadline-seconds","20",
                "--env","SHROOT_TEST_CAPTURE_FALLBACK=1",
                "--","/bin/test","--address-send",type==0 ? "/attached/addressed" : type==1 ? "addressed"
                    : type==2 ? "/tmp/addressed" : "@md-binary-address",p,f,l,u,g,(char *)NULL);
            _exit(90);
        }
        if (!local) for (unsigned mode=0;mode<9;++mode) if (mode!=5 && mode!=6)
            for (unsigned i=0;i<(mode==3 || mode==4 ? 2U : 1U);++i) addressed_receive(server,mode);
        done(child);
        if (local<=0) { if (server>=0) CHECK(!close(server)); CHECK(!unlink(path)); }
    }
    CHECK(!fchdir(cwd) && !close(cwd));
    puts("PASS addressed send custody: absolute/relative anchors, inode and binary abstract destinations");
}
static int boundary_send(int socket, int fd, int batch) {
    char byte='n'; struct iovec io={&byte,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    control.align=(struct cmsghdr){.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS,.cmsg_len=CMSG_LEN(sizeof(int))};
    memcpy(CMSG_DATA(&control.align),&fd,sizeof(fd));
    struct mmsghdr m={.msg_hdr={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)}};
    return batch ? sendmmsg(socket,&m,1,MSG_NOSIGNAL) : (int)sendmsg(socket,&m.msg_hdr,MSG_NOSIGNAL);
}
static int boundary_receive(int socket) {
    char byte; struct iovec io={&byte,1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    /* EVENT_WAIT: peer publishes one descriptor; launch/alarm expiry fails. */
    CHECK(recvmsg(socket,&m,MSG_CMSG_CLOEXEC)==1 && byte=='n' && !(m.msg_flags&MSG_CTRUNC));
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    CHECK(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd,CMSG_DATA(h),sizeof(fd));
    CHECK(fcntl(fd,F_GETFD)==FD_CLOEXEC);
    return fd;
}
static void close_unrelated(int keep,int other) {
    DIR *dir=opendir("/proc/self/fd"); CHECK(dir);
    for (int fd;(fd=md_test_fd_next(dir))>=0;)
        if (fd>2 && fd!=dirfd(dir) && fd!=keep && fd!=other) CHECK(!close(fd));
    CHECK(!closedir(dir));
}
static void cold_socket_identity(void) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    int n=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"shroot-id-%d",getpid());
    CHECK(n>0 && (size_t)n<sizeof(address.sun_path)-1);
    socklen_t length=offsetof(struct sockaddr_un,sun_path)+1+(unsigned)n;
    int listener=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    CHECK(listener>=0 && !bind(listener,(void *)&address,length) && !listen(listener,1));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); CHECK(fd>=0);
        close_unrelated(fd,-1);
        int next=dup(fd); CHECK(next>=0 && !close(next));
        CHECK(!connect(fd,(void *)&address,length));
        CHECK(dup(fd)==next && !close(next));
        peer(fd,getppid(),geteuid(),getegid());
        CHECK(dup(fd)==next && !close(next));
        _exit(0);
    }
    done(child);
    CHECK(!close(listener));
}
static void filtered_send_capacity(int slots) {
    int pair[2],p[2];
    CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair) && !pipe(p));
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(!close(pair[1]) && !close(p[0]));
        struct sock_filter allow[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={1,allow};
        CHECK(!prctl(PR_SET_DUMPABLE,0) && !prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        CHECK(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        int last;
        if (slots<0) {
            struct rlimit limit;
            CHECK(!getrlimit(RLIMIT_NOFILE,&limit));
            limit.rlim_cur=limit.rlim_max;
            CHECK(!setrlimit(RLIMIT_NOFILE,&limit));
            close_unrelated(pair[0],p[1]);
            last=dup(p[1]); CHECK(last>=0 && !close(last));
        } else {
            /* Exhaust FD numbers, not the UID-wide SCM_RIGHTS budget.
             * Both messages must fit before the parent drains either. */
            struct held_slots held={0};
            struct rlimit previous;
            occupy_slots(&held,p[1],&previous);
            CHECK(held.count);
            last=held.fds[held.count-1];
            release_slots(&held,slots);
        }
        /* A sender transfers an existing FD. Its filter does not turn the
         * transfer into a descriptor allocation in its own table. */
        for (int batch=0;batch<2;++batch)
            CHECK(boundary_send(pair[0],p[1],batch)==1);
        if (slots) CHECK(fcntl(p[1],F_DUPFD_CLOEXEC,0)==last);
        else CHECK(fcntl(p[1],F_DUPFD_CLOEXEC,0)==-1 && errno==EMFILE);
        _exit(0);
    }
    CHECK(!close(pair[0]) && !close(p[1]));
    CHECK(child_status(child)==0);
    for (int i=0;i<2;++i) {
        int fd=boundary_receive(pair[1]);
        char byte;
        CHECK(write(fd,"x",1)==1 && read(p[0],&byte,1)==1 && byte=='x' && !close(fd));
    }
    CHECK(!close(p[0]) && !close(pair[1]));
}
static void control_span(void) {
    cold_socket_identity();
    filtered_send_capacity(-1);
    filtered_send_capacity(0);
    filtered_send_capacity(1);
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    char *area=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(area!=MAP_FAILED && !mprotect(area+page,page,PROT_NONE));
    int pair[2],file=open("/dev/null",O_RDONLY|O_CLOEXEC);
    CHECK(file>=0 && !socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));
    char byte='n'; struct iovec io={&byte,1};
    struct cmsghdr h={.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS,.cmsg_len=CMSG_LEN(sizeof(int))};
    char *control=area+page-h.cmsg_len;
    memcpy(control,&h,sizeof(h));
    memcpy(control+CMSG_LEN(0),&file,sizeof(file));
    for (int batch=0;batch<2;++batch) {
        /* Only the declared alignment padding crosses into the guard page.
         * The kernel copies msg_controllen before parsing the first header. */
        struct mmsghdr m={.msg_hdr={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,
            .msg_controllen=CMSG_SPACE(sizeof(int))}};
        int sent=batch ? sendmmsg(pair[0],&m,1,0) : (int)sendmsg(pair[0],&m.msg_hdr,0);
        CHECK(sent==-1 && errno==EFAULT);
        char probe;
        CHECK(recv(pair[1],&probe,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
        m.msg_hdr.msg_controllen=h.cmsg_len;
        CHECK((batch ? sendmmsg(pair[0],&m,1,0) : sendmsg(pair[0],&m.msg_hdr,0))==1);
        if (batch) CHECK(m.msg_len==1);
        CHECK(!close(boundary_receive(pair[1])));
    }
    /* A large control vector needs temporary storage, but still carries
     * exactly one FD. An empty rights header contributes no descriptions. */
    enum { N=256 };
    _Alignas(struct cmsghdr) char large[N*CMSG_SPACE(0)+CMSG_SPACE(sizeof(int))]={0};
    struct cmsghdr empty=h; empty.cmsg_len=CMSG_LEN(0);
    for (unsigned i=0;i<N;++i) memcpy(large+i*CMSG_SPACE(0),&empty,sizeof(empty));
    memcpy(large+N*CMSG_SPACE(0),control,h.cmsg_len);
    struct mmsghdr messages[3]={
        {.msg_hdr={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=h.cmsg_len}},
        {.msg_hdr={.msg_iov=&io,.msg_iovlen=1,.msg_control=large,.msg_controllen=sizeof(large)}},
        {.msg_hdr={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(sizeof(int))}}
    };
    CHECK(sendmsg(pair[0],&messages[1].msg_hdr,0)==1);
    CHECK(!close(boundary_receive(pair[1])));
    CHECK(sendmmsg(pair[0],messages,3,0)==2);
    CHECK(messages[0].msg_len==1 && messages[1].msg_len==1 && !messages[2].msg_len);
    CHECK(!close(boundary_receive(pair[1])) && !close(boundary_receive(pair[1])));
    CHECK(recv(pair[1],&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    CHECK(!munmap(area,2*page) && !close(file) && !close(pair[0]) && !close(pair[1]));
    puts("PASS Unix control span: inaccessible padding rejected before send, exact length accepted");
}
enum { CONNECT_CLIENTS=64, CONNECT_ROUNDS=4 };
struct connect_rights {
    struct sockaddr_un address;
    socklen_t size;
    int directory;
    pthread_barrier_t start;
};
static void *send_connected_rights(void *arg) {
    struct connect_rights *s=arg;
    int r=pthread_barrier_wait(&s->start);
    CHECK(!r || r==PTHREAD_BARRIER_SERIAL_THREAD);
    for (unsigned i=0;i<CONNECT_ROUNDS;++i) {
        int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
        CHECK(fd>=0 && !connect(fd,(void *)&s->address,s->size));
        CHECK(boundary_send(fd,s->directory,0)==1);
        char reply;
        /* EVENT_WAIT: the server acknowledges after validating and closing the received FD. */
        CHECK(recv(fd,&reply,1,0)==1 && reply=='a' && !close(fd));
    }
    return NULL;
}
static int rights_listener(struct connect_rights *s,const char *directory) {
    s->address.sun_family=AF_UNIX;
    int n=snprintf(s->address.sun_path+1,sizeof(s->address.sun_path)-1,"shroot-connect-rights-%d",getpid());
    CHECK(n>0 && (size_t)n<sizeof(s->address.sun_path)-1);
    s->size=offsetof(struct sockaddr_un,sun_path)+1+(unsigned)n;
    s->directory=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC); CHECK(s->directory>=0);
    int listener=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    CHECK(listener>=0 && !bind(listener,(void *)&s->address,s->size) && !listen(listener,CONNECT_CLIENTS));
    return listener;
}
static void connected_rights(const char *directory) {
    struct connect_rights s={0};
    int listener=rights_listener(&s,directory);
    struct stat expected; CHECK(!fstat(s.directory,&expected));
    CHECK(!pthread_barrier_init(&s.start,NULL,CONNECT_CLIENTS+1));
    pthread_t clients[CONNECT_CLIENTS];
    for (unsigned i=0;i<CONNECT_CLIENTS;++i) CHECK(!pthread_create(&clients[i],NULL,send_connected_rights,&s));
    int r=pthread_barrier_wait(&s.start);
    CHECK(!r || r==PTHREAD_BARRIER_SERIAL_THREAD);
    for (unsigned i=0;i<CONNECT_CLIENTS*CONNECT_ROUNDS;++i) {
        int peer=accept4(listener,NULL,NULL,SOCK_CLOEXEC); CHECK(peer>=0);
        int fd=boundary_receive(peer); struct stat st; int flags=fcntl(fd,F_GETFD);
        CHECK(flags>=0 && (flags&FD_CLOEXEC) && !fstat(fd,&st) && S_ISDIR(st.st_mode)
            && st.st_dev==expected.st_dev && st.st_ino==expected.st_ino && !close(fd));
        CHECK(send(peer,"a",1,MSG_NOSIGNAL)==1 && !close(peer));
    }
    for (unsigned i=0;i<CONNECT_CLIENTS;++i) CHECK(!pthread_join(clients[i],NULL));
    CHECK(!pthread_barrier_destroy(&s.start) && !close(listener) && !close(s.directory));
    puts("PASS overlapping Unix connections and directory rights");
}
struct queued_probe {
    struct connect_rights s;
    int listener,result[2];
};
static int try_connection(struct queued_probe *p) {
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0); CHECK(fd>=0);
    int error=connect(fd,(void *)&p->s.address,p->s.size) ? errno : 0;
    if (!error) {
        int peer=accept4(p->listener,NULL,NULL,SOCK_CLOEXEC);
        if (peer<0) error=errno; else CHECK(!close(peer));
    }
    CHECK(!close(fd)); return error;
}
static void probe_turn(struct queued_probe *p) {
    /* EVENT_WAIT: transfer the same idle listener to the other probe. */
    int r=pthread_barrier_wait(&p->s.start);
    CHECK(!r || r==PTHREAD_BARRIER_SERIAL_THREAD);
}
static void *probe_queue_thread(void *arg) {
    struct queued_probe *p=arg;
    for (unsigned i=0;i<2;++i) {
        probe_turn(p); p->result[i]=try_connection(p); probe_turn(p);
    }
    return NULL;
}
static void queued_connect(const char *directory) {
    struct queued_probe p={0};
    p.listener=rights_listener(&p.s,directory);
    int client=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    CHECK(client>=0 && !connect(client,(void *)&p.s.address,p.s.size));
    int peer=accept4(p.listener,NULL,NULL,SOCK_CLOEXEC); CHECK(peer>=0);
    pthread_t thread; CHECK(!pthread_barrier_init(&p.s.start,NULL,2));
    CHECK(!pthread_create(&thread,NULL,probe_queue_thread,&p));
    /* Queued directory rights also pin metadata and credentials. Reserve
     * in-flight capacity for setup only; probe connect at the original limit. */
    struct md_test_fd_capacity capacity=md_test_fd_reserve(2048);
    for (unsigned i=0;i<80;++i) CHECK(boundary_send(client,p.s.directory,0)==1);
    md_test_fd_restore(capacity);
    int leader[2];
    leader[0]=try_connection(&p); probe_turn(&p); probe_turn(&p);
    CHECK(!close(peer) && !close(client));
    leader[1]=try_connection(&p); probe_turn(&p); probe_turn(&p);
    CHECK(!pthread_join(thread,NULL) && !pthread_barrier_destroy(&p.s.start));
    CHECK(!close(p.listener) && !close(p.s.directory));
    if (leader[0] || p.result[0] || leader[1] || p.result[1])
        fprintf(stderr,"queued connect errno: full leader/thread=%d/%d released=%d/%d\n",
                leader[0],p.result[0],leader[1],p.result[1]);
    CHECK(!leader[0] && !p.result[0] && !leader[1] && !p.result[1]);
    puts("PASS leader and thread connect with queued directory rights and after discard");
}
enum boundary_mode { EXPORT, INHERIT, IMPORT_STREAM, IMPORT_DATAGRAM, BOUNDARY_MODES };
static int boundary_socket(int mode,int protected) {
    if (mode==INHERIT) return 3;
    if (mode==IMPORT_STREAM) return boundary_receive(STDIN_FILENO);
    if (mode==IMPORT_DATAGRAM) {
        int receiver=socket(AF_UNIX,SOCK_DGRAM,0);
        struct sockaddr_un name={.sun_family=AF_UNIX};
        snprintf(name.sun_path+1,sizeof(name.sun_path)-1,"md-import-%d",getpid());
        CHECK(receiver>=0 && !bind(receiver,(void *)&name,sizeof(name)));
        CHECK(write(STDIN_FILENO,&name,sizeof(name))==sizeof(name));
        int anchor=boundary_receive(receiver);
        struct stat st;
        int flags=fcntl(anchor,F_GETFL);
        CHECK(flags>=0 && (flags&O_PATH) && !fstat(anchor,&st) && S_ISDIR(st.st_mode) && !close(anchor));
        int packet=boundary_receive(receiver);
        char bytes[2];
        CHECK(recv(packet,bytes,1,MSG_DONTWAIT|MSG_PEEK)==1 && bytes[0]=='b');
        CHECK(recv(packet,bytes,2,MSG_DONTWAIT)==2 && !memcmp(bytes,"ab",2) && !close(packet));
        int fd=boundary_receive(receiver);
        CHECK(!close(receiver));
        return fd;
    }
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(fd>=0 && boundary_send(STDIN_FILENO,fd,protected)==1);
    return fd;
}
static void boundary_guest(int mode, int protected) {
    if (protected) CHECK(!prctl(PR_SET_DUMPABLE,0));
    int file=(int)syscall(SYS_memfd_create,"boundary",0); CHECK(file>=0 && write(file,"v",1)==1);
    int type=mode==EXPORT ? SOCK_STREAM : mode==INHERIT ? SOCK_DGRAM : SOCK_SEQPACKET;
    int pair[2]; CHECK(!socketpair(AF_UNIX,type,0,pair));
    int alias=dup(pair[1]); CHECK(alias>=0 && !close(pair[1]));
    CHECK(boundary_send(STDIN_FILENO,alias,protected)==1 && !close(alias));
    struct ucred peer; socklen_t size=sizeof(peer);
    CHECK(!getsockopt(pair[0],SOL_SOCKET,SO_PEERCRED,&peer,&size) && size==sizeof(peer)
        && peer.pid==getpid() && peer.uid==geteuid() && peer.gid==getegid());
    CHECK(boundary_send(pair[0],file,protected)==1);
    int returned=boundary_receive(pair[0]); char byte;
    CHECK(pread(returned,&byte,1,1)==1 && byte=='k' && !close(returned) && !close(pair[0]));
    int framed[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,framed));
    CHECK(boundary_send(framed[0],file,0)==1);
    for (int batch=0;batch<2;++batch) {
        CHECK(boundary_send(STDIN_FILENO,framed[1],batch)==-1 && errno==EXDEV);
    }
    int received=boundary_receive(framed[1]);
    CHECK(pread(received,&byte,1,0)==1 && byte=='v' && !close(received));
    CHECK(boundary_send(STDIN_FILENO,framed[0],protected)==-1 && errno==EXDEV);
    CHECK(!close(framed[0]) && !close(framed[1]));
    int raw=boundary_socket(mode,protected);
    CHECK(raw>=0);
    int server=socket(AF_UNIX,SOCK_STREAM,0); CHECK(server>=0);
    struct sockaddr_un a={.sun_family=AF_UNIX};
    snprintf(a.sun_path+1,sizeof(a.sun_path)-1,"md-boundary-%d",getpid());
    size=offsetof(struct sockaddr_un,sun_path)+1+strlen(a.sun_path+1);
    CHECK(!bind(server,(void *)&a,size) && !listen(server,1) && !connect(raw,(void *)&a,size));
    struct sockaddr_un observed={0};
    socklen_t capacity=sizeof(observed);
    int accepted=mode==INHERIT || mode==EXPORT
        ? accept(server,(void *)&observed,&capacity) : accept(server,NULL,NULL);
    CHECK(accepted>=0);
    if (mode==INHERIT || mode==EXPORT)
        CHECK(capacity==offsetof(struct sockaddr_un,sun_path) && observed.sun_family==AF_UNIX);
    CHECK(write(STDIN_FILENO,"r",1)==1);
    CHECK(boundary_send(accepted,file,protected)==1);
    CHECK(read(accepted,&byte,1)==1 && byte=='k');
    CHECK(!close(accepted) && !close(server) && !close(raw) && !close(file));
    printf("PASS guest native boundary mode=%d protected=%d: fresh pair carries native rights, used pair rejects export before and after read\n",mode,protected);
}
static void boundary_fixture(const char *runner, const char *store) {
    alarm(120);
    for (int entry=0;entry<2;++entry)
    for (int mode=0;mode<BOUNDARY_MODES;++mode) for (int protected=0;protected<2;++protected) {
        int control[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,control));
        int raw=mode ? socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0) : -1;
        CHECK(!mode || raw>=0);
        pid_t child=fork(); CHECK(child>=0);
        if (!child) {
            CHECK(!prctl(PR_SET_PDEATHSIG,SIGKILL));
            CHECK(dup2(control[1],STDIN_FILENO)==STDIN_FILENO);
            if (mode==INHERIT) CHECK(dup2(raw,3)==3 && !fcntl(3,F_SETFD,0));
            char m[4], p[4]; snprintf(m,sizeof(m),"%d",mode); snprintf(p,sizeof(p),"%d",protected);
            execl(runner,runner,"--store",store,"--user","0:0","--deadline-seconds","20",
                "--env",entry ? "SHROOT_MACHINE_ENTRY=1" : "SHROOT_MACHINE_ENTRY=0",
                "--","/bin/test","--boundary",m,p,(char *)NULL); _exit(90);
        }
        CHECK(!close(control[1]));
        int endpoint=boundary_receive(control[0]);
        int request=boundary_receive(endpoint); char probe;
        CHECK(pread(request,&probe,1,0)==1 && probe=='v' && pwrite(request,"k",1,1)==1);
        CHECK(boundary_send(endpoint,request,0)==1 && !close(request) && !close(endpoint));
        if (mode==EXPORT) raw=boundary_receive(control[0]);
        if (mode==IMPORT_STREAM) CHECK(boundary_send(control[0],raw,0)==1);
        if (mode==IMPORT_DATAGRAM) {
            int sender=socket(AF_UNIX,SOCK_DGRAM,0);
            struct sockaddr_un name;
            CHECK(recv(control[0],&name,sizeof(name),MSG_WAITALL)==sizeof(name));
            CHECK(sender>=0 && !connect(sender,(void *)&name,sizeof(name)));
            int anchor=open(store,O_PATH|O_CLOEXEC|O_DIRECTORY);
            CHECK(anchor>=0 && boundary_send(sender,anchor,0)==1 && !close(anchor));
            int packet[2], offset=1;
            CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,packet));
            CHECK(!setsockopt(packet[1],SOL_SOCKET,SO_PEEK_OFF,&offset,sizeof(offset)));
            CHECK(write(packet[0],"ab",2)==2 && boundary_send(sender,packet[1],0)==1);
            CHECK(!close(packet[1]) && !close(packet[0]));
            CHECK(boundary_send(sender,raw,0)==1 && !close(sender));
        }
        char ready;
        CHECK(read(control[0],&ready,1)==1 && ready=='r');
        /* EVENT_WAIT: guest connect and accepted-side publication; alarm fails. */
        struct pollfd pollfd={raw,POLLIN,0};
        CHECK(poll(&pollfd,1,20000)==1 && (pollfd.revents&POLLIN));
        int file=boundary_receive(raw); char byte;
        CHECK(pread(file,&byte,1,0)==1 && byte=='v' && write(raw,"k",1)==1 && !close(file));
        done(child); CHECK(!close(raw));
        CHECK(!read(control[0],&byte,1) && !close(control[0]));
    }
}
#include "test_ipc_io_guest.c"
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    if (argc==3 && !strcmp(argv[1],"--connected-rights")) { connected_rights(argv[2]); return 0; }
    if (argc==3 && !strcmp(argv[1],"--queued-connect")) { queued_connect(argv[2]); return 0; }
    if (argc==5 && !strcmp(argv[1],"--send-lifetime")) {
        alarm(20); send_lifetime(atoi(argv[2]),atoi(argv[3]),atoi(argv[4])); return 0;
    }
    if (argc==3 && !strcmp(argv[1],"--io")) { io_contract((unsigned)atoi(argv[2])); return 0; }
    if (argc==2 && !strcmp(argv[1],"--nonunix-rights")) { alarm(20); nonunix_rights(); return 0; }
    if (argc==2 && !strcmp(argv[1],"--control-span")) { alarm(20); control_span(); return 0; }
    if (argc==3 && !strcmp(argv[1],"--address-output")) {
        alarm(20);
        if (!strcmp(argv[2],"basic")) socket_output();
        else if (!strcmp(argv[2],"listeners")) {
            listener_names();
            puts("PASS Unix address listeners");
        } else if (!strcmp(argv[2],"stress")) {
            for (unsigned i=0;i<1000;++i) receive_address_reuse(0,0,0);
            puts("PASS native Unix address reuse stress");
        } else if (!strcmp(argv[2],"tsync")) {
            CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            receive_address_reuse(0,0,1);
            puts("PASS Unix address reuse with TSYNC");
        } else if (!strcmp(argv[2],"split-filter")) {
            CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            receive_address_reuse(0,0,2);
            puts("PASS Unix address reuse with split filter");
        } else if (!strcmp(argv[2],"monitored") || !strcmp(argv[2],"monitored-parent")) {
            alarm(0);
            monitor_address_reuse(argv[0],!strcmp(argv[2],"monitored-parent"));
        } else if (!strcmp(argv[2],"traced")) {
            alarm(30);
            trace_address_reuse();
        } else if (!strcmp(argv[2],"interrupted")) {
            alarm(30);
            interrupt_address_reuse();
        } else CHECK(0);
        return 0;
    }
    if (argc==5 && !strcmp(argv[1],"--address-output") && !strcmp(argv[2],"reuse")) {
        char *end=NULL;
        unsigned long spelling=strtoul(argv[3],&end,10);
        CHECK(end!=argv[3] && !*end && spelling<5);
        end=NULL;
        unsigned long message=strtoul(argv[4],&end,10);
        CHECK(end!=argv[4] && !*end && message<2);
        /* Report the failing write if a peer disappears during this race. */
        CHECK(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
        CHECK(signal(SIGALRM,reuse_alarm)!=SIG_ERR);
        receive_address_reuse((int)message,(unsigned)spelling,0);
        printf("PASS Unix address reuse spelling=%lu message=%lu\n",spelling,message);
        return 0;
    }
    if (argc==4 && !strcmp(argv[1],"--boundary-fixture")) { boundary_fixture(argv[2],argv[3]); return 0; }
    if (argc==5 && !strcmp(argv[1],"--address-fixture")) { addressed_fixture(argv[2],argv[3],argv[4]); return 0; }
    if (argc==8 && !strcmp(argv[1],"--address-send")) {
        addressed_send(argv[2],atoi(argv[3]),atoi(argv[4]),atoi(argv[5]),atoi(argv[6]),atoi(argv[7])); return 0;
    }
    if (argc==4 && (!strcmp(argv[1],"--custody") || !strcmp(argv[1],"--custody-native"))) {
        alarm(20);
        custody(!strcmp(argv[1],"--custody"),atoi(argv[2]),atoi(argv[3])); return 0;
    }
    CHECK(getuid()==0);
    if (argc==2 && !strcmp(argv[1],"--claimed-process")) {
        alarm(30); claimed_process();
        CHECK(!unshare(CLONE_NEWPID));
        pid_t child=fork(); CHECK(child>=0);
        if (!child) { CHECK(getpid()==1); claimed_process(); _exit(0); }
        done(child); return 0;
    }
    if (argc==4 && !strcmp(argv[1],"--socket-name")) {
        struct sockaddr_un observed={0}; socklen_t n=sizeof(observed);
        CHECK(!getsockname(atoi(argv[2]),(void *)&observed,&n));
        CHECK(n==offsetof(struct sockaddr_un,sun_path)+strlen(argv[3])+1 && !strcmp(observed.sun_path,argv[3]));
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"--socket-mounts")) { alarm(30); socket_mount_paths(argv[0]); return 0; }
    if (argc==2 && !strcmp(argv[1],"--socket-paths")) { alarm(30); socket_paths(); return 0; }
    if (argc==4 && !strcmp(argv[1],"--boundary")) { boundary_guest(atoi(argv[2]),atoi(argv[3])); return 0; }
    if (argc==4 && !strcmp(argv[1],"--origin-receive")) { origin_receive((unsigned)atoi(argv[2]),atoi(argv[3])); return 0; }
    if (argc==4 && !strcmp(argv[1],"--origin-send")) { origin_send((unsigned)atoi(argv[2]),atoi(argv[3])); return 0; }
    if (argc==6 && !strcmp(argv[1],"--external")) {
        external(argv[2],(pid_t)atoi(argv[3]),(uid_t)atoi(argv[4]),(gid_t)atoi(argv[5])); return 0;
    }
    if (argc==6 && !strcmp(argv[1],"--external-pid")) {
        CHECK(!unshare(CLONE_NEWPID));
        pid_t child=fork(); CHECK(child>=0);
        if (!child) { CHECK(getpid()==1); external(argv[2],0,(uid_t)atoi(argv[4]),(gid_t)atoi(argv[5])); _exit(0); }
        done(child); puts("PASS native peers across PID namespace with protected memory and prctl denied"); return 0;
    }
    CHECK(argc==1);
    listener_names();
    for (unsigned spelling=0;spelling<5;++spelling) {
        receive_address_reuse(0,spelling,0);
        receive_address_reuse(1,spelling,0);
    }
    socket_output();
    socket_paths();
    pid_t mounted=fork(); CHECK(mounted>=0);
    if (!mounted) { socket_mount_paths(argv[0]); _exit(0); }
    done(mounted);
    send_contract();
    for (int protected=0;protected<2;++protected) for (int cancel=0;cancel<2;++cancel)
        receive_lifetime(protected,cancel);
    for (unsigned protected=0;protected<2;++protected) for (unsigned size=0;size<3;++size) {
        pid_t child=fork(); CHECK(child>=0);
        if (!child) { peer_full_table(protected,size==0 ? 0 : size==1 ? 3 : 65536); exit(0); }
        done(child);
    }
    gid_t groups[]={7,11,19}; CHECK(!setgroups(3,groups));
    int p[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,p));
    peer(p[0],getpid(),0,0); peer(p[1],getpid(),0,0);
    gid_t actual[3]; socklen_t n=sizeof(actual);
    CHECK(!getsockopt(p[0],SOL_SOCKET,SO_PEERGROUPS,actual,&n));
    CHECK(n==sizeof(actual) && !memcmp(actual,groups,sizeof(groups)));
    n=sizeof(gid_t); errno=0;
    CHECK(getsockopt(p[0],SOL_SOCKET,SO_PEERGROUPS,actual,&n)==-1 && errno==ERANGE && n==sizeof(actual));
    struct ucred short_value={0}; n=sizeof(pid_t);
    CHECK(!getsockopt(p[0],SOL_SOCKET,SO_PEERCRED,&short_value,&n) && n==sizeof(pid_t) && short_value.pid==getpid());
    CHECK(!setgroups(0,NULL)); peer(p[0],getpid(),0,0);
    n=sizeof(actual); CHECK(!getsockopt(p[0],SOL_SOCKET,SO_PEERGROUPS,actual,&n) && n==sizeof(actual));
    close(p[0]); close(p[1]);
    stream(0); stream(1);
    messages();
    claimed_process();
    truncation();
    bound_reuse();
    puts("PASS connection snapshots: pair, groups, pathname, abstract, fork, drop, dup, peer exit");
    return 0;
}
