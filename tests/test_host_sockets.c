#define _GNU_SOURCE
#include "resource_protocol.h"
#include "test_fd_capacity.h"
#include "test_fd_count.h"
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/ipc.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { perror(#expr); fprintf(stderr,"line %d\n",__LINE__); exit(1); } } while (0)
#define GUEST "/tmp/host"
enum { CONNECTIONS=128, MESSAGES=4096, RACING=24 };
static const int types[]={SOCK_STREAM,SOCK_SEQPACKET,SOCK_DGRAM};
static const char *names[]={"stream","packet","datagram"};

static socklen_t address(struct sockaddr_un *a,const char *base,const char *leaf,int abstract) {
    *a=(struct sockaddr_un){.sun_family=AF_UNIX};
    int n=snprintf(a->sun_path+abstract,sizeof(a->sun_path)-abstract,"%s/%s",base,leaf);
    CHECK(n>0 && n<(int)sizeof(a->sun_path)-abstract);
    return offsetof(struct sockaddr_un,sun_path)+n+1;
}
static void put(int fd,char c) { CHECK(write(fd,&c,1)==1); }
static void get(int fd,char c) { char value=0; CHECK(read(fd,&value,1)==1 && value==c); }
static void check_peer(int fd,uid_t uid,gid_t gid) {
    struct ucred peer={0}; socklen_t size=sizeof(peer);
    CHECK(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) && size==sizeof(peer));
    CHECK(peer.uid==uid && peer.gid==gid);
}
static void discard_right(int fd,char expected) {
    unsigned before=md_test_open_fds();
    char byte=0;
    struct iovec vec={&byte,1};
    struct msghdr m={.msg_iov=&vec,.msg_iovlen=1};
    CHECK(recvmsg(fd,&m,0)==1 && byte==expected && (m.msg_flags&MSG_CTRUNC));
    CHECK(md_test_open_fds()==before);
}
static void receive_rights(int fd,void *data,size_t size,int *fds,unsigned count) {
    union { struct cmsghdr header; char bytes[CMSG_SPACE(2*sizeof(int))]; } control={0};
    struct iovec vec={data,size};
    struct msghdr m={.msg_iov=&vec,.msg_iovlen=1,.msg_control=&control,.msg_controllen=sizeof(control)};
    ssize_t received=recvmsg(fd,&m,MSG_CMSG_CLOEXEC);
    if (received!=(ssize_t)size || (m.msg_flags&(MSG_CTRUNC|MSG_TRUNC)))
        fprintf(stderr,"SCM_RIGHTS: expected %zu bytes and %u rights, got %zd bytes, control=%zu flags=%#x errno=%d\n",
            size,count,received,(size_t)m.msg_controllen,m.msg_flags,received<0 ? errno : 0);
    CHECK(received==(ssize_t)size && !(m.msg_flags&(MSG_CTRUNC|MSG_TRUNC)));
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);
    CHECK(c && !CMSG_NXTHDR(&m,c) && c->cmsg_type==SCM_RIGHTS && c->cmsg_level==SOL_SOCKET
        && c->cmsg_len==CMSG_LEN(count*sizeof(int)));
    memcpy(fds,CMSG_DATA(c),count*sizeof(int));
    for (unsigned i=0;i<count;i++) CHECK(fcntl(fds[i],F_GETFD)==FD_CLOEXEC);
}
static void rights(int fd,int sending,char byte) {
    union { struct cmsghdr header; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
    struct iovec vec={&byte,1};
    struct msghdr m={.msg_iov=&vec,.msg_iovlen=1,.msg_control=&control,.msg_controllen=sizeof(control)};
    int memory;
    if (sending) {
        memory=memfd_create("socket-test",MFD_CLOEXEC);
        CHECK(memory>=0 && write(memory,&byte,1)==1);
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);
        c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; c->cmsg_len=CMSG_LEN(sizeof(memory));
        memcpy(CMSG_DATA(c),&memory,sizeof(memory));
        CHECK(sendmsg(fd,&m,0)==1);
    } else {
        char expected=byte; byte=0;
        receive_rights(fd,&byte,1,&memory,1);
        CHECK(byte==expected && pread(memory,&byte,1,0)==1 && byte==expected);
    }
    CHECK(!close(memory));
}
static int endpoint(const char *base,int i,int abstract) {
    int fd=socket(AF_UNIX,types[i]|SOCK_CLOEXEC,0);
    struct sockaddr_un a;
    socklen_t n=address(&a,base,names[i],abstract);
    CHECK(fd>=0 && !bind(fd,(void *)&a,n));
    if (!abstract) CHECK(!chmod(a.sun_path,0700));
    if (i<2) CHECK(!listen(fd,16));
    return fd;
}
static int arrive(int listener) {
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC); CHECK(fd>=0);
    return fd;
}
static void race_servers(int first,const char *base,int request,int response) {
    struct sockaddr_un named,spare;
    address(&named,base,names[0],0);
    socklen_t n=address(&spare,base,"spare",0);
    int second=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    CHECK(second>=0 && !bind(second,(void *)&spare,n) && !listen(second,16));
    struct pollfd servers[2]={{first,POLLIN,0},{second,POLLIN,0}};
    put(response,'N'); get(request,'R');
    for (unsigned i=0;i<RACING;i++) {
        CHECK(!renameat2(AT_FDCWD,named.sun_path,AT_FDCWD,spare.sun_path,RENAME_EXCHANGE));
        CHECK(poll(servers,2,-1)>0);
        unsigned peer=(servers[0].revents&POLLIN) ? 0 : 1;
        int fd=arrive(servers[peer].fd); put(fd,peer ? 'B' : 'A'); close(fd);
    }
    CHECK(!close(second) && !unlink(spare.sun_path));
}
static void busy_listener(int listener,const char *base,int abstract,int request,int response) {
    struct sockaddr_un a;
    socklen_t n=address(&a,base,names[0],abstract);
    CHECK(!listen(listener,0));
    int queued=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    CHECK(queued>=0 && !connect(queued,(void *)&a,n));
    put(response,'Q'); get(request,'I');
    close(arrive(listener)); close(queued);
    CHECK(!listen(listener,16)); put(response,'!');
}
static void serve_resource(const char *base,int request,int response) {
    int listener=endpoint(base,0,1);
    put(response,'!');
    for (unsigned attempt=0;attempt<2;attempt++) {
        if (attempt) busy_listener(listener,base,1,request,response);
        int fd=arrive(listener),channel;
        char hello;
        receive_rights(fd,&hello,1,&channel,1);
        CHECK(hello==LORIE_RESOURCE_HELLO);
        int type=0;
        socklen_t len=sizeof(type);
        CHECK(!getsockopt(channel,SOL_SOCKET,SO_TYPE,&type,&len) && type==SOCK_SEQPACKET);
        struct lorie_resource_request q={LORIE_RESOURCE_MAGIC,LORIE_RESOURCE_SHM,0,0};
        CHECK(recv(fd,&q.id,sizeof(q.id),MSG_WAITALL)==sizeof(q.id));
        CHECK(send(channel,&q,sizeof(q),MSG_NOSIGNAL)==sizeof(q));
        struct pollfd pollfd={channel,POLLIN,0};
        CHECK(poll(&pollfd,1,-1)==1);
        struct lorie_resource_reply reply;
        int exported[2];
        receive_rights(channel,&reply,sizeof(reply),exported,2);
        CHECK(!reply.error && !reply.reserved && reply.size==4096);
        CHECK(!close(channel));
        CHECK(pwrite(exported[0],"X",1,0)==1);
        put(fd,'X'); get(fd,'!');
        CHECK(!close(exported[0]) && !close(exported[1]) && !close(fd));
    }
    CHECK(!close(listener));
}
static void serve(const char *base,int request,int response,int abstract,int directory) {
    get(request,'?');
    int listener[3];
    for (int i=0;i<3;i++) listener[i]=endpoint(base,i,abstract);
    put(response,'!');
    struct ucred owner={.uid=getuid(),.gid=getgid()};
    CHECK(write(response,&owner,sizeof(owner))==sizeof(owner));
    for (int i=0;i<3;i++) {
        int fd=i==2 ? listener[i] : arrive(listener[i]);
        if (i<2) check_peer(fd,owner.uid,owner.gid);
        if (i==2) {
            struct sockaddr_un peer;
            socklen_t n=sizeof(peer); char c;
            CHECK(recvfrom(fd,&c,1,0,(void *)&peer,&n)==1 && c=='d');
            CHECK(!connect(fd,(void *)&peer,n));
        }
        discard_right(fd,'x'); rights(fd,1,'y');
        rights(fd,0,'g'); rights(fd,1,'h');
        if (i==2) {
            struct sockaddr disconnect={.sa_family=AF_UNSPEC};
            CHECK(!connect(fd,&disconnect,sizeof(disconnect)));
            put(response,'D');
        }
        if (i!=2) close(fd);
    }
    if (directory) {
        for (int i=0;i<2;i++) {
            get(listener[2],'s'); get(listener[2],'m'); get(listener[2],'1'); get(listener[2],'2');
        }
        for (int i=0;i<3;i++) close(arrive(listener[0]));
    }
    close(arrive(listener[0]));
    if (!abstract) {
        int old=arrive(listener[0]);
        struct sockaddr_un a;
        address(&a,base,names[0],0);
        CHECK(!unlink(a.sun_path));
        close(listener[0]); listener[0]=endpoint(base,0,0);
        put(old,'a');
        int fresh=arrive(listener[0]);
        put(fresh,'b'); get(old,'c');
        close(old); close(fresh);
        CHECK(!chmod(a.sun_path,0000));
        int probe=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); CHECK(probe>=0);
        socklen_t len=address(&a,base,names[0],0);
        int denied=connect(probe,(void *)&a,len);
        if (denied) CHECK(errno==EACCES);
        else close(arrive(listener[0]));
        close(probe); put(response,denied ? 'p' : 'P');
        if (!denied) close(arrive(listener[0]));
        get(request,'r');
        CHECK(!chmod(a.sun_path,0700));
        put(response,'!');
        race_servers(listener[0],base,request,response);
    }
    busy_listener(listener[0],base,abstract,request,response);
    for (int i=0;i<CONNECTIONS;i++) close(arrive(listener[0]));
    int client=arrive(listener[0]);
    for (int i=0;i<MESSAGES;i++) { get(client,'x'); put(client,'y'); }
    close(client);
    for (int i=0;i<3;i++) close(listener[i]);
}
static int dial(const char *base,const char *name,int i,int error) {
    struct sockaddr_un a;
    socklen_t size=address(&a,base,name,0);
    int fd=socket(AF_UNIX,types[i]|SOCK_CLOEXEC,0); CHECK(fd>=0);
    if (i==2) {
        struct sockaddr_un local={.sun_family=AF_UNIX};
        CHECK(!bind(fd,(void *)&local,offsetof(struct sockaddr_un,sun_path)));
    }
    if (i==1) CHECK(!fcntl(fd,F_SETFL,O_NONBLOCK));
    int r=connect(fd,(void *)&a,size);
    if (error) {
        if (r!=-1 || errno!=error) fprintf(stderr,"connect %s expected errno %d, got %d (%d)\n",a.sun_path,error,r,errno);
        CHECK(r==-1 && errno==error);
    } else CHECK(!r);
    if (i==1) CHECK(!fcntl(fd,F_SETFL,0));
    return fd;
}
static void messages(const char *base,const char *leaf) {
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0); CHECK(fd>=0);
    struct sockaddr_un a;
    socklen_t n=address(&a,base,leaf,0);
    CHECK(sendto(fd,"s",1,0,(void *)&a,n)==1);
    char bytes[]="m12";
    struct mmsghdr batch[3]={0};
    struct iovec data[3];
    for (int i=0;i<3;i++) {
        data[i]=(struct iovec){bytes+i,1};
        batch[i].msg_hdr=(struct msghdr){.msg_name=&a,.msg_namelen=n,.msg_iov=data+i,.msg_iovlen=1};
    }
    CHECK(sendmsg(fd,&batch[0].msg_hdr,0)==1);
    CHECK(sendmmsg(fd,batch+1,2,0)==2 && batch[1].msg_len==1 && batch[2].msg_len==1);
    close(fd);
}
static long long now(void) {
    struct timespec t; CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (long long)t.tv_sec*1000000000+t.tv_nsec;
}
static void partial_address(void) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    char *map=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(map!=MAP_FAILED && !mprotect(map+page,page,PROT_NONE));
    sa_family_t *family=(void *)(map+page-sizeof(*family));
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); CHECK(fd>=0);
    *family=AF_UNIX;
    CHECK(connect(fd,(void *)family,sizeof(struct sockaddr_un))<0 && errno==EFAULT);
    *family=AF_INET;
    CHECK(connect(-1,(void *)family,sizeof(struct sockaddr))<0 && errno==EBADF);
    CHECK(!munmap(map,2*page) && !close(fd));
}
static volatile sig_atomic_t delivered,replace=-1,source=-1;
static void tick(int sig) {
    (void)sig;
    int saved=errno;
    if (!delivered && replace>=0 && dup2(source,replace)!=replace) _exit(1);
    delivered=1; errno=saved;
}
static void interrupted(const char *base) {
    struct sockaddr_un a;
    socklen_t n=address(&a,base,names[0],0);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    CHECK(fd>=0 && connect(fd,(void *)&a,n)<0 && errno==EAGAIN);
    CHECK(!fcntl(fd,F_SETFL,0));
    struct sigaction action={.sa_handler=tick},old;
    sigemptyset(&action.sa_mask); CHECK(!sigaction(SIGALRM,&action,&old));
    struct itimerval timer={.it_interval={0,50000},.it_value={0,50000}};
    CHECK(!setitimer(ITIMER_REAL,&timer,NULL));
    int ret=connect(fd,(void *)&a,n),err=errno;
    CHECK(!setitimer(ITIMER_REAL,&(struct itimerval){0},NULL));
    CHECK(delivered && ret<0 && err==EINTR);
    int pipefd[2]; CHECK(!pipe(pipefd));
    put(pipefd[1],'F');
    replace=fd; source=pipefd[0]; delivered=0;
    CHECK(!setitimer(ITIMER_REAL,&timer,NULL));
    ret=connect(fd,(void *)&a,n); err=errno;
    CHECK(!setitimer(ITIMER_REAL,&(struct itimerval){0},NULL));
    CHECK(!sigaction(SIGALRM,&old,NULL) && delivered && ret<0 && (err==EINTR || err==ENOTSOCK));
    replace=source=-1;
    get(fd,'F'); close(fd); close(pipefd[0]); close(pipefd[1]);
}
static void resource_client(void) {
    struct sockaddr_un a;
    socklen_t n=address(&a,GUEST,names[0],0);
    get(0,'!');
    close(dial(GUEST,names[0],1,EPROTOTYPE));
    int id=syscall(SYS_shmget,IPC_PRIVATE,4096,0600); CHECK(id>=0);
    volatile char *mapping=(void *)syscall(SYS_shmat,id,NULL,0); CHECK(mapping!=(void *)-1);
    unsigned before=0;
    for (unsigned attempt=0;attempt<2;attempt++) {
        if (attempt) {
            get(0,'Q'); interrupted(GUEST); put(1,'I'); get(0,'!');
            CHECK(md_test_open_fds()==before);
        }
        int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); CHECK(fd>=0);
        if (attempt) {
            struct rlimit saved=md_test_fd_limit();
            struct md_test_fd_fill fill={0};
            md_test_fd_fill(&fill,fd);
            CHECK(!connect(fd,(void *)&a,n));
            md_test_fd_drain(&fill);
            CHECK(!setrlimit(RLIMIT_NOFILE,&saved));
        } else CHECK(!connect(fd,(void *)&a,n));
        *mapping='-';
        CHECK(write(fd,&id,sizeof(id))==sizeof(id));
        get(fd,'X'); CHECK(*mapping=='X');
        put(fd,'!'); CHECK(!close(fd));
        if (!attempt) before=md_test_open_fds();
        else CHECK(md_test_open_fds()==before);
    }
    CHECK(!syscall(SYS_shmdt,mapping) && !syscall(SYS_shmctl,id,IPC_RMID,NULL));
    fprintf(stderr,"PASS resource route: preface, SHM export, interrupt, full guest table and FD balance\n");
}
static void client(const char *mode,const char *base,int readonly) {
    int abstract=!strcmp(mode,"abstract"),native=!strcmp(mode,"native");
    int directory=native || !strncmp(mode,"bind",4);
    if (!native) CHECK(getuid()==1000 && getgid()==1000);
    partial_address();
    char path[128]; snprintf(path,sizeof(path),"%s/stream",base);
    struct stat st;
    CHECK(stat(path,&st)<0 && errno==ENOENT);
    close(dial(base,names[0],0,abstract ? ECONNREFUSED : ENOENT));
    put(1,'?'); get(0,'!');
    struct ucred owner;
    CHECK(read(0,&owner,sizeof(owner))==sizeof(owner));
    if (directory) {
        CHECK(!stat(path,&st) && S_ISSOCK(st.st_mode) && (st.st_mode&0777)==0700);
        if (readonly) {
            char child[128]; snprintf(child,sizeof(child),"%s/new-file",base);
            CHECK(open(child,O_CREAT|O_EXCL|O_RDWR,0600)<0 && errno==EROFS);
        }
        DIR *dir=opendir(base); CHECK(dir);
        CHECK(md_test_directory_exact(dir,(const char *[]){".","..","regular","alias","loop","outside",
            names[0],names[1],names[2],NULL}));
        CHECK(!closedir(dir));
    } else CHECK(stat(path,&st)<0 && errno==ENOENT);
    for (int i=0;i<3;i++) {
        int fd=dial(base,names[i],i,0);
        if (i<2) check_peer(fd,owner.uid,owner.gid);
        if (i==2) put(fd,'d');
        rights(fd,1,'x'); discard_right(fd,'y');
        rights(fd,1,'g'); rights(fd,0,'h');
        close(fd);
    }
    unsigned before=md_test_open_fds();
    get(0,'D');
    if (directory) {
        messages(base,names[2]);
        char path[128],slot[24];
        snprintf(path,sizeof(path),"%s/%s",base,names[2]);
        int pin=open(path,O_PATH|O_CLOEXEC); CHECK(pin>=0);
        int copy=fcntl(pin,F_DUPFD_CLOEXEC,0); CHECK(copy>=0);
        CHECK(!close(pin) && fcntl(copy,F_GETFD)==FD_CLOEXEC);
        snprintf(slot,sizeof(slot),"%d",copy);
        messages("/proc/self/fd",slot);
        CHECK(!close(copy));
        close(dial(base,"alias",0,0));
        CHECK(!chdir(base));
        close(dial(".","stream",0,0));
        close(dial(".","./alias",0,0));
        close(dial(".","regular",0,ECONNREFUSED));
        close(dial(".","loop",0,ELOOP));
        if (!native) close(dial(".","outside",0,ENOENT));
        CHECK(!chdir("/"));
    }
    struct sockaddr_un limited_target;
    socklen_t len=address(&limited_target,base,names[0],0);
    int limited=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); CHECK(limited>=0);
    struct rlimit saved;
    CHECK(!getrlimit(RLIMIT_NOFILE,&saved));
    struct rlimit limit=saved; limit.rlim_cur=0;
    CHECK(!setrlimit(RLIMIT_NOFILE,&limit));
    int ret=connect(limited,(void *)&limited_target,len),connect_error=errno;
    CHECK(!setrlimit(RLIMIT_NOFILE,&saved));
    errno=connect_error; CHECK(!ret && !close(limited));
    if (!abstract) {
        int old=dial(base,names[0],0,0); get(old,'a');
        int fresh=dial(base,names[0],0,0); get(fresh,'b');
        put(old,'c'); close(old); close(fresh);
        char permission=0; CHECK(read(0,&permission,1)==1);
        if (permission=='p') for (int i=0;i<8;i++) close(dial(base,names[0],0,EACCES));
        else { CHECK(permission=='P'); close(dial(base,names[0],0,0)); }
        put(1,'r'); get(0,'!');
        if (!directory) close(dial(base,"regular",0,ECONNREFUSED));
        get(0,'N'); put(1,'R');
        for (unsigned i=0;i<RACING;i++) {
            int fd=dial(base,names[0],0,0); char peer=0;
            CHECK(read(fd,&peer,1)==1 && (peer=='A' || peer=='B')); close(fd);
        }
    }
    get(0,'Q'); interrupted(base); put(1,'I'); get(0,'!');
    CHECK(md_test_open_fds()==before);
    long long t=now();
    for (int i=0;i<CONNECTIONS;i++) close(dial(base,names[0],0,0));
    long long connected=now();
    int fd=dial(base,names[0],0,0);
    long long opened=now();
    for (int i=0;i<MESSAGES;i++) { put(fd,'x'); get(fd,'y'); }
    long long done=now(); close(fd);
    CHECK(md_test_open_fds()==before);
    fprintf(stderr,"PASS %s: %d connect+close %.1f ns/op; %d connected ping-pong %.1f ns/op\n",
        mode,CONNECTIONS,(double)(connected-t)/CONNECTIONS,MESSAGES,(double)(done-opened)/MESSAGES);
}
int main(int argc,char **argv) {
    CHECK(argc>=3);
    if (!strcmp(argv[1],"guest")) {
        if (!strcmp(argv[2],"resource")) resource_client();
        else client(argv[2],GUEST,!strcmp(argv[2],"bind-ro"));
        return 0;
    }
    const char *mode=argv[1],*base=argv[2];
    int native=!strcmp(mode,"native");
    int request[2],response[2];
    CHECK(!pipe(request) && !pipe(response));
    pid_t pid=fork(); CHECK(pid>=0);
    if (!pid) {
        CHECK(dup2(request[1],1)==1 && !dup2(response[0],0));
        close(request[0]); close(request[1]); close(response[0]); close(response[1]);
        if (native) { client(mode,argc>3 ? argv[3] : base,argc>3); return 0; }
        execv(argv[3],argv+3); _exit(127);
    }
    close(request[1]); close(response[0]);
    pid_t server=fork(); CHECK(server>=0);
    if (!server) {
        md_test_prepare_fd_export();
        unsigned before=md_test_open_fds();
        if (!strcmp(mode,"resource")) serve_resource(base,request[0],response[1]);
        else serve(base,request[0],response[1],!strcmp(mode,"abstract"),native || !strncmp(mode,"bind",4));
        CHECK(md_test_open_fds()==before);
        return 0;
    }
    close(request[0]); close(response[1]);
    int status;
    pid_t first=wait(&status); CHECK(first==server || first==pid);
    pid_t other=first==pid ? server : pid;
    int ok=WIFEXITED(status) && !WEXITSTATUS(status);
    if (!ok) kill(other,SIGTERM);
    CHECK(waitpid(other,&status,0)==other);
    if (!ok || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    return 0;
}
