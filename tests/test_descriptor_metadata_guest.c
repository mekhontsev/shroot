#define _GNU_SOURCE
#include "test_fd_count.h"
#include "test_fd_rights.h"
#include <grp.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>

static void reap(pid_t pid) {
    int status;
    assert(waitpid(pid,&status,0)==pid && status==0);
}

static void exec_probe(const char *self,const char *action,int fd) {
    char slot[32];
    snprintf(slot,sizeof(slot),"%d",fd);
    execl(self,self,"descriptor-metadata",action,slot,(char *)NULL);
    perror(self);
    _exit(127);
}

/* Pass observations across exec independently of the slots being tested. */
struct expected {
    int kept,closed;
    mode_t type;
    dev_t device;
    ino_t inode;
    socklen_t length;
    struct sockaddr_storage address;
};

static void inherited(int input) {
    struct expected e;
    unsigned count;
    assert(read(input,&count,sizeof(count))==sizeof(count) && count);
    for (unsigned i=0;i<count;++i) {
        ssize_t n=read(input,&e,sizeof(e));
        assert(n==sizeof(e));
        assert(fcntl(e.closed,F_GETFD)==-1 && errno==EBADF);
        assert(fcntl(e.kept,F_GETFD)==0);
        struct stat st;
        assert(!fstat(e.kept,&st) && (st.st_mode&S_IFMT)==e.type);
        assert(st.st_dev==e.device && st.st_ino==e.inode);
        if (e.length) {
            struct sockaddr_storage address={0};
            socklen_t length=sizeof(address);
            assert(!getsockname(e.kept,(struct sockaddr *)&address,&length));
            assert(length==e.length && !memcmp(&address,&e.address,length));
        }
        assert(!close(e.kept));
    }
    assert(!read(input,&e,sizeof(e)) && !close(input));
}

static struct expected prepare(int fd) {
    struct stat st;
    assert(fd>=0 && !fstat(fd,&st));
    struct expected e={.type=st.st_mode&S_IFMT,.device=st.st_dev,.inode=st.st_ino};
    if (S_ISSOCK(st.st_mode)) {
        e.length=sizeof(e.address);
        assert(!getsockname(fd,(struct sockaddr *)&e.address,&e.length));
        assert(e.length>=sizeof(sa_family_t) && e.length<=sizeof(e.address));
    }
    for (int i=0;i<2;++i) {
        assert(!ioctl(fd,FIONCLEX,0) && !fcntl(fd,F_GETFD));
        assert(!ioctl(fd,FIOCLEX,0) && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    }
    assert(!fcntl(fd,F_SETFD,0) && !fcntl(fd,F_GETFD));
    e.kept=fcntl(fd,F_DUPFD_CLOEXEC,200);
    assert(e.kept>=200 && fcntl(e.kept,F_GETFD)==FD_CLOEXEC);
    assert(!ioctl(e.kept,FIONCLEX,0) && !fcntl(e.kept,F_GETFD));
    assert(!fcntl(fd,F_SETFD,FD_CLOEXEC) && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    e.closed=fcntl(fd,F_DUPFD_CLOEXEC,200);
    assert(e.closed>=200 && !ioctl(e.closed,FIOCLEX,0) && !fcntl(e.kept,F_GETFD));
    return e;
}

static void inheritability(const char *self,const char *directory,int routed) {
    char path[PATH_MAX];
    assert(snprintf(path,sizeof(path),"%s/inherit-XXXXXX",directory)<PATH_MAX);
    int file=mkstemp(path),ends[2];
    assert(file>=0 && !unlink(path) && !pipe2(ends,O_CLOEXEC));
    int v4=socket(AF_INET,SOCK_STREAM,0),v6=socket(AF_INET6,SOCK_DGRAM,0);
    struct sockaddr_in local4={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 local6={.sin6_family=AF_INET6,.sin6_addr=IN6ADDR_LOOPBACK_INIT};
    assert(v4>=0 && !bind(v4,(struct sockaddr *)&local4,sizeof(local4)));
    assert(v6>=0 && !bind(v6,(struct sockaddr *)&local6,sizeof(local6)));
    int slots[]={file,ends[0],ends[1],socket(AF_UNIX,SOCK_STREAM,0),v4,v6,
        open("/proc/self/uid_map",O_RDONLY|O_CLOEXEC),epoll_create1(EPOLL_CLOEXEC),
        eventfd(0,EFD_CLOEXEC),routed ? socket(AF_NETLINK,SOCK_RAW,0) : -1};
    enum { capacity=sizeof(slots)/sizeof(*slots) };
    struct expected expected[capacity];
    unsigned count=capacity-!routed;
    for (unsigned i=0;i<count;++i) expected[i]=prepare(slots[i]);
    int pin=open("/proc/self",O_PATH|O_CLOEXEC),closed=dup(file);
    assert(pin>=0 && closed>=0 && !close(closed));
    const int invalid[]={pin,closed};
    for (unsigned i=0;i<2;++i) {
        assert(ioctl(invalid[i],FIOCLEX,0)==-1 && errno==EBADF);
        assert(ioctl(invalid[i],FIONCLEX,0)==-1 && errno==EBADF);
    }
    assert(!close(pin));
    int channel[2];
    assert(!pipe2(channel,O_CLOEXEC));
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        assert(!fcntl(channel[0],F_SETFD,0));
        exec_probe(self,"inherited",channel[0]);
    }
    assert(!close(channel[0]) && write(channel[1],&count,sizeof(count))==sizeof(count));
    for (unsigned i=0;i<count;++i) {
        struct expected *e=&expected[i];
        assert(write(channel[1],e,sizeof(*e))==sizeof(*e));
        assert(!close(e->kept) && !close(e->closed) && !close(slots[i]));
    }
    assert(!close(channel[1]));
    reap(pid);
}

static void metadata(int fd,uid_t uid,gid_t gid,mode_t mode) {
    struct stat st;
    assert(!fstat(fd,&st) && S_ISFIFO(st.st_mode));
    assert(st.st_uid==uid && st.st_gid==gid && (st.st_mode&07777)==mode);
}

static void writer_gone(int reader) {
    struct pollfd p={.fd=reader,.events=POLLHUP};
    /* EVENT_WAIT: a metadata pin must not keep the pipe writable. */
    assert(poll(&p,1,3000)==1 && p.revents==POLLHUP);
    char byte;
    assert(!read(reader,&byte,1));
}

static void pipe_metadata(const char *self) {
    int ends[2];
    assert(!pipe2(ends,O_CLOEXEC));
    int r=ends[0],w=ends[1];
    metadata(r,0,0,0600);
    assert(!fchown(w,1234,2345) && !fchmod(r,0620));
    char alias[64];
    snprintf(alias,sizeof(alias),"/proc/self/fd/%d",w);
    struct stat st;
    assert(!stat(alias,&st) && S_ISFIFO(st.st_mode) && st.st_uid==1234 && st.st_gid==2345
        && (st.st_mode&07777)==0620);
    assert(!chown(alias,1234,2345) && !chmod(alias,0620));
    unsigned original=md_test_open_fds();
    int reopened=open(alias,O_WRONLY|O_CLOEXEC);
    assert(reopened>=0 && md_test_open_fds()==original+1);
    metadata(reopened,1234,2345,0620);
    assert(!fchmod(reopened,0640));
    metadata(w,1234,2345,0640);
    assert(!fchmod(reopened,0620) && !close(reopened));
    assert(md_test_open_fds()==original);
    int pin=open(alias,O_PATH|O_CLOEXEC);
    metadata(pin,1234,2345,0620);
    /* Bionic may retry EBADF via the proc name. Test the two operations separately. */
    assert(syscall(SYS_fchmod,pin,0777)==-1 && errno==EBADF);
    assert(syscall(SYS_fchown,pin,1,2)==-1 && errno==EBADF);
    metadata(r,1234,2345,0620);
    char name[64];
    snprintf(name,sizeof(name),"/proc/self/fd/%d",pin);
    assert(!chmod(name,0640));
    metadata(r,1234,2345,0640);
    assert(!chmod(name,0620));
    assert(!close(pin));
    int copy=dup(w);
    metadata(copy,1234,2345,0620);
    metadata(r,1234,2345,0620);
    pid_t child=fork();
    assert(child>=0);
    if (!child) { assert(!fchown(copy,42,42)); _exit(0); }
    reap(child);
    metadata(r,42,42,0620);
    child=fork();
    assert(child>=0);
    if (!child) exec_probe(self,"pipe",copy);
    reap(child);

    int pair[2],received[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    md_test_send_fds(pair[0],ends,2,0);
    md_test_receive_fds(pair[1],received,2,0);
    assert(!fchown(received[0],51,52));
    metadata(received[1],51,52,0620);
    metadata(r,51,52,0620);
    assert(!close(received[0]) && !close(received[1]) && !close(pair[0]) && !close(pair[1]));

    struct stat root;
    assert(!stat("/",&root));
    mode_t root_mode=root.st_mode&07777;
    assert(!chmod("/",root_mode|0111));
    child=fork();
    assert(child>=0);
    if (!child) {
        assert(!setgroups(0,NULL) && !setgid(99) && !setuid(99));
        assert(fchown(w,99,99)==-1 && errno==EPERM);
        assert(fchmod(w,0777)==-1 && errno==EPERM);
        assert(open(alias,O_WRONLY|O_NONBLOCK)==-1 && errno==EACCES);
        int owned[2];
        assert(!pipe(owned));
        metadata(owned[0],99,99,0600);
        snprintf(name,sizeof(name),"/proc/self/fd/%d",owned[1]);
        int permitted=open(name,O_WRONLY|O_NONBLOCK|O_CLOEXEC);
        assert(permitted>=0);
        metadata(permitted,99,99,0600);
        assert(!close(permitted));
        assert(!close(owned[0]) && !close(owned[1]));
        _exit(0);
    }
    reap(child);
    assert(!chmod("/",root_mode));
    char data[11];
    assert(!fchmod(w,0) && write(w,"kernel-data",11)==11);
    assert(read(r,data,sizeof(data))==sizeof(data) && !memcmp(data,"kernel-data",sizeof(data)));
    assert(!close(w) && !close(copy));
    writer_gone(r);
    assert(!close(r));
    unsigned before=md_test_open_fds();
    assert(syscall(SYS_pipe2,1UL,O_CLOEXEC)==-1 && errno==EFAULT);
    assert(md_test_open_fds()==before);
    for (int i=0;i<64;++i) {
        assert(!pipe(ends));
        metadata(ends[0],0,0,0600);
        assert(!close(ends[0]) && !close(ends[1]));
    }
    assert(md_test_open_fds()==before);
}

static void transfer(const char *path,int sender) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    assert(strlen(path)<sizeof(address.sun_path));
    strcpy(address.sun_path,path);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(fd>=0);
    int ends[2];
    char byte;
    if (sender) {
        assert(!bind(fd,(struct sockaddr *)&address,sizeof(address)) && !listen(fd,1));
        assert(!pipe(ends) && !fchown(ends[1],123,124) && !fchmod(ends[1],0640));
        puts("READY anonymous descriptor sender");
        fflush(stdout);
        /* EVENT_WAIT: the two launches have independent outer deadlines. */
        int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC);
        assert(peer>=0);
        md_test_send_fds(peer,ends,2,0);
        assert(read(peer,&byte,1)==1 && byte=='c');
        metadata(ends[0],125,126,0640);
        assert(read(ends[0],&byte,1)==1 && byte=='p');
        assert(!close(ends[0]) && !close(ends[1]) && !close(peer) && !unlink(path));
    } else {
        assert(!connect(fd,(struct sockaddr *)&address,sizeof(address)));
        md_test_receive_fds(fd,ends,2,0);
        metadata(ends[0],123,124,0640);
        assert(!fchown(ends[1],125,126));
        assert(write(ends[1],"p",1)==1 && write(fd,"c",1)==1);
        assert(!read(fd,&byte,1) && !close(ends[1]));
        writer_gone(ends[0]);
        metadata(ends[0],125,126,0640);
        assert(!close(ends[0]));
    }
    assert(!close(fd));
}

int test_descriptor_metadata(int argc,char **argv) {
    assert(argc==4);
    const char *role=argv[2],*value=argv[3];
    if (!strcmp(role,"inherited")) inherited(atoi(value));
    else if (!strcmp(role,"pipe")) metadata(atoi(value),42,42,0620);
    else {
        /* In a managed network even a Unix socket can be the first typed
         * delivery. Establish its reusable FD channel before accounting. */
        int probe=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
        assert(probe>=0 && !close(probe));
        unsigned before=md_test_open_fds();
        if (!strcmp(role,"server") || !strcmp(role,"client")) transfer(value,!strcmp(role,"server"));
        else {
            assert(!strcmp(role,"routed") || !strcmp(role,"host"));
            inheritability(argv[0],value,!strcmp(role,"routed"));
            assert(md_test_open_fds()==before);
            pipe_metadata(argv[0]);
        }
        assert(md_test_open_fds()==before);
        printf("PASS descriptor metadata: %s\n",role);
    }
    return 0;
}
