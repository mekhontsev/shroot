#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"ipc-launch line=%d %s errno=%d\n",__LINE__,#x,errno); exit(1); } } while (0)
static pid_t server;
static void cleanup(void) {
    if (server>0) {
        kill(server,SIGTERM);
        while (waitpid(server,NULL,0)<0 && errno==EINTR) {}
    }
}
/* Preserve the suite's launch prefix for every independent supervisor. */
static _Noreturn void launch(char **run,char **tail) {
    size_t n=0,m=0;
    while (run[n]) ++n;
    while (tail[m]) ++m;
    char *args[n+m+1];
    memcpy(args,run,n*sizeof(*args));
    memcpy(args+n,tail,(m+1)*sizeof(*args));
    execv(args[0],args);
    _exit(127);
}
static void client(char **run,char *user,int success,const char *address) {
    char bus[300]; CHECK(snprintf(bus,sizeof(bus),"--bus=%s",address)<(int)sizeof(bus));
    pid_t pid=fork(); CHECK(pid>=0);
    if (!pid) launch(run,(char *[]){"--user",user,"--deadline-seconds","15","--",
        "/usr/bin/dbus-send",bus,"--print-reply","--dest=org.freedesktop.DBus","/",
        "org.freedesktop.DBus.ListNames",NULL});
    int status;
    /* EVENT_WAIT: each supervised client's exit, bounded by its launch deadline. */
    CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status));
    CHECK(success?!WEXITSTATUS(status):WEXITSTATUS(status)==1);
}
static void external(char **run,char *fixtures,int namespaced) {
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); CHECK(fd>=0);
    struct sockaddr_un a={.sun_family=AF_UNIX};
    snprintf(a.sun_path+1,sizeof(a.sun_path)-1,"md-ipc-native-%d",getpid());
    CHECK(!bind(fd,(void *)&a,offsetof(struct sockaddr_un,sun_path)+1+strlen(a.sun_path+1)) && !listen(fd,1));
    int one=1; CHECK(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    char parent[32],uid[32],gid[32];
    snprintf(parent,sizeof(parent),"%d",getpid());
    snprintf(uid,sizeof(uid),"%u",getuid()); snprintf(gid,sizeof(gid),"%u",getgid());
    server=fork(); CHECK(server>=0);
    if (!server) launch(run,(char *[]){"--user","0:0","--deadline-seconds","15",
        "--bind-ro",fixtures,"/fixture","--","/fixture/libshroot_guest_ipc_credentials_guest.so",
        namespaced ? "--external-pid" : "--external",a.sun_path+1,parent,uid,gid,NULL});
    /* EVENT_WAIT: guest connection/data; socket timeouts bound a failed client. */
    struct timeval timeout={.tv_sec=20};
    CHECK(!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
    int peerfd=accept4(fd,NULL,NULL,SOCK_CLOEXEC); CHECK(peerfd>=0);
    CHECK(!setsockopt(peerfd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
    char data; struct iovec io={&data,1};
    union { struct cmsghdr align; char bytes[128]; } control={0};
    struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    struct ucred connected; socklen_t size=sizeof(connected);
    CHECK(!getsockopt(peerfd,SOL_SOCKET,SO_PEERCRED,&connected,&size) && size==sizeof(connected));
    for (unsigned repeat=0;repeat<2;++repeat) {
        m.msg_controllen=sizeof(control.bytes);
        CHECK(recvmsg(peerfd,&m,0)==1 && data=='m');
        struct cmsghdr *h=CMSG_FIRSTHDR(&m);
        CHECK(h && h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_CREDENTIALS
            && h->cmsg_len==CMSG_LEN(sizeof(struct ucred)) && !CMSG_NXTHDR(&m,h));
        struct ucred value; memcpy(&value,CMSG_DATA(h),sizeof(value));
        CHECK(value.uid==getuid() && value.gid==getgid() && !(m.msg_flags&MSG_CTRUNC));
        CHECK(value.pid==connected.pid);
    }
    /* EVENT_WAIT: the receiver enables credential delivery before our send. */
    CHECK(read(peerfd,&data,1)==1 && data=='r');
    CHECK(write(peerfd,"n",1)==1);
    int status; CHECK(waitpid(server,&status,0)==server); server=0;
    CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
    close(peerfd); close(fd);
    puts("PASS external endpoint: guest self maps to host authority, forged claim rejected, no transport token");
}
int main(int argc,char **argv) {
    CHECK(argc>=3); CHECK(!atexit(cleanup));
    char **run=argv+2;
    external(run,argv[1],0); external(run,argv[1],1);
    int pipefd[2]; CHECK(!pipe2(pipefd,O_CLOEXEC));
    server=fork(); CHECK(server>=0);
    if (!server) {
        close(pipefd[0]);
        if (pipefd[1]==STDOUT_FILENO) CHECK(!fcntl(STDOUT_FILENO,F_SETFD,0));
        else { CHECK(dup2(pipefd[1],STDOUT_FILENO)>=0); close(pipefd[1]); }
        launch(run,(char *[]){"--user","0:0","--deadline-seconds","40","--",
            "/usr/bin/dbus-daemon","--session","--nofork","--print-address=1",NULL});
    }
    close(pipefd[1]); FILE *ready=fdopen(pipefd[0],"r"); CHECK(ready);
    char address[256];
    /* EVENT_WAIT: stock daemon publishes its listen address; server deadline closes the pipe on failure. */
    CHECK(fgets(address,sizeof(address),ready)); fclose(ready);
    address[strcspn(address,"\n")]=0; CHECK(!strncmp(address,"unix:",5));
    client(run,"0:0",1,address);
    client(run,"65534:65534",0,address);
    client(run,"0:0",1,address);
    puts("PASS independent launches: shared root bus, different-user rejection, subsequent root client");
    return 0;
}
