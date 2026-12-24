/* Hardware qualification: wrap a Shroot invocation ending in -- COMMAND.
 * No project dependencies. The child must run as the provider's real UID. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void frame(int channel,unsigned char type,unsigned value,int fd) {
    unsigned char bytes[5]={type};
    memcpy(bytes+1,&value,sizeof(value));
    struct iovec data={bytes,sizeof(bytes)};
    struct msghdr m={.msg_iov=&data,.msg_iovlen=1};
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } rights={0};
    if (fd>=0) {
        m.msg_control=rights.bytes; m.msg_controllen=sizeof(rights.bytes);
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);
        c->cmsg_len=CMSG_LEN(sizeof(int)); c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS;
        memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    }
    assert(sendmsg(channel,&m,MSG_NOSIGNAL)==sizeof(bytes));
    if (fd>=0) close(fd);
}
int main(int argc,char **argv) {
    assert(argc>=5);
    int detach=!strcmp(argv[1],"--detach");
    if (detach) { ++argv; --argc; assert(argc>=5); }
    const char *devices[2]={argv[1],NULL};
    if (!strcmp(argv[1],"--pair")) {
        assert(argc>=7);
        devices[0]=argv[2]; devices[1]=argv[3];
        argv+=2; argc-=2;
    }
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(listener>=0);
    unsigned long nonce;
    assert(getrandom(&nonce,sizeof(nonce),0)==sizeof(nonce));
    struct sockaddr_un address={.sun_family=AF_UNIX};
    char *endpoint=address.sun_path+1;
    int length=snprintf(endpoint,sizeof(address.sun_path)-1,"usb-test-%lx",nonce);
    assert(length>0 && !bind(listener,(void *)&address,offsetof(struct sockaddr_un,sun_path)+1+length));
    assert(!listen(listener,1));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        int i=2;
        while (i<argc && strcmp(argv[i],"--")) ++i;
        assert(i<argc);
        memmove(argv,argv+2,(size_t)(i-2)*sizeof(*argv));
        argv[i-2]="--usb-provider"; argv[i-1]=endpoint;
        execv(argv[0],argv);
        _exit(127);
    }
    alarm(45);
    struct pollfd pending={.fd=listener,.events=POLLIN};
    /* EVENT_WAIT: admission never starts if the wrapped launcher failed. */
    assert(poll(&pending,1,10000)==1);
    int channel=accept4(listener,NULL,NULL,SOCK_CLOEXEC);
    assert(channel>=0);
    close(listener);
    struct ucred peer;
    socklen_t size=sizeof(peer);
    assert(!getsockopt(channel,SOL_SOCKET,SO_PEERCRED,&peer,&size) && peer.uid==getuid());
    int probe=open(devices[0],O_CLOEXEC|O_NOFOLLOW|O_RDONLY);
    assert(probe>=0);
    frame(channel,1,1,probe);
    frame(channel,3,0,-1);
    unsigned char request[5];
    unsigned requests=0,reads=0;
    ssize_t n;
    while ((n=recv(channel,request,sizeof(request),MSG_WAITALL))>0) {
        unsigned id;
        memcpy(&id,request+1,sizeof(id));
        assert(n==sizeof(request) && id>=1 && id<=2 && devices[id-1]);
        unsigned op=request[0];
        assert(op==5 || op==6);
        ++requests;
        if (op==6 && id==1 && ++reads==1 && devices[1]) {
            int extra=open(devices[1],O_CLOEXEC|O_NOFOLLOW|O_RDONLY);
            assert(extra>=0);
            frame(channel,1,2,extra);
        }
        if (detach && op==6 && id==1 && reads==3) {
            frame(channel,2,1,-1);
            frame(channel,4,ENODEV,-1);
            devices[0]=NULL;
            continue;
        }
        int fd=open(devices[id-1],O_CLOEXEC|O_NOFOLLOW|(op==5 ? O_RDWR : O_RDONLY));
        int error=errno;
        fprintf(stderr,"usb: request %u: %s\n",op,fd<0 ? strerror(error) : "ok");
        frame(channel,4,fd<0 ? error : 0,fd);
    }
    close(channel);
    int status;
    assert(waitpid(child,&status,0)==child && (!detach || (requests && reads==3)));
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
