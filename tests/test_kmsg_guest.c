#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static int opened(int flags) {
    int fd=open("/dev/kmsg",flags|O_CLOEXEC,0600);
    assert(fd>=0);
    return fd;
}
static size_t record(int fd,char *out,size_t size,const char *suffix) {
    ssize_t n=read(fd,out,size);
    size_t tail=strlen(suffix);
    assert(n>0 && (size_t)n>=tail && !memcmp(out+n-tail,suffix,tail));
    return (size_t)n;
}
struct reader { int fd, ready; };
static void *read_thread(void *opaque) {
    struct reader *r=opaque;
    assert(write(r->ready,"r",1)==1);
    char out[8192];
    record(r->fd,out,sizeof(out),";wakeup\n");
    return NULL;
}
int main(void) {
    /* EVENT_WAIT: fixture failure bound for blocked read and child exit. */
    alarm(30);
    assert(getuid()==0);
    int first=opened(O_RDONLY|O_NONBLOCK),second=opened(O_RDONLY|O_NONBLOCK);
    int writer=opened(O_WRONLY|O_CREAT|O_TRUNC);
    assert(open("/dev/kmsg",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600)==-1 && errno==EEXIST);
    struct stat st; assert(!fstat(first,&st) && S_ISCHR(st.st_mode) && st.st_rdev==makedev(1,11));
    char data[8192],original[8192];
    assert(read(first,data,sizeof(data))==-1 && errno==EAGAIN);
    int ep=epoll_create1(EPOLL_CLOEXEC); assert(ep>=0);
    struct epoll_event event={.events=EPOLLIN,.data.fd=first};
    assert(!epoll_ctl(ep,EPOLL_CTL_ADD,first,&event) && epoll_wait(ep,&event,1,0)==0);
    assert(write(writer,"<6>guest-log\n",13)==13);
    /* EVENT_WAIT: record publication, never a settling delay. */
    assert(epoll_wait(ep,&event,1,5000)==1 && event.data.fd==first && event.events==EPOLLIN);
    assert(read(first,data,1)==-1 && errno==EINVAL);
    assert(read(first,data,sizeof(data))==-1 && errno==EAGAIN);
    size_t bytes=record(second,original,sizeof(original),",-;guest-log\n");
    assert(bytes>=5 && !memcmp(original,"14,0,",5) && epoll_wait(ep,&event,1,0)==0);
    int alias=dup(first); assert(alias>=0);
    int redirected=opened(O_WRONLY|O_CREAT|O_TRUNC);
    assert(write(redirected,"next\n",5)==5);
    record(alias,data,sizeof(data),";next\n");
    assert(read(first,data,sizeof(data))==-1 && errno==EAGAIN);
    assert(lseek(first,0,SEEK_SET)==0);
    assert(read(first,data,sizeof(data))==(ssize_t)bytes && !memcmp(data,original,bytes));
    assert(lseek(first,0,SEEK_END)==0);
    assert(lseek(first,1,SEEK_SET)==-1 && errno==ESPIPE);
    assert(lseek(first,0,SEEK_CUR)==-1 && errno==EINVAL);
    assert(write(writer,"a\0b\\\n",5)==5);
    record(first,data,sizeof(data),";a\\x00b\\x5c\n");
    event=(struct epoll_event){.events=EPOLLIN|EPOLLET,.data.fd=first};
    assert(!epoll_ctl(ep,EPOLL_CTL_MOD,first,&event) && epoll_wait(ep,&event,1,0)==0);
    assert(write(writer,"one",3)==3 && write(writer,"two",3)==3);
    assert(epoll_wait(ep,&event,1,0)==1 && event.events==EPOLLIN);
    record(first,data,sizeof(data),";one\n");
    /* Consuming a prefix is not a new publication. A real append still
     * notifies an edge-triggered observer while data remains unread. */
    assert(epoll_wait(ep,&event,1,0)==0);
    assert(write(writer,"three",5)==5 && epoll_wait(ep,&event,1,0)==1);
    record(first,data,sizeof(data),";two\n");
    record(first,data,sizeof(data),";three\n");
    assert(epoll_wait(ep,&event,1,0)==0);
    int blocking=opened(O_RDONLY),sync[2];
    assert(lseek(blocking,0,SEEK_END)==0 && !pipe2(sync,O_CLOEXEC));
    struct reader r={blocking,sync[1]};
    pthread_t thread; assert(!pthread_create(&thread,NULL,read_thread,&r));
    /* EVENT_WAIT: reader start and completed delivery; alarm bounds both. */
    alarm(5);
    assert(read(sync[0],data,1)==1 && data[0]=='r');
    assert(write(writer,"wakeup",6)==6 && !pthread_join(thread,NULL));
    alarm(30);
    assert(!close(sync[0]) && !close(sync[1]));
    assert(lseek(first,0,SEEK_SET)==0);
    for (unsigned i=0;i<300;++i) assert(write(writer,"bounded",7)==7);
    assert(read(first,data,sizeof(data))==-1 && errno==EPIPE);
    record(first,data,sizeof(data),";bounded\n");
    memset(data,'x',1025);
    assert(write(writer,data,1025)==-1 && errno==EINVAL);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!setuid(1234));
        assert(open("/dev/kmsg",O_RDONLY|O_CLOEXEC)==-1 && errno==EACCES);
        _exit(0);
    }
    /* EVENT_WAIT: exact child completion; alarm bounds the fixture. */
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    const int owned[]={first,second,writer,alias,redirected,blocking,ep};
    for (unsigned i=0;i<sizeof(owned)/sizeof(*owned);++i) assert(!close(owned[i]));
    puts("PASS kmsg: guest-only records, independent/dup cursors, poll, blocking read, overrun and permissions");
    return 0;
}
