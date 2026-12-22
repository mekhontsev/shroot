#define _GNU_SOURCE
#include "fd_inbox.h"
#include "fs_wire.h"
#include "interception.h"
#include "raw.h"
#include "task_call_arguments.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int source,slot,occupied,replace;
static long offer(uint64_t name,int inbox) {
    slot=inbox;
    assert(!md_fd_inbox_offer(name,getpid(),source));
    return ((long)getpid()<<32)|(replace>=0 ? replace : inbox);
}
long md_guest_buffer_replay(const struct md_task_call_arguments *call) {
    assert(call->number==SYS_gettid && call->value[0]==MD_GUEST_TASK_HELPER);
    return offer(call->value[3],(int)call->value[4]);
}
long __real_md_raw(long,long,long,long,long,long,long);
long __wrap_md_raw(long nr,long a,long b,long c,long d,long e,long f) {
    if (nr==SYS_prctl && (a==MD_GUEST_BUFFER || a==MD_GUEST_MAP_IMAGE)) return offer(d,(int)e);
    if (nr==SYS_recvmsg && occupied<0) {
        /* A cold receiver can allocate its own channel before installing
         * the right. Occupy the just released slot at that exact boundary. */
        occupied=eventfd(7,EFD_CLOEXEC);
        assert(occupied==slot);
    }
    return __real_md_raw(nr,a,b,c,d,e,f);
}
static void receive(unsigned operation,unsigned long argument,unsigned kind,int target) {
    occupied=-1;
    replace=target;
    source=eventfd(17,EFD_CLOEXEC);
    assert(source>=0);
    long fd=md_private_fd_receive(operation,argument,kind);
    assert(fd>=0 && fd!=occupied && (target<0 || fd==target));
    eventfd_t n;
    assert(fcntl(fd,F_GETFD)==FD_CLOEXEC && !eventfd_read(fd,&n) && n==17);
    assert(!eventfd_read(occupied,&n) && n==7);
    assert(!close(occupied) && !close(fd) && !close(source));
}
static void join_last_slot(void) {
    struct sockaddr_un address; socklen_t size;
    int listener=md_fd_inbox_listen(&address,&size);
    assert(listener>=0);
    long name=md_fd_inbox_name(listener);
    assert(name>0);
    int ready[2]; assert(!pipe(ready));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(ready[0]); close(listener);
        /* Exhaust table slots, not the independent SCM_RIGHTS budget shared
         * with every other sender under this UID. Leave a low hole. */
        struct rlimit limit; assert(!getrlimit(RLIMIT_NOFILE,&limit));
        if (limit.rlim_cur>512) limit.rlim_cur=512;
        assert(!setrlimit(RLIMIT_NOFILE,&limit));
        int last=dup(ready[1]); assert(last>=0);
        while (dup(ready[1])>=0) {}
        assert(errno==EMFILE && !close(last));
        int fd=md_fd_inbox_join(name,getppid());
        if (fd!=last) fprintf(stderr,"inbox join: fd=%d expected=%d\n",fd,last);
        assert(fd==last);
        assert(dup(ready[1])==-1 && errno==EMFILE);
        assert(write(ready[1],"r",1)==1);
        /* EVENT_WAIT: the supervisor sends a marker through its retained end. */
        struct pollfd p={.fd=fd,.events=POLLIN}; assert(poll(&p,1,5000)==1);
        char byte; assert(read(fd,&byte,1)==1 && byte=='x');
        _exit(0);
    }
    close(ready[1]);
    char byte; assert(read(ready[0],&byte,1)==1 && byte=='r');
    int pair[2]; assert(!md_fd_inbox_joined(listener,pid,pair));
    assert(write(pair[0],"x",1)==1);
    int status; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(write(pair[1],"y",1)==1 && read(pair[0],&byte,1)==1 && byte=='y');
    close(pair[0]); close(pair[1]); close(ready[0]);
    assert(md_fd_inbox_join(name,getppid())==-EACCES);
    assert(md_fd_inbox_joined(listener,getppid(),pair)==-EACCES);
    close(listener);
}
static void rejected_offer(void) {
    uint64_t name;
    int listener=md_fd_inbox_open(&name);
    int fd=eventfd(9,EFD_CLOEXEC);
    assert(listener>=0 && fd>=0);
    int next=dup(fd);
    assert(next>=0 && !close(next));
    /* A temporary socket must neither become its own source nor hand the
     * description to a listener with a different process identity. */
    assert(md_fd_inbox_offer(name,getpid(),next)==-EBADF);
    assert(md_fd_inbox_offer(name,getpid()+1,fd)==-EACCES);
    int peer=md_fd_inbox_accept(listener,getpid());
    assert(peer==next);
    char byte;
    assert(!read(peer,&byte,1));
    eventfd_t n;
    assert(!eventfd_read(fd,&n) && n==9);
    assert(!close(peer) && !close(listener) && !close(fd));
}
static void truncated(unsigned bytes,unsigned rights) {
    struct sockaddr_un address; socklen_t size;
    int inbox=md_fd_inbox_listen(&address,&size);
    int sender=socket(AF_UNIX,MD_INBOX_TYPE,0);
    assert(inbox>=0 && sender>=0 && !connect(sender,(void *)&address,size));
    int fd=eventfd(0,EFD_CLOEXEC);
    int fds[]={fd,fd};
    assert(fd>=0 && md_fs_send_fds(sender,"ff",bytes,fds,rights)==bytes);
    assert(md_fd_inbox_take(inbox,getpid())==-EPROTO);
    /* No installed prefix and no accepted socket may survive rejection. */
    int next=dup(fd);
    assert(next==inbox);
    close(next); close(sender); close(fd);
}
int main(void) {
    join_last_slot();
    rejected_offer();
    truncated(2,1);
    truncated(1,2);
    receive(MD_GUEST_BUFFER,4096,0,-1);
    receive(MD_GUEST_MAP_IMAGE,0,MD_IMAGE_TAKE_PROGRAM,-1);
    receive(MD_GUEST_MAP_IMAGE,0,MD_IMAGE_TAKE_LOADER,-1);
    receive(MD_GUEST_TASK_HELPER,MD_HELPER_FD_RECEIVER,0,-1);
    int program=eventfd(0,EFD_CLOEXEC);
    assert(program>=0);
    receive(MD_GUEST_MAP_IMAGE,program,MD_IMAGE_PROGRAM,program);
    int channel=eventfd(0,EFD_CLOEXEC);
    assert(channel>=0);
    receive(MD_GUEST_TASK_HELPER,MD_HELPER_FD_CHANNEL,0,channel);
    /* A registered interpreter descriptor cannot silently move. */
    occupied=replace=-1;
    source=eventfd(0,EFD_CLOEXEC);
    assert(source>=0);
    assert(md_private_fd_receive(MD_GUEST_MAP_IMAGE,0,MD_IMAGE_TAKE_EXECFD)==-EPROTO);
    eventfd_t n;
    assert(!eventfd_read(occupied,&n) && n==7);
    assert(!close(occupied) && !close(source));
    puts("PASS private inbox: receiver-selected FD, explicit replacement and unrelated slot lifetime");
    return 0;
}
