#ifndef MD_TEST_RANGE_PEER_H
#define MD_TEST_RANGE_PEER_H
#include "kernel_clone.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum pending_range { RANGE_PUBLISH, RANGE_CANCEL, RANGE_SPLIT, RANGE_COPY, RANGE_RESTART };
struct pending_accept {
    int listener,ready,report,resume;
    enum pending_range action;
    int bounds[2];
    const void *context;
};
static volatile sig_atomic_t restart_ready,restart_resume;
static void interrupt_pending_accept(int signo) { (void)signo; }
static void pause_restarting_accept(int signo) {
    (void)signo;
    int saved=errno;
    char byte;
    /* EVENT_WAIT: let the parent observe the released slot before sigreturn. */
    if (write(restart_ready,"x",1)!=1 || read(restart_resume,&byte,1)!=1) _exit(1);
    errno=saved;
}
static int range_accept_child(void *arg) {
    const struct pending_accept *p=arg;
    if (p->action==RANGE_CANCEL || p->action==RANGE_RESTART) {
        struct sigaction action={.sa_handler=interrupt_pending_accept};
        if (p->action==RANGE_RESTART) {
            restart_ready=p->ready; restart_resume=p->resume;
            action.sa_handler=pause_restarting_accept; action.sa_flags=SA_RESTART;
        }
        sigemptyset(&action.sa_mask);
        assert(!sigaction(SIGUSR1,&action,NULL));
        sigset_t set; sigemptyset(&set); sigaddset(&set,SIGUSR1);
        assert(!sigprocmask(SIG_UNBLOCK,&set,NULL));
    }
    assert(write(p->ready,"x",1)==1);
    int number=accept4(p->listener,NULL,NULL,0);
    int receipt[]={number,number<0 ? -errno : fcntl(number,F_GETFD)};
    assert(write(p->report,receipt,sizeof(receipt))==(ssize_t)sizeof(receipt));
    if (p->action==RANGE_SPLIT)
        for (unsigned i=0;i<2;++i) assert(fcntl(p->bounds[i],F_GETFD)==0);
    return 0;
}
struct range_peer {
    struct sockaddr_un address;
    socklen_t length;
    int listener,ready[2],report[2],resume[2],bounds[2];
    pid_t pid;
    void *stack;
};
static void range_peer_prepare(struct range_peer *p,unsigned id) {
    p->address.sun_family=AF_UNIX;
    int n=snprintf(p->address.sun_path+1,sizeof(p->address.sun_path)-1,"shroot-range-%d-%u",getpid(),id);
    assert(n>0 && (size_t)n<sizeof(p->address.sun_path)-1);
    p->length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+n);
    p->listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(p->listener>=0 && !bind(p->listener,(void *)&p->address,p->length) && !listen(p->listener,1));
    assert(!pipe2(p->ready,O_CLOEXEC) && !pipe2(p->report,O_CLOEXEC));
}
static int range_peer_start_with(struct range_peer *p,enum pending_range action,
        int (*entry)(void *),const void *context) {
    int listener=p->listener;
    if (action==RANGE_RESTART) assert(!pipe2(p->resume,O_CLOEXEC));
    int a=dup(listener),b=dup(listener); assert(a>=0 && b>a);
    assert(!close(b) && !close(a));
    struct pending_accept arg={listener,p->ready[1],p->report[1],p->resume[0],action,
        {p->bounds[0],p->bounds[1]},context};
    p->stack=malloc(65536); assert(p->stack);
    p->pid=md_test_clone(entry,(char *)p->stack+65536,CLONE_FILES|SIGCHLD,&arg);
    char byte;
    assert(p->pid>0 && read(p->ready[0],&byte,1)==1 && byte=='x');
    /* EVENT_WAIT: an uninstalled slot is skipped by allocation but not readable
     * with F_GETFD. With one probe at a time accept can reserve a or b.
     * The fixture watchdog bounds a missing reservation; no sleep proves it. */
    int candidates[]={a,b},reserved=-1;
    while (reserved<0) {
        for (unsigned i=0;i<2;++i) {
            int fd=candidates[i],probe=fcntl(listener,F_DUPFD_CLOEXEC,fd);
            assert(probe>=fd);
            if (probe>fd && fcntl(fd,F_GETFD)==-1 && errno==EBADF) reserved=fd;
            assert(!close(probe));
            if (reserved>=0) break;
        }
        if (reserved<0) sched_yield();
    }
    return reserved;
}
static int range_peer_start(struct range_peer *p,enum pending_range action) {
    return range_peer_start_with(p,action,range_accept_child,NULL);
}
static void range_peer_collect(struct range_peer *p,int receipt[2]) {
    assert(read(p->report[0],receipt,2*sizeof(*receipt))==(ssize_t)(2*sizeof(*receipt)));
    int status;
    assert(waitpid(p->pid,&status,0)==p->pid && WIFEXITED(status) && !WEXITSTATUS(status));
    free(p->stack);
}
static void range_peer_finish(struct range_peer *p,int client,int receipt[2]) {
    if (client<0) assert(!kill(p->pid,SIGUSR1));
    else assert(!connect(client,(void *)&p->address,p->length));
    range_peer_collect(p,receipt);
}
static void range_peer_close(struct range_peer *p) {
    assert(!close(p->ready[0]) && !close(p->ready[1]) && !close(p->report[0]) && !close(p->report[1]));
    assert(!close(p->listener));
}
#endif
