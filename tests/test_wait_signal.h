#ifndef SHROOT_TEST_WAIT_SIGNAL_H
#define SHROOT_TEST_WAIT_SIGNAL_H

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t wait_signal_seen,wait_signal_output=-1;
static void wait_signal_handler(int signal) {
    (void)signal;
    int saved=errno;
    ++wait_signal_seen;
    if (wait_signal_output>=0 && write(wait_signal_output,"r",1)!=1) _exit(90);
    errno=saved;
}

static long wait_signal_call(pid_t target,int id,int options) {
    if (!id) return syscall(SYS_wait4,target,NULL,options,NULL);
    return syscall(SYS_waitid,target<0 ? P_PGID : P_PID,target<0 ? -target : target,
        NULL,options|WEXITED,NULL);
}

/* The child is blocked on the read end of release. A negative selector
 * names the child's own group. Only the signal handler can release a
 * restarted wait; a non-restarting wait must first report EINTR. */
static void test_wait_signal(pid_t target,int release,int id,int restart) {
    pid_t child=target<0 ? -target : target;
    struct sigaction saved,action={.sa_handler=wait_signal_handler};
    sigset_t set,previous; sigemptyset(&set); sigaddset(&set,SIGUSR1);
    wait_signal_seen=0; wait_signal_output=restart ? release : -1;
    action.sa_flags=restart ? SA_RESTART : 0;
    assert(!sigaction(SIGUSR1,&action,&saved));
    assert(!sigprocmask(SIG_UNBLOCK,&set,&previous));
    struct sigevent event={.sigev_notify=SIGEV_SIGNAL,.sigev_signo=SIGUSR1};
    timer_t timer; assert(!timer_create(CLOCK_MONOTONIC,&event,&timer));
    struct itimerspec when={.it_value={.tv_nsec=20000000}};
    assert(!timer_settime(timer,0,&when,NULL));
    /* EVENT_WAIT: SIGUSR1 interrupts the wait; SA_RESTART's handler
     * releases the child. The outer fixture runner bounds either failure. */
    long result=wait_signal_call(target,id,0);
    if (!restart) {
        assert(result==-1 && errno==EINTR && wait_signal_seen==1);
        assert(write(release,"r",1)==1);
        result=wait_signal_call(target,id,0);
    }
    assert(result==(id ? 0 : child) && wait_signal_seen==1);
    assert(!timer_delete(timer)); wait_signal_output=-1;
    assert(wait_signal_call(target,id,WNOHANG)==-1 && errno==ECHILD);
    assert(!sigprocmask(SIG_SETMASK,&previous,NULL));
    assert(!sigaction(SIGUSR1,&saved,NULL));
}

#endif
