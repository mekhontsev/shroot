#define _GNU_SOURCE
#include "event_wait.h"
#include "process_owner.h"
#include "test_child.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int bounded_waits;
static void check_disposition(void) {
    sigset_t mask;
    struct sigaction action;
    assert(!sigprocmask(SIG_SETMASK,NULL,&mask));
    assert(!sigismember(&mask,SIGTERM) && sigismember(&mask,SIGINT));
    assert(!sigaction(SIGTERM,NULL,&action) && action.sa_handler==SIG_IGN);
}
static void signal_setup(void) {
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask,SIGINT);
        assert(!sigprocmask(SIG_SETMASK,&mask,NULL));
        assert(signal(SIGTERM,SIG_IGN)!=SIG_ERR);
        struct rlimit saved;
        assert(!getrlimit(RLIMIT_NOFILE,&saved));
        struct rlimit none=saved;
        none.rlim_cur=0;
        assert(!setrlimit(RLIMIT_NOFILE,&none));
        struct md_process_signals s={.fd=42};
        assert(md_process_signals_open(&s)==-EMFILE);
        assert(!setrlimit(RLIMIT_NOFILE,&saved));
        check_disposition();
        assert(s.fd==-1);
        assert(md_process_signals_open(&s)>=0);
        assert(!kill(getpid(),SIGCHLD) && !kill(getpid(),SIGTERM));
        assert(md_process_cancellation(s.fd)==SIGTERM && !md_process_cancellation(s.fd));
        assert(!close(s.fd) && !md_process_signals_restore(&s));
        check_disposition();
        _exit(0);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && !status);
}
long __real_md_event_wait(struct pollfd *, unsigned, int64_t);
long __wrap_md_event_wait(struct pollfd *fds, unsigned count, int64_t deadline) {
    if (deadline == INT64_MAX) return __real_md_event_wait(fds, count, deadline);
    if (++bounded_waits == 2) {
        /* Deliver the final deadline after the killed child exits but before
         * its guardian consumes the exit. No sleeps or depth-dependent budget. */
        siginfo_t info = {0};
        assert(!waitid(P_ALL, 0, &info, WEXITED | WNOWAIT));
        assert(info.si_code == CLD_KILLED && info.si_status == SIGKILL);
    }
    assert(bounded_waits <= 2);
    return -ETIMEDOUT;
}
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--hold")) {
        int fd = atoi(argv[2]);
        assert(signal(SIGTERM, SIG_IGN) != SIG_ERR);
        assert(write(fd, "r", 1) == 1 && !close(fd));
        for (;;) pause();
    }
    assert(argc == 1);
    signal_setup();
    int ready[2]; assert(!pipe(ready));
    struct md_process_signals inherited;
    assert(md_process_signals_open(&inherited) >= 0);
    pid_t parent = getpid(), guard = fork(); assert(guard >= 0);
    if (!guard) {
        assert(!close(ready[0]));
        char fd[32]; snprintf(fd, sizeof(fd), "%d", ready[1]);
        char *child[] = {argv[0], "--hold", fd, NULL};
        _exit(md_process_guard(parent, argv[0], child, environ, &inherited));
    }
    char mark;
    assert(!close(ready[1]) && read(ready[0], &mark, 1) == 1 && mark == 'r');
    assert(!close(ready[0]));
    pid_t owned = guard, invalid = -1;
    int status;
    assert(md_test_wait_child(&invalid, &status, WNOHANG) == -1 && errno == ECHILD);
    assert(!md_test_wait_child(&owned, &status, WNOHANG) && owned == guard);
    assert(!kill(guard, SIGTERM));
    assert(md_test_wait_child(&owned, &status, 0) == guard && !owned);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGTERM);
    owned = guard;
    assert(md_test_wait_child(&owned, &status, WNOHANG) == -1 && errno == ECHILD && !owned);
    assert(!md_process_cancellation(inherited.fd));
    assert(!close(inherited.fd) && !md_process_signals_restore(&inherited));
    puts("PASS guardian: final reap distinguishes completed cancellation from a live child");
}
