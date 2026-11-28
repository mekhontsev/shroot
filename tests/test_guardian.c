#define _GNU_SOURCE
#include "event_wait.h"
#include "process_owner.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int bounded_waits;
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
    int ready[2]; assert(!pipe(ready));
    pid_t parent = getpid(), guard = fork(); assert(guard >= 0);
    if (!guard) {
        assert(!close(ready[0]));
        struct md_process_signals inherited;
        assert(md_process_signals_open(&inherited) >= 0);
        char fd[32]; snprintf(fd, sizeof(fd), "%d", ready[1]);
        char *child[] = {argv[0], "--hold", fd, NULL};
        _exit(md_process_guard(parent, argv[0], child, environ, &inherited));
    }
    char mark;
    assert(!close(ready[1]) && read(ready[0], &mark, 1) == 1 && mark == 'r');
    assert(!close(ready[0]) && !kill(guard, SIGTERM));
    int status;
    assert(waitpid(guard, &status, 0) == guard);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGTERM);
    puts("PASS guardian: final reap distinguishes completed cancellation from a live child");
}
