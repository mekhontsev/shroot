#ifndef SHROOT_TEST_CHILD_H
#define SHROOT_TEST_CHILD_H

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

/* The parent can exit between fork/clone and arming the death signal. */
static inline void md_test_follow_parent(pid_t parent) {
    assert(!prctl(PR_SET_PDEATHSIG, SIGKILL));
    if (getppid() != parent) _exit(1);
}

/* The slot also authorizes cancellation. Retire a reaped PID before
 * checking the child's result, but retain it across ptrace stops. */
static inline pid_t md_test_wait_child(pid_t *child, int *status, int flags) {
    if (*child <= 0) { errno = ECHILD; return -1; }
    pid_t pid;
    do { pid = waitpid(*child, status, flags); } while (pid < 0 && errno == EINTR);
    if ((pid > 0 && (WIFEXITED(*status) || WIFSIGNALED(*status)))
            || (pid < 0 && errno == ECHILD)) *child = 0;
    return pid;
}

#endif
