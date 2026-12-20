#ifndef SHROOT_TEST_SEIZED_CHILD_H
#define SHROOT_TEST_SEIZED_CHILD_H

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

enum md_test_trace_start { MD_TEST_TRACE_RUNNING, MD_TEST_TRACE_STOPPED };

/* Only the parent owns a writer while the child waits for admission.
 * After SEIZE, EXITKILL owns teardown even before the first resume. */
static inline pid_t md_test_fork_seized(unsigned long options,enum md_test_trace_start mode) {
    int start[2];
    assert(!pipe2(start,O_CLOEXEC));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!close(start[1]));
        char byte;
        ssize_t n;
        /* EVENT_WAIT: the tracer admits this child or closes its writer. */
        do { n=read(start[0],&byte,1); } while (n<0 && errno==EINTR);
        if (!n) _exit(1);
        assert(n==1 && byte=='s' && !close(start[0]));
        return 0;
    }
    assert(!close(start[0]));
    assert(!ptrace(PTRACE_SEIZE,pid,NULL,(void *)(uintptr_t)(options|PTRACE_O_EXITKILL)));
    if (mode==MD_TEST_TRACE_STOPPED) {
        assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
        int status;
        pid_t got;
        /* EVENT_WAIT: initial interrupt stop; fixture runner bounds failure. */
        do { got=waitpid(pid,&status,__WALL); } while (got<0 && errno==EINTR);
        assert(got==pid && WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP);
    }
    assert(write(start[1],"s",1)==1 && !close(start[1]));
    return pid;
}
#endif
