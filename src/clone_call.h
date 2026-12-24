#ifndef MD_CLONE_CALL_H
#define MD_CLONE_CALL_H
#include <linux/sched.h>
#include <stddef.h>
#include <sys/syscall.h>
#include "pid_namespace.h"

struct md_clone_request {
    struct clone_args args;
    pid_t tids[MD_PID_LEVELS];
    int clear_at_birth;
};

/* Lower the admitted request in scratch, never in the guest's clone_args.
 * The host sees only the prefix containing fields it must actually consume. */
static inline size_t md_clone3_host_args(struct clone_args *args,uintptr_t address,
        uint64_t namespaces,unsigned selected) {
    args->flags&=~(namespaces|CLONE_UNTRACED|CLONE_INTO_CGROUP);
    args->cgroup=0;
    args->set_tid_size-=selected;
    args->set_tid=args->set_tid_size ? address+offsetof(struct md_clone_request,tids)
        +selected*sizeof(pid_t) : 0;
    return args->set_tid_size ? CLONE_ARGS_SIZE_VER1 : CLONE_ARGS_SIZE_VER0;
}

static inline int md_clone_call(long nr) { return nr==SYS_clone || nr==SYS_clone3; }
/* A shared root can change from a different thread group. Establish its
 * observer before sharing; a private fork inherits the current view as is. */
static inline int md_clone_needs_view(uint64_t flags) {
    return !!(flags&(CLONE_FS|CLONE_THREAD|CLONE_NEWUSER));
}
/* Capture in the caller, retaining the shared buffer until kernel completion.
 * Never rewrite the application's clone_args or execute clone on an adapter stack. */
long md_clone3_prepare(unsigned long address,unsigned long size,unsigned policy);
long md_clone_clear_actions(void);
#endif
