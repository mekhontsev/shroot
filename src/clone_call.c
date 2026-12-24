#include "clone_call.h"
#include "adapter_buffer.h"
#include "interception.h"
#include "fd_client.h"
#include "cooperative_native.h"
#include "process_owner.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <string.h>

/* The invalid pidfd destination prevents either probe from publishing a
 * child. Compare the same native operation with and without the flag so a
 * host denial is not mistaken for a missing flag. Only probe on demand. */
static long clear_probe(uint64_t flag) {
    struct clone_args args={.flags=CLONE_PIDFD|flag,.pidfd=UINT64_MAX,.exit_signal=SIGCHLD};
    struct md_entry_native op={.number=SYS_clone3,.args={(uintptr_t)&args,CLONE_ARGS_SIZE_VER0}};
    md_native_offer(&op,0);
    md_cooperative_native(&op);
    return op.result;
}
static int clear_at_birth(void) {
    static atomic_int supported;
    int value=atomic_load_explicit(&supported,memory_order_relaxed);
    if (!value) {
        long result=clear_probe(CLONE_CLEAR_SIGHAND);
        if (result==-EFAULT) value=1;
        else if (result==-EINVAL && clear_probe(0)==-EFAULT) value=-1;
        if (value) atomic_store_explicit(&supported,value,memory_order_relaxed);
    }
    return value<0;
}

/* Runs on the stopped newborn's adapter stack with its own sighand. The
 * kernel table, including dispositions inherited before bootstrap, is the
 * authority. Do not reinstall already-normal dispositions. */
long md_clone_clear_actions(void) {
    for (int sig=1;sig<NSIG;++sig) {
        if (sig==SIGKILL || sig==SIGSTOP) continue;
        struct md_kernel_action old={0};
        long result=RAW4(rt_sigaction,sig,0,&old,sizeof(uint64_t));
        if (result) return result;
        struct md_kernel_action next={.handler=old.handler==(uintptr_t)SIG_IGN ? old.handler : 0};
        if (next.handler==old.handler && !old.flags && !old.restorer && !old.mask) continue;
        result=RAW4(rt_sigaction,sig,&next,0,sizeof(uint64_t));
        if (result) return result;
    }
    return 0;
}
static int valid_flags(const struct clone_args *args) {
    /* clone3 reserves the old signal/detached bits. Validate before acquiring
     * namespace/cgroup authority, in the same order as kernel argument copy. */
    uint64_t flags=args->flags;
    return !(flags&~(UINT64_C(0xffffffff)|CLONE_CLEAR_SIGHAND|CLONE_INTO_CGROUP))
        && !(flags&(CLONE_DETACHED|CSIGNAL))
        && (flags&(CLONE_SIGHAND|CLONE_CLEAR_SIGHAND))!=(CLONE_SIGHAND|CLONE_CLEAR_SIGHAND)
        && (!(flags&(CLONE_THREAD|CLONE_PARENT)) || !args->exit_signal)
        && (!!args->stack==!!args->stack_size);
}
long md_clone3_prepare(unsigned long address,unsigned long size,unsigned policy) {
    int legacy=policy&MD_DISPATCH_LEGACY_BIRTH;
    if (size>md_page_size) return -E2BIG;
    if (size<CLONE_ARGS_SIZE_VER0) return -EINVAL;
    long memory=md_adapter_buffer_take();
    if (memory<0) return memory;
    struct clone_args *args=(void *)memory;
    memset(args,0,sizeof(*args));
    long result=md_read_memory(args,(void *)address,size);
    if (!result) for (unsigned long i=sizeof(*args);i<size;++i)
        if (((unsigned char *)args)[i]) { result=-E2BIG; break; }
    if (!result && (args->set_tid_size>MD_PID_LEVELS || !!args->set_tid!=!!args->set_tid_size)) result=-EINVAL;
    if (!result && args->exit_signal>=NSIG) result=-EINVAL;
    if (!result && (args->flags&CLONE_INTO_CGROUP)
            && (args->cgroup>INT_MAX || size<CLONE_ARGS_SIZE_VER2)) result=-EINVAL;
    if (!result && args->set_tid_size)
        result=md_read_memory(((struct md_clone_request *)args)->tids,
            (void *)args->set_tid,args->set_tid_size*sizeof(pid_t));
    if (!result && !valid_flags(args)) result=-EINVAL;
    if (!result && legacy && args->stack_size>UINTPTR_MAX-args->stack) result=-EINVAL;
    if (!result && (args->flags&CLONE_PIDFD) && (args->flags&CLONE_PARENT_SETTID)
            && args->pidfd==args->parent_tid) result=-EINVAL;
    if (!result && (policy&MD_DISPATCH_PLAIN_HOST) && md_clone_needs_view(args->flags))
        result=md_guest_task_control(MD_ROUTE_HOST_VIEW);
    if (!result && (policy&MD_DISPATCH_NATIVE_BIRTH)) {
        if ((args->flags&CLONE_INTO_CGROUP) || args->set_tid_size) result=-EOPNOTSUPP;
    } else if (!result && (args->flags&CLONE_NEWPID)) result=md_guest_task_control(MD_ROUTE_PID);
    if (!result && (args->flags&CLONE_INTO_CGROUP)) {
        result=md_fd_control(MD_FD_USE,0,0,0);
        if (!result) {
            result=md_guest_buffer_control(MD_BUFFER_CLONE_CGROUP,args->cgroup,0);
            if (result==1) {
                result=RAW2(fcntl,(int)args->cgroup,F_GETFD);
                if (result>=0) result=-EINVAL;
            }
            /* Admission pins the cgroup, like kernel fget(), not the FD number. */
            long released=md_fd_control(MD_FD_RELEASE,0,0,0);
            if (!result) result=released;
        }
    }
    if (!result) {
        ((struct md_clone_request *)args)->clear_at_birth=(args->flags&CLONE_CLEAR_SIGHAND) && (legacy || clear_at_birth());
        return MD_CALL_CLONE;
    }
    md_adapter_buffer_release(); return result;
}
