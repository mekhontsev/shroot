#define _GNU_SOURCE
#include "task_birth.h"
#include "clone_call.h"
#include "task_registers.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <sys/ptrace.h>

int md_task_private_stop(long (*trace)(int,pid_t,void *,void *),pid_t pid,int signal) {
    if (signal==SIGTRAP) return MD_TASK_BIRTH_READY;
    if (!md_task_group_signal(signal)) return -EPROTO;
    /* EVENT_WAIT: only CONT or terminal delivery can advance this owner.
     * Death may overtake LISTEN; the exact exit still needs collecting. */
    if (trace(PTRACE_LISTEN,pid,NULL,NULL)<0 && errno!=ESRCH) return -errno;
    return MD_TASK_BIRTH_PENDING;
}

long md_task_birth_terminal(long (*trace)(int,pid_t,void *,void *),pid_t pid,
        long number,unsigned long argument) {
    struct user_pt_regs r;
    int error=md_task_registers_access(trace,pid,&r,0);
    if (error) return error;
    if (r.regs[8]!=(unsigned long)number || !r.regs[0] || r.regs[0]>INT_MAX) return 0;
    if (r.regs[0]==argument) {
        /* An unchanged entry argument is not a successful syscall result.
         * Admit it only if an actual traced newborn has the cloned registers. */
        struct user_pt_regs child;
        error=md_task_registers_access(trace,(pid_t)r.regs[0],&child,0);
        if (error) return error==-ESRCH ? 0 : error;
        if (child.regs[0] || child.pc!=r.pc) return 0;
        for (unsigned i=1;i<31;++i)
            if (i!=7 && child.regs[i]!=r.regs[i]) return 0;
    }
    return (long)r.regs[0];
}

long md_task_birth_read(long (*trace)(int,pid_t,void *,void *),pid_t pid,
        unsigned event,int *terminal) {
    *terminal=0;
    if (event!=PTRACE_EVENT_CLONE && event!=PTRACE_EVENT_FORK && event!=PTRACE_EVENT_VFORK)
        return -EINVAL;
    unsigned long child=0;
    if (trace(PTRACE_GETEVENTMSG,pid,NULL,&child)<0) return -errno;
    siginfo_t info={0};
    if (trace(PTRACE_GETSIGINFO,pid,NULL,&info)<0) return -errno;
    if (info.si_signo!=SIGTRAP) return -EPROTO;
    if (info.si_code==(int)(SIGTRAP|(event<<8)))
        return child>0 && child<=INT_MAX ? (long)child : -EPROTO;
    if (info.si_code!=(SIGTRAP|(PTRACE_EVENT_EXIT<<8))) return -EPROTO;
    /* The observed birth proves clone completed. Group death may wake that
     * stop, but cannot execute another userspace call before its EXIT stop. */
    struct user_pt_regs r;
    int error=md_task_registers_access(trace,pid,&r,0);
    if (error) return error;
    if (!md_clone_call(r.regs[8]) || !r.regs[0] || r.regs[0]>INT_MAX) return -EPROTO;
    *terminal=1;
    return (long)r.regs[0];
}
