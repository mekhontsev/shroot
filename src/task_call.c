#define _GNU_SOURCE
#include "task_call.h"
#include "task_stop.h"
#include "task_registers.h"
#include "syscall_result.h"
#include "interception.h"
#include "signal_protocol.h"
#include "task_pending.h"
#include <asm/hwcap.h>
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ptrace.h>
#include <linux/audit.h>
#include <linux/ptrace.h>
#include <linux/seccomp.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#ifndef PTRACE_SYSEMU
#define PTRACE_SYSEMU 31
#endif
#ifndef HWCAP2_SME
#define HWCAP2_SME (1UL<<23)
#endif
enum { CALL_ENTRY=1, CALLING, USER_RESTORING, REENTERING, RESTORING,
    EXIT_REENTERING, EXIT_SKIPPING, COMPLETE, RECOVERING, TERMINATING, EMULATED_EXIT, COLLECTED };
_Static_assert((int)MD_TASK_CALL_USER==PTRACE_SYSCALL_INFO_NONE
    && (int)MD_TASK_CALL_ENTRY==PTRACE_SYSCALL_INFO_ENTRY
    && (int)MD_TASK_CALL_EXIT==PTRACE_SYSCALL_INFO_EXIT
    && (int)MD_TASK_CALL_SECCOMP==PTRACE_SYSCALL_INFO_SECCOMP,"ptrace boundary values");
static int trace(struct md_task_call *f,int request,void *address,void *data) {
    return f->trace(request,f->actor,address,data)<0 ? -errno : 0;
}
struct md_task_vectors {
    uintptr_t note;
    size_t size;
    unsigned char data[];
};
void md_task_call_discard(struct md_task_call *f) {
    if (!f->vectors) return;
    free(f->vectors);
    f->vectors=NULL;
}
/* A syscall preserves FPSIMD but clears scalable lanes, predicates, FFR
 * and streaming mode. Only a loan between user instructions can interrupt
 * a live vector computation. Keep one snapshot across collected effects. */
static int save_vectors(struct md_task_call *f,uintptr_t note) {
    union {
        struct user_sve_header header;
        unsigned char bytes[SVE_PT_SIZE(2,SVE_PT_REGS_SVE)];
    } buf;
    struct iovec io={&buf,sizeof(buf)};
    int error=trace(f,PTRACE_GETREGSET,(void *)note,&io);
    if (error) return error;
    if (io.iov_len<sizeof(buf.header) || io.iov_len>sizeof(buf)) return -EPROTO;
    if ((buf.header.flags&SVE_PT_REGS_MASK)!=SVE_PT_REGS_SVE) return 0;
    size_t size=buf.header.size;
    if (size<sizeof(buf.header) || size>buf.header.max_size) return -EPROTO;
    struct md_task_vectors *v=malloc(sizeof(*v)+size);
    if (!v) return -ENOMEM;
    v->note=note; v->size=size;
    if (size<=io.iov_len) memcpy(v->data,buf.bytes,size);
    else {
        io=(struct iovec){v->data,size};
        error=trace(f,PTRACE_GETREGSET,(void *)note,&io);
        if (error || io.iov_len!=size) { free(v); return error ? error : -EPROTO; }
    }
    f->vectors=v;
    return 0;
}
static int shield(struct md_task_call *f) {
    int error=0;
    if (f->boundary==MD_TASK_CALL_USER) {
        if (getauxval(AT_HWCAP2)&HWCAP2_SME) error=save_vectors(f,NT_ARM_SSVE);
        if (!error && !f->vectors && (getauxval(AT_HWCAP)&HWCAP_SVE))
            error=save_vectors(f,NT_ARM_SVE);
        if (error) return error;
    }
    uint64_t blocked=md_signal_blockable_mask();
    error=trace(f,PTRACE_SETSIGMASK,(void *)sizeof(blocked),&blocked);
    if (error) md_task_call_discard(f);
    return error;
}
static int regs(struct md_task_call *f,int request,struct user_pt_regs *r) {
    return md_task_registers_access(f->trace,f->actor,r,request==PTRACE_SETREGSET);
}
static int info(struct md_task_call *f,struct ptrace_syscall_info *out) {
    memset(out,0,sizeof(*out));
    return trace(f,PTRACE_GET_SYSCALL_INFO,(void *)sizeof(*out),out);
}
static int number(struct md_task_call *f,int value) {
    struct iovec span={&value,sizeof(value)};
    return trace(f,PTRACE_SETREGSET,(void *)NT_ARM_SYSTEM_CALL,&span);
}
int md_task_call_cancel_entry(long (*operation)(int,pid_t,void *,void *),pid_t actor,uintptr_t returned) {
    if (!operation || actor<=0 || !returned) return -EINVAL;
    struct md_task_call f={.trace=operation,.actor=actor};
    struct user_pt_regs current;
    int error=regs(&f,PTRACE_GETREGSET,&current);
    if (!error) {
        current.pc=returned; current.regs[8]=SYS_gettid;
        error=regs(&f,PTRACE_SETREGSET,&current);
    }
    return error ? error : number(&f,SYS_gettid);
}
static int calling(struct md_task_call *f) {
    int error=0;
    if (f->interrupt_requested) {
        error=md_task_call_cancel_entry(f->trace,f->actor,f->returned);
        if (!error) f->active_number=SYS_gettid;
        if (!error) f->interrupted_entry=1;
    } else if (f->arguments.flags&MD_TASK_CALL_INTERRUPTIBLE)
        error=trace(f,PTRACE_SETSIGMASK,(void *)sizeof(f->mask),&f->mask);
    if (!error) {
        error=trace(f,PTRACE_SYSCALL,NULL,NULL);
        if (!error) {
            f->stage=CALLING;
            /* A replacement at SECCOMP has already crossed the filter stop.
             * Otherwise a traced operation is still withdrawable at entry. */
            if (!f->interrupted_entry && (!(f->arguments.flags&MD_TASK_CALL_TRACED)
                    || (f->replaced_entry && f->boundary==MD_TASK_CALL_SECCOMP)))
                f->effect=MD_EFFECT_UNCERTAIN;
        }
    }
    return error;
}
static int invoke(struct md_task_call *f) {
    f->replaced_entry=0;
    f->seccomp_first_argument=f->arguments.value[0];
    struct user_pt_regs call=f->saved;
    call.pc=f->call;
    call.regs[8]=f->arguments.number;
    f->active_number=f->arguments.number;
    memcpy(call.regs,f->arguments.value,sizeof(f->arguments.value));
    int error=regs(f,PTRACE_SETREGSET,&call);
    if (!error) { f->stage=CALL_ENTRY; error=trace(f,PTRACE_SYSCALL,NULL,NULL); }
    return error;
}
static int replace_entry(struct md_task_call *f) {
    f->replaced_entry=1;
    f->seccomp_first_argument=f->original_first_argument;
    struct user_pt_regs call=f->saved;
    call.pc=f->returned;
    call.regs[8]=f->arguments.number;
    f->active_number=f->arguments.number;
    memcpy(call.regs,f->arguments.value,sizeof(f->arguments.value));
    int error=regs(f,PTRACE_SETREGSET,&call);
    if (!error && (f->cancelled_entry || f->arguments.number!=f->entry_number))
        error=number(f,(int)f->arguments.number);
    if (!error && f->arguments.value[0]!=f->original_first_argument) {
        /* ARM64 kernels differ on whether SETREGSET synchronizes orig_x0.
         * Authenticate the notification against exactly what the kernel saw. */
        struct ptrace_syscall_info observed;
        error=info(f,&observed);
        if (!error && (observed.op!=PTRACE_SYSCALL_INFO_ENTRY && observed.op!=PTRACE_SYSCALL_INFO_SECCOMP))
            error=-EPROTO;
        if (!error && (observed.entry.nr!=(uint64_t)f->arguments.number
                || observed.instruction_pointer!=f->returned
                || (observed.entry.args[0]!=f->original_first_argument
                    && observed.entry.args[0]!=f->arguments.value[0]))) error=-EPROTO;
        if (!error) f->seccomp_first_argument=observed.entry.args[0];
    }
    if (!error) error=calling(f);
    return error;
}
int md_task_call_begin(struct md_task_call *f,long (*operation)(int,pid_t,void *,void *),
        pid_t actor,enum md_task_call_boundary boundary,const struct user_pt_regs *resume,
        uintptr_t call,uintptr_t returned,const struct md_task_call_arguments *arguments) {
    if (!f || !operation || actor<=0 || !resume || !arguments || !call
            || arguments->flags&~(MD_TASK_CALL_INTERRUPTIBLE|MD_TASK_CALL_TRACED)
            || returned!=call+4 || boundary<MD_TASK_CALL_USER || boundary>MD_TASK_CALL_EMULATED_ENTRY) return -EINVAL;
    if (f->stage) return -EBUSY;
    *f=(struct md_task_call){.trace=operation,.actor=actor,.boundary=boundary,
        .saved=*resume,.entry=*resume,.entry_number=(int)resume->regs[8],
        .call=call,.returned=returned,.arguments=*arguments};
    struct ptrace_syscall_info observed;
    int error=info(f,&observed);
    if (!error && observed.op==PTRACE_SYSCALL_INFO_NONE) {
        /* A terminal stop can replace a collected interrupt. NONE identifies
         * both; never inject into (or resume) an unconsumed exit/exec event. */
        int displaced=md_task_stop_displaced(operation,actor);
        if (displaced) error=displaced>0 ? -ESRCH : displaced;
    }
    if (!error && (observed.op==PTRACE_SYSCALL_INFO_ENTRY || observed.op==PTRACE_SYSCALL_INFO_SECCOMP))
        f->original_first_argument=observed.entry.args[0];
    unsigned expected=boundary==MD_TASK_CALL_EMULATED_ENTRY ? PTRACE_SYSCALL_INFO_ENTRY : (unsigned)boundary;
    if (!error && expected!=observed.op) error=-EINVAL;
    if (!error && (boundary==MD_TASK_CALL_ENTRY || boundary==MD_TASK_CALL_SECCOMP || boundary==MD_TASK_CALL_EMULATED_ENTRY)
            && (resume->pc<4 || observed.instruction_pointer!=resume->pc)) error=-EINVAL;
    if (!error && (boundary==MD_TASK_CALL_ENTRY || boundary==MD_TASK_CALL_SECCOMP)) {
        /* The latched operation is independent of the debugger-visible x8. */
        int active;
        struct iovec span={&active,sizeof(active)};
        error=trace(f,PTRACE_GETREGSET,(void *)NT_ARM_SYSTEM_CALL,&span);
        if (!error && span.iov_len!=sizeof(active)) error=-EPROTO;
        if (!error) {
            f->cancelled_entry=active==-1;
            if (!f->cancelled_entry) f->entry_number=active;
        }
    }
    int restarting=0;
    if (!error && boundary==MD_TASK_CALL_EXIT) {
        long value=(long)resume->regs[0];
        restarting=md_syscall_restarting(value);
        if (resume->pc<4) error=-EINVAL;
    }
    if (!error) error=trace(f,PTRACE_GETSIGMASK,(void *)sizeof(f->mask),&f->mask);
    if (error) { *f=(struct md_task_call){0}; return error; }
    error=shield(f);
    if (error) { *f=(struct md_task_call){0}; return error; }
    f->stage=CALL_ENTRY;
    if (restarting) {
        /* EVENT_WAIT: stop at the kernel's restarted entry before it executes.
         * orig_x0 is not exposed by GETREGSET; the entry is authoritative.
         * Redirect the restart to a stable SVC without fetching source code. */
        struct user_pt_regs restart=f->saved; restart.pc=f->returned;
        error=regs(f,PTRACE_SETREGSET,&restart); if (error) return error;
        f->restarting=1; f->stage=RECOVERING;
        return trace(f,PTRACE_SYSCALL,NULL,NULL);
    }
    if (boundary==MD_TASK_CALL_ENTRY || boundary==MD_TASK_CALL_SECCOMP) {
        return replace_entry(f);
    }
    if (boundary==MD_TASK_CALL_EMULATED_ENTRY) {
        f->stage=EMULATED_EXIT;
        return trace(f,PTRACE_SYSCALL,NULL,NULL);
    }
    return invoke(f);
}
static int finish(struct md_task_call *f,int restore) {
    int error=restore ? regs(f,PTRACE_SETREGSET,&f->saved) : 0;
    if (!error && f->cancelled_entry) error=number(f,-1);
    if (!error && f->vectors) {
        struct md_task_vectors *v=f->vectors;
        struct iovec io={v->data,v->size};
        error=trace(f,PTRACE_SETREGSET,(void *)v->note,&io);
        if (!error && io.iov_len!=v->size) error=-EPROTO;
        if (!error) md_task_call_discard(f);
    }
    if (!error) error=trace(f,PTRACE_SETSIGMASK,(void *)sizeof(f->mask),&f->mask);
    if (!error && f->restarting) {
        /* The first restart consumed the interrupt's pending kernel work.
         * Rearm it so the restored ERESTART result runs through do_signal even
         * without a real pending signal, instead of escaping to libc. The
         * ordinary dispatcher owns the resulting synthetic stop. */
        error=trace(f,PTRACE_INTERRUPT,NULL,NULL);
        if (!error) f->restart_pending=1;
    }
    if (!error) f->stage=COMPLETE;
    return error ? error : 1;
}
int md_task_call_retire_entry(struct md_task_call *f) {
    if (!f || !f->stage) return -EINVAL;
    if (f->retire_entry || f->boundary==MD_TASK_CALL_USER || f->boundary==MD_TASK_CALL_EXIT
            || f->boundary==MD_TASK_CALL_EMULATED_ENTRY) return 0;
    if (f->stage!=CALLING && f->stage!=CALL_ENTRY && f->stage!=RECOVERING) return -EINVAL;
    if (f->boundary==MD_TASK_CALL_SECCOMP || f->boundary==MD_TASK_CALL_ENTRY)
        f->retire_entry=1;
    return 0;
}
int md_task_call_preserve_admission(struct md_task_call *f,const struct seccomp_data *original) {
    if (!f || !f->stage || !original) return -EINVAL;
    if (original->arch!=AUDIT_ARCH_AARCH64 || original->instruction_pointer!=f->saved.pc
            || memcmp(original->args+1,f->saved.regs+1,5*sizeof(original->args[0]))
            || ((f->boundary==MD_TASK_CALL_ENTRY || f->boundary==MD_TASK_CALL_SECCOMP)
                && (f->cancelled_entry || original->nr!=f->entry_number))) return -EPROTO;
    if (f->admitted_entry) return 0;
    if (f->retire_entry || f->stage!=CALLING || f->boundary==MD_TASK_CALL_EMULATED_ENTRY) return -EINVAL;
    /* A cancelled native notification has already admitted this call too.
     * Restore its dispatch boundary, not another application-site admission. */
    f->boundary=MD_TASK_CALL_SECCOMP;
    f->entry_number=original->nr;
    f->admitted_entry=1; return 0;
}
int md_task_call_again(struct md_task_call *f,const struct md_task_call_arguments *arguments) {
    if (!f || (f->stage!=COMPLETE && f->stage!=COLLECTED) || !arguments
            || arguments->flags&~(MD_TASK_CALL_INTERRUPTIBLE|MD_TASK_CALL_TRACED)) return -EINVAL;
    int collected=f->stage==COLLECTED;
    if (!collected) {
        int error=shield(f);
        if (error) return error;
    }
    f->arguments=*arguments; f->stage=CALL_ENTRY; f->effect=MD_EFFECT_UNSTARTED;
    f->interrupt_requested=0; f->interrupted_entry=0; f->service_interrupt=0;
    if (collected) return invoke(f);
    if (f->boundary==MD_TASK_CALL_ENTRY || f->boundary==MD_TASK_CALL_SECCOMP) {
        return replace_entry(f);
    }
    if (f->boundary==MD_TASK_CALL_EMULATED_ENTRY) {
        f->stage=EMULATED_EXIT;
        return trace(f,PTRACE_SYSCALL,NULL,NULL);
    }
    return invoke(f);
}
int md_task_call_resume(struct md_task_call *f,int signal) {
    if (!f || !f->stage || f->stage==COMPLETE || f->stage==COLLECTED) return -EINVAL;
    return trace(f,f->stage==USER_RESTORING || f->stage==RESTORING || f->stage==TERMINATING ? PTRACE_CONT
        : f->stage==EXIT_REENTERING || (f->stage==REENTERING && f->boundary==MD_TASK_CALL_EMULATED_ENTRY)
            ? PTRACE_SYSEMU : PTRACE_SYSCALL,
        NULL,(void *)(intptr_t)signal);
}
int md_task_call_expects_interrupt(const struct md_task_call *f) {
    return f && f->stage && f->stage!=COMPLETE
        && (f->restart_pending || f->interrupt_pending || f->stage==USER_RESTORING);
}
int md_task_call_interrupt(struct md_task_call *f) {
    if (!f || !f->stage || f->stage==COMPLETE
            || !(f->arguments.flags&MD_TASK_CALL_INTERRUPTIBLE)) return -EINVAL;
    f->interrupt_requested=1;
    if (f->interrupt_pending) return 0;
    int error=trace(f,PTRACE_INTERRUPT,NULL,NULL);
    if (!error) f->interrupt_pending=1;
    return error;
}
int md_task_call_notification(const struct md_task_call *f,const struct seccomp_notif *q) {
    return f && q && f->stage==CALLING && q->pid==(unsigned)f->actor && q->data.arch==AUDIT_ARCH_AARCH64
        && q->data.nr==f->active_number && q->data.instruction_pointer==f->returned
        && q->data.args[0]==f->seccomp_first_argument
        && !memcmp(q->data.args+1,f->arguments.value+1,5*sizeof(q->data.args[0]));
}
static int forced_seccomp(void *context,const siginfo_t *info) {
    (void)context;
    return info->si_signo==SIGSYS && info->si_code==SYS_SECCOMP;
}
static int finish_exit(struct md_task_call *f) {
    if (f->retire_entry) { f->boundary=MD_TASK_CALL_EXIT; f->retire_entry=0; }
    return finish(f,1);
}
static int restore_boundary(struct md_task_call *f) {
    /* A consumed entry already has its exit when the replacement preserved
     * both hidden ARM64 fields. x8 alone does not identify the syscall, and
     * SETREGSET need not synchronize orig_x0. Restore all visible state. */
    if (f->retire_entry && f->replaced_entry && !f->cancelled_entry
            && !(f->arguments.flags&MD_TASK_CALL_INTERRUPTIBLE)
            && f->effect==MD_EFFECT_RETURNED && f->active_number==f->entry_number
            && f->original_first_argument==f->entry.regs[0]
            && f->arguments.value[0]==f->original_first_argument)
        return finish_exit(f);
    if (f->boundary==MD_TASK_CALL_USER) {
        /* EVENT_WAIT: leave the syscall boundary before restoring user registers.
         * ARM64 restores its hidden x7 after a syscall stop; the synthetic
         * interrupt returns control before any instruction after SVC executes. */
        int error=trace(f,PTRACE_INTERRUPT,NULL,NULL); if (error) return error;
        f->stage=USER_RESTORING;
        return trace(f,PTRACE_CONT,NULL,NULL);
    }
    struct user_pt_regs replay=f->entry; replay.pc=f->call;
    replay.regs[8]=(unsigned long)f->entry_number;
    int error=regs(f,PTRACE_SETREGSET,&replay); if (error) return error;
    f->stage=f->boundary==MD_TASK_CALL_EXIT || f->retire_entry ? EXIT_REENTERING : REENTERING;
    return trace(f,f->boundary==MD_TASK_CALL_EXIT || f->retire_entry || f->boundary==MD_TASK_CALL_EMULATED_ENTRY
        ? PTRACE_SYSEMU : PTRACE_SYSCALL,NULL,NULL);
}
int md_task_call_finish(struct md_task_call *f) {
    if (!f || (f->stage!=COMPLETE && f->stage!=COLLECTED)) return -EINVAL;
    return f->stage==COMPLETE ? 1 : restore_boundary(f);
}
static int task_call_gate(const struct md_task_call *f,const struct user_pt_regs *r) {
    return r->pc==f->returned && r->regs[8]==(unsigned long)f->active_number
        && (f->active_number==SYS_restart_syscall
            || !memcmp(r->regs,f->arguments.value,sizeof(f->arguments.value)));
}
int md_task_call_exit_input(const struct md_task_call *f,int status) {
    if (!WIFSTOPPED(status) || (unsigned)status>>16!=PTRACE_EVENT_EXIT
            || f->stage!=CALLING || f->effect!=MD_EFFECT_UNCERTAIN
            || f->active_number!=f->arguments.number || f->active_number==SYS_restart_syscall) return 0;
    struct user_pt_regs r;
    return !md_task_registers_access(f->trace,f->actor,&r,0) && task_call_gate(f,&r);
}
static int task_call_event(struct md_task_call *f,int status,int collect) {
    if (!f || !f->stage || f->stage==COMPLETE || f->stage==COLLECTED) return -EINVAL;
    if (WIFEXITED(status) || WIFSIGNALED(status)) return -ESRCH;
    if (!WIFSTOPPED(status)) return -EPROTO;
    unsigned event=(unsigned)status>>16;
    int signal=WSTOPSIG(status);
    if (f->stage==TERMINATING) return trace(f,PTRACE_CONT,NULL,NULL);
    if (f->restart_pending && event==PTRACE_EVENT_STOP && signal==SIGTRAP) {
        f->restart_pending=0;
        return md_task_call_resume(f,0);
    }
    if (f->interrupt_pending && event==PTRACE_EVENT_STOP && signal==SIGTRAP) {
        f->interrupt_pending=0;
        if (f->stage!=USER_RESTORING) return md_task_call_resume(f,0);
    }
    struct user_pt_regs current;
    int error;
    if (f->stage==EMULATED_EXIT) {
        struct ptrace_syscall_info observed;
        if (event || signal!=(SIGTRAP|0x80)) return -EPROTO;
        error=info(f,&observed); if (error) return error;
        if (observed.op!=PTRACE_SYSCALL_INFO_EXIT) return -EPROTO;
        return invoke(f);
    }
    if (f->stage==USER_RESTORING) {
        error=regs(f,PTRACE_GETREGSET,&current); if (error) return error;
        if (event!=PTRACE_EVENT_STOP || signal!=SIGTRAP || current.pc!=f->returned) return -EPROTO;
        return finish(f,1);
    }
    if (f->stage==CALL_ENTRY) {
        struct ptrace_syscall_info observed;
        if (event || signal!=(SIGTRAP|0x80)) return -EPROTO;
        error=info(f,&observed); if (error) return error;
        f->seccomp_first_argument=observed.entry.args[0];
        if (observed.op!=PTRACE_SYSCALL_INFO_ENTRY || observed.instruction_pointer!=f->returned
                || observed.entry.nr!=(unsigned long)f->active_number
                || (f->active_number!=SYS_restart_syscall
                    && memcmp(observed.entry.args+1,f->arguments.value+1,5*sizeof(unsigned long)))) return -EPROTO;
        if (f->active_number!=SYS_restart_syscall && observed.entry.args[0]!=f->arguments.value[0]) {
            if (!f->replaced_entry) return -EPROTO;
            /* Replacing an already stopped entry cannot replace kernel-private
             * orig_x0. After a native restart restore only this borrowed value;
             * restart_block and all other argument validation remain native. */
            error=regs(f,PTRACE_GETREGSET,&current); if (error) return error;
            current.regs[0]=f->arguments.value[0];
            error=regs(f,PTRACE_SETREGSET,&current); if (error) return error;
        }
        return calling(f);
    }
    if (f->stage==RECOVERING || f->stage==REENTERING || f->stage==EXIT_REENTERING || f->stage==EXIT_SKIPPING) {
        if (event || signal!=(SIGTRAP|0x80)) return -EPROTO;
        struct ptrace_syscall_info observed;
        error=info(f,&observed); if (error) return error;
        if (f->stage==RECOVERING) {
            unsigned long nr=(long)f->saved.regs[0]==-516 ? SYS_restart_syscall : (unsigned long)(int)f->saved.regs[8];
            if (observed.op!=PTRACE_SYSCALL_INFO_ENTRY || observed.entry.nr!=nr
                    || observed.instruction_pointer!=f->returned) return -EPROTO;
            error=regs(f,PTRACE_GETREGSET,&current); if (error) return error;
            f->entry=current; f->entry.pc=f->saved.pc;
            f->entry_number=(int)observed.entry.nr;
            f->original_first_argument=observed.entry.args[0];
            return replace_entry(f);
        }
        if (f->stage==EXIT_SKIPPING) {
            if (observed.op!=PTRACE_SYSCALL_INFO_EXIT) return -EPROTO;
            error=number(f,f->restarting ? (int)f->saved.regs[8] : f->entry_number);
            return error ? error : finish_exit(f);
        }
        /* ARM64's syscall number is signed 32-bit even though x8 is a full
         * application register, including at an emulated signal checkpoint. */
        if (observed.op!=PTRACE_SYSCALL_INFO_ENTRY || observed.entry.nr!=(unsigned long)f->entry_number
                || observed.instruction_pointer!=f->returned
                || memcmp(observed.entry.args,f->entry.regs,sizeof(observed.entry.args))) return -EPROTO;
        /* A retry borrows this restored entry. Its latched argument can differ
         * from the first stop, particularly when the original call was cancelled. */
        f->original_first_argument=observed.entry.args[0];
        /* Replay through the stable gate, then restore the original PC before
         * seccomp evaluates the entry. The source instruction may have been
         * patched or unmapped while its syscall was stopped. */
        struct user_pt_regs entry=f->entry;
        if (f->admitted_entry && f->stage==REENTERING) {
            /* gettid at this gate belongs to the notification transport.
             * Reconstitute an admitted boundary with an inert TRACE carrier;
             * restore the real number only after that carrier stops. */
            entry.pc=f->returned; entry.regs[8]=SYS_getpid;
            error=number(f,SYS_getpid); if (error) return error;
        }
        error=regs(f,PTRACE_SETREGSET,&entry); if (error) return error;
        if (f->stage==EXIT_REENTERING) {
            /* SYSEMU captured this entry before seccomp. Its exit restores
             * orig_x0 without re-executing a completed application call or
             * requiring the filter to admit an artificial syscall number. */
            f->stage=EXIT_SKIPPING;
            return trace(f,PTRACE_SYSCALL,NULL,NULL);
        }
        if (f->boundary==MD_TASK_CALL_ENTRY || f->boundary==MD_TASK_CALL_EMULATED_ENTRY) return finish(f,0);
        f->stage=RESTORING;
        return trace(f,PTRACE_CONT,NULL,NULL);
    }
    if (event==PTRACE_EVENT_SECCOMP) {
        error=regs(f,PTRACE_GETREGSET,&current); if (error) return error;
        unsigned long cookie;
        error=trace(f,PTRACE_GETEVENTMSG,NULL,&cookie); if (error) return error;
        if (f->stage==RESTORING) {
            if (current.pc!=(f->admitted_entry ? f->returned : f->saved.pc)
                    || current.regs[8]!=(f->admitted_entry ? SYS_getpid : f->saved.regs[8])
                    || memcmp(current.regs,f->saved.regs,6*sizeof(current.regs[0]))) return -EPROTO;
            if (f->admitted_entry && cookie!=MD_INTERCEPT_TASK) return -EPROTO;
            if (f->admitted_entry) { error=number(f,f->entry_number); if (error) return error; }
            /* The task ran between replay and this stop. A context switch
             * can change PSTATE (notably SSBS) even without a user instruction. */
            f->cookie=cookie;
            return finish(f,f->admitted_entry || current.pstate!=f->saved.pstate);
        }
        if (f->stage!=CALLING || cookie!=MD_INTERCEPT_TASK || !task_call_gate(f,&current)) return -EPROTO;
        if (f->interrupt_requested) {
            error=number(f,-1); if (error) return error;
            f->interrupted_entry=1;
        }
        error=trace(f,PTRACE_SYSCALL,NULL,NULL);
        if (!error && !f->interrupted_entry) f->effect=MD_EFFECT_UNCERTAIN;
        return error;
    }
    if (f->stage!=CALLING || event || signal!=(SIGTRAP|0x80)) return -EPROTO;
    struct ptrace_syscall_info observed;
    error=info(f,&observed); if (error) return error;
    if (observed.op!=PTRACE_SYSCALL_INFO_EXIT || observed.instruction_pointer!=f->returned) return -EPROTO;
    uint64_t mask;
    error=trace(f,PTRACE_GETSIGMASK,(void *)sizeof(mask),&mask); if (error) return error;
    int interruptible=!!(f->arguments.flags&MD_TASK_CALL_INTERRUPTIBLE);
    int forced=0;
    if (interruptible && !(f->mask&(UINT64_C(1)<<(SIGSYS-1)))) {
        forced=md_task_pending_scan(f->trace,f->actor,forced_seccomp,NULL);
        if (forced<0) return forced;
    }
    if (!(mask&(UINT64_C(1)<<(SIGSYS-1)))
            && (!interruptible || forced || (f->mask&(UINT64_C(1)<<(SIGSYS-1))))) {
        /* KILL_THREAD can report EXIT before its forced SIGSYS. Restoring the
         * saved blocked mask here would suppress death and revive the actor.
         * Keep native termination in charge; no global TRACEEXIT is required. */
        f->stage=TERMINATING;
        return trace(f,PTRACE_CONT,NULL,NULL);
    }
    f->result=(long)observed.exit.rval;
    if (f->interrupted_entry) f->result=-EINTR;
    if (!md_syscall_restarting(f->result) && !f->interrupted_entry) f->effect=MD_EFFECT_RETURNED;
    if (interruptible) {
        uint64_t blocked=md_signal_blockable_mask();
        error=trace(f,PTRACE_SETSIGMASK,(void *)sizeof(blocked),&blocked);
        if (error) return error;
        mask=blocked;
    }
    int service_interrupt=f->service_interrupt && !f->interrupt_requested;
    f->service_interrupt=0;
    if ((!interruptible || service_interrupt) && md_syscall_restarting(f->result)) {
        /* EVENT_WAIT: let the kernel restore orig_x0/restart_block and stop at
         * the restarted entry. A group stop must not complete the injection
         * with an internal ERESTART result or repeat a completed side effect.
         * A service stop must not send an admitted operation back to its
         * listener either. calling() restores the real mask at re-entry. */
        if (f->result==-516) f->active_number=SYS_restart_syscall;
        f->stage=CALL_ENTRY;
        return trace(f,PTRACE_SYSCALL,NULL,NULL);
    }
    if (interruptible && md_syscall_restarting(f->result)) {
        /* The owner will restart the original call after restoration. Do not
         * let this borrowed exit rewind the stable gate or reinterpret an
         * original argument as its own ERESTART result during restoration. */
        error=number(f,-1); if (error) return error;
    }
    if (collect && f->effect==MD_EFFECT_RETURNED && !f->restarting && mask==md_signal_blockable_mask()) {
        f->stage=COLLECTED; return 1;
    }
    return restore_boundary(f);
}
static int checked_event(struct md_task_call *f,int status,int collect) {
    int result=task_call_event(f,status,collect);
    if (result==-EPROTO || result==-EIO) {
        int displaced=md_task_stop_displaced(f->trace,f->actor);
        if (displaced) return displaced>0 ? -ESRCH : displaced;
        if (result==-EIO) return result;
        struct user_pt_regs current={0};
        struct ptrace_syscall_info observed={0};
        unsigned long cookie=0;
        regs(f,PTRACE_GETREGSET,&current);
        info(f,&observed);
        if ((unsigned)status>>16==PTRACE_EVENT_SECCOMP)
            trace(f,PTRACE_GETEVENTMSG,NULL,&cookie);
        fprintf(stderr,"guest-runtime: task call protocol actor=%d stage=%d boundary=%d status=%x pc=%lx expected=%lx nr=%lu active=%ld x0=%lx expected0=%lx info=%u cookie=%lx\n",
            f->actor,f->stage,f->boundary,status,(unsigned long)current.pc,f->returned,
            (unsigned long)current.regs[8],f->active_number,(unsigned long)current.regs[0],f->arguments.value[0],observed.op,cookie);
    }
    return result;
}
int md_task_call_event(struct md_task_call *f,int status) { return checked_event(f,status,0); }
int md_task_call_collect(struct md_task_call *f,int status) { return checked_event(f,status,1); }
