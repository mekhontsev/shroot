#define _GNU_SOURCE
#include "task_retained.h"
#include "fd_cleanup.h"
#include "fd_table_observation.h"
#include "task_birth.h"
#include "task_checkpoint.h"
#include "task_registers.h"
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Positive stages are outstanding syscall numbers. */
enum { BIRTH=-1, READY=-2, MARK_BOUND=-3, READ_BOUND=-4, PARENT_RELEASE=-5 };
struct md_retained_scan {
    struct md_fd_range_page page;
    unsigned index;
    unsigned slots;
    uintptr_t scratch;
    size_t bytes;
    int bound; /* After munmap: grow (0), scan (>0) or fail (<0). */
};
static void release_scan(struct md_task_retained *r) {
    free(r->scan); r->scan=NULL;
}
void md_task_retained_discard(struct md_task_retained *r) {
    md_task_call_discard(&r->parent);
    release_scan(r);
}
static int trace(struct md_task_retained *r,int request,pid_t pid,void *address,void *data) {
    return r->parent.trace(request,pid,address,data)<0 ? -errno : 0;
}
static int registers(struct md_task_retained *r,struct user_pt_regs *regs,int writing) {
    return md_task_registers_access(r->parent.trace,r->actor,regs,writing);
}
static int invoke(struct md_task_retained *r,int stage,struct user_pt_regs *regs) {
    r->stage=stage;
    regs->regs[8]=stage>0 ? stage : SYS_gettid;
    int error=registers(r,regs,1);
    return error ? error : trace(r,PTRACE_CONT,r->actor,NULL,NULL);
}
static int call(struct md_task_retained *r,int number,unsigned long first,unsigned long second) {
    struct user_pt_regs regs=md_task_registers_entry(r->abi.task_call,0,r->pstate);
    regs.regs[0]=first; regs.regs[1]=second;
    return invoke(r,number,&regs);
}

/* The actor has no stack or TLS. Its creator owns the mapping turn. Use
 * zero-filled scratch for a zero timeout followed by the private fd_set;
 * neither the application stack nor cross-task memory access is required. */
static size_t probe_size(unsigned slots) {
    return sizeof(struct timespec)+(md_fd_bound_word(slots)+1)*sizeof(unsigned long);
}
static int probe_map(struct md_task_retained *r) {
    struct md_retained_scan *s=r->scan;
    size_t page=(size_t)getpagesize();
    s->bytes=(probe_size(s->slots)+page-1)/page*page;
    struct user_pt_regs regs=md_task_registers_entry(r->abi.task_call,0,r->pstate);
    regs.regs[1]=s->bytes; regs.regs[2]=PROT_READ|PROT_WRITE;
    regs.regs[3]=MAP_PRIVATE|MAP_ANONYMOUS; regs.regs[4]=(unsigned long)-1;
    return invoke(r,SYS_mmap,&regs);
}
static int probe_release(struct md_task_retained *r,int bound) {
    r->scan->bound=bound;
    return call(r,SYS_munmap,r->scan->scratch,r->scan->bytes);
}
/* The clone can die while the borrowed creator still owns the same mm turn.
 * Only transfer an established mapping, never retry an outstanding munmap. */
static void actor_lost(struct md_task_retained *r,unsigned event) {
    struct md_retained_scan *s=r->scan;
    r->error=-ESRCH;
    if (!s || !s->bytes || r->parent_terminal) return;
    if (r->stage==SYS_munmap) {
        if (s->bound<0) r->error=s->bound;
        return;
    }
    if (r->stage==SYS_mmap) {
        /* An exit stop can displace the completion checkpoint. Before the
         * return gate, x0 is only the address hint, not an owned mapping. */
        struct user_pt_regs regs;
        if (event!=PTRACE_EVENT_EXIT || registers(r,&regs,0)
                || !md_task_registers_call_result(&regs,r->abi.task_return,r->abi.task_completed,SYS_mmap)
                || (long)regs.regs[0]<=0 || regs.regs[0]%(unsigned)getpagesize()) return;
        s->scratch=regs.regs[0];
    }
    r->stage=PARENT_RELEASE;
}
static int parent_release(struct md_task_retained *r) {
    struct md_task_call_arguments args={.number=SYS_munmap,
        .value={r->scan->scratch,r->scan->bytes}};
    release_scan(r);
    r->parent_ready=0;
    return md_task_call_again(&r->parent,&args);
}
static int probe_word(struct md_task_retained *r,int stage) {
    struct md_retained_scan *s=r->scan;
    struct user_pt_regs regs=md_task_registers_entry(r->abi.compare_exchange,0,r->pstate);
    /* AArch64 little-endian: exchange only the low half of the last word.
     * The marker returns its previous value even on comparison failure. */
    regs.regs[0]=s->scratch+probe_size(s->slots)-sizeof(unsigned long);
    if (stage==MARK_BOUND) regs.regs[2]=MD_FD_BOUND_BIT;
    else regs.regs[1]=MD_FD_BOUND_BIT;
    return invoke(r,stage,&regs);
}
static int probe_fault(struct md_task_retained *r) {
    siginfo_t info;
    int error=trace(r,PTRACE_GETSIGINFO,r->actor,NULL,&info);
    if (error) return error;
    if (info.si_code<=0) return -EAGAIN;
    struct user_pt_regs regs;
    error=registers(r,&regs,0);
    if (error) return error;
    if (regs.pc<r->abi.compare_exchange || regs.pc>=r->abi.exchanged) return -EAGAIN;
    /* Resuming a faulting exclusive load/store would just repeat the fault. */
    return probe_release(r,-EFAULT);
}
/* The clone has a private table. Enumerate that copy, not the creator's
 * changing table or its possibly lowered NOFILE limit. */
static int clear_next(struct md_task_retained *r) {
    struct md_retained_scan *s=r->scan;
    if (!s->page.slots && s->index==s->page.count && (!s->index || s->page.next)) {
        int error=md_fd_private_cleanup_page(r->actor,0,&s->page);
        s->index=0;
        if (md_fd_cleanup_needs_bound(error) && r->abi.compare_exchange && r->abi.exchanged) {
            s->slots=MD_FD_BOUND_FIRST;
            return probe_map(r);
        }
        if (error) return error;
    }
    if (s->page.slots) {
        if (s->index<s->page.slots) return call(r,SYS_fcntl,s->index++,F_GETFD);
    } else if (s->index<s->page.count) {
        return call(r,SYS_close,s->page.numbers[s->index++],0);
    }
    release_scan(r);
    return call(r,SYS_setsid,0,0);
}
static int actor_event(struct md_task_retained *r,unsigned event) {
    if (r->stage==BIRTH) return call(r,SYS_close_range,0,UINT_MAX);
    struct user_pt_regs regs;
    int error=registers(r,&regs,0);
    if (error) return error;
    struct md_retained_scan *s=r->scan;
    if (r->stage==MARK_BOUND || r->stage==READ_BOUND) {
        if (event!=MD_TASK_CHECKPOINT_EVENT || regs.pc!=r->abi.exchanged+4) return -EPROTO;
        if (r->stage==MARK_BOUND) {
            if (regs.regs[0] && regs.regs[0]!=MD_FD_BOUND_BIT) return probe_release(r,-EIO);
            if (r->parent_terminal) return probe_release(r,0);
            regs=md_task_registers_entry(r->abi.task_call,0,r->pstate);
            regs.regs[0]=s->slots+1;
            regs.regs[3]=s->scratch+sizeof(struct timespec);
            regs.regs[4]=s->scratch;
            return invoke(r,SYS_pselect6,&regs);
        }
        int bound=md_fd_bound_result(&s->slots,regs.regs[0]);
        if (bound || r->parent_terminal || probe_size(s->slots)>s->bytes) return probe_release(r,bound);
        return probe_word(r,MARK_BOUND);
    }
    if (event==PTRACE_EVENT_SECCOMP) {
        if (regs.pc!=r->abi.task_return || regs.regs[8]!=(unsigned long)r->stage) return -EPROTO;
        return trace(r,PTRACE_CONT,r->actor,NULL,NULL);
    }
    if (regs.pc!=r->abi.task_completed+4) return -EPROTO;
    long value=(long)regs.regs[0];
    if (r->stage==SYS_close_range && value==-ENOSYS) {
        r->scan=calloc(1,sizeof(*r->scan));
        return r->scan ? clear_next(r) : -ENOMEM;
    }
    if (r->stage==SYS_fcntl && value==-EBADF) return clear_next(r);
    if (r->stage==SYS_pselect6) {
        if (value && value!=-EINTR) return probe_release(r,value>=-4095 && value<0 ? (int)value : -EIO);
        if (r->parent_terminal) return probe_release(r,0);
        return probe_word(r,value==-EINTR ? MARK_BOUND : READ_BOUND);
    }
    if (r->stage==SYS_munmap && s->bound<0) return s->bound;
    if (value<0) return value>=-4095 ? (int)value : -EPROTO;
    switch (r->stage) {
        case SYS_mmap:
            s->scratch=(uintptr_t)value;
            if (!value) return probe_release(r,-EFAULT);
            if (r->parent_terminal) return probe_release(r,0);
            return probe_word(r,MARK_BOUND);
        case SYS_munmap:
            if (value) return -EPROTO;
            s->scratch=0; s->bytes=0;
            if (r->parent_terminal) return -ESRCH;
            if (!s->bound) return probe_map(r);
            s->page.slots=(unsigned)s->bound;
            return clear_next(r);
        case SYS_close_range: return value ? -EPROTO : call(r,SYS_setsid,0,0);
        case SYS_fcntl: return call(r,SYS_close,r->scan->index-1,0);
        case SYS_close: return value ? -EPROTO : clear_next(r);
        case SYS_setsid:
            if (value!=r->actor) return -EPROTO;
            r->stage=READY;
            return 0;
        default: return -EPROTO;
    }
}
int md_task_retained_begin(struct md_task_retained *r,long (*tracer)(int,pid_t,void *,void *),
        pid_t owner,enum md_task_call_boundary boundary,const struct user_pt_regs *regs,
        const struct md_interception_abi *abi) {
    if (!r || !tracer || owner<=0 || !regs || !abi || !abi->task_call
            || !abi->task_return || !abi->task_completed) return -EINVAL;
    if (r->stage) return -EBUSY;
    *r=(struct md_task_retained){.abi=*abi,.pstate=regs->pstate,.stage=BIRTH};
    struct md_task_call_arguments args={.number=SYS_clone,.value={CLONE_VM,0,0,0,0}};
    return md_task_call_begin(&r->parent,tracer,owner,boundary,regs,abi->task_call,abi->task_return,&args);
}
int md_task_retained_event(struct md_task_retained *r,pid_t pid,int status) {
    if (!r || !r->stage || (pid!=r->actor && pid!=r->parent.actor)) return -EINVAL;
    unsigned event=(unsigned)status>>16;
    if (pid==r->parent.actor && (WIFEXITED(status) || WIFSIGNALED(status)
            || (WIFSTOPPED(status) && (event==PTRACE_EVENT_EXEC || event==PTRACE_EVENT_EXIT)))) {
        r->parent_terminal=1;
        /* EVENT_WAIT: let the surviving actor finish only the outstanding
         * probe and release. Replay this creator event after dropping scan. */
        if (!r->error && r->scan && r->scan->bytes) return 0;
        if (WIFSTOPPED(status) && event==PTRACE_EVENT_EXIT && !r->actor) {
            long child=md_task_birth_terminal(r->parent.trace,pid,SYS_clone,CLONE_VM);
            if (child<0) return (int)child;
            r->actor=(pid_t)child;
        }
        return -EAGAIN;
    }
    if (pid==r->parent.actor) {
        if (!WIFSTOPPED(status) || r->parent_ready) return -EAGAIN;
        if (event==PTRACE_EVENT_CLONE) {
            if (r->actor) return -EPROTO;
            int terminal=0;
            long child=md_task_birth_read(r->parent.trace,pid,event,&terminal);
            if (child<0) return (int)child;
            r->actor=(pid_t)child;
            r->parent_terminal|=terminal;
            if (r->parent_terminal) return -EAGAIN;
            return md_task_call_resume(&r->parent,0);
        }
        if (r->parent_terminal || (!event && WSTOPSIG(status)!=(SIGTRAP|0x80))) return -EAGAIN;
        int ready=md_task_call_event(&r->parent,status);
        if (ready!=1) return ready;
        r->parent_ready=1;
        if (r->parent.arguments.number==SYS_munmap) {
            long value=r->parent.result;
            if (value) r->error=value>=-4095 && value<0 ? (int)value : -EPROTO;
            return 1;
        }
        if (r->parent.result<0) r->error=(int)r->parent.result;
        else if (!r->actor || r->parent.result!=r->actor) r->error=-EPROTO;
    } else if (!r->error) {
        if (!WIFSTOPPED(status) || event==PTRACE_EVENT_EXEC || event==PTRACE_EVENT_EXIT)
            actor_lost(r,event);
        else if (!event && (WSTOPSIG(status)==SIGBUS || WSTOPSIG(status)==SIGSEGV)
                && (r->stage==MARK_BOUND || r->stage==READ_BOUND)) {
            int error=probe_fault(r);
            if (error==-EAGAIN) return error;
            r->error=error;
        } else {
            if (r->stage==BIRTH) {
                if (event!=PTRACE_EVENT_STOP) return -EAGAIN;
                int ready=md_task_private_stop(r->parent.trace,pid,WSTOPSIG(status));
                if (ready!=MD_TASK_BIRTH_READY) return ready;
            } else if (event!=PTRACE_EVENT_SECCOMP && event!=MD_TASK_CHECKPOINT_EVENT) return -EAGAIN;
            r->error=actor_event(r,event);
        }
        if (r->error && r->stage!=PARENT_RELEASE) release_scan(r);
    }
    if (r->parent_ready && r->stage==PARENT_RELEASE && r->parent.result==r->actor)
        return parent_release(r);
    return r->parent_ready && !r->parent_terminal && (r->error || r->stage==READY);
}
