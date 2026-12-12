#define _GNU_SOURCE
#include "signal_delivery.h"
#include "signal_protocol.h"
#include <errno.h>
#include <stdlib.h>
#include <stdint.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "task_pending.h"

struct md_signal_delivery_node {
    struct md_signal_delivery_node *next;
    siginfo_t info;
    struct md_signal_origin *origin;
};
static struct md_signal_delivery_node **realtime_first(struct md_signal_delivery *q,int signal) {
    struct md_signal_delivery_node **at=&q->realtime;
    while (*at && (*at)->info.si_signo!=signal) at=&(*at)->next;
    return at;
}
static int realtime_hold(struct md_signal_delivery *q,const siginfo_t *info,int front) {
    struct md_signal_delivery_node **at=realtime_first(q,info->si_signo);
    struct md_signal_delivery_node *node=malloc(sizeof(*node));
    if (!node) return -ENOMEM;
    if (!front) while (*at) at=&(*at)->next;
    *node=(struct md_signal_delivery_node){.next=*at,.info=*info}; *at=node;
    return 0;
}
static int realtime_publish(struct md_signal_delivery *q,pid_t tid,pid_t group) {
    /* A non-leader exec moves this queue to the surviving task owner. */
    if (!q->carrier_cookie) q->carrier_cookie=(uintptr_t)q;
    unsigned counts[NSIG]={0};
    for (struct md_signal_delivery_node *n=q->realtime;n;n=n->next) ++counts[n->info.si_signo];
    for (int n=MD_SIGRTMIN;n<NSIG;++n) while (q->carriers[n]<counts[n]) {
        siginfo_t info={.si_signo=n,.si_code=SI_QUEUE};
        info.si_pid=getpid(); info.si_uid=getuid(); info.si_value.sival_ptr=(void *)q->carrier_cookie;
        if (syscall(SYS_rt_tgsigqueueinfo,group,tid,n,&info)<0) return -errno;
        ++q->carriers[n];
    }
    return 0;
}
static int realtime_event(struct md_signal_delivery *q,pid_t tid,int signal,int *deliver) {
    siginfo_t info;
    if (ptrace(PTRACE_GETSIGINFO,tid,NULL,&info)<0) return -errno;
    int carrier=info.si_code==SI_QUEUE && info.si_pid==getpid()
        && (uintptr_t)info.si_value.sival_ptr==q->carrier_cookie && q->carriers[signal];
    struct md_signal_delivery_node **at=realtime_first(q,signal);
    if (carrier) --q->carriers[signal];
    if (*at) {
        if (!carrier) { int error=realtime_hold(q,&info,0); if (error) return error; }
        struct md_signal_delivery_node *node=*at;
        info=node->info; *at=node->next; free(node);
        if (ptrace(PTRACE_SETSIGINFO,tid,NULL,&info)<0) return -errno;
        *deliver=info.si_signo;
        return MD_SIGNAL_RESTORED;
    } else if (carrier) { *deliver=0; return MD_SIGNAL_CARRIER; }
    return MD_SIGNAL_NEW;
}
static int job_control(int signal) {
    return signal==SIGCONT || signal==SIGTSTP || signal==SIGTTIN || signal==SIGTTOU;
}
static int standard_hold(struct md_signal_delivery *q,const siginfo_t *info) {
    for (struct md_signal_delivery_node *n=q->first;n;n=n->next)
        if (n->info.si_signo==info->si_signo) return 0;
    struct md_signal_delivery_node *n=malloc(sizeof(*n));
    if (!n) return -ENOMEM;
    *n=(struct md_signal_delivery_node){.info=*info};
    if (md_signal_child_notice(info) && q->capture) {
        n->origin=calloc(1,sizeof(*n->origin));
        if (!n->origin) { free(n); return -ENOMEM; }
        q->capture(q->capture_context,info,n->origin);
    }
    if (q->last) q->last->next=n; else q->first=n;
    q->last=n;
    if (info->si_signo==SIGSTOP) q->stopping=1;
    return 0;
}
int md_signal_delivery_hold(struct md_signal_delivery *q,const siginfo_t *info) {
    if (info->si_signo<=0 || info->si_signo>=MD_SIGRTMIN
            || info->si_signo==SIGKILL || info->si_signo==SIGSTOP || job_control(info->si_signo)) return -EINVAL;
    if (md_signal_synchronous(info)) return -EINVAL;
    return standard_hold(q,info);
}
int md_signal_delivery_seccomp(struct md_signal_delivery *q,const siginfo_t *info) {
    if (info->si_signo!=SIGSYS || info->si_code!=SYS_SECCOMP) return -EINVAL;
    return standard_hold(q,info);
}
int md_signal_delivery_defer_stop(struct md_signal_delivery *q,const siginfo_t *info) {
    if (info->si_signo<=0 || info->si_signo>=NSIG || info->si_signo==SIGKILL
            || md_signal_synchronous(info)) return -EINVAL;
    return info->si_signo>=MD_SIGRTMIN ? realtime_hold(q,info,1) : standard_hold(q,info);
}
int md_signal_delivery_generated(struct md_signal_delivery *q,const siginfo_t *info) {
    if (info->si_signo<=0 || info->si_signo>=MD_SIGRTMIN || info->si_signo==SIGKILL
            || info->si_signo==SIGSTOP || job_control(info->si_signo)) return -EINVAL;
    return standard_hold(q,info);
}
int md_signal_delivery_retain(struct md_signal_delivery *q,pid_t tid,const siginfo_t *info) {
    if (info->si_signo>=MD_SIGRTMIN && info->si_signo<NSIG) return realtime_hold(q,info,1);
    if (!job_control(info->si_signo)) return md_signal_delivery_hold(q,info);
    uint64_t mask;
    if (ptrace(PTRACE_GETSIGMASK,tid,(void *)sizeof(mask),&mask)<0) return -errno;
    uint64_t signal=UINT64_C(1)<<(info->si_signo-1);
    if (!(mask&signal)) {
        mask|=signal;
        if (ptrace(PTRACE_SETSIGMASK,tid,(void *)sizeof(mask),&mask)<0) return -errno;
        q->kernel_mask|=signal;
    }
    /* Let ptrace requeue the blocked signal using this kernel's queue rules.
     * A later opposite signal cancels it there; never send a saved CONT. */
    return info->si_signo;
}
static int spare_carrier(const struct md_signal_delivery *q) {
    /* A job-control stop must neither generate another STOP/CONT nor
     * consume a pending application signal. Prefer default-ignored signals. */
    static const int inert[]={SIGURG,SIGWINCH,SIGCHLD};
    for (unsigned i=0;i<sizeof(inert)/sizeof(*inert);++i)
        if (!(q->occupied&(1U<<(inert[i]-1)))) return inert[i];
    /* A traced task stops before disposition. If all three are occupied,
     * only borrow an ordinary asynchronous number: job control would take
     * effect at generation, and fault and trap stops have their own owners. */
    unsigned available=(unsigned)md_signal_async_mask()&~q->occupied;
    for (int signal=1;signal<MD_SIGRTMIN;++signal)
        if ((available&(1U<<(signal-1))) && signal!=SIGTRAP && !job_control(signal)) return signal;
    return 0;
}
static int carrier_signal(const struct md_signal_delivery *q) {
    int signal=q->first->info.si_signo;
    if (signal!=SIGSTOP && !job_control(signal)) return signal;
    int spare=spare_carrier(q);
    return spare ? spare : SIGURG;
}
static int carrier_mask(struct md_signal_delivery *q,pid_t tid) {
    uint64_t mask=md_signal_blockable_mask() & ~(UINT64_C(1)<<(carrier_signal(q)-1));
    if (ptrace(PTRACE_SETSIGMASK,tid,(void *)sizeof(mask),&mask)<0) return -errno;
    return 0;
}
static int arm(struct md_signal_delivery *q,pid_t tid) {
    int error=carrier_mask(q,tid);
    return error ? error : syscall(SYS_tkill,tid,carrier_signal(q))<0 ? -errno : 0;
}
int md_signal_delivery_update_mask(struct md_signal_delivery *q,pid_t tid,uint64_t mask) {
    if (!q->active || !q->first) return -EINVAL;
    int error=carrier_mask(q,tid);
    if (!error) q->mask=mask;
    return error;
}
static long pending_trace(int request,pid_t pid,void *address,void *data) {
    return ptrace(request,pid,address,data);
}
static int inspect_pending(void *context,const siginfo_t *info) {
    struct md_signal_delivery *q=context;
    if (info->si_signo>0 && info->si_signo<MD_SIGRTMIN)
        q->occupied|=1U<<(info->si_signo-1);
    return md_signal_synchronous(info) && !(q->mask&(UINT64_C(1)<<(info->si_signo-1)));
}
int md_signal_delivery_before_handler(struct md_signal_delivery *q,pid_t pid,const siginfo_t *info) {
    if (!q->first || q->active || q->committing || !md_signal_synchronous(info)) return 0;
    /* EVENT_WAIT: native frame construction precedes the interrupt stop;
     * exit cancels the queue. No application instruction must run first. */
    if (ptrace(PTRACE_INTERRUPT,pid,NULL,NULL)<0) return -errno;
    q->committing=1;
    return 0;
}
void md_signal_delivery_checkpoint(struct md_signal_delivery *q,int status) {
    if (WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP)
        q->committing=0;
}
int md_signal_delivery_publish(struct md_signal_delivery *q,pid_t tid,pid_t group) {
    if (q->active || q->committing || !md_signal_delivery_pending(q)) return 0;
    if (q->realtime) { int error=realtime_publish(q,tid,group); if (error) return error; }
    if (!q->first && !q->kernel_mask) return 0;
    if (ptrace(PTRACE_GETSIGMASK,tid,(void *)sizeof(q->mask),&q->mask)<0) return -errno;
    q->mask&=~q->kernel_mask;
    if (!q->first) {
        if (ptrace(PTRACE_SETSIGMASK,tid,(void *)sizeof(q->mask),&q->mask)<0) return -errno;
        q->kernel_mask=0; return 0;
    }
    /* Seccomp TRAP has a syscall-exit stop before signal delivery. A carrier
     * must not mask that pending exception and run an async handler first:
     * SIGSYS would then lose its original syscall register context. */
    q->occupied=0;
    int pending=md_task_pending_scan(pending_trace,tid,inspect_pending,q);
    if (pending) return pending<0 ? pending : 0;
    int error=arm(q,tid);
    if (error) {
        if (ptrace(PTRACE_SETSIGMASK,tid,(void *)sizeof(q->mask),&q->mask)<0) return -errno;
        return error;
    }
    q->kernel_mask=0; q->active=1; return 0;
}
int md_signal_delivery_event(struct md_signal_delivery *q,pid_t tid,int signal,int *deliver) {
    if (signal>=MD_SIGRTMIN && signal<NSIG && (q->realtime || q->carriers[signal]))
        return realtime_event(q,tid,signal,deliver);
    if (!q->active || signal!=carrier_signal(q)) return MD_SIGNAL_NEW;
    siginfo_t observed;
    if (ptrace(PTRACE_GETSIGINFO,tid,NULL,&observed)<0) return -errno;
    /* Standard carriers can coalesce with asynchronous kernel signals too. */
    if (md_signal_synchronous(&observed)) return MD_SIGNAL_NEW;
    struct md_signal_delivery_node *n=q->first;
    /* Under RLIMIT_SIGPENDING exhaustion even tkill has no allocated siginfo:
     * Linux reports SI_USER with zero sender. Do not invent an application
     * delivery for that anonymous service carrier. */
    int anonymous=observed.si_code==SI_USER && !observed.si_pid && !observed.si_uid;
    if (signal!=n->info.si_signo && !anonymous
            && !(observed.si_code==SI_TKILL && observed.si_pid==getpid())) {
        /* A sender can win between the scan and tkill. Reinject the
         * original, now blocked, before presenting the stop to a tracer. */
        q->occupied|=1U<<(signal-1);
        if (spare_carrier(q)) {
            *deliver=signal;
            int error=arm(q,tid);
            return error ? error : MD_SIGNAL_CARRIER;
        }
        int error=md_signal_delivery_hold(q,&observed);
        if (error) return error;
    }
    if (ptrace(PTRACE_SETSIGINFO,tid,NULL,&n->info)<0) return -errno;
    *deliver=n->info.si_signo;
    if (*deliver==SIGSTOP) q->stopping=0;
    q->first=n->next; if (!q->first) q->last=NULL;
    if (n->origin) { free(q->child_origin); q->child_origin=n->origin; }
    free(n);
    if (q->first && *deliver!=SIGSTOP) {
        /* Requeue this blocked signal and select the next inside the same
         * kernel get_signal invocation. Do not execute a userspace checkpoint:
         * it would discard the pending SA_RESTART decision. */
        q->occupied|=1U<<(*deliver-1);
        int error=arm(q,tid);
        return error ? error : MD_SIGNAL_CARRIER;
    }
    if (ptrace(PTRACE_SETSIGMASK,tid,(void *)sizeof(q->mask),&q->mask)<0) return -errno;
    /* This is now the original delivery stop. Keep debugger admission and
     * recipient-namespace translation in the ordinary signal path. */
    q->active=0; return MD_SIGNAL_RESTORED;
}
void md_signal_delivery_clear(struct md_signal_delivery *q) {
    while (q->first) {
        struct md_signal_delivery_node *n=q->first; q->first=n->next; free(n->origin); free(n);
    }
    while (q->realtime) {
        struct md_signal_delivery_node *n=q->realtime; q->realtime=n->next; free(n);
    }
    free(q->child_origin);
    *q=(struct md_signal_delivery){0};
}
