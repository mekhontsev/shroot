#define _GNU_SOURCE
#include "task_quiesce.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

struct participant {
    struct participant *next, *indexed;
    pid_t pid;
    int stopped, resume, interrupted, synthetic, borrowed, unavailable;
};
struct deferred {
    struct deferred *next, *previous, *indexed;
    pid_t pid;
    int status;
    int interrupt;
    struct rusage usage;
};
struct event_bucket { struct deferred *first, *last; };
enum { PARTICIPANT_BUCKETS=257, LINEAR_EVENTS=16 };
struct md_task_quiesce {
    struct participant *participants;
    struct participant *index[PARTICIPANT_BUCKETS];
    unsigned waiting, borrowed;
    struct deferred *first, *last;
    struct event_bucket *pending;
    unsigned queued;
    long (*trace)(int,pid_t,void *,void *);
};
static unsigned bucket(pid_t pid) { return (unsigned)pid%PARTICIPANT_BUCKETS; }

/* Participants end at release, but their events can span several barriers.
 * The global FIFO owns replay; each bucket preserves that same order, even
 * when a task has both a birth and a terminal stop pending. */
static struct deferred *pending(const struct md_task_quiesce *q,pid_t pid) {
    if (!q || !q->first) return NULL;
    if (!q->pending) {
        for (struct deferred *d=q->first;d;d=d->next)
            if (d->pid==pid) return d;
        return NULL;
    }
    for (struct deferred *d=q->pending[bucket(pid)].first;d;d=d->indexed)
        if (d->pid==pid) return d;
    return NULL;
}
static void index_event(struct md_task_quiesce *q,struct deferred *d) {
    struct event_bucket *b=&q->pending[bucket(d->pid)];
    if (b->last) b->last->indexed=d; else b->first=d;
    b->last=d;
}
static void enqueue(struct md_task_quiesce *q,struct deferred *d) {
    /* No index storage or initialization for small barriers. The FIFO is
     * authoritative even if allocation of the optional index fails. */
    if (!q->pending && q->queued==LINEAR_EVENTS) {
        q->pending=calloc(PARTICIPANT_BUCKETS,sizeof(*q->pending));
        if (q->pending)
            for (struct deferred *p=q->first;p;p=p->next) index_event(q,p);
    }
    if (q->pending) index_event(q,d);
    ++q->queued;
    d->previous=q->last;
    if (q->last) q->last->next=d; else q->first=d;
    q->last=d;
}
static void discard(struct md_task_quiesce *q,struct deferred *d) {
    if (q->pending) {
        struct event_bucket *b=&q->pending[bucket(d->pid)];
        struct deferred *prev=NULL;
        for (struct deferred *p=b->first;p!=d;p=p->indexed) prev=p;
        if (prev) prev->indexed=d->indexed; else b->first=d->indexed;
        if (b->last==d) b->last=prev;
    }
    --q->queued;
    if (d->previous) d->previous->next=d->next; else q->first=d->next;
    if (d->next) d->next->previous=d->previous; else q->last=d->previous;
    free(d);
}
struct md_task_quiesce *md_task_quiesce_new(long (*trace)(int,pid_t,void *,void *)) {
    struct md_task_quiesce *q=calloc(1,sizeof(*q));
    if (q) q->trace=trace;
    return q;
}
void md_task_quiesce_destroy(struct md_task_quiesce *q) {
    if (!q) return;
    while (q->participants) { struct participant *p=q->participants; q->participants=p->next; free(p); }
    while (q->first) { struct deferred *d=q->first; q->first=d->next; free(d); }
    free(q->pending);
    free(q);
}
static struct participant *find(struct md_task_quiesce *q,pid_t pid) {
    if (!q) return NULL;
    for (struct participant *p=q->index[bucket(pid)];p;p=p->indexed)
        if (p->pid==pid) return p;
    return NULL;
}
static struct participant *ensure_participant(struct md_task_quiesce *q,pid_t pid) {
    struct participant *p=find(q,pid);
    if (p) return p;
    p=malloc(sizeof(*p));
    if (!p) return NULL;
    unsigned slot=bucket(pid);
    *p=(struct participant){.next=q->participants,.indexed=q->index[slot],.pid=pid,.stopped=1};
    q->participants=p; q->index[slot]=p;
    return p;
}
int md_task_quiesce_contains(struct md_task_quiesce *q,pid_t pid) {
    return find(q,pid)!=NULL;
}
int md_task_quiesce_pending(const struct md_task_quiesce *q,pid_t pid,int *status) {
    const struct deferred *d=pending(q,pid);
    if (d && status) *status=d->status;
    return d!=NULL;
}
int md_task_quiesce_waiting(struct md_task_quiesce *q,pid_t pid) {
    struct participant *p=find(q,pid);
    return p && !p->stopped;
}
int md_task_quiesce_interrupting(struct md_task_quiesce *q,pid_t pid) {
    struct participant *p=find(q,pid);
    return p && p->interrupted && !p->stopped;
}
static void stopped(struct md_task_quiesce *q,struct participant *p,int value) {
    value=!!value;
    if (p->stopped==value) return;
    if (value) --q->waiting; else ++q->waiting;
    p->stopped=value;
}
int md_task_quiesce_add(struct md_task_quiesce *q,pid_t pid,int is_stopped,int request) {
    struct participant *p=ensure_participant(q,pid);
    if (!p) return -ENOMEM;
    if (p->borrowed) return -EBUSY;
    /* Helper ownership overrides the outer thread's saved continuation. */
    p->resume=request;
    stopped(q,p,is_stopped || pending(q,pid));
    return 0;
}
int md_task_quiesce_stop(struct md_task_quiesce *q) {
    for (struct deferred *d=q->first;d;d=d->next)
        if (!ensure_participant(q,d->pid)) return -ENOMEM;
    for (struct participant *p=q->participants;p;p=p->next) if (!p->stopped && p->resume) {
        if (q->trace(PTRACE_INTERRUPT,p->pid,NULL,NULL)<0) {
            if (errno!=ESRCH) return -errno;
            /* A dead leader is not waitable until its peers exit. They may
             * themselves need this barrier released for terminal cleanup.
             * Retire stop acquisition, not lifecycle observation: no caller
             * may borrow or resume this unavailable continuation. */
            p->unavailable=1; stopped(q,p,1); continue;
        }
        p->interrupted=1;
    }
    return 0;
}
int md_task_quiesce_ready(const struct md_task_quiesce *q) {
    return !q->waiting && !q->borrowed;
}
void md_task_quiesce_describe(const struct md_task_quiesce *q,int fd) {
    for (const struct participant *p=q->participants;p;p=p->next) if (!p->stopped)
        dprintf(fd,"guest-runtime: memory writer pid=%d resume=%d interrupted=%d\n",
            p->pid,p->resume,p->interrupted);
    unsigned count=0;
    for (const struct deferred *d=q->first;d && count<16;d=d->next,++count)
        dprintf(fd,"Shroot: deferred writer event pid=%d status=%#x\n",d->pid,d->status);
}
int md_task_quiesce_event(struct md_task_quiesce *q,int retain_interrupt,pid_t pid,int status,const struct rusage *usage) {
    struct participant *p=ensure_participant(q,pid);
    if (!p) return -ENOMEM;
    if (p->borrowed) return -EBUSY;
    p->unavailable=0;
    unsigned event=(unsigned)status>>16;
    int interrupt=!p->stopped && p->interrupted && event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP;
    if (!retain_interrupt && interrupt) {
        stopped(q,p,1); p->synthetic=1; return 0;
    }
    stopped(q,p,1); p->synthetic=0;
    struct deferred *d=malloc(sizeof(*d)); if (!d) return -ENOMEM;
    *d=(struct deferred){.pid=pid,.status=status,.interrupt=interrupt}; if (usage) d->usage=*usage;
    enqueue(q,d);
    if (event==PTRACE_EVENT_CLONE || event==PTRACE_EVENT_FORK || event==PTRACE_EVENT_VFORK) {
        int terminal;
        long child=md_task_birth_read(q->trace,pid,event,&terminal);
        if (child<0) return (int)child;
        /* Birth already stops the child; wait for its own stop, in either order. */
        if (!find(q,(pid_t)child)) {
            int error=md_task_quiesce_add(q,(pid_t)child,0,0);
            if (error) return error;
        }
        return (int)child;
    }
    return 0;
}
int md_task_quiesce_borrow(struct md_task_quiesce *q,pid_t pid,struct md_task_quiesce_stop *out) {
    struct participant *p=find(q,pid);
    if (!p || !out) return -EINVAL;
    if (!md_task_quiesce_ready(q)) return -EBUSY;
    if (p->unavailable) return -ESRCH;
    struct md_task_quiesce_stop boundary={.kind=p->synthetic
        ? MD_TASK_QUIESCE_SYNTHETIC : MD_TASK_QUIESCE_HELD};
    const struct deferred *d=pending(q,pid);
    if (d) {
        boundary.kind=d->interrupt ? MD_TASK_QUIESCE_INTERRUPT : MD_TASK_QUIESCE_EVENT;
        boundary.status=d->status;
        if (!WIFSTOPPED(d->status)) return -ESRCH;
    }
    p->borrowed=1; ++q->borrowed; *out=boundary;
    return 0;
}
int md_task_quiesce_return(struct md_task_quiesce *q,pid_t pid) {
    struct participant *p=find(q,pid);
    if (!p || !p->borrowed) return -EINVAL;
    p->borrowed=0; --q->borrowed;
    return 0;
}
int md_task_quiesce_terminal(struct md_task_quiesce *q,pid_t pid,int status,const struct rusage *usage) {
    struct participant *p=find(q,pid);
    unsigned event=(unsigned)status>>16;
    if (!p || !(WIFEXITED(status) || WIFSIGNALED(status)
            || (WIFSTOPPED(status) && (event==PTRACE_EVENT_EXIT || event==PTRACE_EVENT_EXEC)))) return -EINVAL;
    if (p->borrowed) { p->borrowed=0; --q->borrowed; }
    struct deferred *d;
    while ((d=pending(q,pid))) discard(q,d);
    return md_task_quiesce_event(q,0,pid,status,usage);
}
int md_task_quiesce_release(struct md_task_quiesce *q) {
    if (q->borrowed) return -EBUSY;
    int error=0;
    memset(q->index,0,sizeof(q->index)); q->waiting=0;
    while (q->participants) {
        struct participant *p=q->participants; q->participants=p->next;
        if (p->synthetic && p->resume && q->trace(p->resume,p->pid,NULL,NULL)<0 && errno!=ESRCH) error=-errno;
        free(p);
    }
    return error;
}
pid_t md_task_quiesce_take(struct md_task_quiesce *q,int *status,struct rusage *usage) {
    if (!q || !q->first || q->borrowed) return 0;
    struct deferred *d=q->first;
    pid_t pid=d->pid; *status=d->status; if (usage) *usage=d->usage;
    discard(q,d); return pid;
}
int md_task_quiesce_newborn(struct md_task_quiesce *q,pid_t pid) {
    if (!q) return 0;
    struct participant *p=find(q,pid);
    if (p && p->borrowed) return -EBUSY;
    struct deferred *d=pending(q,pid);
    if (!d) return 0;
    unsigned event=(unsigned)d->status>>16;
    if (!WIFSTOPPED(d->status)) return -EPROTO;
    int ready;
    if (event==PTRACE_EVENT_STOP) ready=md_task_private_stop(q->trace,pid,WSTOPSIG(d->status));
    else if (event==PTRACE_EVENT_EXIT && WSTOPSIG(d->status)==SIGTRAP) ready=MD_TASK_BIRTH_EXIT;
    else return -EPROTO;
    if (ready<0) return ready;
    discard(q,d);
    return ready;
}
