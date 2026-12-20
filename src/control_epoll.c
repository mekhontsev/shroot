#define _GNU_SOURCE
#include "control_epoll.h"
#include "event_signal.h"
#include "fd_weak.h"
#include "fd_selector.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/eventfd.h>

struct md_epoll_interest {
    struct md_epoll_interest *next,*previous,*ready_next,*ready_previous;
    struct md_epoll_delivery *delivery;
    struct md_fd_weak *identity;
    struct md_control_file provider;
    struct epoll_event event;
    int fd,wake,lifetime,armed,lifetime_armed,queued,disabled,owned_provider,slot;
};
struct task_interest {
    struct task_interest *next,*previous,*selected_next;
    struct md_fd_weak *identity;
    struct epoll_event event;
    struct md_task_readiness_epoch seen, offered;
    uint64_t token, domain;
    int fd, disabled, selected;
};
struct md_epoll_task_control {
    struct md_control_epoll *queue;
    struct task_interest *interest;
    struct epoll_event event;
    uint64_t domain;
    int operation,descriptor,cold;
};
struct md_control_epoll {
    struct md_fd_object object;
    atomic_uint admission;
    int events,ready,signalled;
    enum md_epoll_source next_source;
    unsigned pending;
    struct md_epoll_interest *first,*head,*tail;
    int task_events, task_delivery, offered_native, logical_first;
    uint64_t task_token;
    struct task_interest *tasks,*task_tail,*selected,*selected_tail;
    struct md_epoll_task_control *task_control;
};
enum { UNCERTAIN=1U<<28, PREPARING=1U<<29, NATIVE=1U<<30, VIRTUAL=1U<<31, EXPORTS=UNCERTAIN-1 };
static void alias_lost(struct md_fd_object *object) {
    struct md_control_epoll *q=(void *)object;
    unsigned previous=atomic_fetch_or_explicit(&q->admission,UNCERTAIN,memory_order_acq_rel);
    if ((previous&(VIRTUAL|UNCERTAIN))==VIRTUAL) md_event_signal(q->ready);
}
static int export_begin(struct md_fd_object *object) {
    struct md_control_epoll *q=(void *)object;
    unsigned state=atomic_load_explicit(&q->admission,memory_order_acquire);
    for (;;) {
        if (state&(VIRTUAL|PREPARING)) return -EOPNOTSUPP;
        if ((state&EXPORTS)==EXPORTS) return -EOVERFLOW;
        if (atomic_compare_exchange_weak_explicit(&q->admission,&state,state+1,
                memory_order_acq_rel,memory_order_acquire)) return 0;
    }
}
static void export_end(struct md_fd_object *object,int escaped) {
    struct md_control_epoll *q=(void *)object;
    if (escaped) atomic_fetch_or_explicit(&q->admission,NATIVE,memory_order_release);
    atomic_fetch_sub_explicit(&q->admission,1,memory_order_release);
}
static int ready_signal(struct md_control_epoll *q) {
    int pending=!!q->pending;
    if (pending==q->signalled) return 0;
    int error=pending ? md_event_signal(q->ready) : md_event_acknowledge(q->ready);
    if (!error) q->signalled=pending;
    return error;
}
static void enqueue(struct md_control_epoll *q,struct md_epoll_interest *i) {
    if (i->queued || (i->disabled && !md_fd_weak_expired(i->identity))) return;
    /* A fresh edge during copying belongs to the next wait. */
    if (i->delivery) { i->queued=1; return; }
    i->ready_previous=q->tail; i->ready_next=NULL;
    if (q->tail) q->tail->ready_next=i; else q->head=i;
    q->tail=i; i->queued=1; ++q->pending;
}
static void dequeue(struct md_control_epoll *q,struct md_epoll_interest *i) {
    if (!i->delivery && !i->queued) return;
    if (i->ready_previous) i->ready_previous->ready_next=i->ready_next;
    else if (i->delivery) i->delivery->head=i->ready_next;
    else q->head=i->ready_next;
    if (i->ready_next) i->ready_next->ready_previous=i->ready_previous;
    else if (!i->delivery) q->tail=i->ready_previous;
    if (!i->delivery) --q->pending;
    i->ready_next=i->ready_previous=NULL; i->queued=0; i->delivery=NULL;
}
static int arm(struct md_control_epoll *q,struct md_epoll_interest *i) {
    if (i->wake<0 || i->armed) return 0;
    struct epoll_event event={.events=EPOLLIN|EPOLLET,.data.ptr=i};
    if (!i->owned_provider) event.events|=i->event.events&EPOLLEXCLUSIVE;
    if (epoll_ctl(q->events,EPOLL_CTL_ADD,i->wake,&event)) return -errno;
    i->armed=1; return 0;
}
static int disarm(struct md_control_epoll *q,struct md_epoll_interest *i) {
    if (!i->armed) return 0;
    if (epoll_ctl(q->events,EPOLL_CTL_DEL,i->wake,NULL)) return -errno;
    i->armed=0; return 0;
}
static void discard(struct md_control_epoll *q,struct md_epoll_interest *i) {
    dequeue(q,i);
    if (i->wake>=0) {
        /* Explicit DEL is required: another registration can retain a dup of
         * this source's OFD, so closing this descriptor alone is insufficient. */
        disarm(q,i);
        if (!i->owned_provider) close(i->wake);
    }
    if (i->lifetime>=0) {
        if (i->lifetime_armed) epoll_ctl(q->events,EPOLL_CTL_DEL,i->lifetime,NULL);
        close(i->lifetime);
    }
    if (i->previous) i->previous->next=i->next; else q->first=i->next;
    if (i->next) i->next->previous=i->previous;
    if (i->owned_provider) md_control_file_release(i->provider);
    md_fd_weak_release(i->identity); free(i);
}
static void transport_close(struct md_control_epoll *q) {
    if (q->ready>=0) close(q->ready);
    if (q->events>=0) close(q->events);
    q->events=q->ready=-1; q->signalled=0;
}
static int transport_open(struct md_control_epoll *q) {
    if (q->events>=0) return 0;
    q->events=epoll_create1(EPOLL_CLOEXEC); q->ready=-1;
    int error=q->events<0 ? errno : 0;
    if (!error) { q->ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); if (q->ready<0) error=errno; }
    if (!error) {
        struct epoll_event event={.events=EPOLLIN,.data.ptr=NULL};
        if (epoll_ctl(q->events,EPOLL_CTL_ADD,q->ready,&event)) error=errno;
    }
    if (error) transport_close(q);
    return -error;
}
static void destroy(struct md_fd_object *object) {
    struct md_control_epoll *q=(void *)object;
    while (q->first) discard(q,q->first);
    while (q->tasks) {
        struct task_interest *i=q->tasks; q->tasks=i->next;
        md_fd_weak_release(i->identity); free(i);
    }
    if (q->task_events>=0) close(q->task_events);
    transport_close(q); free(q);
}
static unsigned selectors(const struct md_fd_object *object) {
    const struct md_control_epoll *q=(const void *)object;
    return atomic_load_explicit(&q->admission,memory_order_acquire)&(VIRTUAL|PREPARING)
        ? (1U<<MD_FD_SELECTOR_EPOLL)|(1U<<MD_FD_SELECTOR_EPOLL_TARGET) : 0;
}
static const struct md_fd_object_type type={.destroy=destroy,.native_link=1,.selector_mask=selectors,
    .export_begin=export_begin,.export_end=export_end,.alias_lost=alias_lost};
struct md_control_epoll *md_control_epoll_new(void) {
    struct md_control_epoll *q=calloc(1,sizeof(*q));
    if (!q) return NULL;
    md_fd_object_init(&q->object,&type);
    atomic_init(&q->admission,0);
    q->events=q->ready=q->task_events=-1;
    return q;
}
struct md_fd_object *md_control_epoll_object(struct md_control_epoll *q) {
    return q ? &q->object : NULL;
}
struct md_control_epoll *md_control_epoll_from_object(struct md_fd_object *object) {
    return object && object->type==&type ? (void *)object : NULL;
}
int md_control_epoll_native_wait(struct md_fd_object *object) {
    return !md_control_epoll_from_object(object)
        || !(md_fd_object_selectors(object)&(1U<<MD_FD_SELECTOR_EPOLL));
}
int md_control_epoll_task_target(const struct md_control_epoll *q,const struct md_fd_object *target) {
    return target && target->type->task_poll && target->type->task_poll_epoch && q
        && !(atomic_load_explicit(&q->admission,memory_order_acquire)&NATIVE);
}
void md_control_epoll_release(struct md_control_epoll *q) {
    md_fd_object_release(md_control_epoll_object(q));
}
int md_control_epoll_descriptor(const struct md_control_epoll *q) {
    if (!q) return -EINVAL;
    return atomic_load_explicit(&q->admission,memory_order_acquire)&VIRTUAL ? q->events : -1;
}
enum md_epoll_source md_control_epoll_turn(struct md_control_epoll *q,int with_tasks) {
    enum md_epoll_source first=q->next_source;
    if (!with_tasks && first==MD_EPOLL_TASK) first=MD_EPOLL_PROVIDER;
    if (first==MD_EPOLL_PROVIDER && !q->first) first=MD_EPOLL_HOST;
    q->next_source=first==MD_EPOLL_PROVIDER ? MD_EPOLL_HOST
        : first==MD_EPOLL_HOST && with_tasks ? MD_EPOLL_TASK : MD_EPOLL_PROVIDER;
    return first;
}
int md_control_epoll_admit_begin(struct md_control_epoll *q) {
    if (!q) return -EINVAL;
    unsigned state=0;
    if (atomic_compare_exchange_strong_explicit(&q->admission,&state,PREPARING,
            memory_order_acq_rel,memory_order_acquire)) return 1;
    return state&UNCERTAIN ? -ESTALE : state&VIRTUAL ? 0 : state&NATIVE ? -EOPNOTSUPP : -EBUSY;
}
int md_control_epoll_admit_finish(struct md_control_epoll *q,int commit) {
    if (!q) return -EINVAL;
    unsigned state=atomic_load_explicit(&q->admission,memory_order_acquire);
    if (!(state&PREPARING)) return -EINVAL;
    int error=commit && !(state&UNCERTAIN) ? transport_open(q) : 0;
    if (error) commit=0;
    for (;;) {
        if (!(state&PREPARING)) return -EINVAL;
        unsigned next=state&~PREPARING;
        if (commit && !(state&UNCERTAIN)) next|=VIRTUAL;
        if (atomic_compare_exchange_weak_explicit(&q->admission,&state,next,
                memory_order_acq_rel,memory_order_acquire)) {
            if (!(next&VIRTUAL)) {
                /* Only the first ADD can own unpublished interests or FDs. */
                if (q->first) discard(q,q->first);
                transport_close(q);
            }
            return error ? error : commit && (state&UNCERTAIN) ? -ESTALE : 0;
        }
    }
}
static struct md_epoll_interest *find(struct md_control_epoll *q,int fd,const struct md_fd_object *identity) {
    struct md_fd_weak *weak=atomic_load_explicit(&identity->weak,memory_order_acquire);
    for (struct md_epoll_interest *i=q->first;i;i=i->next)
        if (i->fd==fd && i->identity==weak) return i;
    return NULL;
}
static int harvest(struct md_control_epoll *q) {
    if (q->events<0) return 0;
    struct epoll_event wakes[32];
    int count=epoll_wait(q->events,wakes,32,0);
    if (count<0) return -errno;
    /* Several entries can refer to one interest (source and retirement).
     * Queue the complete batch before freeing any interest. */
    for (int n=0;n<count;++n) if (wakes[n].data.ptr) enqueue(q,wakes[n].data.ptr);
    return 0;
}
static void reap(struct md_control_epoll *q) {
    for (struct md_epoll_interest *i=q->head,*next;i;i=next) {
        next=i->ready_next;
        if (md_fd_weak_expired(i->identity)) discard(q,i);
    }
}
static uint32_t requested(const struct epoll_event *e) {
    return (e->events&~(EPOLLET|EPOLLONESHOT|EPOLLEXCLUSIVE|EPOLLWAKEUP))|EPOLLERR|EPOLLHUP;
}
static int validate_control(int operation,const struct epoll_event *event) {
    if (operation!=EPOLL_CTL_ADD && operation!=EPOLL_CTL_MOD && operation!=EPOLL_CTL_DEL) return -EINVAL;
    if (operation!=EPOLL_CTL_DEL && !event) return -EFAULT;
    if (event && operation!=EPOLL_CTL_DEL) {
        if ((event->events&EPOLLEXCLUSIVE) && (operation!=EPOLL_CTL_ADD
                || (event->events&~(EPOLLIN|EPOLLOUT|EPOLLERR|EPOLLHUP|EPOLLET|EPOLLWAKEUP|EPOLLEXCLUSIVE))))
            return -EINVAL;
        /* Suspend inhibition has no virtual owner. */
        if (event->events&EPOLLWAKEUP) return -EOPNOTSUPP;
    }
    return 0;
}
static int control(struct md_control_epoll *q,int operation,int fd,
        struct md_fd_object *identity,struct md_control_file provider,const struct epoll_event *event,int native) {
    if (!q || !identity || fd<0) return -EINVAL;
    int validated=validate_control(operation,event);
    if (validated) return validated;
    int observed=harvest(q);
    if (observed) return observed;
    reap(q);
    observed=ready_signal(q);
    if (observed) return observed;
    struct md_epoll_interest *i=find(q,fd,identity);
    if (operation==EPOLL_CTL_DEL) {
        if (!i) return -ENOENT;
        int error=disarm(q,i);
        if (error) return error;
        discard(q,i); return ready_signal(q);
    }
    if (operation==EPOLL_CTL_MOD) {
        if (!i) return -ENOENT;
        if (i->event.events&EPOLLEXCLUSIVE) return -EINVAL;
        int error=arm(q,i);
        if (error) return error;
        long mask=i->provider.ops->poll(i->provider.context);
        if (mask<0) { if (i->disabled) disarm(q,i); return (int)mask; }
        i->event=*event; i->disabled=0;
        dequeue(q,i);
        if ((uint32_t)mask&requested(event)) enqueue(q,i);
        return ready_signal(q);
    }
    if (i) return -EEXIST;
    if (!provider.ops || !provider.ops->poll) return -EPERM;
    i=calloc(1,sizeof(*i));
    if (!i) return -ENOMEM;
    i->wake=i->lifetime=-1; i->fd=fd; i->event=*event;
    i->identity=md_fd_weak_observe(identity); i->provider=provider;
    if (!i->identity) { int error=-errno; free(i); return error; }
    i->next=q->first; if (q->first) q->first->previous=i; q->first=i;
    int descriptor=-1,error=0;
    if (md_control_poll_needs_subscription(provider,event->events&EPOLLEXCLUSIVE)) {
        error=provider.ops->poll_subscribe(provider.context,native,event->events,&i->provider);
        if (!error) i->owned_provider=1;
    }
    provider=i->provider;
    if (!error && provider.ops->poll_descriptor) error=provider.ops->poll_descriptor(provider.context,&descriptor);
    if (!error && descriptor>=0) {
        /* Only shared sources need a distinct registration key per interest. */
        i->wake=i->owned_provider ? descriptor : fcntl(descriptor,F_DUPFD_CLOEXEC,3);
        if (i->wake<0) error=-errno;
    }
    if (!error) {
        int expiry=md_fd_weak_descriptor(i->identity);
        if (expiry>=0) i->lifetime=fcntl(expiry,F_DUPFD_CLOEXEC,3);
        if (i->lifetime<0) error=-errno;
    }
    if (!error) error=transport_open(q);
    if (!error) {
        struct epoll_event expiry={.events=EPOLLIN|EPOLLET,.data.ptr=i};
        if (epoll_ctl(q->events,EPOLL_CTL_ADD,i->lifetime,&expiry)) error=-errno;
        else i->lifetime_armed=1;
    }
    if (!error) error=arm(q,i);
    long mask=error ? error : provider.ops->poll(provider.context);
    if (mask<0) { discard(q,i); return (int)mask; }
    if ((uint32_t)mask&requested(event)) enqueue(q,i);
    error=ready_signal(q);
    if (error) discard(q,i);
    return error;
}
int md_control_epoll_admit_add(struct md_control_epoll *q,int fd,
        struct md_fd_object *identity,struct md_control_file provider,const struct epoll_event *event,int native) {
    if (!q) return -EINVAL;
    unsigned state=atomic_load_explicit(&q->admission,memory_order_acquire);
    if (!(state&PREPARING)) return -EINVAL;
    int error=state&UNCERTAIN ? -ESTALE : control(q,EPOLL_CTL_ADD,fd,identity,provider,event,native);
    int finished=md_control_epoll_admit_finish(q,!error);
    return error ? error : finished;
}
int md_control_epoll_ctl(struct md_control_epoll *q,int operation,int fd,
        struct md_fd_object *identity,struct md_control_file provider,const struct epoll_event *event,int native) {
    if (!q) return -EINVAL;
    if (atomic_load_explicit(&q->admission,memory_order_acquire)&UNCERTAIN) return -ESTALE;
    if (operation==EPOLL_CTL_ADD) {
        int admitted=md_control_epoll_admit_begin(q);
        if (admitted<0) return admitted;
        if (admitted) return md_control_epoll_admit_add(q,fd,identity,provider,event,native);
    } else if (atomic_load_explicit(&q->admission,memory_order_acquire)&PREPARING) {
        return -EBUSY;
    }
    return control(q,operation,fd,identity,provider,event,native);
}
int md_control_epoll_collect(struct md_control_epoll *q,struct md_epoll_delivery *delivery,
        struct epoll_event *out,int capacity) {
    if (!q || !delivery || delivery->head || capacity<=0) return -EINVAL;
    if (!out) return -EFAULT;
    unsigned state=atomic_load_explicit(&q->admission,memory_order_acquire);
    if (state&UNCERTAIN) return -ESTALE;
    if (!(state&VIRTUAL) || !q->first) return 0;
    int observed=harvest(q);
    if (observed) return observed;
    /* A bounded ready-list turn prevents level-ready entries from appearing
     * twice in one result and preserves fair rotation across small buffers. */
    unsigned turn=q->pending;
    int delivered=0,error=0;
    while (turn-- && q->head && delivered<capacity) {
        struct md_epoll_interest *i=q->head;
        dequeue(q,i);
        struct md_fd_object *owner=md_fd_weak_lock(i->identity);
        if (!owner) { discard(q,i); continue; }
        long mask=i->provider.ops->poll(i->provider.context);
        md_fd_object_release(owner);
        if (mask<0) { enqueue(q,i); error=(int)mask; break; }
        uint32_t events=(uint32_t)mask&requested(&i->event);
        if (!events) continue;
        if (i->event.events&(EPOLLET|EPOLLONESHOT)) {
            /* Reuse the ready links while reserved. MOD/DEL can unlink this
             * offer in O(1), without invalidating the other result slots. */
            i->delivery=delivery; i->slot=delivered;
            i->ready_next=delivery->head;
            if (delivery->head) delivery->head->ready_previous=i;
            delivery->head=i;
        } else enqueue(q,i);
        out[delivered++]=(struct epoll_event){.events=events,.data=i->event.data};
    }
    int signal_error=ready_signal(q);
    return delivered ? delivered : error ? error : signal_error;
}
void md_control_epoll_finish(struct md_control_epoll *q,struct md_epoll_delivery *delivery,int copied) {
    if (!delivery->head) return;
    while (delivery->head) {
        struct md_epoll_interest *i=delivery->head;
        int notified=i->queued;
        dequeue(q,i);
        if (md_fd_weak_expired(i->identity)) { discard(q,i); continue; }
        if (i->slot>=copied) {
            /* Offers are in reverse order. Restore the uncommitted suffix
             * ahead of later arrivals, rechecking readiness on collection. */
            i->ready_next=q->head;
            if (q->head) q->head->ready_previous=i; else q->tail=i;
            q->head=i; i->queued=1; ++q->pending;
        } else if (i->event.events&EPOLLONESHOT) {
            i->disabled=1;
            disarm(q,i);
        } else if (notified) enqueue(q,i);
    }
    ready_signal(q);
}
int md_control_epoll_task_descriptor(const struct md_control_epoll *q) {
    return q ? q->task_events : -1;
}
int md_control_epoll_task_control_descriptor(const struct md_epoll_task_control *c) {
    return c ? c->descriptor : -1;
}
static void task_append(struct md_control_epoll *q,struct task_interest *i) {
    i->previous=q->task_tail;
    i->next=NULL;
    if (q->task_tail) q->task_tail->next=i; else q->tasks=i;
    q->task_tail=i;
}
static void task_unlink(struct md_control_epoll *q,struct task_interest *i) {
    if (i->previous) i->previous->next=i->next; else q->tasks=i->next;
    if (i->next) i->next->previous=i->previous; else q->task_tail=i->previous;
}
static void task_remove(struct md_control_epoll *q,struct task_interest *i) {
    task_unlink(q,i);
    md_fd_weak_release(i->identity); free(i);
}
static struct task_interest *task_find(struct md_control_epoll *q,int fd,struct md_fd_weak *weak) {
    struct task_interest *found=NULL;
    for (struct task_interest *i=q->tasks,*next;i;i=next) {
        next=i->next;
        if (md_fd_weak_expired(i->identity)) task_remove(q,i);
        else if (i->fd==fd && i->identity==weak) found=i;
    }
    return found;
}
int md_control_epoll_task_begin(struct md_control_epoll *q,int operation,int fd,
        struct md_fd_object *object,const struct md_control_actor *actor,const struct epoll_event *event,
        struct epoll_event *native,struct md_epoll_task_control **out) {
    if (!q || !object || !object->type->task_poll || !object->type->task_poll_epoch || !out || !native)
        return -EINVAL;
    int validated=validate_control(operation,event);
    if (validated) return validated;
    unsigned state=atomic_load_explicit(&q->admission,memory_order_acquire);
    if (state&UNCERTAIN) return -ESTALE;
    int cold=!!(state&PREPARING);
    if (!(state&VIRTUAL)) {
        if (state&NATIVE) return -EOPNOTSUPP;
        if (state&EXPORTS) return -EBUSY;
        if (operation!=EPOLL_CTL_ADD) return -ENOENT;
        if (!cold) return -EINVAL;
    }
    if (q->task_control || q->task_delivery) return -EAGAIN;
    struct md_fd_weak *weak=atomic_load_explicit(&object->weak,memory_order_acquire);
    struct task_interest *i=task_find(q,fd,weak);
    if (operation==EPOLL_CTL_ADD ? i!=NULL : i==NULL) return operation==EPOLL_CTL_ADD ? -EEXIST : -ENOENT;
    if (operation==EPOLL_CTL_MOD && (i->event.events&EPOLLEXCLUSIVE)) return -EINVAL;
    struct md_epoll_task_control *c=calloc(1,sizeof(*c));
    if (!c) return -ENOMEM;
    if (operation==EPOLL_CTL_ADD) {
        if (q->task_token==UINT64_MAX) { free(c); return -EOVERFLOW; }
        i=calloc(1,sizeof(*i));
        if (!i) { free(c); return -ENOMEM; }
        i->identity=md_fd_weak_observe(object);
        if (!i->identity) { int error=-errno; free(i); free(c); return error; }
        i->fd=fd; i->token=++q->task_token;
        i->disabled=1; task_append(q,i);
    }
    /* Prepare both queues before the native effect, but let only this ctl
     * borrow the new task queue until the caller confirms registration. */
    int descriptor=q->task_events>=0 ? q->task_events : epoll_create1(EPOLL_CLOEXEC);
    int error=descriptor<0 ? -errno : cold ? transport_open(q) : 0;
    if (error) {
        if (descriptor>=0 && descriptor!=q->task_events) close(descriptor);
        if (operation==EPOLL_CTL_ADD) task_remove(q,i);
        free(c); return error;
    }
    *c=(struct md_epoll_task_control){.queue=q,.interest=i,.operation=operation,
        .descriptor=descriptor,.cold=cold,
        .event=operation!=EPOLL_CTL_DEL ? *event : (struct epoll_event){0},
        .domain=object->type->task_poll_epoch(object,actor).domain};
    *native=(struct epoll_event){.events=c->event.events,.data.u64=i->token};
    q->task_control=c; md_fd_object_retain(&q->object); *out=c;
    return 0;
}
int md_control_epoll_task_finish(struct md_epoll_task_control *c,long result) {
    if (!c) return 0;
    struct md_control_epoll *q=c->queue;
    struct task_interest *i=c->interest;
    int error=c->cold ? md_control_epoll_admit_finish(q,!result) : 0;
    if (error) result=error;
    if (!result) q->task_events=c->descriptor;
    else if (c->descriptor!=q->task_events) close(c->descriptor);
    if ((!result && c->operation==EPOLL_CTL_DEL) || (result && c->operation==EPOLL_CTL_ADD)) task_remove(q,i);
    else if (!result) {
        i->event=c->event; i->disabled=0; i->seen=(struct md_task_readiness_epoch){0};
        if (c->operation==EPOLL_CTL_ADD) i->domain=c->domain;
    }
    q->task_control=NULL; free(c); md_control_epoll_release(q);
    return error;
}
void md_control_epoll_task_abandon(struct md_epoll_task_control *c) {
    if (!c) return;
    /* Native ctl may have committed before its caller vanished. A shared alias
     * must not mistake that unknown result for an unchanged registration.
     * Keep the prepared wake channel for ESTALE, not the unconfirmed interest. */
    if (c->cold) {
        md_control_epoll_admit_finish(c->queue,1);
        c->cold=0;
    }
    alias_lost(&c->queue->object);
    md_control_epoll_task_finish(c,-ECANCELED);
}
static long task_mask(struct task_interest *i,const struct md_control_actor *actor,
        struct md_task_readiness_epoch *epoch) {
    if (i->disabled) return md_fd_weak_expired(i->identity) ? -ESTALE : 0;
    struct md_fd_object *object=md_fd_weak_lock(i->identity);
    if (!object) return -ESTALE;
    *epoch=object->type->task_poll_epoch(object,actor);
    long mask=epoch->domain==i->domain ? object->type->task_poll(object,actor) : 0;
    md_fd_object_release(object);
    if (mask<=0 || ((i->event.events&EPOLLET) && epoch->domain==i->seen.domain
            && epoch->pending==i->seen.pending && epoch->configuration==i->seen.configuration)) return 0;
    return (uint32_t)mask&requested(&i->event);
}
int md_control_epoll_task_ready(struct md_control_epoll *q,const struct md_control_actor *actor) {
    if (!q) return 0;
    for (struct task_interest *i=q->tasks;i;i=i->next) {
        struct md_task_readiness_epoch epoch;
        if (task_mask(i,actor,&epoch)>0) return 1;
    }
    return 0;
}
static int task_offer(struct md_control_epoll *q,struct task_interest *i,const struct md_control_actor *actor,
        struct epoll_event *out,uint32_t native) {
    if (i->selected) return 0;
    struct md_task_readiness_epoch epoch={0};
    long mask=task_mask(i,actor,&epoch);
    if (mask<0) { task_remove(q,i); return 0; }
    uint32_t events=native|(uint32_t)mask;
    if (i->disabled || !events) return 0;
    if (native) q->offered_native=1;
    *out=(struct epoll_event){.events=events,.data=i->event.data};
    i->offered=epoch; i->selected=1; i->selected_next=NULL;
    if (q->selected_tail) q->selected_tail->selected_next=i; else q->selected=i;
    q->selected_tail=i;
    return 1;
}
int md_control_epoll_task_delivery_begin(struct md_control_epoll *q) {
    if (!q) return -EINVAL;
    if (atomic_load_explicit(&q->admission,memory_order_acquire)&UNCERTAIN) return -ESTALE;
    if (q->task_control || q->task_delivery) return 0;
    q->task_delivery=1; return 1;
}
int md_control_epoll_task_logical_first(const struct md_control_epoll *q) {
    return q->logical_first && q->tasks && q->tasks->next;
}
void md_control_epoll_task_delivery_finish(struct md_control_epoll *q,int copied) {
    if (!q || !q->task_delivery) return;
    if (copied>0 && q->selected) q->logical_first=q->offered_native;
    q->offered_native=0;
    /* No ctl can change the list during delivery. Rotate only the entries
     * actually copied, in order; a fault must leave the next turn intact. */
    while (q->selected) {
        struct task_interest *i=q->selected;
        q->selected=i->selected_next;
        if (copied>0) {
            --copied;
            i->seen=i->offered;
            if (i->event.events&EPOLLONESHOT) i->disabled=1;
            if (i!=q->task_tail) { task_unlink(q,i); task_append(q,i); }
        }
        i->selected=0;
    }
    q->selected_tail=NULL;
    q->task_delivery=0;
}
int md_control_epoll_task_collect(struct md_control_epoll *q,const struct md_control_actor *actor,
        const struct epoll_event *native,int count,struct epoll_event *out,int capacity) {
    if (!q || !q->task_delivery || capacity<0 || count<0 || count>capacity || (count && !native) || (capacity && !out)) return -EINVAL;
    if (atomic_load_explicit(&q->admission,memory_order_acquire)&UNCERTAIN) return -ESTALE;
    int delivered=0;
    for (int n=0;n<count;++n) {
        struct task_interest *i=q->tasks;
        while (i && i->token!=native[n].data.u64) i=i->next;
        if (i) delivered+=task_offer(q,i,actor,out+delivered,native[n].events);
    }
    for (struct task_interest *i=q->tasks,*next;i && delivered<capacity;i=next) {
        next=i->next;
        delivered+=task_offer(q,i,actor,out+delivered,0);
    }
    return delivered;
}
