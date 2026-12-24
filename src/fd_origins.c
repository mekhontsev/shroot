#include "fd_origins.h"
#include "fd_numbers.h"
#include "fd_range.h"
#include "fd_channel.h"
#include "fd_selector.h"
#include "fd_view.h"
#include "descriptor_inode.h"
#include "host_open.h"
#include "operation_result.h"
#include "task_descriptor.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { BUCKETS=61 };
struct md_fd_loan {
    atomic_uint refs;
    /* Only the operation pins this table. Copied slots may outlive it. */
    _Atomic(const struct md_fd_origins *) home;
};
struct md_fd_loan_slot {
    struct md_fd_loan_slot *next,*previous;
    struct md_fd_origin_entry *entry;
    struct md_fd_loan *owner;
};
struct md_fd_origin_entry {
    struct md_fd_origin_entry *next;
    struct md_fd_object *object;
    struct md_fd_channel *channel;
    struct md_fd_loan_slot *loan;
    int fd;
    unsigned flags;
    int uncertain;
    /* IO-only observations carry no object or descriptor-flag authority. */
    int native_io;
};
struct md_fd_pending_mark {
    struct md_fd_pending_mark *next;
    union {
        uint64_t epoch; /* Reservation: allocator admission boundary. */
        uint64_t bits;  /* Installed: sparse word starting at fd. */
    };
    int fd;
    enum { MARK_CERTAIN, MARK_AMBIGUOUS, MARK_RECHECKING, MARK_INSTALLED } state;
    unsigned losses;
    int may_have_closed;
};
struct md_fd_origins {
    atomic_uint refs;
    atomic_uint owners;
    pthread_mutex_t lock;
    struct md_fd_origin_entry **buckets;
    struct md_resource_queue order;
    uint64_t generation;
    int close_offered;
    unsigned readiness;
    uint64_t occupied;
    unsigned wide_counts[MD_FD_WIDE_GROUPS];
    atomic_uint loans;
    struct md_fd_loan_slot *loan_head;
    struct md_fd_attempt *oldest,*newest;
    struct md_fd_pending_mark *marks,*staged;
    uint64_t mark_epoch;
    unsigned batch_cancelled;
};
static void entry_link(struct md_fd_origins *t,struct md_fd_origin_entry *e) {
    unsigned group=md_fd_group((unsigned)e->fd);
    if (group>=MD_FD_EXACT_SLOTS) ++t->wide_counts[group-MD_FD_EXACT_SLOTS];
    t->occupied|=UINT64_C(1)<<group;
    if (md_fd_object_has_readiness(e->object)) ++t->readiness;
    if (!e->loan) return;
    struct md_fd_loan_slot *slot=e->loan;
    slot->entry=e; slot->previous=NULL; slot->next=t->loan_head;
    if (t->loan_head) t->loan_head->previous=slot;
    t->loan_head=slot;
    atomic_fetch_add_explicit(&t->loans,1,memory_order_release);
}
static void entry_unlink(struct md_fd_origins *t,struct md_fd_origin_entry *e) {
    unsigned group=md_fd_group((unsigned)e->fd);
    if (group<MD_FD_EXACT_SLOTS || !--t->wide_counts[group-MD_FD_EXACT_SLOTS])
        t->occupied&=~(UINT64_C(1)<<group);
    if (md_fd_object_has_readiness(e->object)) --t->readiness;
    if (!e->loan) return;
    struct md_fd_loan_slot *slot=e->loan;
    if (slot->previous) slot->previous->next=slot->next;
    else t->loan_head=slot->next;
    if (slot->next) slot->next->previous=slot->previous;
    slot->next=slot->previous=NULL;
    atomic_fetch_sub_explicit(&t->loans,1,memory_order_release);
}
struct md_fd_loan *md_fd_loan_new(struct md_fd_origins *home) {
    if (!home) { errno=EINVAL; return NULL; }
    struct md_fd_loan *loan=calloc(1,sizeof(*loan));
    if (loan) { atomic_init(&loan->refs,1); atomic_init(&loan->home,home); }
    return loan;
}
static struct md_fd_loan *loan_retain(struct md_fd_loan *loan) {
    if (loan) atomic_fetch_add_explicit(&loan->refs,1,memory_order_relaxed);
    return loan;
}
void md_fd_loan_end(struct md_fd_loan *loan) {
    if (loan) atomic_store_explicit(&loan->home,NULL,memory_order_release);
}
int md_fd_loan_active_in(const struct md_fd_loan *loan,const struct md_fd_origins *table) {
    return loan && table && atomic_load_explicit(&loan->home,memory_order_acquire)==table;
}
void md_fd_loan_release(struct md_fd_loan *loan) {
    if (loan && atomic_fetch_sub_explicit(&loan->refs,1,memory_order_acq_rel)==1) free(loan);
}
static struct md_fd_loan_slot *loan_slot_new(struct md_fd_loan *owner) {
    struct md_fd_loan_slot *slot=calloc(1,sizeof(*slot));
    if (slot) slot->owner=loan_retain(owner);
    return slot;
}
static void dispose(struct md_fd_origin_entry *entry) {
    while (entry) {
        struct md_fd_origin_entry *next=entry->next;
        md_fd_object_release(entry->object); md_fd_channel_release(entry->channel);
        if (entry->loan) { md_fd_loan_release(entry->loan->owner); free(entry->loan); }
        free(entry); entry=next;
    }
}
static void collect_closed(struct md_fd_origin_entry *entry,struct md_fd_closed *closed) {
    while (entry) {
        struct md_fd_origin_entry *next=entry->next;
        if (closed && entry->object && entry->object->type->close) {
            entry->next=closed->first; closed->first=entry;
        } else { entry->next=NULL; dispose(entry); }
        entry=next;
    }
}
long md_fd_closed_next(struct md_fd_closed *closed,const struct md_control_actor *actor,
        struct md_control_pending **pending) {
    if (!closed || !actor || !pending || *pending) return -EINVAL;
    struct md_fd_origin_entry *entry=closed->first;
    if (!entry) return 0;
    closed->first=entry->next; entry->next=NULL;
    long result=entry->object->type->close(entry->object,actor,pending);
    if (result==MD_OPERATION_PENDING && !*pending) result=-EPROTO;
    dispose(entry); return result;
}
struct md_fd_origins *md_fd_origins_new(void) {
    struct md_fd_origins *t=calloc(1,sizeof(*t));
    if (!t) return NULL;
    int error=pthread_mutex_init(&t->lock,NULL);
    if (error) { free(t); errno=error; return NULL; }
    error=md_resource_queue_init(&t->order);
    if (error) { pthread_mutex_destroy(&t->lock); free(t); errno=-error; return NULL; }
    atomic_init(&t->refs,1); atomic_init(&t->owners,1); atomic_init(&t->loans,0);
    t->generation=1;
    return t;
}
struct md_fd_origins *md_fd_origins_pin(struct md_fd_origins *t) {
    if (t) atomic_fetch_add_explicit(&t->refs,1,memory_order_relaxed);
    return t;
}
void md_fd_origins_unpin(struct md_fd_origins *t) {
    if (!t || atomic_fetch_sub_explicit(&t->refs,1,memory_order_acq_rel)!=1) return;
    while (t->marks) {
        struct md_fd_pending_mark *m=t->marks;
        t->marks=m->next;
        free(m);
    }
    if (t->buckets) for (unsigned i=0;i<BUCKETS;++i) dispose(t->buckets[i]);
    free(t->buckets); md_resource_queue_destroy(&t->order); pthread_mutex_destroy(&t->lock); free(t);
}
/* Only the supervisor changes task ownership. A broker turn excludes new
 * sharers but can overlap a peer's exit. Pins, not this count, protect memory. */
static void change_owners(struct md_fd_origins *t,int delta) {
    unsigned owners=atomic_load_explicit(&t->owners,memory_order_relaxed);
    atomic_store_explicit(&t->owners,owners+delta,memory_order_relaxed);
}
void md_fd_origins_release(struct md_fd_origins *t) {
    if (!t) return;
    change_owners(t,-1);
    md_fd_origins_unpin(t);
}

/* Each committed mark separates native calls already admitted from future
 * ones (including SA_RESTART). No attempt or reservation follows a private
 * table copy. The ordered list bounds mark lifetime even if a waiter dies. */
int md_fd_attempt_begin(const struct md_fd_order *turn,struct md_fd_attempt *a) {
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING || a->table) return -EINVAL;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    *a=(struct md_fd_attempt){.table=md_fd_origins_pin(t),.previous=t->newest,
        .epoch=t->mark_epoch,.published=-1};
    if (t->newest) t->newest->next=a;
    else t->oldest=a;
    t->newest=a;
    pthread_mutex_unlock(&t->lock);
    return 0;
}
static int live_result(const struct md_fd_attempt *a) {
    int64_t result=atomic_load_explicit(&a->published,memory_order_relaxed);
    /* One aligned result word, cleared before admission. Only a
     * successful return writes a nonnegative value before retirement. */
    if (result<0 && a->journal) result=__atomic_load_n(a->journal,__ATOMIC_RELAXED);
    return result>=0 && result<INT_MAX ? (int)result : -1;
}
/* One cancelled attempt can release at most one reservation. Marks from the
 * same commit have the same possible cancellations. A proven vacancy spends
 * one of those losses, unless a range close could have freed the slot. */
static void account_vacancy(struct md_fd_origins *t,const struct md_fd_pending_mark *vacant) {
    if (!vacant->losses || vacant->may_have_closed) return;
    /* Reuse after publication is not evidence that cancellation freed
     * this number, even if the accepting task still owes its receipt. */
    for (const struct md_fd_attempt *a=t->oldest;a && a->epoch<vacant->epoch;a=a->next)
        if (live_result(a)==vacant->fd) return;
    for (struct md_fd_pending_mark *m=t->marks;m;m=m->next)
        if (m->state!=MARK_INSTALLED && m->epoch==vacant->epoch && m->losses && !--m->losses)
            m->state=MARK_CERTAIN;
}
static int confirmed(const struct md_fd_pending_mark *m) {
    return m->state==MARK_CERTAIN || m->state==MARK_INSTALLED;
}
static uint64_t mark_bit(const struct md_fd_pending_mark *m,int fd) {
    if (m->state!=MARK_INSTALLED) return m->fd==fd;
    unsigned offset=(unsigned)fd-(unsigned)m->fd;
    return offset<64 ? m->bits&(UINT64_C(1)<<offset) : 0;
}
static void mark_installed(struct md_fd_pending_mark *m) {
    m->state=MARK_INSTALLED;
    m->bits=1;
    m->losses=0;
}
static int update_marks(struct md_fd_origins *t,int fd,enum md_fd_destination destination,
        const struct md_fd_attempt *receipt) {
    struct md_fd_pending_mark **p=&t->marks;
    int marked=0;
    while (*p) {
        struct md_fd_pending_mark *m=*p;
        if (m->state==MARK_INSTALLED) {
            uint64_t bit=mark_bit(m,fd);
            if (bit && receipt) {
                /* An already installed file can still owe its receipt. */
                marked=1;
            } else m->bits&=~bit;
            if (m->bits) p=&m->next;
            else { *p=m->next; free(m); }
        } else if (m->fd==fd && receipt && receipt->epoch<m->epoch) {
            /* The file is in the kernel table. Only its physical flag is
             * outstanding. It no longer depends on any allocator's life. */
            marked=1;
            mark_installed(m);
            p=&m->next;
        } else if (m->fd==fd || !t->oldest || m->epoch<=t->oldest->epoch) {
            *p=m->next;
            if (m->fd==fd && destination==MD_FD_ALLOCATED) account_vacancy(t,m);
            free(m);
        } else {
            /* A cancelled attempt cannot have released a reservation
             * that already existed when that attempt was admitted. */
            if (fd<0 && receipt && receipt->epoch<m->epoch) {
                m->state=MARK_AMBIGUOUS;
                ++m->losses;
            }
            p=&m->next;
        }
    }
    return marked;
}
static int retire_attempt(struct md_fd_attempt *a,int fd) {
    struct md_fd_origins *t=a->table;
    pthread_mutex_lock(&t->lock);
    if (a->previous) a->previous->next=a->next;
    else t->oldest=a->next;
    if (a->next) a->next->previous=a->previous;
    else t->newest=a->previous;
    /* A dying allocator cannot queue behind the range owner. Record its
     * result in the private batch as well as in any earlier live mark. */
    if (t->staged && a->epoch<t->mark_epoch) {
        if (fd<0) ++t->batch_cancelled;
        else for (struct md_fd_pending_mark *m=t->staged;m;m=m->next)
            if (m->fd==fd) { mark_installed(m); break; }
    }
    int marked=update_marks(t,fd,MD_FD_ALLOCATED,a);
    *a=(struct md_fd_attempt){0};
    pthread_mutex_unlock(&t->lock);
    md_fd_origins_unpin(t);
    return marked;
}
int md_fd_attempt_finish(const struct md_fd_order *turn,struct md_fd_attempt *a,int fd) {
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING || a->table!=turn->table) return -EINVAL;
    return retire_attempt(a,fd);
}
void md_fd_attempt_terminal(struct md_fd_attempt *a,int fd) {
    if (a->table) retire_attempt(a,fd);
}
static const struct md_fd_pending_mark *marked_slot(const struct md_fd_origins *t,int fd) {
    for (struct md_fd_pending_mark *m=t->marks;m;m=m->next)
        if (mark_bit(m,fd)) return m;
    return NULL;
}
int md_fd_flags_direct(struct md_fd_origins *t,int fd) {
    if (!md_fd_origins_sole_owner(t)) return 0;
    if (!t->mark_epoch) return 1;
    pthread_mutex_lock(&t->lock);
    int direct=!marked_slot(t,fd);
    pthread_mutex_unlock(&t->lock);
    return direct;
}
/* A native producer may reuse a dead allocator's slot without a receipt.
 * While the survivor is still returning, its result already identifies
 * the installed file. Do not retire the attempt or wait for the caller:
 * the final receipt still owns the physical F_SETFD. */
static unsigned mark_plan(const struct md_fd_origins *t,const struct md_fd_pending_mark *m) {
    if (confirmed(m)) return 1;
    unsigned unknown=0,eligible=0;
    for (const struct md_fd_attempt *a=t->oldest;a;a=a->next) {
        int result=live_result(a);
        if (result==m->fd) return a->epoch<m->epoch;
        if (result<0) {
            ++unknown;
            if (a->epoch<m->epoch) eligible=1;
        }
    }
    /* A younger attempt cannot own this mark but can occupy a reservation
     * elsewhere. Include it when sizing the caller's reservation census. */
    return eligible ? 1+unknown : 0;
}
unsigned md_fd_mark_read(const struct md_fd_order *turn,int fd) {
    if (fd<0 || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return 0;
    struct md_fd_origins *t=turn->table;
    /* Only the supervisor starts batches. A published bit can outlive
     * the last active attempt; never inspect the list without its lock. */
    if (!t->mark_epoch) return 0;
    pthread_mutex_lock(&t->lock);
    const struct md_fd_pending_mark *m=marked_slot(t,fd);
    unsigned marked=m ? mark_plan(t,m) : 0;
    pthread_mutex_unlock(&t->lock);
    return marked;
}
static size_t copy_marks(const struct md_fd_order *turn,int *numbers,size_t capacity,int sizing) {
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return 0;
    struct md_fd_origins *t=turn->table;
    if (!t->mark_epoch) return 0;
    size_t count=0;
    pthread_mutex_lock(&t->lock);
    for (struct md_fd_pending_mark *m=t->marks;m;m=m->next) {
        if (!sizing && mark_plan(t,m)!=1) continue;
        uint64_t bits=m->state==MARK_INSTALLED ? m->bits : 1;
        if (!numbers) { count+=__builtin_popcountll(bits); continue; }
        for (;bits;bits&=bits-1) {
            if (count<capacity) numbers[count]=m->fd+__builtin_ctzll(bits);
            ++count;
        }
    }
    pthread_mutex_unlock(&t->lock);
    return count;
}
size_t md_fd_copy_capacity(const struct md_fd_order *turn) {
    return copy_marks(turn,NULL,0,1);
}
size_t md_fd_copy_marks(const struct md_fd_order *turn,int *numbers,size_t capacity) {
    return copy_marks(turn,numbers,capacity,0);
}
void md_fd_mark_replaced(const struct md_fd_order *turn,int fd) {
    if (fd<0 || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    update_marks(t,fd,MD_FD_ALLOCATED,NULL);
    pthread_mutex_unlock(&t->lock);
}
int md_fd_mark_below(const struct md_fd_order *turn,int before,enum md_fd_mark_evidence evidence) {
    if (before<0 || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return -1;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    if (evidence==MD_FD_MARK_FREE) update_marks(t,before,MD_FD_ALLOCATED,NULL);
    struct md_fd_pending_mark *next=NULL;
    for (struct md_fd_pending_mark *m=t->marks;m;m=m->next) {
        if (m->fd==before && m->state==MARK_RECHECKING)
            m->state=evidence==MD_FD_MARK_RESERVED ? MARK_CERTAIN : MARK_AMBIGUOUS;
        if (!confirmed(m) && m->fd<before && (!next || m->fd>next->fd)) next=m;
    }
    /* A still-reserved slot is evidence only if every possible allocator
     * predates the mark. The turn excludes new attempts. A terminal exit
     * during the probe invalidates RECHECKING in update_marks(). */
    if (next) next->state=t->newest && t->newest->epoch<next->epoch ? MARK_RECHECKING : MARK_AMBIGUOUS;
    int number=next ? next->fd : -1;
    pthread_mutex_unlock(&t->lock);
    return number;
}
int md_fd_mark_prepare(const struct md_fd_order *turn,int fd) {
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING || fd<0) return -EINVAL;
    struct md_fd_origins *t=turn->table;
    if (!t->oldest) return -EOPNOTSUPP;
    struct md_fd_pending_mark *m=malloc(sizeof(*m));
    if (!m) return -ENOMEM;
    /* Date the batch at staging, so a terminal cancellation during the
     * mark also invalidates its evidence. No admission can split a batch. */
    if (!t->staged) {
        ++t->mark_epoch;
        t->batch_cancelled=0;
    }
    *m=(struct md_fd_pending_mark){.next=t->staged,.fd=fd,.epoch=t->mark_epoch};
    t->staged=m;
    return 0;
}
void md_fd_marks_finish(const struct md_fd_order *turn,int commit) {
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return;
    struct md_fd_origins *t=turn->table;
    if (!t->staged) return;
    pthread_mutex_lock(&t->lock);
    while (t->staged) {
        struct md_fd_pending_mark *m=t->staged;
        t->staged=m->next;
        if (commit && (t->oldest || m->state==MARK_INSTALLED)) {
            update_marks(t,m->fd,MD_FD_SELECTED,NULL);
            if (m->state!=MARK_INSTALLED) {
                m->state=t->batch_cancelled ? MARK_AMBIGUOUS : MARK_CERTAIN;
                m->losses=t->batch_cancelled;
            }
            m->next=t->marks; t->marks=m;
        } else free(m);
    }
    pthread_mutex_unlock(&t->lock);
}
static int ensure_buckets(struct md_fd_origins *t) {
    if (!t->buckets) t->buckets=calloc(BUCKETS,sizeof(*t->buckets));
    return !!t->buckets;
}
struct md_fd_origins *md_fd_origins_fork(struct md_fd_origins *t, int shared) {
    if (!t) { errno=EINVAL; return NULL; }
    if (shared) {
        change_owners(t,1);
        return md_fd_origins_pin(t);
    }
    struct md_fd_origins *copy=md_fd_origins_new();
    if (!copy) return NULL;
    int error=0;
    pthread_mutex_lock(&t->lock);
    if (t->buckets) for (unsigned i=0;i<BUCKETS && !error;++i) {
        for (struct md_fd_origin_entry *p=t->buckets[i];p;p=p->next) {
            struct md_fd_origin_entry *entry=ensure_buckets(copy) ? malloc(sizeof(*entry)) : NULL;
            if (!entry) { error=-ENOMEM; break; }
            *entry=*p; entry->object=md_fd_object_retain(p->object);
            entry->channel=md_fd_channel_retain(p->channel);
            entry->loan=p->loan ? loan_slot_new(p->loan->owner) : NULL;
            if (p->loan && !entry->loan) {
                entry->next=NULL; dispose(entry); error=-ENOMEM; break;
            }
            entry_link(copy,entry);
            entry->next=copy->buckets[i]; copy->buckets[i]=entry;
        }
    }
    pthread_mutex_unlock(&t->lock);
    if (error) { md_fd_origins_release(copy); errno=-error; return NULL; }
    return copy;
}
struct md_fd_origins *md_fd_origins_unshare_prepare(struct md_fd_origins *t) {
    return md_fd_origins_fork(t,md_fd_origins_sole_owner(t));
}
static struct md_fd_origin_entry **slot(struct md_fd_origins *t, int fd) {
    struct md_fd_origin_entry **p=&t->buckets[(unsigned)fd%BUCKETS];
    while (*p && (*p)->fd!=fd) p=&(*p)->next;
    return p;
}
static struct md_fd_origin_entry *existing(struct md_fd_origins *t,int fd) {
    return fd>=0 && (t->occupied&(UINT64_C(1)<<md_fd_group((unsigned)fd))) ? *slot(t,fd) : NULL;
}
int md_fd_origins_untracked(struct md_fd_origins *t,int fd) {
    if (fd<0 || !md_fd_origins_sole_owner(t)) return 0;
    pthread_mutex_lock(&t->lock);
    int untracked=!existing(t,fd) && !marked_slot(t,fd);
    pthread_mutex_unlock(&t->lock);
    return untracked;
}
static void changed(struct md_fd_origins *t) {
    /* Saturation must invalidate discovery, not allow an ABA after wrapping. */
    if (t->generation!=UINT64_MAX) ++t->generation;
}
int md_fd_journal_prepare(struct md_fd_pending_mark **out,const int *numbers,unsigned count,
        unsigned first,unsigned last) {
    if (*out || !count || !numbers) return -EINVAL;
    struct md_fd_pending_mark *head=NULL;
    int previous=-1,error=-EINVAL;
    for (unsigned i=0;i<count;++i) {
        int fd=numbers[i];
        if (fd<=previous || fd>=INT_MAX || (unsigned)fd<first || (unsigned)fd>last) goto fail;
        if (!head || fd-head->fd>=64) {
            struct md_fd_pending_mark *m=malloc(sizeof(*m));
            if (!m) { error=-ENOMEM; goto fail; }
            *m=(struct md_fd_pending_mark){.next=head,.state=MARK_INSTALLED,.fd=fd};
            head=m;
        }
        head->bits|=UINT64_C(1)<<(fd-head->fd);
        previous=fd;
    }
    *out=head;
    return 0;
fail:
    while (head) {
        struct md_fd_pending_mark *m=head;
        head=m->next; free(m);
    }
    return error;
}
void md_fd_journal_finish(const struct md_fd_order *turn,struct md_fd_pending_mark **journal,
        enum md_fd_journal_result result) {
    if (!*journal) return;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    if (result==MD_FD_INTERRUPTED && !t->mark_epoch) ++t->mark_epoch;
    if (result!=MD_FD_ROLLED_BACK) changed(t);
    struct md_fd_pending_mark *retain=NULL;
    while (*journal) {
        struct md_fd_pending_mark *m=*journal;
        *journal=m->next;
        if (result!=MD_FD_ROLLED_BACK) {
            for (uint64_t bits=m->bits;bits;bits&=bits-1) {
                int fd=m->fd+__builtin_ctzll(bits);
                if (t->marks) update_marks(t,fd,MD_FD_SELECTED,NULL);
                struct md_fd_origin_entry *e=existing(t,fd);
                if (e) e->flags|=FD_CLOEXEC;
            }
        }
        if (result==MD_FD_INTERRUPTED) { m->next=retain; retain=m; }
        else free(m);
    }
    /* Avoid rescanning this batch while replacing older marks. */
    while (retain) {
        struct md_fd_pending_mark *m=retain;
        retain=m->next; m->next=t->marks; t->marks=m;
    }
    pthread_mutex_unlock(&t->lock);
}
int md_fd_origins_observe(struct md_fd_origins *t,int fd,struct md_fd_observation *out) {
    if (!t || !out) return -EINVAL;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *e=t->buckets && fd>=0 ? *slot(t,fd) : NULL;
    int error=t->generation==UINT64_MAX ? -EOVERFLOW : e && e->uncertain ? -ESTALE : 0;
    if (!error) *out=(struct md_fd_observation){md_fd_object_selectors(e ? e->object : NULL),t->generation};
    pthread_mutex_unlock(&t->lock); return error;
}
int md_fd_origins_validate(const struct md_fd_order *turn,uint64_t generation) {
    if (!turn || !turn->table || !generation) return -EINVAL;
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return -EBUSY;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    /* A guest-local close changes slot identity without another publication.
     * Crossing a grant invalidates optimistic observations once, even if
     * the next owner revoked it before it was consumed. */
    if (t->close_offered) { changed(t); t->close_offered=0; }
    int error=t->generation==UINT64_MAX ? -EOVERFLOW : t->generation!=generation ? -EAGAIN : 0;
    pthread_mutex_unlock(&t->lock); return error;
}
static int describe_entry(const struct md_fd_origin_entry *e,struct md_fd_native *out) {
    if (!e || !e->object || e->uncertain || e->loan || e->channel || e->native_io) return 0;
    struct md_fs_anchor *origin=md_fs_anchor_direct(e->object);
    *out=(struct md_fd_native){.kind=md_fs_anchor_kind(origin),.flags=e->flags,.origin=origin};
    return 1;
}
int md_fd_origins_describe(const struct md_fd_order *turn,int fd,struct md_fd_native *out) {
    if (!turn || !turn->table || !out || fd<0 || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return 0;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    int known=describe_entry(existing(t,fd),out);
    pthread_mutex_unlock(&t->lock); return known;
}
int md_fd_origins_matches_native(struct md_fd_origins *t,int fd,const struct md_fs_anchor *origin) {
    if (!t || fd<0 || !origin) return 0;
    struct md_fd_native slot;
    pthread_mutex_lock(&t->lock);
    /* Only a pin held since the observation excludes inode reuse. A new
     * annotation can establish its own identity, not continuity with a
     * pinless predecessor. Dup and fork retain the exact annotation. */
    int match=describe_entry(existing(t,fd),&slot) && (slot.origin==origin
        || (md_fs_anchor_fd(origin)>=0 && md_fs_anchor_same(slot.origin,origin)
            && md_fs_anchor_status_difference(origin)==md_fs_anchor_status_difference(slot.origin)));
    pthread_mutex_unlock(&t->lock); return match;
}
int md_fd_origins_native(const struct md_fd_order *turn,int fd,struct md_fd_native *out) {
    struct md_fd_native slot;
    if (!md_fd_origins_describe(turn,fd,&slot) || !slot.origin) return 0;
    if (out) *out=slot;
    return 1;
}
static int native_data(const struct md_fd_origin_entry *e,struct md_fd_native *out) {
    if (e->native_io) return e->native_io>0;
    /* Anonymous-pipe ownership supplies metadata only. Byte transfer, EOF,
     * blocking and restart semantics belong entirely to its native OFD. */
    struct md_fd_native slot;
    if (!describe_entry(e,&slot)) return 0;
    if (slot.kind!=S_IFREG) return md_descriptor_inode_is(e->object);
    if (out) *out=slot;
    return 1;
}
static int native_io(const struct md_fd_order *turn,pid_t actor,int fd,struct md_fd_native *out,int table_only) {
    if (out) *out=(struct md_fd_native){0};
    if (fd<0 || !md_fd_origins_exclusive(turn)) return 0;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *e=existing(t,fd);
    int native=e ? native_data(e,out) : table_only && !marked_slot(t,fd);
    int probe=!e && !table_only && actor>0;
    pthread_mutex_unlock(&t->lock);
    if (!probe) return native;
    /* The sole owner is stopped for both observations. Opening even an
     * O_PATH pin here can emit inotify events on an ordinary file. */
    struct stat st;
    if (md_task_descriptor_stat(actor,fd,&st)) return 0;
    if (!(st.st_mode&S_IFMT)) {
        char path[64],name[32];
        static const char prefix[]="anon_inode:";
        md_descriptor_path(path,actor,fd);
        ssize_t size=readlink(path,name,sizeof(name));
        native=size>=(ssize_t)sizeof(prefix)-1 && !memcmp(name,prefix,sizeof(prefix)-1);
    }
    e=calloc(1,sizeof(*e));
    if (!e) return native;
    e->fd=fd; e->native_io=native ? 1 : -1;
    pthread_mutex_lock(&t->lock);
    if (ensure_buckets(t)) {
        struct md_fd_origin_entry **p=slot(t,fd);
        if (!*p) { entry_link(t,e); *p=e; e=NULL; }
        else native=native_data(*p,out);
    }
    pthread_mutex_unlock(&t->lock);
    free(e);
    return native;
}
int md_fd_origins_native_io(const struct md_fd_order *turn,pid_t actor,int fd,struct md_fd_native *out) {
    return native_io(turn,actor,fd,out,0);
}
int md_fd_origins_table_io(const struct md_fd_order *turn,int fd,struct md_fd_native *out) {
    return native_io(turn,0,fd,out,1);
}
int md_fd_origins_close_untracked(const struct md_fd_order *turn,int number) {
    if (!md_fd_origins_exclusive(turn)) return 0;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry **p=t->buckets && number>=0 ? slot(t,number) : NULL;
    struct md_fd_origin_entry *hint=p && *p && (*p)->native_io ? *p : NULL;
    if (hint) { entry_unlink(t,hint); *p=hint->next; }
    int empty=(number<0 || !p || !*p || hint) && !marked_slot(t,number);
    if (empty) changed(t);
    pthread_mutex_unlock(&t->lock);
    free(hint); return empty;
}
static unsigned verifiable_kind(const struct md_fd_origin_entry *e) {
    return e && !e->loan && !e->channel && !e->uncertain && !e->native_io
        ? md_fs_anchor_carrier_kind(e->object) : 0;
}
static int absence_locked(struct md_fd_origins *t,int source,int destination,struct md_fd_absence *out) {
    int empty=!existing(t,source) && !existing(t,destination);
    if (empty) {
        /* Marks can own otherwise untracked slots. A carrier check cannot
         * prove them absent, even when some other FD in the group is known. */
        uint64_t marked=0;
        for (const struct md_fd_pending_mark *m=t->marks;m;m=m->next) {
            if (mark_bit(m,source) || mark_bit(m,destination)) return 0;
            uint64_t bits=m->state==MARK_INSTALLED ? m->bits : 1;
            for (;bits;bits&=bits-1)
                marked|=UINT64_C(1)<<md_fd_group((unsigned)m->fd+__builtin_ctzll(bits));
        }
        *out=(struct md_fd_absence){.occupied=t->occupied|marked,.source=source,.result=destination};
        /* Bound publication work independently of table size. A grouped,
         * occupied high slot remains with the ordinary mutation owner. */
        uint32_t slots=(uint32_t)(t->occupied&~marked);
        while (slots) {
            unsigned n=(unsigned)__builtin_ctz(slots);
            slots&=slots-1;
            unsigned kind=verifiable_kind(*slot(t,(int)n));
            if (!kind) continue;
            out->checkable|=UINT64_C(1)<<n;
            out->carrier_kinds|=md_fd_kind_bit(kind);
        }
    }
    return empty;
}
int md_fd_origins_absence(const struct md_fd_order *turn,int source,int destination,struct md_fd_absence *out) {
    if (!out || source<0 || destination<0 || !md_fd_origins_exclusive(turn)) return 0;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    int empty=absence_locked(t,source,destination,out);
    pthread_mutex_unlock(&t->lock);
    return empty;
}
int md_fd_origins_native_poll(const struct md_fd_order *turn) {
    if (!turn || !turn->table || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return 0;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    int native=!t->readiness;
    pthread_mutex_unlock(&t->lock); return native;
}
int md_fd_origins_native_poll_vector(const struct md_fd_order *turn,const struct pollfd *items,size_t count) {
    if (!turn || !turn->table || (count && !items)
            || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return 0;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    int native=1;
    if (t->readiness && t->buckets) for (size_t i=0;i<count;++i) {
        if (items[i].fd<0) continue;
        struct md_fd_origin_entry *e=*slot(t,items[i].fd);
        if (e && md_fd_object_has_readiness(e->object)) { native=0; break; }
    }
    pthread_mutex_unlock(&t->lock); return native;
}
struct md_fd_object *md_fd_origins_object(struct md_fd_origins *t, int fd, unsigned *flags) {
    if (flags) *flags=0;
    if (!t || fd<0) return NULL;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *entry=t->buckets ? *slot(t,fd) : NULL;
    struct md_fd_object *origin=entry ? md_fd_object_retain(entry->object) : NULL;
    if (entry && !entry->native_io && flags) *flags=entry->flags;
    pthread_mutex_unlock(&t->lock); return origin;
}
struct md_fs_anchor *md_fd_origins_get(struct md_fd_origins *t, int fd, unsigned *flags) {
    struct md_fd_object *object=md_fd_origins_object(t,fd,flags);
    struct md_fs_anchor *anchor=md_fs_anchor_retain(md_fs_anchor_from_object(object));
    md_fd_object_release(object);
    return anchor;
}
int md_fd_origins_capture(struct md_fd_origins *t, const int *fds, unsigned count,
        struct md_fs_anchor **origins) {
    if (!t || (count && (!fds || !origins))) return -EINVAL;
    for (unsigned i=0;i<count;++i) if (fds[i]<-1) return -EINVAL;
    pthread_mutex_lock(&t->lock);
    for (unsigned i=0;i<count;++i) {
        struct md_fd_origin_entry *e=t->buckets && fds[i]>=0 ? *slot(t,fds[i]) : NULL;
        origins[i]=e ? md_fs_anchor_retain(md_fs_anchor_from_object(e->object)) : NULL;
    }
    pthread_mutex_unlock(&t->lock); return 0;
}
int md_fd_origins_capture_objects(struct md_fd_origins *t, const int *fds, unsigned count,
        struct md_fd_object **objects) {
    if (!t || (count && (!fds || !objects))) return -EINVAL;
    for (unsigned i=0;i<count;++i) if (fds[i]<-1) return -EINVAL;
    pthread_mutex_lock(&t->lock);
    for (unsigned i=0;i<count;++i) {
        struct md_fd_origin_entry *e=t->buckets && fds[i]>=0 ? *slot(t,fds[i]) : NULL;
        objects[i]=e ? md_fd_object_retain(e->object) : NULL;
    }
    pthread_mutex_unlock(&t->lock); return 0;
}
int md_fd_origins_aliases(const struct md_fd_order *turn,const struct md_fd_object *object,
        int *numbers,unsigned capacity,unsigned *count) {
    if (!turn || !turn->table || !object || !count || (capacity && !numbers)) return -EINVAL;
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return -EBUSY;
    struct md_fd_origins *t=turn->table;
    unsigned found=0;
    int number=-1;
    pthread_mutex_lock(&t->lock);
    if (t->buckets) for (unsigned i=0;i<BUCKETS;++i)
        for (struct md_fd_origin_entry *e=t->buckets[i];e;e=e->next) if (e->object==object) {
            if (e->uncertain) { pthread_mutex_unlock(&t->lock); return -ESTALE; }
            number=e->fd;
            ++found;
        }
    *count=found;
    int error=numbers && found>capacity ? -ENOSPC : 0;
    if (!error && numbers && found==1) *numbers=number;
    if (!error && numbers && found>1) {
        unsigned n=0;
        for (unsigned i=0;i<BUCKETS;++i)
            for (struct md_fd_origin_entry *e=t->buckets[i];e;e=e->next)
                if (e->object==object) numbers[n++]=e->fd;
    }
    pthread_mutex_unlock(&t->lock); return error;
}
static struct md_fd_origin_entry *prepare_entry(struct md_fd_origins *t,unsigned flags) {
    struct md_fd_origin_entry *entry=calloc(1,sizeof(*entry));
    if (!entry) return NULL;
    pthread_mutex_lock(&t->lock);
    int ready=ensure_buckets(t);
    pthread_mutex_unlock(&t->lock);
    if (!ready) { free(entry); return NULL; }
    entry->flags=flags;
    return entry;
}
static int prepare(struct md_fd_origins *t, struct md_fd_object *origin, struct md_fd_channel *channel, unsigned flags,
        struct md_fd_origin_update *out) {
    *out=(struct md_fd_origin_update){0};
    if (!t || (flags & ~FD_CLOEXEC)) return -EINVAL;
    struct md_fd_origin_entry *entry=NULL;
    if (origin || channel) {
        entry=prepare_entry(t,flags);
        if (!entry) return -ENOMEM;
        entry->object=md_fd_object_retain(origin);
        entry->channel=md_fd_channel_retain(channel);
    }
    out->table=md_fd_origins_pin(t); out->entry=entry; return 0;
}
int md_fd_origins_prepare(struct md_fd_origins *t, struct md_fs_anchor *origin, unsigned flags,
        struct md_fd_origin_update *out) {
    return prepare(t,md_fs_anchor_object(origin),NULL,flags,out);
}
int md_fd_origins_prepare_object(struct md_fd_origins *t, struct md_fd_object *object, unsigned flags,
        struct md_fd_origin_update *out) {
    return prepare(t,object,NULL,flags,out);
}
int md_fd_origins_prepare_channel(struct md_fd_origins *t, struct md_fd_channel *channel, unsigned flags,
        struct md_fd_origin_update *out) {
    if (!channel) { *out=(struct md_fd_origin_update){0}; return -EINVAL; }
    return prepare(t,NULL,channel,flags,out);
}
int md_fd_origins_reserve_slot(struct md_fd_origin_update *update,unsigned flags) {
    if (!update || !update->table || update->entry || (flags&~FD_CLOEXEC)) return -EINVAL;
    update->entry=prepare_entry(update->table,flags);
    return update->entry ? 0 : -ENOMEM;
}
static int prepare_loan(struct md_fd_origin_update *update,struct md_fd_loan *loan,int temporary) {
    if (!update || !md_fd_loan_active_in(loan,update->table)) return -EINVAL;
    if (temporary && !update->entry) {
        int error=md_fd_origins_reserve_slot(update,FD_CLOEXEC);
        if (error) return error;
    }
    if (!update->entry || update->entry->loan
            || (temporary && !(update->entry->flags&FD_CLOEXEC))) return -EINVAL;
    update->entry->loan=loan_slot_new(loan);
    return update->entry->loan ? 0 : -ENOMEM;
}
int md_fd_origins_prepare_loan(struct md_fd_origin_update *update,struct md_fd_loan *loan) {
    return prepare_loan(update,loan,1);
}
int md_fd_origins_prepare_custody(struct md_fd_origin_update *update,struct md_fd_loan *loan,
        const struct md_fd_order *turn) {
    if (!update || !turn || turn->table!=update->table || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING)
        return -EBUSY;
    return prepare_loan(update,loan,0);
}
void md_fd_origins_release_custody(struct md_fd_origin_update *update) {
    if (!update || !update->entry || !update->entry->loan) return;
    md_fd_loan_release(update->entry->loan->owner);
    free(update->entry->loan); update->entry->loan=NULL;
    if (!update->entry->object && !update->entry->channel) {
        free(update->entry); update->entry=NULL;
    }
}
int md_fd_origins_has_loans(struct md_fd_origins *t) {
    return t && atomic_load_explicit(&t->loans,memory_order_acquire)!=0;
}
int md_fd_origins_sole_owner(const struct md_fd_origins *t) {
    return t && atomic_load_explicit(&t->owners,memory_order_relaxed)==1;
}
int md_fd_origins_exclusive(const struct md_fd_order *turn) {
    return turn && md_fd_order_state(turn)==MD_RESOURCE_ORDER_RUNNING
        && md_fd_origins_sole_owner(turn->table);
}
static int loan_find(const struct md_fd_order *turn,unsigned first,unsigned last,
        int expired,int *number,struct md_fd_loan **owner) {
    if (!turn || !turn->table || !number || first>last || (owner && *owner)) return -EINVAL;
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return -EBUSY;
    struct md_fd_origins *t=turn->table;
    int result=0; *number=-1;
    pthread_mutex_lock(&t->lock);
    for (struct md_fd_loan_slot *slot=t->loan_head;slot;slot=slot->next) {
        struct md_fd_origin_entry *e=slot->entry;
        if ((unsigned)e->fd<first || (unsigned)e->fd>last) continue;
        if (expired && md_fd_loan_active_in(slot->owner,t)) continue;
        result=e->uncertain ? -ESTALE : 1;
        if (result==1) {
            *number=e->fd;
            if (owner) *owner=loan_retain(slot->owner);
        }
        break;
    }
    pthread_mutex_unlock(&t->lock); return result;
}
int md_fd_origins_loan_next(const struct md_fd_order *turn,int *number) {
    return loan_find(turn,0,UINT_MAX,1,number,NULL);
}
int md_fd_origins_loan_range(const struct md_fd_order *turn,unsigned first,unsigned last,
        int *number,struct md_fd_loan **owner) {
    if (!owner) return -EINVAL;
    return loan_find(turn,first,last,0,number,owner);
}
int md_fd_origins_loan_matches(const struct md_fd_order *turn,int number,const struct md_fd_loan *loan) {
    if (!turn || !turn->table || !loan || number<0) return -EINVAL;
    if (md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING) return -EBUSY;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *e=t->buckets ? *slot(t,number) : NULL;
    int result=!e || !e->loan || e->loan->owner!=loan ? 0 : e->uncertain ? -ESTALE : 1;
    pthread_mutex_unlock(&t->lock); return result;
}
int md_fd_origins_prepare_copy(struct md_fd_origins *t, int source, unsigned flags,
        struct md_fd_origin_update *out) {
    *out=(struct md_fd_origin_update){0};
    if (!t || (flags&~FD_CLOEXEC)) return -EINVAL;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *e=existing(t,source);
    struct md_fd_object *object=md_fd_object_retain(e ? e->object : NULL);
    struct md_fd_channel *channel=md_fd_channel_retain(e ? e->channel : NULL);
    int uncertain=e && e->uncertain;
    pthread_mutex_unlock(&t->lock);
    /* A binding copied within this table already has buckets. Transfer the
     * snapshot references once; never allocate under the metadata lock. */
    struct md_fd_origin_entry *copy=NULL;
    if (object || channel) {
        copy=calloc(1,sizeof(*copy));
        if (!copy) { md_fd_object_release(object); md_fd_channel_release(channel); return -ENOMEM; }
        copy->object=object; copy->channel=channel; copy->flags=flags; copy->uncertain=uncertain;
    }
    out->table=md_fd_origins_pin(t); out->entry=copy; return 0;
}
void md_fd_origins_channel_pending(struct md_fd_origin_update *update,int number) {
    /* A queued right is not yet a receipt. On cancellation the next table
     * owner must observe this slot, even if the original task died. */
    update->entry->uncertain=1;
    md_fd_origins_finish(update,number);
}
int md_fd_origins_channel(struct md_fd_origins *t, int *number, struct md_fd_channel **out) {
    if (!t || !number || !out || *out) return -EINVAL;
    struct md_fd_channel *channel=NULL; *number=-1;
    int uncertain=0;
    pthread_mutex_lock(&t->lock);
    if (t->buckets) for (unsigned i=0;i<BUCKETS && !channel;++i)
        for (struct md_fd_origin_entry *e=t->buckets[i];e;e=e->next)
            if (e->channel) {
                if (e->uncertain) uncertain=1;
                else { channel=md_fd_channel_retain(e->channel); *number=e->fd; break; }
            }
    pthread_mutex_unlock(&t->lock); *out=channel;
    return !channel && uncertain ? -ESTALE : 0;
}
static struct md_fd_origin_entry *install(struct md_fd_origins *t,
        struct md_fd_origin_entry *entry, int fd,enum md_fd_destination destination) {
    changed(t);
    if (t->marks) {
        if (destination!=MD_FD_EXISTING) update_marks(t,fd,destination,NULL);
        else if (entry) {
            const struct md_fd_pending_mark *m=marked_slot(t,fd);
            if (m && confirmed(m)) entry->flags|=FD_CLOEXEC;
        }
    }
    if (!t->buckets) return NULL;
    struct md_fd_origin_entry **p=slot(t,fd), *retired=*p;
    if (retired) entry_unlink(t,retired);
    if (entry) {
        entry->fd=fd; entry_link(t,entry); entry->next=retired ? retired->next : NULL; *p=entry;
        if (entry->object && entry->object->type->published)
            entry->object->type->published(entry->object);
    } else if (retired) *p=retired->next;
    if (retired) retired->next=NULL;
    return retired;
}
int md_fd_origins_channel_candidate(struct md_fd_origins *t, int *number, struct md_fd_channel **out) {
    if (!t || !number || !out || *out) return -EINVAL;
    *number=-1;
    pthread_mutex_lock(&t->lock);
    if (t->buckets) for (unsigned i=0;i<BUCKETS && !*out;++i)
        for (struct md_fd_origin_entry *e=t->buckets[i];e;e=e->next)
            if (e->channel && e->uncertain) { *out=md_fd_channel_retain(e->channel); *number=e->fd; break; }
    pthread_mutex_unlock(&t->lock);
    return *out ? 0 : -ESTALE;
}
int md_fd_origins_channel_resolve(struct md_fd_origins *t, int number, struct md_fd_channel *channel,
        int same, unsigned flags) {
    if (!t || number<0 || !channel || (same!=0 && same!=1) || (flags&~FD_CLOEXEC)) return -EINVAL;
    struct md_fd_origin_entry *retired=NULL;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *e=t->buckets ? *slot(t,number) : NULL;
    int error=!e || !e->uncertain || e->channel!=channel ? -ESTALE : 0;
    if (!error) {
        if (same) { e->uncertain=0; e->flags=flags; changed(t); }
        else retired=install(t,NULL,number,MD_FD_SELECTED);
    }
    pthread_mutex_unlock(&t->lock); dispose(retired); return error;
}
int md_fd_origins_recheck(const struct md_fd_order *turn,pid_t actor,int number) {
    if (number<0 || !md_fd_origins_exclusive(turn)) return -EINVAL;
    struct md_fd_origins *t=turn->table;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *e=existing(t,number);
    unsigned expected=verifiable_kind(e);
    pthread_mutex_unlock(&t->lock);
    if (!e) return 0;
    if (!expected) return -ESTALE;
    struct stat st;
    int error=md_task_descriptor_stat(actor,number,&st);
    if (error) return error;
    if ((st.st_mode&S_IFMT)==expected) return -ESTALE;
    /* The turn protects the entry across the kernel observation. A caller's
     * numeric receipt alone can never erase live provenance or a provider. */
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *retired=install(t,NULL,number,MD_FD_SELECTED);
    pthread_mutex_unlock(&t->lock);
    dispose(retired); return 0;
}
void md_fd_origins_commit(struct md_fd_origin_update *update,int result_fd,enum md_fd_destination destination,
        struct md_fd_closed *closed,
        const struct md_fd_order *turn,int source,struct md_fd_absence *view) {
    struct md_fd_origins *t=update->table;
    struct md_fd_origin_entry *retired=update->entry;
    if (view) view->source=-1;
    if (t && result_fd>=0) {
        int inspect=view && !update->entry && source>=0 && turn && turn->table==t && md_fd_origins_exclusive(turn);
        pthread_mutex_lock(&t->lock);
        retired=install(t,update->entry,result_fd,destination);
        if (inspect) absence_locked(t,source,result_fd,view);
        pthread_mutex_unlock(&t->lock);
    }
    *update=(struct md_fd_origin_update){0};
    collect_closed(retired,result_fd>=0 ? closed : NULL); md_fd_origins_unpin(t);
}
void md_fd_origins_finish_closed(struct md_fd_origin_update *update,int result_fd,struct md_fd_closed *closed) {
    md_fd_origins_commit(update,result_fd,MD_FD_SELECTED,closed,NULL,-1,NULL);
}
void md_fd_origins_finish(struct md_fd_origin_update *update,int result_fd) {
    md_fd_origins_commit(update,result_fd,MD_FD_ALLOCATED,NULL,NULL,-1,NULL);
}
void md_fd_origins_adopt(struct md_fd_origin_update *update,int fd,unsigned flags) {
    if (update->entry) update->entry->flags=flags;
    md_fd_origins_commit(update,fd,MD_FD_EXISTING,NULL,NULL,-1,NULL);
}
void md_fd_origins_abandon(struct md_fd_origin_update *update) {
    if (update->table) {
        pthread_mutex_lock(&update->table->lock);
        changed(update->table);
        pthread_mutex_unlock(&update->table->lock);
    }
    struct md_fd_object *object=update->entry ? update->entry->object : NULL;
    if (object && object->type->alias_lost) object->type->alias_lost(object);
    md_fd_origins_finish(update,-1);
}
int md_fd_origins_prepare_batch(struct md_fd_origins *t, struct md_fd_object *const *origins,
        unsigned flags, unsigned count, struct md_fd_origin_update *updates) {
    if (!t || (flags & ~FD_CLOEXEC) || (count && (!origins || !updates))) return -EINVAL;
    for (unsigned i=0;i<count;++i) updates[i]=(struct md_fd_origin_update){0};
    for (unsigned i=0;i<count;++i) {
        int error=md_fd_origins_prepare_object(t,origins[i],flags,updates+i);
        if (error) {
            for (unsigned j=0;j<i;++j) md_fd_origins_finish(updates+j,-1);
            return error;
        }
    }
    return 0;
}
int md_fd_origins_finish_batch(struct md_fd_origin_update *updates, unsigned count,
        const int *fds, unsigned received) {
    if (received>count || (count && !updates) || (received && !fds)) return -EINVAL;
    if (!count) return 0;
    struct md_fd_origins *t=updates[0].table;
    if (!t) return -EINVAL;
    for (unsigned i=0;i<count;++i) if (updates[i].table!=t) return -EINVAL;
    if (!md_fd_numbers_distinct(fds,received)) return -EPROTO;
    struct md_fd_origin_entry *retired=NULL;
    pthread_mutex_lock(&t->lock);
    for (unsigned i=0;i<count;++i) {
        struct md_fd_origin_entry *old=i<received ? install(t,updates[i].entry,fds[i],MD_FD_ALLOCATED) : updates[i].entry;
        if (old) { old->next=retired; retired=old; }
        updates[i]=(struct md_fd_origin_update){0};
    }
    pthread_mutex_unlock(&t->lock);
    dispose(retired);
    for (unsigned i=0;i<count;++i) md_fd_origins_unpin(t);
    return 0;
}
int md_fd_origins_retire_slot(struct md_fd_origins *t,int fd,struct md_fd_closed *closed) {
    if (!t || fd<0) return -EINVAL;
    pthread_mutex_lock(&t->lock);
    struct md_fd_origin_entry *retired=install(t,NULL,fd,MD_FD_SELECTED);
    pthread_mutex_unlock(&t->lock);
    collect_closed(retired,closed);
    return 0;
}
int md_fd_origins_set_flags(struct md_fd_origins *t, int fd, unsigned flags) {
    if (!t || fd<0 || (flags & ~FD_CLOEXEC)) return -EINVAL;
    pthread_mutex_lock(&t->lock);
    if (t->marks) update_marks(t,fd,MD_FD_SELECTED,NULL);
    struct md_fd_origin_entry *entry=t->buckets ? *slot(t,fd) : NULL;
    if (entry) entry->flags=flags;
    changed(t);
    pthread_mutex_unlock(&t->lock); return 0;
}
enum retirement { RETIRE_CLOSE, RETIRE_CLOEXEC, RETIRE_UNCERTAIN };
static void remove_entries(struct md_fd_origins *t,unsigned first,unsigned last,enum retirement action,int exec,
        int unchanged_flags,struct md_fd_closed *closed) {
    if (!t) return;
    struct md_fd_origin_entry *retired=NULL;
    pthread_mutex_lock(&t->lock);
    changed(t);
    if (action==RETIRE_CLOSE || (action==RETIRE_UNCERTAIN && unchanged_flags<0)) {
        struct md_fd_pending_mark **p=&t->marks;
        while (*p) {
            struct md_fd_pending_mark *m=*p;
            if (m->state==MARK_INSTALLED) {
                unsigned base=(unsigned)m->fd;
                if (exec) m->bits=0;
                else if (last>=base && first<base+64) {
                    unsigned lo=first>base ? first-base : 0,hi=last-base<63 ? last-base : 63;
                    m->bits&=~((UINT64_MAX<<lo)&(UINT64_MAX>>(63-hi)));
                }
                if (!m->bits) { *p=m->next; free(m); continue; }
            } else if (exec || ((unsigned)m->fd>=first && (unsigned)m->fd<=last)) {
                m->may_have_closed=1;
            }
            p=&m->next;
        }
    }
    /* Short ranges touch only their hash buckets; exec and wide ranges still
     * visit every entry. Collision filtering and retirement remain shared. */
    unsigned count=!exec && last-first<BUCKETS ? last-first+1 : BUCKETS;
    unsigned start=count<BUCKETS ? first%BUCKETS : 0;
    if (t->buckets) for (unsigned n=0;n<count;++n) {
        unsigned i=(start+n)%BUCKETS;
        struct md_fd_origin_entry **p=&t->buckets[i];
        while (*p) {
            struct md_fd_origin_entry *e=*p;
            int selected=exec ? e->native_io || (!e->uncertain && !!(e->flags & FD_CLOEXEC))
                : (unsigned)e->fd>=first && (unsigned)e->fd<=last;
            if (selected && action==RETIRE_UNCERTAIN) {
                /* Flag writes cannot replace a slot. If success and failure
                 * agree, keep its provenance; native IO hints own no flags. */
                if (unchanged_flags>=0 && (e->native_io || (!e->uncertain && e->flags==(unsigned)unchanged_flags))) {
                    p=&e->next; continue;
                }
                if (e->channel || e->loan) { e->uncertain=1; p=&e->next; continue; }
            }
            if (selected && action!=RETIRE_CLOEXEC) {
                entry_unlink(t,e); *p=e->next; e->next=retired; retired=e;
            }
            else { if (selected) e->flags|=FD_CLOEXEC; p=&e->next; }
        }
    }
    pthread_mutex_unlock(&t->lock);
    if (action==RETIRE_UNCERTAIN) for (struct md_fd_origin_entry *e=retired;e;e=e->next)
        if (e->object && e->object->type->alias_lost) e->object->type->alias_lost(e->object);
    collect_closed(retired,action==RETIRE_CLOSE ? closed : NULL);
}
int md_fd_origins_close_collect(struct md_fd_origins *t,unsigned first,unsigned last,int cloexec,struct md_fd_closed *closed) {
    if (!t || first>last) return -EINVAL;
    remove_entries(t,first,last,cloexec ? RETIRE_CLOEXEC : RETIRE_CLOSE,0,-1,closed); return 0;
}
int md_fd_origins_close_range(struct md_fd_origins *t,unsigned first,unsigned last,int cloexec) {
    return md_fd_origins_close_collect(t,first,last,cloexec,NULL);
}
int md_fd_origins_abandon_range(struct md_fd_origins *t, unsigned first, unsigned last) {
    if (!t || first>last) return -EINVAL;
    remove_entries(t,first,last,RETIRE_UNCERTAIN,0,-1,NULL); return 0;
}
int md_fd_origins_abandon_flags(struct md_fd_origins *t,unsigned first,unsigned last,unsigned requested) {
    if (!t || first>last || (requested&~FD_CLOEXEC)) return -EINVAL;
    remove_entries(t,first,last,RETIRE_UNCERTAIN,0,(int)requested,NULL); return 0;
}
void md_fd_origins_exec_collect(struct md_fd_origins *t,struct md_fd_closed *closed) {
    remove_entries(t,0,0,RETIRE_CLOSE,1,-1,closed);
}
void md_fd_origins_exec(struct md_fd_origins *t) { md_fd_origins_exec_collect(t,NULL); }
void md_fd_origins_exit_collect(struct md_fd_origins *t,struct md_fd_closed *closed) {
    if (md_fd_origins_sole_owner(t)) remove_entries(t,0,UINT_MAX,RETIRE_CLOSE,0,-1,closed);
}

int md_fd_order_begin(struct md_fd_origins *t, struct md_fd_order *op, struct md_resource_wakeup *wake) {
    if (!t || !op) return -EINVAL;
    if (op->table) return -EBUSY;
    op->table=md_fd_origins_pin(t);
    int ready=md_resource_order_begin(&t->order,&op->order,wake);
    if (ready<0) { md_fd_origins_unpin(op->table); op->table=NULL; }
    return ready;
}
enum md_resource_order_state md_fd_order_state(const struct md_fd_order *op) {
    return md_resource_order_state(op ? &op->order : NULL);
}
int md_fd_order_start(struct md_fd_order *op) {
    return md_resource_order_start(op ? &op->order : NULL);
}
int md_fd_order_move(struct md_fd_order *from,struct md_fd_order *to) {
    if (!from || !from->table || !to) return -EINVAL;
    if (to->table) return -EBUSY;
    int error=md_resource_order_move(&from->order,&to->order);
    if (!error) { to->table=from->table; from->table=NULL; }
    return error;
}
int md_fd_activation_take(struct md_fd_activation *a,struct md_fd_order *from,int number) {
    if (!a || number<0 || md_fd_order_state(from)!=MD_RESOURCE_ORDER_RUNNING) return -EINVAL;
    int error=md_fd_order_move(from,&a->files);
    if (!error) a->number=number;
    return error;
}
static int retired(struct md_fd_order *op, int result) {
    if (op && !op->order.queue) { md_fd_origins_unpin(op->table); op->table=NULL; }
    return result;
}
int md_fd_order_cancel(struct md_fd_order *op) {
    return retired(op,md_resource_order_cancel(op ? &op->order : NULL));
}
int md_fd_order_complete(struct md_fd_order *op) {
    return retired(op,md_resource_order_complete(op ? &op->order : NULL));
}
int md_fd_order_release(struct md_fd_order *op) {
    if (!op) return -EINVAL;
    return op->table ? retired(op,md_resource_order_release(&op->order)) : 0;
}
int md_fd_close_ticket_detach(struct md_fd_close_ticket *binding) {
    if (!binding->table) return 0;
    int error=md_resource_queue_disarm(&binding->table->order,binding->word);
    md_fd_origins_unpin(binding->table);
    *binding=(struct md_fd_close_ticket){0};
    return error;
}
void md_fd_close_ticket_offer(struct md_fd_close_ticket *binding,struct md_fd_order *turn,
        atomic_uint *word,int fd) {
    struct md_fd_origins *t=turn->table;
    if (fd<0 || !t || md_fd_origins_sole_owner(t)) return;
    if (binding->table && (binding->table!=t || binding->word!=word))
        if (md_fd_close_ticket_detach(binding)) abort();
    pthread_mutex_lock(&t->lock);
    if (!existing(t,fd) && !marked_slot(t,fd)
            && md_resource_order_offer(&turn->order,word,MD_TICKET_FIRST+(unsigned)fd)) {
        t->close_offered=1;
        if (!binding->table) *binding=(struct md_fd_close_ticket){md_fd_origins_pin(t),word};
    }
    pthread_mutex_unlock(&t->lock);
}
