#include "resource_order.h"
#include "resource_ticket.h"
#include "event_signal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

struct md_resource_wakeup { atomic_uint refs; int fd, reader; };
int md_resource_queue_init(struct md_resource_queue *q) {
    *q=(struct md_resource_queue){0};
    return -pthread_mutex_init(&q->lock,NULL);
}
void md_resource_queue_destroy(struct md_resource_queue *q) { pthread_mutex_destroy(&q->lock); }
static int create_wakeup(int reader, int fd, struct md_resource_wakeup **out) {
    if (!out) return -EINVAL;
    *out=NULL;
    int flags=fcntl(fd,F_GETFL);
    if (flags<0) return -errno;
    if (!(flags&O_NONBLOCK)) return -EINVAL;
    struct md_resource_wakeup *wake=malloc(sizeof(*wake));
    if (!wake) return -ENOMEM;
    wake->reader=-1;
    wake->fd=fcntl(fd,F_DUPFD_CLOEXEC,0);
    if (wake->fd<0) { int error=-errno; free(wake); return error; }
    if (reader>=0) {
        wake->reader=fcntl(reader,F_DUPFD_CLOEXEC,0);
        if (wake->reader<0) { int error=-errno; close(wake->fd); free(wake); return error; }
    }
    atomic_init(&wake->refs,1); *out=wake; return 0;
}
int md_resource_wakeup_create(int fd, struct md_resource_wakeup **out) { return create_wakeup(-1,fd,out); }
int md_resource_wakeup_create_pipe(int reader, int writer, struct md_resource_wakeup **out) {
    if (reader<0) return -EINVAL;
    return create_wakeup(reader,writer,out);
}
struct md_resource_wakeup *md_resource_wakeup_retain(struct md_resource_wakeup *wake) {
    if (wake) atomic_fetch_add_explicit(&wake->refs,1,memory_order_relaxed);
    return wake;
}
void md_resource_wakeup_release(struct md_resource_wakeup *wake) {
    if (!wake || atomic_fetch_sub_explicit(&wake->refs,1,memory_order_acq_rel)!=1) return;
    close(wake->fd);
    if (wake->reader>=0) close(wake->reader);
    free(wake);
}
int md_resource_wakeup_signal(struct md_resource_wakeup *wake) {
    return wake ? md_event_signal(wake->fd) : 0;
}
int md_resource_order_begin(struct md_resource_queue *q, struct md_resource_order *op, struct md_resource_wakeup *wake) {
    if (!q || !op) return -EINVAL;
    if (md_resource_order_state(op)!=MD_RESOURCE_ORDER_IDLE || op->queue || op->previous || op->next) return -EBUSY;
    op->queue=q; op->wakeup=md_resource_wakeup_retain(wake);
    pthread_mutex_lock(&q->lock);
    if (q->ticket && !md_ticket_withdraw(q->ticket)) q->ticket=NULL;
    op->previous=q->last;
    if (q->last) q->last->next=op; else q->first=op;
    q->last=op;
    int ready=q->first==op && !q->ticket;
    atomic_store_explicit(&op->state,ready ? MD_RESOURCE_ORDER_READY : MD_RESOURCE_ORDER_QUEUED,memory_order_release);
    pthread_mutex_unlock(&q->lock); return ready;
}
int md_resource_order_offer(struct md_resource_order *op,atomic_uint *word,unsigned value) {
    if (!op || !op->queue || !word || value<MD_TICKET_FIRST) return 0;
    struct md_resource_queue *q=op->queue;
    pthread_mutex_lock(&q->lock);
    int offered=q->first==op && q->last==op && !q->ticket && md_resource_order_state(op)==MD_RESOURCE_ORDER_RUNNING;
    if (offered) {
        q->ticket=word;
        atomic_store_explicit(word,value,memory_order_release);
    }
    pthread_mutex_unlock(&q->lock);
    return offered;
}
static struct md_resource_wakeup *ready_head(struct md_resource_queue *q) {
    if (q->ticket || !q->first || md_resource_order_state(q->first)!=MD_RESOURCE_ORDER_QUEUED) return NULL;
    atomic_store_explicit(&q->first->state,MD_RESOURCE_ORDER_READY,memory_order_release);
    return md_resource_wakeup_retain(q->first->wakeup);
}
/* Called by the issuer after a contended claim finished or the caller
 * exited. A late receipt must never disturb another caller's grant. */
int md_resource_queue_disarm(struct md_resource_queue *q,atomic_uint *word) {
    if (!q || !word) return -EINVAL;
    struct md_resource_wakeup *next=NULL;
    pthread_mutex_lock(&q->lock);
    if (q->ticket==word) {
        atomic_store_explicit(word,MD_TICKET_EMPTY,memory_order_release);
        q->ticket=NULL;
        next=ready_head(q);
    }
    pthread_mutex_unlock(&q->lock);
    int error=md_resource_wakeup_signal(next); md_resource_wakeup_release(next);
    return error;
}
enum md_resource_order_state md_resource_order_state(const struct md_resource_order *op) {
    return op ? atomic_load_explicit(&op->state,memory_order_acquire) : MD_RESOURCE_ORDER_IDLE;
}
int md_resource_order_start(struct md_resource_order *op) {
    /* Only the record's owner can leave READY. The queue publishes that
     * state with release ordering and does not change it behind the owner. */
    if (!op || !op->queue || md_resource_order_state(op)!=MD_RESOURCE_ORDER_READY) return -EINVAL;
    atomic_store_explicit(&op->state,MD_RESOURCE_ORDER_RUNNING,memory_order_release);
    return 0;
}
/* A broker can still observe the last turn while its owner unlinks it.
 * Keep state atomic even on the transition back to idle. */
static void reset_order(struct md_resource_order *op) {
    op->queue=NULL; op->previous=NULL; op->next=NULL; op->wakeup=NULL;
    atomic_store_explicit(&op->state,MD_RESOURCE_ORDER_IDLE,memory_order_release);
}
static int retire(struct md_resource_order *op) {
    struct md_resource_queue *q=op->queue;
    struct md_resource_wakeup *owner=op->wakeup, *next=NULL;
    int first=q->first==op;
    if (op->previous) op->previous->next=op->next; else q->first=op->next;
    if (op->next) op->next->previous=op->previous; else q->last=op->previous;
    reset_order(op);
    if (first) next=ready_head(q);
    pthread_mutex_unlock(&q->lock);
    int error=md_resource_wakeup_signal(next);
    md_resource_wakeup_release(next); md_resource_wakeup_release(owner);
    return error;
}
int md_resource_order_move(struct md_resource_order *from,struct md_resource_order *to) {
    if (!from || !from->queue || !to || from==to) return -EINVAL;
    if (to->queue || md_resource_order_state(to)!=MD_RESOURCE_ORDER_IDLE || to->wakeup || to->previous || to->next) return -EBUSY;
    struct md_resource_queue *q=from->queue;
    pthread_mutex_lock(&q->lock);
    to->queue=q; to->previous=from->previous; to->next=from->next; to->wakeup=from->wakeup;
    if (to->previous) to->previous->next=to; else q->first=to;
    if (to->next) to->next->previous=to; else q->last=to;
    atomic_store_explicit(&to->state,md_resource_order_state(from),memory_order_release);
    reset_order(from);
    pthread_mutex_unlock(&q->lock); return 0;
}
int md_resource_order_cancel(struct md_resource_order *op) {
    if (!op || !op->queue) return -EINVAL;
    struct md_resource_queue *q=op->queue;
    pthread_mutex_lock(&q->lock);
    unsigned state=md_resource_order_state(op);
    if (state==MD_RESOURCE_ORDER_RUNNING || state==MD_RESOURCE_ORDER_CANCELLING) {
        atomic_store_explicit(&op->state,MD_RESOURCE_ORDER_CANCELLING,memory_order_release);
        pthread_mutex_unlock(&q->lock); return 1;
    }
    if (state!=MD_RESOURCE_ORDER_QUEUED && state!=MD_RESOURCE_ORDER_READY) {
        pthread_mutex_unlock(&q->lock); return -EINVAL;
    }
    return retire(op);
}
int md_resource_order_complete(struct md_resource_order *op) {
    if (!op || !op->queue) return -EINVAL;
    struct md_resource_queue *q=op->queue;
    pthread_mutex_lock(&q->lock);
    unsigned state=md_resource_order_state(op);
    if (state!=MD_RESOURCE_ORDER_RUNNING && state!=MD_RESOURCE_ORDER_CANCELLING) {
        pthread_mutex_unlock(&q->lock); return -EINVAL;
    }
    return retire(op);
}
int md_resource_order_release(struct md_resource_order *op) {
    if (!op) return -EINVAL;
    if (!op->queue) return 0;
    pthread_mutex_lock(&op->queue->lock);
    return retire(op);
}
