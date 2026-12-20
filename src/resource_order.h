#ifndef MD_RESOURCE_ORDER_H
#define MD_RESOURCE_ORDER_H
#include <pthread.h>
#include <stdatomic.h>

struct md_resource_wakeup;
struct md_resource_order;
/* Embedded in an independently shared resource. Its typed adapter pins that
 * resource while an order record is admitted; kernel objects remain borrowed. */
struct md_resource_queue {
    pthread_mutex_t lock;
    struct md_resource_order *first, *last;
    atomic_uint *ticket;
};
enum md_resource_order_state { MD_RESOURCE_ORDER_IDLE, MD_RESOURCE_ORDER_QUEUED,
    MD_RESOURCE_ORDER_READY, MD_RESOURCE_ORDER_RUNNING, MD_RESOURCE_ORDER_CANCELLING };
/* Caller-owned, zero-initialized storage. One serialized owner starts, cancels
 * or completes it; sharing that owner across threads requires external locking.
 * Queue mutation is locked; readiness is release-published for acquire-only
 * observation. Only state may be sampled concurrently. Observers must pin
 * storage and exclude whole-record initialization, replacement and reuse. */
struct md_resource_order {
    struct md_resource_queue *queue;
    struct md_resource_order *previous, *next;
    atomic_uint state;
    struct md_resource_wakeup *wakeup;
};
int md_resource_queue_init(struct md_resource_queue *);
void md_resource_queue_destroy(struct md_resource_queue *);
/* One duplicated nonblocking eventfd per loop, not per operation. Retained
 * tokens cannot signal a reused descriptor after the receiving loop exits. */
int md_resource_wakeup_create(int eventfd, struct md_resource_wakeup **);
/* A pipe-backed loop retains both ends so a late signal remains harmless
 * after the loop closes its descriptors. No SIGPIPE policy is required. */
int md_resource_wakeup_create_pipe(int reader, int writer, struct md_resource_wakeup **);
struct md_resource_wakeup *md_resource_wakeup_retain(struct md_resource_wakeup *);
void md_resource_wakeup_release(struct md_resource_wakeup *);
/* Under the source lock, remember the loop serving blocked readers. A
 * synchronous probe neither subscribes nor displaces a parked reader. */
static inline void md_resource_wakeup_subscribe(struct md_resource_wakeup **slot,struct md_resource_wakeup *reader) {
    if (!reader || *slot==reader) return;
    md_resource_wakeup_release(*slot);
    *slot=md_resource_wakeup_retain(reader);
}
/* Publication must precede the signal. Safe even after the original loop exits. */
int md_resource_wakeup_signal(struct md_resource_wakeup *);
/* No allocation, blocking wait or event-loop callback. Returns 1 ready, 0 queued.
 * NULL wakeup is only for synchronous callers that explicitly inspect state. */
int md_resource_order_begin(struct md_resource_queue *, struct md_resource_order *, struct md_resource_wakeup *);
enum md_resource_order_state md_resource_order_state(const struct md_resource_order *);
int md_resource_order_start(struct md_resource_order *);
/* Only the last running turn can grant a subsequent action. Its issuer
 * keeps the word mapped until detach. Neither admission nor drain blocks. */
int md_resource_order_offer(struct md_resource_order *,atomic_uint *,unsigned);
int md_resource_queue_disarm(struct md_resource_queue *,atomic_uint *);
/* Transfer a live turn into zero-initialized storage without waking its next
 * owner. The caller serializes both records; the queue retains their order. */
int md_resource_order_move(struct md_resource_order *from,struct md_resource_order *to);
/* Running cancellation returns 1 and retains the turn until the exact kernel
 * completion/terminal event. Retirement signals the next owner without exposing
 * its record pointer. Publication precedes completion. */
int md_resource_order_cancel(struct md_resource_order *);
int md_resource_order_complete(struct md_resource_order *);
/* Terminal cleanup only: no outstanding effect can still publish a result.
 * Retire any owned turn directly; an idle record is already released. */
int md_resource_order_release(struct md_resource_order *);
#endif
