#ifndef MD_RESOURCE_TICKET_H
#define MD_RESOURCE_TICKET_H
#include <stdatomic.h>

/* One effect, named by its issuer. Contention revokes an unused ticket;
 * only a claim that already won needs to acknowledge the waiting queue. */
enum { MD_TICKET_EMPTY, MD_TICKET_ACTIVE, MD_TICKET_DRAIN, MD_TICKET_DONE, MD_TICKET_FIRST };
static inline void md_ticket_cancel_unused(atomic_uint *word) {
    unsigned value=atomic_load_explicit(word,memory_order_relaxed);
    while (value>=MD_TICKET_FIRST && !atomic_compare_exchange_weak_explicit(word,&value,
            MD_TICKET_EMPTY,memory_order_acq_rel,memory_order_relaxed)) {}
}
static inline int md_ticket_claim(atomic_uint *word,unsigned value) {
    return value>=MD_TICKET_FIRST && atomic_load_explicit(word,memory_order_acquire)==value
        && atomic_compare_exchange_strong_explicit(word,&value,MD_TICKET_ACTIVE,
            memory_order_acq_rel,memory_order_acquire);
}
static inline int md_ticket_finish(atomic_uint *word) {
    unsigned active=MD_TICKET_ACTIVE;
    if (atomic_compare_exchange_strong_explicit(word,&active,MD_TICKET_EMPTY,
            memory_order_release,memory_order_relaxed) || active!=MD_TICKET_DRAIN) return 0;
    atomic_store_explicit(word,MD_TICKET_DONE,memory_order_release);
    return 1;
}
static inline int md_ticket_withdraw(atomic_uint *word) {
    unsigned state=atomic_load_explicit(word,memory_order_acquire);
    for (;;) {
        if (state==MD_TICKET_EMPTY) return 0;
        if (state==MD_TICKET_DRAIN || state==MD_TICKET_DONE) return 1;
        unsigned next=state==MD_TICKET_ACTIVE ? MD_TICKET_DRAIN : MD_TICKET_EMPTY;
        if (atomic_compare_exchange_weak_explicit(word,&state,next,memory_order_acq_rel,memory_order_acquire))
            return next==MD_TICKET_DRAIN;
    }
}
/* A quiescence observer needs a completion event only for an effect that
 * has already started. Merely observing a task must not revoke its offer. */
static inline int md_ticket_observe_active(atomic_uint *word) {
    unsigned state=atomic_load_explicit(word,memory_order_relaxed);
    if (state==MD_TICKET_ACTIVE && atomic_compare_exchange_strong_explicit(word,&state,MD_TICKET_DRAIN,
            memory_order_acq_rel,memory_order_acquire)) return 1;
    return state==MD_TICKET_DRAIN || state==MD_TICKET_DONE;
}
#endif
