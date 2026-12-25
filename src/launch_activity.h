#ifndef MD_LAUNCH_ACTIVITY_H
#define MD_LAUNCH_ACTIVITY_H
#include <stdatomic.h>
#include <stdint.h>

enum md_activity_lane { ACT_TRACE, ACT_NOTIFY, ACT_CHANNEL, ACT_REPLY, ACT_FILES, ACT_PATCH, ACT_LANES };
struct md_activity {
    atomic_bool enabled;
    _Atomic uint64_t events[ACT_LANES], file_ns;
    atomic_uint tid[ACT_LANES];
};
/* One supervisor per process. Counters outlive clients and never need a
 * reset racing the broker or a worker. Each reader takes its own baseline. */
extern struct md_activity md_activity;
static inline int md_activity_enabled(void) {
    return __builtin_expect(atomic_load_explicit(&md_activity.enabled,memory_order_relaxed),0);
}
static inline void md_activity_record(enum md_activity_lane lane,unsigned tid,unsigned amount) {
    atomic_store_explicit(&md_activity.tid[lane],tid,memory_order_relaxed);
    atomic_fetch_add_explicit(&md_activity.events[lane],amount,memory_order_relaxed);
}
static inline void md_activity_event(enum md_activity_lane lane,unsigned tid) {
    if (md_activity_enabled()) md_activity_record(lane,tid,1);
}
uint64_t md_activity_now(void);
void md_activity_files(uint64_t start,unsigned tid);
int md_activity_attach(const char *id,int observer);
void md_activity_detach(int *channel);
void md_activity_sample(int *channel,unsigned live,unsigned total,unsigned images);
#endif
