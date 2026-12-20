#ifndef MD_EPOLL_WAIT_H
#define MD_EPOLL_WAIT_H
#include "control_epoll.h"
#include "epoll_calls.h"
#include "ipc_io_job.h"
#include "task_call.h"
#include <poll.h>

/* Operation-scoped borrow of the native queue. No hidden registration is
 * inserted into it, and no native OFD is retained by the virtual authority. */
struct md_epoll_wait {
    struct md_ipc_io_job job;
    struct pollfd sources[2];
    int64_t started,deadline;
    int scalar_timeout_only, polling_native;
    int task_started, virtual_count, blocking;
    int task_phase, task_sampled, delivered, task_copied;
    struct md_epoll_delivery delivery;
    int offered;
    enum md_epoll_source task_first;
};
/* Initialize once at admission. An earlier native probe may supply started.
 * The deadline survives rechecks, transient wakeups and frame replacement. */
int md_epoll_wait_initialize(struct md_epoll_wait *,const struct md_epoll_frame *,int64_t started);
int64_t md_epoll_wait_remaining(const struct md_epoll_wait *);
void md_epoll_wait_cancel(struct md_epoll_wait *);
/* Start a virtual wake observer only once the queue has a transport. The
 * caller repeats this at kernel entry to cover concurrent cold admission. */
int md_epoll_wait_observe(struct md_epoll_wait *,struct md_control_epoll *);
/* Prepare/consume a caller-context native wait. The owner retains the exact
 * caller slot through the operation. Native events go directly to the
 * application. Return 0 for completion, 1 for a native call, 2 for a copy. */
int md_epoll_wait_task(struct md_epoll_wait *,struct md_control_epoll *,
    struct md_epoll_frame *,uintptr_t address,long number,int descriptor,
    int completed,long native_result,struct md_task_call_arguments *,long *result);
int md_epoll_wait_task_affine(struct md_epoll_wait *,struct md_control_epoll *,
    const struct md_control_actor *,struct md_epoll_frame *,uintptr_t address,
    int descriptor,int task_descriptor,int completed,long native_result,
    struct md_task_call_arguments *,long *result);
/* Also used to publish ready providers on a simultaneous signal. */
int md_epoll_wait_provider_offer(struct md_epoll_wait *,struct md_control_epoll *,
    struct md_epoll_frame *,int capacity,int last);
int md_epoll_wait_final_copy(const struct md_epoll_wait *);
int md_epoll_wait_collecting(const struct md_epoll_wait *);
/* Under the task delivery and mapping turns. Negative error, zero if no
 * task result was selected, or a request to copy the translated events. */
int md_epoll_wait_task_offer(struct md_epoll_wait *,struct md_control_epoll *,
    const struct md_control_actor *,struct md_epoll_frame *,int native_count);
void md_epoll_wait_resample(struct md_epoll_wait *);
#endif
