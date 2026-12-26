#ifndef MD_NAMESPACE_BROKER_H
#define MD_NAMESPACE_BROKER_H
#include "fs_worker.h"
#include "fs_buffer_service.h"
#include "fs_operation.h"
#include <sys/resource.h>
#include <linux/seccomp.h>
#include <sys/syscall.h>
#include "syscall_catalog.h"
#include "cooperative_entry.h"
#define MD_BROKER_CASE(n) case SYS_##n:
static inline int md_broker_filesystem_call(int nr) {
    switch (nr) { MD_FS_NOTIFICATION_CALLS(MD_BROKER_CASE) return 1; default: return 0; }
}
static inline int md_broker_metadata_call(int nr) {
    switch (nr) { MD_FS_METADATA_CALLS(MD_BROKER_CASE) return 1; default: return 0; }
}
#undef MD_BROKER_CASE
struct md_broker_completion {
    struct seccomp_data call;
    uint64_t notification_id;
    unsigned operation, flags;
    int notification_live;
    struct md_fs_result result;
    struct md_fs_buffer_open opened;
};
struct md_namespace_broker;
enum { MD_BROKER_READ=1, MD_BROKER_OPEN=2, MD_BROKER_COOPERATIVE=4, MD_BROKER_DISCOVERY=8 };
struct md_entry_channel;
/* Mapping lifetime belongs to the supervisor's stopped task. Only that owner
 * binds/forgets mappings; forget precedes release. Entry callbacks may forget
 * other tasks, but must not reenter control dispatch. */
int md_broker_cooperative_bind(struct md_namespace_broker *,pid_t,struct md_entry_channel *,uintptr_t wake_gate);
void md_broker_cooperative_revoke(struct md_namespace_broker *,pid_t);
/* Supervisor-side control admission; the existing operation owner publishes
 * its eventual response. No guest register snapshot or kernel stop is implied. */
void md_broker_entry_handler(struct md_namespace_broker *,void (*)(pid_t,struct md_entry_channel *));
/* Optional native supervisor wake endpoint, published before any binding. */
void md_broker_entry_target(struct md_namespace_broker *,pid_t);
/* Supervisor-thread hint only. Validates the current task/channel request;
 * stale hints cannot resume a stopped task or execute an old packet. */
void md_broker_entry_wake(struct md_namespace_broker *,pid_t);
/* Both modes service ready requests. Only an otherwise idle supervisor may
 * wait for a follow-up. Revisit resource owners before sleeping when nonzero. */
enum md_entry_poll { MD_ENTRY_READY_ONLY, MD_ENTRY_ALLOW_SPIN };
/* A yield also requires checking the other event sources before resuming. */
enum md_entry_progress { MD_ENTRY_QUIET, MD_ENTRY_PROGRESS, MD_ENTRY_YIELD };
enum md_entry_progress md_broker_entry_progress(struct md_namespace_broker *,enum md_entry_poll);
struct md_fd_absence;
struct md_fd_order;
void md_broker_entry_absence(struct md_namespace_broker *,int,struct md_entry_channel *,const struct md_fd_absence *);
void md_broker_entry_native_poll(struct md_namespace_broker *,int,struct md_entry_channel *);
struct md_fd_native;
void md_broker_entry_native_slot(struct md_namespace_broker *,int,struct md_entry_channel *,int,const struct md_fd_native *);
void md_broker_entry_close_offer(struct md_namespace_broker *,int,struct md_entry_channel *,struct md_fd_order *,int);
void md_broker_files_changed(struct md_namespace_broker *,int);
void md_broker_entry_reply(struct md_namespace_broker *,struct md_entry_channel *,enum md_entry_outcome,long);
void md_broker_entry_wait(struct md_entry_channel *);
/* Publish one journaled caller action. The control owner retains its resource
 * turns until MD_ENTRY_EFFECT_DONE; the worker never retires it as an FD call. */
void md_broker_entry_effect(struct md_entry_channel *,long,const uint64_t [6],int interruptible);
struct md_namespace_broker *md_broker_create(struct md_fs_worker *, int statistics,
        void (*delegate)(const struct seccomp_notif *));
void md_broker_listen(struct md_namespace_broker *, int listener);
void md_broker_require_fd_checkpoint(struct md_namespace_broker *);
/* Supervisor callback takes a completed operation, never permission to replay
 * it. The callback consumes opened ownership before returning. */
void md_broker_completion_handler(struct md_namespace_broker *,void (*)(pid_t,struct md_broker_completion *));
/* A stopped receiver has taken the retained result. Until this acknowledgement,
 * a kernel restart delegates without executing the operation a second time. */
void md_broker_completion_taken(struct md_namespace_broker *,pid_t);
void md_broker_control_factory(struct md_namespace_broker *,md_control_factory);
void md_broker_control_query(struct md_namespace_broker *,md_control_query);
struct md_entry_native;
/* Only the supervisor reads/changes stopped registers. The worker retains
 * resource ownership until the native journal has an authoritative result. */
void md_broker_native_observer(struct md_namespace_broker *,int (*)(pid_t,struct md_entry_native *,int terminal));
struct md_fd_loan;
/* Failed publication transfers an exact provisional slot to the existing
 * supervisor retirement owner. The worker retains the table turn and payload
 * until complete; failures never authorize re-executing the native open. */
struct md_broker_retirement {
    pid_t task;
    int number;
    struct md_fd_order *turn;
    struct md_fd_loan *loan;
    void (*complete)(void *,int);
    void *context;
};
void md_broker_retirement_handler(struct md_namespace_broker *,int (*)(const struct md_broker_retirement *));
/* A cold cleanup action borrows only a syscall or synthetic interrupt stop.
 * Signals, group stops and births must reach their normal dispatcher first;
 * register restoration cannot recreate their kernel delivery context.
 * take_event retains the borrowed stop until native_return after restoration. */
int md_broker_native_borrow(struct md_namespace_broker *,pid_t,int *stopped);
/* An admitted operation may depend on another guest (for example a FUSE
 * server). A cross-process barrier must not stop that provider while waiting
 * for this caller. Snapshot only: acquisition must also handle a racing stop. */
int md_broker_task_active(struct md_namespace_broker *,pid_t);
void md_broker_native_return(struct md_namespace_broker *,pid_t);
/* Retain a real kernel event while its admitted worker operation retires.
 * No synchronous worker wait or filesystem IO occurs on the supervisor. */
int md_broker_hold_event(struct md_namespace_broker *,pid_t,int,const struct rusage *);
/* A barrier owns an undecoded stop. Revoke local leases and pause admission,
 * but retain the native journal: entry registers are not syscall results. */
void md_broker_park(struct md_namespace_broker *,pid_t);
/* A forgotten identity is drained without delivery. Zero leaves both outputs unchanged. */
pid_t md_broker_take_event(struct md_namespace_broker *,int *,struct rusage *);
/* Includes terminal events already reaped from the kernel but still owned by
 * worker retirement. ECHILD does not finish the dispatcher while these remain. */
int md_broker_pending_events(struct md_namespace_broker *);
/* Eligibility publication and kernel resumption are distinct. Only resuming=1
 * releases the recorded stop; a context update must not resume a held event. */
struct md_svc_registry;
int md_broker_task(struct md_namespace_broker *, int pid, int eligible, uintptr_t raw_gate, uintptr_t watch_gate,
    const struct md_svc_registry *,int resuming);
/* Stopped-task authority: a pure mask query needs no logical translation.
 * Revoked before resuming with a different logical mask or debugger policy. */
void md_broker_signal_query(struct md_namespace_broker *,pid_t,int native);
/* A barrier or checkpoint decoder restored an unchanged continuation.
 * Retain eligibility and resource ownership; wake a request published before
 * this acknowledgement. Never use for an injected helper or held real event. */
void md_broker_resumed(struct md_namespace_broker *,pid_t);
/* A suspended code site needs a fresh observed call after signal recovery.
 * Zero invalidates all sites after a policy fence. This only invalidates cold
 * discovery sampling; it does not install code. */
void md_broker_resample(struct md_namespace_broker *,pid_t,uintptr_t instruction_pointer);
void md_broker_forget(struct md_namespace_broker *, int pid);
/* Bounded cold diagnostic; never waits for a worker-held lock. */
void md_broker_describe(struct md_namespace_broker *,int fd);
void md_broker_describe_task(struct md_namespace_broker *,pid_t,int fd);
struct md_fd_origins;
struct md_fd_object;
/* Publish one already completed open before resuming its receiver. The caller
 * retains source until clear (also on cancellation); the broker pins the table
 * and origin, and admits only the exact task and seccomp call snapshot. The
 * stopped-call carrier uses fstat's existing notification route with unchanged
 * user registers; task-affine delivery uses gettid at the admission gate. Neither
 * carrier executes its native syscall when it matches the pending result.
 * Filtered task-affine delivery can instead re-admit the original filesystem
 * syscall with its complete original IP/argument context. Returns 1 when
 * the caller must reconcile a possibly interrupted reply at its checkpoint. */
int md_broker_result_begin(struct md_namespace_broker *, int pid, const struct seccomp_data *,
        struct md_fd_origins *, int source, struct md_fd_object *, unsigned flags,unsigned selectors);
struct md_fd_activation;
/* A live adapter takes the table turn of an installed selector-bearing FD
 * even when value is NULL. Only cancellation passes a NULL activation. */
int md_broker_result_finish(struct md_namespace_broker *, int pid, long *value,struct md_fd_activation *);
/* Reconcile a failed internal admission without retiring or retrying it. */
long md_broker_result_interrupted(struct md_namespace_broker *, int pid, long error);
void md_broker_destroy(struct md_namespace_broker *);
#endif
