#ifndef MD_CONTROL_EPOLL_H
#define MD_CONTROL_EPOLL_H
#include "control_file.h"
#include "fd_object.h"
#include <sys/epoll.h>

/* Typed epoll OFD authority. Native registrations remain in their
 * original kernel epoll; neither their data nor their identity is rewritten.
 * This object owns no duplicate of that kernel epoll. Tables and queued
 * transfers retain the same authority across dup/fork/receive. The supervisor
 * serializes subscription operations; refcounts alone are thread-safe.
 * File-table capture/admission and guest result copying belong to that caller. */
struct md_control_epoll;
/* Metadata only. Wake descriptors are allocated on the first virtual ADD. */
struct md_control_epoll *md_control_epoll_new(void);
void md_control_epoll_release(struct md_control_epoll *);
struct md_fd_object *md_control_epoll_object(struct md_control_epoll *);
struct md_control_epoll *md_control_epoll_from_object(struct md_fd_object *);
/* Under the caller's file-table turn: no admitted or preparing virtual wait.
 * Unknown/non-epoll descriptions retain native kernel validation. */
int md_control_epoll_native_wait(struct md_fd_object *);
/* An untracked or natively exported queue cannot acquire a task supplement.
 * Cold local queues must retain it even before the first logical event. */
int md_control_epoll_task_target(const struct md_control_epoll *,const struct md_fd_object *);
/* Readiness hint, not an application epoll: collect revalidates providers.
 * -1 before successful virtual admission. Once published, this borrowed FD
 * stays valid until owner release, including after the last interest's DEL.
 * A wake can be stale, and need not yield an application event. */
int md_control_epoll_descriptor(const struct md_control_epoll *);
/* Rotate the first source across waits. The task queue is optional. */
enum md_epoll_source { MD_EPOLL_PROVIDER, MD_EPOLL_HOST, MD_EPOLL_TASK, MD_EPOLL_SOURCE_COUNT };
enum md_epoll_source md_control_epoll_turn(struct md_control_epoll *,int with_tasks);
/* Cold activation reservation, before installing selectors in all holders.
 * 1: caller owns the reservation; 0: already admitted; negative: cannot admit.
 * While preparing, newly delivered aliases require the same selector, native
 * export is excluded and ctl cannot publish an interest. finish consumes only
 * an owned reservation. A failed admission leaves installed filters harmless;
 * no readiness transport or virtual subscription has been published. */
int md_control_epoll_admit_begin(struct md_control_epoll *);
int md_control_epoll_admit_finish(struct md_control_epoll *,int commit);
/* Complete an owned cold reservation with the actual first subscription.
 * Consumes the reservation on both success and failure. */
int md_control_epoll_admit_add(struct md_control_epoll *,int fd,
    struct md_fd_object *,struct md_control_file,const struct epoll_event *,int native);
/* Linux interest identity is (open description, registering FD), not data.u64.
 * The caller retains identity during ctl; provider is owned by that identity.
 * ADD weakly observes identity, so the subscription cannot keep its target
 * alive. Collector calls borrow a strong reference before touching provider.
 * MOD/DEL use the exact identity.
 * Exclusive ADD uses kernel source wakeups; MOD of an exclusive interest is
 * invalid. Layered providers receive a captured native target for ADD only;
 * pass -1 otherwise. The capture is borrowed and never retained by the queue.
 * Suspend-inhibiting wakeup policy remains unsupported.
 * First ADD excludes pending native exports (EBUSY). After an actual native
 * export, virtual admission returns EOPNOTSUPP: external aliases cannot acquire
 * this authority. Failed sends release their reservations without that latch.
 * Once virtual, the authority requires local typed transfer, even after DEL. */
int md_control_epoll_ctl(struct md_control_epoll *,int operation,int fd,
    struct md_fd_object *,struct md_control_file,const struct epoll_event *,int native);
/* One bounded, allocation-free ready-list turn. The caller retains the queue
 * and a stable, zero-initialized delivery until it reports the copied prefix
 * (zero on cancellation). Other waiters and ctl may continue in between. */
struct md_epoll_delivery { struct md_epoll_interest *head; };
int md_control_epoll_collect(struct md_control_epoll *,struct md_epoll_delivery *,
    struct epoll_event *,int capacity);
void md_control_epoll_finish(struct md_control_epoll *,struct md_epoll_delivery *,int copied);
/* Task-affine native targets use a separate kernel queue. Only their caller
 * executes ctl/wait on it; application data never becomes an internal token.
 * A ctl reservation serializes native publication with metadata commit.
 * For a cold ADD, successful begin takes over the caller's admission
 * reservation. Only the registering caller can borrow its provisional FD. */
struct md_epoll_task_control;
int md_control_epoll_task_descriptor(const struct md_control_epoll *);
int md_control_epoll_task_control_descriptor(const struct md_epoll_task_control *);
int md_control_epoll_task_begin(struct md_control_epoll *,int operation,int fd,
    struct md_fd_object *,const struct md_control_actor *,const struct epoll_event *,
    struct epoll_event *native,struct md_epoll_task_control **);
/* Returns a publication error, or zero to preserve the caller's native result. */
int md_control_epoll_task_finish(struct md_epoll_task_control *,long result);
void md_control_epoll_task_abandon(struct md_epoll_task_control *);
int md_control_epoll_task_ready(struct md_control_epoll *,const struct md_control_actor *);
/* Serialize only nonblocking task-queue collection/publication, never sleep.
 * Native output must be copied by the kernel to the actual application buffer;
 * the caller guards that mapping until token translation finishes. Logical
 * delivery commits only the copied prefix, in complete events. */
int md_control_epoll_task_delivery_begin(struct md_control_epoll *);
/* After a native task result, give other registrations' logical readiness
 * a turn before the next consuming kernel probe, under the same reservation. */
int md_control_epoll_task_logical_first(const struct md_control_epoll *);
void md_control_epoll_task_delivery_finish(struct md_control_epoll *,int copied);
int md_control_epoll_task_collect(struct md_control_epoll *,const struct md_control_actor *,
    const struct epoll_event *native,int count,struct epoll_event *out,int capacity);
#endif
