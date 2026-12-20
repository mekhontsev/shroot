#ifndef MD_FD_RETURN_H
#define MD_FD_RETURN_H
#include "fd_delivery.h"

/* One retained result/vector, ordered by destination table and shared channel.
 * The caller keeps sources until offered and mapped/scratch storage through
 * finish/cancel. No application FD is retained after this operation. */
struct md_fd_channel;
struct md_fd_return {
    struct md_fd_order files;
    /* Optional destination of a successful scalar receipt's table turn.
     * The channel is released independently, including on cancellation. */
    struct md_fd_activation *activation;
    struct md_resource_order channel_order;
    struct md_fd_channel *channel;
    struct md_fd_delivery delivery;
    struct md_fd_table_observation *observation;
    struct md_fd_origin_update update;
    enum { MD_FD_RETURN_PENDING, MD_FD_RETURN_QUEUED, MD_FD_RETURN_DIRECT, MD_FD_RETURN_SINGLE } state;
    int source, endpoint, number, admission, checking, observation_directory, confirmed;
    const int *vector;
    unsigned count;
    uint64_t request;
};
enum { MD_FD_RETURN_WAIT, MD_FD_RETURN_READY, MD_FD_RETURN_ADMIT, MD_FD_RETURN_CHECK };
struct md_fd_channel_observation;
int md_fd_return_begin(struct md_fd_return *, struct md_fd_origins *, int source,
        struct md_fd_object *, unsigned flags, struct md_fd_receipt *, struct md_resource_wakeup *);
/* Optional vector publication. All scratch storage remains caller-owned through
 * finish/cancel. Select exactly one: a kernel-written shared memory receipt, or
 * table observation for direct application-control output. The latter borrows
 * the task-captured directory and arms only after infrastructure admission. */
struct md_fd_return_publication {
    struct md_fd_object *const *origins;
    struct md_fd_origin_update *updates;
    int *numbers;
    struct md_fd_receipt *memory;
    struct md_fd_table_observation *observation;
    int directory;
    unsigned flags;
};
/* Without publication, the destination does not require origin updates.
 * SCM_RIGHTS delivery can use application control memory directly. */
int md_fd_return_vector_begin(struct md_fd_return *, struct md_fd_origins *,
        const int *, unsigned, const struct md_fd_return_publication *, struct md_resource_wakeup *);
/* ADMIT means the table has no channel. Scalars admit one before the receive;
 * vectors publish directly without changing future slot availability. READY means a packet
 * is queued for a single nonblocking task-local receive. */
int md_fd_return_progress(struct md_fd_return *, struct md_resource_wakeup *);
/* On ADMIT, select direct ADDFD if the destination needs no receipt. */
int md_fd_return_try_single(struct md_fd_return *);
struct md_fd_channel_gate;
int md_fd_return_install(struct md_fd_return *,const struct md_fd_channel_gate *);
int md_fd_return_observed(struct md_fd_return *, const struct md_fd_channel_observation *);
/* Cold scalar channel admission consumed the last slot. Retain the same
 * ordered publication across a one-shot transfer, including caller exit. */
int md_fd_return_take_slot(struct md_fd_return *,struct md_fd_order *,struct md_fd_origin_update *);
/* Scalar result FD, vector success (zero), or errno. Vector native output errors
 * survive even when some rights were installed and their origins published.
 * Publication comes from a kernel-written receipt or retained table observation,
 * not from the task's reported syscall value or descriptor number. */
int md_fd_return_finish(struct md_fd_return *, long received, uint64_t token);
/* Only after the caller is stopped outside recvmsg; table observation requires
 * the pre-reap PTRACE_EVENT_EXIT stop on terminal cancellation. Publish
 * any installed FD, discard any still-queued rights, and release both turns. */
int md_fd_return_cancel(struct md_fd_return *);
#endif
