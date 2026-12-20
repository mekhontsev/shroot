#ifndef MD_FD_CHANNEL_H
#define MD_FD_CHANNEL_H
#include <stdint.h>
#include <sys/types.h>
#include "resource_order.h"

/* Infrastructure only. References never mirror application open descriptions.
 * The supervisor retains both receive queues, including the guest endpoint.
 * Cancelled packets can be drained without running code in a dying task. */
struct md_fd_channel;
struct md_fd_origins;
/* Task-local kernel observation; the enclosing owner retains the table turn.
 * A denied observation leaves the candidate unresolved. It never authorizes
 * closing the slot, and is not a hostile shared-memory authentication scheme. */
struct md_fd_channel_observation { uint64_t cookie; unsigned length, flags; int error; };
int md_fd_channel_resolve(struct md_fd_channel *, struct md_fd_origins *, int number,
        const struct md_fd_channel_observation *);
struct md_fd_channel_input {
    uint64_t request;
    pid_t peer;
    unsigned count;
    int fd[2];
};
struct md_received_fds;
enum md_fd_capture_mode { MD_FD_CAPTURE_EXACT, MD_FD_CAPTURE_OUTGOING };
/* Caller-owned, zero-initialized lease on an accepted input vector. The channel
 * dispatches all packets, so independent table/request owners cannot discard
 * each other's rights. Supervisor-thread only; no allocation or callback. */
struct md_fd_channel_capture {
    struct md_fd_channel *channel;
    struct md_fd_channel_capture *next;
    uint64_t request;
    uint16_t expected, outgoing;
    int delivery;
    struct md_fd_channel_input input;
    struct md_received_fds *vector;
};
int md_fd_channel_capture_begin(struct md_fd_channel *, pid_t peer, unsigned count,
        struct md_fd_channel_capture *);
/* Finish transfers exactly one matching vector or returns a negative errno;
 * both outcomes retire the lease. Cancel closes its queued/captured rights. */
int md_fd_channel_capture_finish(struct md_fd_channel_capture *, struct md_fd_channel_input *);
void md_fd_channel_capture_cancel(struct md_fd_channel_capture *);
/* Borrow exclusive reserved storage through finish or cancel. Only an outgoing
 * socket followed by SCM_RIGHTS may preserve a kernel-truncated prefix. */
int md_fd_channel_capture_vector_begin(struct md_fd_channel *, pid_t, unsigned,
        struct md_received_fds *,enum md_fd_capture_mode,struct md_fd_channel_capture *);
/* Success appends to the vector. Error and cancellation leave it unchanged. */
int md_fd_channel_capture_vector_finish(struct md_fd_channel_capture *);
int md_fd_channel_new(struct md_fd_channel **);
struct md_fd_channel *md_fd_channel_retain(struct md_fd_channel *);
void md_fd_channel_release(struct md_fd_channel *);
int md_fd_channel_endpoint(const struct md_fd_channel *);
struct md_fd_channel_gate {
    uint64_t notification;
    int listener, checked;
    pid_t recipient;
    uint64_t inbox, slot, cookie;
};
/* The operation owns the table turn, endpoint and zero-initialized receipt.
 * A NULL gate only reads this operation's split-install receipt. */
int md_fd_channel_admit(struct md_fd_channel *,struct md_fd_origins *,int *endpoint,int *confirmed,
        const struct md_fd_channel_gate *);
int md_fd_channel_admit_input(struct md_fd_channel **,struct md_fd_origins *,int *endpoint,int *confirmed,
        const struct md_fd_channel_gate *,struct md_fd_channel_capture *reserved);
void md_fd_channel_input_close(struct md_fd_channel_input *);
/* The caller retains the channel throughout its output turn. This queue spans
 * fork-copied tables and aliases, independently of destination table ordering.
 * One running owner sends one packet, observes its kernel receipt, then drains
 * any unreceived rights before releasing the turn. Input export is independent. */
/* One starts the turn; zero leaves it queued. End also cancels a queued
 * turn. Pass the packet token, or zero if nothing was offered. */
int md_fd_channel_output_start(struct md_fd_channel *, struct md_resource_order *, struct md_resource_wakeup *);
int md_fd_channel_output_end(struct md_fd_channel *, struct md_resource_order *,uint64_t request);
int md_fd_channel_output_send(struct md_fd_channel *, int source, uint64_t *request);
int md_fd_channel_output_vector(struct md_fd_channel *, const int *, unsigned, uint64_t *);
/* One final transfer on a dedicated, drained private channel only. The
 * receiver blocks for packet two after consuming the marker. Never use on
 * a reusable channel: this changes both endpoints through their last close. */
enum { MD_FD_CHANNEL_MARKER = 4096 };
int md_fd_handoff_arm(int sender,int events,uint64_t key);
int md_fd_handoff_consumed(int sender);
int md_fd_channel_arm_handoff(struct md_fd_channel *, int events, uint64_t key);
int md_fd_channel_marker_consumed(struct md_fd_channel *);
#endif
