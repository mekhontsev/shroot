#ifndef MD_FD_CAPTURE_H
#define MD_FD_CAPTURE_H
#include "fd_channel.h"
#include "fd_inbox.h"
#include "fd_origins.h"
#include "received_fds.h"
#include "socket_abi.h"

enum { MD_FD_CAPTURE_MAX=1+MD_FD_RECEIPT_MAX }; /* endpoint and its inputs */
/* For a maximum-sized send, capture the socket separately. All application
 * rights must be validated together even when file_receive strips a suffix. */
static inline unsigned md_fd_capture_chunk(unsigned remaining) {
    return remaining>MD_FD_RECEIPT_MAX ? remaining-MD_FD_RECEIPT_MAX : remaining;
}

enum { MD_FD_CAPTURE_SEND=1, MD_FD_CAPTURE_ADMIT, MD_FD_CAPTURE_CHECK, MD_FD_CAPTURE_ONCE };
struct md_fd_capture_frame {
    uint64_t token;
    int endpoint;
    unsigned offset, count;
    union {
        struct md_fd_channel_observation observation;
        struct md_fd_inbox_address inbox;
    };
};
/* The enclosing operation owns the table turn through all exports. Captures
 * contain only exact descriptions; no descriptor is reopened by pathname. */
struct md_fd_capture {
    struct md_fd_channel *channel;
    struct md_fd_channel_capture packet;
    struct md_received_fds *result;
    unsigned count;
    int endpoint, checking, confirmed;
    pid_t sender; /* Nonzero owns listener until receipt or cancellation. */
    int listener;
};
/* Under the same table turn: 1 transfers exact native custody, 0 needs the
 * task-affine export, negative errno fails. A partial vector never escapes.
 * The task owner retains process under the task_descriptor lifetime contract. */
int md_fd_capture_native(pid_t,int *process,const int *,unsigned,struct md_received_fds **);
/* Export one description without leaving a channel in the caller's table.
 * The sender closes its temporary endpoint before acknowledging the offer. */
int md_fd_capture_once(struct md_fd_capture *,pid_t sender,struct md_fd_capture_frame *);
int md_fd_capture_progress(struct md_fd_capture *, struct md_fd_origins *, pid_t,
        unsigned count,enum md_fd_capture_mode,struct md_fd_capture_frame *);
int md_fd_capture_observed(struct md_fd_capture *, struct md_fd_origins *, const struct md_fd_capture_frame *);
int md_fd_capture_admit(struct md_fd_capture *,struct md_fd_origins *,const struct md_fd_channel_gate *);
int md_fd_capture_sent(struct md_fd_capture *,long result);
struct md_received_fds *md_fd_capture_take(struct md_fd_capture *);
void md_fd_capture_cancel(struct md_fd_capture *);
#endif
