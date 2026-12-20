#pragma once
#include "interception_buffers.h"
#include "resource_order.h"
#include <linux/seccomp.h>
#include <sys/types.h>

/* One receiver, one already serialized FD-table turn. The owner drives this
 * between collected syscall exits; no guest instruction touches the parcel. */
struct md_task_call;
struct md_interception_memory;
struct md_fd_origins;
struct md_fd_channel;
/* Progress: zero while running, one when settled. A cold socket may
 * consume the sole free slot; the caller still owns the original turn. */
enum { MD_TASK_INBOX_LAST_SLOT=2 };
struct md_task_inbox {
    struct md_interception_buffer buffer;
    struct md_resource_order output;
    struct md_fd_channel *channel;
    uint64_t token;
    struct seccomp_notif_addfd request;
    uintptr_t remote;
    pid_t recipient;
    int server,client,received,result;
    unsigned stage;
};
int md_task_inbox_begin(struct md_task_inbox *,pid_t,struct md_interception_memory *,struct md_fd_origins *,
    const struct seccomp_notif_addfd *,struct md_task_call *);
int md_task_inbox_advance(struct md_task_inbox *,struct md_task_call *);
void md_task_inbox_dispose(struct md_task_inbox *);
