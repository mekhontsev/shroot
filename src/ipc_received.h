#ifndef MD_IPC_RECEIVED_H
#define MD_IPC_RECEIVED_H
#include "received_info.h"
#include "received_fds.h"
struct md_ipc_capsules;
struct md_fs_context;
/* Worker-only, one message from captured [socket, rights...] custody. Native
 * messages borrow their original indices even on registered datagram sockets.
 * Only decoded messages return indices into a separate immutable data vector.
 * Inspection can identify native descriptions in place. The caller must not
 * access the pinned input until completion. Cache is lazy; free after join. */
int md_ipc_received_message(struct md_ipc_capsules **, struct md_fs_context *,
    struct md_received_fds *, const int *, unsigned,
    struct md_received_message *, struct md_received_fds **);
#endif
