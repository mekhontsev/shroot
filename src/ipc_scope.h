#ifndef MD_IPC_SCOPE_H
#define MD_IPC_SCOPE_H
#include "ipc_credentials.h"
#include <stdatomic.h>
#include <sys/types.h>

/* Internal epoch/store custody, independent of the worker's SQLite handle. */
struct md_fd_messages;
struct md_ipc_scope {
    atomic_uint refs;
    atomic_int pin;
    int lease, root;
    dev_t device;
    ino_t inode;
    struct md_fd_messages *local_messages;
};
/* Borrowed while the caller retains this scope. Queuing a duplicate keeps
 * the epoch and its store alive independently of every runtime process. */
int md_ipc_scope_pin(struct md_ipc_scope *);
void md_ipc_scope_release(struct md_ipc_scope *);
#endif
