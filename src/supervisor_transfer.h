#ifndef MD_SUPERVISOR_TRANSFER_H
#define MD_SUPERVISOR_TRANSFER_H
#include "guest_transfer.h"
#include "supervisor_thread.h"
#include <errno.h>

int read_string(pid_t pid, uintptr_t address, char *text, size_t capacity);
static inline int transfer_denied(ssize_t result) {
    return result==-EPERM || result==-EACCES;
}

/* NULL registers select the retained resident entry; otherwise the caller
 * owns a stopped continuation and signal shield. Completion restores that
 * ownership before invoking the caller, including on EFAULT. Direct access
 * does not allocate or enter the tracee. */
void transfer_begin(struct thread *,const struct user_pt_regs *,uintptr_t,void *,size_t,
    enum md_guest_transfer_kind,void (*complete)(struct thread *,int));
/* The caller already tried direct access before acquiring the continuation.
 * Continue in the task without probing the same address a second time. */
void transfer_via_task(struct thread *,const struct user_pt_regs *,uintptr_t,void *,size_t,
    enum md_guest_transfer_kind,void (*complete)(struct thread *,int));
void transfer_progress(struct thread *);
void transfer_response(struct thread *,long);
int transfer_checkpoint(struct thread *,uintptr_t,const struct user_pt_regs *);
void transfer_discard(struct thread *);
#endif
