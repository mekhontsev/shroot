#ifndef MD_TASK_STATUS_H
#define MD_TASK_STATUS_H
#include <stdint.h>
#include <sys/types.h>
#include <sys/resource.h>
/* Kernel state read by its native owner, never cached or changed to inspect it. */
long md_task_status_open(int tid);
long md_task_maps_open(int tid);
/* The caller owns the descriptor; each read starts a fresh proc snapshot. */
long md_task_umask_fd(int fd);
long md_task_umask(int tid);
long md_task_signal_dispositions(int tid, uint64_t *caught, uint64_t *ignored);
struct md_capabilities;
long md_task_capabilities(int tid,struct md_capabilities *);
/* One observation, not a held stop: 1 if asleep without any of the specified
 * thread-directed signals pending, 0 otherwise, negative if unknown. */
int md_task_sleep_unless_pending(int tid,uint64_t mask);
long md_task_parent(int tid);
long md_task_fd_capacity(int tid);
/* FDSize bounds all occupied and reserved numbers. An unknown or larger
 * table proves nothing: there can still be holes below the soft limit. */
static inline int md_task_fd_headroom(int tid,rlim_t limit) {
    long size=md_task_fd_capacity(tid);
    return size>0 && (rlim_t)size<limit;
}
/* 0/1 from the kernel, or a negative error when not observable. */
long md_task_core_dumping(int tid);
int md_task_child_class(pid_t,pid_t *group,int *exit_signal);
/* Cross-task prlimit may be denied by Android while its proc snapshot is readable. */
long md_task_limit(int tid,unsigned resource,struct rlimit *value);
long md_task_limit_fd(int fd,unsigned resource,struct rlimit *value);
#endif
