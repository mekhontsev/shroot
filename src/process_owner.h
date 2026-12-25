#ifndef MD_PROCESS_OWNER_H
#define MD_PROCESS_OWNER_H
#include <stdint.h>

struct md_kernel_action { uintptr_t handler, flags, restorer; uint64_t mask; };
struct md_process_signals {
    uint64_t previous_mask;
    struct md_kernel_action previous[5];
    int fd;
};
long md_process_signals_open(struct md_process_signals *);
long md_process_signals_restore(const struct md_process_signals *);
/* Reserve supervisor wake signals until exit, rolling back a failed reservation. */
int md_process_signal_reserve(const int *numbers, unsigned count);
struct signalfd_siginfo;
/* One nonblocking batch. Remaining records keep the descriptor readable. */
int md_process_signal_batch(int fd,struct signalfd_siginfo *records,unsigned capacity);
/* First cancellation in this batch, zero if none, or a negative error. */
int md_process_cancellation(int fd);
long md_process_signal(int pidfd, int signal);
/* Revalidate wait ownership after pinning the PID; a reused/nonchild PID is
 * never signalled. Works even when host proc enumeration hides the child. */
long md_process_signal_child(int pid, int signal);
long md_process_signal_children(int signal);
long md_process_close_fds(const int *keep, unsigned count);
/* Dedicated services only, after guest fork: use the existing hard FD budget. */
long md_process_service_nofile(void);
int md_process_status(int status);
long md_process_guard(long owner, const char *bootstrap,
                      char **argv, char **env, const struct md_process_signals *inherited);
#endif
