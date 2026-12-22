#ifndef MD_WAIT_SELECTOR_H
#define MD_WAIT_SELECTOR_H
#include <linux/seccomp.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef P_PIDFD
#define P_PIDFD 3
#endif

struct md_wait_selector { int type; pid_t id; };

/* Decode only for child selection. Policy and restart keep the raw registers.
 * The wait4 group INT_MIN has no positive pid_t; leave it to the kernel. */
static inline struct md_wait_selector md_wait_selector(const struct seccomp_data *call) {
    if (call->nr==SYS_waitid)
        return (struct md_wait_selector){(int)call->args[0],(pid_t)call->args[1]};
    pid_t pid=(pid_t)call->args[0];
    if (pid>0) return (struct md_wait_selector){P_PID,pid};
    if (pid==-1) return (struct md_wait_selector){P_ALL,0};
    return (struct md_wait_selector){P_PGID,pid==INT32_MIN ? pid : -pid};
}

#endif
