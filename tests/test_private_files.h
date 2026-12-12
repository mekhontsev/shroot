#ifndef MD_TEST_PRIVATE_FILES_H
#define MD_TEST_PRIVATE_FILES_H

#include <errno.h>
#include <limits.h>
#include <linux/close_range.h>
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Split without closing a live slot. Only a missing close_range needs
 * the older operation; a policy denial is a failure, not a feature probe. */
static inline int md_test_private_fd_table(void) {
    if (!syscall(SYS_close_range,UINT_MAX,UINT_MAX,CLOSE_RANGE_UNSHARE)) return 0;
    if (errno==ENOSYS) return unshare(CLONE_FILES);
    return -1;
}
#endif
