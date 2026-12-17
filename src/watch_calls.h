#ifndef MD_WATCH_CALLS_H
#define MD_WATCH_CALLS_H
#include "fs.h"
#include <errno.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
/* Linux UIO_MAXIOV is not exposed by all freestanding libc headers. */
enum { MD_WATCH_IOV_MAX = 1024 };
static inline ssize_t md_watch_iov_size(const struct iovec *vectors, unsigned count) {
    size_t total = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (vectors[i].iov_len > (size_t)PTRDIFF_MAX - total) return -EINVAL;
        total += vectors[i].iov_len;
    }
    return (ssize_t)total;
}
/* Call only after typed control/terminal/filesystem owners have classified it. */
static inline int md_watch_ioctl_native(long nr,unsigned long command) {
    return nr==SYS_ioctl && (unsigned)command!=FIONREAD;
}
long md_watch_call(const struct md_fs *, long, const unsigned long *);
long md_watch_contains(const struct md_fs *, int fd);
long md_watch_read_local(const struct md_fs *, long, const unsigned long *);
#endif
