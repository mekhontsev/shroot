#ifndef MD_IOVEC_ABI_H
#define MD_IOVEC_ABI_H
#include <errno.h>
#include <stdint.h>
#include <sys/uio.h>

enum { MD_UIO_MAXIOV=1024 };

/* readv/writev and positional variants import an unsigned count.
 * A socket message header instead carries a full-width msg_iovlen. */
static inline int md_iov_syscall_count(uint64_t arg) {
    uint32_t count=(uint32_t)arg;
    return count>MD_UIO_MAXIOV ? -EINVAL : (int)count;
}
static inline ssize_t md_iov_size(const struct iovec *vectors,unsigned count) {
    size_t total=0;
    for (unsigned i=0;i<count;++i) {
        if (vectors[i].iov_len>(size_t)PTRDIFF_MAX-total) return -EINVAL;
        total+=vectors[i].iov_len;
    }
    return (ssize_t)total;
}
#endif
