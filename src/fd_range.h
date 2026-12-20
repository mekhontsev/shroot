#ifndef MD_FD_RANGE_H
#define MD_FD_RANGE_H
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <linux/close_range.h>

/* A proc cursor is opaque. A zero next cursor ends the vector, not the range
 * of supported descriptor numbers. */
struct md_fd_range_page {
    int64_t next;
    unsigned count;
    unsigned slots; /* Fallback only: sampled table capacity, zero if unknown. */
    int numbers[128];
    /* A shared journal must survive validation of holes in the same page. */
    unsigned long allocation[64];
};
enum md_fd_range_action { MD_RANGE_ENUMERATE, MD_RANGE_APPEND, MD_RANGE_LOAD };
/* Recheck only marks exposed to cancellation. The first call uses
 * INT_MAX and no evidence. Each subsequent call reports the previous
 * slot and returns the next lower candidate, or -1 at the end. */
struct md_fd_order;
enum md_fd_mark_evidence { MD_FD_MARK_UNKNOWN, MD_FD_MARK_FREE, MD_FD_MARK_RESERVED };
int md_fd_mark_below(const struct md_fd_order *,int before,enum md_fd_mark_evidence);
enum {
    MD_FD_RANGE_SHARED=1, /* Enumeration is not a snapshot of a shared table. */
    MD_FD_RANGE_NO_DIRECTORY /* Only the calling task can continue its private scan. */
};
/* INT_MAX bounds the number of slots, not the last allocatable index. */
static inline int md_fd_number_possible(unsigned long number) { return number<INT_MAX; }
/* Linux releases the slot before reporting late close errors. Retire the
 * annotation and never try the same number again in a range walk. */
static inline int md_fd_close_committed(long result) {
    return !result || result==-EINTR || result==-EIO || result==-ENOSPC || result==-EDQUOT;
}
static inline int md_range_mark_flags(unsigned flags) {
    return flags==CLOSE_RANGE_CLOEXEC || flags==(CLOSE_RANGE_CLOEXEC|CLOSE_RANGE_UNSHARE);
}
/* EINVAL on a valid mark leaves the native split available. ENOSYS has
 * already established that the caller needs unshare(CLONE_FILES). */
enum md_range_split { MD_RANGE_KEEP, MD_RANGE_SPLIT_NATIVE, MD_RANGE_SPLIT_FILES };
long md_guest_range_mark(unsigned first,unsigned last,enum md_range_split split);
long md_guest_range_close(unsigned first,unsigned last,int detach);
long md_guest_ordered_flags(int fd,unsigned command,unsigned plan);
void md_guest_allocation_finish(long fd);
#endif
