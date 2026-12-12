#ifndef MD_FD_CLEANUP_H
#define MD_FD_CLEANUP_H
#include <errno.h>
#include <limits.h>
#include <stddef.h>

/* Only observer visibility/capacity failures permit a private table probe.
 * Decoding errors, dead tasks and errors from the task itself are final. */
static inline int md_fd_cleanup_needs_bound(int error) {
    return error==-ENOENT || error==-EACCES || error==-EPERM || error==-EMFILE
        || error==-ENFILE || error==-ENOTSUP;
}

/* Linux truncates pselect6 to the allocated table, then copies whole words.
 * With nfds=slots+1 the second bit of the final word is padding, never a
 * polled FD. A copied word clears it; a truncated set leaves it untouched.
 * The table must be private and stable for the entire walk. */
enum { MD_FD_BOUND_FIRST=sizeof(unsigned long)*CHAR_BIT, MD_FD_BOUND_BIT=2 };
static inline size_t md_fd_bound_word(unsigned slots) {
    return slots/MD_FD_BOUND_FIRST;
}
/* A positive bound finishes the walk; zero advances to the next probe. */
static inline int md_fd_bound_result(unsigned *slots,unsigned long word) {
    if (word==MD_FD_BOUND_BIT) return (int)*slots;
    if (word) return -EIO;
    if (*slots>INT_MAX/2) return -EOVERFLOW;
    *slots*=2;
    return 0;
}

/* Private service table. Keep slots below first and the listed slots.
 * Both paths work after fork without an allocator, locks or libc. */
enum md_fd_cleanup_start { MD_FD_CLEANUP_PROC, MD_FD_CLEANUP_RANGES };
long md_close_fds_except(unsigned first,const int *keep,unsigned count,enum md_fd_cleanup_start);
/* Private table only. BOUND returns a slot ceiling without closing anything.
 * PROBE checks for holes when the caller could not enumerate fd/. */
enum md_fd_cleanup_step { MD_FD_MASK_CLOSE, MD_FD_MASK_PROBE, MD_FD_MASK_BOUND };
long md_close_fd_mask(unsigned first,unsigned long mask,enum md_fd_cleanup_step);
#endif
