#ifndef MD_FD_CLEANUP_H
#define MD_FD_CLEANUP_H

/* Private service table. Keep slots below first and the listed slots.
 * Both paths work after fork without an allocator, locks or libc. */
enum md_fd_cleanup_start { MD_FD_CLEANUP_PROC, MD_FD_CLEANUP_RANGES };
long md_close_fds_except(unsigned first,const int *keep,unsigned count,enum md_fd_cleanup_start);
#endif
