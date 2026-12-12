#ifndef MD_FD_TABLE_OBSERVATION_H
#define MD_FD_TABLE_OBSERVATION_H
#include "fd_receipt.h"
#include "fd_range.h"

/* A supervisor buffer lease owns the exact task's proc directory between
 * pages. It follows that task's current table, not a snapshot of its slots. */
struct md_fd_range_reader { pid_t actor; int directory; int64_t next; };
void md_fd_range_reader_close(struct md_fd_range_reader *);
int md_fd_range_reader_read(struct md_fd_range_reader *,pid_t,unsigned,unsigned,int64_t,struct md_fd_range_page *);
/* Sole-owner cleanup mutates the directory between pages. Read from first
 * afresh; if fd/ is hidden, slots bounds a scan of the same private table. */
int md_fd_private_cleanup_page(pid_t,unsigned first,struct md_fd_range_page *);
/* Optional immutable prefix of the caller's rollback journal. The buffer
 * lease owns it; appending cannot change previously accepted entries. */
struct md_fd_range_archive { unsigned count,capacity; int fds[]; };
int md_fd_range_archive_page(struct md_fd_range_archive **,unsigned action,unsigned long offset,
        unsigned first,unsigned last,struct md_fd_range_page *);
void md_fd_range_archive_release(struct md_fd_range_archive **);

/* Borrowed /proc/<exact tid>/fd with an exclusive cursor; no table or OFD
 * references are retained. The receive must be the only table mutation
 * between begin and read, including completion of earlier pending allocations.
 * A proc hole is not proof of an available slot. Displaced installs outside
 * the expected prefix are rejected, not reported as an empty receipt.
 * Read at syscall completion or PTRACE_EVENT_EXIT, never after task reaping. */
struct md_fd_table_observation {
    int directory;
    unsigned capacity,visible;
    int candidates[MD_FD_RECEIPT_MAX];
};
/* Zero-initialized caller-owned storage; no allocation or descriptor duplication. */
int md_fd_table_observation_begin(struct md_fd_table_observation *, int directory, unsigned capacity);
/* Installed prefix, or explicit observation failure; never reads guest memory.
 * Output remains unchanged on failure. The caller owns directory through read. */
int md_fd_table_observation_read(const struct md_fd_table_observation *, int *numbers);
#endif
