#ifndef MD_FILE_SNAPSHOT_H
#define MD_FILE_SNAPSHOT_H
#include <stddef.h>
struct md_inode_store;
struct md_file_snapshot { int fd; unsigned flags; };
int md_file_snapshot_flags(unsigned);
int md_file_snapshot_begin(struct md_file_snapshot *, struct md_inode_store *, unsigned);
/* A directory launch uses its own root exclusively. A NULL root selects
 * the host launcher's temporary storage, never the guest working directory. */
int md_file_snapshot_begin_direct(struct md_file_snapshot *, const char *root, unsigned);
int md_file_snapshot_append(struct md_file_snapshot *, const void *, size_t);
/* Append a final chunk (NULL,0 for an already populated snapshot), then
 * return a read-only/O_PATH result. Consumes the writer even on failure. */
int md_file_snapshot_finish(struct md_file_snapshot *,const void *,size_t);
int md_file_snapshot_close(struct md_file_snapshot *);
#endif
