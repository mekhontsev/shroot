#ifndef MD_FILE_CALLS_H
#define MD_FILE_CALLS_H
#include "fs.h"

#include "syscall_catalog.h"

long md_file_call(const struct md_fs *, const char *, long, const unsigned long *);
long md_file_link_result(void *out,int capacity,const void *data,size_t size);
/* Direct rootfs only. The caller supplies a local path and retains the exact
 * resolved spelling used for open, not a second walk after acquisition. */
long md_file_open_direct(const struct md_fs *, const char *exe, int base, const char *path,
    int flags, unsigned mode, char resolved[PATH_MAX]);
#endif
