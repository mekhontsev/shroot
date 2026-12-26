#ifndef SHROOT_TEST_TMPFILE_H
#define SHROOT_TEST_TMPFILE_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static inline int md_test_tmpfile_unsupported(int error) {
    return error==EOPNOTSUPP || error==EINVAL || error==EISDIR;
}

/* Probe the attachment itself, independently of the mount implementation.
 * Access, resource and IO failures are never evidence of missing support. */
static inline int md_test_tmpfile_error(int directory,int flags) {
    int fd=openat(directory,".",flags|O_CLOEXEC,0600);
    if (fd<0) {
        if (md_test_tmpfile_unsupported(errno)) return -errno;
        perror("control openat O_TMPFILE"); abort();
    }
    if (close(fd)) { perror("control close O_TMPFILE"); abort(); }
    return 0;
}

#endif
