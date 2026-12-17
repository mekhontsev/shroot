#ifndef MD_TEST_FD_FLAGS_H
#define MD_TEST_FD_FLAGS_H

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>

/* A failed query sets every bit in a mask test. Validate it before masking. */
static inline int md_test_status_flags(int fd) {
    int flags=fcntl(fd,F_GETFL);
    if (flags<0) { perror("F_GETFL"); abort(); }
    return flags;
}
#endif
