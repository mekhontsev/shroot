#ifndef SHROOT_LAUNCH_RESOURCES_H
#define SHROOT_LAUNCH_RESOURCES_H
#include "arguments.h"
#include "launch_options.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>

/* Launch-only custody. The descriptors are opaque resources, not guest IO. */
static inline int md_owner_fds_add(struct md_arguments *owners, char *value) {
    int fd = md_owner_fd(value);
    if (fd < 0) return fd;
    long flags = RAW3(fcntl, fd, F_GETFD, 0);
    if (flags < 0) return (int)flags;
    for (size_t i = 0; i < owners->count; ++i)
        if (md_owner_fd(owners->values[i]) == fd) return -EINVAL;
    return md_arguments_push(owners, value);
}
static inline void md_owner_fds_close(const struct md_arguments *owners) {
    for (size_t i = 0; i < owners->count; ++i) RAW1(close, md_owner_fd(owners->values[i]));
}
#endif
