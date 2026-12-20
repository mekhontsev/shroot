#ifndef SHROOT_TEST_NOTIFICATION_PEER_H
#define SHROOT_TEST_NOTIFICATION_PEER_H

#include "event_wait.h"
#include "fs_wire.h"
#include <fcntl.h>
#include <unistd.h>

/* Native controls exchange either one CLOEXEC descriptor or an explicit
 * errno, never a successful header with missing or extra rights. */
struct notification_hello { uintptr_t address; int source; pid_t pid; int error; };

static inline int notification_ready(int fd) {
    struct pollfd item = {.fd = fd, .events = POLLIN};
    long now = md_event_now();
    /* EVENT_WAIT: channel, notification or child exit. HUP alone is not data. */
    return fd >= 0 && now >= 0 && !md_event_wait(&item, 1, now + 5000000000LL)
        && (item.revents & POLLIN);
}

static inline int notification_send(int channel, int fd, const struct notification_hello *hello) {
    return md_fs_send_fds(channel, hello, sizeof(*hello), &fd, fd >= 0) == sizeof(*hello);
}

static inline int notification_receive(int channel, struct notification_hello *hello, int *fd) {
    if (!notification_ready(channel)) return 0;
    struct md_fs_rights rights;
    if (md_fs_receive(channel, hello, sizeof(*hello), &rights) != sizeof(*hello)
            || rights.count != (unsigned)!hello->error
            || (rights.count && fcntl(rights.fd[0], F_GETFD) != FD_CLOEXEC)) {
        md_fs_close_rights(&rights);
        return 0;
    }
    *fd = rights.count ? rights.fd[0] : -1;
    return 1;
}
#endif
