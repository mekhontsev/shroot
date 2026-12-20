#ifndef SHROOT_TEST_ONE_FD_H
#define SHROOT_TEST_ONE_FD_H

#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>

/* Fixture protocol: one byte and exactly one right. Keep the receipt
 * independent of the runtime's own ancillary parser. */
enum { MD_TEST_FD_BYTE = 'x' };
static inline void md_test_send_fd(int socket, int fd, int flags) {
    char byte = MD_TEST_FD_BYTE;
    struct iovec data = {&byte, 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(fd));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    assert(sendmsg(socket, &msg, MSG_NOSIGNAL | flags) == 1);
}

static inline int md_test_receive_fd(int socket, int flags) {
    char byte = 0;
    struct iovec data = {&byte, 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    /* EVENT_WAIT: the enclosing fixture deadline bounds a missing peer. */
    assert(recvmsg(socket, &msg, flags) == 1 && byte == MD_TEST_FD_BYTE
           && msg.msg_flags == (flags & MSG_CMSG_CLOEXEC));
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    assert(msg.msg_controllen == sizeof(control.bytes) && header
           && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS
           && header->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd;
    memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    assert(fd >= 0 && fcntl(fd, F_GETFD) == (flags & MSG_CMSG_CLOEXEC ? FD_CLOEXEC : 0));
    return fd;
}
#endif
