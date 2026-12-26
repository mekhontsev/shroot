#ifndef SHROOT_TEST_FD_RIGHTS_H
#define SHROOT_TEST_FD_RIGHTS_H

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/* Fixture protocol: one byte and one descriptor or a pair. Keep the receipt
 * independent of the runtime's own ancillary parser. */
enum { MD_TEST_FD_BYTE = 'x' };
static inline void md_test_send_fds(int socket, const int *fds, unsigned count, int flags) {
    assert(count==1 || count==2);
    size_t bytes=count*sizeof(*fds);
    char byte = MD_TEST_FD_BYTE;
    struct iovec data = {&byte, 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(2*sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = CMSG_SPACE(bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(bytes);
    memcpy(CMSG_DATA(header), fds, bytes);
    ssize_t sent=sendmsg(socket, &msg, MSG_NOSIGNAL | flags);
    if (sent!=1) perror("sendmsg rights");
    assert(sent==1);
}

static inline void md_test_receive_fds(int socket, int *fds, unsigned count, int flags) {
    assert(count==1 || count==2);
    size_t bytes=count*sizeof(*fds);
    char byte = 0;
    struct iovec data = {&byte, 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(2*sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = CMSG_SPACE(bytes)};
    /* EVENT_WAIT: the enclosing fixture deadline bounds a missing peer. */
    assert(recvmsg(socket, &msg, flags) == 1 && byte == MD_TEST_FD_BYTE
           && msg.msg_flags == (flags & MSG_CMSG_CLOEXEC));
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    assert(msg.msg_controllen == CMSG_SPACE(bytes) && header
           && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS
           && header->cmsg_len == CMSG_LEN(bytes));
    memcpy(fds, CMSG_DATA(header), bytes);
    for (unsigned i=0;i<count;++i)
        assert(fds[i]>=0 && fcntl(fds[i],F_GETFD)==(flags & MSG_CMSG_CLOEXEC ? FD_CLOEXEC : 0));
}

static inline void md_test_send_fd(int socket, int fd, int flags) {
    md_test_send_fds(socket,&fd,1,flags);
}
static inline int md_test_receive_fd(int socket, int flags) {
    int fd;
    md_test_receive_fds(socket,&fd,1,flags);
    return fd;
}
#endif
