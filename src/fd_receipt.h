#ifndef MD_FD_RECEIPT_H
#define MD_FD_RECEIPT_H
#include "socket_abi.h"
#include "fd_numbers.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Kernel recvmsg output in a retained shared mapping. Pointer fields belong to
 * the receiving task; the supervisor reads only lengths and control bytes,
 * after syscall completion or the task's terminal event. */
struct md_fd_receipt {
    struct md_msghdr message;
    struct iovec vector;
    unsigned char byte;
    _Alignas(struct md_cmsghdr) unsigned char control[];
};
/* Capacity belongs to the retained operation, never to the writable mapping.
 * A receipt contains one rights parcel; payload/address publication is separate. */
static inline size_t md_fd_receipt_size(unsigned capacity) {
    return capacity && capacity<=MD_FD_RECEIPT_MAX
        ? offsetof(struct md_fd_receipt,control)+MD_CMSG_SPACE(capacity*sizeof(int)) : 0;
}
static inline int md_fd_receipt_reset(struct md_fd_receipt *r, unsigned capacity) {
    size_t size=md_fd_receipt_size(capacity);
    if (!r || !size) return -EINVAL;
    memset(r,0,size);
    r->vector=(struct iovec){&r->byte,1};
    r->message=(struct md_msghdr){.msg_iov=&r->vector,.msg_iovlen=1,
        .msg_control=r->control,.msg_controllen=MD_CMSG_LEN(capacity*sizeof(int))};
    return 0;
}
static inline int md_fd_receipt_read(const struct md_fd_receipt *r, unsigned capacity, int *fds) {
    if (!r || !fds || !md_fd_receipt_size(capacity)) return -EINVAL;
    size_t length=r->message.msg_controllen;
    if (length>MD_CMSG_LEN(capacity*sizeof(int))) return -EPROTO;
    const struct md_cmsghdr *c=(const void *)r->control;
    if (!length || !c->cmsg_len) return 0;
    if (length<MD_CMSG_LEN(0)
            || c->cmsg_len<MD_CMSG_LEN(0) || c->cmsg_len>length
            || c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS) return -EPROTO;
    size_t bytes=c->cmsg_len-MD_CMSG_LEN(0);
    if (bytes%sizeof(int) || bytes>capacity*sizeof(int) || length>MD_CMSG_SPACE(bytes)) return -EPROTO;
    unsigned count=bytes/sizeof(int);
    const int *numbers=(const void *)MD_CMSG_DATA(c);
    if (!count) return 0;
    if (count==1) {
        int fd=numbers[0];
        if (fd<0) return -EPROTO;
        *fds=fd;
        return 1;
    }
    if (!md_fd_numbers_distinct(numbers,count)) return -EPROTO;
    memcpy(fds,numbers,bytes);
    return (int)count;
}
/* Private single-right packets are indivisible. A rejected packet may
 * still have installed a right; the receiving table must retire it. */
static inline int md_fd_receipt_one(const struct md_fd_receipt *r,int *fd) {
    *fd=-1;
    int count=md_fd_receipt_read(r,1,fd);
    if (!count && (r->message.msg_flags&MSG_CTRUNC)) return -EMFILE;
    if (count!=1 || (r->message.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) return -EPROTO;
    return 0;
}
#endif
