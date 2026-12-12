#pragma once
#include "notification_addfd.h"

struct md_private_fd_delivery { unsigned step; int fd; };

static inline int md_private_fd_reply(struct md_private_fd_delivery *p,unsigned step,
        int listener,__u64 notification) {
    if (!step || p->step!=step) return -EPROTO;
    struct seccomp_notif_resp reply={.id=notification,.val=p->fd};
    int sent;
    do { sent=ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply); } while (sent<0 && errno==EINTR);
    if (sent<0) return -errno;
    p->step=0;
    return p->fd;
}

/* Until acknowledgement the receiver must have a private FD table and cannot
 * enter application code. A lost reply leaves its FD owned by this step
 * until replay or exit. Never use this for an application-visible table. */
static inline int md_private_fd_publish(struct md_private_fd_delivery *p,int *split,
        unsigned step,int listener,struct seccomp_notif_addfd add) {
    if (!step || !(add.flags&SECCOMP_ADDFD_FLAG_SEND)) return -EINVAL;
    if (!p->step) {
        int fd=md_owned_addfd(listener,add,split);
        if (fd<0 || !*split) return fd;
        p->fd=fd; p->step=step;
    }
    return md_private_fd_reply(p,step,listener,add.id);
}
