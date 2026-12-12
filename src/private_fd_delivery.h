#pragma once
#include "fd_inbox.h"
#include "notification_addfd.h"
#include <limits.h>
#include <unistd.h>

struct md_private_fd_delivery { unsigned step; int fd; uint64_t inbox; };
/* Use only for a valid private installation after trying plain ADDFD.
 * The original notification ioctl handler rejected unknown commands with
 * EINVAL. Permission and resource failures remain authoritative. */
static inline int md_private_fd_absent(int result) {
    return result==-EINVAL || result==-ENOTTY || result==-ENOSYS;
}

static inline int md_private_fd_reply(struct md_private_fd_delivery *p,unsigned step,
        int listener,__u64 notification) {
    if (!step || p->step!=step) return -EPROTO;
    struct seccomp_notif_resp reply={.id=notification,.val=p->fd};
    if (p->inbox) reply.val|=(uint64_t)getpid()<<32;
    int sent;
    do { sent=ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply); } while (sent<0 && errno==EINTR);
    if (sent<0) return -errno;
    p->step=0; p->inbox=0;
    return p->fd;
}

/* Without SETFD the reply echoes the listening slot, not a prediction of
 * the SCM_RIGHTS result. The step owns the queued file across reply loss. */
static inline int md_private_fd_offer(struct md_private_fd_delivery *p,unsigned step,
        int listener,struct seccomp_notif_addfd add,pid_t recipient,uint64_t inbox,uint64_t slot) {
    if (!step || !inbox || slot>INT_MAX || (p->step && p->inbox!=inbox)) return -EPROTO;
    if (!p->step) {
        int error=md_fd_inbox_offer(inbox,recipient,(int)add.srcfd);
        if (error) return error;
        p->fd=(int)((add.flags&SECCOMP_ADDFD_FLAG_SETFD) ? add.newfd : slot);
        p->step=step; p->inbox=inbox;
    }
    return md_private_fd_reply(p,step,listener,add.id);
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
