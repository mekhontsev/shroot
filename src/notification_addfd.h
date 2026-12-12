#pragma once
#include <errno.h>
#include <linux/seccomp.h>
#include <sys/ioctl.h>
#ifdef MD_KERNEL_TESTING
#include "kernel_profile.h"
#endif

static inline int md_notification_addfd(int listener,const struct seccomp_notif_addfd *add) {
#ifdef MD_KERNEL_TESTING
    /* A seccomp selector cannot inspect the ioctl payload. */
    if (add->flags&md_test_addfd_unsupported) return -EINVAL;
#endif
    int fd=ioctl(listener,SECCOMP_IOCTL_NOTIF_ADDFD,add);
    return fd<0 ? -errno : fd;
}

/* The caller must own the installed FD even when the notification expires
 * before its separate reply. A nonnegative result is the installation receipt. */
static inline int md_owned_addfd(int listener,struct seccomp_notif_addfd add,int *split) {
    if (!(add.flags&SECCOMP_ADDFD_FLAG_SEND)) return -EINVAL;
    if (!*split) {
        int fd=md_notification_addfd(listener,&add);
        if (fd!=-EINVAL) return fd;
    }
    add.flags&=~SECCOMP_ADDFD_FLAG_SEND;
    int fd=md_notification_addfd(listener,&add);
    if (fd>=0) *split=1;
    return fd;
}
