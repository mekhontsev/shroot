#ifndef MD_NOTIFICATION_ID_H
#define MD_NOTIFICATION_ID_H
#include <errno.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <sys/ioctl.h>

/* The first listener ABI encoded ID_VALID as read despite consuming the ID.
 * Linux still accepts that encoding. Use it directly on every host; accept
 * either spelling on guest listeners. */
#define MD_NOTIFY_ID_ORIGINAL _IOR(SECCOMP_IOC_MAGIC,2,__u64)
#define MD_NOTIFY_ID_WRITE _IOW(SECCOMP_IOC_MAGIC,2,__u64)

static inline int md_notification_validate(int listener,uint64_t id) {
    int result;
    do { result=ioctl(listener,MD_NOTIFY_ID_ORIGINAL,&id); } while (result<0 && errno==EINTR);
    return result<0 ? -errno : 0;
}

/* A pending result may move to another request only after confirmed expiry. */
static inline int md_notification_require_expired(int listener,uint64_t id) {
    int error=md_notification_validate(listener,id);
    return error==-ENOENT ? 0 : error ? error : -EBUSY;
}
#endif
