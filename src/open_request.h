#ifndef MD_OPEN_REQUEST_H
#define MD_OPEN_REQUEST_H
#include <linux/openat2.h>
#include "linux_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

/* A final link retained by NOFOLLOW or supplied as an O_PATH image
 * fails before the regular-file requirement. Never open an endpoint. */
static inline int md_open_image_type(mode_t mode) {
    return S_ISREG(mode) ? 0 : S_ISLNK(mode) ? -ELOOP : -EACCES;
}

static inline int md_open_inode_type(mode_t mode,unsigned flags,int image) {
    if (flags&O_PATH) return 0;
    if (image) return md_open_image_type(mode);
    return S_ISLNK(mode) ? -ELOOP : S_ISSOCK(mode) ? -ENXIO : 0;
}

/* openat ignores data and creation flags on path references. openat2
 * rejects that combination before it reaches the common path walker. */
static inline unsigned md_open_effective_flags(unsigned flags) {
    return flags&O_PATH ? flags&(O_PATH|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW) : flags;
}

static inline int md_open_creates(uint64_t flags) {
    return !(flags&O_PATH) && ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE);
}
/* Publishing a name or truncating data cannot precede EMFILE in the
 * opening task. A caller-side open plan gets this ordering from the kernel. */
static inline int md_open_effectful(unsigned flags) {
    return !(flags&O_PATH) && (flags&(O_CREAT|O_TRUNC));
}

/* Validation is independent of the transport that captured open_how. */
static inline int md_open_how_validate(const struct open_how *how) {
    const uint64_t allowed=MD_O_ACCMODE|O_CREAT|O_EXCL|O_NOCTTY|O_TRUNC|O_APPEND|
        O_NONBLOCK|O_DSYNC|O_ASYNC|O_DIRECT|MD_O_LARGEFILE|O_DIRECTORY|O_NOFOLLOW|
        O_NOATIME|O_CLOEXEC|O_SYNC|O_PATH|O_TMPFILE;
    if ((how->flags&~allowed) || (how->mode&~07777UL)) return -EINVAL;
    if (how->mode && !(how->flags&O_CREAT) && (how->flags&O_TMPFILE)!=O_TMPFILE) return -EINVAL;
    if (how->flags!=md_open_effective_flags(how->flags)) return -EINVAL;
    if ((how->flags&(O_CREAT|O_DIRECTORY))==(O_CREAT|O_DIRECTORY)) return -EINVAL;
    if ((how->flags&O_TMPFILE)==O_TMPFILE && !(how->flags&(O_WRONLY|O_RDWR))) return -EINVAL;
    if (how->resolve&~(RESOLVE_BENEATH|RESOLVE_IN_ROOT|RESOLVE_NO_SYMLINKS|
            RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV|RESOLVE_CACHED)) return -EINVAL;
    if ((how->resolve&(RESOLVE_IN_ROOT|RESOLVE_BENEATH))==(RESOLVE_IN_ROOT|RESOLVE_BENEATH)) return -EINVAL;
    return 0;
}
#endif
