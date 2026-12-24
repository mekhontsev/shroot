#ifndef MD_FS_PATH_CALL_H
#define MD_FS_PATH_CALL_H
#include "fs_operation.h"
#include "open_request.h"
#include "statx_abi.h"
#include <fcntl.h>
#include <errno.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <sys/syscall.h>

/* Scalar decoding is shared by stopped-task capture and the task-local adapter.
 * Capturing operands and deciding host boundaries remain their owners' jobs. */
static inline int md_fs_name_flags_valid(long nr,unsigned arg2,unsigned arg4) {
    /* Reject invalid namespace mutations before copying either pathname. */
    switch (nr) {
    case SYS_unlinkat: return !(arg2&~AT_REMOVEDIR);
    case SYS_linkat: return !(arg4&~(AT_EMPTY_PATH|AT_SYMLINK_FOLLOW));
    case SYS_renameat2:
        if (arg4&RENAME_EXCHANGE) return arg4==RENAME_EXCHANGE;
        return !(arg4&~(RENAME_NOREPLACE|RENAME_WHITEOUT));
    default: return 1;
    }
}
/* Only at syscall capture: an internal request may already hold a resolved
 * object (e.g. /proc/self/fd/N) and legitimately have no name left. */
static inline int md_fs_empty_path_operand(long nr,unsigned arg4) {
    switch (nr) {
    case SYS_readlinkat: return 1;
    case SYS_linkat: return !!(arg4&AT_EMPTY_PATH);
    case SYS_newfstatat: case SYS_statx: case SYS_faccessat2:
    case SYS_fchmodat2: case SYS_fchownat: case SYS_utimensat:
        return 1; /* Metadata decoders validate flags, including AT_EMPTY_PATH. */
    default: return 0;
    }
}
/* These calls address the directory FD itself when the pathname is "".
 * A missing pointer (notably futimens) is a separate ABI, not a string. */
static inline int md_fs_empty_descriptor(long nr,unsigned arg2,unsigned arg3,unsigned arg4) {
    switch (nr) {
    case SYS_readlinkat: return 1;
    case SYS_statx: return !!(arg2&AT_EMPTY_PATH);
    case SYS_fchownat: return !!(arg4&AT_EMPTY_PATH);
    case SYS_newfstatat: case SYS_faccessat2: case SYS_fchmodat2: return !!(arg3&AT_EMPTY_PATH);
    default: return 0;
    }
}
static inline int md_fs_stat_flags(long nr,unsigned arg2,unsigned arg3) {
    unsigned flags=arg3;
    if (nr==SYS_statx) {
        if ((arg2&AT_STATX_SYNC_TYPE)==AT_STATX_SYNC_TYPE || (arg3&STATX__RESERVED)) return -EINVAL;
        flags=arg2&~AT_STATX_SYNC_TYPE;
    }
    return flags&~(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT) ? -EINVAL : (int)flags;
}
/* getdents64 takes unsigned int; readlinkat validates a signed int first.
 * Narrow the register before comparing it with the transport's byte limit. */
static inline unsigned md_fs_output_capacity(unsigned count,size_t limit) {
    return count>limit ? (unsigned)limit : count;
}
static inline unsigned md_fs_stat_mode(long nr,unsigned mask) {
    if (nr!=SYS_statx) return 0;
    /* statx attributes are independent of the requested fields. A UNIQUE
     * request can receive an ordinary guest ID, never a global one. */
    return mask&(STATX_MNT_ID|STATX_MNT_ID_UNIQUE) ? MD_FS_STAT_MOUNT : MD_FS_STAT_MOUNT_ROOT;
}
static inline void md_fs_open_parameters(struct md_fs_request *q,unsigned flags,unsigned mode,uint64_t resolve) {
    q->operation=MD_FS_OPEN; q->flags=flags; q->mode=mode; q->resolve=resolve;
    q->attributes.creation_mask=md_open_creates(flags) ? MD_FS_CAPTURE_UMASK : 0;
}
static inline int md_fs_fsopen_parameters(struct md_fs_request *q,unsigned flags) {
    if (flags&~FSOPEN_CLOEXEC) return -EINVAL;
    q->operation=MD_FS_FSOPEN; q->flags=O_RDWR|((flags&FSOPEN_CLOEXEC) ? O_CLOEXEC : 0);
    return 0;
}
static inline unsigned md_fs_path_operation(long nr) {
    switch (nr) {
    case SYS_openat: return MD_FS_OPEN;
    case SYS_unlinkat: return MD_FS_UNLINK;
    case SYS_mkdirat: return MD_FS_MKDIR;
    case SYS_renameat: case SYS_renameat2: return MD_FS_RENAME;
    case SYS_linkat: return MD_FS_LINK;
    default: return 0;
    }
}
static inline unsigned md_fs_path_parameters(struct md_fs_request *q,long nr,
        unsigned arg2,unsigned arg3,unsigned arg4) {
    switch (q->operation) {
    case MD_FS_OPEN:
        md_fs_open_parameters(q,arg2,md_open_creates(arg2) ? arg3&07777U : 0,0);
        return 1;
    case MD_FS_UNLINK:
        q->flags=arg2; return 1;
    case MD_FS_MKDIR:
        q->mode=arg2&07777U;
        q->attributes.creation_mask=MD_FS_CAPTURE_UMASK; return 1;
    case MD_FS_RENAME: case MD_FS_LINK:
        q->directory[1]=(int)arg2; q->flags=nr==SYS_renameat ? 0 : arg4;
        return 2;
    default: return 0;
    }
}
static inline unsigned md_fs_path_call(struct md_fs_request *q,long nr,const unsigned long *args) {
    q->operation=md_fs_path_operation(nr);
    return md_fs_path_parameters(q,nr,args[2],args[3],args[4]);
}
#endif
