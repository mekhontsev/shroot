#ifndef MD_PTY_DEVICE_H
#define MD_PTY_DEVICE_H
#include <sys/stat.h>
#include <sys/sysmacros.h>

/* Device numbers classify endpoints, not membership in a devpts instance. */
static inline int md_pty_master(const struct stat *st) {
    return S_ISCHR(st->st_mode) && major(st->st_rdev)==5 && minor(st->st_rdev)==2;
}
static inline int md_pty_slave(const struct stat *st,unsigned *number) {
    unsigned m=major(st->st_rdev);
    if (!S_ISCHR(st->st_mode) || m<136 || m>=144) return 0;
    if (number) *number=(m-136)*256+minor(st->st_rdev);
    return 1;
}
#endif
