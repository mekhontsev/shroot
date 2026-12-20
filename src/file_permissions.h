#ifndef MD_FILE_PERMISSIONS_H
#define MD_FILE_PERMISSIONS_H
#include "guest_identity.h"
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
/* IO on these nodes targets an endpoint, not the mounted storage. Use
 * the guest-visible type: the underlying carrier may be a regular file. */
static inline int md_file_special(mode_t kind) {
    return S_ISCHR(kind) || S_ISBLK(kind) || S_ISFIFO(kind) || S_ISSOCK(kind);
}
static inline int md_file_access_writes_storage(mode_t kind,unsigned mode) {
    return (mode&W_OK) && !md_file_special(kind);
}
static inline int md_file_mode_allows(const struct stat *st,unsigned mode,const struct md_identity *id) {
    unsigned shift=id->uid.fs==st->st_uid ? 6 : md_identity_in_group(id,st->st_gid) ? 3 : 0;
    return ((st->st_mode>>shift)&mode)==mode;
}
static inline int md_file_dac_override(const struct stat *st,unsigned mode,const struct md_identity *id) {
    if ((!(mode&X_OK) || S_ISDIR(st->st_mode) || (st->st_mode&0111))
            && md_identity_file_capable(id,st->st_uid,st->st_gid,CAP_DAC_OVERRIDE)) return 1;
    return !(mode&W_OK) && (!(mode&X_OK) || S_ISDIR(st->st_mode))
        && md_identity_file_capable(id,st->st_uid,st->st_gid,CAP_DAC_READ_SEARCH);
}
static inline int md_file_permissions(const struct stat *st,unsigned mode,const struct md_identity *id) {
    if (!id || mode&~7U) return -EINVAL;
    return md_file_mode_allows(st,mode,id) || md_file_dac_override(st,mode,id) ? 0 : -EACCES;
}
static inline int md_file_noatime(const struct stat *st,const struct md_identity *id) {
    if (!id) return -EINVAL;
    return st->st_uid==id->uid.fs || md_identity_file_capable(id,st->st_uid,st->st_gid,CAP_FOWNER)
        ? 0 : -EPERM;
}
#endif
