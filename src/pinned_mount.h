#ifndef MD_PINNED_MOUNT_H
#define MD_PINNED_MOUNT_H
#include "descriptor_path.h"
#include "statx_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>
#include <unistd.h>

static inline int md_fdinfo_mount_value(const char *field,uint64_t *id) {
    while (*field==' ' || *field=='\t') ++field;
    if (*field<'0' || *field>'9') return -EPROTO;
    char *end;
    errno=0;
    unsigned long long value=strtoull(field,&end,10);
    if (errno || *end!='\n' || end[1]) return -EPROTO;
    *id=value;
    return 0;
}

/* The caller holds this worker's slot throughout. Never consult a guest slot,
 * reopen the target by name, or infer mount equality from dev/ino. */
static inline int md_fdinfo_mount_id(int fd,uint64_t *id) {
    char path[64];
    md_descriptor_info_path(path,0,fd);
    int info=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (info<0) return -errno;
    struct statfs fs;
    int error=fstatfs(info,&fs) ? -errno : fs.f_type!=PROC_SUPER_MAGIC ? -EXDEV : 0;
    if (error) { close(info); return error; }
    FILE *in=fdopen(info,"r");
    if (!in) { error=-errno; close(info); return error; }
    /* mnt_id is in the common header, before potentially large driver data. */
    char line[128];
    error=-EOPNOTSUPP;
    while (fgets(line,sizeof(line),in)) {
        if (!strchr(line,'\n')) { error=-EPROTO; break; }
        if (!strncmp(line,"mnt_id:",7)) {
            error=md_fdinfo_mount_value(line+7,id);
            break;
        }
    }
    if (ferror(in)) error=errno ? -errno : -EIO;
    fclose(in);
    return error;
}

static inline int md_pinned_mount_id(int fd,const struct md_statx *st,uint64_t *id) {
    if (!(st->stx_mask&STATX_MNT_ID)) return md_fdinfo_mount_id(fd,id);
    *id=st->stx_mnt_id; /* A reported zero on an anonymous object is not a missing field. */
    return 0;
}
#endif
