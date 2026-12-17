#ifndef MD_FS_OPEN_RESULT_H
#define MD_FS_OPEN_RESULT_H
#include "fs_operation.h"
#include <errno.h>
#include <unistd.h>

/* A pending FIFO owns its control descriptor independently of the data pin. */
static inline void md_fs_close_open(int fd,const struct md_open_completion *completion) {
    if (fd>=0) close(fd);
    if (completion->kind==MD_OPEN_PIPE) close(completion->control);
}
static inline void md_fs_result_release(struct md_fs_result *r) {
    md_fs_close_open(r->fd,&r->open_completion);
    r->fd=-1;
    r->open_completion=(struct md_open_completion){0};
}
/* Synchronous consumers cannot complete a deferred open or a native lookup. */
static inline int md_fs_take_ready(struct md_fs_result *r,int unavailable) {
    if (r->error || r->host_path || r->open_completion.kind || r->fd<0) {
        md_fs_result_release(r);
        return r->error ? r->error : unavailable;
    }
    int fd=r->fd; r->fd=-1;
    return fd;
}
static inline int md_fs_take_regular(struct md_fs_result *r,struct stat *st) {
    int fd=md_fs_take_ready(r,-EINVAL);
    if (fd<0) return fd;
    int error=fstat(fd,st) ? -errno : !S_ISREG(st->st_mode) ? -EINVAL : 0;
    if (error) close(fd);
    return error ? error : fd;
}
#endif
