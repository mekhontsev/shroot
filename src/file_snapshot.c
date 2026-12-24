#define _GNU_SOURCE
#include "linux_abi.h"
#include "file_snapshot.h"
#include "file_write.h"
#include "host_open.h"
#include "inode_store.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int md_file_snapshot_flags(unsigned flags) {
    if (flags&O_DIRECTORY) return -ENOTDIR;
    if ((flags&MD_O_ACCMODE)!=O_RDONLY || (flags&O_TRUNC)) return -EACCES;
    if ((flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) return -EEXIST;
    return 0;
}
int md_file_snapshot_close(struct md_file_snapshot *s) {
    int fd=s->fd;
    s->fd=-1;
    return fd>=0 && close(fd) ? -errno : 0;
}
int md_file_snapshot_begin(struct md_file_snapshot *s, struct md_inode_store *store, unsigned flags) {
    if (s->fd>=0) return -EBUSY;
    int error=md_file_snapshot_flags(flags);
    if (error) return error;
    int fd=md_inode_temporary(store);
    if (fd<0) return fd;
    s->fd=fd; s->flags=flags;
    return 0;
}
static int host_snapshot_temporary(void) {
    /* Only the supervisor's environment is authoritative across guest exec.
     * Try another location for path failures, not resource or IO errors. */
    static const char *const names[]={"TMPDIR","XDG_RUNTIME_DIR","XDG_CACHE_HOME"};
    for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
        const char *path=getenv(names[i]);
        if (!path || *path!='/') continue;
        int fd=(int)md_host_temporary(AT_FDCWD,path,0600);
        if (fd>=0 || (fd!=-ENOENT && fd!=-ENOTDIR && fd!=-EACCES && fd!=-EROFS
                && fd!=-ELOOP && fd!=-ENAMETOOLONG)) return fd;
    }
    return (int)md_host_temporary(AT_FDCWD,P_tmpdir,0600);
}
int md_file_snapshot_begin_direct(struct md_file_snapshot *s,const char *root,unsigned flags) {
    if (s->fd>=0) return -EBUSY;
    int error=md_file_snapshot_flags(flags);
    if (error) return error;
    /* Android may deny reopening memfds; use the same backing as self proc. */
    int fd=root ? (int)md_host_temporary(AT_FDCWD,root,0600) : host_snapshot_temporary();
    if (fd<0) return fd;
    s->fd=fd; s->flags=flags;
    return 0;
}
int md_file_snapshot_append(struct md_file_snapshot *s, const void *data, size_t size) {
    if (s->fd<0) return -EBADF;
    return md_file_write_all(s->fd,data,size);
}
int md_file_snapshot_finish(struct md_file_snapshot *s,const void *data,size_t size) {
    int result=md_file_snapshot_append(s,data,size);
    if (!result) {
        char path[64];
        md_descriptor_path(path,0,s->fd);
        int fd=open(path,(s->flags&~(O_CREAT|O_EXCL|O_NOFOLLOW))|O_CLOEXEC);
        result=fd<0 ? -errno : fd;
    }
    int error=md_file_snapshot_close(s);
    if (error && result>=0) {
        close(result);
        return error;
    }
    return result;
}
