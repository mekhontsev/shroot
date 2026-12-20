#define _GNU_SOURCE
#include "host_open.h"
#include "fd_filesystem.h"
#include <errno.h>
#include <limits.h>
#include <linux/magic.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PID_FS_MAGIC
#define PID_FS_MAGIC 0x50494446
#endif

int md_fd_filesystem(int fd, struct statfs *out) {
    /* Return the kernel ABI, including ST_VALID which Bionic's wrapper clears. */
    if (!syscall(SYS_fstatfs,fd,out)) return 0;
    int error=-errno;
    if (error!=-EACCES && error!=-EPERM) return error;
    struct stat st,anonymous;
    if (fstat(fd,&st) || (st.st_mode&S_IFMT)) return error;
    static const char pidfd[]="anon_inode:[pidfd]";
    char name[sizeof(pidfd)];
    if (md_host_fd_name(fd,name,sizeof(name)) || strcmp(name,pidfd)) return error;
    /* Old pidfds share anon_inodefs; newer kernels have a distinct pidfs.
     * Compare actual superblock identities, not uname or an assumed release. */
    int probe=eventfd(0,EFD_CLOEXEC);
    if (probe<0) return error;
    if (fstat(probe,&anonymous)) { close(probe); return error; }
    int shared=st.st_dev==anonymous.st_dev;
    if (shared) {
        /* This is the same anon_inodefs mount. Older simple_statfs leaves
         * f_fsid zero; backports can publish an ID. Copy the real ABI. */
        char path[64]; md_descriptor_path(path,0,probe);
        if (!syscall(SYS_statfs,path,out)) {
            close(probe);
            return out->f_type==ANON_INODE_FS_MAGIC ? 0 : error;
        }
        if (errno!=EACCES && errno!=EPERM) { close(probe); return error; }
    }
    close(probe);
    /* Both hidden mounts use simple_statfs and ST_VALID. When the mount
     * itself is inaccessible, use the baseline anon_inodefs zero FSID.
     * Distinct pidfs always publishes its device identity. */
    *out=(struct statfs){.f_type=shared ? ANON_INODE_FS_MAGIC : PID_FS_MAGIC,.f_bsize=(unsigned long)getpagesize(),
        .f_frsize=(unsigned long)getpagesize(),.f_namelen=NAME_MAX,.f_flags=0x20};
    if (shared) return 0;
    uint64_t dev=(minor(st.st_dev)&0xffU)|(major(st.st_dev)<<8)|((uint64_t)(minor(st.st_dev)&~0xffU)<<12);
    _Static_assert(sizeof(out->f_fsid)==sizeof(dev),"native filesystem identity");
    memcpy(&out->f_fsid,&dev,sizeof(dev));
    return 0;
}
