#define _GNU_SOURCE
#include "descriptor_path.h"
#include "path_number.h"
#include "task_descriptor.h"
#include "linux_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

int md_task_thread_pidfd_open(pid_t actor) {
    if (actor<=0) return -EINVAL;
    int fd=(int)syscall(SYS_pidfd_open,actor,MD_PIDFD_THREAD);
    return fd<0 ? -errno : fd;
}
int md_task_pidfd_open(pid_t actor) {
    if (actor<=0) return -EINVAL;
    int fd=md_task_thread_pidfd_open(actor);
    if (fd==-EINVAL) {
        fd=(int)syscall(SYS_pidfd_open,actor,0);
        if (fd<0) return errno==EINVAL || errno==ENOENT ? -ENOTSUP : -errno;
    }
    return fd;
}
int md_task_descriptor_needs_export(int error) {
    return error==-ENOTSUP || error==-ENOSYS || error==-EPERM || error==-EACCES;
}
int md_task_descriptor_copy(pid_t actor, int number, int *process) {
    if (actor<=0 || !process) return -EINVAL;
    if (number<0) return -EBADF;
    if (*process<0) {
        /* A thread can have a private table, even within our own group.
         * Kernel-created helpers need not have their own libc TLS. */
        if (actor==syscall(SYS_gettid)) {
            int fd=fcntl(number,F_DUPFD_CLOEXEC,0);
            return fd<0 ? -errno : fd;
        }
        *process=md_task_pidfd_open(actor);
        if (*process<0) return *process;
    }
    int fd=(int)syscall(SYS_pidfd_getfd,*process,number,0);
    return fd<0 ? -errno : fd;
}
void md_task_descriptor_release(int *process) {
    if (*process>=0) close(*process);
    *process=-1;
}
int md_task_descriptor_pin(pid_t actor,int number) {
    if (actor<=0 || number<0) return -EINVAL;
    char path[64]; md_descriptor_path(path,actor,number);
    int fd;
    do fd=open(path,O_PATH|O_CLOEXEC); while (fd<0 && errno==EINTR);
    return fd<0 ? -errno : fd;
}
int md_task_descriptor_stat(pid_t actor,int number,struct stat *st) {
    if (actor<=0 || number<0 || !st) return -EINVAL;
    char path[64]; md_descriptor_path(path,actor,number);
    int r;
    do r=stat(path,st); while (r<0 && errno==EINTR);
    return r<0 ? -errno : 0;
}
int md_task_descriptor_directory(pid_t actor,int flags) {
    if (actor<=0 || (flags!=O_PATH && flags!=O_RDONLY)) return -EINVAL;
    char path[64]; md_descriptor_directory(path,actor);
    int fd;
    do fd=open(path,flags|O_DIRECTORY|O_CLOEXEC); while (fd<0 && errno==EINTR);
    return fd<0 ? -errno : fd;
}
int md_task_descriptor_present(pid_t actor,int number) {
    if (number<0) return -EINVAL;
    int dir=md_task_descriptor_directory(actor,O_PATH);
    if (dir<0) return dir;
    char path[32];
    md_decimal(path,(unsigned)number);
    struct stat st;
    int r;
    do r=fstatat(dir,path,&st,AT_SYMLINK_NOFOLLOW); while (r<0 && errno==EINTR);
    int present=r==0 ? 1 : errno==ENOENT ? 0 : -errno;
    close(dir); return present;
}
