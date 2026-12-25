#define _GNU_SOURCE
#include "host_open.h"
#include "host_random.h"
#include "hex_id.h"
#include "private_tree.h"
#include "launch_registry.h"
#include "file_write.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/fs.h>
#include <unistd.h>

/* The registration outlives stdio setup. Do not retain a vacant stream slot. */
static int retain(int *fd) {
    if (*fd < 0) return -errno;
    if (*fd > STDERR_FILENO) return 0;
    int copy = fcntl(*fd, F_DUPFD_CLOEXEC, STDERR_FILENO+1);
    if (copy < 0) return -errno;
    close(*fd); *fd = copy;
    return 0;
}
static int directory(const char *store, int create) {
    int root = open(store, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) return -errno;
    int r = 0;
    if (create && mkdirat(root, "launches", 0700) && errno != EEXIST) r = -errno;
    int fd = r ? -1 : openat(root, "launches", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (!r && fd < 0) r = -errno;
    close(root); return r ? r : fd;
}
int md_launch_register(struct md_launch_registration *owner, const char *store,
        const char *program, const char *cwd, uint32_t guest_uid, unsigned version) {
    owner->directory = owner->record = -1;
    if (strlen(program) >= 4096 || strlen(cwd) >= 4096) return -ENAMETOOLONG;
    int fd = directory(store, 1);
    if (fd < 0) return fd;
    owner->directory = fd;
    int r = retain(&owner->directory);
    if (!r) r = md_random_id(owner->id);
    if (r) { md_launch_unregister(owner); return r; }
    fd = owner->directory;
    char temporary[40]; snprintf(temporary, sizeof(temporary), ".%s", owner->id);
    owner->record = openat(fd, temporary, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    r = retain(&owner->record);
    if (!r && flock(owner->record, LOCK_EX | LOCK_NB)) r = -errno;
    struct md_launch_info info = {.version=version, .executor_uid=getuid(), .guest_uid=guest_uid,
        .pid=getpid(), .descriptor=owner->record};
    strcpy(info.program, program); strcpy(info.cwd, cwd);
    const char *label = getenv("SHROOT_GUEST_LABEL");
    if (label && strlen(label) < sizeof(info.label)) strcpy(info.label, label);
    if (!r) r=md_file_write_all(owner->record,&info,sizeof(info));
    if (!r && !md_name_retained(fd,temporary,owner->record)) r = -ESTALE;
    if (!r) r=(int)md_host_rename(fd,temporary,fd,owner->id,RENAME_NOREPLACE);
    if (r) {
        if (owner->record >= 0) {
            if (md_name_retained(fd,temporary,owner->record)) unlinkat(fd, temporary, 0);
            close(owner->record); owner->record = -1;
        }
        md_launch_unregister(owner);
    }
    return r;
}
void md_launch_unregister(struct md_launch_registration *owner) {
    if (owner->record >= 0) {
        if (md_name_retained(owner->directory, owner->id, owner->record))
            unlinkat(owner->directory, owner->id, 0);
        close(owner->record); owner->record = -1;
    }
    if (owner->directory >= 0) { close(owner->directory); owner->directory = -1; }
}

/* The locked record is only discovery. pidfd pins the process, and its retained
 * descriptor must name this exact record before any signal can be delivered. */
static int acquire(int dir, const char *id, struct md_launch_info *info) {
    int fd = openat(dir, id, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat record, live;
    int r = fstat(fd, &record) ? -errno : 0;
    if (!r && (!S_ISREG(record.st_mode) || record.st_uid != getuid())) r = -EACCES;
    if (!r && !flock(fd, LOCK_EX | LOCK_NB)) {
        // No live owner retains this record. Stale discovery is never a PID kill request.
        if (!md_name_check(dir, id, &record)) unlinkat(dir, id, 0);
        r = -ESRCH;
    } else if (!r && errno != EWOULDBLOCK) r = -errno;
    if (!r && (record.st_size != sizeof(*info) || pread(fd, info, sizeof(*info), 0) != sizeof(*info))) r = -EIO;
    if (!r && ((info->version != MD_LAUNCH_BASIC && info->version != MD_LAUNCH_OBSERVABLE)
            || info->executor_uid != getuid() || info->pid <= 0 || info->descriptor < 3
            || !memchr(info->program, 0, sizeof(info->program)) || !memchr(info->cwd, 0, sizeof(info->cwd))
            || !memchr(info->label, 0, sizeof(info->label)))) r = -EIO;
    int process = -1;
    if (!r && (process = syscall(SYS_pidfd_open, info->pid, 0)) < 0)
        r = errno == EINVAL || errno == ENOENT ? -ESRCH : -errno; /* Positive discovery PID no longer names a process. */
    char path[96];
    if (!r) {
        md_descriptor_path(path,info->pid,info->descriptor);
        if (stat(path, &live)) r = errno == ENOENT ? -ESRCH : -errno;
        else if (record.st_dev != live.st_dev || record.st_ino != live.st_ino) r = -ESRCH;
    }
    close(fd);
    if (r && process >= 0) close(process);
    return r ? r : process;
}
int md_launch_acquire(const struct md_launch_registration *local, const char *id, struct md_launch_info *info) {
    if (!local || local->directory<0 || !md_hex_id(id) || !info) return -EINVAL;
    return acquire(local->directory,id,info);
}
int md_launch_list(const char *store, md_launch_visitor visit, void *context) {
    int fd = directory(store, 0);
    if (fd == -ENOENT) return 0;
    if (fd < 0) return fd;
    DIR *dir = fdopendir(fd);
    if (!dir) { int r = -errno; close(fd); return r; }
    int r = 0; unsigned count = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { if (errno) r = -errno; break; }
        if (entry->d_name[0] == '.') continue;
        if (!md_hex_id(entry->d_name) || ++count > 4096) { r = -E2BIG; break; }
        struct md_launch_info info;
        int process = acquire(fd, entry->d_name, &info);
        if (process == -ESRCH || process == -ENOENT) continue;
        if (process < 0) { r = process; break; }
        r = visit(entry->d_name, &info, context);
        close(process);
        if (r) break;
    }
    closedir(dir); return r;
}
static int count_launch(const char *id, const struct md_launch_info *info, void *context) {
    (void)id; (void)info;
    ++*(int *)context;
    return 0;
}
int md_launch_count(const char *store) {
    int live = 0;
    int r = md_launch_list(store, count_launch, &live);
    return r ? r : live;
}
int md_launch_open(const char *store, const char *id, struct md_launch_info *info) {
    if (!md_hex_id(id)) return -EINVAL;
    int dir = directory(store, 0);
    if (dir < 0) return dir;
    int process = acquire(dir, id, info);
    close(dir);
    return process;
}
int md_launch_stop(const char *store, const char *id) {
    struct md_launch_info info;
    int process = md_launch_open(store, id, &info);
    if (process < 0) return process;
    int r = syscall(SYS_pidfd_send_signal, process, SIGTERM, NULL, 0) ? -errno : 0;
    close(process); return r;
}
