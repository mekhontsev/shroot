#ifndef MD_PRIVATE_TREE_H
#define MD_PRIVATE_TREE_H
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include "host_open.h"
#include <linux/fs.h>
#include <unistd.h>
/* Create a private carrier and return its identity. The caller serializes the
 * directory while publishing it; an existing name is never ours to remove. */
static inline int md_private_carrier(int parent,const char *name,mode_t type,const char *target,struct stat *st) {
    int error;
    if (type==S_IFREG) {
        int fd=openat(parent,name,O_CREAT|O_EXCL|O_RDONLY|O_NOFOLLOW|O_CLOEXEC,0600);
        if (fd<0) return -errno;
        error=fstat(fd,st) ? -errno : 0;
        close(fd);
    } else {
        if (type==S_IFDIR) { if (mkdirat(parent,name,0700)) return -errno; }
        else if (type==S_IFLNK && target) { if (symlinkat(target,parent,name)) return -errno; }
        else return -EINVAL;
        error=fstatat(parent,name,st,AT_SYMLINK_NOFOLLOW) ? -errno : 0;
    }
    if (error) unlinkat(parent,name,type==S_IFDIR ? AT_REMOVEDIR : 0);
    return error;
}
/* A directory lease serializes cooperating owners. A pathname by itself
 * does not prove that the name still refers to the retained object. */
static inline int md_name_check(int parent, const char *name, const struct stat *retained) {
    struct stat named;
    if (fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)) return -errno;
    return named.st_dev == retained->st_dev && named.st_ino == retained->st_ino ? 0 : -ESTALE;
}
static inline int md_name_retained(int parent, const char *name, int fd) {
    struct stat retained;
    return !fstat(fd, &retained) && !md_name_check(parent, name, &retained);
}
/* Abort a failed creation while its identity is still pinned. */
static inline void md_discard_open_file(int parent,const char *name,int fd) {
    if (md_name_retained(parent,name,fd)) unlinkat(parent,name,0);
    close(fd);
}
/* The caller owns an exclusive stage and has finished its final close.
 * A failed publish may discard that stage, never the destination. */
static inline int md_publish_closed_file(int parent,const char *stage,const struct stat *identity,
        int directory,const char *name,int error) {
    int check=md_name_check(parent,stage,identity);
    if (check) return error ? error : check;
    if (!error) error=(int)md_host_rename(parent,stage,directory,name,RENAME_NOREPLACE);
    if (error) unlinkat(parent,stage,0);
    return error;
}
/* Caller owns a private or exclusively detached tree. Never follows symlinks. */
int md_directory_each(int directory, int (*visit)(int,const char *,void *), void *data);
/* Borrow a pinned directory under its owner's gate. Visit children before
 * their directory, without following symlinks or retaining an FD per level.
 * The length is that of the entry's whole path relative to the walk root. */
typedef int md_tree_visit(int,const char *,const struct stat *,size_t,void *);
int md_directory_walk(int fd,md_tree_visit *visit,void *data);
int md_private_directory_writable(int pinned, mode_t mode);
int md_private_tree_discard(int parent, const char *name);
int md_private_tree_retire(int parent, const char *name, int retained, const struct stat *identity);
#endif
