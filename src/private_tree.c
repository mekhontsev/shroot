#define _GNU_SOURCE
#include "host_open.h"
#include "private_tree.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Scan independently of the borrowed directory's position and lifetime. */
int md_directory_each(int directory, int (*visit)(int,const char *,void *), void *data) {
    int scan=openat(directory,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    return scan<0 ? -errno : md_directory_consume(scan,visit,data);
}
int md_directory_consume(int directory, int (*visit)(int,const char *,void *), void *data) {
    DIR *dir=fdopendir(directory);
    if (!dir) { int r=-errno; close(directory); return r; }
    int r=0;
    while (!r) {
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        r=visit(directory,entry->d_name,data);
    }
    if (closedir(dir) && !r) r=-errno;
    return r;
}

int md_private_directory_for_removal(int pinned, mode_t mode) {
    if (!S_ISDIR(mode)) return -ENOTDIR;
    if ((mode&07777)!=0700) {
        char proc[64]; md_descriptor_path(proc,0,pinned);
        if (chmod(proc,0700)) return -errno;
    }
    int fd=openat(pinned,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    return fd<0 ? -errno : fd;
}
static int remove_directory(int parent,const char *name,int fd,const struct stat *identity) {
    if (fd<0) return fd;
    DIR *dir=fdopendir(fd);
    if (!dir) { int r=-errno; close(fd); return r; }
    int r=0;
    while (!r) {
        errno=0; struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        /* unlinkat without AT_REMOVEDIR neither follows symlinks nor removes
         * directories. Reclassify an entry if it changed since readdir. */
        if (entry->d_type!=DT_UNKNOWN && entry->d_type!=DT_DIR) {
            if (!unlinkat(fd,entry->d_name,0) || errno==ENOENT) continue;
            if (errno!=EISDIR && errno!=EPERM) { r=-errno; break; }
        }
        r=md_private_tree_discard(fd,entry->d_name);
    }
    if (!r) r=md_name_check(parent,name,identity);
    if (!r && unlinkat(parent,name,AT_REMOVEDIR)) r=-errno;
    if (closedir(dir) && !r) r=-errno;
    return r;
}
/* Delete through the pinned directory, never a replacement at its old name. */
int md_private_tree_retire(int parent, const char *name, int retained, const struct stat *identity) {
    int r=md_name_check(parent,name,identity);
    if (r) return r;
    int fd=md_private_directory_for_removal(retained,identity->st_mode);
    return remove_directory(parent,name,fd,identity);
}
int md_private_tree_discard(int parent, const char *name) {
    int ref=openat(parent,name,O_PATH|O_NOFOLLOW|O_CLOEXEC);
    if (ref<0) return errno==ENOENT ? 0 : -errno;
    struct stat st;
    if (fstat(ref,&st)) { int r=-errno; close(ref); return r; }
    if (!S_ISDIR(st.st_mode)) { close(ref); return unlinkat(parent,name,0) ? -errno : 0; }
    /* Mode-000 directories still belong to the exclusively retained tree. */
    int fd=md_private_directory_for_removal(ref,st.st_mode); close(ref);
    return remove_directory(parent,name,fd,&st);
}
