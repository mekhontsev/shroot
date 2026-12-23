#define _GNU_SOURCE
#include "host_open.h"
#include "private_tree.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Scan independently of the borrowed directory's position and lifetime. */
int md_directory_each(int directory, int (*visit)(int,const char *,void *), void *data) {
    int scan=openat(directory,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (scan<0) return -errno;
    DIR *dir=fdopendir(scan);
    if (!dir) { int r=-errno; close(scan); return r; }
    int r=0;
    while (!r) {
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        r=visit(scan,entry->d_name,data);
    }
    if (closedir(dir) && !r) r=-errno;
    return r;
}

int md_private_directory_writable(int pinned, mode_t mode) {
    if (!S_ISDIR(mode)) return -ENOTDIR;
    if ((mode&0700)!=0700) {
        char proc[64]; md_descriptor_path(proc,0,pinned);
        if (chmod(proc,0700)) return -errno;
    }
    return 0;
}
struct branch {
    struct branch *next;
    dev_t device;
    ino_t inode;
    int returning;
    char name[];
};
/* Only directories need work items. Ordinary files are consumed in the
 * original scan. A NULL visitor is private retirement, including mode 000. */
static int scan(int fd,size_t prefix,struct branch **stack,md_tree_visit *visit,void *data) {
    int copy=openat(fd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (copy<0) return -errno;
    DIR *dir=fdopendir(copy);
    if (!dir) { int r=-errno; close(copy); return r; }
    int r=0;
    while (!r) {
        errno=0; struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        const char *name=entry->d_name;
        if (!strcmp(name,".") || !strcmp(name,"..")) continue;
        if (!visit && entry->d_type!=DT_UNKNOWN && entry->d_type!=DT_DIR) {
            if (!unlinkat(fd,name,0) || errno==ENOENT) continue;
            if (errno!=EISDIR && errno!=EPERM) { r=-errno; break; }
        }
        struct stat st;
        if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)) {
            if (!visit && errno==ENOENT) continue;
            r=-errno; break;
        }
        if (!S_ISDIR(st.st_mode)) {
            if (visit) r=visit(fd,name,&st,prefix+strlen(name),data);
            else if (unlinkat(fd,name,0)) r=-errno;
            continue;
        }
        size_t size=strlen(name)+1;
        struct branch *b=malloc(sizeof(*b)+size);
        if (!b) { r=-ENOMEM; break; }
        *b=(struct branch){.next=*stack,.device=st.st_dev,.inode=st.st_ino};
        memcpy(b->name,name,size);
        *stack=b;
    }
    if (closedir(dir) && !r) r=-errno;
    return r;
}
static int walk(int root,md_tree_visit *visit,void *data) {
    int fd=root;
    struct branch *stack=NULL;
    struct stat current;
    size_t prefix=0;
    int r=fstat(fd,&current) ? -errno : scan(fd,prefix,&stack,visit,data);
    while (stack && !r) {
        struct branch *b=stack;
        int next=openat(fd,b->returning ? ".." : b->name,O_PATH|O_CLOEXEC|O_NOFOLLOW|O_DIRECTORY);
        if (next<0) { r=-errno; break; }
        struct stat st;
        if (fstat(next,&st)) r=-errno;
        else if (st.st_dev!=b->device || st.st_ino!=b->inode) r=-ESTALE;
        if (r) { close(next); break; }
        if (b->returning) {
            /* Verify both sides of the edge before acting via "..". */
            r=md_name_check(next,b->name,&current);
            if (!r && visit) r=visit(next,b->name,&current,prefix-1,data);
            else if (!r && unlinkat(next,b->name,AT_REMOVEDIR)) r=-errno;
            prefix-=strlen(b->name)+1;
            stack=b->next; free(b);
        } else {
            b->device=current.st_dev; b->inode=current.st_ino; b->returning=1;
            if (!visit) r=md_private_directory_writable(next,st.st_mode);
            prefix+=strlen(b->name)+1;
            if (!r) r=scan(next,prefix,&stack,visit,data);
        }
        if (fd!=root) close(fd);
        fd=next; current=st;
    }
    if (fd!=root) close(fd);
    while (stack) { struct branch *b=stack; stack=b->next; free(b); }
    return r;
}
int md_directory_walk(int fd,md_tree_visit *visit,void *data) {
    return visit ? walk(fd,visit,data) : -EINVAL;
}
static int remove_directory(int parent,const char *name,int fd,const struct stat *identity) {
    int r=md_private_directory_writable(fd,identity->st_mode);
    if (!r) r=walk(fd,NULL,NULL);
    if (!r) r=md_name_check(parent,name,identity);
    if (!r && unlinkat(parent,name,AT_REMOVEDIR)) r=-errno;
    return r;
}
/* Delete through the pinned directory, never a replacement at its old name. */
int md_private_tree_retire(int parent, const char *name, int retained, const struct stat *identity) {
    int r=md_name_check(parent,name,identity);
    if (r) return r;
    return remove_directory(parent,name,retained,identity);
}
int md_private_tree_discard(int parent, const char *name) {
    int ref=openat(parent,name,O_PATH|O_NOFOLLOW|O_CLOEXEC);
    if (ref<0) return errno==ENOENT ? 0 : -errno;
    struct stat st;
    if (fstat(ref,&st)) { int r=-errno; close(ref); return r; }
    if (!S_ISDIR(st.st_mode)) { close(ref); return unlinkat(parent,name,0) ? -errno : 0; }
    /* Mode-000 directories still belong to the exclusively retained tree. */
    int r=remove_directory(parent,name,ref,&st);
    close(ref);
    return r;
}
