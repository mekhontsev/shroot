#define _GNU_SOURCE
#include "private_stage.h"
#include "host_random.h"
#include "private_tree.h"
#include <errno.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

int md_stage_owned(int fd, struct stat *st) {
    if (fstat(fd,st)) return -errno;
    return S_ISDIR(st->st_mode) && st->st_uid==getuid() && (st->st_mode&0777)==0700 ? 0 : -EACCES;
}
static int collect(int parent,const char *name,void *prefix) {
    if (!md_stage_name(name,prefix)) return 0;
    int root=openat(parent,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (root<0) return errno==ENOENT ? 0 : -errno;
    struct stat st;
    int r=md_stage_owned(root,&st);
    if (!r && flock(root,LOCK_EX|LOCK_NB)) {
        if (errno!=EWOULDBLOCK) r=-errno;
    } else if (!r) {
        /* A live owner can finish between open and flock. */
        r=md_private_tree_retire(parent,name,root,&st);
        if (r==-ENOENT) r=0;
    }
    close(root); return r;
}
int md_stage_collect(int parent, const char *prefix) {
    return md_directory_each(parent,collect,(void *)prefix);
}
int md_stage_create(int parent, const char *prefix, int lease, char name[NAME_MAX+1], struct stat *identity) {
    size_t n=strlen(prefix);
    if (n>NAME_MAX-32) return -ENAMETOOLONG;
    memcpy(name,prefix,n);
    int r=md_random_id(name+n);
    if (r) return r;
    if (mkdirat(parent,name,0700)) return -errno;
    int root=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (root<0) {
        r=-errno;
        unlinkat(parent,name,AT_REMOVEDIR);
        return r;
    }
    if (flock(root,lease|LOCK_NB)) r=-errno;
    if (!r) r=md_stage_owned(root,identity);
    if (r) {
        if (md_name_retained(parent,name,root)) unlinkat(parent,name,AT_REMOVEDIR);
        close(root);
    }
    return r ? r : root;
}
