#define _GNU_SOURCE
#include "temporary_directory.h"
#include "host_open.h"
#include "private_tree.h"
#include "private_stage.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static const char prefix[]=".md-transient-", marker[]=MD_TEMPORARY_DIRECTORY_MARKER;
int md_private_directory_open(int parent,const char *name,int create) {
    if (create && mkdirat(parent,name,0700) && errno!=EEXIST) return -errno;
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -errno;
    struct stat st;
    int r=fstat(fd,&st) ? -errno : st.st_uid!=getuid() || (st.st_mode&0077) ? -EACCES : 0;
    if (r) close(fd);
    return r ? r : fd;
}
struct identity { uint32_t magic, version; uint64_t device, inode; };

int md_temporary_directory_check(int root) {
    struct stat st; int r=md_stage_owned(root,&st);
    if (r) return r;
    int fd=openat(root,marker,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return -errno;
    struct identity data;
    ssize_t n=pread(fd,&data,sizeof(data),0);
    if (n<0) r=-errno;
    else if (n!=sizeof(data) || data.magic!=0x4d445444U || data.version!=1
            || data.device!=(uint64_t)st.st_dev || data.inode!=(uint64_t)st.st_ino) r=-ESTALE;
    close(fd); return r;
}

static int parent_lock(int parent) {
    int fd=openat(parent,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd<0) return -errno;
    /* EVENT_WAIT: another admission/collection releases its directory lock;
     * interruption cancels before creation, without replay or a settling wait. */
    if (flock(fd,LOCK_EX)) { int r=-errno; close(fd); return r; }
    return fd;
}
int md_temporary_directory_collect(int parent) {
    int fd=parent_lock(parent);
    if (fd<0) return fd;
    int r=md_stage_collect(fd,prefix); close(fd); return r;
}
int md_temporary_directory_new(int parent) {
    return md_temporary_directory_create(parent,1);
}
int md_temporary_directory_create(int parent,int collect_abandoned) {
    int gate=parent_lock(parent);
    if (gate<0) return gate;
    int r=collect_abandoned ? md_stage_collect(gate,prefix) : 0, root=-1;
    char name[NAME_MAX+1];
    struct stat st;
    if (!r && (root=md_stage_create(gate,prefix,LOCK_SH,name,&st))<0) r=root;
    if (!r) {
        int fd=openat(root,marker,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0400);
        if (fd<0) r=-errno;
        else {
            struct identity data={0x4d445444U,1,(uint64_t)st.st_dev,(uint64_t)st.st_ino};
            ssize_t n=write(fd,&data,sizeof(data));
            if (n!=sizeof(data)) r=n<0 ? -errno : -EIO;
            if (close(fd) && !r) r=-errno;
        }
    }
    if (r && root>=0) {
        md_private_tree_retire(gate,name,root,&st);
        close(root);
    }
    close(gate); return r ? r : root;
}
void md_temporary_directory_release(int root) {
    int collector=openat(root,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    close(root);
    if (collector<0) return;
    struct stat retained;
    if (!md_stage_owned(collector,&retained) && !flock(collector,LOCK_EX|LOCK_NB)) {
        char path[PATH_MAX];
        if (!md_host_fd_name(collector,path,sizeof(path)) && *path) {
            char *name=strrchr(path,'/');
            int parent=openat(collector,"..",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
            if (name && md_stage_name(name+1,prefix) && parent>=0)
                md_private_tree_retire(parent,name+1,collector,&retained);
            if (parent>=0) close(parent);
        }
    }
    close(collector);
}
