#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MOUNTS=192 };

static void target_path(char *path,size_t size,const char *root,unsigned index) {
    int n=snprintf(path,size,"%s/mount-%u",root,index);
    assert(n>0 && (size_t)n<size);
}

static void marker_at(int directory,const char *content) {
    char data[8];
    int fd=openat(directory,"marker",O_RDONLY|O_CLOEXEC);
    assert(fd>=0);
    ssize_t size=read(fd,data,sizeof(data));
    assert(size==(ssize_t)strlen(content) && !memcmp(data,content,(size_t)size));
    assert(!read(fd,data,sizeof(data)) && !close(fd));
}

static void marker_path(const char *path,const char *content) {
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd>=0);
    marker_at(fd,content);
    assert(!close(fd));
}

static void source(const char *path,const char *content) {
    assert(!mkdir(path,0700));
    int dir=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(dir>=0);
    int fd=openat(dir,"marker",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    assert(fd>=0 && write(fd,content,strlen(content))==(ssize_t)strlen(content));
    assert(!close(fd) && !close(dir));
}

static void remove_source(const char *path) {
    int dir=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(dir>=0 && !unlinkat(dir,"marker",0) && !close(dir) && !rmdir(path));
}

static void mount_identities(const char *root) {
    FILE *info=fopen("/proc/self/mountinfo","r");
    assert(info);
    unsigned ids[MOUNTS]={0},count=0;
    char *line=NULL;
    size_t size=0;
    while (getline(&line,&size,info)>=0) {
        unsigned id;
        char path[PATH_MAX];
        assert(sscanf(line,"%u %*u %*s %*s %4095s",&id,path)==2);
        size_t prefix=strlen(root);
        if (strncmp(path,root,prefix)) continue;
        unsigned slot;
        int end=0;
        if (sscanf(path+prefix,"/mount-%u%n",&slot,&end)!=1 || path[prefix+end]) continue;
        assert(slot<MOUNTS && id && !ids[slot]);
        for (unsigned i=0;i<MOUNTS;++i) assert(ids[i]!=id);
        ids[slot]=id;
        ++count;
    }
    assert(!ferror(info) && !fclose(info) && count==MOUNTS);
    free(line);
}

int test_mount_capacity(void) {
    assert(!unshare(CLONE_NEWNS));
    char root[]="/tmp/md-mount-capacity-XXXXXX";
    assert(mkdtemp(root));
    char initial[96],replacement[96],target[96];
    int n=snprintf(initial,sizeof(initial),"%s/initial",root);
    assert(n>0 && (size_t)n<sizeof(initial));
    n=snprintf(replacement,sizeof(replacement),"%s/replacement",root);
    assert(n>0 && (size_t)n<sizeof(replacement));
    source(initial,"old");
    source(replacement,"new");
    for (unsigned i=0;i<MOUNTS;++i) {
        target_path(target,sizeof(target),root,i);
        assert(!mkdir(target,0700) && !mount(initial,target,NULL,MS_BIND,NULL));
        marker_path(target,"old");
    }
    mount_identities(root);
    int retained=open(target,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(retained>=0);
    pid_t child=fork();
    assert(child>=0);
    if (!child) {
        assert(!unshare(CLONE_NEWNS));
        for (unsigned i=0;i<MOUNTS;++i) {
            target_path(target,sizeof(target),root,i);
            assert(!umount2(target,MNT_DETACH));
            int dir=open(target,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
            assert(dir>=0);
            struct stat st;
            assert(fstatat(dir,"marker",&st,0)==-1 && errno==ENOENT && !close(dir));
        }
        marker_at(retained,"old");
        /* Reuse each name for a different object: the held description must
         * retain the detached view, not follow the newly attached pathname. */
        for (unsigned i=0;i<MOUNTS;++i) {
            target_path(target,sizeof(target),root,i);
            assert(!mount(replacement,target,NULL,MS_BIND,NULL));
            marker_path(target,"new");
        }
        mount_identities(root);
        marker_at(retained,"old");
        assert(!close(retained));
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: the child retires its private namespace; the runner owns
     * the watchdog and reports a hung namespace operation as failure. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    mount_identities(root);
    marker_at(retained,"old");
    assert(!close(retained));
    for (unsigned i=0;i<MOUNTS;++i) {
        target_path(target,sizeof(target),root,i);
        marker_path(target,"old");
        assert(!umount2(target,MNT_DETACH) && !rmdir(target));
    }
    remove_source(initial);
    remove_source(replacement);
    assert(!rmdir(root));
    puts("PASS guest mount capacity: 192 distinct mounts, namespace isolation, detached FDs and slot reuse");
    return 0;
}
