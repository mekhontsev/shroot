#ifndef MD_TEST_FD_COUNT_H
#define MD_TEST_FD_COUNT_H

#include "test_directory_entries.h"
#include <limits.h>
#include <unistd.h>

static inline int md_test_fd_number(const char *name) {
    if (*name<'0' || *name>'9') return -1;
    char *end;
    long fd=strtol(name,&end,10);
    return *end || fd>INT_MAX ? -1 : (int)fd;
}

static inline int md_test_fd_next(DIR *dir) {
    for (struct dirent *entry;(entry=md_test_directory_next(dir));) {
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        int fd=md_test_fd_number(entry->d_name);
        if (fd>=0) return fd;
        fprintf(stderr,"unexpected FD entry: %s\n",entry->d_name);
        abort();
    }
    return -1;
}

/* A local observation must follow the caller's table, not the group leader.
 * The directory used for enumeration belongs only to the local observer. */
static inline unsigned md_test_count_fd_entries(DIR *dir,int local) {
    int observer=local ? dirfd(dir) : -1;
    unsigned count=0;
    for (int fd;(fd=md_test_fd_next(dir))>=0;)
        if (fd!=observer) ++count;
    return count;
}
static inline unsigned md_test_count_fds(const char *path,int local) {
    DIR *dir=opendir(path);
    if (!dir) { perror(path); abort(); }
    unsigned count=md_test_count_fd_entries(dir,local);
    if (closedir(dir)) { perror(path); abort(); }
    return count;
}
static inline unsigned md_test_open_fds(void) {
    return md_test_count_fds("/proc/thread-self/fd",1);
}

/* A stored directory cursor can require a reusable descriptor export
 * even when a single SCM_RIGHTS receipt uses direct installation. Pay
 * for that infrastructure before testing a component's own FD balance.
 * Cold-channel and slot-pressure tests deliberately do not call this. */
static inline void md_test_prepare_fd_export(void) {
    DIR *dir=opendir(".");
    if (!dir) { perror("open FD export fixture"); abort(); }
    if (lseek(dirfd(dir),0,SEEK_SET)!=0) { perror("seek FD export fixture"); abort(); }
    if (closedir(dir)) { perror("close FD export fixture"); abort(); }
}

/* Best effort after a mismatch. Show the table we counted, without the
 * diagnostic directory, even if the caller has unshared its files. */
static inline void md_test_dump_fds(void) {
    DIR *dir=opendir("/proc/thread-self/fd");
    if (!dir) { perror("FD diagnostic"); return; }
    int observer=dirfd(dir);
    for (;;) {
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) perror("FD diagnostic"); break; }
        int fd=md_test_fd_number(entry->d_name);
        if (fd<0 || fd==observer) continue;
        char target[PATH_MAX];
        ssize_t n=readlinkat(observer,entry->d_name,target,sizeof(target)-1);
        if (n<0) fprintf(stderr,"fd %s: %s\n",entry->d_name,strerror(errno));
        else { target[n]=0; fprintf(stderr,"fd %s: %s\n",entry->d_name,target); }
    }
    closedir(dir);
}
#endif
