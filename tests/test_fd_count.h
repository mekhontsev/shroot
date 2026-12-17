#ifndef MD_TEST_FD_COUNT_H
#define MD_TEST_FD_COUNT_H

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A local observation must follow the caller's table, not the group leader.
 * The directory used for enumeration belongs only to the local observer. */
static inline unsigned md_test_count_fds(const char *path,int local) {
    DIR *dir=opendir(path);
    if (!dir) { perror(path); abort(); }
    char observer[32];
    if (local) snprintf(observer,sizeof(observer),"%d",dirfd(dir));
    unsigned count=0;
    errno=0;
    for (struct dirent *entry;(entry=readdir(dir));)
        if (entry->d_name[0]!='.' && (!local || strcmp(entry->d_name,observer))) ++count;
    if (errno || closedir(dir)) { perror(path); abort(); }
    return count;
}
static inline unsigned md_test_open_fds(void) {
    return md_test_count_fds("/proc/thread-self/fd",1);
}
#endif
