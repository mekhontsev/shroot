#ifndef MD_TEST_FD_ACCOUNTING_H
#define MD_TEST_FD_ACCOUNTING_H

#include "fs_wire.h"
#include "test_fd_count.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/eventfd.h>
#include <unistd.h>

static inline int md_test_task_fds(pid_t pid) {
    char path[64];
    snprintf(path,sizeof(path),"/proc/%ld/fd",(long)pid);
    return (int)md_test_count_fds(path,0);
}

/* Bionic can retain a process-wide trace_marker on the first contended
 * mutex or pthread_create. Pay that cost before the exact FD baseline. */
static inline void md_test_prepare_libc_descriptors(void) {
    pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
    assert(!pthread_mutex_lock(&mutex));
    /* EVENT_WAIT: an expired deadline exercises contention without sleeping. */
    const struct timespec expired={0};
    assert(pthread_mutex_timedlock(&mutex,&expired)==ETIMEDOUT);
    assert(!pthread_mutex_unlock(&mutex) && !pthread_mutex_destroy(&mutex));
}

/* A host may install a single right directly but still need the table
 * channel for an exact O_PATH|O_NOFOLLOW pin on a non-directory. */
static inline void md_test_prepare_fd_transfer(void) {
    int pin=openat(AT_FDCWD,"/dev/null",O_PATH|O_NOFOLLOW|O_CLOEXEC);
    assert(pin>=0 && !close(pin));
    int fd=eventfd(0,EFD_CLOEXEC);
    assert(fd>=0 && md_fs_rights_transferable(&fd,1)==MD_RIGHTS_TRANSFERABLE && !close(fd));
}
#endif
