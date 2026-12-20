#ifndef MD_TEST_CLOSE_FAULT_H
#define MD_TEST_CLOSE_FAULT_H
#include <assert.h>
#include <errno.h>
#include <fcntl.h>

/* Model delayed write failure: the FD is already consumed on Linux. */
static _Thread_local int md_test_close_fd=-1;
static _Thread_local int md_test_close_writer;
int __real_close(int);
int __wrap_close(int fd) {
    if (fd>=0 && (fd==md_test_close_fd ||
            (md_test_close_writer && (fcntl(fd,F_GETFL)&O_ACCMODE)==O_WRONLY))) {
        md_test_close_fd=-1;
        md_test_close_writer=0;
        assert(!__real_close(fd));
        errno=EIO; return -1;
    }
    return __real_close(fd);
}
#endif
