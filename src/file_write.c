#include "file_write.h"
#include <errno.h>
#include <unistd.h>

int md_file_write_all(int fd,const void *data,size_t size) {
    const unsigned char *p=data;
    while (size) {
        ssize_t n=write(fd,p,size);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return n<0 ? -errno : -EIO;
        p+=n; size-=(size_t)n;
    }
    return 0;
}

int md_file_write_close(int fd,const void *data,size_t size) {
    int error=md_file_write_all(fd,data,size);
    if (close(fd) && !error) error=-errno;
    return error;
}
