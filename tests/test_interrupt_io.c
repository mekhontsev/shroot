#include "test_interrupt_io.h"
#include <errno.h>
#include <unistd.h>

_Thread_local int test_interrupt_read=-1,test_interrupt_write=-1;
ssize_t __real_read(int,void *,size_t);
ssize_t __real_write(int,const void *,size_t);
ssize_t __wrap_read(int fd,void *data,size_t size) {
    if (fd>=0 && fd==test_interrupt_read) { test_interrupt_read=-1; errno=EINTR; return -1; }
    return __real_read(fd,data,size);
}
ssize_t __wrap_write(int fd,const void *data,size_t size) {
    if (fd>=0 && fd==test_interrupt_write) { test_interrupt_write=-1; errno=EINTR; return -1; }
    return __real_write(fd,data,size);
}
