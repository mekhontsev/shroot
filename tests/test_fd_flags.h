#ifndef MD_TEST_FD_FLAGS_H
#define MD_TEST_FD_FLAGS_H

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A failed query sets every bit in a mask test. Validate it before masking. */
static inline int md_test_status_flags(int fd) {
    int flags=fcntl(fd,F_GETFL);
    if (flags<0) { perror("F_GETFL"); abort(); }
    return flags;
}
static inline unsigned md_test_fdinfo_flags(int info) {
    char data[256];
    ssize_t n=pread(info,data,sizeof(data)-1,0);
    if (n<=0) abort();
    data[n]=0;
    const char *flags=strstr(data,"flags:");
    if (!flags) abort();
    char *end;
    unsigned long value=strtoul(flags+6,&end,8);
    if (end==flags+6 || *end!='\n') abort();
    return (unsigned)value;
}
#endif
