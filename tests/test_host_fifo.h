#ifndef MD_TEST_HOST_FIFO_H
#define MD_TEST_HOST_FIFO_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

/* Only for native fixture setup. Guest FIFO operations are unconditional. */
static inline int md_test_host_fifo(int dir,const char *name,mode_t mode) {
    if (!mkfifoat(dir,name,mode)) return 1;
    int error=errno;
    if (error!=EACCES && error!=EPERM) {
        fprintf(stderr,"mkfifoat(%s): errno=%d\n",name,error);
        abort();
    }
    printf("LIMIT host policy denies native FIFO creation: %s (errno=%d)\n",name,error);
    return 0;
}

#endif
