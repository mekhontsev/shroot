#define _GNU_SOURCE
#include "parcel_rights.h"
#include "fd_numbers.h"
#include "socket_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int compare_fd(const void *a,const void *b) {
    int x=*(const int *)a,y=*(const int *)b;
    return (x>y)-(x<y);
}
static int ordered(const int *fds,unsigned count) {
    int previous=-1;
    for (unsigned i=0;i<count;++i) {
        if (fds[i]<0) continue;
        if (fds[i]<previous) return 0;
        previous=fds[i];
    }
    return 1;
}
int md_parcel_rights_check(const int *fds,unsigned count,int flag_error) {
    for (unsigned i=0;i<count;++i) {
        int flags=fcntl(fds[i],F_GETFD);
        if (flags<0) return -errno;
        if (!(flags&FD_CLOEXEC)) return flag_error;
    }
    /* A multi-message vector can be much larger than one SCM_RIGHTS.
     * Bound the unordered fallback without disturbing manifest indices. */
    if (count<=MD_FD_RECEIPT_MAX || ordered(fds,count))
        return md_fd_numbers_distinct(fds,count) ? 0 : -EPROTO;
    int *sorted=malloc(count*sizeof(*sorted));
    if (!sorted) return -ENOMEM;
    memcpy(sorted,fds,count*sizeof(*sorted));
    qsort(sorted,count,sizeof(*sorted),compare_fd);
    int distinct=md_fd_numbers_distinct(sorted,count);
    free(sorted);
    return distinct ? 0 : -EPROTO;
}
void md_parcel_rights_close(int *fds,unsigned count) {
    if (!fds) return;
    if (!ordered(fds,count)) qsort(fds,count,sizeof(*fds),compare_fd);
    int previous=-1;
    for (unsigned i=0;i<count;++i) {
        int fd=fds[i];
        if (fd>=0 && fd!=previous) { close(fd); previous=fd; }
        fds[i]=-1;
    }
}
static int parcel_path(int fd,struct md_fd_identity expected,struct stat *st,int mismatch,int directory) {
    int flags=fcntl(fd,F_GETFL);
    if (flags<0) return -errno;
    if (fstat(fd,st)) return -errno;
    if (!(flags&O_PATH) && (!directory || !S_ISDIR(st->st_mode))) return -EPROTO;
    return md_fd_identity_same(md_fd_identity(st),expected) ? 0 : mismatch;
}
int md_parcel_path(int fd,struct md_fd_identity expected,struct stat *st,int mismatch) {
    return parcel_path(fd,expected,st,mismatch,0);
}
int md_parcel_origin(int fd,struct md_fd_identity expected,struct stat *st,int mismatch) {
    return parcel_path(fd,expected,st,mismatch,1);
}
