#define _GNU_SOURCE
#include "sealed_manifest.h"
#include "descriptor_path.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

enum { SEALS=F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_WRITE|F_SEAL_SEAL };
static int create(const char *name,const void *data,size_t size,struct stat *st) {
    if (!name) return -EINVAL;
    int fd=memfd_create(name,MFD_CLOEXEC|MFD_ALLOW_SEALING);
    if (fd<0) return -errno;
    int r=0;
    if (size && !data) {
        if (ftruncate(fd,(off_t)size)) r=-errno;
    } else if (size) {
        ssize_t n;
        do { n=pwrite(fd,data,size,0); } while (n<0 && errno==EINTR);
        r=n<0 ? -errno : (size_t)n!=size ? -EIO : 0;
    }
    if (!r && fcntl(fd,F_ADD_SEALS,SEALS)) r=-errno;
    if (!r && st && fstat(fd,st)) r=-errno;
    if (r) { close(fd); return r; }
    return fd;
}
int md_sealed_carrier(const char *name,struct stat *st) {
    return create(name,NULL,0,st);
}
int md_sealed_zero_backing(const char *name,size_t size) {
    if (!size || size>PTRDIFF_MAX) return -EINVAL;
    return create(name,NULL,size,NULL);
}
int md_sealed_carrier_descriptor(int backing,int flags) {
    if (backing<0) return backing;
    int fd;
    if (flags&O_PATH) {
        char path[64]; md_descriptor_path(path,0,backing);
        fd=open(path,O_PATH|O_CLOEXEC);
    } else fd=fcntl(backing,F_DUPFD_CLOEXEC,3);
    return fd<0 ? -errno : fd;
}
int md_sealed_manifest_create(const char *name,const void *data,size_t size) {
    if (!data || !size) return -EINVAL;
    return create(name,data,size,NULL);
}
static int describe(int fd,size_t minimum,size_t maximum,struct stat *st) {
    /* Observe the seals first, so the file cannot change size between
     * admission and the positional read. */
    int seals=fcntl(fd,F_GET_SEALS);
    if (seals<0) return -errno;
    if ((seals&SEALS)!=SEALS) return -EPROTO;
    if (fstat(fd,st)) return -errno;
    if (!S_ISREG(st->st_mode) || st->st_size<=0 || (uint64_t)st->st_size<minimum
            || (uint64_t)st->st_size>maximum) return -EPROTO;
    return 0;
}
static int read_bytes(int fd,void *data,size_t size) {
    ssize_t n;
    do { n=pread(fd,data,size,0); } while (n<0 && errno==EINTR);
    if (n<0) return -errno;
    return (size_t)n==size ? 0 : -EPROTO;
}
int md_sealed_manifest_read(int fd,void *data,size_t capacity,size_t *size,struct md_fd_identity *identity) {
    if (!data || !size) return -EINVAL;
    struct stat st;
    int r=describe(fd,1,capacity,&st);
    if (!r) r=read_bytes(fd,data,(size_t)st.st_size);
    if (!r) {
        *size=(size_t)st.st_size;
        if (identity) *identity=md_fd_identity(&st);
    }
    return r;
}
int md_sealed_manifest_load(int fd,size_t minimum,size_t maximum,struct md_sealed_payload *out) {
    if (!out || minimum>maximum) return -EINVAL;
    struct stat st;
    int r=describe(fd,minimum,maximum,&st);
    if (r) return r;
    size_t size=(size_t)st.st_size;
    void *data=malloc(size);
    if (!data) return -ENOMEM;
    r=read_bytes(fd,data,size);
    if (r) free(data);
    else *out=(struct md_sealed_payload){data,size,md_fd_identity(&st)};
    return r;
}
