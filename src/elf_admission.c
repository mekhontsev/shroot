#define _GNU_SOURCE
#include "elf_admission.h"
#include "exec_image.h"
#include "fs_rpc.h"
#include "elf.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { IMAGE_SEALS=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL };

static int snapshot_image(int source,uint32_t uid,uint32_t gid,mode_t mode,
    const struct md_file_capabilities *caps,int native_elf,struct stat *physical,struct md_exec_image **out);

void md_admission_close(struct md_admission *a) {
    if (a->source >= 0) close(a->source);
    md_exec_image_release(a->image);
    *a = (struct md_admission){.source = -1};
}
int md_admission_open(struct md_admission *a, const char *endpoint, const char *path) {
    struct md_fs_request q = {.operation = MD_FS_OPEN, .directory = {-1, -1},
        .path = {path, NULL}, .flags = O_RDONLY | O_CLOEXEC};
    struct md_fs_response response;
    int error = md_fs_call(endpoint, 5000, &q, &response);
    if (!error) error = response.result.error;
    if (error) return error;
    a->source=response.result.fd;
    error=snapshot_image(a->source,0,0,S_IFREG|04755,NULL,1,&a->source_stat,&a->image);
    if (error) { md_admission_close(a); return error; }
    q = (struct md_fs_request){.operation = MD_FS_OBJECT_ID, .directory = {a->source, -1}};
    error = md_fs_call(endpoint, 5000, &q, &response);
    if (!error) error = response.result.error;
    if (!error && response.result.size != sizeof(a->object)) error = -EPROTO;
    if (!error) memcpy(a->object, response.data, sizeof(a->object));
    if (error) md_admission_close(a);
    return error;
}
static int snapshot(int source,int native_elf,struct stat *physical) {
    struct stat before;
    int error = fstat(source, &before) ? -errno : 0;
    if (!error && (!S_ISREG(before.st_mode) || before.st_size <= 0)) error = -ENOEXEC;
    int copy = !error ? syscall(SYS_memfd_create, "md-admitted-elf", MFD_CLOEXEC | MFD_ALLOW_SEALING) : -1;
    if (!error && copy < 0) error = -errno;
    char buffer[65536];
    for (off_t offset = 0; !error && offset < before.st_size;) {
        size_t n = before.st_size - offset;
        if (n > sizeof(buffer)) n = sizeof(buffer);
        ssize_t got = pread(source, buffer, n, offset);
        if (got < 0 && errno == EINTR) continue;
        if (got != (ssize_t)n) { error = got < 0 ? -errno : -EIO; break; }
        for (size_t written = 0; written < n;) {
            ssize_t count = pwrite(copy, buffer + written, n - written, offset + written);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { error = count < 0 ? -errno : -EIO; break; }
            written += count;
        }
        offset += n;
    }
    struct stat after;
    if (!error && fstat(source, &after)) error = -errno;
    if (!error && (after.st_size != before.st_size
            || after.st_mtim.tv_sec != before.st_mtim.tv_sec
            || after.st_mtim.tv_nsec != before.st_mtim.tv_nsec
            || after.st_ctim.tv_sec != before.st_ctim.tv_sec
            || after.st_ctim.tv_nsec != before.st_ctim.tv_nsec)) error = -ESTALE;
    if (!error && fcntl(copy,F_ADD_SEALS,IMAGE_SEALS)) error = -errno;
    if (!error && native_elf) error = md_elf_validate(copy, 0);
    if (error) { if (copy>=0) close(copy); return error; }
    if (physical) *physical=before;
    return copy;
}
int md_elf_snapshot(int source,struct stat *physical) {
    return snapshot(source,1,physical);
}
static int snapshot_image(int source,uint32_t uid,uint32_t gid,mode_t mode,
        const struct md_file_capabilities *caps,int native_elf,struct stat *physical,struct md_exec_image **out) {
    *out=NULL;
    struct md_exec_image *image;
    int error=md_exec_image_metadata(uid,gid,mode,caps,&image);
    if (error) return error;
    /* snapshot returns a private, sealed FD with the requested validation
     * complete. Transfer ownership without consuming another table slot. */
    int fd=snapshot(source,native_elf,physical);
    if (fd<0) { free(image); return fd; }
    image->fd=fd;
    *out=image;
    return 0;
}
int md_exec_image_snapshot(int source, uint32_t uid, uint32_t gid, mode_t mode,
        const struct md_file_capabilities *capabilities,int native_elf,struct md_exec_image **out) {
    return snapshot_image(source,uid,gid,mode,capabilities,native_elf,NULL,out);
}
int md_elf_snapshot_check(int candidate,int reference,off_t expected) {
    int seals=fcntl(candidate,F_GET_SEALS);
    if (seals<0 || (seals&IMAGE_SEALS)!=IMAGE_SEALS) return -ESTALE;
    struct stat st;
    if (fstat(candidate,&st)) return -errno;
    if (st.st_size!=expected || expected<=0) return -ESTALE;
    char left[4096],right[4096];
    for (off_t offset=0;offset<expected;) {
        size_t n=expected-offset;
        if (n>sizeof(left)) n=sizeof(left);
        if (pread(candidate,left,n,offset)!=(ssize_t)n || pread(reference,right,n,offset)!=(ssize_t)n) {
            return -EIO;
        }
        if (memcmp(left,right,n)) return -ESTALE;
        offset+=(off_t)n;
    }
    return 0;
}
int md_admission_match(const struct md_admission *a, const char *endpoint, int fd) {
    struct stat st;
    if (fstat(fd, &st)) return -errno;
    int match = a->image && st.st_dev == a->source_stat.st_dev && st.st_ino == a->source_stat.st_ino;
    if (!match && a->object[0]) {
        struct md_fs_request q = {.operation = MD_FS_OBJECT_ID, .directory = {fd, -1}};
        struct md_fs_response response;
        int error = md_fs_call(endpoint, 5000, &q, &response);
        if (error) return error;
        if (response.result.error == -EXDEV) return 0;
        if (response.result.error) return response.result.error;
        if (response.result.size != sizeof(a->object) || memcmp(response.data, a->object, sizeof(a->object))) return 0;
        error=md_elf_snapshot_check(fd,a->image->fd,a->source_stat.st_size);
        return error ? error : 1;
    }
    if (match && (st.st_size != a->source_stat.st_size
            || st.st_ctim.tv_sec != a->source_stat.st_ctim.tv_sec
            || st.st_ctim.tv_nsec != a->source_stat.st_ctim.tv_nsec)) return -ESTALE;
    return match;
}
