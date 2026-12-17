#define _GNU_SOURCE
#include "host_open.h"
#include "image_io.h"
#include "image_sink.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int md_image_write(int fd, const void *buffer, size_t size) {
    const unsigned char *p = buffer;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0) { if (errno == EINTR) continue; return -errno; }
        if (!n) return -EIO;
        p += n; size -= (size_t)n;
    }
    return 0;
}
int md_image_finish_file(int fd, int result) {
    if (!result && fsync(fd)) result = -errno;
    if (close(fd) && !result) result = -errno;
    return result;
}
int md_image_save(int directory, const char *name, const char *text) {
    int fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    return md_image_finish_file(fd, md_image_write(fd, text, strlen(text)));
}
int md_image_read(int fd, size_t limit, char **out) {
    *out = NULL;
    struct stat st;
    if (fstat(fd, &st)) return -errno;
    if (!S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > limit) return -EFBIG;
    size_t size = (size_t)st.st_size;
    char *data = malloc(size + 1);
    if (!data) return -ENOMEM;
    for (size_t offset = 0; offset < size;) {
        ssize_t n = pread(fd, data + offset, size - offset, (off_t)offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { int r = n < 0 ? -errno : -ESTALE; free(data); return r; }
        offset += (size_t)n;
    }
    if (memchr(data, 0, size)) { free(data); return -EBADMSG; }
    data[size] = 0; *out = data; return 0;
}
int md_image_digest_valid(const char *digest) {
    return digest && strlen(digest) == 71 && !memcmp(digest, "sha256:", 7)
        && strspn(digest + 7, "0123456789abcdef") == 64;
}
static void digest_text(const unsigned char digest[32],char out[65]) {
    for (unsigned i=0;i<32;++i) {
        out[i*2]="0123456789abcdef"[digest[i]>>4];
        out[i*2+1]="0123456789abcdef"[digest[i]&15];
    }
    out[64]=0;
}
int md_image_hash_bytes(const void *data,size_t size,char out[65]) {
    unsigned char digest[32];
    if (mbedtls_sha256(data,size,digest,0)) return -EIO;
    digest_text(digest,out); return 0;
}
int md_image_sink_begin(struct md_image_sink *s, int fd, uint64_t limit, char digest[65]) {
    s->fd = fd;
    s->size = 0;
    s->limit = limit;
    s->digest = digest;
    if (!digest) return 0;
    mbedtls_sha256_init(&s->hash);
    return mbedtls_sha256_starts(&s->hash, 0) ? -EIO : 0;
}
int md_image_sink_write(struct md_image_sink *s, const void *data, size_t size) {
    if (size > s->limit - s->size) return -EFBIG;
    int r = s->fd < 0 ? 0 : md_image_write(s->fd, data, size);
    if (!r && s->digest && mbedtls_sha256_update(&s->hash, data, size)) r = -EIO;
    if (!r) s->size += size;
    return r;
}
int md_image_sink_end(struct md_image_sink *s, int result) {
    if (s->digest) {
        unsigned char digest[32];
        if (!result && mbedtls_sha256_finish(&s->hash, digest)) result = -EIO;
        mbedtls_sha256_free(&s->hash);
        if (!result) digest_text(digest, s->digest);
    }
    return result;
}
static int transfer(int fd, uint64_t size, int output, char digest[65]) {
    struct md_image_sink sink;
    int r = md_image_sink_begin(&sink, output, size, digest);
    unsigned char buffer[65536];
    while (!r && sink.size < size) {
        size_t take = size - sink.size > sizeof(buffer) ? sizeof(buffer) : (size_t)(size - sink.size);
        ssize_t n = pread(fd, buffer, take, (off_t)sink.size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { r = n < 0 ? -errno : -ESTALE; break; }
        r = md_image_sink_write(&sink, buffer, (size_t)n);
    }
    return md_image_sink_end(&sink, r);
}
int md_image_hash(int fd, uint64_t size, char out[65]) {
    return transfer(fd, size, -1, out);
}
static int copy_snapshot(int fd, int scratch, const struct stat *before, int *out, char digest[65]) {
    int snapshot = (int)md_host_temporary(scratch, ".", 0600);
    if (snapshot < 0) return snapshot;
    int r = transfer(fd, (uint64_t)before->st_size, snapshot, digest);
    struct stat after;
    if (!r && fstat(fd, &after)) r = -errno;
    if (!r && (before->st_size != after.st_size || before->st_mtim.tv_sec != after.st_mtim.tv_sec
            || before->st_mtim.tv_nsec != after.st_mtim.tv_nsec || before->st_ctim.tv_sec != after.st_ctim.tv_sec
            || before->st_ctim.tv_nsec != after.st_ctim.tv_nsec)) r = -ESTALE;
    if (!r && lseek(snapshot, 0, SEEK_SET) < 0) r = -errno;
    if (r) close(snapshot);
    else *out = snapshot;
    return r;
}
int md_image_snapshot(int fd, int scratch, uint64_t limit, int *out, char digest[65]) {
    *out = -1;
    struct stat st;
    if (fstat(fd, &st)) return -errno;
    if (!S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > limit) return -EFBIG;
    return copy_snapshot(fd, scratch, &st, out, digest);
}
int md_image_blob(int blobs, int scratch, const char *digest, uint64_t size, int *out) {
    *out = -1;
    if (!md_image_digest_valid(digest) || size > MD_IMAGE_MAX_BYTES) return -EINVAL;
    int fd = openat(blobs, digest + 7, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    int snapshot = -1;
    struct stat st;
    int r = fstat(fd, &st) ? -errno : 0;
    if (!r && (!S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size != size)) r = -EBADMSG;
    /* A blob unpacked into our private archive stage is already a snapshot. */
    char hash[65];
    if (!r && scratch < 0) {
        snapshot = fd; fd = -1;
        r = md_image_hash(snapshot, size, hash);
    } else if (!r) r = copy_snapshot(fd, scratch, &st, &snapshot, hash);
    if (fd >= 0) close(fd);
    if (!r && strcmp(hash, digest + 7)) r = -EBADMSG;
    if (r && snapshot >= 0) close(snapshot);
    if (!r) *out = snapshot;
    return r;
}
