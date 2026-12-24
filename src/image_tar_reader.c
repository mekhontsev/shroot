#define _GNU_SOURCE
#include "image_tar_reader.h"
#include "image_io.h"
#include "image_sink.h"
#include <archive_entry.h>
#include <errno.h>
#include <lzma.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int hex_digit(char c) {
    if (c>='0' && c<='9') return c-'0';
    if (c>='A' && c<='F') return c-'A'+10;
    return -1;
}

/* Our PAX writer escapes SCHILY names, but libarchive reads them literally.
 * Only marked backups use that spelling. Decode from the original header on
 * every pass, never from a previously decoded (possibly literal "%20") name. */
int md_image_tar_next_xattr(struct archive_entry *entry,int backup,struct md_tar_xattr *attr) {
    if (archive_entry_xattr_next(entry,&attr->name,&attr->value,&attr->size)) return 0;
    if (!backup || !strchr(attr->name,'%')) return 1;
    size_t n=0;
    for (const char *p=attr->name;*p;) {
        if (n==sizeof(attr->decoded)-1) return -EINVAL;
        unsigned char byte=*p++;
        if (byte=='%') {
            int high=hex_digit(*p++);
            if (high<0) return -EINVAL;
            int low=hex_digit(*p++);
            if (low<0) return -EINVAL;
            byte=high*16+low;
            if (!byte || (byte>=33 && byte<=126 && byte!='%' && byte!='=')) return -EINVAL;
        }
        attr->decoded[n++]=(char)byte;
    }
    attr->decoded[n]=0;
    attr->name=attr->decoded;
    return 1;
}

struct md_image_xz {
    int fd, eof, done;
    lzma_stream stream;
    unsigned char in[65536], out[65536];
};

/* Accept the largest standard xz preset (64 MiB dictionary), but don't let
 * an archive select an unbounded decoder allocation on the phone. */
#define XZ_MEMORY_LIMIT (UINT64_C(128) << 20)
static la_ssize_t xz_read(struct archive *ar, void *opaque, const void **data) {
    struct md_image_xz *xz = opaque;
    *data = xz->out;
    xz->stream.next_out = xz->out;
    xz->stream.avail_out = sizeof(xz->out);
    while (!xz->done && xz->stream.avail_out == sizeof(xz->out)) {
        if (!xz->stream.avail_in && !xz->eof) {
            ssize_t n;
            do n = read(xz->fd, xz->in, sizeof(xz->in)); while (n < 0 && errno == EINTR);
            if (n < 0) { archive_set_error(ar, errno, "Cannot read XZ stream"); return -1; }
            xz->eof = !n;
            xz->stream.next_in = xz->in;
            xz->stream.avail_in = (size_t)n;
        }
        lzma_ret rc = lzma_code(&xz->stream, xz->eof ? LZMA_FINISH : LZMA_RUN);
        if (rc == LZMA_STREAM_END) xz->done = 1;
        else if (rc != LZMA_OK) {
            int error = rc == LZMA_MEMLIMIT_ERROR ? EFBIG : rc == LZMA_MEM_ERROR ? ENOMEM : EBADMSG;
            archive_set_error(ar, error, "XZ decoder error %d", (int)rc);
            return -1;
        }
        if (xz->stream.total_out > MD_IMAGE_MAX_BYTES) {
            archive_set_error(ar, EFBIG, "Uncompressed rootfs exceeds the import limit"); return -1;
        }
    }
    return (la_ssize_t)(sizeof(xz->out) - xz->stream.avail_out);
}

void md_image_rootfs_formats(void) { puts("tar\ngzip\nzstd\nxz"); }

static int copy_data(struct archive *ar, int fd, uint64_t limit, int exact, char digest[65]) {
    struct md_image_sink sink;
    int r = md_image_sink_begin(&sink, fd, limit, digest);
    unsigned char buffer[65536];
    while (!r) {
        la_ssize_t n = archive_read_data(ar, buffer, sizeof(buffer));
        if (n < 0) { r = -EBADMSG; break; }
        if (!n) break;
        if (exact && (uint64_t)n > limit - sink.size) { r = -EBADMSG; break; }
        r = md_image_sink_write(&sink, buffer, (size_t)n);
    }
    if (!r && exact && sink.size != limit) r = -EBADMSG;
    return md_image_sink_end(&sink, r);
}
int md_image_tar_copy(struct archive *ar, int fd, uint64_t size) {
    return copy_data(ar, fd, size, 1, NULL);
}
int md_image_tar_inflate(struct archive *ar, int fd, char digest[65]) {
    return copy_data(ar, fd, MD_IMAGE_MAX_BYTES, 0, digest);
}

int md_image_tar_open(struct archive *ar, int fd, int rootfs, struct md_image_xz **out) {
    static const unsigned char magic[] = {0xfd, '7', 'z', 'X', 'Z', 0};
    unsigned char header[sizeof(magic)];
    *out = NULL;
    if (lseek(fd, 0, SEEK_SET) < 0) return -errno;
    archive_read_support_format_tar(ar);
    if (rootfs) {
        ssize_t n;
        do n = pread(fd, header, sizeof(header), 0); while (n < 0 && errno == EINTR);
        if (n < 0) return -errno;
        if (n == sizeof(header) && !memcmp(header, magic, sizeof(magic))) {
            struct md_image_xz *xz = *out = calloc(1, sizeof(*xz));
            if (!xz) return -ENOMEM;
            xz->fd = fd;
            if (lzma_stream_decoder(&xz->stream, XZ_MEMORY_LIMIT,
                    LZMA_CONCATENATED | LZMA_TELL_UNSUPPORTED_CHECK) != LZMA_OK)
                return -ENOMEM;
            if (archive_read_open(ar, xz, NULL, xz_read, NULL) == ARCHIVE_OK) return 0;
            return archive_errno(ar) > 0 ? -archive_errno(ar) : -EBADMSG;
        }
    }
    archive_read_support_filter_gzip(ar);
    archive_read_support_filter_zstd(ar);
    return archive_read_open_fd(ar, fd, 65536) == ARCHIVE_OK ? 0 : -EBADMSG;
}

int md_image_tar_close(struct archive *ar, struct md_image_xz *xz, int verify_end) {
    int r = 0;
    /* Tar EOF can precede the XZ index and integrity check. Verify them
     * once, on the validation pass over the immutable archive snapshot. */
    if (xz && verify_end) {
        const void *data;
        while (!xz->done && !r)
            if (xz_read(ar, xz, &data) < 0) r = -archive_errno(ar);
    }
    if (archive_read_close(ar) != ARCHIVE_OK && !r) r = -EBADMSG;
    archive_read_free(ar);
    if (xz) { lzma_end(&xz->stream); free(xz); }
    return r;
}
