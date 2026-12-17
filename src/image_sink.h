#ifndef MD_IMAGE_SINK_H
#define MD_IMAGE_SINK_H
#include <mbedtls/sha256.h>
#include <stdint.h>

/* A bounded, single-pass write. The caller retains the FD. Pass -1 to
 * hash only, or NULL for digest when the bytes need no digest. */
struct md_image_sink {
    int fd;
    uint64_t size, limit;
    char *digest;
    mbedtls_sha256_context hash;
};
int md_image_sink_begin(struct md_image_sink *, int fd, uint64_t limit, char digest[65]);
int md_image_sink_write(struct md_image_sink *, const void *, size_t);
int md_image_sink_end(struct md_image_sink *, int result);
#endif
