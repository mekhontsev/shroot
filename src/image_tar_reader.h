#ifndef MD_IMAGE_TAR_READER_H
#define MD_IMAGE_TAR_READER_H
#include <archive.h>
#include <stdint.h>
struct md_image_xz;
struct md_tar_xattr {
    const char *name;
    const void *value;
    size_t size;
    char decoded[256];
};
/* One attribute, zero at end, negative errno on invalid input. */
int md_image_tar_next_xattr(struct archive_entry *, int backup, struct md_tar_xattr *);
/* The caller retains fd. Only raw rootfs inputs admit XZ. */
int md_image_tar_open(struct archive *, int fd, int rootfs, struct md_image_xz **);
int md_image_tar_close(struct archive *, struct md_image_xz *, int verify_end);
int md_image_tar_copy(struct archive *, int fd, uint64_t size);
int md_image_tar_inflate(struct archive *, int fd, char digest[65]);
void md_image_rootfs_formats(void);
#endif
