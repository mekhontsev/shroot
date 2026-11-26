#ifndef MD_IMAGE_TAR_READER_H
#define MD_IMAGE_TAR_READER_H
#include <archive.h>
struct md_image_xz;
/* The caller retains fd. Only raw rootfs inputs admit XZ. */
int md_image_tar_open(struct archive *, int fd, int rootfs, struct md_image_xz **);
int md_image_tar_close(struct archive *, struct md_image_xz *, int verify_end);
void md_image_rootfs_formats(void);
#endif
