#ifndef MD_EXEC_IMAGE_H
#define MD_EXEC_IMAGE_H
#include "guest_identity.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>

/* Private to credential and snapshot admission. The image owns exactly one
 * sealed descriptor; only publish it after both content and metadata pass. */
struct md_exec_image {
    int fd;
    uint32_t uid,gid;
    mode_t mode;
    struct md_file_capabilities capabilities;
};
static inline int md_exec_image_metadata(uint32_t uid,uint32_t gid,mode_t mode,
        const struct md_file_capabilities *caps,struct md_exec_image **out) {
    *out=NULL;
    if (uid==UINT32_MAX || gid==UINT32_MAX || !S_ISREG(mode) || (mode&~(S_IFREG|07777)))
        return -EINVAL;
    struct md_exec_image *image=malloc(sizeof(*image));
    if (!image) return -ENOMEM;
    *image=(struct md_exec_image){.fd=-1,.uid=uid,.gid=gid,.mode=mode};
    if (caps) image->capabilities=*caps;
    *out=image;
    return 0;
}
#endif
