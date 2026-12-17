#ifndef MD_PROGRAM_FILES_H
#define MD_PROGRAM_FILES_H
#include "fs.h"
#include "image_identity.h"

struct md_fs_anchor;
struct md_program {
    int fd;
    unsigned mount_flags;
    struct md_image_identity identity;
    /* Owned only by supervisor proc capture; released with the captured FD. */
    struct md_fs_anchor *origin;
};
#endif
