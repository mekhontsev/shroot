#ifndef MD_TEST_MOUNT_CHANGE_H
#define MD_TEST_MOUNT_CHANGE_H
#include "fs_mounts.h"

static inline int test_mount_change(struct md_filesystem *fs,const struct md_fs_request *request) {
    struct md_fs_result result;
    md_fs_mount_execute(fs,request,&result,NULL);
    return result.error;
}
#endif
