#ifndef MD_FS_H
#define MD_FS_H
#include <linux/limits.h>
#include "proc_paths.h"
#include "launch_options.h"
struct md_process_image;
struct md_socket_routes;
struct md_fs {
    char root[PATH_MAX];
    char endpoint[108];
    const struct md_process_image *image;
    const struct md_socket_routes *connections;
    int managed_paths, project_ids;
    enum md_host_mode host_files;
    const struct md_interpreters *interpreters;
};
static inline int md_fs_host_path(const struct md_fs *fs, const char *path) {
    return !fs->managed_paths && md_host_path(path);
}
enum md_path_mode {
    MD_PATH_NOFOLLOW, MD_PATH_FOLLOW, MD_PATH_ENTRY,
    /* Permit a leaf relative to the original dirfd, for *at calls only. */
    MD_PATH_AT = 4
};
int md_fs_guest(const struct md_fs *, const char *, char *);
int md_fs_resolve(const struct md_fs *, int, const char *, int, char *);
#endif
