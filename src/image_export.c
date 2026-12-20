#define _GNU_SOURCE
#include "image_export.h"
#include "image_files.h"
#include "file_write.h"
#include "image_publish.h"
#include "inode_store.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

struct export_state {
    size_t bytes, entries;
    char data[65536];
};

static int copy_file(int input, int target, const char *name, struct export_state *state) {
    int output = openat(target, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (output < 0) return -errno;
    int r = 0;
    while (!r) {
        ssize_t count = read(input, state->data, sizeof(state->data));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { r = -errno; break; }
        if (!count) break;
        if ((size_t)count > state->bytes) { r = -E2BIG; break; }
        state->bytes -= (size_t)count;
        r = md_file_write_all(output, state->data, (size_t)count);
    }
    if (close(output) && !r) r = -errno;
    return r;
}

/* Bounded data export, not a second guest namespace or an executable rootfs. */
static int tree(struct md_inode_store *s, int source, int target, unsigned depth, struct export_state *state) {
    if (depth > 12) return -E2BIG;
    struct md_image_directory dir = {0};
    int length;
    while ((length = md_image_directory_next(s, source, &dir)) > 0) {
        if (!state->entries) return -E2BIG;
        --state->entries;
        struct stat st;
        int r = md_inode_stat(s, source, dir.name, AT_SYMLINK_NOFOLLOW, &st);
        if (r) return r;
        if (S_ISLNK(st.st_mode)) continue;
        if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) return -EINVAL;
        int input = md_inode_open(s, source, dir.name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
                | (S_ISDIR(st.st_mode) ? O_DIRECTORY : 0), 0);
        if (input < 0) return input;
        if (S_ISDIR(st.st_mode)) {
            if (mkdirat(target, dir.name, 0700)) r = -errno;
            int child = !r ? openat(target, dir.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
            if (!r && child < 0) r = -errno;
            if (!r) r = tree(s, input, child, depth + 1, state);
            if (child >= 0) close(child);
        } else {
            if (fstat(input, &st)) r = -errno;
            else if (!S_ISREG(st.st_mode)) r = -EINVAL;
            else if ((uint64_t)st.st_size > state->bytes) r = -E2BIG;
            else r = copy_file(input, target, dir.name, state);
        }
        close(input);
        if (r) return r;
    }
    return length;
}
int md_image_export_tree(const char *store, const char *path, const char *destination) {
    if (*path != '/') return -EINVAL;
    struct md_inode_store *s = NULL;
    int r = md_inode_store_open_inspect(store, &s);
    int input = !r ? md_inode_open(s, -1, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) : -1;
    if (!r && input < 0) r = input;
    struct md_image_publish publish = {.parent=-1,.stage=-1};
    if (!r) r = md_image_publish_begin(destination, &publish);
    if (!r && mkdirat(publish.stage, "store", 0700)) r = -errno;
    int target = !r ? openat(publish.stage, "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (!r && target < 0) r = -errno;
    struct export_state state;
    state.bytes = 32 * 1024 * 1024;
    state.entries = 4096;
    if (!r) r = tree(s, input, target, 0, &state);
    if (target >= 0) close(target);
    if (!r) r = md_image_publish_data(&publish);
    md_image_publish_close(&publish);
    if (input >= 0) close(input);
    md_inode_store_close(s);
    return r;
}
