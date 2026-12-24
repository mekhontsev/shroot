#define _GNU_SOURCE
#include "fs.h"
#include "host_open.h"
#include "proc_paths.h"
#include "raw.h"
#include "path_cursor.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

int md_fs_guest(const struct md_fs *fs, const char *host, char *out) {
    size_t n = md_length(fs->root);
    if (md_prefix(host, fs->root) && (!host[n] || host[n] == '/'))
        return md_copy(out, PATH_MAX, host[n] ? host + n : "/");
    if (md_host_path(host)) return md_copy(out, PATH_MAX, host);
    return -EXDEV;
}
static int host_path(const struct md_fs *fs, size_t root, const char *path, size_t length, char *out) {
    if (md_host_path(path)) root = 0;
    if (root + length >= PATH_MAX) return -ENAMETOOLONG;
    if (root) memcpy(out, fs->root, root);
    memcpy(out+root, path, length+1);
    return 0;
}
static int entry_name(const char *p) {
    if (*p=='.' && (!p[1] || (p[1]=='.' && !p[2]))) return 0;
    for (;*p;++p) if (*p=='/') return 0;
    return 1;
}
int md_fs_resolve(const struct md_fs *fs, int dirfd, const char *path, int mode, char *out) {
    if (!path) return -EFAULT;
    if (!*path) return -ENOENT;
    if (fs->host_files) return md_copy(out,PATH_MAX,path);
    int follow=mode&~MD_PATH_AT;
    // Host procfs/devfs have kernel-defined magic links, not guest symlinks.
    if (md_host_path(path)) {
        struct md_proc_path ref = md_proc_path(path);
        if (ref.kind == MD_PROC_ROOT && (follow == MD_PATH_FOLLOW || *ref.tail))
            path = *ref.tail ? ref.tail : "/";
        else return md_copy(out, PATH_MAX, path);
    }
    char scratch[PATH_MAX], resolved[PATH_MAX];
    resolved[0] = '/'; resolved[1] = 0;
    long r;
    if (path[0] != '/') {
        if (dirfd == AT_FDCWD) {
            if ((r = RAW2(getcwd, out, PATH_MAX)) < 0) return (int)r;
        } else {
            struct stat info;
            if ((r = RAW2(fstat, dirfd, &info)) < 0) return (int)r;
            if (!S_ISDIR(info.st_mode)) return -ENOTDIR;
            r=md_host_fd_name(dirfd,out,PATH_MAX);
            if (r < 0) return (int)r;
        }
        if ((r = md_fs_guest(fs, out, scratch))) return (int)r;
        /* A no-follow leaf needs neither a second walk of the parent nor
         * space for its absolute spelling. Root and host mounts still need
         * namespace selection; slash and parent steps need the full walker. */
        if ((mode&MD_PATH_AT) && dirfd!=AT_FDCWD && follow!=MD_PATH_FOLLOW && scratch[1]
                && !md_host_path(scratch) && entry_name(path))
            return md_copy(out,NAME_MAX+1,path);
        if ((r = md_append(scratch, sizeof(scratch), "/"))
                || (r = md_append(scratch, sizeof(scratch), path))) return (int)r;
        path = scratch;
    }
    size_t size = md_length(path);
    if (size >= PATH_MAX) return -ENAMETOOLONG;
    struct md_path_cursor cursor = {path, path+size};
    size_t root = md_length(fs->root), length = 1;
    unsigned links = 0;
    for (;;) {
        int n = md_path_take(&cursor, NULL);
        if (n < 0) return n;
        if (!n) break;
        int directory = *cursor.tail != 0;
        // Entry mutations leave the last component (including dot/slash) to the kernel.
        int entry = follow == MD_PATH_ENTRY && !*md_path_skip_slashes(cursor.tail);
        const char *component = cursor.tail-n;
        if (!entry && n == 1 && component[0] == '.') continue;
        if (!entry && n == 2 && component[0] == '.' && component[1] == '.') {
            while (length > 1 && resolved[length-1] != '/') --length;
            if (length > 1) --length;
            resolved[length] = 0;
            continue;
        }
        size_t parent_length = length;
        if (length > 1) resolved[length++] = '/';
        size_t bytes = (size_t)n + (entry ? (size_t)(cursor.end-cursor.tail) : 0);
        if (length + bytes >= sizeof(resolved)) return -ENAMETOOLONG;
        memcpy(resolved+length, component, bytes);
        length += bytes;
        resolved[length] = 0;
        if (entry) break;
        if (md_host_path(resolved)) {
            size_t rest = (size_t)(cursor.end-cursor.tail);
            if (length+rest >= PATH_MAX) return -ENAMETOOLONG;
            memcpy(out, resolved, length);
            memcpy(out+length, cursor.tail, rest+1);
            if (md_host_path(out)) return 0;
        }
        if (!directory && !follow) break;
        if ((r = host_path(fs, root, resolved, length, out))) return (int)r;
        struct stat info;
        r = RAW4(newfstatat, AT_FDCWD, out, &info, AT_SYMLINK_NOFOLLOW);
        if (r < 0) {
            if (r == -ENOENT && !*md_path_skip_slashes(cursor.tail))
                return directory ? md_append(out, PATH_MAX, "/") : 0;
            return (int)r;
        }
        if (S_ISLNK(info.st_mode)) {
            if (++links > MD_PATH_LINK_MAX) return -ELOOP;
            size_t space = md_path_link_space(&cursor, scratch);
            r = RAW4(readlinkat, AT_FDCWD, out, scratch, space);
            if ((r = md_path_link_finish(&cursor, scratch, r))) return (int)r;
            length = *cursor.tail == '/' ? 1 : parent_length;
            resolved[length] = 0;
        } else if (directory && !S_ISDIR(info.st_mode)) return -ENOTDIR;
        else if (!directory) return 0;
    }
    return host_path(fs, root, resolved, length, out);
}
