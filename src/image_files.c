#define _GNU_SOURCE
#include "file_query.h"
#include "image_files.h"
#include "image_io.h"
#include "inode_store.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int md_image_directory_next(struct md_inode_store *s, int fd, struct md_image_directory *dir) {
    for (;;) {
        if (dir->at == dir->size) {
            ssize_t n = md_inode_getdents(s, fd, dir->buffer, sizeof(dir->buffer));
            if (n <= 0) return (int)n;
            dir->at = 0;
            dir->size = (size_t)n;
        }
        struct md_directory_entry entry;
        const char *record = dir->buffer + dir->at;
        size_t length = md_directory_record_read(record, dir->size - dir->at, &entry);
        if (!length) return -EIO;
        dir->at += entry.size;
        dir->name = record + offsetof(struct md_directory_entry, name);
        dir->type = entry.type;
        if (strcmp(dir->name, ".") && strcmp(dir->name, "..")) return (int)length;
    }
}

static int open_candidate(struct md_inode_store *s, const char *path, int list, size_t limit) {
    struct stat st;
    int r = md_inode_stat(s, -1, path, 0, &st);
    if (r) return r;
    if (list ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode) || (uint64_t)st.st_size > limit) return -EFBIG;
    return md_inode_open(s, -1, path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (list ? O_DIRECTORY : 0), 0);
}

int md_image_read_text(struct md_inode_store *s, const char *path, size_t limit, char **text) {
    *text = NULL;
    int fd = open_candidate(s, path, 0, limit);
    if (fd < 0) return fd;
    int r = md_image_read(fd, limit, text);
    close(fd);
    return r;
}

static int directory_contents(struct md_inode_store *s, int fd, unsigned char *out, size_t limit) {
    struct md_image_directory dir = {0};
    size_t size = 0;
    int n;
    while ((n = md_image_directory_next(s, fd, &dir)) > 0) {
        size_t bytes = (size_t)n + 1;
        if (bytes > limit - size) return -EFBIG;
        memcpy(out + size, dir.name, bytes);
        size += bytes;
    }
    return n < 0 ? n : (int)size;
}

static int file_contents(int fd, unsigned char *out, size_t limit) {
    struct stat st;
    if (fstat(fd, &st)) return -errno;
    if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size > limit) return -EFBIG;
    size_t size = 0;
    while (size <= limit) {
        ssize_t n = read(fd, out + size, limit + 1 - size);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -errno;
        if (!n) return (int)size;
        size += (size_t)n;
    }
    return -EFBIG;
}

int md_image_hex(FILE *out, const unsigned char *data, size_t size) {
    static const char hex[] = "0123456789abcdef";
    char block[2048];
    while (size) {
        size_t n = size > sizeof(block) / 2 ? sizeof(block) / 2 : size;
        for (size_t i = 0; i < n; ++i) {
            block[i*2] = hex[data[i] >> 4];
            block[i*2+1] = hex[data[i] & 15];
        }
        if (fwrite(block, 2, n, out) != n) return -EIO;
        data += n;
        size -= n;
    }
    return 0;
}

static int emit_group(struct md_inode_store *s, FILE *output, const struct shroot_file_group *group,
        int list, unsigned char *data, size_t limit) {
    for (size_t i = 0; i < group->count; ++i) {
        int fd = open_candidate(s, group->paths[i], list, limit);
        int n = fd;
        if (fd >= 0) {
            n = list ? directory_contents(s, fd, data, limit) : file_contents(fd, data, limit);
            close(fd);
        }
        if (n < 0) {
            if (n == -ENOENT || n == -ENOTDIR || n == -EACCES || n == -EFBIG || n == -ELOOP) continue;
            return n;
        }
        if (fprintf(output, "%zu:", i) < 0) return -EIO;
        int r = md_image_hex(output, data, (size_t)n);
        if (r) return r;
        return fputc('\n', output) == EOF ? -EIO : 0;
    }
    return fputs("-\n", output) == EOF ? -EIO : 0;
}

int md_image_files(FILE *output, const char *store, const char *kind, const char *bound, int argc, char **argv) {
    struct md_file_query query;
    int r = md_file_query_parse(&query, kind, bound, argc, argv);
    if (r) return r;
    struct md_inode_store *s = NULL;
    r = md_inode_store_open_inspect(store, &s);
    if (r) return r;
    unsigned char *data = malloc(query.limit + 1);
    if (!data) r = -ENOMEM;
    for (size_t i = 0; !r && i < query.count; ++i)
        r = emit_group(s, output, &query.groups[i], query.kind == SHROOT_LIST_DIRECTORIES, data, query.limit);
    free(data);
    md_inode_store_close(s);
    return r;
}
