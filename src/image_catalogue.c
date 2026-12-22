#define _GNU_SOURCE
#include "file_open.h"
#include "linux_abi.h"
#include "image_catalogue.h"
#include "elf_admission.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct md_image_catalogue {
    struct md_catalogue_source source;
    int snapshot;
    struct stat physical, logical;
    char object[33];
};
static int same(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
static int selected(struct md_image_catalogue *c, const struct stat *st) {
    return c && (same(st, &c->physical) || same(st, &c->source.physical));
}
int md_catalogue_original_fd(struct md_image_catalogue *c, struct md_inode_store *s, int fd) {
    if (!c) return fd;
    struct stat st;
    if (fstat(fd, &st)) return fd;
    if (selected(c, &st)) return c->source.pin;
    char object[33];
    if (!md_inode_object_id(s, fd, object) && !strcmp(object, c->object)) return c->source.pin;
    /* Independent opens cannot share offsets. Authenticate sealed copies by
     * content, without retaining one service FD for every application open. */
    if (st.st_size!=c->physical.st_size) return fd;
    return md_elf_snapshot_check(fd,c->snapshot,c->physical.st_size) ? fd : c->source.pin;
}
static int copy_fd(int fd) {
    int copy=fcntl(fd,F_DUPFD_CLOEXEC,3);
    return copy<0 ? -errno : copy;
}
static int open_snapshot(struct md_image_catalogue *c,int flags,struct md_catalogue_delivery *delivery) {
    delivery->source=&c->source;
    /* Executable preparation only uses positioned IO. Keep the exact sealed
     * image, including when a bind or a descriptor selected the executable. */
    if (delivery->plan==MD_CATALOGUE_IMAGE && !(flags&O_PATH)) return copy_fd(c->snapshot);
    /* A fresh description of the same sealed inode has its own offset and
     * access mode. A dup would share both with the catalogue. */
    int opened=md_open_pinned(c->snapshot,flags);
    if ((flags&O_PATH) || (opened!=-EPERM && opened!=-EACCES && opened!=-ENOENT)) return opened;
    if (delivery->controls) {
        delivery->controlled=1;
        return copy_fd(c->snapshot);
    }
    /* Standalone service users need an independent readable descriptor and
     * have no guest OFD owner. */
    return md_elf_snapshot(c->snapshot,NULL);
}
static int open_selected(struct md_image_catalogue *c,struct md_inode_store *s,int flags,
        struct md_catalogue_delivery *delivery) {
    if (flags&O_DIRECTORY) return -ENOTDIR;
    if (!(flags&O_PATH)) {
        if ((flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) return -EEXIST;
        if (flags&(MD_O_ACCMODE|O_TRUNC)) {
            /* A mount may forbid the operation before the immutable image
             * does. Check its current owner, including after a bind remount. */
            int readonly=md_inode_store_readonly(s);
            return readonly<0 ? readonly : readonly ? -EROFS : -EACCES;
        }
    }
    if (delivery->plan==MD_CATALOGUE_CALLER) return MD_OPEN_PLAN_DECLINED;
    int error=md_inode_snapshot_access(s,c->source.pin,flags);
    return error ? error : open_snapshot(c,flags,delivery);
}
int md_image_catalogue_open(struct md_inode_store *s, const char *path, struct md_image_catalogue **out) {
    *out = NULL;
    if (!path) return 0;
    if (*path != '/') return -EINVAL;
    struct md_image_catalogue *c = calloc(1, sizeof(*c));
    if (!c) return -ENOMEM;
    c->source.pin = c->snapshot = -1;
    md_page_size = (size_t)sysconf(_SC_PAGESIZE);
    int fd = md_inode_open_resolved(s, MD_INODE_ROOT, path, O_RDONLY | O_CLOEXEC, 0, 0);
    int error = fd < 0 ? fd : md_inode_object_id(s, fd, c->object);
    if (!error) error = md_inode_fstat(s, fd, &c->logical);
    if (error) { if (fd >= 0) close(fd); md_image_catalogue_close(c); return error; }
    c->snapshot=md_elf_snapshot(fd,&c->source.physical);
    if (c->snapshot<0) error=c->snapshot;
    if (!error) {
        /* From here on the source provides only inode identity. Keep a path
         * pin suitable for origin transfer, never a readable data handle. */
        c->source.pin=md_open_pinned(fd,O_PATH);
        if (c->source.pin<0) error=c->source.pin;
    }
    close(fd);
    if (!error && fstat(c->snapshot, &c->physical)) error = -errno;
    if (error) { md_image_catalogue_close(c); return error; }
    c->logical.st_mode = S_IFREG | 04755;
    c->logical.st_uid = c->logical.st_gid = 0;
    *out = c;
    return 0;
}
void md_image_catalogue_close(struct md_image_catalogue *c) {
    if (!c) return;
    if (c->snapshot >= 0) close(c->snapshot);
    if (c->source.pin>=0) close(c->source.pin);
    free(c);
}
int md_catalogue_open(struct md_image_catalogue *c, struct md_inode_store *s, int dir,
        const char *path, int flags, mode_t mode, uint64_t resolve,struct md_catalogue_delivery *delivery) {
    struct md_open_completion *completion=delivery->completion;
    *completion = (struct md_open_completion){0};
    if (c) {
        struct md_open_completion opened;
        int fd = md_inode_prepare_open(s, dir, path,
            O_PATH | O_CLOEXEC | (flags & (O_NOFOLLOW | O_DIRECTORY)), 0, resolve,&opened);
        if (fd >= 0) {
            char object[33];
            int error = md_inode_object_id(s, fd, object);
            close(fd);
            if (error) return error;
            if (!strcmp(object, c->object)) {
                int result=open_selected(c,s,flags,delivery);
                if (result>=0) *completion=opened;
                return result;
            }
        } else if (fd != -ENOENT) return fd;
    }
    enum md_inode_open_plan plan=delivery->plan==MD_CATALOGUE_SLOT ? MD_INODE_SLOT
        : delivery->plan==MD_CATALOGUE_LOCAL || delivery->plan==MD_CATALOGUE_CALLER ? MD_INODE_PIN : MD_INODE_DATA;
    int result=md_inode_plan_open(s,dir,path,flags,mode,resolve,completion,plan,delivery->birth);
    if (result==MD_OPEN_PLAN_DECLINED && delivery->plan==MD_CATALOGUE_LOCAL)
        result=md_inode_prepare_open(s,dir,path,flags,mode,resolve,completion);
    return result;
}
int md_catalogue_open_object(struct md_image_catalogue *c, struct md_inode_store *s, const char *id, int flags,
        struct md_catalogue_delivery *delivery) {
    if (c && !strcmp(id, c->object)) return open_selected(c,s,flags,delivery);
    return md_inode_open_object(s, id, flags);
}
int md_catalogue_open_image(struct md_image_catalogue *c, struct md_inode_store *s, int dir,
        const char *path, int flags, struct md_image_identity *image,struct md_catalogue_delivery *delivery) {
    int fd = md_inode_open_image(s, dir, path, flags, image);
    if (fd >= 0 && c && !strcmp(image->object, c->object)) {
        close(fd);
        fd=open_snapshot(c,O_RDONLY|O_CLOEXEC,delivery);
    }
    return fd;
}
int md_catalogue_object_id(struct md_image_catalogue *c, struct md_inode_store *s, int fd, char out[33]) {
    return md_inode_object_id(s, md_catalogue_original_fd(c, s, fd), out);
}
int md_catalogue_reopen(struct md_image_catalogue *c, struct md_inode_store *s, int fd, int flags, int mutable,
        struct md_catalogue_delivery *delivery) {
    struct md_open_completion *completion=delivery->completion;
    *completion = (struct md_open_completion){0};
    int original = md_catalogue_original_fd(c, s, fd);
    if (c && original == c->source.pin) return mutable ? -EROFS : open_selected(c,s,flags,delivery);
    return md_inode_plan_reopen(s,original,flags,mutable,completion,delivery->plan==MD_CATALOGUE_CALLER);
}
int md_catalogue_path(struct md_image_catalogue *c, struct md_inode_store *s, int fd, char *out, size_t size) {
    return md_inode_path(s, md_catalogue_original_fd(c, s, fd), out, size);
}
int md_catalogue_fstat(struct md_image_catalogue *c, struct md_inode_store *s, int fd, struct stat *st,int native_leaf) {
    int source = md_catalogue_original_fd(c, s, fd);
    int error = md_inode_fstat_origin(s, source, st, native_leaf && source==fd);
    if (!error && c && source == c->source.pin) {
        nlink_t links = st->st_nlink;
        *st = c->logical; st->st_nlink = links;
    }
    return error;
}
int md_catalogue_stat(struct md_image_catalogue *c, struct md_inode_store *s, int dir,
        const char *path, int flags, struct stat *st) {
    int error = md_inode_stat(s, dir, path, flags, st);
    if (!error) md_catalogue_stat_project(c,st);
    return error;
}
void md_catalogue_stat_project(struct md_image_catalogue *c,struct stat *st) {
    if (c && same(&c->logical, st)) {
        nlink_t links = st->st_nlink;
        *st = c->logical; st->st_nlink = links;
    }
}
