#ifndef MD_FD_IDENTITY_H
#define MD_FD_IDENTITY_H
#include <stdint.h>
#include <sys/stat.h>

/* A live pin protects this physical identity from inode reuse. Mount policy
 * and logical ownership remain properties of the selected view. */
struct md_fd_identity { uint64_t device, inode; };
static inline struct md_fd_identity md_fd_identity(const struct stat *st) {
    return (struct md_fd_identity){st->st_dev,st->st_ino};
}
static inline int md_fd_identity_same(struct md_fd_identity a,struct md_fd_identity b) {
    return a.device==b.device && a.inode==b.inode;
}
#endif
