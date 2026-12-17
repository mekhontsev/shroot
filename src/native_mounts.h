#ifndef MD_NATIVE_MOUNTS_H
#define MD_NATIVE_MOUNTS_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct md_native_mounts;
/* Worker-owned /proc and /dev snapshot. Match overmounts against the decoded
 * path, but emit the kernel's escaped text. info omits the two translated IDs.
 * The rows are borrowed until the next read or release. */
struct md_native_mount {
    uint64_t id, parent;
    const char *path, *info, *mounts;
};
int md_native_mounts_read(struct md_native_mounts **,const struct md_native_mount **,size_t *);
/* Type from the last captured table; no IO, host paths or source names. */
const char *md_native_mounts_type(const struct md_native_mounts *, dev_t);
void md_native_mounts_release(struct md_native_mounts *);
#endif
