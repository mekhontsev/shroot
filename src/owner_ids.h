#ifndef MD_OWNER_IDS_H
#define MD_OWNER_IDS_H
#include "adapter_buffer.h"
#include <stdint.h>
#include <sys/syscall.h>

static inline int md_file_owner_call(long nr) {
    return nr==SYS_fstat || nr==SYS_newfstatat || nr==SYS_statx || nr==SYS_fchown || nr==SYS_fchownat;
}

enum md_owner_direction { MD_OWNER_VISIBLE, MD_OWNER_CANONICAL };
static inline unsigned long md_owner_pair(uint32_t uid,uint32_t gid) {
    return ((uint64_t)gid<<32)|uid;
}

/* One supervisor turn samples both maps. A mapped ID is never UINT32_MAX,
 * so the high word cannot overlap a negative syscall error. For chown an
 * unchanged field stays local and needs no mapping. */
static inline long md_owner_ids(enum md_owner_direction direction,uint32_t *uid,uint32_t *gid) {
#ifdef MD_USE_LIBC
    (void)direction; (void)uid; (void)gid; return 0;
#else
    unsigned long result=md_guest_buffer_control(MD_BUFFER_OWNER_IDS,md_owner_pair(*uid,*gid),direction);
    if ((result>>32)==UINT32_MAX) return (long)result;
    if (!direction || *uid!=UINT32_MAX) *uid=(uint32_t)result;
    if (!direction || *gid!=UINT32_MAX) *gid=(uint32_t)(result>>32);
    return 0;
#endif
}
#endif
