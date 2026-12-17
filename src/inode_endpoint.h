#ifndef MD_INODE_ENDPOINT_H
#define MD_INODE_ENDPOINT_H
#include "hex_id.h"

/* Kernel abstract name without the leading zero. The visible pathname is
 * separate: it survives mount changes and unlink of the original dentry. */
#define MD_INODE_ENDPOINT_PREFIX "md-guest-inode-"
enum { MD_INODE_ENDPOINT_LENGTH=sizeof(MD_INODE_ENDPOINT_PREFIX)-1+32 };
static inline const char *md_inode_endpoint_channel(const char *name) {
    if (!name) return 0;
    for (unsigned i=0;i<sizeof(MD_INODE_ENDPOINT_PREFIX)-1;++i)
        if (*name++!=MD_INODE_ENDPOINT_PREFIX[i]) return 0;
    return md_hex_id(name) ? name : 0;
}
#endif
