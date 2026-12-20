#ifndef MD_SOCKET_ENDPOINT_H
#define MD_SOCKET_ENDPOINT_H
#include "hex_id.h"

/* Generated abstract names without the leading zero. Only the live store
 * can tell whether a matching spelling actually belongs to the guest. */
#define MD_INODE_ENDPOINT_PREFIX "md-guest-inode-"
#define MD_IPC_PEER_PREFIX "md-guest-peer-"
enum {
    MD_INODE_ENDPOINT_LENGTH=sizeof(MD_INODE_ENDPOINT_PREFIX)-1+32,
    MD_IPC_PEER_LENGTH=sizeof(MD_IPC_PEER_PREFIX)-1+32
};
static inline const char *md_endpoint_id(const char *name,const char *prefix) {
    if (!name) return 0;
    while (*prefix) if (*name++!=*prefix++) return 0;
    return md_hex_id(name) ? name : 0;
}
static inline const char *md_inode_endpoint_channel(const char *name) {
    return md_endpoint_id(name,MD_INODE_ENDPOINT_PREFIX);
}
static inline int md_ipc_peer_endpoint(const char *name) {
    return md_endpoint_id(name,MD_IPC_PEER_PREFIX)!=0;
}
#endif
