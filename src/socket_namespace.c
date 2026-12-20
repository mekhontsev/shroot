#define _GNU_SOURCE
#include "socket_namespace.h"
#include "socket_endpoint.h"
#include "namespace_internal.h"
#include "raw.h"
#include "adapter_buffer.h"
#include "unix_destination.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>

long md_namespace_socket_bind(const struct md_fs *fs, int socket, const char *path) {
    long mode = md_namespace_creation_mode(fs,0777);
    if (mode < 0) return mode;
    struct md_fs_request q = {.operation = MD_FS_SOCKET_BIND, .directory = {AT_FDCWD, socket},
        .path = {path, path}, .mode = 0777, .attributes.creation_mask = 0777U ^ (unsigned)mode};
    return md_namespace_paths_request(fs, &q);
}
long md_namespace_socket_address(const struct md_fs *fs,const char *path,const struct md_fs_pin_action *native,
        struct sockaddr_un *address,unsigned *length) {
    struct md_fs_request q = {.operation = MD_FS_SOCKET_ADDRESS,.flags=MD_FS_SOCKET_PIN,
        .directory = {AT_FDCWD, -1}, .path = {path, NULL},.on_pin=native};
    struct md_fs_response out;
    long r = md_namespace_paths_resolve(fs, &q, &out);
    if (r < 0) return r;
    if (out.result.size) return md_unix_endpoint(address,length,out.data,out.result.size);
    *length=0; /* The worker retained the native destination for on_pin. */
    return 0;
}
long md_namespace_socket_restore(const struct md_fs *fs, struct sockaddr_storage *address,
        unsigned *length, void **lease) {
    const size_t header=offsetof(struct sockaddr_un,sun_path);
    if (*length>sizeof(*address)) return -EPROTO;
    if (!fs->endpoint[0] || *length<=header+1 || address->ss_family!=AF_UNIX) return 0;
    size_t size=*length-header-1;
    if (size!=MD_INODE_ENDPOINT_LENGTH && size!=MD_IPC_PEER_LENGTH) return 0;
    char *path=(char *)address+header;
    if (*path) return 0;
    char endpoint[sizeof(((struct sockaddr_un *)0)->sun_path)];
    memcpy(endpoint,path+1,size);
    endpoint[size]=0;
    /* Abstract bytes, including any trailing zero, are significant. Never
     * re-read the input FD: a concurrent dup may have replaced it already. */
    int peer=size==MD_IPC_PEER_LENGTH && md_ipc_peer_endpoint(endpoint);
    if (!peer && !(size==MD_INODE_ENDPOINT_LENGTH && md_inode_endpoint_channel(endpoint))) return 0;
    /* Only a store lookup needs a buffer of its own. A native address
     * leaves the receive lease available to the following batch entry. */
    if (lease && *lease) {
        long r=md_adapter_buffer_release();
        *lease=NULL;
        if (r) return r;
    }
    struct md_fs_request q = {.operation = MD_FS_SOCKET_NAME, .directory = {-1, -1}, .path = {endpoint, NULL}};
    struct md_fs_response out;
    long r = md_fs_call(fs->endpoint, 5000, &q, &out);
    if (!r) r = out.result.error;
    if (r == -ENOENT) return 0; // An unrelated abstract name is not part of this store.
    if (r < 0) return r;
    if (peer) {
        if (out.result.size!=1 || out.data[0]) return -EPROTO;
        *length=(unsigned)header;
        return 0;
    }
    /* Linux appends a terminator even to a full-width pathname. */
    if (out.result.size<2 || out.result.size>sizeof(endpoint)+1) return -EPROTO;
    memcpy(path,out.data,out.result.size);
    *length = (unsigned)header + out.result.size;
    return 0;
}
