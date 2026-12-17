#define _GNU_SOURCE
#include "socket_namespace.h"
#include "inode_endpoint.h"
#include "namespace_internal.h"
#include "raw.h"
#include "socket_identity.h"
#include "ipc_credentials.h"
#include "adapter_buffer.h"
#include "socket_calls.h"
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
long md_namespace_socket_restore(const struct md_fs *fs, int socket, struct sockaddr_un *address,
        unsigned *length, void **lease) {
    size_t header=offsetof(struct sockaddr_un,sun_path);
    if (!fs->endpoint[0] || *length<=header+1 || *length>sizeof(*address)
            || address->sun_family!=AF_UNIX || address->sun_path[0]) return 0;
    const char *name=address->sun_path+1;
    size_t size=*length-header-1;
    int peer=size>=sizeof(MD_IPC_PEER_PREFIX)-1 && md_prefix(name,MD_IPC_PEER_PREFIX);
    char endpoint[MD_INODE_ENDPOINT_LENGTH+1];
    if (!peer) {
        if (size!=MD_INODE_ENDPOINT_LENGTH) return 0;
        memcpy(endpoint,name,size);
        endpoint[size]=0;
        if (!md_inode_endpoint_channel(endpoint)) return 0;
    }
    /* Only a store lookup needs a buffer of its own. A native address
     * leaves the receive lease available to the following batch entry. */
    if (lease && *lease) {
        long r=md_adapter_buffer_release();
        *lease=NULL;
        if (r) return r;
    }
    if (peer) {
        long hidden=md_socket_identity_call(fs,MD_IPC_NAME,socket,-1,0,address,*length);
        if (hidden<0) return hidden;
        if (hidden) *length=(unsigned)header;
        return 0;
    }
    struct md_fs_request q = {.operation = MD_FS_SOCKET_NAME, .directory = {-1, -1}, .path = {endpoint, NULL}};
    struct md_fs_response out;
    long r = md_fs_call(fs->endpoint, 5000, &q, &out);
    if (!r) r = out.result.error;
    if (r == -ENOENT) return 0; // An unrelated abstract name is not part of this store.
    if (r < 0) return r;
    if (!out.result.size || out.result.size > sizeof(address->sun_path) + 1) return -EPROTO;
    memcpy(address->sun_path, out.data, out.result.size);
    *length = (unsigned)header + out.result.size;
    return 0;
}
long md_namespace_socket_output(const struct md_fs *fs, long nr, const unsigned long *a) {
    unsigned index = nr == SYS_recvfrom ? 4 : 1;
    void *target = (void *)a[index];
    if (!target) return md_socket_invoke(nr,a);
    // Linux may append a NUL to a pathname occupying all 108 sun_path bytes.
    union { struct sockaddr_un address; unsigned char bytes[sizeof(struct sockaddr_un) + 1]; } buffer = {0};
    struct sockaddr_un *address = &buffer.address;
    unsigned length = sizeof(buffer.bytes);
    unsigned long args[6];
    memcpy(args, a, sizeof(args));
    args[index] = (unsigned long)address;
    args[index + 1] = (unsigned long)&length;
    long result = md_socket_invoke(nr,args);
    if (result < 0) return result;
    long r = length > sizeof(buffer.bytes) ? -EPROTO : 0;
    if (!r) {
        int fd=(nr == SYS_accept || nr == SYS_accept4) ? (int)result : (int)a[0];
        r = md_namespace_socket_restore(fs, fd, address, &length,NULL);
    }
    if (!r) r = md_socket_address_output(target,(void *)a[index+1],address,length);
    if (r < 0 && (nr == SYS_accept || nr == SYS_accept4)) RAW1(close, result);
    return r < 0 ? r : result;
}
