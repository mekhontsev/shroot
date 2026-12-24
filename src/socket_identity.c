#define _GNU_SOURCE
#include "socket_identity.h"
#include "ipc_credentials.h"
#include "fs_rpc.h"
#include "raw.h"
#include "pid_calls.h"
#include "owner_ids.h"
#include <errno.h>
#include <sys/socket.h>

long md_socket_visible_peer(const struct md_fs *fs,struct ucred *peer) {
    long pid=md_pid_visible(peer->pid);
    if (pid<0 && peer->pid>=0) return pid;
    peer->pid=(pid_t)pid;
    /* Unconnected sockets have no peer and report both IDs as -1. */
    if (!fs->project_ids || (peer->uid==UINT32_MAX && peer->gid==UINT32_MAX)) return 0;
    return md_owner_ids(MD_OWNER_VISIBLE,&peer->uid,&peer->gid);
}

static long publish_peer(const unsigned long *a,const void *data,unsigned size) {
    unsigned capacity=0;
    long result=md_read_memory(&capacity,(void *)a[4],sizeof(capacity));
    if (result) return result;
    if ((int)capacity<0) return -EINVAL;
    if (size>capacity && (int)a[2]==SO_PEERGROUPS) {
        result=md_write_memory((void *)a[4],&size,sizeof(size));
        return result ? result : -ERANGE;
    }
    if (size>capacity) size=capacity;
    result=md_write_memory((void *)a[3],data,size);
    return result ? result : md_write_memory((void *)a[4],&size,sizeof(size));
}

static long native_peer(const struct md_fs *fs,const unsigned long *a) {
    if ((int)a[2]==SO_PEERGROUPS) {
        if (!fs->project_ids) return md_raw(SYS_getsockopt,a[0],a[1],a[2],a[3],a[4],0);
        /* Query the kernel once. The existing adapter lease holds even the
         * maximum list and the observer translates it in one turn. */
        long address=md_adapter_buffer_take();
        if (address<0) return address;
        unsigned size=MD_IDENTITY_GROUPS_MAX*sizeof(uint32_t);
        long result=RAW5(getsockopt,a[0],SOL_SOCKET,SO_PEERGROUPS,address,&size);
        if (!result && size) result=md_guest_buffer_control(MD_BUFFER_OWNER_GROUPS,size/sizeof(uint32_t),0);
        if (!result) result=publish_peer(a,(void *)address,size);
        return md_adapter_buffer_finish(0,result);
    }
    struct ucred peer; unsigned size=sizeof(peer);
    long result=RAW5(getsockopt,a[0],SOL_SOCKET,SO_PEERCRED,&peer,&size);
    if (!result) result=md_socket_visible_peer(fs,&peer);
    return result ? result : publish_peer(a,&peer,size);
}

long md_socket_identity_call(const struct md_fs *fs, unsigned operation, int fd, int second,
        long result, const struct sockaddr_un *name, unsigned length) {
    if (!fs->endpoint[0]) return 0;
    char encoded[2 * sizeof(name->sun_path) + 1] = {0};
    if (name) {
        if (length < offsetof(struct sockaddr_un, sun_path) || length > sizeof(*name)) return -EINVAL;
        unsigned bytes = length - offsetof(struct sockaddr_un, sun_path);
        for (unsigned i = 0; i < bytes; ++i) {
            unsigned c = (unsigned char)name->sun_path[i];
            encoded[2*i] = "0123456789abcdef"[c >> 4]; encoded[2*i+1] = "0123456789abcdef"[c & 15];
        }
    }
    struct md_fs_request q = {.operation=MD_FS_IPC, .flags=operation, .directory={fd,second},
        .path={encoded,NULL}, .offset=result};
    struct md_fs_response out;
    long r = md_fs_call(fs->endpoint, 5000, &q, &out);
    if (!r) r = out.result.error;
    if (r == -ENOTSUP) return 0;
    if (r < 0) return r;
    return out.result.position;
}
static int peer_deliver(void *context, const void *data, size_t size) {
    const unsigned long *a=context;
    struct md_ipc_identity id;
    if (size<sizeof(id)) return -EPROTO;
    memcpy(&id,data,sizeof(id));
    if ((int)a[2]==SO_PEERCRED) {
        struct ucred cred = {.pid=id.pid, .uid=id.uid, .gid=id.gid};
        return (int)publish_peer(a,&cred,sizeof(cred));
    }
    unsigned n=id.group_count*sizeof(uint32_t);
    if (id.group_count>MD_IDENTITY_GROUPS_MAX || size!=sizeof(id)+n) return -EPROTO;
    return (int)publish_peer(a,(const char *)data+sizeof(id),n);
}
long md_socket_identity_option(const struct md_fs *fs, const unsigned long *a) {
    if ((!fs->endpoint[0] && !fs->project_ids) || (int)a[1]!=SOL_SOCKET
            || ((int)a[2]!=SO_PEERCRED && (int)a[2]!=SO_PEERGROUPS))
        return md_raw(SYS_getsockopt, a[0], a[1], a[2], a[3], a[4], 0);
    if (!fs->endpoint[0]) return native_peer(fs,a);
    struct md_fs_request q={.operation=MD_FS_IPC_PEER,.mode=(int)a[2]==SO_PEERGROUPS,
        .directory={(int)a[0],-1}};
    struct md_fs_response out;
    long r=md_fs_call_deliver(fs->endpoint,5000,&q,&out,peer_deliver,(void *)a);
    if (!r) r=out.result.error;
    if (r==-ENODATA || r==-ENOTSUP || r==-EAFNOSUPPORT || r==-EPROTOTYPE)
        return native_peer(fs,a);
    return r;
}
