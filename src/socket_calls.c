#define _GNU_SOURCE
#include "socket_abi.h"
#include "iovec_abi.h"
#include "socket_calls.h"
#include "network_calls.h"
#include "file_calls.h"
#include "host_open.h"
#include "socket_routes.h"
#include "socket_namespace.h"
#include "unix_destination.h"
#include "socket_identity.h"
#include "ipc_credentials.h"
#include "socket_ancillary.h"
#include "descriptor_calls.h"
#include "fd_client.h"
#include "fd_range.h"
#include "proc_paths.h"
#include "raw.h"
#include "fs_rpc.h"
#include "guest_execution.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>

static long domain(int fd) {
    int family = 0;
    unsigned size = sizeof(family);
    long r = RAW5(getsockopt, fd, SOL_SOCKET, SO_DOMAIN, &family, &size);
    return r < 0 ? r : family;
}
long md_socket_invoke(long nr, const unsigned long *a) {
    if ((nr==SYS_accept4 || nr==SYS_accept) && md_fd_ordered_flags) {
        /* Native accept reserves its result before waiting. A restarted
         * syscall enters here again, after retirement of the old attempt. */
        long error=md_fd_control(MD_FD_ATTEMPT_BEGIN,0,0,0);
        if (error) return error;
        long fd=md_guest_native_call(nr,a);
        md_guest_allocation_finish(fd);
        return fd;
    }
    if (md_socket_wait_call(nr,a[2],a[3]))
        return md_guest_native_call(nr,a);
    return md_raw(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}
static int address_length_first;
void md_socket_address_order(int length_first) {
    address_length_first=length_first;
}

/* Linux copies payload before the recvfrom address. Order the two address
 * writes as on the host: both faults and overlapping outputs observe it. */
long md_socket_address_result(void *target,socklen_t capacity,void *length_address,const void *data,socklen_t size) {
    if ((int)capacity<0) return -EINVAL;
    socklen_t bytes=capacity<size ? capacity : size;
    if (address_length_first) {
        long error=md_write_memory(length_address,&size,sizeof(size));
        return error || !bytes ? error : md_write_memory(target,data,bytes);
    }
    long error=bytes ? md_write_memory(target,data,bytes) : 0;
    return error ? error : md_write_memory(length_address,&size,sizeof(size));
}
long md_socket_address_output(void *target,void *length_address,const void *data,socklen_t size) {
    socklen_t capacity;
    long error=md_read_memory(&capacity,length_address,sizeof(capacity));
    return error ? error : md_socket_address_result(target,capacity,length_address,data,size);
}
static long connect_native(int fd,const void *address,unsigned length) {
    const unsigned long args[6]={(unsigned long)fd,(uintptr_t)address,length};
    return md_socket_invoke(SYS_connect,args);
}
struct native_connect { int fd,attempted; long result; };
static void connect_held(void *context,const char *path) {
    struct native_connect *c=context;
    struct sockaddr_un to={.sun_family=AF_UNIX};
    size_t n=md_length(path);
    c->attempted=1;
    if (n>=sizeof(to.sun_path)) { c->result=-ENAMETOOLONG; return; }
    memcpy(to.sun_path,path,n+1);
    c->result=connect_native(c->fd,&to,offsetof(struct sockaddr_un,sun_path)+n+1);
}
static long resource_connect(const struct md_fs *fs,int fd,const struct sockaddr_un *address,unsigned length) {
    if (!fs->endpoint[0]) return -ENOTSUP;
    struct md_fs_request q={.operation=MD_FS_SHM_CHANNEL,.directory={fd,-1},
        .value=address,.value_size=length};
    struct md_fs_response response;
    long r=md_fs_call(fs->endpoint,5000,&q,&response);
    return r ? r : response.result.error;
}
long md_socket_pair(const struct md_fs *fs, const unsigned long *a, int offline,int private_table) {
    if (offline && (int)a[0]!=AF_UNIX) return -EAFNOSUPPORT;
    int identify=(int)a[0]==AF_UNIX && fs->endpoint[0];
    if (!offline && !identify) return md_socket_invoke(SYS_socketpair,a);
    return md_descriptor_pair(SYS_socketpair,a,!identify ? MD_PAIR_ORIGINS :
        !offline && private_table ? MD_PAIR_PEER_ONLY : MD_PAIR_ORIGINS_AND_PEER);
}
long md_socket_offline_error(long nr, const unsigned long *a) {
    /* Offline socketpairs have no address namespace or autobind. Payload and
     * SCM_RIGHTS on their established connection remain native. */
    if (nr==SYS_sendto) return a[4] && (unsigned)a[5] ? -EOPNOTSUPP : 0;
    if (nr==SYS_sendmmsg) return -EOPNOTSUPP;
    if (nr==SYS_sendmsg) {
        struct md_msghdr message;
        long error=md_read_memory(&message,(void *)a[1],sizeof(message));
        if (error) return error;
        return message.msg_name && message.msg_namelen ? -EOPNOTSUPP : 0;
    }
    return 0;
}
static long connect_socket(const struct md_fs *fs, int fd, const struct sockaddr_un *name, unsigned length) {
    long tracked = md_socket_identity_call(fs, MD_IPC_CONNECT_BEGIN, fd, -1, 0, name, length);
    if (tracked < 0) return tracked;
    long result = connect_native(fd,name,length);
    if (tracked) {
        /* Completion is never replayed. An unconfirmed identity publication
         * cannot change successful connect into a retryable connection error. */
        md_socket_identity_call(fs, MD_IPC_CONNECT_END, fd, -1, result, NULL, 0);
    }
    return result;
}
static long addressed_input(const struct md_fs *fs,const char *exe,long nr,const unsigned long *a,
        struct md_msghdr *message,size_t *requested) {
    if (fs->host_files && !fs->managed_paths) return md_socket_invoke(nr,a);
    unsigned address_index = nr == SYS_sendto ? 4 : 1;
    unsigned length_index = address_index + 1;
    const void *pointer = (void *)a[address_index];
    unsigned length = (unsigned)a[length_index];
    if (nr == SYS_sendmsg) {
        if (fs->endpoint[0] && message->msg_controllen && message->msg_control) {
            /* A hint selects the capture shape only. The IO owner verifies
             * the retained description before interpreting any control data. */
            long family=domain((int)a[0]);
            if (family==AF_INET || family==AF_INET6) return md_network_send_message(a,message,requested);
            return md_socket_ancillary_send(message,a,requested);
        }
        pointer = message->msg_name;
        length = message->msg_namelen;
    }
    if (!pointer || length < sizeof(sa_family_t) || length > sizeof(struct sockaddr_storage))
        return md_socket_invoke(nr,a);
    struct sockaddr_un address={0};
    size_t bytes=length<=sizeof(address) ? length : sizeof(address.sun_family);
    long r=md_read_memory(&address,pointer,bytes);
    if (r==-EFAULT && bytes>sizeof(address.sun_family)) {
        /* An unreadable tail in a foreign address still belongs to the kernel,
         * including its descriptor/argument error ordering. */
        if (!md_read_memory(&address.sun_family,pointer,sizeof(address.sun_family))
                && address.sun_family!=AF_UNIX) return md_socket_invoke(nr,a);
    }
    if (r < 0) return r;
    if (address.sun_family != AF_UNIX) return md_socket_invoke(nr,a);
    if (length > sizeof(struct sockaddr_un)) return -EINVAL;
    if (fs->endpoint[0]) {
        if (nr==SYS_sendto) return md_socket_ancillary_named(NULL,a,&address,NULL);
        if (nr==SYS_sendmsg) return message->msg_controllen ? -EFAULT
            : md_socket_ancillary_named(message,a,&address,requested);
    }
    int route=nr==SYS_connect ? md_socket_route_apply(fs->connections,&address,&length) : 0;
    if (route) {
        r = domain((int)a[0]);
        if (r < 0) return r;
        if (r != AF_UNIX) return md_socket_invoke(nr, a);
        return route==MD_SOCKET_RESOURCE_HELLO ? resource_connect(fs,(int)a[0],&address,length) : connect_native(a[0],&address,length);
    }
    /* Abstract addresses are binary names, including every supplied zero byte.
     * Family-only bind is the kernel's autobind request. Neither is a pathname. */
    if (length == offsetof(struct sockaddr_un, sun_path) || !address.sun_path[0])
        return nr == SYS_connect ? connect_socket(fs, (int)a[0], &address, length) : md_socket_invoke(nr,a);
    r = domain((int)a[0]);
    if (r < 0) return r;
    if (r != AF_UNIX) return md_socket_invoke(nr,a);
    char path[sizeof(address.sun_path) + 1];
    size_t size = length - offsetof(struct sockaddr_un, sun_path);
    memcpy(path, address.sun_path, size);
    path[size] = 0;
    if (nr == SYS_bind)
        return fs->endpoint[0] ? md_namespace_socket_bind(fs, (int)a[0], path) : -ENOTSUP;
    if (fs->endpoint[0]) {
        /* Only connect reaches this point for managed sockets. An inherited
         * native directory may still require a proc pin in the caller. */
        int host=md_fs_host_path(fs,path);
        if (!host || md_proc_path(path).kind) {
            struct native_connect native={.fd=(int)a[0]};
            struct md_fs_pin_action action={connect_held,&native};
            r=md_namespace_socket_address(fs,path,&action,&address,&length);
            if (native.attempted) return native.result;
            if (!r) return length ? connect_socket(fs,(int)a[0],&address,length) : -EPROTO;
            if (r!=-EXDEV || (!host && !md_proc_path(path).kind)) return r;
        }
    }
    unsigned long open_args[6]={(unsigned long)AT_FDCWD,(unsigned long)path,O_PATH|O_CLOEXEC};
    long fd=md_file_call(fs,exe,SYS_openat,open_args);
    if (fd<0) return fd;
    /* Pin the checked object until the kernel completes the socket call. */
    length=md_unix_pinned_address(&address,(int)fd);
    unsigned long args[6];
    memcpy(args, a, sizeof(args));
    if (nr == SYS_sendmsg) {
        message->msg_name = &address;
        message->msg_namelen = length;
        args[1] = (unsigned long)message;
    } else {
        args[address_index] = (unsigned long)&address;
        args[length_index] = length;
    }
    r = md_socket_invoke(nr,args);
    RAW1(close, fd);
    return r;
}
static long input_address(const struct md_fs *fs,const char *exe,long nr,const unsigned long *a,
        struct md_msghdr *message,size_t *requested) {
    if (nr!=SYS_sendmsg) return addressed_input(fs,exe,nr,a,message,requested);
    if (fs->host_files && !fs->managed_paths && !fs->project_ids) return md_socket_invoke(nr,a);
    long result=md_read_memory(message,(void *)a[1],sizeof(*message));
    if (result) return result;
    if (!fs->project_ids || !message->msg_controllen) return addressed_input(fs,exe,nr,a,message,requested);
    struct md_socket_control control;
    result=md_socket_control_open(&control,message);
    if (result) return result;
    unsigned long args[6]={a[0],(uintptr_t)message,a[2]};
    result=addressed_input(fs,exe,nr,args,message,requested);
    md_socket_control_close(&control);
    return result;
}
static int message_remaining(const struct md_msghdr *message, unsigned sent) {
    // import_iovec limits the kernel's iterator even for a larger user vector.
    if (md_page_size && sent == ((unsigned)INT_MAX & ~(md_page_size - 1))) return 0;
    // The successful send already validated the iovecs. A concurrent change
    // must not turn a completed message into an error or trigger a replay.
    if (message->msg_iovlen > MD_UIO_MAXIOV) return 1;
    size_t remaining = sent;
    for (size_t i = 0; i < message->msg_iovlen;) {
        struct iovec vectors[8];
        size_t n = message->msg_iovlen - i;
        if (n > 8) n = 8;
        uintptr_t address = (uintptr_t)message->msg_iov + i * sizeof(*vectors);
        if (address < (uintptr_t)message->msg_iov
                || md_read_memory(vectors, (void *)address, n * sizeof(*vectors)) < 0) return 1;
        for (size_t j = 0; j < n; ++j) {
            if (vectors[j].iov_len > remaining) return 1;
            remaining -= vectors[j].iov_len;
        }
        i += n;
    }
    return 0;
}
long md_socket_send_batch(const struct md_fs *fs,const char *exe,const unsigned long *a,int routed) {
    unsigned count = (unsigned)a[2];
    if (!count) return md_socket_invoke(SYS_sendmmsg,a);
    if (count > MD_UIO_MAXIOV) count = MD_UIO_MAXIOV;
    for (unsigned i = 0; i < count; ++i) {
        uintptr_t offset = i * sizeof(struct md_mmsghdr), pointer = a[1] + offset;
        long r = -EFAULT;
        if (pointer >= a[1] && pointer <= UINTPTR_MAX - sizeof(struct md_mmsghdr)) {
            unsigned long args[6] = {a[0], pointer, a[3]};
            struct md_msghdr message;
            size_t requested=SIZE_MAX;
            r=routed ? md_network_send_message(args,NULL,&requested)
                : input_address(fs,exe,SYS_sendmsg,args,&message,&requested);
            if (r >= 0) {
                unsigned length = (unsigned)r;
                r = md_write_memory((void *)(pointer + offsetof(struct md_mmsghdr, msg_len)),
                    &length, sizeof(length));
                /* A staged payload already has an exact size. Only a native
                 * iterator needs the original vectors to check a short send. */
                if (!r && i+1<count && (requested!=SIZE_MAX ? length<requested : message_remaining(&message,length)))
                    return i+1;
            }
        }
        // Match the kernel's partial-success contract, including a failed length
        // write after sending the current message. Never replay that message.
        if (r < 0) return i ? (long)i : r;
    }
    return count;
}
static long output_address(const struct md_fs *fs,long nr,const unsigned long *a) {
    unsigned index=nr==SYS_recvfrom ? 4 : 1;
    if (!fs->endpoint[0]) return md_socket_invoke(nr,a);
    int accepting=nr==SYS_accept4;
    /* A null address suppresses peer output for accept/recvfrom. Name
     * queries still return the projected size at zero buffer capacity. */
    int project=a[index+1] && (a[index] || (!accepting && nr!=SYS_recvfrom));
    if (project) {
        /* SO_DOMAIN selects a fast path; only the requested call owns its
         * error ordering. An unknown family can still use address projection. */
        long family=domain((int)a[0]);
        project=family<0 || family==AF_UNIX;
    }
    struct sockaddr_storage address;
    unsigned length=sizeof(address);
    unsigned long args[6];
    if (project) {
        memcpy(args,a,sizeof(args));
        args[index]=(unsigned long)&address;
        args[index+1]=(unsigned long)&length;
    }
    long result=md_socket_invoke(nr,project ? args : a);
    if (result<0) return result;
    long error=0;
    int register_peer=accepting;
    if (project) {
        /* Registered clients have a transport name even when their guest
         * address is unnamed. Inspect the kernel result before projection. */
        register_peer=accepting && length>offsetof(struct sockaddr_un,sun_path) && address.ss_family==AF_UNIX;
        error=md_namespace_socket_restore(fs,&address,&length,NULL);
        if (!error) error=md_socket_address_output((void *)a[index],(void *)a[index+1],&address,length);
    }
    if (!error && register_peer)
        error=md_socket_identity_call(fs,MD_IPC_ACCEPT,(int)result,-1,0,NULL,0);
    if (error<0 && accepting) RAW1(close,result);
    return error<0 ? error : result;
}
static long address_call(const struct md_fs *fs, const char *exe, long nr, const unsigned long *a) {
    unsigned long accepted[6];
    if (nr==SYS_accept) {
        /* Android permits accept4, but may reject the equivalent legacy call.
         * Admission has already evaluated the application's original syscall. */
        accepted[0]=a[0]; accepted[1]=a[1]; accepted[2]=a[2];
        accepted[3]=accepted[4]=accepted[5]=0;
        a=accepted; nr=SYS_accept4;
    }
    if (md_socket_payload_native(nr,a[4])) return md_socket_invoke(nr,a);
    if (nr == SYS_getsockopt) return md_socket_identity_option(fs, a);
    if (nr == SYS_listen) {
        if (!fs->endpoint[0] || domain((int)a[0])!=AF_UNIX) return md_socket_invoke(nr,a);
        long tracked = md_socket_identity_call(fs, MD_IPC_LISTEN_BEGIN, (int)a[0], -1, 0, NULL, 0);
        if (tracked < 0) return tracked;
        long r = md_socket_invoke(nr, a);
        if (!tracked) return r;
        long published = md_socket_identity_call(fs, MD_IPC_LISTEN_END, (int)a[0], -1, r, NULL, 0);
        return r < 0 ? r : published;
    }
    if (nr == SYS_getsockname || nr == SYS_getpeername || nr == SYS_accept4
            || nr == SYS_recvfrom) return output_address(fs,nr,a);
    if (nr == SYS_sendmmsg) {
        return fs->endpoint[0] || fs->project_ids ? md_socket_send_batch(fs,exe,a,0) : md_socket_invoke(nr,a);
    }
    struct md_msghdr message;
    return input_address(fs,exe,nr,a,&message,NULL);
}
long md_socket_call(const struct md_fs *fs, const char *exe, long nr, const unsigned long *a,unsigned long prepared) {
    if (nr==SYS_recvmsg)
        return fs->endpoint[0] || fs->project_ids ? md_socket_ancillary_receive(fs,a,prepared) : md_socket_invoke(nr,a);
    long r=address_call(fs,exe,nr,a);
    if (!r && nr==SYS_bind && fs->endpoint[0] && domain((int)a[0])==AF_UNIX) {
        long error=md_socket_identity_call(fs,MD_IPC_BIND,(int)a[0],-1,0,NULL,0);
        if (error<0) r=error;
    }
    return r;
}
