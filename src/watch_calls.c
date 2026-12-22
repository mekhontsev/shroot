#define _GNU_SOURCE
#include "watch_calls.h"
#include "fs_rpc.h"
#include "raw.h"
#include "interception.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <limits.h>

static long request(const struct md_fs *fs, unsigned operation, int first, int second, unsigned flags,
        struct md_fs_response *out) {
    struct md_fs_request q = {.operation = operation, .directory = {first, second}, .flags = flags};
    long r = md_fs_call(fs->endpoint, 5000, &q, out);
    if (!r && out->result.host_fd) return MD_CALL_NATIVE;
    return r ? r : out->result.error;
}
static long watch_only(const struct md_fs *fs,int fd,struct md_fs_response *out,long result) {
    long error=request(fs,MD_FS_WATCH_CONTAINS,fd,-1,0,out);
    return error ? error : out->result.position ? result : MD_CALL_NATIVE;
}
static long empty_read(int fd) {
    long flags=RAW2(fcntl,fd,F_GETFL);
    if (flags<0) return flags;
    return flags&O_NONBLOCK ? -EAGAIN : MD_WATCH_WAIT;
}
static int local_copy(void *output, const void *data, size_t size) {
    return (int)md_write_memory(output, data, size);
}
long md_watch_read_local(const struct md_fs *fs, long nr, const unsigned long *a) {
    if (md_watch_ioctl_native(nr,a[1])) return MD_CALL_NATIVE;
    int fd = (int)a[nr == SYS_sendfile ? 1 : 0];
    if (fd < 0 || !*fs->endpoint) return MD_CALL_NATIVE;
    /* A denied fstat cannot decide a read. Only reject known non-sockets
     * locally; the worker identifies the reader as part of reservation. */
    struct stat st;
    if (!RAW2(fstat,fd,&st) && !S_ISSOCK(st.st_mode)) return MD_CALL_NATIVE;
    struct md_fs_response out;
    long r;
    if (nr == SYS_ioctl) {
        r=request(fs,MD_FS_WATCH_BYTES,fd,-1,0,&out);
        if (r) return r;
        int bytes = (int)out.result.position;
        return md_write_memory((void *)a[2], &bytes, sizeof(bytes));
    }
    if (nr!=SYS_read && nr!=SYS_readv) return watch_only(fs,fd,&out,-EINVAL);
    /* Invalid and empty vectors precede queue readiness, but cannot decide
     * a native socket read that collided with the watch selector. */
    int count = nr == SYS_readv ? md_iov_syscall_count(a[2]) : 1;
    if (count <= 0) return watch_only(fs,fd,&out,count);
    struct iovec vectors[count];
    if (nr == SYS_read) vectors[0] = (struct iovec){(void *)a[1], a[2]};
    else {
        r = md_read_memory(vectors, (void *)a[1], count * sizeof(*vectors));
        if (!r) r = md_iov_size(vectors, count);
        if (r <= 0) return watch_only(fs,fd,&out,r);
    }
    size_t copied = 0;
    for (int i = 0; i < count; ++i) {
        if (nr == SYS_readv && !vectors[i].iov_len) continue;
        struct md_fs_request q = {.operation = MD_FS_WATCH_READ, .directory = {fd, -1},
            .capacity = vectors[i].iov_len > PATH_MAX ? PATH_MAX : (unsigned)vectors[i].iov_len};
        r = md_fs_call_deliver(fs->endpoint, 5000, &q, &out, local_copy, vectors[i].iov_base);
        if (!r && out.result.host_fd) return copied ? (long)copied : MD_CALL_NATIVE;
        if (!r) r = out.result.error;
        if (r) {
            if (copied) return (long)copied;
            return r==-EAGAIN ? empty_read(fd) : r;
        }
        copied += out.result.size;
        if (out.result.size < vectors[i].iov_len) break;
    }
    return (long)copied;
}
long md_watch_call(const struct md_fs *fs, long nr, const unsigned long *a) {
    if (!*fs->endpoint && (nr==SYS_inotify_init1 || nr==SYS_inotify_rm_watch))
        return md_raw(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    struct md_fs_response out;
    long r;
    if (nr == SYS_inotify_init1) {
        r = request(fs, MD_FS_WATCH_CREATE, -1, -1, (unsigned)a[0], &out);
        if (r) return r;
        return md_fs_public_fd(out.result.fd,(unsigned)a[0]);
    }
    if (nr == SYS_inotify_rm_watch)
        return request(fs, MD_FS_WATCH_REMOVE, (int)a[0], -1, (unsigned)a[1], &out);
    return -ENOSYS;
}
