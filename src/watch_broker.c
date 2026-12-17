#define _GNU_SOURCE
#include "watch_broker.h"
#include "notification_id.h"
#include "fs_worker.h"
#include "watch_calls.h"
#include "inode_watch.h"
#include "interception.h"
#include "task_descriptor.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

enum { POOLED_IOVECS = 8, MAX_PENDING_READS = 1024 };
struct watch_read {
    struct watch_read *next;
    uint64_t id;
    pid_t pid;
    int listener, reader, vector_count, vector, vectored;
    size_t copied;
    struct md_fs_worker *worker;
    struct iovec vectors[];
};
struct md_watch_broker {
    struct md_fs_worker *worker;
    struct watch_read *pending, **tail, *free;
    unsigned active;
    char output[65536];
};
static int valid(struct watch_read *r) {
    return !md_notification_validate(r->listener,r->id);
}
static int reply(int listener, uint64_t id, long result, int flags) {
    struct seccomp_notif_resp response = {.id = id, .flags = flags,
        .val = result < 0 && result >= -4095 ? 0 : result,
        .error = result < 0 && result >= -4095 ? (int)result : 0};
    return !ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &response) || errno == ENOENT ? 0 : -errno;
}
static int deliver(void *context, const void *data, size_t size) {
    struct watch_read *r = context;
    if (!size) return valid(r) ? 0 : -ECANCELED;
    ssize_t n=md_fs_worker_copy_to_task(r->worker,r->pid,r->listener,r->id,
        (uintptr_t)r->vectors[r->vector].iov_base,data,size);
    if (n==-EPERM || n==-EACCES) return -EACCES;
    if (n==-ECANCELED) return -ECANCELED;
    return n == (ssize_t)size ? 0 : -EFAULT;
}
static struct watch_read *acquire(struct md_watch_broker *b, int count) {
    if (b->active >= MAX_PENDING_READS) return NULL;
    struct watch_read *r;
    if (count <= POOLED_IOVECS && b->free) {
        r = b->free; b->free = r->next;
    } else {
        int capacity = count > POOLED_IOVECS ? count : POOLED_IOVECS;
        r = malloc(sizeof(*r) + capacity * sizeof(r->vectors[0]));
        if (!r) return NULL;
    }
    ++b->active;
    r->vector_count = count;
    return r;
}
static void recycle(struct md_watch_broker *b, struct watch_read *r) {
    close(r->reader); r->reader = -1;
    --b->active;
    if (r->vector_count > POOLED_IOVECS) free(r);
    else { r->next = b->free; b->free = r; }
}
/* 1 completed, 0 waiting, negative service error. Kernel inotify uses legacy
 * readv: a record must fit within one iovec, not the sum of their lengths. */
static int run(struct md_watch_broker *b, struct md_inode_store *s, struct watch_read *r) {
    if (!valid(r)) return 1;
    long result = 0;
    while (r->vector < r->vector_count) {
        if (r->vectored && !r->vectors[r->vector].iov_len) { r->vector++; continue; }
        size_t capacity = r->vectors[r->vector].iov_len;
        if (capacity > sizeof(b->output)) capacity = sizeof(b->output);
        result = md_inode_watch_read(s, r->reader, b->output, capacity, deliver, r);
        if (result == -EAGAIN) {
            if (r->copied) break;
            int flags = fcntl(r->reader, F_GETFL);
            if (flags < 0) result = -errno;
            else if (!(flags & O_NONBLOCK)) return 0;
        }
        if (result < 0) break;
        r->copied += (size_t)result;
        if ((size_t)result < r->vectors[r->vector].iov_len) break;
        r->vector++;
    }
    if (r->copied) result = (long)r->copied;
    else if (result == -EACCES) result = MD_WATCH_TASK_AFFINE;
    int error = reply(r->listener, r->id, result, 0);
    return error ? error : 1;
}
struct md_watch_broker *md_watch_broker_create(struct md_fs_worker *worker) {
    struct md_watch_broker *b = calloc(1, sizeof(*b));
    if (b) { b->tail = &b->pending; b->worker=worker; }
    return b;
}
int md_watch_broker_submit(struct md_watch_broker *b, struct md_inode_store *s, int listener,
        const struct seccomp_notif *q, int reader) {
    if (md_watch_ioctl_native(q->data.nr,q->data.args[1])
            || (reader>=0 && !md_inode_watch_contains(s,reader))) {
        if (reader>=0) close(reader);
        int error=reply(listener,q->id,0,SECCOMP_USER_NOTIF_FLAG_CONTINUE);
        /* No IO ran on a rejected CONTINUE. The caller can classify and
         * execute the original operation through its task-affine adapter. */
        return error==-EINVAL ? reply(listener,q->id,MD_WATCH_TASK_AFFINE,0) : error;
    }
    if (reader < 0) return reply(listener, q->id,
        md_task_descriptor_needs_export(reader) ? MD_WATCH_TASK_AFFINE : reader, 0);
    if (q->data.nr != SYS_read && q->data.nr != SYS_readv) {
        long result = -EINVAL;
        if (q->data.nr == SYS_ioctl && (unsigned)q->data.args[1] == FIONREAD) {
            result = md_inode_watch_bytes(s, reader);
            if (result >= 0) {
                int bytes = (int)result;
                ssize_t n=md_fs_worker_copy_to_task(b->worker,q->pid,listener,q->id,
                    q->data.args[2],&bytes,sizeof(bytes));
                result = n == sizeof(bytes) ? 0 : (n==-EPERM || n==-EACCES)
                    ? MD_WATCH_TASK_AFFINE : -EFAULT;
            }
        }
        close(reader);
        return reply(listener, q->id, result, 0);
    }
    int vectored = q->data.nr == SYS_readv;
    if (vectored && q->data.args[2] > MD_WATCH_IOV_MAX) {
        close(reader); return reply(listener, q->id, -EINVAL, 0);
    }
    struct watch_read *r = acquire(b, vectored ? (int)q->data.args[2] : 1);
    if (!r) { close(reader); return reply(listener, q->id, -ENOMEM, 0); }
    r->reader = reader; r->listener = listener; r->id = q->id;
    r->pid = q->pid; r->vectored = vectored;
    r->worker=b->worker;
    r->vector = 0; r->copied = 0;
    int error = 0;
    if (!vectored) {
        r->vectors[0] = (struct iovec){(void *)q->data.args[1], q->data.args[2]};
    } else {
        size_t bytes = (size_t)r->vector_count * sizeof(struct iovec);
        struct iovec local = {r->vectors, bytes}, remote = {(void *)q->data.args[1], bytes};
        if (bytes) {
            ssize_t copied = process_vm_readv(q->pid, &local, 1, &remote, 1, 0);
            if (copied != (ssize_t)bytes)
                error = copied < 0 && (errno == EPERM || errno == EACCES) ? -EACCES : -EFAULT;
        }
        if (!error) {
            ssize_t total = md_watch_iov_size(r->vectors, r->vector_count);
            if (total < 0) error = (int)total;
            else if (!total) r->vector = r->vector_count;
        }
    }
    if (error) { recycle(b, r); return reply(listener, q->id, error == -EACCES ? MD_WATCH_TASK_AFFINE : error, 0); }
    int done = run(b, s, r);
    if (done) { recycle(b, r); return done < 0 ? done : 0; }
    /* EVENT_WAIT: namespace/native readiness or notification cancellation. The
     * caller's signals interrupt the original read; no timeout creates data. */
    r->next = NULL; *b->tail = r; b->tail = &r->next;
    return 0;
}
int md_watch_broker_progress(struct md_watch_broker *b, struct md_inode_store *s) {
    struct watch_read **link = &b->pending;
    while (*link) {
        struct watch_read *r = *link;
        int done = run(b, s, r);
        if (done) {
            *link = r->next;
            if (!*link) b->tail = link;
            recycle(b, r);
            if (done < 0) return done;
        }
        else link = &r->next;
    }
    return 0;
}
void md_watch_broker_destroy(struct md_watch_broker *b) {
    if (!b) return;
    while (b->pending) { struct watch_read *r = b->pending; b->pending = r->next; recycle(b, r); }
    while (b->free) { struct watch_read *r = b->free; b->free = r->next; free(r); }
    free(b);
}
