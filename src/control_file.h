#ifndef MD_CONTROL_FILE_H
#define MD_CONTROL_FILE_H
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include "resource_order.h"
#include "operation_result.h"
struct md_identity;
struct md_task_resources;
struct md_namespace_reference;
struct md_fs_anchor;
struct md_resource_wakeup;
struct md_control_pending;
struct md_fs_context;
struct md_fs_continuation;
struct md_network_namespace;
struct md_received_fds;
struct md_signal_pending;
/* Borrowed admission context. Per-open providers retain only the resources
 * they need; dup/fork keep the resulting OFD, not the current caller's state. */
struct md_control_opener {
    const struct md_identity *identity;
    struct md_network_namespace *network;
};
struct md_control_fs_operation {
    long (*run)(void *,struct md_fs_context *,struct md_fs_continuation **);
    void (*destroy)(void *);
    void *context;
};
struct md_control_actor {
    int pid;
    const struct md_identity *identity;
    const struct md_task_resources *resources;
    /* Borrowed coordinator-owned queue, for task-affine readiness only. */
    const struct md_signal_pending *signals;
    /* Borrowed event-loop owner; providers retain it only for future wakeups. */
    struct md_resource_wakeup *wakeup;
    /* Current OFD status flags, captured when its ordered operation starts. */
    unsigned status_flags;
    /* Per-call nonblocking read, independent of the shared OFD flags. */
    int read_nowait;
    /* Exact input OFD, captured under the caller's table turn. Providers may
     * retain custody for asynchronous work; the numeric slot is not authority. */
    struct md_received_fds *descriptor;
    int descriptor_number;
    /* Optional filesystem admission. Submission captures the actor once and
     * transfers operation ownership only on MD_OPERATION_PENDING. */
    void *filesystem;
    long (*submit)(void *,const struct md_control_actor *,struct md_control_fs_operation,
        struct md_control_pending **);
};
/* The provider deciding whether to subscribe and the owner deciding whether
 * to park must use the same snapshot, even across a concurrent F_SETFL. */
static inline struct md_resource_wakeup *md_control_read_waiter(const struct md_control_actor *actor) {
    return actor && !actor->read_nowait && !(actor->status_flags&O_NONBLOCK) ? actor->wakeup : NULL;
}
struct md_control_file {
    const struct md_control_file_ops *ops;
    void *context;
};
/* Typed ioctl marshalling. Providers never dereference guest addresses. Some
 * Linux requests (notably EVIOCSFF) return data despite an _IOW encoding. */
enum { MD_CONTROL_IN=1, MD_CONTROL_OUT=2, MD_CONTROL_STRING=4, MD_CONTROL_INDIRECT=8,
    MD_CONTROL_ACK=16, MD_CONTROL_FD=32, MD_CONTROL_CONST=64,
    /* Synchronous ioctl_open result, transferred to the caller with CLOEXEC. */
    MD_CONTROL_RETURN_FD=128, MD_CONTROL_IOCTL_MAX=16384 };
enum { MD_CONTROL_IO_MAX=65536 };
/* Bounded pointed-to byte arrays, following the fixed argument in transport.
 * Offsets address native-width pointer/size_t fields in that argument. The
 * adapter captures addresses before dispatch; providers only see byte arrays. */
enum { MD_CONTROL_IOCTL_FIELDS=4 };
struct md_control_ioctl_field { unsigned pointer, length, capacity, direction; };
struct md_control_ioctl {
    unsigned size, direction;
    /* Immutable scalar response for this retained object and command. The
     * guest can copy it without another owner request; never mutable OFD data. */
    uint64_t value;
    /* Byte offset of a single input int descriptor, when MD_CONTROL_FD is set. */
    unsigned descriptor;
    unsigned fields;
    struct md_control_ioctl_field field[MD_CONTROL_IOCTL_FIELDS];
};
/* Providers return MD_OPERATION_PENDING only with an owned request. resume
 * never blocks: MD_OPERATION_PENDING means
 * an external completion will signal the descriptor wakeup. dispose cancels
 * an unfinished request and releases it exactly once. deadline is monotonic. */
struct md_control_pending {
    long (*resume)(struct md_control_pending *,void *data,size_t);
    void (*dispose)(struct md_control_pending *);
    int64_t deadline;
    /* Directory cookie, or an explicit cursor after an append write. */
    int64_t position;
    int position_valid;
    /* A signal can cancel a wait, restart side-effect-free preparation even
     * without SA_RESTART, or leave an admitted effect to return its receipt.
     * Task teardown still disposes the request in every state. */
    enum { MD_CONTROL_INTERRUPTIBLE, MD_CONTROL_PREPARATION, MD_CONTROL_SETTLING } interruption;
    /* Optional ioctl output publication. After a successful provider result,
     * retain this request through the caller's terminal buffer acknowledgement.
     * copied receives the final result (including EFAULT or ECANCELED), exactly
     * once before dispose. No descriptor-table turn spans this ownership. */
    void (*copied)(struct md_control_pending *,long result);
    /* Optional terminal ownership for effects already admitted by a provider.
     * abandon consumes this request, calling retired exactly once with the
     * final result before disposal. No caller buffer or task is retained. */
    void (*abandon)(struct md_control_pending *);
    void (*retired)(struct md_control_pending *,long);
    struct md_resource_order retirement;
    void *retirement_context;
    int64_t retirement_offset;
    int retirement_advance;
};
enum { MD_CONTROL_READ=1, MD_CONTROL_WRITE, MD_CONTROL_GETDENTS };
enum { MD_CONTROL_SYNC=1, MD_CONTROL_DATASYNC, MD_CONTROL_TRUNCATE };
/* A virtual inode supplies typed semantics, not a second IO/cursor manager.
 * The descriptor host serializes each open description and owns copy/commit. */
struct md_control_file_ops {
    void *(*retain)(void *);
    void (*release)(void *);
    int (*stat)(void *,struct stat *);
    long (*read)(void *,const struct md_control_actor *,void *,size_t,int64_t);
    long (*write)(void *,const struct md_control_actor *,const void *,size_t,int64_t);
    /* Packet-independent IO. Inputs are captured before returning MD_OPERATION_PENDING;
     * only the exact OFD turn spans the wait, never a descriptor-table turn. */
    long (*io)(void *,const struct md_control_actor *,unsigned operation,void *,size_t,int64_t,
        struct md_control_pending **);
    /* Regular byte files may bound transport pages without exposing that
     * bound as EOF. Zero retains single-operation/packet semantics. The host
     * retains one OFD turn until all pages are copied, EOF or an error. */
    size_t (*read_size)(void *);
    /* Optional seek semantics; the descriptor host owns the cursor and OFD
     * turn. ENOSYS delegates to its ordinary byte-offset handling. */
    long (*seek)(void *,const struct md_control_actor *,int64_t,int,struct md_control_pending **);
    /* Scalar descriptor commands share asynchronous lifetime and OFD ordering
     * with IO, but never consume or advance the file cursor. */
    long (*command)(void *,const struct md_control_actor *,unsigned,int64_t,struct md_control_pending **);
    /* One confirmed descriptor close, distinct from final OFD release. The
     * caller no longer owns its FD-table turn; pending work owns its lifetime. */
    long (*flush)(void *,const struct md_control_actor *,struct md_control_pending **);
    unsigned long filesystem;
    int (*access)(void *,const struct md_identity *,unsigned);
    int nonseekable;
    /* Anonymous authority has no pathname-open operation. Dup/SCM_RIGHTS keep
     * its exact OFD; O_PATH reopens only inode metadata, never the authority. */
    int no_reopen;
    /* Optional real backing for a controlled view. IO/cursors remain owned by
     * the descriptor host; the returned CLOEXEC descriptor is transferred. */
    int (*descriptor)(void *,int flags);
    /* A device node can hand off a new, fully native OFD instead of a
     * controlled carrier. Path-only opens never acquire the device. */
    int (*open_native)(void *,int flags);
    int (*seals)(void *);
    int mappable;
    /* Shared mappings retain VM_MAYWRITE restrictions even though preparation
     * may borrow a writable backing descriptor. Private COW is unaffected. */
    int mapping_readonly;
    /* Optional private mapping backing, distinct from the inert carrier.
     * Returns an owned FD, or MD_OPERATION_PENDING with an owned request whose resume
     * returns that FD. Neither the file table nor address space is locked
     * while a userspace provider prepares it. */
    long (*mapping)(void *,const struct md_control_actor *,unsigned protection,unsigned flags,
        struct md_control_pending **);
    /* Typed single-file mounts retain their authority, not the carrier inode.
     * at() returns an owned context at the supplied placement; NULL detaches
     * any previous placement before the mount itself retains the provider. */
    const struct md_namespace_reference *(*namespace_reference)(void *);
    void *(*at)(void *,struct md_fs_anchor *);
    /* Borrowed placement, distinct from the native descriptor carrier. */
    struct md_fs_anchor *(*origin)(void *);
    /* Immutable proc entry name, borrowed while the control is retained.
     * The logical OFD, not its readiness carrier, owns pos and status flags. */
    const char *(*proc_path)(void *);
    /* IO is controlled, but metadata, reopen and bind retain filesystem
     * authority through origin. Never substitute the descriptor carrier. */
    int filesystem_paths;
    /* Kernel-pipe transfers may use the same IO/copy acknowledgement owner. */
    int splice;
    /* Optional independent per-open state; dup/fork retain the same context. */
    void *(*open)(void *,const struct md_control_opener *,int flags);
    int (*ioctl_spec)(void *,unsigned command,struct md_control_ioctl *);
    /* Transfer a native descriptor, or return zero with an owned control
     * view whose carrier and OFD are published together by the host. */
    int (*ioctl_open)(void *,const struct md_control_actor *,unsigned command,
        const void *,size_t,struct md_control_file *);
    long (*ioctl)(void *,const struct md_control_actor *,unsigned command,
        unsigned long value,void *data,size_t size);
    long (*ioctl_async)(void *,const struct md_control_actor *,unsigned command,
        unsigned long value,void *data,size_t size,struct md_control_pending **);
    /* Event sources signal the descriptor owner's wakeup after publication.
     * readable also returns true for terminal errors (disconnect/revoke). */
    int (*readable)(void *);
    void (*read_commit)(void *,size_t copied);
    /* Optional virtual readiness. The wake FD is only a transport hint; it is
     * not the file's application-visible event mask. poll consumes provider
     * state, independently of reads. poll_descriptor returns zero and a
     * borrowed FD, or -1 in the output for a source without notifications.
     * Negative return values are errors, never application event masks. */
    int (*poll_descriptor)(void *,int *descriptor);
    long (*poll)(void *);
    /* Layered readiness needs the original caller FD on exclusive ADD, and
     * on every ADD if there is no shared poll_descriptor. The subscription
     * owns its private wake descriptor until release, never the data OFD.
     * Ordinary subscriptions must support later mask changes without another
     * capture. The caller holds the target identity while evaluating poll. */
    int (*poll_subscribe)(void *,int descriptor,uint32_t events,struct md_control_file *);
    /* A layered provider selects the poll/select source in one snapshot:
     * 1 uses the caller's native descriptor, 0 supplies the logical mask
     * and optional borrowed wake FD (NULL for a probe), negative values
     * fail the wait. Permanent epoll subscriptions still use poll,
     * independent of this temporary choice. */
    int (*poll_wait)(void *,long *mask,int *descriptor);
};
static inline int md_control_poll_needs_subscription(struct md_control_file f,int exclusive) {
    return f.ops && f.ops->poll_subscribe && (exclusive || !f.ops->poll_descriptor);
}
static inline struct md_control_file md_control_file_retain(struct md_control_file f) {
    if (f.ops) f.context=f.ops->retain(f.context);
    return f;
}
static inline void md_control_file_release(struct md_control_file f) {
    if (f.ops) f.ops->release(f.context);
}
#endif
