#ifndef MD_FS_OPERATION_H
#define MD_FS_OPERATION_H
enum { MD_FS_SOCKET_PIN=1 };
#include <stddef.h>
#include <stdint.h>
#include "file_capability.h"
#include "file_metadata.h"
#include "file_open.h"
#include "fs_anchor.h"
#include "hex_id.h"
#include "ipc_identity.h"
#include "control_file.h"

enum md_fs_operation {
    MD_FS_CREATE = 1, MD_FS_OPEN, MD_FS_MKDIR, MD_FS_SYMLINK, MD_FS_READLINK,
    MD_FS_LINK, MD_FS_UNLINK, MD_FS_RENAME, MD_FS_STAT, MD_FS_FSTAT, MD_FS_PATH,
    MD_FS_GETDENTS, MD_FS_SEEKDIR, MD_FS_SOCKET_BIND, MD_FS_SOCKET_ADDRESS, MD_FS_SOCKET_NAME,
    MD_FS_REALPATH, MD_FS_TEMPORARY, MD_FS_OBJECT_ID, MD_FS_OPEN_OBJECT, MD_FS_OPEN_IMAGE,
    MD_FS_WATCH_CREATE, MD_FS_WATCH_ADD, MD_FS_WATCH_REMOVE, MD_FS_WATCH_BYTES,
    MD_FS_WATCH_CONTAINS, MD_FS_WATCH_READ, MD_FS_REOPEN,
    MD_FS_CHMOD, MD_FS_CHOWN, MD_FS_ACCESS, MD_FS_UTIMENS, MD_FS_IPC,
    MD_FS_GETCAP, MD_FS_SETCAP, MD_FS_REMOVECAP,
    MD_FS_GETACL, MD_FS_SETACL, MD_FS_REMOVEACL,
    MD_FS_XATTR_OBJECT, MD_FS_MOUNT_TABLE, MD_FS_NATIVE_MOUNT, MD_FS_MKNOD,
    MD_FS_CHROOT, MD_FS_UMASK, MD_FS_STATFS, MD_FS_WATCH_PATH,
    MD_FS_TASK_PATH, MD_FS_XATTR, MD_FS_FXATTR, MD_FS_IPC_PEER, MD_FS_MOUNT,
    MD_FS_FSOPEN, MD_FS_FSCONFIG, MD_FS_FSMOUNT, MD_FS_BPF, MD_FS_FDINFO,
    MD_FS_LANDLOCK, MD_FS_OPEN_TREE, MD_FS_IOCTL, MD_FS_SYNC, MD_FS_SHM_CHANNEL,
    MD_FS_FSPICK, MD_FS_LAST = MD_FS_FSPICK
};
/* Both transports carry the complete operation contract. */
static inline int md_fs_operation_valid(unsigned operation) {
    return operation>=MD_FS_CREATE && operation<=MD_FS_LAST;
}
enum { MD_LL_CREATE=1, MD_LL_ADD, MD_LL_RESTRICT };
enum md_fs_mount_operation { MD_FS_MOUNT_BIND=1, MD_FS_MOUNT_REMOUNT,
    MD_FS_MOUNT_PROPAGATION, MD_FS_MOUNT_UMOUNT, MD_FS_MOUNT_TMPFS, MD_FS_MOUNT_RAMFS, MD_FS_MOUNT_OVERLAY, MD_FS_MOUNT_PIVOT,
    MD_FS_MOUNT_MOVE, MD_FS_MOUNT_PROC, MD_FS_MOUNT_DEVPTS, MD_FS_MOUNT_CGROUP, MD_FS_MOUNT_CGROUP2,
    MD_FS_MOUNT_SYSFS, MD_FS_MOUNT_MQUEUE, MD_FS_MOUNT_MOVE_FD, MD_FS_MOUNT_SETATTR, MD_FS_MOUNT_FUSE,
    MD_FS_MOUNT_BINFMT };
enum { MD_FS_VALUE_MAX=65536, MD_FS_OUTPUT_MAX=MD_IPC_IDENTITY_MAX };
enum md_fs_xattr { MD_FS_XATTR_GET=1, MD_FS_XATTR_SET, MD_FS_XATTR_LIST, MD_FS_XATTR_REMOVE };
static inline int md_fs_operation_value_input(unsigned operation) {
    return operation==MD_FS_XATTR || operation==MD_FS_FXATTR || operation==MD_FS_XATTR_OBJECT
        || operation==MD_FS_SETACL || operation==MD_FS_MOUNT || operation==MD_FS_OPEN_TREE || operation==MD_FS_FSCONFIG
        || operation==MD_FS_BPF || operation==MD_FS_LANDLOCK || operation==MD_FS_SHM_CHANNEL;
}
/* The shared value frame also carries output-only ACL and peer snapshots. */
static inline int md_fs_operation_value(unsigned operation) {
    return md_fs_operation_value_input(operation) || operation==MD_FS_GETACL || operation==MD_FS_IPC_PEER;
}
/* The view knows its root independently of any host mount-ID lookup. */
enum { MD_FS_STAT_MOUNT_ID = 1, MD_FS_STAT_CANONICAL = 2, MD_FS_STAT_MOUNT_ROOT = 4,
    MD_FS_STAT_MOUNT = MD_FS_STAT_MOUNT_ID | MD_FS_STAT_MOUNT_ROOT };
enum { MD_FS_FDINFO_ORDERED_FLAGS = 1 };
/* WATCH_BYTES normally samples the entire queue (FIONREAD). A read only
 * needs to know whether a reservation is worth attempting. */
enum { MD_FS_WATCH_PROBE = 1 };
static inline int md_fs_watch_observes(unsigned operation) {
    return operation==MD_FS_WATCH_CONTAINS || operation==MD_FS_WATCH_BYTES;
}
/* A proc magic-link description may name another mount tree. It is display
 * text, not an executable identity or a path known to resolve in the caller. */
enum { MD_FS_PATH_DISPLAY = 1 };
enum { MD_FS_LINK_PROC_FD = 1 };
enum { MD_FS_REOPEN_MUTABLE=1, MD_FS_REOPEN_NATIVE=2, MD_FS_REOPEN_EXECUTE=4 };
enum { MD_FS_OBJECT_EXECUTE=1 };
enum { MD_FS_IMAGE_INTERPRETER=1 };
enum md_fs_task_path { MD_FS_TASK_CHDIR=1, MD_FS_TASK_TRUNCATE, MD_FS_TASK_FCHDIR };
static inline int md_fs_task_directory(unsigned mode) {
    return mode==MD_FS_TASK_CHDIR || mode==MD_FS_TASK_FCHDIR;
}
static inline int md_fs_operation_slot_open(unsigned operation) {
    return operation==MD_FS_OPEN || operation==MD_FS_CREATE || operation==MD_FS_REOPEN;
}
static inline int md_fs_operation_cursor(unsigned operation) {
    return operation==MD_FS_GETDENTS || operation==MD_FS_SEEKDIR;
}
static inline int md_fs_operation_receipt(unsigned operation) {
    return operation==MD_FS_GETDENTS || operation==MD_FS_WATCH_READ;
}
static inline int md_fs_operation_has_origin(unsigned operation) {
    return md_fs_operation_slot_open(operation)
        || operation==MD_FS_OPEN_OBJECT || operation==MD_FS_OPEN_IMAGE
        || operation==MD_FS_MOUNT_TABLE || operation==MD_FS_TASK_PATH || operation==MD_FS_FSMOUNT
        || operation==MD_FS_OPEN_TREE || operation==MD_FS_IOCTL;
}
/* A path anchor is sufficient only for object identity. These inputs consume
 * a real OFD (offset, socket, queue, payload, or native fdinfo identity) and
 * must never use its anchor. */
static inline unsigned md_fs_operation_data_inputs(unsigned operation) {
    switch (operation) {
    case MD_FS_SOCKET_BIND: case MD_FS_WATCH_PATH: case MD_FS_FDINFO:
    case MD_FS_FSCONFIG: return 2;
    case MD_FS_FXATTR: case MD_FS_IPC_PEER: case MD_FS_SYNC: case MD_FS_IOCTL:
    case MD_FS_SHM_CHANNEL: return 1;
    case MD_FS_GETDENTS: case MD_FS_SEEKDIR:
    case MD_FS_WATCH_ADD: case MD_FS_WATCH_REMOVE: case MD_FS_WATCH_BYTES:
    case MD_FS_WATCH_CONTAINS: case MD_FS_WATCH_READ: return 1;
    case MD_FS_IPC: return 3;
    default: return 0;
    }
}
struct md_fs_attributes {
    uint32_t uid, gid;
    int64_t seconds[2], nanos[2];
    unsigned char capability[MD_FILE_CAPABILITY_MAX];
    uint32_t creation_mask;
};
#define MD_FS_CAPTURE_UMASK (1U<<31)
struct md_fs_task_capture { const char *path; unsigned flags; };
/* Paths and descriptors are borrowed. Transports resolve AT_FDCWD to a captured
 * descriptor before entering the engine. Root is explicit (-1), never the
 * namespace owner's cwd. No guest pointers enter here. */
/* A synchronous caller may consume a retained proc link without allocating
 * a slot in its own file table. Never serialized or invoked by the worker. */
struct md_fs_pin_action {
    void (*use)(void *,const char *);
    void *context;
};
struct md_fs_request {
    int actor, peer;
    uint32_t operation, flags, mode;
    /* OPEN(O_PATH|O_NOFOLLOW) may use operand 1 for a caller-captured proc
     * link on a protected-path retry. The walker verifies its exact leaf. */
    int directory[2];
    /* Worker-only path selection, never part of a public file description. */
    unsigned lookup_flags;
    /* Optional store-local object operand, mutually exclusive with a descriptor.
     * The filesystem owner opens/releases it; no temporary guest FD is needed. */
    const char *object[2];
    /* Adapter-only kernel path selection, captured in a private task table.
     * Transports resolve it before worker execution; never an OFD substitute. */
    struct md_fs_task_capture capture[2];
    /* Trusted identity of a reader held by its blocked, sole table owner.
     * Only for watch observations; never a wire operand or a consumable FD. */
    const struct stat *watch_stat;
    const struct md_fs_pin_action *on_pin;
    /* Optional trusted provenance for the already captured base descriptors.
     * RPC peers cannot supply pointers or claim another task's mount view. */
    const struct md_fs_anchor *origin[2];
    /* Subject of matching task-captured proc operands, never a wire field.
     * native_origin is set only when the target carrier was proven under its turn. */
    struct { int task, number, native_origin; } fdinfo_slot;
    /* Captured typed authority, never decoded from wire pointers or carrier
     * inodes. Its owning descriptor object lives through worker completion. */
    struct md_control_file control;
    const char *path[2];
    /* Transports capture these bytes before worker admission, never a guest pointer. */
    const void *value;
    uint32_t value_size;
    uint32_t capacity;
    uint64_t resolve;
    int64_t offset;
    struct md_fs_attributes attributes;
};
static inline unsigned md_fs_lookup_flags(const struct md_fs_request *q) {
    return q->flags|q->lookup_flags;
}
/* A second string (e.g. an xattr name or symlink payload) need not select
 * another object. Only these requests resolve two independent path bases. */
static inline int md_fs_has_second_path(const struct md_fs_request *q) {
    return q->operation==MD_FS_LINK || q->operation==MD_FS_RENAME
        || (q->operation==MD_FS_MOUNT && (q->mode==MD_FS_MOUNT_BIND
            || q->mode==MD_FS_MOUNT_PIVOT || q->mode==MD_FS_MOUNT_MOVE
            || q->mode==MD_FS_MOUNT_MOVE_FD));
}
/* Only operations on the supplied description can return to its owner.
 * The directory FD of a named lookup is never the object being queried. */
static inline int md_fs_descriptor_fallback(const struct md_fs_request *q) {
    if ((q->path[0] && *q->path[0]) || q->object[0]) return 0;
    switch (q->operation) {
    case MD_FS_FSTAT: case MD_FS_STATFS: case MD_FS_GETDENTS: case MD_FS_SEEKDIR: case MD_FS_READLINK:
    case MD_FS_ACCESS: case MD_FS_CHMOD: case MD_FS_CHOWN: case MD_FS_UTIMENS:
    case MD_FS_SYNC: case MD_FS_IOCTL: case MD_FS_WATCH_BYTES: case MD_FS_WATCH_READ:
        return 1;
    case MD_FS_PATH: return q->mode==MD_FS_PATH_DISPLAY;
    default: return 0;
    }
}
/* Validated, adapter-owned strings; descriptor capture remains transport-owned. */
int md_fs_request_validate(const struct md_fs_request *);
const char *md_fs_operation_name(unsigned);
/* Linux ARM64 statfs output. libc field names differ; the syscall ABI does not. */
struct md_fs_statfs {
    uint64_t type, block_size, blocks, free_blocks, available_blocks, files, free_files;
    int32_t fsid[2];
    uint64_t name_length, fragment_size, flags, spare[4];
};
_Static_assert(sizeof(struct md_fs_statfs)==120,"ARM64 statfs layout");
struct md_fs_result {
    int error, fd;
    unsigned host_path; /* Unexecuted native lookup: 1=first operand, 2=second. */
    unsigned host_fd; /* Unclaimed descriptor, not a provider's terminal EXDEV. */
    uint64_t proc_namespace; /* Mount-owned PID view, only with host_path. */
    struct md_open_completion open_completion;
    size_t size;
    int64_t position;
    struct md_fs_info info;
    unsigned selectors;
    unsigned requires_control;
    /* Unexecuted context admission: capture the caller's native status handle. */
    unsigned requires_task_status;
    unsigned requires_task_capture;
};
/* Caller-owned output, independent of wire framing. Directory delivery runs
 * synchronously after the read transaction and before advancing the cursor.
 * A failed publication is not permission to replay an operation. */
struct md_fs_output {
    void *data;
    size_t capacity;
    /* Watch delivery may cross event loops. The transport must complete the
     * reservation on the filesystem worker after copying or cancellation. */
    int reserve_watch;
    /* The caller holds the exact directory OFD turn until copy acknowledgement.
     * Preparing bytes does not advance the cursor; commit is an explicit seek. */
    int64_t *directory_position;
    int (*deliver)(void *, const void *, size_t);
    void *context;
    /* Optional owned path anchor from a successful file open/reopen. No origin
     * allocation occurs when omitted; caller releases a returned anchor. */
    struct md_fs_anchor **origin;
    /* Optional retained annotation for a non-path descriptor. */
    struct md_fd_object **object;
    /* A live FD table slot supplies the file itself; its placement need
     * not own a second open description. Independent consumers leave zero. */
    int slot_origin;
    /* Opt-in: an admitted provider may return one owned O_PATH anchor for
     * a single caller open instead of a data FD. Only MD_OPEN_PLAN_DECLINED
     * permits retry without a plan, before any data-open effect. */
    int native_open_plan;
    /* A path result is a private pin; the recipient opens its own O_PATH
     * description with the request's publication flags. */
    int reopens_path;
    /* A fresh data open can consume the caller's last FD directly. Never
     * substitute a reopen for an already materialized description. */
    int caller_open;
    /* Worker-owned unpublished creation. No pointer crosses a wire protocol. */
    struct md_inode_birth **birth;
    int (*control)(void *,const struct md_control_file_ops *,void *,const struct md_identity *,int,struct md_fs_anchor *);
    void *control_context;
    struct md_landlock_policy **landlock;
    /* Optional owned continuation, only with result.error == MD_OPERATION_PENDING. */
    struct md_fs_continuation **continuation;
    /* This transport can capture a descriptor in the exact caller context. */
    int task_capture;
};
#endif
