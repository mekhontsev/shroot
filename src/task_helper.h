#ifndef MD_TASK_HELPER_H
#define MD_TASK_HELPER_H
#include "interception.h"
#include "interception_memory.h"
#include "task_send.h"
#include "task_receive.h"
#include "task_call.h"
#include "task_birth.h"
#include <sys/user.h>
#include <sys/types.h>
#include <asm/ptrace.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <sys/stat.h>

struct md_task_helpers;
struct md_task_wait;
struct md_task_mapping_request {
    int source, protection, flags;
    uintptr_t address;
    size_t size;
    uint64_t offset;
};
enum md_task_helper_kind { MD_TASK_HELPER_MAP, MD_TASK_HELPER_CAPTURE,
    MD_TASK_HELPER_RECEIVE, MD_TASK_HELPER_FD_TABLE, MD_TASK_HELPER_EXPORT, MD_TASK_HELPER_SEND_CAPTURED,
    MD_TASK_HELPER_PUBLISH };
/* Borrowed through completion. The kernel writes the visible prefix into
 * the receiving task's control memory, including native partial copies. */
struct md_task_publication {
    const int *fds;
    unsigned count;
    uintptr_t control;
    /* Available scratch prefix of the retained buffer; disjoint from control. */
    size_t scratch, capacity, used;
    unsigned flags;
};
struct md_task_helper_request {
    enum md_task_helper_kind kind;
    struct md_task_mapping_request mapping;
    /* CAPTURE only: copied before acceptance, resolved in captured FS context.
     * O_PATH captures objects; an exact proc fdinfo path may instead be
     * opened read-only and exported intact, preserving its live table lookup.
     * Process status/stat/limits and mount tables also permit read-only capture;
     * the kernel admits their paths with the caller's real credentials.
     * FD_TABLE takes no path/flags: it opens /proc/<exact owner tid>/fd read-only
     * in the private table and exports only that directory, never a caller FD. */
    const char *path;
    int flags;
    /* PUBLISH only: the caller holds the destination table turn until
     * completion. A scalar retains its OFD, a vector borrows its ordered
     * sources through completion. Neither leaves a transport slot behind.
     * A single right can use a spare slot for its receiver; a vector must
     * retain its entire deliverable prefix. */
    int publication_fd;
    /* Known soft FD ceiling at admission. This is a strategy hint only;
     * the kernel still selects every number. Zero prefers last-slot delivery. */
    uint64_t publication_limit;
    struct md_task_publication *publication;
    int capture_metadata;
    /* A private O_PATH operand needs the selected dentry and mount, not the
     * open description's F_GETFL. Public descriptions keep exact flags. */
    int dentry_only;
    /* CAPTURE only: bounded getdents snapshot under the same task authority.
     * Zero retains ordinary descriptor capture without reading its contents. */
    size_t directory_limit;
    struct md_task_send send;
    /* SEND_CAPTURED only: immutable owned [socket, 0..253 rights] retained on
     * admission. send supplies message, contiguous rights token_slot and flags;
     * no guest FD is captured. All installs belong to the private helper table.
     * send_import occupies the retained mapping. The contiguous SCM_RIGHTS
     * block may be in caller-owned control memory; recvmsg writes it directly.
     * Reuse the capture scratch (sizeof(struct md_task_receive_frame)),
     * disjoint from headers, vectors, control and payload. */
    struct md_received_fds *send_inputs;
    uintptr_t send_import;
    /* Optional worker-owned pathname anchor. Imported separately from rights;
     * send_address and send.message must then live in the retained mapping. */
    uintptr_t send_address;
    int send_anchor;
    struct md_task_receive receive;
    /* EXPORT only: copies 1..254 ordered numbers before acceptance. The private
     * table captures them together at clone; repeated entries retain their OFD.
     * Result.received owns the delivered vector after helper reaping. No origin
     * is inferred: caller snapshots metadata under the same source-table turn,
     * ending it at captured(), never before clone or after blocking IO. */
    const int *descriptors;
    unsigned descriptor_count;
    /* Only a socket followed by outgoing application SCM_RIGHTS can
     * deliver a truncated prefix. Never relax private descriptor imports. */
    int outgoing_rights;
    /* Exact CLONE_FILES separation, before any potentially blocking IO. */
    void (*captured)(void *);
};
struct md_received_fds;
struct md_task_helper_result {
    long value; int descriptor; siginfo_t signal; struct md_received_fds *received;
    struct stat metadata;
    void *directory;
    size_t directory_size;
};
/* Completion transfers descriptor and directory ownership, including cancellation. */
typedef void (*md_task_helper_complete)(void *, struct md_task_helper_result);
struct md_task_helper_callbacks {
    long (*trace)(int, pid_t, void *, void *);
    /* Transfer early ownership as md_task_birth_stop or negative errno.
     * PENDING also covers a LISTENing child awaiting native CONT. */
    int (*newborn)(pid_t);
    /* Shared fair collection includes private tasks until their terminal wait. */
    struct md_task_wait *wait;
    /* Borrowed socket epoll owner; lazily created on the first full handoff. */
    int *socket_events;
};
#define MD_TASK_HELPER_EVENT_BIT (UINT64_C(1)<<63)
int md_task_helper_socket_ready(struct md_task_helpers *,uint64_t key);
struct md_task_helpers *md_task_helpers_new(const struct md_task_helper_callbacks *);
/* Every helper must be reaped before destruction. */
void md_task_helpers_destroy(struct md_task_helpers *);
unsigned md_task_helpers_count(const struct md_task_helpers *);
void md_task_helpers_describe(struct md_task_helpers *,pid_t owner,int output);
int md_task_helpers_group_busy(const struct md_task_helpers *,pid_t group);
/* Snapshot for a supervisor-owned writer barrier: task, stopped, resume request.
 * A zero request waits for an externally owned stop, including initial birth;
 * the barrier must preserve it for this helper's event handler. */
int md_task_helpers_visit(struct md_task_helpers *, struct md_interception_memory *, int (*)(void *,pid_t,int,int), void *);
int md_task_helper_owns(struct md_task_helpers *,pid_t owner,pid_t task);
/* True only while this group's exact private helper is terminating, before
 * its terminal wait event. It cannot execute another application operation. */
int md_task_helper_retiring(struct md_task_helpers *,pid_t group,pid_t task);
/* Prefix overwritten by MAP when its caller lends an occupied buffer. */
size_t md_task_helper_map_scratch_size(void);
/* Borrows source on entry; accepted operations retain their own description,
 * memory owner, scratch stack and buffer lease. No caller FD is installed.
 * Completion occurs once after helper reaping or a confirmed pre-birth error.
 * The caller orders any FS/table inputs through context capture and retains
 * its continuation until completion; detach cannot resume a dead task.
 * Unshielded callers acquire an asynchronous signal shield until their
 * register continuation is restored, before invoking completion. */
int md_task_helper_begin(struct md_task_helpers *, pid_t owner, pid_t group,
        const struct user_pt_regs *, const struct md_interception_abi *,
        struct md_interception_memory *, const struct md_interception_buffer *,
        const struct md_task_helper_request *, md_task_helper_complete, void *completion);
/* Borrow an arbitrary stopped task, restoring its exact syscall/user boundary
 * before completion. The caller owns quiescence and checkpoint suspension for
 * the parent; newborn helpers retain the ordinary checkpoint owner. */
int md_task_helper_borrow(struct md_task_helpers *, pid_t owner, pid_t group,
        enum md_task_call_boundary, const struct user_pt_regs *, const struct md_interception_abi *,
        struct md_interception_memory *, const struct md_interception_buffer *,
        const struct md_task_helper_request *, md_task_helper_complete, void *completion);
/* Active borrowed parent only. The enclosing signal/quiescence owner may
 * retain a signal or acknowledge its own interrupt with task_call_resume(). */
struct md_task_call *md_task_helper_call(struct md_task_helpers *, pid_t owner);
/* Owner terminal/exec notification must precede record reuse. */
int md_task_helper_detach(struct md_task_helpers *, pid_t owner);
/* 1 consumed, 0 belongs to the ordinary guest path, negative errno fatal.
 * Late interrupt acknowledgements continue the lent execution in place;
 * caller exit/exec, signals and application group-stops retain outer ownership. */
int md_task_helper_event(struct md_task_helpers *, pid_t, int status);
struct md_interception_memory *md_task_helper_memory(struct md_task_helpers *, pid_t);
int md_task_helper_notification(struct md_task_helpers *, int listener, const struct seccomp_notif *);
#endif
