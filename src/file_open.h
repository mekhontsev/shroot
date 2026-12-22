#ifndef MD_FILE_OPEN_H
#define MD_FILE_OPEN_H
#include "linux_abi.h"
#include "fd_identity.h"
#include "operation_result.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdatomic.h>
#include <sys/stat.h>

/* A deferred pin is an authorized O_PATH descriptor, not a data endpoint.
 * FIFO rendezvous and terminal acquisition finish outside the filesystem
 * worker; MD_OPEN_CALLER preserves the opening task's session semantics. */
enum md_open_kind { MD_OPEN_READY, MD_OPEN_FIFO, MD_OPEN_PIPE, MD_OPEN_CALLER, MD_OPEN_DEVICE, MD_OPEN_PLAN,
    MD_OPEN_NEEDS_WRITE };
/* Read windows must never retain a transaction across a write or copy-up. */
static inline int md_open_readonly_plan(unsigned flags) {
    return !(flags & ~(O_CLOEXEC | O_NOFOLLOW | MD_O_LARGEFILE));
}
/* Named plans may look up a create request. Only an absent name requires
 * birth custody; reopening a descriptor has no creation semantics. */
static inline int md_open_native_plan(unsigned flags,int named) {
    /* A proc alias can retain NOFOLLOW only for directories (fd/N/).
     * A new regular file needs the creator's exact description. */
    if (flags&O_PATH) return 1;
    if ((flags&(O_CREAT|O_NOFOLLOW))==(O_CREAT|O_NOFOLLOW)) return 0;
    return (flags&MD_O_ACCMODE)!=MD_O_ACCMODE && !(flags & ~(MD_O_ACCMODE | O_CLOEXEC
        | O_NOFOLLOW | MD_O_LARGEFILE | O_APPEND | O_TRUNC | O_NONBLOCK | O_NOCTTY
        | O_NOATIME | O_SYNC | O_DSYNC | O_DIRECT | O_DIRECTORY | (named ? O_CREAT|O_EXCL : 0)));
}
static inline int md_open_native_kind(unsigned flags,unsigned mode) {
    return S_ISDIR(mode) || (S_ISREG(mode) && !(flags&O_NOFOLLOW));
}
struct md_open_completion {
    enum md_open_kind kind;
    /* Owned only for MD_OPEN_PIPE; a regular-file rendezvous mapping. */
    int control;
    /* Worker-local device selection; resolved before protocol publication. */
    uint64_t device;
    unsigned mode; /* Pinned type for deferred opens and native plans. */
    /* Identity verified on the returned O_PATH plan or data slot. */
    struct md_fd_identity backing;
    /* Worker-local membership proof, retained only with the opened identity.
     * Attributes and catalogue promotion remain live observations. */
    unsigned native_leaf;
    /* A private proc reopen consumes NOFOLLOW; a guarded direct open
     * supplies it. Project only that immutable difference on the live FD. */
    unsigned nofollow_diff:1;
    unsigned slot_data:1;
    /* Worker-local, stable catalogue dentry selected by this open. */
    uint64_t dentry;
};
static inline struct md_open_completion md_open_plan(const struct stat *physical) {
    return (struct md_open_completion){.kind=MD_OPEN_PLAN,.mode=physical->st_mode&S_IFMT,
        .backing=md_fd_identity(physical)};
}
int md_open_plan_pin(int fd,const struct stat *physical,struct md_open_completion *);
int md_open_device(unsigned mode, uint64_t device, int flags, int caller, struct md_open_completion *);
static inline struct md_open_completion md_open_caller(unsigned mode) {
    return (struct md_open_completion){.kind=MD_OPEN_CALLER,.mode=mode&S_IFMT};
}
int md_open_caller_pin(int fd,unsigned mode,struct md_open_completion *);
/* A controlling terminal belongs to the opener's session. Even a successful
 * append open in a worker does not imply its PTY description is transferable. */
static inline int md_open_pty_in_caller(unsigned flags) {
    return !(flags&O_PATH) && (!(flags&O_NOCTTY) || (flags&O_APPEND));
}
/* Enumerate the portable character endpoints; zero marks the end. The returned
 * absolute name and device number also seed launch-private guest metadata. */
int md_open_device_node(unsigned index,const char **path,uint64_t *device);
int md_complete_open(int, int, struct md_open_completion);
struct md_open_observation { uint32_t initial_reader, writers; };
int md_complete_open_observed(int, int, struct md_open_completion, struct md_open_observation *);
int md_complete_open_interruptible(int, int, struct md_open_completion,
    struct md_open_observation *, const atomic_int *);
int md_open_device_in_caller(int fd,int flags,const struct stat *);
/* Only pass a current physical observation of this pin, never a provider's
 * projected attributes. Without an observation the owner stats the FD. */
int md_reopen_file(int fd,int flags,const struct stat *,struct md_open_completion *);
/* Already authorized regular/directory pin; the caller retains its ownership.
 * Flags and kind were validated by the provider, not inferred from a pathname. */
int md_open_pinned(int fd, int flags);
/* Open an admitted, pinned host path. The callback retains caller-affine
 * capture/cancellation; NULL uses a native open. Never accepts a guest path. */
typedef long (*md_open_path_call)(void *, const char *, int);
int md_open_pinned_path(const char *, int, md_open_path_call, void *);
/* Already admitted non-symlink pin; returns the matching reopen flags. */
unsigned md_open_plan_path(char path[64], unsigned pid, unsigned fd, unsigned flags, unsigned mode);
static inline int md_open_endpoint_flags(int flags) {
    return flags & ~(O_CREAT | O_EXCL | O_NOFOLLOW);
}
#endif
