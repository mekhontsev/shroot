#ifndef MD_INTERCEPTION_H
#define MD_INTERCEPTION_H
/* Internal admission only: outside Linux's errno range, never application EINTR. */
#define MD_BUFFER_ADMIT_RETRY (-8192)
/* Only the transport's own temporary endpoints use these sites. */
#define MD_INBOX_SITES(X) X(close) X(socket) X(connect) X(getsockopt)
#ifndef __ASSEMBLER__
#include <stdint.h>
#include "guest_execution.h"

#define MD_INTERCEPTION_MAGIC UINT64_C(0x4d44494e54455231)
#define MD_GUEST_MAP_IMAGE 0x4d440101
#define MD_CHECKPOINT_SITES(X) \
    X(ready,md_guest_ready_checkpoint) X(done,md_guest_done_checkpoint) X(allocated,md_guest_allocated) \
    X(exported,md_guest_exported_checkpoint) X(export_control,md_guest_export_control_checkpoint) \
    X(fd_control,md_guest_fd_control_checkpoint) X(buffer_control,md_guest_buffer_control_checkpoint) \
    X(task_control,md_guest_task_control_checkpoint) X(task_completed,md_guest_task_completed) \
    X(task_collected,md_guest_task_collected) X(watch_completed,md_guest_watch_completed) X(enter,md_enter_checkpoint) \
    X(exchanged,md_guest_exchanged) X(svc_return,md_svc_signal_checkpoint)
enum { MD_IMAGE_PROGRAM=0, MD_IMAGE_LOADER=1, MD_IMAGE_TAKE_PROGRAM=2, MD_IMAGE_TAKE_LOADER=3, MD_IMAGE_TAKE_EXECFD=4 };
#define MD_GUEST_SHM 0x4d440104
#define MD_GUEST_PROC_IMAGE 0x4d440106
#define MD_GUEST_IPC 0x4d440107
#define MD_GUEST_BUFFER 0x4d440108
long md_bootstrap_fd(unsigned operation,unsigned long argument,unsigned kind);
long md_private_fd_receive(unsigned operation,unsigned long argument,unsigned kind);
#define MD_GUEST_FD_CHANNEL 0x4d440109
#define MD_GUEST_TASK_HELPER 0x4d44010a
enum md_helper_fd_kind {
    MD_HELPER_FD_CHANNEL, MD_HELPER_FD_BACKING, MD_HELPER_FD_SOCKET, MD_HELPER_FD_RECEIVER
};
#define MD_GUEST_TASK_MAPPING 0x4d44010f
#define MD_GUEST_SECCOMP_LISTENER 0x4d440110
#define MD_GUEST_PID_SIGNAL_GROUP 0x4d44010d
enum md_export_control { MD_EXPORT_BEGIN=1, MD_EXPORT_READY, MD_EXPORT_OBSERVED };
#define MD_EXPORT_ADMIT (-4096L)
/* Register-only control works before/inside a mapped filesystem request too. */
struct md_export_reply { long endpoint; uint64_t token; };

enum md_interception_kind {
    MD_INTERCEPT_DISPATCH = 41,
    MD_INTERCEPT_EXEC = 42,
    MD_INTERCEPT_OBSERVE = 43,
    MD_INTERCEPT_NATIVE = 44,
    MD_INTERCEPT_IDENTITY = 45,
    MD_INTERCEPT_WATCH = 46,
    MD_INTERCEPT_MEMORY = 47,
    MD_INTERCEPT_FD = 48,
    MD_INTERCEPT_CWD = 49,
    MD_INTERCEPT_CAPTURE = 50,
    MD_INTERCEPT_TASK = 51,
    MD_INTERCEPT_PROC = 52,
    MD_INTERCEPT_PROCESS = 53,
    MD_INTERCEPT_READINESS = 54,
    MD_INTERCEPT_CHECKPOINT = 55,
    MD_INTERCEPT_SIGNAL,
    MD_INTERCEPT_NOTIFY
};
/* Low descriptor numbers fit in TRACE's data alongside an explicit close tag.
 * Larger/negative numbers retain the full descriptor-observation path. */
enum { MD_INTERCEPT_CLOSE=0x8000, MD_INTERCEPT_CLOSE_MAX=0x7fff };

enum md_file_scope { MD_FILES_DIRECTORY, MD_FILES_NAMESPACE, MD_FILES_HOST, MD_FILES_NATIVE };
/* Monotonic group selectors. The same bits describe the installed programs
 * and the routes used to resume an admitted application request. */
enum md_process_selector { MD_ROUTE_PID=1, MD_ROUTE_HOST_VIEW=16 };

/* Host mappings have no guest mount policy or private-file repair. Typed
 * descriptors and replacement of existing ranges are separate owners. */
static inline int md_guest_file_mappings(enum md_file_scope files) {
    return files==MD_FILES_DIRECTORY || files==MD_FILES_NAMESPACE;
}

/* Bootstrap-owned entry points, published before entering guest code. The
 * supervisor reads this descriptor at each image handshake, not linker symbols. */
struct md_interception_abi {
    uint64_t magic, size;
    /* Stopped ingress: x0 syscall, x1..x6 arguments, x9 policy, w10 control kind,
     * x11 optional operation-owned input. The gate builds md_guest_execution.
     * x7 is reserved by the kernel at ARM64 syscall stops. */
    uintptr_t ready, done, allocate, allocated, dispatch, export_fd, exported;
    uintptr_t done_entry, exported_entry;
    uintptr_t export_control, transfer;
    uintptr_t proc_open, proc_open_path, receive_open;
    uintptr_t raw_gate, copy_begin, copy_end, pair_stored;
    uintptr_t watch_gate,watch_return,adapter_native_return;
    uintptr_t enter;
    uintptr_t ipc_wait;
    uintptr_t fd_control;
    uintptr_t capture_gate;
    uintptr_t buffer_control;
    uintptr_t task_control, task_call, task_return, task_abort;
    uintptr_t task_collect, task_collected, task_inbox, task_clear;
#define INBOX_SITE(name) uintptr_t inbox_##name;
    MD_INBOX_SITES(INBOX_SITE)
#undef INBOX_SITE
    uintptr_t buffer_admit;
    uintptr_t buffer_result;
    uintptr_t buffer_enter;
    uintptr_t native_begin, native_call, native_return, native_end;
    uintptr_t svc_runtime,svc_return;
    uintptr_t cooperative_registration;
    uintptr_t code_begin,code_end;
    uintptr_t task_completed,watch_completed;
    uintptr_t task_abort_return;
    uintptr_t compare_exchange, exchanged;
    uintptr_t signal_entry, signal_entry_committed, signal_entry_end, clone_clear_actions;
    unsigned host_policy;
    enum md_file_scope files;
    unsigned range_fallback,observe_code_writes;
};
long md_guest_buffer_admit(unsigned purpose);
long md_guest_channel_result(unsigned purpose,long result,int capture);
long md_guest_channel_inbox(unsigned purpose,int *joined);
struct md_task_call_arguments;
long md_guest_buffer_replay(const struct md_task_call_arguments *);
void md_cooperative_revoke(void);
extern uintptr_t md_cooperative_registration;

enum { MD_INTERCEPTION_COOPERATIVE=1, MD_INTERCEPTION_MACHINE=2, MD_INTERCEPTION_STATISTICS=4,
    MD_INTERCEPTION_HOST_POLICY=8, MD_INTERCEPTION_RANGE_MARK=16, MD_INTERCEPTION_RANGE_ALL=32,
    MD_INTERCEPTION_CODE_WRITES=64, MD_INTERCEPTION_ADDRESS_LENGTH_FIRST=128,
    MD_INTERCEPTION_REGISTRATION_REVOKED=256 };
/* Returns admitted entry capabilities, or a negative errno. */
int md_interception_install(int inherited,int observe_code_writes);
int md_cooperative_routes_init(const struct md_interception_abi *);
long md_shm_dispatch(long, const unsigned long *);
long md_ipc_dispatch(long, const unsigned long *);
long md_guest_task_control(enum md_process_selector selector);
int md_interception_map_image(int fd);
long md_interception_take_image(unsigned kind);
__attribute__((noreturn)) void md_interception_enter_image(uintptr_t entry, uintptr_t stack,
    const void *image, void *aux, unsigned count, int machine);
#endif
#endif
