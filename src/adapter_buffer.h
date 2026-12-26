#ifndef MD_ADAPTER_BUFFER_H
#define MD_ADAPTER_BUFFER_H
#include <stddef.h>

enum { MD_ADAPTER_BUFFER_SLOTS=32, MD_ADAPTER_CONTROL_SLOTS=1, MD_ADAPTER_CHANNEL_SLOTS=8 };
enum md_startup_fd { MD_STARTUP_BUFFER, MD_STARTUP_READONLY };
/* A provider read filled one transport page, not the complete syscall. */
#define MD_BUFFER_PROC_MORE (1UL<<32)
enum md_adapter_buffer_control { MD_BUFFER_MAPPED=1, MD_BUFFER_TAKE, MD_BUFFER_RELEASE,
    MD_BUFFER_IPC_PREPARE, MD_BUFFER_SHM_STAT, MD_BUFFER_PROBE, MD_BUFFER_UTS,
    MD_BUFFER_PROC_IO, MD_BUFFER_PROC_ACK, MD_BUFFER_PROC_META,
    MD_BUFFER_PID_NUMBER, MD_BUFFER_DESCRIPTOR_META, MD_BUFFER_MEMORY_OPEN, MD_BUFFER_OWNER_IDS, MD_BUFFER_OWNER_GROUPS,
    MD_BUFFER_CONTROL_IOCTL=81, MD_BUFFER_PIDFD_NAMESPACE,
    MD_BUFFER_CONTROL_MAP, MD_BUFFER_CONTROL_IOCTL_LAYOUT,
    MD_BUFFER_CONTROL_CAPTURE, MD_BUFFER_CONTROL_CAPTURE_READY,
    MD_BUFFER_CONTROL_CAPTURE_SENT, MD_BUFFER_CONTROL_CAPTURE_OBSERVED, MD_BUFFER_CONTROL_CAPTURE_ADMIT,
    MD_BUFFER_NETWORK_OPEN=64, MD_BUFFER_NETWORK_CALL, MD_BUFFER_NETWORK_DATA, MD_BUFFER_NETWORK_CREDENTIALS,
    MD_BUFFER_EPOLL_BEGIN=90, MD_BUFFER_EPOLL_CAPTURE_READY, MD_BUFFER_EPOLL_CAPTURE_SENT,
    MD_BUFFER_EPOLL_CAPTURE_OBSERVED, MD_BUFFER_READINESS_WAIT,
    MD_BUFFER_POLL_BEGIN, MD_BUFFER_POLL_LOAD, MD_BUFFER_POLL_COPY, MD_BUFFER_MEMORY_OPEN_RESULT,
    MD_BUFFER_FINISH, MD_BUFFER_PROC_START, MD_BUFFER_PIDFD_SIGNAL,
    MD_BUFFER_PIDFD_READY, MD_BUFFER_PIDFD_SENT, MD_BUFFER_PIDFD_OBSERVED, MD_BUFFER_PIDFD_ADMIT,
    MD_BUFFER_CLONE_CGROUP, MD_BUFFER_READONLY_MAPPED, MD_BUFFER_SIGNAL_ENABLE,
    MD_BUFFER_READONLY_INSTALL, MD_BUFFER_NATIVE_IDENTITY, MD_BUFFER_PROC_OPEN,
    MD_BUFFER_CHANNEL_INSTALL, MD_BUFFER_CLIENT_INSTALL, MD_BUFFER_IDENTITY, MD_BUFFER_PROCESS_QUERY,
    MD_BUFFER_SIGNAL_SEND, MD_BUFFER_PROCESS_WAIT, MD_BUFFER_SIGNAL_QUERY, MD_BUFFER_MEMORY_MAP,
    MD_BUFFER_PIDFD_COPY, MD_BUFFER_FD_RANGE, MD_BUFFER_FD_CAPACITY, MD_BUFFER_SYNC_FILES,
    MD_BUFFER_PIDFD_EXPORT, MD_BUFFER_IDENTITY_QUERY, MD_BUFFER_SENDER };
/* These operations always resume the C caller with a scalar return value.
 * They neither restore application registers nor inject task-context calls. */
static inline int md_adapter_buffer_scalar(unsigned long command) {
    return command==MD_BUFFER_MAPPED || command==MD_BUFFER_READONLY_MAPPED || command==MD_BUFFER_SIGNAL_ENABLE || command==MD_BUFFER_TAKE
        || command==MD_BUFFER_RELEASE || command==MD_BUFFER_PROC_META
        || command==MD_BUFFER_PID_NUMBER || command==MD_BUFFER_NATIVE_IDENTITY || command==MD_BUFFER_DESCRIPTOR_META
        || command==MD_BUFFER_OWNER_IDS || command==MD_BUFFER_OWNER_GROUPS
        || command==MD_BUFFER_FD_RANGE || command==MD_BUFFER_FD_CAPACITY
        || command==MD_BUFFER_MEMORY_OPEN || command==MD_BUFFER_MEMORY_OPEN_RESULT
        || command==MD_BUFFER_CONTROL_IOCTL_LAYOUT
        || command==MD_BUFFER_PROC_ACK || command==MD_BUFFER_UTS
        || command==MD_BUFFER_SHM_STAT || command==MD_BUFFER_NETWORK_CREDENTIALS
        || command==MD_BUFFER_IPC_PREPARE || command==MD_BUFFER_IDENTITY || command==MD_BUFFER_IDENTITY_QUERY
        || command==MD_BUFFER_PROCESS_QUERY || command==MD_BUFFER_SENDER
        || command==MD_BUFFER_SIGNAL_SEND || command==MD_BUFFER_PROCESS_WAIT || command==MD_BUFFER_SIGNAL_QUERY;
}
struct md_adapter_input { long value; void *buffer; };
/* No input payload is needed before these owners prepare their buffer. */
static inline int md_adapter_buffer_query(unsigned long command) {
    return command==MD_BUFFER_UTS || command==MD_BUFFER_SHM_STAT || command==MD_BUFFER_IPC_PREPARE
        || command==MD_BUFFER_CONTROL_IOCTL_LAYOUT || command==MD_BUFFER_PROCESS_QUERY
        || command==MD_BUFFER_FD_RANGE || command==MD_BUFFER_IDENTITY_QUERY || command==MD_BUFFER_SENDER;
}
static inline int md_adapter_buffer_resident(unsigned long command) {
    return command==MD_BUFFER_PROC_START || command==MD_BUFFER_PROC_IO || command==MD_BUFFER_NETWORK_DATA
        || command==MD_BUFFER_CONTROL_IOCTL || command==MD_BUFFER_CONTROL_CAPTURE
        || command==MD_BUFFER_CONTROL_CAPTURE_READY || command==MD_BUFFER_CONTROL_CAPTURE_SENT
        || command==MD_BUFFER_CONTROL_CAPTURE_OBSERVED
        || command==MD_BUFFER_READINESS_WAIT || command==MD_BUFFER_EPOLL_CAPTURE_READY
        || command==MD_BUFFER_EPOLL_CAPTURE_SENT || command==MD_BUFFER_EPOLL_CAPTURE_OBSERVED
        || command==MD_BUFFER_POLL_BEGIN || command==MD_BUFFER_POLL_LOAD || command==MD_BUFFER_POLL_COPY
        || command==MD_BUFFER_CONTROL_MAP || command==MD_BUFFER_MEMORY_MAP;
}
static inline int md_adapter_buffer_shared(unsigned long command) {
    return md_adapter_buffer_scalar(command) || command==MD_BUFFER_EPOLL_BEGIN || command==MD_BUFFER_FINISH
        || md_adapter_buffer_resident(command);
}
#ifndef MD_USE_LIBC
int md_adapter_buffer_install(void);
int md_adapter_readonly_install(void);
/* Guest-entry use requires the filter preflight's exclusive memory turn. */
int md_adapter_readonly_require(void);
int md_adapter_buffer_ready(void);
long md_adapter_buffer_take(void);
/* No input payload: acquire the buffer and issue the operation together. */
struct md_adapter_input md_adapter_buffer_begin(unsigned command,unsigned long first,unsigned long second);
long md_adapter_buffer_release(void);
/* Terminal acknowledgement retires the buffer and completes the syscall. */
long md_adapter_buffer_finish(long copied, long result);
long md_guest_buffer_finish(long copied,long result);
struct md_adapter_input md_guest_buffer_start(unsigned, unsigned long, unsigned long);
long md_guest_buffer_control(unsigned, unsigned long, unsigned long);
#endif
#endif
