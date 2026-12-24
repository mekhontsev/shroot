#define _GNU_SOURCE
#include "bootstrap.h"
#include "raw.h"
#include "interception.h"
#include "clone_call.h"
#include "interception_program.h"
#include "linux_abi.h"
#include "fd_client.h"
#include "socket_calls.h"
#include "fd_inbox.h"
#include "descriptor_capture.h"
#include "fd_cleanup.h"
#include "fs_buffer.h"
#include "fs_wire.h"
#include "adapter_buffer.h"
#include "process_owner.h"
#include "host_policy.h"
#include "guest_transfer.h"
#include "cooperative_native.h"
#include "svc_runtime.h"
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/close_range.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>

extern struct md_export_reply md_guest_export_control(unsigned, uint64_t, unsigned, unsigned, int);
long md_guest_export(int descriptor) {
    struct md_export_reply reply=md_guest_export_control(MD_EXPORT_BEGIN,0,0,0,0);
    /* EVENT_WAIT: observe each uncertain channel slot selected under the table
     * turn. Task death cancels the capture without closing any guest slot. */
    while (reply.endpoint>=0 && !reply.token) {
        uint64_t cookie=0; socklen_t length=sizeof(cookie);
        long flags=RAW3(fcntl,reply.endpoint,F_GETFD,0);
        long error=flags<0 ? flags : RAW5(getsockopt,reply.endpoint,SOL_SOCKET,SO_COOKIE,&cookie,&length);
        reply=md_guest_export_control(MD_EXPORT_OBSERVED,cookie,flags<0 ? 0 : flags,length,error);
    }
    if (reply.endpoint==MD_EXPORT_ADMIT) {
        long installed=md_descriptor_capture_validate(&descriptor,1);
        if (!installed) installed=RAW1(prctl,MD_GUEST_FD_CHANNEL);
        int joined=-1;
        if (installed==MD_FD_INBOX_REQUIRED) installed=md_guest_channel_inbox(MD_GUEST_FD_CHANNEL,&joined);
        reply=md_guest_export_control(MD_EXPORT_READY,0,0,0,installed<0 ? (int)installed : 0);
        if (reply.endpoint<0 && joined>=0 && installed<0) md_fd_inbox_close(joined);
    }
    if (reply.endpoint<0) return reply.endpoint;
    if (!reply.token) return -EPROTO;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct iovec vector = {&reply.token, sizeof(reply.token)};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
    long result = RAW3(sendmsg, reply.endpoint, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
    return result;
}
static const char proc_fds_path[]="self/fd/";
static long md_guest_open_proc_fds(int directory, unsigned long flags) {
    return RAW4(openat,directory,proc_fds_path,flags,0);
}
static long md_guest_receive_open(unsigned flags) {
    long address=md_adapter_buffer_take();
    if (address<0) return address;
    long result=md_adapter_receive_fd((void *)address,flags);
    md_adapter_buffer_release();
    return result;
}

struct ready_reply { long capabilities, channel; };
extern struct ready_reply md_guest_ready(int, const char *, uint64_t, const struct md_interception_abi *,long);
extern long md_guest_stack_reserve(void);
extern void md_guest_done(void), md_guest_allocate(void);
extern void md_guest_dispatch_entry(void);
extern void md_guest_exported(void);
extern char md_guest_copy_begin[], md_guest_copy_end[], md_pair_stored[];
extern char md_guest_watch_gate[], md_guest_watch_return[];
extern char md_guest_native_return[];
extern long md_enter(uintptr_t entry, uintptr_t stack, const void *image, void *aux, unsigned count, int machine);
extern char md_guest_ipc_wait[];
extern char md_guest_anchor_return[];
extern char md_guest_task_call[], md_guest_task_return[];
extern char md_guest_task_abort[], md_guest_task_abort_return[];
extern char md_guest_task_collect[];
#define INBOX(name) extern char md_fd_inbox_##name##_return[];
MD_INBOX_SITES(INBOX)
#undef INBOX
extern char md_guest_compare_exchange[];
extern char md_guest_buffer_admitted[];
extern char __executable_start[],_etext[];
extern char md_guest_signal_entry[],md_guest_signal_entry_committed[],md_guest_signal_entry_end[];
#define DECLARE_CHECKPOINT(field,symbol) extern const unsigned char symbol[];
MD_CHECKPOINT_SITES(DECLARE_CHECKPOINT)
#undef DECLARE_CHECKPOINT
static struct md_interception_abi abi = {
#define PUBLISH_CHECKPOINT(field,symbol) .field=(uintptr_t)symbol,
    MD_CHECKPOINT_SITES(PUBLISH_CHECKPOINT)
#undef PUBLISH_CHECKPOINT
    .code_begin=(uintptr_t)__executable_start,.code_end=(uintptr_t)_etext,
    .signal_entry=(uintptr_t)md_guest_signal_entry,
    .clone_clear_actions=(uintptr_t)md_clone_clear_actions,
    .signal_entry_committed=(uintptr_t)md_guest_signal_entry_committed,
    .signal_entry_end=(uintptr_t)md_guest_signal_entry_end,
    .svc_runtime=(uintptr_t)&md_svc_runtime,
    .cooperative_registration=(uintptr_t)&md_cooperative_registration,
    .native_begin=(uintptr_t)md_cooperative_native,
    .native_call=(uintptr_t)md_cooperative_native_call,
    .native_return=(uintptr_t)md_cooperative_native_return,
    .native_end=(uintptr_t)md_cooperative_native_end,
    .task_call=(uintptr_t)md_guest_task_call,
    .task_return=(uintptr_t)md_guest_task_return, .task_abort=(uintptr_t)md_guest_task_abort,
    .task_abort_return=(uintptr_t)md_guest_task_abort_return,
    .compare_exchange=(uintptr_t)md_guest_compare_exchange,
    .task_collect=(uintptr_t)md_guest_task_collect,
    .task_inbox=(uintptr_t)md_private_fd_receive,
    .task_clear=(uintptr_t)md_close_fd_mask,
#define INBOX(name) .inbox_##name=(uintptr_t)md_fd_inbox_##name##_return,
    MD_INBOX_SITES(INBOX)
#undef INBOX
    .buffer_admit=(uintptr_t)md_guest_buffer_admitted,
    .buffer_result=(uintptr_t)md_guest_buffer_result,
    .buffer_enter=(uintptr_t)md_guest_buffer_admit,
    .capture_gate=(uintptr_t)md_guest_anchor_return,
    .ipc_wait = (uintptr_t)md_guest_ipc_wait,
    .magic = MD_INTERCEPTION_MAGIC, .size = sizeof(struct md_interception_abi),
    .done_entry = (uintptr_t)md_guest_done,
    .exported_entry = (uintptr_t)md_guest_exported,
    .allocate = (uintptr_t)md_guest_allocate,
    .dispatch = (uintptr_t)md_guest_dispatch_entry, .export_fd = (uintptr_t)md_guest_export,
    .proc_open=(uintptr_t)md_guest_open_proc_fds, .proc_open_path=(uintptr_t)proc_fds_path,
    .receive_open=(uintptr_t)md_guest_receive_open,
    .transfer = (uintptr_t)md_guest_transfer,
    .raw_gate = (uintptr_t)md_raw_return,
    .adapter_native_return=(uintptr_t)md_guest_native_return,
    .copy_begin = (uintptr_t)md_guest_copy_begin, .copy_end = (uintptr_t)md_guest_copy_end,
    .pair_stored=(uintptr_t)md_pair_stored,
    .watch_gate = (uintptr_t)md_guest_watch_gate,
    .watch_return = (uintptr_t)md_guest_watch_return
};

static int bootstrap_inbox;
long md_bootstrap_fd(unsigned operation,unsigned long argument,unsigned kind) {
    if (!bootstrap_inbox) {
        long result=RAW3(prctl,operation,argument,kind);
        if (result!=MD_FD_INBOX_REQUIRED) return result;
        bootstrap_inbox=1;
    }
    return md_private_fd_receive(operation,argument,kind);
}
long md_interception_take_image(unsigned kind) { return md_bootstrap_fd(MD_GUEST_MAP_IMAGE,0,kind); }
int md_interception_map_image(int fd) {
    long result=md_bootstrap_fd(MD_GUEST_MAP_IMAGE,fd,MD_IMAGE_PROGRAM);
    return result < 0 ? (int)result : 0;
}
void md_interception_enter_image(uintptr_t entry,uintptr_t stack,const void *image,void *aux,unsigned count,int machine) {
    long result=md_enter(entry,stack,image,aux,count,machine);
    md_die("enter guest image",result<0 ? result : -EPROTO);
}

static int host_signal_install(int inherited) {
    struct { struct md_kernel_action action; uint64_t mask; } initial={0};
    /* Signal return and filter installation share immutable kernel inputs.
     * Prepare their owner before guest handlers can run, even without filters. */
    long result=md_adapter_readonly_install();
    if (!result) result=RAW4(rt_sigaction,SIGSYS,0,&initial.action,sizeof(uint64_t));
    if (!result) result=RAW4(rt_sigprocmask,SIG_SETMASK,0,&initial.mask,sizeof(uint64_t));
    if (!result) result=md_guest_buffer_control(MD_BUFFER_SIGNAL_ENABLE,(uintptr_t)&initial,sizeof(initial));
    if (result) return (int)result;
    struct md_kernel_action native={0};
    uint64_t mask=initial.mask&~(UINT64_C(1)<<(SIGSYS-1));
    result=RAW4(rt_sigaction,SIGSYS,&native,0,sizeof(uint64_t));
    if (!result) result=RAW4(rt_sigprocmask,SIG_SETMASK,&mask,0,sizeof(uint64_t));
    if (result) return (int)result;
    /* Exec resets signal dispositions, not the inherited seccomp program. */
    if (inherited) return 0;
    struct md_interception_program code;
    md_signal_program_build(&abi,&code);
    struct sock_fprog program={code.count,code.code};
    return (int)RAW3(seccomp,SECCOMP_SET_MODE_FILTER,0,&program);
}
int md_interception_install(int inherited,int observe_code_writes) {
    abi.observe_code_writes=observe_code_writes;
    abi.files=md_files.endpoint[0] ? MD_FILES_NAMESPACE
        : md_files.host_files==MD_HOST_NATIVE ? MD_FILES_NATIVE
        : md_files.host_files ? MD_FILES_HOST : MD_FILES_DIRECTORY;
    abi.host_policy=abi.files!=MD_FILES_NATIVE && md_host_logical_sigsys();
    long result=0;
    int listener = -1, capabilities=0;
    if (!inherited) {
        /* No possible FD is UINT_MAX. Distinguish a missing flag from a
         * missing syscall; a denied probe enables neither substitution. */
        long mark=abi.files==MD_FILES_NATIVE ? 0 : RAW3(close_range,UINT_MAX,UINT_MAX,CLOSE_RANGE_CLOEXEC);
        abi.range_fallback=mark==-EINVAL ? MD_INTERCEPTION_RANGE_MARK
            : mark==-ENOSYS ? MD_INTERCEPTION_RANGE_ALL : 0;
        struct md_interception_program code;
        md_interception_program_build(&abi,&code);
        struct sock_fprog program={code.count,code.code};
        result = RAW5(prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (!result) {
            result = RAW3(seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
            if (result >= 0) { listener = (int)result; result = 0; }
        }
    } else if (RAW1(prctl, PR_GET_SECCOMP) != SECCOMP_MODE_FILTER) result = -EINVAL;
    if (!result) {
        /* Reserve one guarded lease before a guest can lower RLIMIT_AS.
         * A listener handoff retry belongs to the same address space. */
        long stack=md_guest_stack_reserve();
        struct ready_reply reply=md_guest_ready(listener,md_files.endpoint,MD_INTERCEPTION_MAGIC,&abi,stack);
        if (listener>=0) {
            int channel=(int)reply.channel;
            if (reply.capabilities==-ENOSYS) {
                long n;
                do n=md_fs_send_fds(channel,"l",1,&listener,1); while (n==-EINTR);
                if (n==1) reply=md_guest_ready(listener,md_files.endpoint,MD_INTERCEPTION_MAGIC,&abi,stack);
                else reply.capabilities=n<0 ? n : -EIO;
            }
            RAW1(close,channel);
        }
        if (reply.capabilities<0) {
            if (listener>=0) RAW1(close,listener);
            return (int)reply.capabilities;
        }
        capabilities=(int)reply.capabilities;
        md_socket_address_order(!!(capabilities&MD_INTERCEPTION_ADDRESS_LENGTH_FIRST));
        /* Exec inherits the installed program. Reconstruct the same routes
         * without probing again under the new image's policy. */
        if (inherited) {
            abi.range_fallback=capabilities&(MD_INTERCEPTION_RANGE_MARK|MD_INTERCEPTION_RANGE_ALL);
            abi.observe_code_writes=!!(capabilities&MD_INTERCEPTION_CODE_WRITES);
        }
        /* Registration can be rearmed; an absent channel cannot. */
        if (capabilities&MD_INTERCEPTION_COOPERATIVE) result=md_cooperative_routes_init(&abi);
        if (!(capabilities&MD_INTERCEPTION_COOPERATIVE)
                || (capabilities&MD_INTERCEPTION_REGISTRATION_REVOKED)) md_cooperative_revoke();
    }
    if (!result && abi.files!=MD_FILES_NATIVE) md_fd_client_enable(!!abi.range_fallback);
    if (listener >= 0) RAW1(close, listener);
    if (!result) result=md_adapter_buffer_install();
    if (!result && (capabilities&MD_INTERCEPTION_HOST_POLICY)) result=host_signal_install(inherited);
    else if (!result && abi.files!=MD_FILES_NATIVE) (void)md_adapter_readonly_install();
    return result ? (int)result : capabilities;
}
