#ifndef MD_INTERCEPTION_PROGRAM_H
#define MD_INTERCEPTION_PROGRAM_H
#include "interception.h"
#include "interception_sites.h"
#include "fd_filter_program.h"
#include "filesystem_ioctl.h"
#include "terminal_calls.h"
#include "descriptor_calls.h"
#include "file_calls.h"
#include "socket_calls.h"
#include "guest_domain.h"
#include "identity_call.h"
#include "linux_abi.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

enum { MD_INTERCEPTION_PROGRAM_INSTRUCTIONS=1024 };
struct md_interception_program {
    unsigned short count;
    struct sock_filter code[MD_INTERCEPTION_PROGRAM_INSTRUCTIONS];
};
enum { MD_SIGNAL_QUERY_INSTRUCTIONS=6+MD_SERVICE_RETURN_MAX };
static inline unsigned md_signal_query_program(const struct md_interception_abi *abi,
        uint32_t result,struct sock_filter *out) {
    if (!abi->host_policy) return 0;
    /* All three misses continue after the variable-length return-site matcher. */
    unsigned count=6+md_service_return_program(abi,result,out+6);
    out[0]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr));
    out[1]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigprocmask,0,count-2);
    out[2]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1]));
    out[3]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,count-4);
    out[4]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4);
    out[5]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,count-6);
    return count;
}
/* One definition for native installation and original-call continuation.
 * Reconstruct only on a cold USER_NOTIF CONTINUE, never on ordinary syscalls. */
static inline void md_interception_program_build(const struct md_interception_abi *abi,
        struct md_interception_program *out) {
    uintptr_t gate=abi->raw_gate,watch=abi->watch_return,capture=abi->capture_gate;
    uintptr_t task=abi->task_return,abort_task=abi->task_abort_return;
    uintptr_t admit=abi->buffer_admit,native=abi->native_return;
#define TRACE(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_DISPATCH),
#define OBSERVE(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_OBSERVE),
#define NATIVE(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#define DESCRIPTOR(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_FD),
#define BIRTH_CALLS DESCRIPTOR(clone) DESCRIPTOR(clone3)
#define EXEC_CALLS TRACE(execve) TRACE(execveat)
/* Match the kernel's int operand without rewriting the guest's registers. */
#define INT_ARGUMENT_RESULT(n, index, value, result) \
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 4), \
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[index])), \
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 1), \
            BPF_STMT(BPF_RET | BPF_K, result), \
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#define NATIVE_NULL_POINTER(n, index) \
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 6), \
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[index]) + 4), \
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3), \
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[index])), \
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1), \
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW), \
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        struct sock_filter prefix[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            /* Fixed-number service markers cannot alias these calls. Linux
             * can cache these decisions without reading IP or arguments;
             * later descriptor selectors and application filters still apply. */
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            /* Task-affine epoll registration borrows its auxiliary queue via
             * the already-admitted ctl call, preserving application policy. */
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_epoll_ctl,0,5),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(admit>>32),0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)admit,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            MD_DOMAIN_WAIT_CALLS(NATIVE)
            /* A blocking epoll wait can acquire virtual interests after it
             * starts. Admit its owner before sleeping, but leave zero-time
             * native probes and owned task/adapter calls in the kernel. */
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_epoll_pwait2,1,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_epoll_pwait,0,0)};
        const struct md_interception_site waits[]={
            {admit,-1,SECCOMP_RET_USER_NOTIF},{native,-1,SECCOMP_RET_ALLOW},
            {task,-1,SECCOMP_RET_ALLOW},{gate,-1,SECCOMP_RET_ALLOW}};
        struct sock_filter wait_tail[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_epoll_pwait2,3,0),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[3])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_READINESS),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            MD_DOMAIN_EXECUTION_CALLS(NATIVE)};
        const struct md_interception_site services[]={
#define MARKER(field,symbol) \
            {abi->field+4,-1,SECCOMP_RET_TRACE|MD_INTERCEPT_CHECKPOINT},
            MD_CHECKPOINT_SITES(MARKER)
#undef MARKER
            {abi->adapter_native_return,-1,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK},
            /* The operation owner has admitted this journaled native effect.
             * Do not maintain a second syscall policy at its execution gate. */
            {native,-1,SECCOMP_RET_ALLOW},
            /* Descriptor admission has no dependency on application prctl
             * policy. The installed chain must admit this exact service site. */
            {admit,SYS_gettid,SECCOMP_RET_USER_NOTIF},
            /* The private handoff checks the actual peer before sending.
             * Neither ordinary guest nor generic adapter sockets use it. */
#define INBOX(name) {abi->inbox_##name,SYS_##name,SECCOMP_RET_ALLOW},
            MD_INBOX_SITES(INBOX)
#undef INBOX
            /* Exact private-helper termination site. Its admitted service
             * policy must not strand the private file table because ordinary
             * guest exit is denied. Guest exits never use this site. */
            {abort_task,-1,SECCOMP_RET_KILL_THREAD},
            {task,SYS_gettid,SECCOMP_RET_USER_NOTIF},
            {task,-1,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK},
            /* Declared on the original listener; a later listenerless filter
             * cannot acquire or inherit USER_NOTIF delivery. */
            {watch,-1,SECCOMP_RET_USER_NOTIF},
            {capture,SYS_openat,SECCOMP_RET_TRACE|MD_INTERCEPT_CAPTURE}};
        /* Only kernels without a native range mark need to order live
         * flag readers. The adapter's own queries run inside that turn. */
        const struct sock_filter flag_read[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fcntl,0,7),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,F_GETFD,0,5),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(gate>>32),0,2),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)gate,1,0),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_FD)};
        struct sock_filter filter[]={
            /* Descriptor metadata must remain serviceable after an application
             * installs a higher-precedence filter or becomes nondumpable. */
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prctl, 0, 10),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_PID_SIGNAL_GROUP, 6, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_FD_CHANNEL, 5, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_BUFFER, 4, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_PROC_IMAGE, 3, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_SHM, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_IPC, 1, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_GUEST_MAP_IMAGE, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BIRTH_CALLS OBSERVE(chroot) OBSERVE(waitid) DESCRIPTOR(signalfd4)
            MD_FD_CLOSE_FILTER,
            MD_DOMAIN_FD_CALLS(DESCRIPTOR)
            /* Descriptor commands use the kernel's unsigned-int argument. */
#define FD_ARGUMENT(n, index, value) \
            INT_ARGUMENT_RESULT(n,index,value,SECCOMP_RET_TRACE | MD_INTERCEPT_FD)
            MD_DOMAIN_FD_ARGUMENTS(FD_ARGUMENT)
#undef FD_ARGUMENT
            /* No peer address or ancillary result needs adaptation. Provider
             * FD selectors retain virtual socket ownership, just as for IO. */
            NATIVE_NULL_POINTER(sendto,4) NATIVE_NULL_POINTER(recvfrom,4)
#undef NATIVE_NULL_POINTER
            NATIVE(read) NATIVE(write) NATIVE(readv) NATIVE(writev)
            NATIVE(pread64) NATIVE(pwrite64)
            /* Internal mappings, admitted regular-file cursors and descriptor
             * capacity use native resources, not a second guest operation. */
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(gate>>32),0,15),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)gate,0,13),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            NATIVE(mmap) NATIVE(munmap) NATIVE(mremap) NATIVE(mprotect)
            NATIVE(prlimit64) NATIVE(lseek)
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            /* Only a guest file view needs to observe every file mapping.
             * The provider selector still intercepts controlled descriptors. */
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mmap,0,6),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[3])),
            BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,MAP_FIXED,2,!md_guest_file_mappings(abi->files)),
            BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,MAP_ANONYMOUS,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_munmap,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mremap,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mprotect,0,4),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
            BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,PROT_EXEC|(abi->observe_code_writes ? PROT_WRITE : 0),0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            NATIVE(getpid) NATIVE(getppid) NATIVE(gettid)
            NATIVE(eventfd2) NATIVE(timerfd_create) NATIVE(timerfd_settime) NATIVE(timerfd_gettime)
            NATIVE(exit) NATIVE(exit_group) NATIVE(set_tid_address)
            /* Only guest-owned limits need adaptation; all other limits keep
             * their native behavior and application seccomp still takes precedence. */
#define LIMIT(n, index) \
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,5), \
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[index])), \
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,RLIMIT_NPROC,1,0), \
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,RLIMIT_NOFILE,0,1), \
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_IDENTITY), \
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            LIMIT(getrlimit,0) LIMIT(setrlimit,0) LIMIT(prlimit64,1)
#undef LIMIT
            MD_DOMAIN_KERNEL_CONTROL_CALLS(NATIVE)
#define KERNEL_ARGUMENT(n,index,value) INT_ARGUMENT_RESULT(n,index,value,SECCOMP_RET_ALLOW)
            MD_DOMAIN_KERNEL_INT_ARGUMENTS(KERNEL_ARGUMENT)
#undef KERNEL_ARGUMENT
            /* Report missing guest providers without exposing host resources.
             * Application ERRNO/TRAP/KILL filters still apply. */
#define UNAVAILABLE(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,1), \
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),
            MD_UNAVAILABLE_CALLS(UNAVAILABLE)
#undef UNAVAILABLE
        };
        const struct sock_filter carrier[]={
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            /* Already unconditional kernel operations in every domain. The
             * original call enters its adapter after guest policy admission;
             * admitted service gates do not repeat the guest program. */
            MD_GATE_TRANSPORT_CALLS(NATIVE)
            /* The filesystem owner has already selected the native effect.
             * Reentering the supervisor cannot add another policy decision. */
            MD_GATE_FILE_EFFECT_CALLS(NATIVE)
            /* Only the admitted raw gate can wake the native control owner;
             * application signal sends still pass through the signal owner. */
            NATIVE(rt_tgsigqueueinfo)
            /* These admitted internal queries request native metadata/paths,
             * never logical guest metadata. */
            NATIVE(fstat) NATIVE(readlinkat)
            /* The adapter requests the carrier's native state after original
             * guest-policy admission. These queries neither mutate slots nor
             * require an exit observer. Match the kernel's command width. */
#define NATIVE_QUERY(name,value) INT_ARGUMENT_RESULT(name,1,value,SECCOMP_RET_ALLOW)
            MD_DESCRIPTOR_SERVICE_QUERIES(NATIVE_QUERY)
#undef NATIVE_QUERY
            /* Immutable properties of the underlying socket. Peer credentials,
             * pending errors and protocol-specific options keep their owners. */
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getsockopt,0,8),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SOL_SOCKET,0,5),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SO_DOMAIN,2,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SO_TYPE,1,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SO_COOKIE,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            /* Runtime transport validates its native peer identity; guest
             * credential queries use their original SVC, never this gate. */
            NATIVE(getuid) NATIVE(geteuid) NATIVE(getgid) NATIVE(getegid)
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chdir, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_CWD),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fchdir, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_CWD),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_EXEC),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execveat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_EXEC),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_NATIVE)
        };
        enum { carrier_count=sizeof(carrier)/sizeof(*carrier) };
        _Static_assert(carrier_count+2<=255,"carrier branch capacity");
        const struct sock_filter site[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(gate>>32),0,carrier_count+2),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)gate,0,carrier_count)
        };
        const struct sock_filter guest[]={
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            TRACE(uname) TRACE(sethostname) TRACE(setdomainname) TRACE(reboot)
#define IDENTITY(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_IDENTITY),
            MD_IDENTITY_CONTROL(IDENTITY)
#define VIEW(n,kind) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,1), \
            BPF_STMT(BPF_RET|BPF_K,abi->files==MD_FILES_HOST ? SECCOMP_RET_ALLOW : SECCOMP_RET_TRACE|kind),
#define VIEW_ID(n) VIEW(n,MD_INTERCEPT_IDENTITY)
#define VIEW_ENTRY(n) VIEW(n,MD_INTERCEPT_DISPATCH)
            MD_IDENTITY_READS(VIEW_ID)
            MD_FILE_ENTRY_CALLS(VIEW_ENTRY)
#undef VIEW_ENTRY
#undef VIEW_ID
#undef VIEW
            TRACE(shmget) TRACE(shmat) TRACE(shmdt) TRACE(shmctl)
            TRACE(semget) TRACE(semctl) TRACE(semop) TRACE(semtimedop)
            TRACE(msgget) TRACE(msgctl) TRACE(msgsnd) TRACE(msgrcv)
#undef IDENTITY
            OBSERVE(unshare) OBSERVE(setns) OBSERVE(get_robust_list)
            /* Managed registration must reach the same owner as the query
             * even when the host permits the call. A logical PID namespace
             * selects both operations independently in the PID filter. */
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_set_robust_list,0,1),
            BPF_STMT(BPF_RET|BPF_K,abi->host_policy ? SECCOMP_RET_TRACE|MD_INTERCEPT_OBSERVE : SECCOMP_RET_ALLOW),
            OBSERVE(seccomp)
#define NOTIFY(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,1), \
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            MD_FS_NOTIFICATION_CALLS(NOTIFY)
#undef NOTIFY
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prctl, 0, 8),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECCOMP, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_OBSERVE),
            /* The kernel's saved auxv describes the bootstrap, not the guest image. */
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_GET_DUMPABLE, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MD_PR_GET_AUXV, 1, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_DUMPABLE, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | MD_INTERCEPT_IDENTITY),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            MD_FILE_VIEW_CALLS(TRACE)
            TRACE(inotify_init1) TRACE(inotify_rm_watch)
            TRACE(recvmmsg)
            MD_SOCKET_CALLS(TRACE)
            EXEC_CALLS
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_ioctl,1,0),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
            BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,MD_IOCTL_DIRECTION_MASK,1,0),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE),
            /* Global command owners are independent of the FD. For other
             * driver requests, object selectors retain virtual controls. */
#define OWNED_IOCTL(command) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,command,0,1), \
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE),
            MD_FILESYSTEM_METADATA_COMMANDS(OWNED_IOCTL)
            MD_TERMINAL_ATTRIBUTE_COMMANDS(OWNED_IOCTL)
#undef OWNED_IOCTL
            /* A plain-directory launch can enter a restricted proc root.
             * Its domain decides which inherited descriptor calls remain legal. */
            BPF_STMT(BPF_RET|BPF_K,abi->files==MD_FILES_NAMESPACE ? SECCOMP_RET_ALLOW
                : SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE)
        };
    for (unsigned i=0;i<3;++i) out->code[i]=prefix[i];
    if (abi->files==MD_FILES_NATIVE) {
        /* Only markers, task replay, loan retirement, helper exit and image
         * replacement use service sites. Keep ordinary IO cacheable by nr. */
        const unsigned sites[]={SYS_gettid,SYS_getpid,SYS_close,SYS_close_range,
            SYS_exit,SYS_execve,SYS_execveat};
        const struct sock_filter follow[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BIRTH_CALLS
            /* Control requests belong to the bootstrap, not to host prctl. */
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prctl,0,10),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(gate>>32),0,7),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)gate,0,5),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MD_GUEST_BUFFER,2,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MD_GUEST_MAP_IMAGE,1,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MD_GUEST_FD_CHANNEL,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        const struct md_interception_site replacement[]={
            {gate,SYS_execve,SECCOMP_RET_TRACE|MD_INTERCEPT_EXEC},
            {gate,SYS_execveat,SECCOMP_RET_TRACE|MD_INTERCEPT_EXEC}};
        const struct sock_filter finish[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            EXEC_CALLS
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        enum { service_count=sizeof(services)/sizeof(*services),
            effect_count=sizeof(replacement)/sizeof(*replacement), start=sizeof(follow)/sizeof(*follow),
            checks=sizeof(sites)/sizeof(*sites), tail=sizeof(finish)/sizeof(*finish) };
        _Static_assert(3+start+checks+1+7*(service_count+effect_count)+tail<=MD_INTERCEPTION_PROGRAM_INSTRUCTIONS,
            "native interception filter capacity");
        unsigned used=3;
        for (unsigned i=0;i<start;++i) out->code[used++]=follow[i];
        for (unsigned i=0;i<checks;++i)
            out->code[used++]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,sites[i],checks-i,0);
        out->code[used++]=(struct sock_filter)BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
        used+=md_interception_sites(services,service_count,out->code+used);
        used+=md_interception_sites(replacement,effect_count,out->code+used);
        for (unsigned i=0;i<tail;++i) out->code[used++]=finish[i];
        out->count=used;
        return;
    }
#undef INT_ARGUMENT_RESULT
#undef BIRTH_CALLS
#undef EXEC_CALLS
#undef TRACE
#undef OBSERVE
#undef NATIVE
#undef DESCRIPTOR

    _Static_assert((sizeof(prefix)+sizeof(wait_tail)+sizeof(flag_read)+sizeof(filter)
            +sizeof(site)+sizeof(carrier)+sizeof(guest))/sizeof(*filter)
        +7*(sizeof(waits)/sizeof(*waits)+sizeof(services)/sizeof(*services))
        +MD_SIGNAL_QUERY_INSTRUCTIONS<=MD_INTERCEPTION_PROGRAM_INSTRUCTIONS,"interception filter capacity");
    _Static_assert(5*sizeof(services)/sizeof(*services)<256,"service group branch capacity");
    unsigned query=md_signal_query_program(abi,SECCOMP_RET_USER_NOTIF,out->code+3);
    unsigned used=3+query;
    for (unsigned i=3;i<sizeof(prefix)/sizeof(*prefix);++i) out->code[used++]=prefix[i];
    unsigned wait_branch=used-1;
    unsigned wait_count=md_interception_sites(waits,sizeof(waits)/sizeof(*waits),out->code+used);
    out->code[wait_branch].jf=wait_count+6;
    used+=wait_count;
    for (unsigned i=0;i<sizeof(wait_tail)/sizeof(*wait_tail);++i) out->code[used++]=wait_tail[i];
    used+=md_interception_sites(services,sizeof(services)/sizeof(*services),out->code+used);
    if (abi->range_fallback)
        for (unsigned i=0;i<sizeof(flag_read)/sizeof(*flag_read);++i) out->code[used++]=flag_read[i];
    for (unsigned i=0;i<sizeof(filter)/sizeof(*filter);++i) out->code[used++]=filter[i];
    for (unsigned i=0;i<sizeof(site)/sizeof(*site);++i) out->code[used++]=site[i];
    for (unsigned i=0;i<carrier_count;++i) out->code[used++]=carrier[i];
    for (unsigned i=0;i<sizeof(guest)/sizeof(*guest);++i) out->code[used++]=guest[i];
    out->count=used;
}
static inline void md_signal_program_build(const struct md_interception_abi *abi,
        struct md_interception_program *out) {
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_signalfd4,39,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigaction,38,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigprocmask,37,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigpending,36,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigreturn,35,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigtimedwait,34,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_rt_sigsuspend,33,0),
#define MASKED_WAIT(n,arg,remaining) \
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##n,0,7), \
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[arg])), \
        BPF_STMT(BPF_MISC|BPF_TAX,0), \
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[arg])+4), \
        BPF_STMT(BPF_ALU|BPF_OR|BPF_X,0), \
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,1), \
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW), \
        BPF_STMT(BPF_JMP|BPF_JA,remaining),
        MASKED_WAIT(ppoll,3,25)
        MASKED_WAIT(pselect6,5,17)
        MASKED_WAIT(epoll_pwait,4,9)
        MASKED_WAIT(epoll_pwait2,4,1)
#undef MASKED_WAIT
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};

    unsigned query=md_signal_query_program(abi,SECCOMP_RET_ALLOW,out->code);
    out->count=sizeof(code)/sizeof(*code)+query;
    for (unsigned i=0;i<sizeof(code)/sizeof(*code);++i) out->code[i+query]=code[i];
    out->count+=md_service_return_program(abi,SECCOMP_RET_TRACE|MD_INTERCEPT_SIGNAL,out->code+out->count);
}
#endif
