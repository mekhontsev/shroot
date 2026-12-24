#include "interception_sites.h"
#include "process_filter_program.h"
#include "identity_call.h"
#include "syscall_catalog.h"
#include <stddef.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>

void md_pid_filter_build(const struct md_interception_abi *abi,struct md_process_filter_program *out) {
    /* All selected calls share one return-site matcher. Leave unrelated
     * numbers eligible for the kernel's syscall-number-only allow cache. */
    enum { service=UINT8_MAX };
#define MATCH(value) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,value,service,0)
#define PROCESS(name) MATCH(SYS_##name),
    const struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        /* Only priority-inheritance operations carry host-interpreted TIDs. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_futex,0,9),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_STMT(BPF_ALU|BPF_AND|BPF_K,FUTEX_CMD_MASK),
        MATCH(FUTEX_LOCK_PI), MATCH(FUTEX_UNLOCK_PI), MATCH(FUTEX_TRYLOCK_PI),
        MATCH(FUTEX_WAIT_REQUEUE_PI), MATCH(FUTEX_CMP_REQUEUE_PI), MATCH(FUTEX_LOCK_PI2),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        PROCESS(getpid) PROCESS(gettid) PROCESS(getppid) PROCESS(set_tid_address)
        PROCESS(kill) PROCESS(tkill) PROCESS(tgkill) PROCESS(wait4) PROCESS(waitid)
        PROCESS(getpgid) PROCESS(getsid) PROCESS(setpgid) PROCESS(setsid)
        PROCESS(pidfd_open) PROCESS(pidfd_send_signal) PROCESS(rt_sigqueueinfo) PROCESS(rt_tgsigqueueinfo) PROCESS(rt_sigtimedwait)
        PROCESS(sched_getaffinity) PROCESS(sched_setaffinity) PROCESS(sched_getparam) PROCESS(sched_setparam)
        PROCESS(sched_getscheduler) PROCESS(sched_setscheduler) PROCESS(sched_getattr) PROCESS(sched_setattr)
        PROCESS(sched_rr_get_interval) PROCESS(get_robust_list) PROCESS(set_robust_list) PROCESS(prlimit64)
        PROCESS(ioprio_get) PROCESS(ioprio_set)
        PROCESS(process_vm_readv) PROCESS(process_vm_writev) PROCESS(kcmp)
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_ioctl,0,5),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        MATCH(TIOCGPGRP), MATCH(TIOCSPGRP), MATCH(TIOCGSID),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prctl,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        MATCH(PR_SET_CHILD_SUBREAPER), MATCH(PR_GET_CHILD_SUBREAPER),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
#undef PROCESS
#undef MATCH
    enum { count=sizeof(code)/sizeof(*code) };
    _Static_assert(count<UINT8_MAX && count+MD_SERVICE_RETURN_MAX<=MD_PROCESS_FILTER_INSTRUCTIONS,
        "PID filter capacity");
    for (unsigned i=0;i<count;++i) {
        out->code[i]=code[i];
        if (code[i].jt==service) out->code[i].jt=count-i-1;
    }
    out->count=count+md_service_return_program(abi,SECCOMP_RET_TRACE|MD_INTERCEPT_PROCESS,out->code+count);
}

/* The base program owns runtime checkpoints and all service sites. Only
 * ordinary calls change route when a host view can acquire virtual state. */
void md_view_filter_build(const struct md_interception_abi *abi,struct md_process_filter_program *out) {
#define SELECT(name) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##name,0,0),
    const struct sock_filter select[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        MD_FILE_ENTRY_CALLS(SELECT)
        MD_IDENTITY_READS(SELECT)
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
#undef SELECT
#define MARKER(field,symbol) {abi->field+4,-1,SECCOMP_RET_ALLOW},
    const struct md_interception_site services[]={
        MD_CHECKPOINT_SITES(MARKER)
        {abi->raw_gate,-1,SECCOMP_RET_ALLOW},{abi->watch_return,-1,SECCOMP_RET_ALLOW},
        {abi->task_return,-1,SECCOMP_RET_ALLOW},{abi->task_abort_return,-1,SECCOMP_RET_ALLOW},
        {abi->native_return,-1,SECCOMP_RET_ALLOW},{abi->adapter_native_return,-1,SECCOMP_RET_ALLOW}
    };
#undef MARKER
#define ID(name) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##name,0,1), \
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_IDENTITY),
    const struct sock_filter route[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        MD_IDENTITY_READS(ID)
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH)
    };
#undef ID
    enum { count=sizeof(select)/sizeof(*select), sites=sizeof(services)/sizeof(*services),
        tail=sizeof(route)/sizeof(*route) };
    _Static_assert(count+sites*5+tail<=MD_PROCESS_FILTER_INSTRUCTIONS,"host view filter capacity");
    for (unsigned i=0;i<count;++i) {
        out->code[i]=select[i];
        if (i && i+1<count) out->code[i].jt=count-i-1;
    }
    unsigned used=count+md_interception_sites(services,sites,out->code+count);
    for (unsigned i=0;i<tail;++i) out->code[used++]=route[i];
    out->count=used;
}
