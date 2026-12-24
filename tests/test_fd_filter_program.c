#define _GNU_SOURCE
#include "fd_filter_program.h"
#include "process_filter_program.h"
#include "interception.h"
#include "interception_route.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/seccomp.h>
#include <linux/futex.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

static void robust_routing(struct md_interception_routes *routes,struct md_interception_abi abi) {
    /* A managed registration cannot rely on a host SIGSYS for set while
     * answering get from the supervisor's record. Check without host policy
     * enforcement, including a kernel that accepts both operations. */
    for (unsigned managed=0;managed<2;++managed) {
        abi.host_policy=managed;
        assert(!md_interception_routes_init(routes,&abi));
        const struct md_fd_selector_view empty={0};
        const struct sock_fprog filter={routes->base.count,routes->base.code};
        const int calls[]={SYS_set_robust_list,SYS_get_robust_list};
        for (unsigned i=0;i<2;++i) {
            struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.nr=calls[i],
                .instruction_pointer=0x4010000004};
            uint32_t expected=managed || call.nr==SYS_get_robust_list
                ? SECCOMP_RET_TRACE|MD_INTERCEPT_OBSERVE : SECCOMP_RET_ALLOW;
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result) && result==expected);
            assert(!md_interception_routes_eval(routes,&empty,0,&call,&result) && result==expected);
            assert(!md_interception_routes_eval(routes,&empty,MD_ROUTE_PID,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_PROCESS));
        }
    }
    puts("PASS robust routes: managed registration and query share an owner independently of host traps");
}

static void file_mapping_routes(struct md_interception_routes *routes,struct md_interception_abi abi) {
    const enum md_file_scope scopes[]={MD_FILES_DIRECTORY,MD_FILES_NAMESPACE,MD_FILES_HOST};
    struct md_fd_selector_view view={.active=1U<<MD_FD_SELECTOR_PROC};
    view.bits[MD_FD_SELECTOR_PROC][0]=1U<<7;
    for (unsigned i=0;i<sizeof(scopes)/sizeof(*scopes);++i) {
        abi.files=scopes[i];
        assert(!md_interception_routes_init(routes,&abi));
        struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.nr=SYS_mmap,
            .instruction_pointer=0x4010000004,.args={0,4096,PROT_READ,MAP_PRIVATE,8,0}};
        uint32_t result;
        assert(!md_interception_routes_eval(routes,&view,0,&call,&result));
        assert(result==(abi.files==MD_FILES_HOST ? SECCOMP_RET_ALLOW : SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY));
        call.args[3]|=MAP_FIXED;
        assert(!md_interception_routes_eval(routes,&view,0,&call,&result));
        assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY));
        call.args[3]=MAP_SHARED; call.args[4]=7;
        assert(!md_interception_routes_eval(routes,&view,0,&call,&result));
        assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_PROC));
        call.args[3]|=MAP_ANONYMOUS;
        assert(!md_interception_routes_eval(routes,&view,0,&call,&result) && result==SECCOMP_RET_ALLOW);
    }
}

static void host_view_routes(struct md_interception_routes *routes,struct md_interception_abi abi) {
    const struct md_fd_selector_view empty={0};
    const int names[]={SYS_mkdirat,SYS_unlinkat,SYS_mknodat,SYS_symlinkat,
        SYS_renameat,SYS_renameat2,SYS_lsetxattr,SYS_lremovexattr};
    const int ids[]={SYS_getuid,SYS_getgid,SYS_geteuid,SYS_getegid};
    const enum md_file_scope scopes[]={MD_FILES_HOST,MD_FILES_DIRECTORY,MD_FILES_NAMESPACE};
    for (unsigned i=0;i<sizeof(scopes)/sizeof(*scopes);++i) {
        abi.files=scopes[i];
        assert(!md_interception_routes_init(routes,&abi));
        struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.instruction_pointer=0x4010000004};
        uint32_t result;
        for (unsigned k=0;k<sizeof(names)/sizeof(*names);++k) {
            call.nr=names[k];
            assert(!md_interception_routes_eval(routes,&empty,0,&call,&result));
            assert(result==(abi.files==MD_FILES_HOST ? SECCOMP_RET_ALLOW : SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH));
            assert(!md_interception_routes_eval(routes,&empty,MD_ROUTE_HOST_VIEW|MD_ROUTE_PID,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH));
        }
        for (unsigned k=0;k<sizeof(ids)/sizeof(*ids);++k) {
            call.nr=ids[k];
            assert(!md_interception_routes_eval(routes,&empty,0,&call,&result));
            assert(result==(abi.files==MD_FILES_HOST ? SECCOMP_RET_ALLOW : SECCOMP_RET_TRACE|MD_INTERCEPT_IDENTITY));
            assert(!md_interception_routes_eval(routes,&empty,MD_ROUTE_HOST_VIEW|MD_ROUTE_PID,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_IDENTITY));
        }
        call.instruction_pointer=abi.svc_return+4;
        assert(!md_interception_routes_eval(routes,&empty,MD_ROUTE_HOST_VIEW,&call,&result));
        assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_CHECKPOINT));
        call.instruction_pointer=abi.raw_gate;
        assert(!md_interception_routes_eval(routes,&empty,MD_ROUTE_HOST_VIEW,&call,&result));
        assert(result==SECCOMP_RET_ALLOW);
        call.instruction_pointer=0x4010000004;
        call.nr=SYS_openat;
        assert(!md_interception_routes_eval(routes,&empty,0,&call,&result) && result==SECCOMP_RET_USER_NOTIF);
        call.nr=SYS_linkat; call.args[4]=AT_SYMLINK_FOLLOW;
        assert(!md_interception_routes_eval(routes,&empty,0,&call,&result)
            && result==(SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH));
    }
}
static void native_routes(struct md_interception_abi abi) {
    abi.files=MD_FILES_NATIVE;
    abi.host_policy=0;
    struct md_interception_program code;
    md_interception_program_build(&abi,&code);
    struct sock_fprog program={code.count,code.code};
    struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.instruction_pointer=0x4010000004};
    uint32_t result;
    for (int nr=0;nr<512;++nr) {
        call.nr=nr;
        unsigned expected=nr==SYS_execve || nr==SYS_execveat ? SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH
            : nr==SYS_clone || nr==SYS_clone3 ? SECCOMP_RET_TRACE|MD_INTERCEPT_FD : SECCOMP_RET_ALLOW;
        assert(!md_seccomp_program_eval(&program,&call,&result) && result==expected);
    }
    const int direct[]={SYS_openat,SYS_fstat,SYS_newfstatat,SYS_statx,SYS_getuid,SYS_read,
        SYS_write,SYS_getdents64,SYS_futex,SYS_rt_sigaction,SYS_seccomp,SYS_mmap};
    for (unsigned i=0;i<sizeof(direct)/sizeof(*direct);++i) {
        assert(!md_seccomp_program_constant(&program,direct[i],call.arch,&result));
        assert(result==SECCOMP_RET_ALLOW);
    }
    call.nr=SYS_prctl;
    call.args[0]=MD_GUEST_BUFFER;
    assert(!md_seccomp_program_eval(&program,&call,&result) && result==SECCOMP_RET_ALLOW);
    call.instruction_pointer=abi.raw_gate;
    assert(!md_seccomp_program_eval(&program,&call,&result) && result==SECCOMP_RET_USER_NOTIF);
    call.nr=SYS_execve;
    assert(!md_seccomp_program_eval(&program,&call,&result) && result==(SECCOMP_RET_TRACE|MD_INTERCEPT_EXEC));
    call.instruction_pointer=abi.task_return;
    call.nr=SYS_close;
    assert(!md_seccomp_program_eval(&program,&call,&result) && result==(SECCOMP_RET_TRACE|MD_INTERCEPT_TASK));
    call.instruction_pointer=abi.ready+4;
    call.nr=SYS_gettid;
    assert(!md_seccomp_program_eval(&program,&call,&result) && result==(SECCOMP_RET_TRACE|MD_INTERCEPT_CHECKPOINT));
    call.arch=0;
    assert(!md_seccomp_program_eval(&program,&call,&result) && result==SECCOMP_RET_KILL_PROCESS);
}
static void routing_contract(void) {
    static struct md_interception_routes routes;
    struct md_interception_abi abi={.raw_gate=0x2010000000,.watch_return=0x2010000010,
        .task_return=0x2010000020,.native_return=0x2010000030,.adapter_native_return=0x2010000040,.ready=0x2010000100,
        .buffer_admit=0x2010000200,.svc_return=0x2010000300,.host_policy=1,.files=MD_FILES_NAMESPACE};
    robust_routing(&routes,abi);
    file_mapping_routes(&routes,abi);
    host_view_routes(&routes,abi);
    native_routes(abi);
    assert(!md_interception_routes_init(&routes,&abi));
    const int checkpoints[]={SYS_gettid,SYS_getpid,SYS_getuid,SYS_geteuid,SYS_getgid,SYS_getegid,SYS_getppid};
    struct sock_fprog base={routes.base.count,routes.base.code};
    for (unsigned writes=0;writes<2;++writes) {
        struct md_interception_abi launch=abi;
        launch.observe_code_writes=writes;
        struct md_interception_program code;
        md_interception_program_build(&launch,&code);
        struct sock_fprog kernel={code.count,code.code};
        for (unsigned prot=0;prot<8;++prot) {
            struct seccomp_data call={.nr=SYS_mprotect,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=0x4010000004,.args={0x400000,1,prot}};
            uint32_t result;
            assert(!md_seccomp_program_eval(&kernel,&call,&result));
            assert(result==((prot&PROT_EXEC || (writes && (prot&PROT_WRITE))) ?
                SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY : SECCOMP_RET_ALLOW));
            call.instruction_pointer=abi.raw_gate;
            assert(!md_seccomp_program_eval(&kernel,&call,&result) && result==SECCOMP_RET_ALLOW);
        }
    }
    for (unsigned nr=0;nr<512;++nr) {
        struct seccomp_data call={.nr=nr,.arch=AUDIT_ARCH_AARCH64,
            .instruction_pointer=abi.native_return,.args={3,4,5,(uint64_t)-1,0,8}};
        uint32_t result;
        assert(!md_seccomp_program_eval(&base,&call,&result));
        assert(result==SECCOMP_RET_ALLOW);
    }
    for (unsigned i=0;i<sizeof(checkpoints)/sizeof(*checkpoints);++i) {
        struct seccomp_data call={.nr=checkpoints[i],.arch=AUDIT_ARCH_AARCH64,
            .instruction_pointer=abi.svc_return+4};
        uint32_t result;
        assert(!md_seccomp_program_eval(&base,&call,&result));
        assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_CHECKPOINT));
    }
    struct md_fd_filter_gates gates=md_fd_filter_runtime_gates(&abi);
    struct md_fd_selector_view drivers={.active=1u<<MD_FD_SELECTOR_IOCTL};
    drivers.bits[MD_FD_SELECTOR_IOCTL][0]=1u<<7;
    struct seccomp_data ioctl_call={.nr=SYS_ioctl,.arch=AUDIT_ARCH_AARCH64,
        .instruction_pointer=0x4010000004};
    const unsigned driver=_IOWR('z',19,uint64_t);
    struct md_interception_abi directory=abi;
    directory.files=MD_FILES_DIRECTORY;
    struct md_interception_program plain;
    md_interception_program_build(&directory,&plain);
    struct sock_fprog directory_filter={plain.count,plain.code};
    ioctl_call.args[1]=driver;
    uint32_t restricted_route;
    assert(!md_seccomp_program_eval(&directory_filter,&ioctl_call,&restricted_route));
    assert(restricted_route==(SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE));
    const struct { unsigned cmd,fd,decision; } ioctls[]={
        {driver,8,SECCOMP_RET_ALLOW},{driver,7,SECCOMP_RET_TRACE|MD_INTERCEPT_PROC},
        {driver,7+MD_FD_SELECTOR_MASK+1,SECCOMP_RET_TRACE|MD_INTERCEPT_PROC},
        {FS_IOC_GETFLAGS,8,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE},
        {TCSETSW2,8,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE},
        {FIOCLEX,7,SECCOMP_RET_TRACE|MD_INTERCEPT_FD},
        {TIOCGPTPEER,8,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE},
        {FIONBIO,7,SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE}};
    for (unsigned i=0;i<sizeof(ioctls)/sizeof(*ioctls);++i) {
        ioctl_call.args[0]=ioctls[i].fd;
        ioctl_call.args[1]=(UINT64_C(1)<<32)|ioctls[i].cmd;
        uint32_t actual;
        assert(!md_interception_routes_eval(&routes,&drivers,0,&ioctl_call,&actual));
        assert(actual==ioctls[i].decision);
    }
    for (unsigned selected_queue=0;selected_queue<2;++selected_queue) {
        struct md_fd_selector_view view={.active=selected_queue ? 1u<<MD_FD_SELECTOR_EPOLL : 0};
        view.bits[MD_FD_SELECTOR_EPOLL][3/64]=UINT64_C(1)<<(3%64);
        struct seccomp_data probe={.nr=SYS_epoll_pwait,.arch=AUDIT_ARCH_AARCH64,
            .instruction_pointer=0x4010000004,.args={3,0x1000,1,0,0,8}};
        uint32_t result;
        assert(!md_interception_routes_eval(&routes,&view,MD_ROUTE_SIGNALS,&probe,&result));
        assert(result==(selected_queue ? SECCOMP_RET_TRACE|MD_INTERCEPT_READINESS : SECCOMP_RET_ALLOW));
        probe.args[3]=(uint64_t)-1;
        assert(!md_interception_routes_eval(&routes,&view,MD_ROUTE_SIGNALS,&probe,&result));
        assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_READINESS));
    }
    const int selected[]={3,190,511};
    for (unsigned receive=0;receive<2;++receive) for (unsigned controlled=0;controlled<2;++controlled)
        for (unsigned address=0;address<3;++address) {
            struct md_fd_selector_view view={.active=controlled ? 1u<<MD_FD_SELECTOR_PROC : 0};
            view.bits[MD_FD_SELECTOR_PROC][190/64]=UINT64_C(1)<<(190%64);
            struct seccomp_data call={.nr=receive ? SYS_recvfrom : SYS_sendto,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=0x4010000004,.args={190,0,1,MSG_DONTWAIT,address==2 ? UINT64_C(1)<<32 : address,0}};
            uint32_t result;
            assert(!md_interception_routes_eval(&routes,&view,0,&call,&result));
            assert(result==(controlled || address ? SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH : SECCOMP_RET_ALLOW));
            call.instruction_pointer=abi.adapter_native_return;
            assert(!md_interception_routes_eval(&routes,&view,0,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_TASK));
        }
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) for (unsigned all=0;all<2;++all) {
        struct md_fd_selector_view view={.active=1u<<kind,.all=all ? 1u<<kind : 0};
        struct md_fd_filter_program programs[3];
        unsigned count=all ? 1 : 3;
        for (unsigned i=0;i<count;++i) {
            int fd=all ? -1 : selected[i];
            assert(!md_fd_filter_build(kind,fd,&gates,&programs[i]));
            if (!all) view.bits[kind][fd/64]|=UINT64_C(1)<<(fd%64);
        }
        struct md_interception_route_view published={0};
        md_interception_route_publish(&published,&view,MD_ROUTE_PID|MD_ROUTE_SIGNALS);
        for (unsigned nr=0;nr<512;++nr) for (unsigned position=0;position<6;++position)
            for (unsigned site=0;site<3;++site) {
                struct seccomp_data call={.nr=nr,.arch=AUDIT_ARCH_AARCH64,
                    .instruction_pointer=site==0 ? 0x4010000004 : site==1 ? abi.raw_gate : abi.raw_gate+4,
                    .args={67,F_DUPFD,67,PROT_WRITE,67,67}};
                call.args[position]=position&1 ? UINT64_C(0xffffffff000001ff) : 190+512;
                uint32_t expected,next,actual;
                struct sock_fprog p={routes.base.count,routes.base.code};
                assert(!md_seccomp_program_eval(&p,&call,&expected));
                for (unsigned i=0;i<count;++i) {
                    p=(struct sock_fprog){programs[i].count,programs[i].code};
                    assert(!md_seccomp_program_eval(&p,&call,&next));
                    expected=md_seccomp_policy_merge(expected,next);
                }
                p=(struct sock_fprog){routes.pid.count,routes.pid.code};
                assert(!md_seccomp_program_eval(&p,&call,&next));
                expected=md_seccomp_policy_merge(expected,next);
                p=(struct sock_fprog){routes.signals.count,routes.signals.code};
                assert(!md_seccomp_program_eval(&p,&call,&next));
                expected=md_seccomp_policy_merge(expected,next);
                assert(!md_interception_route_eval(&routes,&published,&call,&actual));
                assert(actual==expected);
            }
    }
    puts("PASS local routing: exact kernel programs, sparse/all FD classes, alternate arguments, PID and signal selectors");
}
static unsigned evaluate_program(const struct sock_filter *code,unsigned count,
        const struct seccomp_data *d,unsigned *reads) {
    unsigned a=0,x=0;
    for (unsigned pc=0,steps=0;pc<count && steps++<count;++pc) {
        const struct sock_filter *i=&code[pc];
        switch (i->code) {
        case BPF_LD|BPF_W|BPF_ABS:
            assert(i->k<=sizeof(*d)-sizeof(a) && !(i->k&3));
            if (reads && i->k!=offsetof(struct seccomp_data,nr)
                    && i->k!=offsetof(struct seccomp_data,arch)) ++*reads;
            memcpy(&a,(const char *)d+i->k,sizeof(a)); break;
        case BPF_ALU|BPF_AND|BPF_K: a&=i->k; break;
        case BPF_ALU|BPF_OR|BPF_K: a|=i->k; break;
        case BPF_LDX|BPF_IMM: x=i->k; break;
        case BPF_MISC|BPF_TXA: a=x; break;
        case BPF_JMP|BPF_JEQ|BPF_K: pc+=a==i->k ? i->jt : i->jf; break;
        case BPF_JMP|BPF_JGT|BPF_K: pc+=a>i->k ? i->jt : i->jf; break;
        case BPF_JMP|BPF_JSET|BPF_K: pc+=a&i->k ? i->jt : i->jf; break;
        case BPF_JMP|BPF_JA: pc+=i->k; break;
        case BPF_RET|BPF_K: return i->k;
        case BPF_RET|BPF_A: return a;
        default: assert(!"unexpected FD filter instruction");
        }
    }
    assert(!"FD filter did not terminate"); return 0;
}
static unsigned evaluate_reads(const struct md_fd_filter_program *p,const struct seccomp_data *d,unsigned *reads) {
    return evaluate_program(p->code,p->count,d,reads);
}
static unsigned evaluate(const struct md_fd_filter_program *p,const struct seccomp_data *d) {
    return evaluate_reads(p,d,NULL);
}
static void instruction_accounting(void) {
    struct md_fd_filter_program p={.count=6,.code={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,UINT32_C(0x80000000),1,2),
        BPF_STMT(BPF_JMP|BPF_JA,2),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE)}};
    assert(md_fd_filter_instructions(&p)==14);
    p.code[1].k=0;
    assert(md_fd_filter_instructions(&p)==13);
    p.code[1].jt=0;
    assert(md_fd_filter_instructions(&p)==12);
    p.code[1].code=BPF_JMP|BPF_JSET|BPF_K;
    assert(md_fd_filter_instructions(&p)==13);
}
static int pid_sensitive(const struct seccomp_data *d) {
    switch (d->nr) {
    case SYS_getpid: case SYS_gettid: case SYS_getppid: case SYS_set_tid_address:
    case SYS_kill: case SYS_tkill: case SYS_tgkill: case SYS_wait4: case SYS_waitid:
    case SYS_getpgid: case SYS_getsid: case SYS_setpgid: case SYS_setsid:
    case SYS_pidfd_open: case SYS_pidfd_send_signal: case SYS_rt_sigqueueinfo:
    case SYS_rt_tgsigqueueinfo: case SYS_rt_sigtimedwait:
    case SYS_sched_getaffinity: case SYS_sched_setaffinity: case SYS_sched_getparam:
    case SYS_sched_setparam: case SYS_sched_getscheduler: case SYS_sched_setscheduler:
    case SYS_sched_getattr: case SYS_sched_setattr: case SYS_sched_rr_get_interval:
    case SYS_get_robust_list: case SYS_set_robust_list: case SYS_prlimit64: case SYS_ioprio_get: case SYS_ioprio_set:
    case SYS_process_vm_readv: case SYS_process_vm_writev: case SYS_kcmp: return 1;
    case SYS_ioctl:
        return (unsigned)d->args[1]==TIOCGPGRP || (unsigned)d->args[1]==TIOCSPGRP
            || (unsigned)d->args[1]==TIOCGSID;
    case SYS_prctl:
        return (unsigned)d->args[0]==PR_SET_CHILD_SUBREAPER || (unsigned)d->args[0]==PR_GET_CHILD_SUBREAPER;
    case SYS_futex:
        switch ((unsigned)d->args[1]&FUTEX_CMD_MASK) {
        case FUTEX_LOCK_PI: case FUTEX_UNLOCK_PI: case FUTEX_TRYLOCK_PI:
        case FUTEX_WAIT_REQUEUE_PI: case FUTEX_CMP_REQUEUE_PI: case FUTEX_LOCK_PI2: return 1;
        }
    }
    return 0;
}
static void service_filters(void) {
    /* Equal low words in different regions, a boundary crossing, and the
     * normal compact PIE layout must all select only the exact sites. */
    const uintptr_t sites[][4]={
        {0x2010000010,0x2110000010,0x2210000010,0x2310000010},
        {0x20fffffff0,0x2100000010,0x20fffffff8,0x2100000020},
        {0x2010000010,0x2010000020,0x2010000030,0x2010000040}
    };
    unsigned split_pid=0,split_signal=0;
    for (unsigned layout=0;layout<sizeof(sites)/sizeof(*sites);++layout) {
        const uintptr_t *s=sites[layout];
        struct md_interception_abi abi={.raw_gate=s[0],.task_return=s[1],.native_return=s[2],
            .adapter_native_return=s[3],.host_policy=1};
        struct md_process_filter_program pid;
        struct md_interception_program signals;
        md_pid_filter_build(&abi,&pid);
        md_signal_program_build(&abi,&signals);
        struct sock_filter query[MD_SIGNAL_QUERY_INSTRUCTIONS+1];
        unsigned count=md_signal_query_program(&abi,SECCOMP_RET_USER_NOTIF,query);
        assert(count<=MD_SIGNAL_QUERY_INSTRUCTIONS);
        query[count++]=(struct sock_filter)BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
        for (unsigned i=0;i<4;++i) for (unsigned adjacent=0;adjacent<2;++adjacent) {
            struct seccomp_data d={.nr=SYS_getpid,.instruction_pointer=s[i]+4*adjacent};
            assert(evaluate_program(pid.code,pid.count,&d,NULL)==(adjacent ?
                SECCOMP_RET_TRACE|MD_INTERCEPT_PROCESS : SECCOMP_RET_ALLOW));
            d.nr=SYS_rt_sigprocmask;
            assert(evaluate_program(query,count,&d,NULL)==(adjacent ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_ALLOW));
            assert(evaluate_program(signals.code,signals.count,&d,NULL)==SECCOMP_RET_ALLOW);
            for (unsigned half=0;half<2;++half) {
                d.args[1]=UINT64_C(1)<<(32*half);
                assert(evaluate_program(query,count,&d,NULL)==SECCOMP_RET_ALLOW);
                assert(evaluate_program(signals.code,signals.count,&d,NULL)==(adjacent ?
                    SECCOMP_RET_TRACE|MD_INTERCEPT_SIGNAL : SECCOMP_RET_ALLOW));
            }
            d.nr=SYS_gettid;
            unsigned reads=0;
            assert(evaluate_program(signals.code,signals.count,&d,&reads)==SECCOMP_RET_ALLOW && !reads);
        }
        printf("service filter layout %u: pid=%u signals=%u query=%u\n",layout,pid.count,signals.count,count-1);
        if (!layout) { split_pid=pid.count; split_signal=signals.count; }
        else assert(pid.count<split_pid && signals.count<split_signal);
    }
}
static void pid_filter(void) {
    struct md_process_filter_program p;
    const uintptr_t gate=UINT64_C(0x2012345678),task=UINT64_C(0x3012345698),native=UINT64_C(0x40123456a8);
    const uintptr_t adapter=UINT64_C(0x50123456b8);
    struct md_interception_abi abi={.raw_gate=gate,.task_return=task,.native_return=native,.adapter_native_return=adapter};
    md_pid_filter_build(&abi,&p);
    assert(p.count && p.count<=MD_PROCESS_FILTER_INSTRUCTIONS);
    const uintptr_t sites[]={gate,gate+4,gate+(UINT64_C(1)<<32),0,
        task,task+4,task-(UINT64_C(1)<<32),native,native+4,native+(UINT64_C(1)<<32),
        adapter,adapter+4,adapter-(UINT64_C(1)<<32)};
    const unsigned extra[]={TIOCGPGRP,TIOCSPGRP,TIOCGSID};
    for (unsigned nr=0;nr<512;++nr) for (unsigned command=0;command<512+3;++command)
        for (unsigned i=0;i<sizeof(sites)/sizeof(*sites);++i) {
            uint64_t value=(command<512 ? command : extra[command-512])|(UINT64_C(1)<<32);
            struct seccomp_data d={.nr=(int)nr,.instruction_pointer=sites[i],.args={value,value}};
            unsigned want=sites[i]!=gate && sites[i]!=task && sites[i]!=native && sites[i]!=adapter && pid_sensitive(&d)
                ? SECCOMP_RET_TRACE|MD_INTERCEPT_PROCESS : SECCOMP_RET_ALLOW;
            unsigned reads=0;
            assert(evaluate_program(p.code,p.count,&d,&reads)==want);
            if (!pid_sensitive(&d) && nr!=SYS_futex && nr!=SYS_ioctl && nr!=SYS_prctl) assert(!reads);
        }
    puts("PASS PID filter: exact runtime/task/effect gates, PID calls, PI/non-PI futex, terminal/subreaper arguments and cacheable native calls");
}
static unsigned expected(unsigned kind,int fd,const struct seccomp_data *d) {
    if (kind==MD_FD_SELECTOR_POLL)
        return d->nr==SYS_ppoll || d->nr==SYS_pselect6
            ? SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH : SECCOMP_RET_ALLOW;
    if (d->nr==SYS_dup || d->nr==SYS_dup3 || (d->nr==SYS_fcntl
            && ((unsigned)d->args[1]==F_DUPFD || (unsigned)d->args[1]==F_DUPFD_CLOEXEC)))
        return SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH;
    unsigned selected=0;
    if (kind==MD_FD_SELECTOR_WATCH) {
        switch (d->nr) {
        case SYS_read: case SYS_readv: case SYS_splice: case SYS_tee: selected=1; break;
        case SYS_ioctl: selected=(unsigned)d->args[1]==FIONREAD; break;
        case SYS_sendfile: selected=2; break;
        }
    } else if (kind==MD_FD_SELECTOR_IOCTL) {
        selected=d->nr==SYS_ioctl && _IOC_DIR((unsigned)d->args[1])!=_IOC_NONE;
    } else if (kind==MD_FD_SELECTOR_STATUS) {
        selected=d->nr==SYS_fcntl && (unsigned)d->args[1]==F_GETFL;
    } else if (kind==MD_FD_SELECTOR_PROC) {
        if (d->nr==SYS_ioctl && ((unsigned)d->args[1]==FIOCLEX || (unsigned)d->args[1]==FIONCLEX))
            return SECCOMP_RET_ALLOW;
        switch (d->nr) {
        case SYS_mprotect: return d->args[2]&PROT_WRITE ? SECCOMP_RET_TRACE|MD_INTERCEPT_MEMORY : SECCOMP_RET_ALLOW;
        case SYS_read: case SYS_write: case SYS_readv: case SYS_writev:
        case SYS_pread64: case SYS_pwrite64: case SYS_preadv: case SYS_pwritev:
        case SYS_preadv2: case SYS_pwritev2: case SYS_lseek: case SYS_ioctl:
        case SYS_getdents64: case SYS_fstatfs: case SYS_ftruncate: case SYS_fsync:
        case SYS_fdatasync: selected=1; break;
        case SYS_sendto: case SYS_recvfrom: selected=1; break;
        case SYS_sendfile: case SYS_tee: selected=3; break;
        case SYS_splice: case SYS_copy_file_range: selected=5; break;
        case SYS_mmap: if (!(d->args[3]&MAP_ANONYMOUS)) selected=1u<<4; break;
        case SYS_fcntl:
            if ((unsigned)d->args[1]==F_GETFL || (unsigned)d->args[1]==F_SETFL
                    || (unsigned)d->args[1]==F_GET_SEALS || (unsigned)d->args[1]==F_ADD_SEALS) selected=1;
            break;
        }
    } else if (kind==MD_FD_SELECTOR_EPOLL_TARGET) {
        if (d->nr==SYS_epoll_ctl) selected=1u<<2;
    } else if (kind==MD_FD_SELECTOR_EPOLL) {
        if (d->nr==SYS_epoll_ctl || d->nr==SYS_epoll_pwait || d->nr==SYS_epoll_pwait2) selected=1;
    }
    for (unsigned n=0;n<6;++n) if ((selected&(1u<<n))
            && (fd==-1 || (d->args[n]&MD_FD_SELECTOR_MASK)==((unsigned)fd&MD_FD_SELECTOR_MASK)))
        return SECCOMP_RET_TRACE|(kind==MD_FD_SELECTOR_WATCH ? MD_INTERCEPT_WATCH
            : kind==MD_FD_SELECTOR_IOCTL || kind==MD_FD_SELECTOR_STATUS ? MD_INTERCEPT_PROC
            : kind==MD_FD_SELECTOR_PROC ? (d->nr==SYS_sendto || d->nr==SYS_recvfrom
                ? MD_INTERCEPT_DISPATCH : MD_INTERCEPT_PROC) : MD_INTERCEPT_READINESS);
    return SECCOMP_RET_ALLOW;
}
void test_fd_filter_program(void) {
    service_filters();
    pid_filter();
    const struct sock_filter close_code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        MD_FD_CLOSE_FILTER,
        BPF_STMT(BPF_RET|BPF_A,0)
    };
    struct md_fd_filter_program close_filter={.count=sizeof(close_code)/sizeof(*close_code)};
    memcpy(close_filter.code,close_code,sizeof(close_code));
    const uint64_t numbers[]={0,3,511,32767,32768,UINT32_MAX,UINT64_C(1)<<32,(UINT64_C(1)<<32)|511};
    for (unsigned nr=0;nr<512;++nr) for (unsigned n=0;n<sizeof(numbers)/sizeof(*numbers);++n) {
        struct seccomp_data d={.nr=(int)nr,.args={numbers[n],UINT64_MAX,123}};
        unsigned fd=(unsigned)numbers[n];
        unsigned want=nr!=SYS_close ? nr : SECCOMP_RET_TRACE|(fd<=MD_INTERCEPT_CLOSE_MAX
            ? MD_INTERCEPT_CLOSE|fd : MD_INTERCEPT_FD);
        assert(evaluate(&close_filter,&d)==want);
    }
    puts("PASS compact close cookies: exact low-int FD, boundary/negative fallback, other syscall accumulator preserved");
    const struct md_fd_filter_gates gates={0x1112345678,0x2212345678,0x3312345678,0x5512345678,0x6612345678};
    const uintptr_t exempt[]={gates.raw,gates.watch,gates.task,gates.native,gates.adapter};
    const int fds[]={0,190,511,512,1024*1024,-1};
    const unsigned commands[]={0,F_GETFL,F_SETFL,F_GETFD,F_GET_SEALS,F_ADD_SEALS,F_DUPFD,F_DUPFD_CLOEXEC,
        FIONREAD,FIONBIO,FIOCLEX,FIONCLEX,_IOR('z',19,unsigned),_IOW('z',19,unsigned)};
    struct md_fd_filter_program built;
    const unsigned widths[]={MD_FD_SELECTOR_WINDOW,MD_FD_SELECTOR_RUN,MD_FD_SELECTOR_WORD};
    for (unsigned w=0;w<sizeof(widths)/sizeof(*widths);++w)
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) {
        if (kind==MD_FD_SELECTOR_POLL) continue;
        unsigned begin=64,end=begin+widths[w];
        assert(!md_fd_filter_build_window(kind,(int)begin+3,widths[w],&gates,&built));
        for (unsigned nr=0;nr<512;++nr) for (unsigned arg=0;arg<6;++arg)
            for (unsigned fd=begin-1;fd<=end;++fd) {
                if (w && fd>begin+3 && fd<end-2) continue;
                struct seccomp_data d={.nr=(int)nr,.instruction_pointer=0x4412345678,
                    .args={191,F_GETFL,191,PROT_WRITE,191,191}};
                d.args[arg]=fd+MD_FD_SELECTOR_MASK+1u;
                unsigned want=SECCOMP_RET_ALLOW;
                for (int slot=(int)begin;slot<(int)end;++slot) {
                    unsigned result=expected(kind,slot,&d);
                    if (result!=SECCOMP_RET_ALLOW) want=result;
                }
                assert(evaluate(&built,&d)==want);
            }
    }
    assert(md_fd_filter_build(MD_FD_SELECTOR_PROC,0,&gates,NULL)==-EINVAL);
    assert(md_fd_filter_build(MD_FD_SELECTOR_PROC,0,NULL,&built)==-EINVAL && !built.count);
    assert(md_fd_filter_build(MD_FD_SELECTOR_PROC,-2,&gates,&built)==-EINVAL && !built.count);
    assert(md_fd_filter_build(MD_FD_SELECTOR_KINDS,0,&gates,&built)==-EINVAL && !built.count);
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind)
        for (unsigned f=0;f<sizeof(fds)/sizeof(*fds);++f) {
            int fd=fds[f];
            assert(!md_fd_filter_build(kind,fd,&gates,&built));
            assert(built.count && built.count<=MD_FD_FILTER_INSTRUCTIONS);
            if (fd==-1 && kind!=MD_FD_SELECTOR_POLL) {
                struct md_fd_filter_program exact;
                assert(!md_fd_filter_build(kind,190,&gates,&exact));
                assert(built.count<exact.count);
            }
            const unsigned unrelated[]={SYS_gettid,SYS_futex,SYS_clock_gettime,SYS_rt_sigprocmask,SYS_exit};
            for (unsigned n=0;n<sizeof(unrelated)/sizeof(*unrelated);++n) {
                struct seccomp_data d={.nr=(int)unrelated[n],.instruction_pointer=exempt[0]};
                unsigned reads=0;
                assert(evaluate_reads(&built,&d,&reads)==SECCOMP_RET_ALLOW && !reads);
            }
            for (unsigned nr=0;nr<512;++nr) {
                unsigned variants=(nr==SYS_fcntl || nr==SYS_ioctl) ? sizeof(commands)/sizeof(*commands)
                    : nr==SYS_mmap ? 2 : 1;
                for (unsigned arg=0;arg<6;++arg) for (unsigned alias=0;alias<3;++alias) for (unsigned c=0;c<variants;++c) {
                    struct seccomp_data d={.nr=(int)nr,.instruction_pointer=0x4412345678};
                    for (unsigned n=0;n<6;++n) d.args[n]=(unsigned)(fd+1);
                    d.args[arg]=(unsigned)fd+alias*(MD_FD_SELECTOR_MASK+1u);
                    if (nr==SYS_fcntl || nr==SYS_ioctl) d.args[1]=commands[c]|(UINT64_C(1)<<32);
                    if (nr==SYS_mmap) d.args[3]=(c&1) ? MAP_ANONYMOUS : 0;
                    assert(evaluate(&built,&d)==expected(kind,fd,&d));
                    for (unsigned gate=0;gate<sizeof(exempt)/sizeof(*exempt);++gate) {
                        d.instruction_pointer=exempt[gate];
                        assert(evaluate(&built,&d)==SECCOMP_RET_ALLOW);
                        d.instruction_pointer=exempt[gate]+4;
                        assert(evaluate(&built,&d)==expected(kind,fd,&d));
                    }
                }
            }
        }
    const struct md_fd_filter_gates grouped[]={
        {0},
        {0x2010000000,0x2010000010,0x2010000020,0x2010000030,0x2010000040},
        {0x2010000000,0x2010000000,0x2010000000,0x2010000000,0x2010000000},
        {.raw=0x2010000000,.watch=0x3010000000,.task=0x2010000010}
    };
    for (unsigned p=0;p<sizeof(grouped)/sizeof(*grouped);++p)
        for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) {
            const struct md_fd_filter_gates *g=&grouped[p];
            const uintptr_t addresses[]={g->raw,g->watch,g->task,g->native,g->adapter};
            struct md_fd_filter_program separate;
            assert(!md_fd_filter_build(kind,190,&gates,&separate));
            assert(!md_fd_filter_build(kind,190,g,&built));
            assert(built.count<separate.count);
            /* Every action now uses the same gate matcher. */
            if (p==1) assert((unsigned)(separate.count-built.count)==12);
            for (unsigned nr=0;nr<512;++nr) for (unsigned i=0;i<MD_FD_FILTER_GATES;++i)
                for (unsigned adjacent=0;adjacent<2;++adjacent) {
                    struct seccomp_data d={.nr=(int)nr,.instruction_pointer=addresses[i]+4*adjacent,
                        .args={190,F_DUPFD,190,0,190,0}};
                    int exempted=0;
                    for (unsigned j=0;j<MD_FD_FILTER_GATES;++j)
                        exempted|=addresses[j] && addresses[j]==d.instruction_pointer;
                    assert(evaluate(&built,&d)==(exempted ? SECCOMP_RET_ALLOW : expected(kind,190,&d)));
                }
        }
    puts("PASS FD filter decisions: classes, aliases, argument positions, grouped/absent/duplicate gates and native waits");
    instruction_accounting();
    routing_contract();
}
