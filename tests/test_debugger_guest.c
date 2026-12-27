#define _GNU_SOURCE
#include "../src/process_owner.h"
#include "../src/signal_abi.h"
#include <assert.h>
#include <asm/ptrace.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include <linux/futex.h>
#include <linux/perf_event.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include "test_watch_record.h"
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <linux/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include "test_seized_child.h"
#include "test_wait_signal.h"
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include "trace_stop_diagnostic.h"

volatile int magic_value = 42;
static volatile sig_atomic_t suspend_handled;
static uint64_t suspend_expected;
static void suspend_handler(int signal,siginfo_t *info,void *context) {
    uint64_t saved;
    memcpy(&saved,&((ucontext_t *)context)->uc_sigmask,sizeof(saved));
    if (signal!=info->si_signo || saved!=suspend_expected || info->si_code!=SI_QUEUE
            || info->si_value.sival_int!=71 || suspend_handled) _exit(92);
    suspend_handled=1;
}
static int stop(pid_t child) {
    int status;
    struct { uint64_t data[18], guard[16]; } usage;
    memset(&usage,0x5a,sizeof(usage));
    long waited=syscall(SYS_wait4, child, &status, __WALL, &usage);
    if (waited!=child) fprintf(stderr,"wait stop child=%d result=%ld errno=%d\n",child,waited,errno);
    assert(waited==child);
    for (unsigned i=0;i<16;++i) assert(usage.guard[i]==UINT64_C(0x5a5a5a5a5a5a5a5a));
    assert(WIFSTOPPED(status));
    return status;
}
static void exited(pid_t child, int code) {
    int status;
    pid_t result=waitpid(child,&status,0);
    if (result!=child) fprintf(stderr,"wait exit child=%d result=%d errno=%d\n",child,result,errno);
    assert(result==child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == code);
}
static void syscall_suspend_test(void) {
    const int numbers[]={MD_SIGRTMIN,MD_SIGRTMIN+1,SIGUSR1};
    const int calls[]={SYS_rt_sigsuspend,SYS_ppoll,SYS_pselect6,SYS_epoll_pwait};
    for (unsigned c=0;c<sizeof(calls)/sizeof(*calls);++c)
    for (unsigned i=0;i<sizeof(numbers)/sizeof(*numbers);++i) for (unsigned continuation=0;continuation<4;++continuation) {
        int number=numbers[i];
        uint64_t blocked=UINT64_C(1)<<(number-1);
        uint64_t replacement=(UINT64_C(1)<<(SIGUSR2-1))|(UINT64_C(1)<<(SIGSYS-1));
        if (continuation==3 && i) blocked|=UINT64_C(1)<<(SIGSYS-1);
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            struct md_kernel_action action={.handler=(uintptr_t)suspend_handler,.flags=SA_SIGINFO};
            uint64_t empty=0,actual=0;
            suspend_expected=continuation==3 ? replacement : blocked;
            assert(!syscall(SYS_rt_sigaction,number,&action,NULL,8));
            assert(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,&blocked,NULL,8));
            int queue=calls[c]==SYS_epoll_pwait ? epoll_create1(EPOLL_CLOEXEC) : -1;
            assert(calls[c]!=SYS_epoll_pwait || queue>=0);
            assert(!ptrace(PTRACE_TRACEME,0,0,0));
            assert(!syscall(SYS_tgkill,getpid(),syscall(SYS_gettid),SIGSTOP));
            struct { const uint64_t *mask; size_t size; } select_mask={&empty,8};
            struct epoll_event event;
            long result=calls[c]==SYS_rt_sigsuspend ? syscall(calls[c],&empty,8)
                : calls[c]==SYS_ppoll ? syscall(calls[c],NULL,0,NULL,&empty,8)
                : calls[c]==SYS_pselect6 ? syscall(calls[c],0,NULL,NULL,NULL,NULL,&select_mask)
                : syscall(calls[c],queue,&event,1,-1,&empty,8);
            assert(result==-1 && errno==EINTR && suspend_handled==1);
            assert(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&actual,8));
            assert(actual==suspend_expected);
            _exit(0);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_EXITKILL));
        assert(!sigqueue(child,number,(union sigval){.sival_int=71}));
        assert(!ptrace(PTRACE_SYSCALL,child,0,0));
        int status,delivered=0,suspend_exits=0,injected=0; uint64_t nr=0;
        for (;;) {
            assert(waitpid(child,&status,0)==child);
            if (WIFEXITED(status)) {
                if (WEXITSTATUS(status)) fprintf(stderr,"suspend: call=%d signal=%d continuation=%u exit=%d\n",
                    calls[c],number,continuation,WEXITSTATUS(status));
                assert(!WEXITSTATUS(status)); break;
            }
            assert(WIFSTOPPED(status));
            int signal=WSTOPSIG(status),inject=0;
            if (signal==(SIGTRAP|0x80)) {
                struct ptrace_syscall_info info={0};
                assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
                if (info.op==PTRACE_SYSCALL_INFO_ENTRY) nr=info.entry.nr;
                else {
                    assert(info.op==PTRACE_SYSCALL_INFO_EXIT);
                    if (nr==(unsigned)calls[c]) {
                        assert(++suspend_exits==1);
                        if (continuation==1) inject=SIGURG;
                        if (continuation==2) {
                            assert(!ptrace(PTRACE_DETACH,child,0,0));
                            exited(child,0); break;
                        }
                        if (continuation==3) {
                            /* A successful debugger write supersedes the
                             * interrupted wait's pending mask restoration. */
                            uint64_t mask=0;
                            assert(!ptrace(PTRACE_GETSIGMASK,child,sizeof(mask),&mask) && mask==blocked);
                            assert(!ptrace(PTRACE_SETSIGMASK,child,sizeof(mask),&replacement));
                            assert(!ptrace(PTRACE_GETSIGMASK,child,sizeof(mask),&mask) && mask==replacement);
                        }
                    }
                }
            } else if (signal==SIGURG) {
                siginfo_t info; assert(!ptrace(PTRACE_GETSIGINFO,child,0,&info));
                assert(continuation==1 && ++injected==1 && info.si_code==SI_KERNEL && !info.si_pid);
            } else {
                if (signal!=number || suspend_exits!=1 || delivered) report_unexpected_stop(child,status);
                assert(signal==number && suspend_exits==1 && !delivered);
                siginfo_t info; assert(!ptrace(PTRACE_GETSIGINFO,child,0,&info));
                assert(info.si_code==SI_QUEUE && info.si_value.sival_int==71);
                delivered=1; inject=signal;
            }
            assert(!ptrace(PTRACE_SYSCALL,child,0,inject));
        }
        assert(delivered==(continuation!=2) && suspend_exits==1 && injected==(continuation==1));
    }
}
static void seccomp_stop(pid_t child) {
    int status=stop(child);
    if ((unsigned)status>>16!=PTRACE_EVENT_SECCOMP) report_unexpected_stop(child,status);
    assert((unsigned)status>>16==PTRACE_EVENT_SECCOMP);
}
static long seccomp_trace_call(int number,uint64_t *visible_number) {
    uint64_t mask=UINT64_MAX;
    register long x0 __asm__("x0")=AT_FDCWD;
    register long x1 __asm__("x1")=number==SYS_rt_sigprocmask ? 0 : (long)"/proc/self/status";
    register long x2 __asm__("x2")=number==SYS_rt_sigprocmask ? (long)&mask : O_RDONLY;
    register long x3 __asm__("x3")=number==SYS_rt_sigprocmask ? sizeof(mask) : 0;
    register long x4 __asm__("x4")=0;
    register long x5 __asm__("x5")=0;
    register long x8 __asm__("x8")=number;
    __asm__ volatile("svc #0\n\tnop" : "+r"(x0),"+r"(x8)
        : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    *visible_number=x8;
    return x0;
}
static void *seccomp_install_peer(void *argument) {
    char byte;
    assert(read(*(int *)argument,&byte,1)==1);
    return NULL;
}
static void seccomp_install_trace(void) {
    const int calls[]={SYS_prctl,SYS_seccomp};
    for (unsigned which=0;which<sizeof(calls)/sizeof(*calls);++which) {
        int number=calls[which];
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,number,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|0x291),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program,0,0));
            int channel[2]; assert(!pipe(channel));
            pthread_t peer; assert(!pthread_create(&peer,NULL,seccomp_install_peer,&channel[0]));
            struct sock_filter allow[]= {BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            program=(struct sock_fprog){1,allow};
            for (unsigned i=0;i<2;++i)
                assert(!syscall(number,number==SYS_prctl ? PR_SET_SECCOMP : SECCOMP_SET_MODE_FILTER,
                    number==SYS_prctl ? SECCOMP_MODE_FILTER : 0,&program,0,0));
            assert(write(channel[1],"x",1)==1 && !pthread_join(peer,NULL));
            _exit(0);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESECCOMP|PTRACE_O_TRACESYSGOOD));
        assert(!ptrace(PTRACE_CONT,child,0,0));
        for (unsigned i=0;i<2;++i) {
            seccomp_stop(child);
            struct ptrace_syscall_info info={0};
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==(unsigned)number
                && info.seccomp.ret_data==0x291);
            assert(!ptrace(PTRACE_SYSCALL,child,0,0));
            assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            assert(info.op==PTRACE_SYSCALL_INFO_EXIT && !info.exit.rval && !info.exit.is_error);
            assert(!ptrace(PTRACE_CONT,child,0,0));
        }
        exited(child,0);
    }
    puts("PASS filter installation trace: one event and exit per call with live peers, both APIs and repeated site");
}
static volatile sig_atomic_t restart_handled;
static void restart_handler(int sig) { restart_handled=sig; }
static int syscall_info_test(void);
enum restart_edit { RESTART_PID, RESTART_PID_OPTIONS, RESTART_NUMBER, RESTART_PID_ALLOWED };
static void seccomp_wait_restart(enum restart_edit edit,int queued,int sync_x0) {
    const int original=edit==RESTART_NUMBER ? SYS_getpgid : SYS_wait4;
    int gate[2],identity[2]; assert(!pipe(gate) && !pipe(identity));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(gate[1]); close(identity[0]);
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGCHLD);
        assert(!sigprocmask(SIG_SETMASK,&mask,NULL));
        struct sigaction action={.sa_handler=restart_handler,.sa_flags=SA_RESTART};
        assert(!sigaction(SIGUSR1,&action,NULL));
        pid_t target=fork(); assert(target>=0);
        if (!target) {
            close(identity[1]);
            char byte; _exit(read(gate[0],&byte,1)==1 ? 17 : 18);
        }
        close(gate[0]);
        assert(write(identity[1],&target,sizeof(target))==sizeof(target)); close(identity[1]);
        assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,original,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,UINT32_MAX,0,edit==RESTART_PID_ALLOWED),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|21),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        int status;
        assert(syscall(original,-1L,&status,0L,NULL)==target);
        assert(restart_handled==SIGUSR1);
        assert(WIFEXITED(status) && WEXITSTATUS(status)==17);
        _exit(0);
    }
    close(gate[0]); close(identity[1]);
    pid_t target; assert(read(identity[0],&target,sizeof(target))==sizeof(target)); close(identity[0]);
    long restart_pid=sync_x0 && edit!=RESTART_NUMBER ? target : -1;
    assert(WSTOPSIG(stop(child))==SIGSTOP);
    assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESECCOMP|PTRACE_O_TRACESYSGOOD));
    assert(!ptrace(PTRACE_CONT,child,0,0));
    for (unsigned attempt=0;attempt<2;++attempt) {
        seccomp_stop(child);
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==(unsigned)original);
        assert((long)info.seccomp.args[0]==(attempt ? restart_pid : -1));
        assert(info.seccomp.args[2]==(attempt && edit==RESTART_PID_OPTIONS ? WUNTRACED : 0));
        if (edit==RESTART_NUMBER) {
            /* The latched number changes for this attempt only; x8 still
             * selects the original syscall when the kernel restarts it. */
            int number=SYS_wait4;
            struct iovec io={&number,sizeof(number)};
            assert(!ptrace(PTRACE_SETREGSET,child,NT_ARM_SYSTEM_CALL,&io));
        } else if (!attempt) {
            struct user_pt_regs regs; struct iovec io={&regs,sizeof(regs)};
            assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
            regs.regs[0]=target;
            if (edit==RESTART_PID_OPTIONS) regs.regs[2]=WUNTRACED;
            assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
        }
        if (attempt) break;
        /* The target cannot exit before wait4 is interrupted. */
        if (queued) assert(!kill(child,SIGUSR1));
        assert(!ptrace(PTRACE_CONT,child,0,0));
        if (!queued) {
            /* EVENT_WAIT: wait4 is the only sleeping operation after the
             * trace stop. The fixture watchdog bounds a missing entry. */
            char path[64],text[512];
            snprintf(path,sizeof(path),"/proc/%d/status",child);
            for (;;) {
                int fd=open(path,O_RDONLY); assert(fd>=0);
                ssize_t n=read(fd,text,sizeof(text)-1); close(fd); assert(n>0); text[n]=0;
                if (strstr(text,"State:\tS")) break;
                sched_yield();
            }
            assert(!kill(child,SIGUSR1));
        }
        assert(WSTOPSIG(stop(child))==SIGUSR1);
        struct user_pt_regs interrupted;
        struct iovec io={&interrupted,sizeof(interrupted)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        assert((long)interrupted.regs[0]==restart_pid);
        /* Let even a missed TRACE finish instead of deadlocking the test. */
        assert(write(gate[1],"x",1)==1); close(gate[1]);
        assert(!ptrace(PTRACE_CONT,child,0,SIGUSR1));
        /* The edited PID selects ALLOW, so there must be no second stop. */
        if (edit==RESTART_PID_ALLOWED && restart_pid==target) goto finished;
    }
    assert(!ptrace(PTRACE_CONT,child,0,0));
finished:
    exited(child,0);
    printf("PASS interrupted TRACE wait restart edit=%d queued=%d\n",edit,queued);
}
static void seccomp_trace_test(const char *group,int native_control) {
    if (!group || !strcmp(group,"wait-restart")) {
        /* A separate getpid entry observes the kernel's ptrace write contract.
         * Neither the interrupted wait nor its restart chooses the expectation. */
        int sync_x0=syscall_info_test();
        seccomp_wait_restart(RESTART_PID,0,sync_x0);
        seccomp_wait_restart(RESTART_PID,1,sync_x0);
        seccomp_wait_restart(RESTART_NUMBER,1,sync_x0);
        seccomp_wait_restart(RESTART_PID_OPTIONS,0,sync_x0);
        seccomp_wait_restart(RESTART_PID_ALLOWED,0,sync_x0);
    }
    if (group && !strcmp(group,"wait-restart")) return;
    if (!group || !strcmp(group,"install")) seccomp_install_trace();
    if (group && !strcmp(group,"install")) return;
    enum { UNCHANGED, SKIP, DENIED, TRACE_AGAIN, REGISTER_ONLY, NUMBER_ONLY,
        DETACH, SYSCALL_EXIT, NO_OPTION, NO_TRACER, PC_ONLY, ARGUMENT, ARGUMENT_PC,
        SYSEMU_AFTER_TRACE, LIVE_ARGUMENT, VARIANTS };
    volatile long *completed=mmap(NULL,sizeof(*completed),PROT_READ|PROT_WRITE,
        MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(completed!=MAP_FAILED);
    const int calls[]={SYS_getpid,SYS_getuid,SYS_openat,SYS_getpgid,SYS_rt_sigprocmask,-1};
    const char *groups[]={"getpid","getuid","openat","getpgid","sigmask","skip"};
    unsigned tested=0;
    for (unsigned which=0;which<sizeof(calls)/sizeof(*calls);++which)
    for (unsigned variant=0;variant<VARIANTS;++variant) {
        if (group && strcmp(group,groups[which])) continue;
        int original=calls[which];
        if (variant==LIVE_ARGUMENT && original!=SYS_getpid) continue;
        if (original==SYS_getpgid && variant!=ARGUMENT && variant!=ARGUMENT_PC) continue;
        if (original==-1 && variant!=UNCHANGED && variant!=SKIP
                && variant!=NO_OPTION && variant!=NO_TRACER && variant!=SYSCALL_EXIT) continue;
        ++tested;
        *completed=-1;
        fprintf(stderr,"seccomp trace nr=%d variant=%u\n",original,variant);
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            if (variant!=NO_TRACER) { assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP); }
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,original,0,4),
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,variant==LIVE_ARGUMENT ?
                    offsetof(struct seccomp_data,args[4]) : offsetof(struct seccomp_data,args[0])),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,variant==LIVE_ARGUMENT ? 0 : (uint32_t)AT_FDCWD,1,0),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ERANGE),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|0x1234),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getuid,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|0x5678),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(code[0]),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
            uint64_t visible;
            long value=seccomp_trace_call(original,&visible);
            if (variant==SYSEMU_AFTER_TRACE) {
                *completed=value;
                syscall(SYS_gettid);
            }
            assert(visible==(uint64_t)(variant==REGISTER_ONLY ? SYS_getppid : original));
            if (variant==SKIP) assert(value==617);
            else if (variant==DENIED) assert(value==-EACCES);
            else if (variant==LIVE_ARGUMENT || ((variant==ARGUMENT || variant==ARGUMENT_PC) && *completed==0))
                assert(value==-ERANGE);
            else if (variant==NO_OPTION || variant==NO_TRACER) assert(value==-ENOSYS);
            else if (original==-1) assert(value==-ENOSYS);
            else {
                if (value<0) fprintf(stderr,"seccomp trace result nr=%d variant=%u value=%ld\n",original,variant,value);
                assert(value>=0);
                if (original==SYS_rt_sigprocmask && variant!=TRACE_AGAIN && variant!=NUMBER_ONLY)
                    assert(!value);
                if (original==SYS_openat && variant!=TRACE_AGAIN && variant!=NUMBER_ONLY)
                    assert(!close((int)value));
            }
            if (variant==DETACH) assert(seccomp_trace_call(original,&visible)==-ENOSYS);
            _exit(0);
        }
        if (variant==NO_TRACER) { exited(child,0); continue; }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD
            |(variant==NO_OPTION ? 0 : PTRACE_O_TRACESECCOMP)));
        assert(!ptrace(PTRACE_CONT,child,0,0));
        if (variant==NO_OPTION) { exited(child,0); continue; }
        seccomp_stop(child);
        unsigned long cookie=0; assert(!ptrace(PTRACE_GETEVENTMSG,child,0,&cookie) && cookie==0x1234);
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==(uint64_t)(int64_t)original
            && info.seccomp.ret_data==cookie);
        struct user_pt_regs regs; struct iovec io={&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        assert(regs.pc==info.instruction_pointer && regs.sp==info.stack_pointer);
        if (original==-1) assert((long)regs.regs[0]==-ENOSYS && (int)info.seccomp.args[0]==AT_FDCWD);
        int number=variant==SKIP ? -1 : variant==DENIED ? SYS_getppid
            : variant==TRACE_AGAIN || variant==NUMBER_ONLY ? SYS_getuid : original;
        if (variant==REGISTER_ONLY) regs.regs[8]=SYS_getppid;
        if (variant==SKIP) regs.regs[0]=617;
        if (variant==PC_ONLY || variant==ARGUMENT_PC) regs.pc+=4;
        if (variant==ARGUMENT || variant==ARGUMENT_PC) regs.regs[0]=0;
        if (variant==LIVE_ARGUMENT) regs.regs[4]=1;
        assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
        io=(struct iovec){&number,sizeof(number)};
        assert(!ptrace(PTRACE_SETREGSET,child,NT_ARM_SYSTEM_CALL,&io));
        struct iovec empty={NULL,0};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_ARM_SYSTEM_CALL,&empty) && !empty.iov_len);
        assert(!ptrace(PTRACE_SETREGSET,child,NT_ARM_SYSTEM_CALL,&empty) && !empty.iov_len);
        for (size_t size=1;size<sizeof(int);++size) {
            struct iovec short_io={&number,size};
            errno=0;
            assert(ptrace(PTRACE_GETREGSET,child,NT_ARM_SYSTEM_CALL,&short_io)==-1 && errno==EINVAL);
            errno=0;
            assert(ptrace(PTRACE_SETREGSET,child,NT_ARM_SYSTEM_CALL,&short_io)==-1 && errno==EINVAL);
        }
        number=0;
        assert(!ptrace(PTRACE_GETREGSET,child,NT_ARM_SYSTEM_CALL,&io));
        assert(number==(variant==SKIP ? -1 : variant==DENIED ? SYS_getppid
            : variant==TRACE_AGAIN || variant==NUMBER_ONLY ? SYS_getuid : original));
        if (variant==ARGUMENT || variant==ARGUMENT_PC) {
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==(unsigned)number);
            *completed=(int)info.seccomp.args[0];
            assert(*completed==0 || (native_control && *completed==AT_FDCWD));
        }
        assert(!ptrace(variant==DETACH ? PTRACE_DETACH : variant==SYSEMU_AFTER_TRACE ? PTRACE_SYSEMU : variant==SYSCALL_EXIT ? PTRACE_SYSCALL
            : PTRACE_CONT,child,0,0));
        if (variant==SYSEMU_AFTER_TRACE) {
            assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            if (*completed<0) fprintf(stderr,"SYSEMU after TRACE nr=%d result=%ld next=%llu\n",original,*completed,(unsigned long long)info.entry.nr);
            assert(info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_gettid && *completed>=0);
            assert(!ptrace(PTRACE_CONT,child,0,0));
        }
        if (variant==SYSCALL_EXIT) {
            assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            assert(info.op==PTRACE_SYSCALL_INFO_EXIT && info.exit.is_error==(original==-1));
            assert(!ptrace(PTRACE_CONT,child,0,0));
        }
        exited(child,0);
    }
    assert(tested && !munmap((void *)completed,sizeof(*completed)));
}
static void signal_wait_interrupt_test(void) {
    for (int queued=0;queued<2;++queued) {
        pid_t child=md_test_fork_seized(PTRACE_O_TRACESYSGOOD,MD_TEST_TRACE_RUNNING);
        if (!child) {
            uint64_t set=UINT64_C(1)<<(SIGUSR1-1);
            assert(!syscall(SYS_rt_sigprocmask,SIG_BLOCK,&set,NULL,8));
            assert(!raise(SIGSTOP));
            struct timespec limit={2,0};
            long result=syscall(SYS_rt_sigtimedwait,&set,NULL,&limit,8);
            assert(queued ? result==SIGUSR1 : result==-1 && errno==EINTR);
            _exit(0);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        struct ptrace_syscall_info info;
        do {
            assert(!ptrace(PTRACE_SYSCALL,child,0,0));
            assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        } while (info.op!=PTRACE_SYSCALL_INFO_ENTRY || info.entry.nr!=SYS_rt_sigtimedwait);
        if (queued) assert(!kill(child,SIGUSR1));
        assert(!ptrace(PTRACE_INTERRUPT,child,0,0));
        assert(!ptrace(PTRACE_SYSCALL,child,0,0));
        int status=stop(child);
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        assert(WSTOPSIG(status)==(SIGTRAP|0x80) && info.op==PTRACE_SYSCALL_INFO_EXIT);
        assert(info.exit.rval==(queued ? SIGUSR1 : -EINTR));
        assert(!ptrace(PTRACE_DETACH,child,0,0));
        exited(child,0);
    }
}
static void seccomp_interrupt_test(void) {
    const int calls[]={SYS_getpid,SYS_getuid,SYS_openat};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        int release[2]; assert(!pipe(release));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!close(release[1]));
            char byte; assert(read(release[0],&byte,1)==1);
            assert(!close(release[0]));
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,calls[i],0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|17),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
            uint64_t visible;
            long result=seccomp_trace_call(calls[i],&visible);
            if (result!=617) fprintf(stderr,"interrupt nr=%d result=%ld\n",calls[i],result);
            assert(result==617 && visible==(unsigned)calls[i]);
            _exit(0);
        }
        assert(!close(release[0]));
        assert(!ptrace(PTRACE_SEIZE,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACESECCOMP));
        assert(write(release[1],"x",1)==1 && !close(release[1]));
        seccomp_stop(child);
        struct ptrace_syscall_info info;
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==(unsigned)calls[i]);
        int number=-1; struct iovec io={&number,sizeof(number)};
        assert(!ptrace(PTRACE_SETREGSET,child,NT_ARM_SYSTEM_CALL,&io));
        assert(!ptrace(PTRACE_INTERRUPT,child,0,0));
        assert(!ptrace(PTRACE_CONT,child,0,0));
        assert((unsigned)stop(child)>>16==PTRACE_EVENT_STOP);
        struct user_pt_regs regs;
        io=(struct iovec){&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        assert(regs.pc==info.instruction_pointer);
        regs.regs[0]=617;
        assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
        assert(!ptrace(PTRACE_SYSCALL,child,0,0));
        assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        assert(info.op==PTRACE_SYSCALL_INFO_ENTRY);
        assert(!ptrace(PTRACE_CONT,child,0,0));
        exited(child,0);
    }
}
static void pidfd_copy_position(void) {
    int ready[2],release[2];
    assert(!pipe(ready) && !pipe(release));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!close(ready[0]) && !close(release[1]));
        int file=memfd_create("shared-position",MFD_CLOEXEC);
        assert(file>=0 && write(file,"abc",3)==3 && lseek(file,1,SEEK_SET)==1);
        int next=memfd_create("replacement",MFD_CLOEXEC);
        assert(next>=0 && write(next,"new",3)==3 && !lseek(next,0,SEEK_SET));
        struct rlimit limit;
        assert(!getrlimit(RLIMIT_NOFILE,&limit));
        struct rlimit small=limit; small.rlim_cur=4;
        assert(!setrlimit(RLIMIT_NOFILE,&small));
        assert(write(ready[1],&file,sizeof(file))==sizeof(file));
        /* EVENT_WAIT: parent consumed one byte from the shared description;
         * the fixture watchdog bounds a missing handoff. */
        char byte;
        assert(read(release[0],&byte,1)==1);
        assert(read(file,&byte,1)==1 && byte=='c');
        assert(!setrlimit(RLIMIT_NOFILE,&limit));
        assert(dup3(next,file,O_CLOEXEC)==file && !close(next));
        assert(write(ready[1],"r",1)==1 && read(release[0],&byte,1)==1);
        assert(read(file,&byte,1)==1 && byte=='e');
        _exit(0);
    }
    assert(!close(ready[1]) && !close(release[0]));
    int file;
    assert(read(ready[0],&file,sizeof(file))==sizeof(file));
    int target=syscall(SYS_pidfd_open,child,0);
    assert(target>=0);
    /* A reduced soft limit can still fit the private sockets. Unrelated
     * queued rights of this UID must not make pidfd_getfd a guest send. */
    int pair[2],rights[40];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    for (unsigned i=0;i<sizeof(rights)/sizeof(*rights);i++) rights[i]=ready[0];
    char control[CMSG_SPACE(sizeof(rights))]={0};
    struct iovec payload={.iov_base=rights,.iov_len=1};
    struct msghdr message={.msg_iov=&payload,.msg_iovlen=1,
        .msg_control=control,.msg_controllen=sizeof(control)};
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS;
    header->cmsg_len=CMSG_LEN(sizeof(rights));
    memcpy(CMSG_DATA(header),rights,sizeof(rights));
    assert(sendmsg(pair[1],&message,0)==1);
    /* The receiver's own in-flight quota is unrelated to pidfd_getfd too.
     * Exhaust its slots independently, then reuse the same pidfd. */
    struct rlimit original;
    assert(!getrlimit(RLIMIT_NOFILE,&original));
    struct rlimit small=original;
    if (small.rlim_cur>32) small.rlim_cur=32;
    assert(!setrlimit(RLIMIT_NOFILE,&small));
    int fillers[32],fd;
    unsigned count=0;
    while ((fd=fcntl(ready[0],F_DUPFD_CLOEXEC,0))>=0) {
        assert(count<32);
        fillers[count++]=fd;
    }
    assert(errno==EMFILE && count);
    errno=0;
    int full=syscall(SYS_pidfd_getfd,target,file,0);
    if (full!=-1 || errno!=EMFILE) fprintf(stderr,"pidfd full table: result=%d errno=%d\n",full,errno);
    assert(full==-1 && errno==EMFILE);
    while (count) assert(!close(fillers[--count]));
    int copy=syscall(SYS_pidfd_getfd,target,file,0);
    assert(copy>=0 && fcntl(copy,F_GETFD)==FD_CLOEXEC);
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    assert(!close(pair[0]) && !close(pair[1]));
    char byte;
    assert(read(copy,&byte,1)==1 && byte=='b');
    assert(write(release[1],"x",1)==1);
    assert(read(ready[0],&byte,1)==1 && byte=='r');
    int replaced=syscall(SYS_pidfd_getfd,target,file,0);
    assert(replaced>=0 && fcntl(replaced,F_GETFD)==FD_CLOEXEC);
    assert(read(replaced,&byte,1)==1 && byte=='n');
    assert(write(release[1],"x",1)==1);
    exited(child,0);
    assert(lseek(copy,0,SEEK_CUR)==3 && lseek(replaced,0,SEEK_CUR)==2);
    assert(!close(replaced));
    assert(!close(copy) && !close(target) && !close(ready[0]) && !close(release[1]));
}
static void pidfd_copy_stopped(int interrupt_again) {
    /* A debugger holds the stop while a different process (the parent)
     * copies an OFD. Neither operation depends on the debugger continuing. */
    int channel[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t parent=fork(); assert(parent>=0);
    char byte;
    if (!parent) {
        assert(!close(channel[0]));
        int ready[2],release[2];
        assert(!pipe(ready) && !pipe(release));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!close(channel[1]) && !close(ready[0]) && !close(release[1]));
            int fd=memfd_create("stopped",MFD_CLOEXEC);
            assert(fd>=0 && write(fd,"ab",2)==2 && !lseek(fd,0,SEEK_SET));
            assert(write(ready[1],&fd,sizeof(fd))==sizeof(fd));
            /* EVENT_WAIT: the debugger has detached; a lost handoff fails the fixture. */
            assert(read(release[0],&byte,1)==1);
            assert(read(fd,&byte,1)==1 && byte=='b');
            _exit(0);
        }
        assert(!close(ready[1]) && !close(release[0]));
        int fd;
        assert(read(ready[0],&fd,sizeof(fd))==sizeof(fd));
        int target=syscall(SYS_pidfd_open,child,0); assert(target>=0);
        assert(write(channel[1],&child,sizeof(child))==sizeof(child));
        assert(read(channel[1],&byte,1)==1);
        int copy=syscall(SYS_pidfd_getfd,target,fd,0);
        assert(copy>=0 && fcntl(copy,F_GETFD)==FD_CLOEXEC);
        assert(read(copy,&byte,1)==1 && byte=='a');
        assert(write(channel[1],&byte,1)==1 && read(channel[1],&byte,1)==1);
        assert(write(release[1],&byte,1)==1);
        exited(child,0);
        _exit(0);
    }
    assert(!close(channel[1]));
    pid_t child;
    assert(read(channel[0],&child,sizeof(child))==sizeof(child));
    assert(!ptrace(PTRACE_SEIZE,child,0,0) && !ptrace(PTRACE_INTERRUPT,child,0,0));
    assert((unsigned)stop(child)>>16==PTRACE_EVENT_STOP);
    struct user_pt_regs saved,actual;
    struct iovec io={&saved,sizeof(saved)};
    assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io) && io.iov_len==sizeof(saved));
    /* A second interrupt is owed on continuation. It must neither block
     * the copy at the current stop nor be consumed by the borrowed call. */
    if (interrupt_again) assert(!ptrace(PTRACE_INTERRUPT,child,0,0));
    assert(write(channel[0],"x",1)==1);
    /* Sample the stopped image during the handoff as well as after it. */
    for (unsigned i=0;i<=8;i++) {
        if (i==8) assert(read(channel[0],&byte,1)==1 && byte=='a');
        io=(struct iovec){&actual,sizeof(actual)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io) && io.iov_len==sizeof(actual));
        assert(!memcmp(&actual,&saved,sizeof(saved)));
    }
    if (interrupt_again) {
        assert(!ptrace(PTRACE_CONT,child,0,0));
        assert((unsigned)stop(child)>>16==PTRACE_EVENT_STOP);
    }
    assert(!ptrace(PTRACE_DETACH,child,0,0));
    assert(write(channel[0],"x",1)==1 && !close(channel[0]));
    exited(parent,0);
}
static void *pidfd_notified_peer(void *unused) {
    (void)unused;
    uint64_t number;
    assert(seccomp_trace_call(SYS_getpid,&number)==617);
    return NULL;
}
static void debugger_directory(char directory[PATH_MAX]) {
    const char *base=getenv("TMPDIR");
    int n=snprintf(directory,PATH_MAX,"%s/md-debugger-XXXXXX",base && *base ? base : "/tmp");
    assert(n>0 && n<PATH_MAX);
    assert(mkdtemp(directory));
}
static void pidfd_copy_watch(int foreign) {
    char directory[PATH_MAX];
    debugger_directory(directory);
    int channel[2];
    if (foreign) assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t child=foreign ? fork() : 0;
    assert(child>=0);
    struct { int fd,wd; } original;
    if (!child) {
        original.fd=inotify_init1(IN_NONBLOCK|IN_CLOEXEC); assert(original.fd>=0);
        original.wd=inotify_add_watch(original.fd,directory,IN_CREATE); assert(original.wd>0);
        if (foreign) {
            assert(!close(channel[1]) && write(channel[0],&original,sizeof(original))==sizeof(original));
            char byte;
            assert(read(channel[0],&byte,1)==1);
            _exit(0);
        }
    } else assert(!close(channel[0]) && read(channel[1],&original,sizeof(original))==sizeof(original));
    int target=syscall(SYS_pidfd_open,child ? child : getpid(),0);
    assert(target>=0);
    int copy=syscall(SYS_pidfd_getfd,target,original.fd,0);
    assert(copy>=0 && fcntl(copy,F_GETFD)==FD_CLOEXEC);
    if (foreign) {
        assert(write(channel[1],"x",1)==1 && !close(channel[1]));
        exited(child,0);
    } else assert(!close(original.fd));
    assert(!close(target));
    char path[PATH_MAX];
    int n=snprintf(path,sizeof(path),"%s/item",directory);
    assert(n>0 && n<(int)sizeof(path));
    int fd=open(path,O_CREAT|O_EXCL|O_WRONLY,0600); assert(fd>=0 && !close(fd));
    struct pollfd p={copy,POLLIN,0};
    /* EVENT_WAIT: publication must wake the alias after the original closes. */
    assert(poll(&p,1,5000)==1 && (p.revents&POLLIN));
    int bytes=0;
    assert(!ioctl(copy,FIONREAD,&bytes) && bytes>=(int)sizeof(struct inotify_event));
    char record[256];
    assert(read(copy,record,sizeof(record))==bytes);
    assert(md_test_watch_named(record,bytes,original.wd,IN_CREATE,"item"));
    assert(!close(copy) && !unlink(path) && !rmdir(directory));
    printf("PASS pidfd_getfd watch delivery foreign=%d\n",foreign);
}
static void pidfd_copy_read(void) {
    int data[2]; assert(!pipe2(data,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        /* Reuse a proc slot for ordinary IO. The observer must see the
         * application's read exit, never the interruption used to copy an FD. */
        int fd=open("/proc/self/status",O_RDONLY|O_CLOEXEC);
        assert(fd>=0 && dup3(data[0],fd,O_CLOEXEC)==fd);
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_read,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|17),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        assert(!ptrace(PTRACE_TRACEME,0,0,0) && !raise(SIGSTOP));
        char byte;
        /* EVENT_WAIT: the tracer must obtain the writer before releasing
         * this read. The fixture deadline bounds a missing handoff. */
        assert(read(fd,&byte,1)==1 && byte=='w');
        _exit(0);
    }
    assert(!close(data[0]) && !close(data[1]));
    assert(WSTOPSIG(stop(child))==SIGSTOP);
    int target=syscall(SYS_pidfd_open,child,0); assert(target>=0);
    assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACESECCOMP));
    assert(!ptrace(PTRACE_CONT,child,0,0));
    seccomp_stop(child);
    struct ptrace_syscall_info info;
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
    assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==SYS_read);
    assert(!ptrace(PTRACE_SYSCALL,child,0,0));
    int writer=syscall(SYS_pidfd_getfd,target,data[1],0);
    assert(writer>=0 && write(writer,"w",1)==1 && !close(writer) && !close(target));
    assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
    if (info.op!=PTRACE_SYSCALL_INFO_EXIT || info.exit.rval!=1)
        fprintf(stderr,"copied writer: stop=%u value=%lld\n",info.op,(long long)info.exit.rval);
    assert(info.op==PTRACE_SYSCALL_INFO_EXIT && info.exit.rval==1);
    assert(!ptrace(PTRACE_CONT,child,0,0));
    exited(child,0);
}
struct pidfd_wait_context { atomic_int ready, done; };
static void *pidfd_wait_sibling(void *argument) {
    struct pidfd_wait_context *context=argument;
    atomic_store_explicit(&context->ready,1,memory_order_release);
    while (!atomic_load_explicit(&context->done,memory_order_acquire))
        syscall(SYS_futex,&context->done,FUTEX_WAIT_PRIVATE,0,NULL,NULL,0);
    return NULL;
}
static void pidfd_copy_shared_wait(void) {
    int pair[2],notice[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair) && !pipe2(notice,O_CLOEXEC));
    assert(write(pair[0],"a",1)==1);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!close(notice[0]));
        struct pidfd_wait_context context={0};
        pthread_t sibling;
        assert(!pthread_create(&sibling,NULL,pidfd_wait_sibling,&context));
        while (!atomic_load_explicit(&context.ready,memory_order_acquire)) sched_yield();
        assert(write(notice[1],"r",1)==1 && !close(notice[1]));
        char data[2]={0};
        struct sockaddr_un peer;
        socklen_t length=sizeof(peer);
        assert(recvfrom(pair[1],data,sizeof(data),MSG_WAITALL,(void *)&peer,&length)==2);
        assert(data[0]=='a' && data[1]=='b');
        atomic_store_explicit(&context.done,1,memory_order_release);
        syscall(SYS_futex,&context.done,FUTEX_WAKE_PRIVATE,1,NULL,NULL,0);
        assert(!pthread_join(sibling,NULL));
        _exit(0);
    }
    assert(!close(notice[1]));
    char marker;
    assert(read(notice[0],&marker,1)==1 && marker=='r' && !close(notice[0]));
    int target=syscall(SYS_pidfd_open,child,0); assert(target>=0);
    for (;;) {
        int pending;
        assert(!ioctl(pair[1],FIONREAD,&pending));
        if (!pending) break;
        sched_yield();
    }
    int copy=syscall(SYS_pidfd_getfd,target,pair[1],0);
    if (copy<0) fprintf(stderr,"pidfd shared-wait copy errno=%d\n",errno);
    assert(copy>=0 && fcntl(copy,F_GETFD)==FD_CLOEXEC);
    int type=0; socklen_t length=sizeof(type);
    assert(!getsockopt(copy,SOL_SOCKET,SO_TYPE,&type,&length) && type==SOCK_STREAM);
    assert(!close(copy) && !close(target) && write(pair[0],"b",1)==1);
    exited(child,0);
    assert(!close(pair[0]) && !close(pair[1]));
    puts("PASS pidfd_getfd preserves shared-table MSG_WAITALL target");
}
static void pidfd_type_test(void) {
    int file=memfd_create("pidfd-type",MFD_CLOEXEC);
    int stream[2],pair[2];
    assert(file>=0 && !pipe2(stream,O_CLOEXEC));
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    int directory=open("/proc/self",O_PATH|O_CLOEXEC);
    assert(directory>=0);
    const int descriptors[]={file,stream[0],pair[0],directory,-1};
    for (unsigned i=0;i<sizeof(descriptors)/sizeof(*descriptors);++i) {
        int fd=descriptors[i];
        errno=0;
        long result=syscall(SYS_pidfd_send_signal,fd,0,NULL,0);
        if (result!=-1 || errno!=EBADF)
            fprintf(stderr,"pidfd type index=%u result=%ld errno=%d\n",i,result,errno);
        assert(result==-1 && errno==EBADF);
    }
    assert(!close(file) && !close(stream[0]) && !close(stream[1]));
    assert(!close(pair[0]) && !close(pair[1]) && !close(directory));
    int gate[2]; assert(!pipe2(gate,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!close(gate[1]));
        /* EVENT_WAIT: the parent releases the child after the live-pidfd probe. */
        char byte; assert(read(gate[0],&byte,1)==0);
        _exit(0);
    }
    assert(!close(gate[0]));
    int process=syscall(SYS_pidfd_open,child,0); assert(process>=0);
    assert(!syscall(SYS_pidfd_send_signal,process,0,NULL,0));
    assert(!close(gate[1]));
    int status; assert(waitpid(child,&status,0)==child && !status);
    errno=0;
    assert(syscall(SYS_pidfd_send_signal,process,0,NULL,0)==-1 && errno==ESRCH);
    assert(!close(process));
    errno=0;
    assert(syscall(SYS_pidfd_send_signal,process,0,NULL,0)==-1 && errno==EBADF);
    puts("PASS pidfd descriptor type, live identity, reaped identity and closed slot");
}
static void pidfd_copy_test(void) {
    pidfd_copy_read();
    pidfd_copy_shared_wait();
    pidfd_copy_watch(1);
    pidfd_copy_watch(0);
    pidfd_copy_position();
    pidfd_copy_stopped(0);
    pidfd_copy_stopped(1);
    for (unsigned self=0;self<2;++self) for (unsigned query=0;query<3;++query) {
        int nr=query ? SYS_rt_sigprocmask : SYS_getpid;
        int continuing=query==2;
        int pressure=self && !query;
        int ready[2],release[2]; assert(!pipe(ready) && !pipe(release));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            pid_t pid=getpid();
            uint64_t before=0;
            assert(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&before,sizeof(before)));
            assert(!close(ready[0]) && !close(release[1]));
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,nr,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
            assert(fd>=0);
            if (self) {
                int process=syscall(SYS_pidfd_open,pid,0); assert(process>=0);
                int copy=syscall(SYS_pidfd_getfd,process,fd,0); assert(copy>=0);
                assert(!close(fd) && !close(process)); fd=copy;
            }
            assert(write(ready[1],&fd,sizeof(fd))==sizeof(fd));
            char byte; assert(read(release[0],&byte,1)==1);
            assert(!close(fd));
            pthread_t peer;
            struct rlimit saved;
            if (pressure) {
                assert(!pthread_create(&peer,NULL,pidfd_notified_peer,NULL));
                assert(!getrlimit(RLIMIT_NOFILE,&saved));
                struct rlimit low=saved; low.rlim_cur=0;
                assert(!setrlimit(RLIMIT_NOFILE,&low));
            }
            uint64_t number=UINT64_MAX;
            long result=query ? syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&number,sizeof(number))
                : seccomp_trace_call(SYS_getpid,&number);
            if (result!=(continuing ? 0 : 617)) fprintf(stderr,"notification query=%u self=%u result=%ld errno=%d\n",query,self,result,errno);
            assert(result==(continuing ? 0 : 617));
            if (query) assert(number==(continuing ? before : UINT64_MAX));
            if (pressure) {
                assert(!setrlimit(RLIMIT_NOFILE,&saved));
                assert(!pthread_join(peer,NULL));
            }
            int next=open("/dev/null",O_RDONLY|O_CLOEXEC);
            assert(next>=0 && !close(next));
            _exit(0);
        }
        assert(!close(ready[1]) && !close(release[0]));
        int number; assert(read(ready[0],&number,sizeof(number))==sizeof(number));
        int process=syscall(SYS_pidfd_open,child,0); assert(process>=0);
        assert(fcntl(process,F_GETFD)==FD_CLOEXEC);
        errno=0; assert(syscall(SYS_pidfd_getfd,process,number,1)==-1 && errno==EINVAL);
        assert(fcntl(process,F_GETFD)==FD_CLOEXEC);
        errno=0; assert(syscall(SYS_pidfd_getfd,process,-1,0)==-1 && errno==EBADF);
        assert(fcntl(process,F_GETFD)==FD_CLOEXEC);
        int copy=syscall(SYS_pidfd_getfd,process,number,0);
        if (copy<0) {
            fprintf(stderr,"pidfd copy child=%d fd=%d self=%u query=%u errno=%d\n",child,number,self,query,errno);
            char path[64],info[1024];
            snprintf(path,sizeof(path),"/proc/self/fdinfo/%d",process);
            int description=open(path,O_RDONLY|O_CLOEXEC);
            ssize_t size=description<0 ? -1 : read(description,info,sizeof(info)-1);
            if (size>=0) { info[size]=0; fprintf(stderr,"pidfd info: %s",info); }
            else fprintf(stderr,"pidfd info failed errno=%d\n",errno);
            if (description>=0) close(description);
            /* Its abort path may itself need the unanswered notification. */
            assert(!kill(child,SIGKILL));
            int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
        }
        assert(copy>=0);
        assert(fcntl(copy,F_GETFD)==FD_CLOEXEC);
        assert(write(release[1],"x",1)==1);
        struct seccomp_notif notification={0},sibling={0};
        assert(!ioctl(copy,SECCOMP_IOCTL_NOTIF_RECV,&notification));
        if (pressure) {
            /* EVENT_WAIT: both threads must remain parked while the parent
             * copies an existing FD. The fixture watchdog bounds a deadlock. */
            assert(!ioctl(copy,SECCOMP_IOCTL_NOTIF_RECV,&sibling));
            if (sibling.pid==(unsigned)child) {
                struct seccomp_notif temp=notification; notification=sibling; sibling=temp;
            }
            assert(sibling.pid!=(unsigned)child && sibling.data.nr==nr && sibling.id!=notification.id);
        }
        assert(notification.pid==(unsigned)child && notification.data.nr==nr);
        /* The child cannot leave this call before we reply. Looking up
         * its still-open pipe must preserve this same notification. */
        int writer=syscall(SYS_pidfd_getfd,process,ready[1],0);
        assert(writer>=0 && fcntl(writer,F_GETFD)==FD_CLOEXEC);
        assert(!ioctl(copy,SECCOMP_IOCTL_NOTIF_ID_VALID,&notification.id));
        char byte;
        assert(write(writer,"p",1)==1 && read(ready[0],&byte,1)==1 && byte=='p');
        assert(!close(writer) && !close(process));
        struct seccomp_notif_resp reply={.id=notification.id,.val=continuing ? 0 : 617,
            .flags=continuing ? SECCOMP_USER_NOTIF_FLAG_CONTINUE : 0};
        assert(!ioctl(copy,SECCOMP_IOCTL_NOTIF_SEND,&reply));
        if (pressure) {
            reply.id=sibling.id;
            assert(!ioctl(copy,SECCOMP_IOCTL_NOTIF_SEND,&reply));
        }
        exited(child,0);
        assert(!close(copy) && !close(ready[0]) && !close(release[1]));
    }
}
struct proc_thread_input { int fd; ino_t inode; pid_t leader; };
static void *proc_thread_files(void *opaque) {
    const struct proc_thread_input *input=opaque;
    /* Bionic realpath uses /proc/self/fd, which names the leader's table
     * even after this thread closes and reuses a descriptor privately. */
    char *expected_cwd=realpath("/etc",NULL);
    assert(expected_cwd && strcmp(expected_cwd,"/"));
    assert(!unshare(CLONE_FILES|CLONE_FS));
    assert(!close(input->fd));
    char path[128],text[1024],owner[64];
    assert(!chdir("/etc"));
    ssize_t length=readlink("/proc/thread-self/cwd",text,sizeof(text));
    assert(length>0 && length<(ssize_t)sizeof(text) && (size_t)length==strlen(expected_cwd)
        && !memcmp(text,expected_cwd,length));
    free(expected_cwd);
    snprintf(path,sizeof(path),"/proc/thread-self/fd/%d",input->fd);
    errno=0; assert(readlink(path,text,sizeof(text))==-1 && errno==ENOENT);
    for (unsigned i=0;i<3;++i) {
        if (!i) snprintf(owner,sizeof(owner),"self");
        else if (i==1) snprintf(owner,sizeof(owner),"%d",input->leader);
        else snprintf(owner,sizeof(owner),"%d/task/%d",input->leader,input->leader);
        snprintf(path,sizeof(path),"/proc/%s/fd/%d",owner,input->fd);
        assert(readlink(path,text,sizeof(text))==1 && text[0]=='/');
        snprintf(path,sizeof(path),"/proc/%s/fdinfo/%d",owner,input->fd);
        int info=open(path,O_RDONLY|O_CLOEXEC); assert(info>=0);
        ssize_t size=read(info,text,sizeof(text)-1); assert(size>0);
        text[size]=0;
        char expected[64]; snprintf(expected,sizeof(expected),"ino:\t%llu\n",(unsigned long long)input->inode);
        assert(strstr(text,expected));
        assert(!close(info));
        snprintf(path,sizeof(path),"/proc/%s/cwd",owner);
        assert(readlink(path,text,sizeof(text))==1 && text[0]=='/');
    }
    snprintf(path,sizeof(path),"/dev/fd/%d",input->fd);
    ssize_t alias=readlink(path,text,sizeof(text));
    if (alias!=1 || text[0]!='/')
        fprintf(stderr,"proc thread alias %s result=%zd errno=%d target=%.*s\n",
            path,alias,errno,alias>0 ? (int)alias : 0,text);
    assert(alias==1 && text[0]=='/');
    return NULL;
}
static void proc_thread_test(void) {
    assert(!chdir("/"));
    struct proc_thread_input input={.fd=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC),.leader=getpid()};
    assert(input.fd>=0);
    struct stat st; assert(!fstat(input.fd,&st)); input.inode=st.st_ino;
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,proc_thread_files,&input));
    assert(!pthread_join(thread,NULL));
    assert(fcntl(input.fd,F_GETFD)==FD_CLOEXEC && !close(input.fd));
    char cwd[2]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/"));
}
static void proc_fd_test(int native_control) {
    int cwd=open(".",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(cwd>=0);
    int ready[2],release[2]; assert(!pipe(ready) && !pipe(release));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!close(ready[0]) && !close(release[1]));
        int fds[]={open("/",O_PATH|O_DIRECTORY|O_CLOEXEC),
            open("/proc/self/status",O_RDONLY|O_CLOEXEC),
            open("/dev",O_PATH|O_DIRECTORY|O_CLOEXEC)};
        assert(fds[0]>=0 && fds[1]>=0 && fds[2]>=0);
        struct stat metadata;
        assert(fds[0]!=fds[1] && !fstat(fds[0],&metadata) && S_ISDIR(metadata.st_mode));
        assert(write(ready[1],fds,sizeof(fds))==sizeof(fds));
        char byte; assert(read(release[0],&byte,1)==1);
        _exit(0);
    }
    assert(!close(ready[1]) && !close(release[0]));
    int fds[3]; assert(read(ready[0],fds,sizeof(fds))==sizeof(fds));
    for (unsigned i=0;i<3;++i) {
        char path[80]; snprintf(path,sizeof(path),"/proc/%d/fd/%d",child,fds[i]);
        char link[128],expected[128];
        ssize_t length=readlink(path,link,sizeof(link)-1);
        if (length<0) fprintf(stderr,"foreign proc readlink %s errno=%d\n",path,errno);
        assert(length>0);
        link[length]=0;
        if (i==1) snprintf(expected,sizeof(expected),"/proc/%d/status",child);
        else snprintf(expected,sizeof(expected),"%s",i==2 ? "/dev" : "/");
        assert(!strcmp(link,expected));
        int flags=(i==1 ? O_RDONLY : O_PATH|O_DIRECTORY)|O_CLOEXEC;
        int fd=open(path,flags);
        if (fd<0) fprintf(stderr,"foreign proc open %s flags=%x errno=%d\n",path,flags,errno);
        assert(fd>=0 && fcntl(fd,F_GETFD)==FD_CLOEXEC);
        struct stat st; assert(!fstat(fd,&st));
        struct stat named; assert(!stat(path,&named));
        assert(st.st_dev==named.st_dev && st.st_ino==named.st_ino);
        /* An O_PATH handle does not imply read access to the host's /dev.
         * Its proc alias must preserve the same denial, not grant access. */
        int denied=native_control && access(expected,R_OK) ? errno : 0;
        if (denied) assert(denied==EACCES && access(path,R_OK)==-1 && errno==denied);
        else assert(!access(path,R_OK));
        errno=0;
        int changed=chdir(path);
        if (i==1) assert(changed==-1 && errno==ENOTDIR);
        else {
            char current[4096];
            assert(!changed && getcwd(current,sizeof(current)) && !strcmp(current,expected));
            assert(!fchdir(cwd));
        }
        if (i!=1) {
            assert(S_ISDIR(st.st_mode));
            int proc=openat(fd,i==2 ? "fd" : "proc",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(proc>=0);
            assert(!close(proc));
        } else {
            char text[128]; assert(read(fd,text,sizeof(text))>0);
            assert(S_ISREG(st.st_mode));
        }
        assert(!close(fd));
        const char *suffixes[]={"/","/.",i==2 ? "/fd/." : "/proc"};
        for (unsigned j=0;j<sizeof(suffixes)/sizeof(*suffixes);++j) {
            snprintf(path,sizeof(path),"/proc/%d/fd/%d%s",child,fds[i],suffixes[j]);
            errno=0;
            fd=open(path,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if (i==1) assert(fd==-1 && errno==ENOTDIR);
            else {
                assert(fd>=0 && !fstat(fd,&st) && S_ISDIR(st.st_mode));
                assert(!close(fd));
                assert(!fstatat(AT_FDCWD,path,&st,AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode));
                assert(!chdir(path) && !fchdir(cwd));
            }
        }
    }
    assert(write(release[1],"x",1)==1);
    exited(child,0);
    assert(!close(ready[0]) && !close(release[1]) && !close(cwd));
}
static void service_gate_test(void) {
    const unsigned actions[]={SECCOMP_RET_ERRNO|EACCES,SECCOMP_RET_TRACE|41,SECCOMP_RET_KILL_PROCESS};
    for (unsigned i=0;i<sizeof(actions)/sizeof(*actions);++i) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            int directory=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_chdir,0,1),
                BPF_STMT(BPF_RET|BPF_K,actions[i]),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
            assert(!fchdir(directory));
            char path[128]; assert(getcwd(path,sizeof(path)) && !strcmp(path,"/"));
            if (i<2) {
                errno=0;
                assert(chdir("/")==-1 && errno==(i ? ENOSYS : EACCES));
            }
            assert(!close(directory));
            _exit(0);
        }
        exited(child,0);
    }
}
static void pending_peek_test(void) {
    for (unsigned logical=0;logical<2;++logical) for (unsigned shared=0;shared<2;++shared) {
        int signal=SIGRTMIN+1;
        pid_t parent=getpid(),child=fork(); assert(child>=0);
        if (!child) {
            sigset_t set; sigemptyset(&set); sigaddset(&set,signal);
            if (logical) sigaddset(&set,SIGSYS);
            assert(!sigprocmask(SIG_BLOCK,&set,NULL));
            assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
            if (logical) {
                siginfo_t info;
                assert(sigwaitinfo(&set,&info)==SIGSYS && info.si_pid==parent && info.si_value.sival_int==77);
            }
            for (int i=0;i<3;++i) {
                siginfo_t info;
                assert(sigwaitinfo(&set,&info)==signal && info.si_pid==parent
                    && info.si_value.sival_int==11*(i+1));
            }
            _exit(0);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        if (logical) {
            siginfo_t info={.si_signo=SIGSYS,.si_code=SI_QUEUE,.si_pid=parent,.si_uid=getuid()};
            info.si_value.sival_int=77;
            assert(!(shared ? syscall(SYS_rt_sigqueueinfo,child,SIGSYS,&info)
                : syscall(SYS_rt_tgsigqueueinfo,child,child,SIGSYS,&info)));
        }
        for (int i=0;i<3;++i) {
            siginfo_t info={.si_signo=signal,.si_code=SI_QUEUE,.si_pid=parent,.si_uid=getuid()};
            info.si_value.sival_int=11*(i+1);
            assert(!(shared ? syscall(SYS_rt_sigqueueinfo,child,signal,&info)
                : syscall(SYS_rt_tgsigqueueinfo,child,child,signal,&info)));
        }
        struct ptrace_peeksiginfo_args args={.nr=8,.flags=shared ? PTRACE_PEEKSIGINFO_SHARED : 0};
        siginfo_t values[8];
        for (unsigned repeat=0;repeat<2;++repeat) {
            assert(ptrace(PTRACE_PEEKSIGINFO,child,&args,values)==3+logical);
            if (logical) assert(values[0].si_signo==SIGSYS && values[0].si_pid==parent
                && values[0].si_uid==getuid() && values[0].si_value.sival_int==77);
            for (int i=0;i<3;++i) assert(values[i+logical].si_signo==signal && values[i+logical].si_pid==parent
                && values[i+logical].si_uid==getuid() && values[i+logical].si_value.sival_int==11*(i+1));
        }
        args.off=1; assert(ptrace(PTRACE_PEEKSIGINFO,child,&args,values)==2+logical
            && values[0].si_value.sival_int==(logical ? 11 : 22));
        args.off=UINT64_MAX; assert(!ptrace(PTRACE_PEEKSIGINFO,child,&args,values));
        args.off=0; args.nr=0; assert(!ptrace(PTRACE_PEEKSIGINFO,child,&args,NULL));
        args.nr=-1; errno=0; assert(ptrace(PTRACE_PEEKSIGINFO,child,&args,values)==-1 && errno==EINVAL);
        args.nr=8; args.flags=2; errno=0;
        assert(ptrace(PTRACE_PEEKSIGINFO,child,&args,values)==-1 && errno==EINVAL);
        args.flags=shared ? PTRACE_PEEKSIGINFO_SHARED : 0; errno=0;
        assert(ptrace(PTRACE_PEEKSIGINFO,child,&args,NULL)==-1 && errno==EFAULT);
        size_t page=sysconf(_SC_PAGESIZE);
        char *memory=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        assert(memory!=MAP_FAILED && !mprotect(memory+page,page,PROT_NONE));
        assert(ptrace(PTRACE_PEEKSIGINFO,child,&args,memory+page-sizeof(siginfo_t))==1);
        assert(!munmap(memory,2*page));
        assert(!ptrace(PTRACE_CONT,child,0,0));
        exited(child,0);
    }
}
static int syscall_info_test(void) {
    uid_t uid=getuid();
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME,0,0,0));
        assert(!syscall(SYS_tgkill,getpid(),gettid(),SIGSTOP));
        uint64_t visible;
        assert(seccomp_trace_call(SYS_getpid,&visible)==617 && visible==SYS_getppid);
        _exit(0);
    }
    assert(WSTOPSIG(stop(child))==SIGSTOP);
    assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD));
    assert(!ptrace(PTRACE_SYSCALL,child,0,0));
    assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
    struct ptrace_syscall_info info;
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
    assert(info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_getpid);
    struct user_pt_regs regs; struct iovec io={&regs,sizeof(regs)};
    assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
    uint64_t original=info.entry.args[0];
    regs.pc+=4; regs.regs[0]=999; regs.regs[1]=123; regs.regs[8]=SYS_getppid;
    assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
    int sync_x0=info.entry.args[0]==999;
    assert(original==(uint64_t)(long)AT_FDCWD);
    assert(sync_x0 || info.entry.args[0]==original);
    const char *control=getenv("TEST_PTRACE_X0");
    if (control) assert(!strcmp(control,sync_x0 ? "updated" : "original"));
    assert(info.instruction_pointer==regs.pc && info.stack_pointer==regs.sp
        && info.entry.nr==SYS_getpid && info.entry.args[1]==123);
    int number=SYS_getuid; struct iovec nr={&number,sizeof(number)};
    assert(!ptrace(PTRACE_SETREGSET,child,NT_ARM_SYSTEM_CALL,&nr));
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0 && info.entry.nr==SYS_getuid
        && info.entry.args[0]==(sync_x0 ? 999 : original));
    assert(!ptrace(PTRACE_SYSCALL,child,0,0));
    assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
    assert(info.op==PTRACE_SYSCALL_INFO_EXIT && info.exit.rval==uid && !info.exit.is_error);
    assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
    regs.regs[0]=617;
    assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0 && info.exit.rval==617);
    assert(!ptrace(PTRACE_CONT,child,0,0)); exited(child,0);
    return sync_x0;
}
static void syscall_emulation_test(void) {
    for (unsigned mode=0;mode<2;++mode) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,0,0));
            /* The next entry must be clone, not libc's raise mask restore. */
            assert(!syscall(SYS_tgkill,getpid(),gettid(),SIGSTOP));
            pid_t next=(pid_t)syscall(SYS_clone,SIGCHLD,0,0,0,0);
            assert(next>=0);
            if (!next) _exit(0);
            uint64_t visible;
            assert(seccomp_trace_call(SYS_getpid,&visible)==617);
            _exit(0);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEFORK));
        assert(!ptrace(mode ? PTRACE_SYSCALL : PTRACE_CONT,child,0,0));
        if (mode) {
            struct ptrace_syscall_info info={0};
            assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0
                && info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_clone);
            assert(!ptrace(PTRACE_CONT,child,0,0));
        }
        assert((unsigned)stop(child)>>16==PTRACE_EVENT_FORK);
        unsigned long next; assert(!ptrace(PTRACE_GETEVENTMSG,child,0,&next));
        assert(!ptrace(PTRACE_SYSEMU,child,0,0));
        assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0
            && info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_getpid);
        struct user_pt_regs regs; struct iovec io={&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        regs.regs[0]=617; assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
        assert(!ptrace(PTRACE_CONT,child,0,0)); exited(child,0);
        stop((pid_t)next); assert(!ptrace(PTRACE_CONT,(pid_t)next,0,0)); exited((pid_t)next,0);
    }
    const unsigned actions[]={SECCOMP_RET_TRACE|17,SECCOMP_RET_ERRNO|EACCES,SECCOMP_RET_KILL_PROCESS};
    for (unsigned which=0;which<sizeof(actions)/sizeof(*actions);++which)
    for (unsigned stepping=0;stepping<2;++stepping) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            pid_t pid=getpid(),tid=gettid();
            assert(!ptrace(PTRACE_TRACEME,0,0,0));
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpid,0,1),
                BPF_STMT(BPF_RET|BPF_K,actions[which]),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
            assert(!syscall(SYS_tgkill,pid,tid,SIGSTOP));
            uint64_t number;
            assert(seccomp_trace_call(SYS_getpid,&number)==617 && number==SYS_getpid);
            _exit(0);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACESECCOMP));
        assert(!ptrace(PTRACE_SYSEMU,child,0,0));
        assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
        struct ptrace_syscall_info info;
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        assert(info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_getpid);
        struct user_pt_regs regs; struct iovec io={&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        regs.regs[0]=617;
        assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
        assert(!ptrace(stepping ? PTRACE_SYSCALL : PTRACE_CONT,child,0,0));
        if (stepping) {
            assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            assert(info.op==PTRACE_SYSCALL_INFO_EXIT && info.exit.rval==617);
            assert(!ptrace(PTRACE_CONT,child,0,0));
        }
        exited(child,0);
    }
}
static int untraced_child(void *unused) {
    (void)unused;
    int fd=open("/etc/passwd",O_RDONLY); assert(fd>=0);
    char bytes[64]; assert(read(fd,bytes,sizeof(bytes))>0); assert(!close(fd));
    struct stat st; assert(!stat("/etc/passwd",&st) && st.st_size>0);
    return 42;
}
static void untraced_clone_test(void) {
    for (unsigned traced=0;traced<2;++traced) {
        pid_t parent=fork(); assert(parent>=0);
        if (!parent) {
            if (traced) { assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP); }
            size_t size=1024*1024;
            char *stack=malloc(size); assert(stack);
            for (unsigned shared=0;shared<2;++shared) for (unsigned signal=0;signal<2;++signal) {
                int flags=CLONE_UNTRACED|(shared ? CLONE_FS|CLONE_FILES : 0)|(signal ? SIGCHLD : 0);
                pid_t child=clone(untraced_child,stack+size,flags,NULL); assert(child>0);
                int status;
                /* EVENT_WAIT: child completion; fixture runner bounds a missing birth/exit. */
                assert(waitpid(child,&status,signal ? 0 : __WCLONE)==child);
                assert(WIFEXITED(status) && WEXITSTATUS(status)==42);
            }
            free(stack); _exit(0);
        }
        if (!traced) { exited(parent,0); continue; }
        assert(WSTOPSIG(stop(parent))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,parent,0,PTRACE_O_TRACEFORK|PTRACE_O_TRACECLONE));
        assert(!ptrace(PTRACE_CONT,parent,0,0));
        for (;;) {
            int status; assert(waitpid(parent,&status,0)==parent);
            if (WIFEXITED(status)) { assert(!WEXITSTATUS(status)); break; }
            assert(WIFSTOPPED(status) && !(status>>16) && WSTOPSIG(status)==SIGCHLD);
            assert(!ptrace(PTRACE_CONT,parent,0,SIGCHLD));
        }
    }
}
static void attach_test(int seize, int trace_exit) {
    int ready[2], release[2]; assert(!pipe(ready) && !pipe(release));
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        close(ready[0]); close(release[1]);
        assert(write(ready[1], "r", 1) == 1);
        char c; assert(read(release[0], &c, 1) == 1); _exit(7);
    }
    close(ready[1]); close(release[0]);
    char c; assert(read(ready[0], &c, 1) == 1); close(ready[0]);
    if (seize) {
        assert(!ptrace(PTRACE_SEIZE, child, 0, PTRACE_O_TRACEEXIT));
        assert(!ptrace(PTRACE_INTERRUPT, child, 0, 0));
        siginfo_t info = {0};
        assert(!waitid(P_PID, child, &info, WSTOPPED | WNOWAIT));
        assert(info.si_pid == child && info.si_code == CLD_TRAPPED);
        assert(info.si_status == (SIGTRAP | PTRACE_EVENT_STOP << 8));
        assert(!waitid(P_PID, child, &info, WSTOPPED | WNOWAIT));
    } else assert(!ptrace(PTRACE_ATTACH, child, 0, 0));
    int status = stop(child);
    assert(WSTOPSIG(status) == (seize ? SIGTRAP : SIGSTOP));
    if (seize) assert((unsigned)status >> 16 == PTRACE_EVENT_STOP);
    unsigned long registers[34]; struct iovec iov = {registers, sizeof(registers)};
    assert(!ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov));
    uint64_t mask=0,observed=0;
    assert(!ptrace(PTRACE_GETSIGMASK,child,sizeof(mask),&mask));
    uint64_t requested=mask|(UINT64_C(1)<<(SIGSYS-1));
    assert(!ptrace(PTRACE_SETSIGMASK,child,sizeof(requested),&requested));
    assert(!ptrace(PTRACE_GETSIGMASK,child,sizeof(observed),&observed) && observed==requested);
    assert(!ptrace(PTRACE_SETSIGMASK,child,sizeof(mask),&mask));
    if (trace_exit) {
        assert(!ptrace(PTRACE_CONT, child, 0, 0));
        assert(write(release[1], "x", 1) == 1);
        status = stop(child); assert((unsigned)status >> 16 == PTRACE_EVENT_EXIT);
        siginfo_t info; assert(!ptrace(PTRACE_GETSIGINFO, child, 0, &info));
        assert(info.si_signo == SIGTRAP && info.si_code == (SIGTRAP | PTRACE_EVENT_EXIT << 8));
        unsigned long message; assert(!ptrace(PTRACE_GETEVENTMSG, child, 0, &message));
        assert(message == (7 << 8));
        assert(!ptrace(PTRACE_CONT, child, 0, 0));
    } else {
        assert(!ptrace(PTRACE_DETACH, child, 0, 0));
        assert(write(release[1], "x", 1) == 1);
    }
    close(release[1]); exited(child, 7);
}
static void seize_stopped_test(void) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        sigset_t set;
        sigemptyset(&set); sigaddset(&set,SIGCONT);
        assert(!sigprocmask(SIG_UNBLOCK,&set,NULL));
        pid_t self=getpid();
        /* Warm the same kill site used to enter the untraced group stop.
         * x6 names its continuation independently of the observer's PC. */
        for (int i=0;i<=32;++i) {
            register long x0 __asm__("x0")=self;
            register long x1 __asm__("x1")=i==32 ? SIGSTOP : 0;
            register long x6 __asm__("x6");
            register long x8 __asm__("x8")=SYS_kill;
            __asm__ volatile("adr x6,1f\n\tsvc #0\n1:\tnop" : "+r"(x0),"=r"(x6)
                             : "r"(x1),"r"(x8) : "memory","cc");
            assert(!x0);
        }
        assert(syscall(SYS_gettid)==self);
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: attach only once the real group stop is observable. */
    assert(waitpid(child,&status,WUNTRACED)==child && WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
    assert(!ptrace(PTRACE_SEIZE,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_EXITKILL));
    assert(!ptrace(PTRACE_INTERRUPT,child,0,0));
    status=stop(child);
    assert((unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGSTOP);
    struct user_pt_regs regs;
    struct iovec io={&regs,sizeof(regs)};
    assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
    int context=regs.pc==regs.regs[6] && !regs.regs[0];
    if (!context) fprintf(stderr,"stopped kill pc=%#llx continuation=%#llx result=%lld\n",
        (unsigned long long)regs.pc,(unsigned long long)regs.regs[6],(long long)regs.regs[0]);
    assert(!ptrace(PTRACE_LISTEN,child,0,0));
    assert(!kill(child,SIGCONT));
    status=stop(child);
    assert((unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP);
    assert(!ptrace(PTRACE_SYSCALL,child,0,0));
    assert(WSTOPSIG(stop(child))==SIGCONT);
    assert(!ptrace(PTRACE_SYSCALL,child,0,SIGCONT));
    for (int entry=1;entry>=0;--entry) {
        assert(WSTOPSIG(stop(child))==(SIGTRAP|0x80));
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        if (entry) {
            if (info.op!=PTRACE_SYSCALL_INFO_ENTRY || info.entry.nr!=SYS_gettid)
                fprintf(stderr,"after SIGCONT op=%u nr=%llu\n",info.op,(unsigned long long)info.entry.nr);
            assert(info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_gettid);
        } else assert(info.op==PTRACE_SYSCALL_INFO_EXIT && info.exit.rval==child);
        assert(!ptrace(entry ? PTRACE_SYSCALL : PTRACE_CONT,child,0,0));
    }
    exited(child,0);
    assert(context);
}
static int shared_files_target(void *argument) {
    int *fds=argument;
    assert(write(fds[1],"r",1)==1);
    char byte;
    assert(read(fds[2],&byte,1)==1 && byte=='x');
    return 7;
}
static void shared_files_debugger_test(void) {
    int fds[4]; assert(!pipe(fds) && !pipe(fds+2));
    enum { COUNT=2, STACK=1024*1024 };
    pid_t children[COUNT]; char *stacks[COUNT];
    struct user_pt_regs before[COUNT],after;
    siginfo_t signals[COUNT],signal;
    uint64_t masks[COUNT],mask;
    for (int i=0;i<COUNT;++i) {
        stacks[i]=malloc(STACK); assert(stacks[i]);
        children[i]=clone(shared_files_target,stacks[i]+STACK,CLONE_FILES|SIGCHLD,fds);
        assert(children[i]>0);
        char byte; assert(read(fds[0],&byte,1)==1);
        assert(!ptrace(PTRACE_ATTACH,children[i],0,0));
        assert(WSTOPSIG(stop(children[i]))==SIGSTOP);
        struct iovec io={&before[i],sizeof(before[i])};
        assert(!ptrace(PTRACE_GETREGSET,children[i],NT_PRSTATUS,&io));
        assert(!ptrace(PTRACE_GETSIGINFO,children[i],0,&signals[i]));
        assert(!ptrace(PTRACE_GETSIGMASK,children[i],sizeof(mask),&masks[i]));
    }
    /* Publishing a virtual FD must cover every CLONE_FILES holder, even when
     * this exact debugger owns all of their stops. No inferior may run user code. */
    int file=open("/proc/self/status",O_RDONLY); assert(file>=0);
    char data[256]; assert(read(file,data,sizeof(data))>0);
    int watch=inotify_init1(IN_CLOEXEC|IN_NONBLOCK); assert(watch>=0);
    assert(inotify_add_watch(watch,".",IN_CREATE)>=0);
    assert(!close(watch) && !close(file));
    for (int i=0;i<COUNT;++i) {
        struct iovec io={&after,sizeof(after)};
        assert(!ptrace(PTRACE_GETREGSET,children[i],NT_PRSTATUS,&io));
        assert(!memcmp(&before[i],&after,sizeof(after)));
        assert(!ptrace(PTRACE_GETSIGINFO,children[i],0,&signal));
        assert(!memcmp(&signals[i],&signal,sizeof(signal)));
        assert(!ptrace(PTRACE_GETSIGMASK,children[i],sizeof(mask),&mask) && mask==masks[i]);
        int status; assert(waitpid(children[i],&status,__WALL|WNOHANG)==0);
        assert(!ptrace(PTRACE_DETACH,children[i],0,0));
        assert(write(fds[3],"x",1)==1);
        exited(children[i],7); free(stacks[i]);
    }
    for (int i=0;i<4;++i) assert(!close(fds[i]));
}
static long stat_with_x7(const char *path, struct stat *st, unsigned long scratch) {
    register long x0 __asm__("x0")=AT_FDCWD;
    register const char *x1 __asm__("x1")=path;
    register struct stat *x2 __asm__("x2")=st;
    register long x3 __asm__("x3")=0;
    register unsigned long x7 __asm__("x7")=scratch;
    register long x8 __asm__("x8")=SYS_newfstatat;
    __asm__ volatile("svc #0" : "+r"(x0), "+r"(x7)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return x0;
}
static void syscall_test(const char *path) {
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME, 0, 0, 0)); raise(SIGSTOP);
        assert(!syscall(SYS_rt_sigaction,SIGUSR1,NULL,NULL,sizeof(uint64_t)));
        uint64_t pending;
        assert(!syscall(SYS_rt_sigpending,&pending,sizeof(pending)));
        assert(syscall(SYS_getpid) == getpid());
        int fd = open(path, O_RDONLY); assert(fd >= 0);
        char bytes[16]; assert(read(fd, bytes, sizeof(bytes)) > 0);
        const unsigned locks[]={F_SETLK,F_SETLKW,F_OFD_SETLK,F_OFD_SETLKW};
        for (unsigned i=0;i<4;++i) {
            struct flock lock={.l_type=F_RDLCK,.l_whence=SEEK_SET,.l_len=1};
            assert(!syscall(SYS_fcntl,fd,locks[i],&lock));
            lock.l_type=F_UNLCK;
            assert(!syscall(SYS_fcntl,fd,locks[i],&lock));
        }
        assert(!flock(fd,LOCK_SH|LOCK_NB) && !flock(fd,LOCK_UN));
        int copy=syscall(SYS_dup,fd); assert(copy>=0);
        assert(syscall(SYS_dup3,fd,copy,O_CLOEXEC)==copy);
        /* Count kernel operations, not libc's compatibility probes. */
        assert(!syscall(SYS_fcntl,copy,F_SETFD,0));
        int high=syscall(SYS_fcntl,copy,F_DUPFD_CLOEXEC,128); assert(high>=128);
        assert(!syscall(SYS_close_range,high,high,0));
        assert(!close(copy) && !close(fd));
        /* An unrelated application register cannot select adapter policy,
         * including after a notification is cancelled at a syscall-exit stop. */
        const unsigned long scratch[]={0,1,2,4,8,15,~0UL};
        const char *paths[]={"/proc","/dev/null",path};
        for (unsigned p=0;p<sizeof(paths)/sizeof(paths[0]);++p) {
            struct stat expected; assert(!stat(paths[p],&expected));
            for (unsigned i=0;i<sizeof(scratch)/sizeof(scratch[0]);++i) {
                struct stat actual;
                long value=stat_with_x7(paths[p],&actual,scratch[i]);
                if (value) fprintf(stderr,"stat %s x7=%#lx result=%ld\n",paths[p],scratch[i],value);
                assert(!value && actual.st_dev==expected.st_dev && actual.st_ino==expected.st_ino
                    && actual.st_mode==expected.st_mode);
                assert(stat_with_x7("/proc/md-absent-entry",&actual,scratch[i])==-ENOENT);
            }
        }
        struct sock_filter rules[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fcntl,1,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_flock,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(rules)/sizeof(*rules),rules};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
        for (unsigned i=0;i<4;++i) {
            errno=0;
            assert(syscall(SYS_fcntl,-1,locks[i],NULL)==-1 && errno==EACCES);
        }
        errno=0; assert(flock(-1,LOCK_UN)==-1 && errno==EACCES);
        _exit(9);
    }
    stop(child);
    assert(!ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXIT));
    int entries = 0, exits = 0, opening = 0, exiting = 0, status;
    int closing=0, duplicating=0, replacing=0, controlling=0, ranging=0, locking=0;
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL, child, 0, 0));
        assert(waitpid(child, &status, __WALL) == child);
        if (WIFEXITED(status)) { assert(WEXITSTATUS(status) == 9); break; }
        assert(WIFSTOPPED(status));
        if ((unsigned)status >> 16 == PTRACE_EVENT_EXIT) { exiting++; continue; }
        assert(WSTOPSIG(status) == (SIGTRAP | 0x80));
        struct ptrace_syscall_info info = {0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO, child, sizeof(info), &info) > 0);
        if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
            assert(entries==exits);
            entries++; if (info.entry.nr == SYS_openat) opening++;
            closing+=info.entry.nr==SYS_close;
            duplicating+=info.entry.nr==SYS_dup;
            replacing+=info.entry.nr==SYS_dup3;
            controlling+=info.entry.nr==SYS_fcntl;
            locking+=info.entry.nr==SYS_flock;
            ranging+=info.entry.nr==SYS_close_range;
        } else { assert(info.op == PTRACE_SYSCALL_INFO_EXIT && entries==exits+1); exits++; }
    }
    assert(entries >= 6 && exits == entries - 1 && opening == 1 && exiting == 1);
    if (closing!=2 || duplicating!=1 || replacing!=1 || controlling!=14 || ranging!=1 || locking!=3)
        fprintf(stderr,"debugger entries: close=%d dup=%d dup3=%d fcntl=%d close_range=%d total=%d/%d\n",
            closing,duplicating,replacing,controlling,ranging,entries,exits);
    assert(closing==2 && duplicating==1 && replacing==1 && controlling==14 && ranging==1 && locking==3);
}
static void syscall_edit_close_test(void) {
    for (int detach=0;detach<2;++detach) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            int watched=(int)syscall(SYS_inotify_init1,O_NONBLOCK|O_CLOEXEC);
            int file=open("/etc/passwd",O_RDONLY|O_CLOEXEC);
            assert(watched>=0 && file>=0);
            char path[64],before[128],after[128];
            snprintf(path,sizeof(path),"/proc/self/fd/%d",watched);
            ssize_t size=readlink(path,before,sizeof(before)); assert(size>0);
            assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
            assert(!syscall(SYS_close,watched,file));
            assert(fcntl(file,F_GETFD)==-1 && errno==EBADF);
            assert(fcntl(watched,F_GETFD)==FD_CLOEXEC);
            assert(readlink(path,after,sizeof(after))==size && !memcmp(before,after,(size_t)size));
            assert(!close(watched)); _exit(0);
        }
        stop(child);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD));
        int edited=0;
        /* EVENT_WAIT: exact syscall/exit stops; the runner bounds failed progress. */
        for (;;) {
            assert(!ptrace(PTRACE_SYSCALL,child,0,0));
            int status; assert(waitpid(child,&status,__WALL)==child);
            if (WIFEXITED(status)) { assert(!WEXITSTATUS(status) && edited); break; }
            assert(WIFSTOPPED(status) && WSTOPSIG(status)==(SIGTRAP|0x80));
            struct ptrace_syscall_info info={0};
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            if (!edited && info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_close) {
                struct user_pt_regs regs;
                struct iovec io={&regs,sizeof(regs)};
                assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
                assert(regs.regs[0]!=regs.regs[1]);
                regs.regs[0]=regs.regs[1];
                assert(!ptrace(PTRACE_SETREGSET,child,NT_PRSTATUS,&io));
                edited=1;
                if (detach) {
                    assert(!ptrace(PTRACE_DETACH,child,0,0)); exited(child,0); break;
                }
            }
        }
    }
}
static void credential_transition_test(void) {
    assert(!getuid());
    for (unsigned detach=0;detach<2;++detach) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
            assert(!setresgid(81,81,81));
            assert(!setresuid(81,81,81));
            assert(getuid()==81 && getgid()==81);
            raise(SIGSTOP);
            _exit(7);
        }
        assert(WSTOPSIG(stop(child))==SIGSTOP);
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD));
        unsigned changed=0,entry=0;
        long number=-1;
        for (;;) {
            assert(!ptrace(PTRACE_SYSCALL,child,0,0));
            int status=stop(child);
            if (WSTOPSIG(status)==SIGSTOP) break;
            assert(WSTOPSIG(status)==(SIGTRAP|0x80));
            struct ptrace_syscall_info info={0};
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            if (info.op==PTRACE_SYSCALL_INFO_ENTRY) {
                assert(!entry); entry=1; number=(long)info.entry.nr;
            } else {
                assert(entry && info.op==PTRACE_SYSCALL_INFO_EXIT); entry=0;
                if (number==SYS_setresgid || number==SYS_setresuid) {
                    if (info.exit.rval) fprintf(stderr,"credential syscall=%ld result=%lld error=%u\n",
                        number,(long long)info.exit.rval,info.exit.is_error);
                    assert(!info.exit.rval); ++changed;
                }
            }
        }
        assert(changed==2);
        struct user_pt_regs regs;
        struct iovec io={&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        assert(!ptrace(PTRACE_SETOPTIONS,child,0,0));
        assert(!ptrace(detach ? PTRACE_DETACH : PTRACE_CONT,child,0,0));
        exited(child,7);
    }
}
static void mixed_test(void) {
    int release[2]; assert(!pipe(release));
    pid_t traced = fork(); assert(traced >= 0);
    if (!traced) {
        close(release[1]); assert(!ptrace(PTRACE_TRACEME, 0, 0, 0)); raise(SIGSTOP);
        char c; assert(read(release[0], &c, 1) == 1); _exit(3);
    }
    close(release[0]); stop(traced);
    for (unsigned running=0;running<2;++running) {
        if (running) assert(!ptrace(PTRACE_CONT,traced,0,0));
        for (unsigned i=0;i<32;++i) {
            int status=0x1234;
            struct rusage usage,unchanged;
            memset(&usage,0x5a,sizeof(usage)); unchanged=usage;
            assert(!syscall(SYS_wait4,traced,&status,WNOHANG|__WALL,&usage));
            assert(status==0x1234 && !memcmp(&usage,&unchanged,sizeof(usage)));
            assert(!syscall(SYS_wait4,traced,(void *)1,WNOHANG|__WALL,(void *)1));
            siginfo_t info; memset(&info,0x5a,sizeof(info));
            clock_t utime=info.si_utime,stime=info.si_stime;
            assert(!syscall(SYS_waitid,P_PID,traced,&info,WEXITED|WSTOPPED|WNOHANG|__WALL,&usage));
            assert(!info.si_signo && !info.si_errno && !info.si_code && !info.si_pid
                && !info.si_uid && !info.si_status && info.si_utime==utime && info.si_stime==stime);
            assert(!memcmp(&usage,&unchanged,sizeof(usage)));
        }
        assert(!syscall(SYS_waitid,P_PID,traced,NULL,WEXITED|WNOHANG,(void *)1));
        errno=0;
        assert(syscall(SYS_waitid,P_PID,traced,(void *)1,WEXITED|WNOHANG,NULL)==-1 && errno==EFAULT);
    }
    pid_t plain = fork(); assert(plain >= 0);
    if (!plain) _exit(4);
    int status; assert(waitpid(-1, &status, 0) == plain);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 4);
    assert(write(release[1], "x", 1) == 1); close(release[1]); exited(traced, 3);
}
static void exec_test(void) {
    for (unsigned events=0;events<2;++events) for (unsigned stepping=0;stepping<2;++stepping) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,0,0));
            if (events) raise(SIGSTOP);
            execl("/bin/true","true",(char *)0); _exit(99);
        }
        if (events) {
            assert(WSTOPSIG(stop(child))==SIGSTOP);
            assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACEEXEC));
            assert(!ptrace(PTRACE_CONT,child,0,0));
        }
        int status=stop(child);
        assert(WSTOPSIG(status)==SIGTRAP);
        assert((unsigned)status>>16==(events ? PTRACE_EVENT_EXEC : 0));
        struct user_pt_regs regs;
        struct iovec io={&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,child,NT_PRSTATUS,&io));
        assert(regs.pc && regs.sp);
        if (stepping) {
            assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD));
            assert(!ptrace(PTRACE_SYSCALL,child,0,0));
            status=stop(child);
            assert(WSTOPSIG(status)==(SIGTRAP|0x80));
            struct ptrace_syscall_info info={0};
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
            assert(info.op==PTRACE_SYSCALL_INFO_EXIT && !info.exit.rval && !info.exit.is_error);
            assert(info.instruction_pointer==regs.pc && info.stack_pointer==regs.sp);
        }
        assert(!ptrace(PTRACE_CONT,child,0,0));
        exited(child,0);
    }
}
static void syscall_exec_test(void) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
        char *args[]={"/bin/true",NULL};
        syscall(SYS_execve,args[0],args,environ); _exit(99);
    }
    stop(child);
    assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEEXEC));
    int active=0, execs=0, entries=0, exits=0;
    uint64_t nr=0;
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,child,0,0));
        int status;
        /* EVENT_WAIT: matching syscall/exec/exit event; fixture runner bounds failure. */
        assert(waitpid(child,&status,__WALL)==child);
        if (WIFEXITED(status)) { assert(!WEXITSTATUS(status)); break; }
        assert(WIFSTOPPED(status));
        if ((unsigned)status>>16==PTRACE_EVENT_EXEC) {
            assert(active && nr==SYS_execve && !execs);
            unsigned long former; assert(!ptrace(PTRACE_GETEVENTMSG,child,0,&former));
            assert(former==(unsigned long)child); ++execs; continue;
        }
        if (WSTOPSIG(status)!=(SIGTRAP|0x80)) report_unexpected_stop(child,status);
        assert(WSTOPSIG(status)==(SIGTRAP|0x80));
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        if (info.op==PTRACE_SYSCALL_INFO_ENTRY) {
            assert(!active); active=1; ++entries; nr=info.entry.nr;
        } else {
            assert(info.op==PTRACE_SYSCALL_INFO_EXIT && active);
            if (nr==SYS_execve) assert(execs==1 && !info.exit.rval && !info.exit.is_error);
            active=0; ++exits;
        }
    }
    assert(execs==1 && active && nr==SYS_exit_group && entries==exits+1);
}
static void child_signal(int signal) { (void)signal; syscall(SYS_getpid); }
static void syscall_signal_test(const char *group) {
    unsigned mask=!group ? 7 : !strcmp(group,"stat") ? 1
        : !strcmp(group,"poll") ? 2 : !strcmp(group,"epoll") ? 4 : 0;
    assert(mask);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        struct sigaction action={.sa_handler=child_signal,.sa_flags=SA_RESTART};
        assert(!sigaction(SIGUSR1,&action,NULL));
        /* A launcher can inherit SIGUSR1 blocked (including Android ART).
         * This fixture explicitly tests delivery, not the inherited mask. */
        sigset_t set; sigemptyset(&set); sigaddset(&set,SIGUSR1);
        assert(!sigprocmask(SIG_UNBLOCK,&set,NULL));
        int queue=epoll_create1(EPOLL_CLOEXEC); assert(queue>=0);
        assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
        for (unsigned i=0;i<32;++i) {
            if (mask&1) {
                struct stat st;
                assert(!syscall(SYS_newfstatat,AT_FDCWD,"/dev/null",&st,0));
            }
            if (mask&2) {
                struct timespec bound={.tv_sec=30};
                long polled=syscall(SYS_ppoll,NULL,0,&bound,NULL,8);
                int error=errno;
                if (polled!=-1 || error!=EINTR)
                    fprintf(stderr,"syscall-signal ppoll iteration=%u result=%ld errno=%d remaining=%ld.%09ld\n",
                        i,polled,error,(long)bound.tv_sec,bound.tv_nsec);
                assert(polled==-1 && error==EINTR);
            }
            if (mask&4) {
                struct epoll_event event;
                assert(syscall(SYS_epoll_pwait,queue,&event,1,-1,NULL,8)==-1 && errno==EINTR);
            }
        }
        assert(!close(queue));
        _exit(0);
    }
    stop(child);
    assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACESYSGOOD|PTRACE_O_EXITKILL));
    int active=0, deliver=0, signals=0;
    uint64_t nr=0;
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,child,0,deliver)); deliver=0;
        int status;
        /* EVENT_WAIT: exact syscall/signal stop; the fixture runner bounds it. */
        assert(waitpid(child,&status,__WALL)==child);
        if (WIFEXITED(status)) { assert(!WEXITSTATUS(status)); break; }
        assert(WIFSTOPPED(status));
        if (WSTOPSIG(status)==SIGUSR1) {
            if (active) fprintf(stderr,"signal before syscall exit nr=%llu\n",(unsigned long long)nr);
            assert(!active); deliver=SIGUSR1; ++signals; continue;
        }
        if (WSTOPSIG(status)!=(SIGTRAP|0x80)) report_unexpected_stop(child,status);
        assert(WSTOPSIG(status)==(SIGTRAP|0x80));
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        if (info.op==PTRACE_SYSCALL_INFO_ENTRY) {
            if (active) fprintf(stderr,"duplicate syscall entry old=%llu new=%llu\n",
                                (unsigned long long)nr,(unsigned long long)info.entry.nr);
            assert(!active); active=1; nr=info.entry.nr;
            if (nr==SYS_newfstatat || nr==SYS_ppoll || nr==SYS_epoll_pwait) assert(!kill(child,SIGUSR1));
        } else {
            if (!active) fprintf(stderr,"unmatched syscall exit old=%llu value=%lld\n",
                                 (unsigned long long)nr,(long long)info.exit.rval);
            assert(info.op==PTRACE_SYSCALL_INFO_EXIT && active); active=0;
        }
    }
    int expected=32*__builtin_popcount(mask);
    if (signals!=expected || !active || nr!=SYS_exit_group)
        fprintf(stderr,"syscall-signal completion signals=%d active=%d nr=%llu\n",
                signals,active,(unsigned long long)nr);
    assert(signals==expected && active && nr==SYS_exit_group);
}
static void wait_signal_test(void) {
    for (unsigned traced=0;traced<2;++traced)
        for (unsigned id=0;id<2;++id) for (unsigned restart=0;restart<2;++restart) {
        int release[2]; assert(!pipe(release));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            close(release[1]);
            if (traced) { assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP); }
            char byte; assert(read(release[0],&byte,1)==1); _exit(0);
        }
        close(release[0]);
        if (traced) { stop(child); assert(!ptrace(PTRACE_CONT,child,0,0)); }
        for (unsigned i=0;i<64;++i) assert(!wait_signal_call(child,id,WNOHANG));
        test_wait_signal(child,release[1],id,restart);
        close(release[1]);
    }
}
static void kill_stopped_test(void) {
    struct sigaction action={.sa_handler=child_signal,.sa_flags=SA_RESTART};
    assert(!sigaction(SIGCHLD,&action,NULL));
    for (unsigned i=0;i<50;i++) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP); _exit(55);
        }
        stop(child); assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_EXITKILL));
        assert(!kill(child,SIGKILL));
        int status=-1; pid_t reaped=waitpid(child,&status,0);
        if (reaped!=child || !WIFSIGNALED(status) || WTERMSIG(status)!=SIGKILL)
            fprintf(stderr,"kill-stopped iteration=%u pid=%d reaped=%d status=%#x errno=%d\n",i,child,reaped,status,errno);
        assert(reaped==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    }
}
static void owner_test(int exitkill) {
    int done[2]; assert(!pipe(done));
    pid_t owner=fork(); assert(owner>=0);
    if (!owner) {
        close(done[0]);
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
            if (exitkill!=2) assert(write(done[1],"r",1)==1);
            _exit(0);
        }
        stop(child);
        if (exitkill) assert(!ptrace(PTRACE_SETOPTIONS,child,0,
            PTRACE_O_EXITKILL|(exitkill==2 ? PTRACE_O_TRACEEXIT : 0)));
        if (exitkill==2) {
            assert(!ptrace(PTRACE_CONT,child,0,0));
            assert((unsigned)stop(child)>>16==PTRACE_EVENT_EXIT);
        }
        _exit(0);
    }
    close(done[1]); exited(owner,0);
    char c; assert(read(done[0],&c,1)==(exitkill ? 0 : 1)); close(done[0]);
}
static void *exec_worker(void *unused) {
    (void)unused;
    execl("/bin/true","true",(char *)0); _exit(99);
}
static void exec_thread_test(int syscalls) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME,0,0,0)); raise(SIGSTOP);
        pthread_t worker; assert(!pthread_create(&worker,NULL,exec_worker,NULL));
        for (;;) pause();
    }
    stop(child);
    assert(!ptrace(PTRACE_SETOPTIONS,child,0,PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXEC
        |(syscalls ? PTRACE_O_TRACESYSGOOD : 0)));
    int request=syscalls ? PTRACE_SYSCALL : PTRACE_CONT;
    assert(!ptrace(request,child,0,0));
    int execs=0, status, active=0, entries=0, exits=0;
    uint64_t nr=0;
    pid_t executing=0;
    for (;;) {
        pid_t pid=waitpid(-1,&status,__WALL);
        assert(pid>0);
        if (WIFEXITED(status)) {
            assert(!WEXITSTATUS(status)); if (pid==child) break; continue;
        }
        assert(WIFSTOPPED(status));
        if ((unsigned)status>>16==PTRACE_EVENT_EXEC) {
            unsigned long former; assert(!ptrace(PTRACE_GETEVENTMSG,pid,0,&former));
            assert(pid==child && former!=(unsigned long)pid); execs++;
            if (syscalls) { assert(former==(unsigned long)executing); active=1; nr=SYS_execve; }
        } else if (syscalls && WSTOPSIG(status)==(SIGTRAP|0x80)) {
            struct ptrace_syscall_info info={0};
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0);
            if (!execs) {
                if (info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_execve) executing=pid;
            } else if (info.op==PTRACE_SYSCALL_INFO_ENTRY) {
                assert(!active); active=1; nr=info.entry.nr; ++entries;
            } else {
                assert(info.op==PTRACE_SYSCALL_INFO_EXIT && active);
                if (nr==SYS_execve) assert(!info.exit.rval && !info.exit.is_error);
                active=0; ++exits;
            }
        }
        assert(!ptrace(request,pid,0,0));
    }
    assert(execs==1);
    if (syscalls) assert(active && nr==SYS_exit_group && entries==exits);
}
static int perf_test(void) {
    struct perf_event_attr attr={.type=PERF_TYPE_SOFTWARE,.size=sizeof(attr),
        .config=PERF_COUNT_SW_TASK_CLOCK,.disabled=1,.exclude_kernel=1,.exclude_hv=1};
    int fd=syscall(SYS_perf_event_open,&attr,0,-1,-1,PERF_FLAG_FD_CLOEXEC);
    if (fd<0 && (errno==EPERM || errno==EACCES || errno==ENOSYS || errno==EOPNOTSUPP)) {
        printf("UNAVAILABLE perf-event errno=%d (%s)\n",errno,strerror(errno)); return 0;
    }
    assert(fd>=0);
    assert(!ioctl(fd,PERF_EVENT_IOC_ENABLE,0));
    volatile unsigned long work=0;
    for (unsigned i=0;i<1000000;i++) work+=i;
    assert(!ioctl(fd,PERF_EVENT_IOC_DISABLE,0));
    uint64_t count=0; assert(read(fd,&count,sizeof(count))==sizeof(count) && count>0);
    close(fd); printf("task-clock=%llu work=%lu\n",(unsigned long long)count,work);
    return 1;
}
static pthread_barrier_t ready_barrier;
static pthread_mutex_t workers_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t workers_done = PTHREAD_COND_INITIALIZER;
static int workers_exit;
static void *gdb_worker(void *unused) {
    (void)unused;
    pthread_barrier_wait(&ready_barrier);
    assert(!pthread_mutex_lock(&workers_lock));
    // EVENT_WAIT: explicit target release; the fixture runner bounds debugger failures.
    while (!workers_exit) assert(!pthread_cond_wait(&workers_done, &workers_lock));
    assert(!pthread_mutex_unlock(&workers_lock));
    return NULL;
}
static void gdb_target(int threaded, int forks) {
    pthread_t workers[40];
    if (threaded) {
        assert(!pthread_barrier_init(&ready_barrier, NULL, 41));
        for (unsigned i = 0; i < 40; i++)
            assert(!pthread_create(&workers[i], NULL, gdb_worker, NULL));
        pthread_barrier_wait(&ready_barrier);
    }
    puts("READY"); fflush(stdout); char c;
    assert(read(0, &c, 1) == 1); assert(magic_value == 43);
    for (unsigned i = 0; i < (forks ? 4u : 0u); ++i) {
        pid_t child = fork(); assert(child >= 0);
        if (!child) {
            execl("/bin/true", "true", NULL);
            _exit(127);
        }
        exited(child, 0);
    }
    if (threaded) {
        assert(!pthread_mutex_lock(&workers_lock));
        workers_exit = 1;
        assert(!pthread_cond_broadcast(&workers_done));
        assert(!pthread_mutex_unlock(&workers_lock));
        for (unsigned i = 0; i < 40; i++) assert(!pthread_join(workers[i], NULL));
        assert(!pthread_barrier_destroy(&ready_barrier));
    }
}
static pid_t dump_threads[41];
static int dump_active_io;
static void *gdb_io_worker(void *argument);
static atomic_int io_exit;
static atomic_uint io_calls;
static char io_directory[PATH_MAX];
static void *dump_worker(void *argument) {
    size_t index=(size_t)argument;
    dump_threads[index]=(pid_t)syscall(SYS_gettid);
    return dump_active_io ? gdb_io_worker(argument) : gdb_worker(NULL);
}
static int dump_collector(void *unused) {
    (void)unused;
    for (unsigned i=0;i<41;++i) {
        assert(!ptrace(PTRACE_ATTACH,dump_threads[i],NULL,NULL));
        /* EVENT_WAIT: each attach publishes its own stop, including a parent
         * waiting for this collector. The fixture runner bounds missing events. */
        assert(waitpid(dump_threads[i],NULL,__WALL)==dump_threads[i]);
    }
    for (unsigned i=0;i<41;++i) {
        struct user_pt_regs regs;
        struct iovec io={&regs,sizeof(regs)};
        assert(!ptrace(PTRACE_GETREGSET,dump_threads[i],NT_PRSTATUS,&io));
        assert(io.iov_len==sizeof(regs));
        assert(!ptrace(PTRACE_DETACH,dump_threads[i],NULL,NULL));
    }
    return 0;
}
static void self_dump_threads(int active_io) {
    pthread_t workers[40];
    dump_active_io=active_io;
    if (active_io) debugger_directory(io_directory);
    dump_threads[0]=getpid();
    assert(!pthread_barrier_init(&ready_barrier,NULL,41));
    for (size_t i=0;i<40;++i) assert(!pthread_create(&workers[i],NULL,dump_worker,(void *)(i+1)));
    pthread_barrier_wait(&ready_barrier);
    size_t size=1024*1024;
    char *stack=malloc(size); assert(stack);
    for (unsigned shared=0;shared<2;++shared) for (unsigned round=0;round<8;++round) {
        int flags=SIGCHLD|CLONE_UNTRACED|(shared ? CLONE_VM|CLONE_FS|CLONE_FILES : 0);
        pid_t child=clone(dump_collector,stack+size,flags,NULL); assert(child>0);
        exited(child,0);
    }
    free(stack);
    atomic_store(&io_exit,1);
    assert(!pthread_mutex_lock(&workers_lock));
    workers_exit=1;
    assert(!pthread_cond_broadcast(&workers_done));
    assert(!pthread_mutex_unlock(&workers_lock));
    for (unsigned i=0;i<40;++i) assert(!pthread_join(workers[i],NULL));
    assert(!pthread_barrier_destroy(&ready_barrier));
    if (active_io) {
        assert(atomic_load(&io_calls)>0);
        assert(!rmdir(io_directory));
    }
}
__attribute__((noinline)) static ssize_t gdb_socket_receive(int fd,char *c,int flags) {
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec vector={c,1};
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
        .msg_control=control,.msg_controllen=sizeof(control)};
    ssize_t result=recvmsg(fd,&message,flags);
    if (result==1) {
        struct cmsghdr *header=CMSG_FIRSTHDR(&message);
        assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_RIGHTS
            && header->cmsg_len==CMSG_LEN(sizeof(int)));
        int received; memcpy(&received,CMSG_DATA(header),sizeof(received));
        assert(received>=0 && !close(received));
    }
    return result;
}
static void gdb_socket_target(void) {
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    char c;
    for (unsigned i=0;i<64;++i) {
        assert(gdb_socket_receive(pair[0],&c,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    }
    puts("READY"); fflush(stdout);
    /* EVENT_WAIT: the debugger changes magic_value and detaches before stdin
     * releases the sender. Attach must interrupt an already warmed recvmsg. */
    pid_t sender=fork(); assert(sender>=0);
    if (!sender) {
        assert(read(STDIN_FILENO,&c,1)==1);
        char control[CMSG_SPACE(sizeof(int))]={0};
        struct iovec vector={&c,1};
        struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
            .msg_control=control,.msg_controllen=sizeof(control)};
        struct cmsghdr *header=CMSG_FIRSTHDR(&message);
        header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS;
        header->cmsg_len=CMSG_LEN(sizeof(int));
        int descriptor=STDIN_FILENO; memcpy(CMSG_DATA(header),&descriptor,sizeof(descriptor));
        assert(sendmsg(pair[1],&message,0)==1);
        _exit(0);
    }
    assert(gdb_socket_receive(pair[0],&c,0)==1 && c=='x' && magic_value==43);
    exited(sender,0);
    assert(!close(pair[0]) && !close(pair[1]));
}
static void gdb_poll_target(void) {
    struct pollfd input = {.fd = STDIN_FILENO, .events = POLLIN};
    struct timespec zero = {0};
    for (unsigned i = 0; i < 64; ++i) assert(ppoll(&input, 1, &zero, NULL) == 0);
    puts("READY"); fflush(stdout);
    /* EVENT_WAIT: the debugger releases stdin after inspecting the suspended
     * caller. Warm the same libc entry before its blocking invocation. */
    int result;
    do result = ppoll(&input, 1, NULL, NULL); while (result < 0 && errno == EINTR);
    assert(result == 1 && (input.revents & POLLIN));
    char c;
    assert(read(STDIN_FILENO, &c, 1) == 1 && magic_value == 43);
}
static void gdb_epoll_target(void) {
    int queue=epoll_create1(EPOLL_CLOEXEC), watch=inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
    assert(queue>=0 && watch>=0);
    struct epoll_event event={.events=EPOLLIN,.data.fd=watch};
    assert(!epoll_ctl(queue,EPOLL_CTL_ADD,watch,&event));
    event.data.fd=STDIN_FILENO;
    assert(!epoll_ctl(queue,EPOLL_CTL_ADD,STDIN_FILENO,&event));
    for (unsigned i=0;i<64;++i) assert(!epoll_wait(queue,&event,1,0));
    puts("READY"); fflush(stdout);
    /* EVENT_WAIT: mixed native/provider readiness must remain debugger-visible
     * even when neither descriptor can become ready until after detach. */
    int result;
    do result=epoll_wait(queue,&event,1,-1); while (result<0 && errno==EINTR);
    assert(result==1 && event.data.fd==STDIN_FILENO && (event.events&EPOLLIN));
    char c;
    assert(read(STDIN_FILENO,&c,1)==1 && magic_value==43);
    assert(!close(queue) && !close(watch));
}
static void *gdb_io_worker(void *argument) {
    char path[PATH_MAX], renamed[PATH_MAX];
    int n=snprintf(path,sizeof(path),"%s/%zu",io_directory,(size_t)argument);
    assert(n>0 && n<(int)sizeof(path));
    n=snprintf(renamed,sizeof(renamed),"%s.done",path);
    assert(n>0 && n<(int)sizeof(renamed));
    pthread_barrier_wait(&ready_barrier);
    while (!atomic_load(&io_exit)) {
        assert(!access("/etc/passwd", R_OK));
        int fd=open(path,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0700);
        if (fd<0) perror("gdb-active-io create");
        assert(fd>=0);
        assert(pwrite(fd,"fixture",7,4096)==7);
        char bytes[7];
        assert(pread(fd,bytes,sizeof(bytes),4096)==sizeof(bytes));
        assert(!memcmp(bytes,"fixture",sizeof(bytes)));
        assert(!close(fd));
        fd=open(path,O_WRONLY|O_NOATIME|O_CLOEXEC);
        if (fd<0) perror("gdb-active-io reopen");
        assert(fd>=0 && !close(fd));
        assert(!rename(path,renamed) && !unlink(renamed));
        atomic_fetch_add(&io_calls, 1);
    }
    return NULL;
}
__attribute__((noinline)) static void io_marker(unsigned iteration) {
    assert(iteration < 16);
}
static int debugger_wait_fds[8][2];
static void *gdb_wait_worker(void *argument) {
    size_t index=(size_t)argument;
    int fd=debugger_wait_fds[index][0];
    int queue=-1,watch=-1;
    struct epoll_event event={.events=EPOLLIN,.data.fd=fd};
    if (index%4==3) {
        queue=epoll_create1(EPOLL_CLOEXEC); watch=inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
        assert(queue>=0 && watch>=0 && !epoll_ctl(queue,EPOLL_CTL_ADD,fd,&event));
        event.data.fd=watch;
        assert(!epoll_ctl(queue,EPOLL_CTL_ADD,watch,&event));
    }
    pthread_barrier_wait(&ready_barrier);
    char byte=0;
    /* EVENT_WAIT: main releases every wait after the debugger's last detach.
     * A breakpoint must stop these idle threads without provider readiness. */
    if (index%4==2) {
        struct pollfd poller={.fd=fd,.events=POLLIN};
        int result; do result=ppoll(&poller,1,NULL,NULL); while (result<0 && errno==EINTR);
        assert(result==1 && (poller.revents&POLLIN));
    } else if (index%4==3) {
        int result; do result=epoll_wait(queue,&event,1,-1); while (result<0 && errno==EINTR);
        assert(result==1 && event.data.fd==fd && (event.events&EPOLLIN));
        assert(!close(queue) && !close(watch));
    }
    ssize_t count;
    do {
        struct iovec vector={&byte,1};
        char control[CMSG_SPACE(sizeof(int))];
        struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
            .msg_control=control,.msg_controllen=sizeof(control)};
        count=index%4==1 ? recvmsg(fd,&message,0) : read(fd,&byte,1);
    } while (count<0 && errno==EINTR);
    assert(count==1 && byte=='x');
    return NULL;
}
static void gdb_io_target(int waiting) {
    pthread_t workers[8];
    if (!waiting) debugger_directory(io_directory);
    assert(!pthread_barrier_init(&ready_barrier, NULL, 9));
    for (size_t i=0;i<8;++i) {
        if (waiting) assert(!(i%4==1 ? socketpair(AF_UNIX,SOCK_STREAM,0,debugger_wait_fds[i])
            : pipe(debugger_wait_fds[i])));
        assert(!pthread_create(&workers[i], NULL, waiting ? gdb_wait_worker : gdb_io_worker, (void *)i));
    }
    pthread_barrier_wait(&ready_barrier);
    puts("READY"); fflush(stdout);
    char c;
    /* EVENT_WAIT: debugger attachment permits each breakpoint; the runner bounds failure. */
    for (unsigned i=0;i<16;++i) { assert(read(0,&c,1)==1); io_marker(i); }
    atomic_store(&io_exit,1);
    if (waiting) for (unsigned i=0;i<8;++i) assert(write(debugger_wait_fds[i][1],"x",1)==1);
    for (unsigned i=0;i<8;++i) assert(!pthread_join(workers[i],NULL));
    assert(!pthread_barrier_destroy(&ready_barrier));
    if (waiting) for (unsigned i=0;i<8;++i)
        assert(!close(debugger_wait_fds[i][0]) && !close(debugger_wait_fds[i][1]));
    else {
        assert(atomic_load(&io_calls)>0);
        assert(!rmdir(io_directory));
    }
}
__attribute__((noinline)) static void shm_marker(char *address) {
    assert(*address=='S');
}
static void shm_target(void) {
    int id=syscall(SYS_shmget,IPC_PRIVATE,4096,0600); assert(id>=0);
    for (unsigned n=0;n<4;++n) {
        char *address=(void *)syscall(SYS_shmat,id,NULL,0); assert(address!=(void *)-1);
        *address='S'; shm_marker(address);
        assert(!syscall(SYS_shmdt,address));
    }
    struct shmid64_ds info;
    assert(!syscall(SYS_shmctl,id,IPC_STAT,&info) && !info.shm_nattch
        && !syscall(SYS_shmctl,id,IPC_RMID,NULL));
}
__attribute__((noinline)) static void jit_marker(uint32_t *address, unsigned value) {
    assert(address[0]==(0x52800000u|(value<<5)));
}
static void jit_target(void) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    int fd=memfd_create("debugger-jit",MFD_CLOEXEC);
    assert(fd>=0 && !ftruncate(fd,page));
    uint32_t *address=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0);
    assert(address!=MAP_FAILED && !close(fd));
    for (unsigned value=37;value<41;++value) {
        if (value!=37) assert(!mprotect(address,page,PROT_READ|PROT_WRITE));
        /* AArch64 mov w0, #value; ret. No runtime/preload entry points. */
        address[0]=0x52800000u|(value<<5); address[1]=0xd65f03c0u;
        __builtin___clear_cache((char *)address,(char *)(address+2));
        assert(!mprotect(address,page,PROT_READ|PROT_EXEC));
        jit_marker(address,value);
        int (*run)(void)=(void *)address;
        assert(run()==(int)value);
    }
    assert(!munmap(address,page));
}
int main(int argc, char **argv) {
    if (argc==2 && !strcmp(argv[1],"entry-control")) {
        puts(syscall_info_test() ? "updated" : "original");
        return 0;
    }
    int native_control=argc>1 && !strcmp(argv[1],"--native-control");
    if (native_control) { --argc; ++argv; }
    assert(argc==2 || argc==3);
    const char *name=argv[1];
    if (!strncmp(name,"filtered-",9)) {
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(code[0]),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        argv[1]+=9;
    }
    assert(argc==2 || !strcmp(argv[1],"syscall") || !strcmp(argv[1],"syscall-signal")
        || !strcmp(argv[1],"seccomp-trace") || !strcmp(argv[1],"seize-stopped"));
    if (!strcmp(argv[1], "attach")) attach_test(0, 0);
    else if (!strcmp(argv[1], "seccomp-trace")) seccomp_trace_test(argc>2 ? argv[2] : NULL,native_control);
    else if (!strcmp(argv[1], "seccomp-interrupt")) seccomp_interrupt_test();
    else if (!strcmp(argv[1], "signal-wait-interrupt")) signal_wait_interrupt_test();
    else if (!strcmp(argv[1], "pidfd-copy")) pidfd_copy_test();
    else if (!strcmp(argv[1], "pidfd-types")) pidfd_type_test();
    else if (!strcmp(argv[1], "proc-fd")) proc_fd_test(native_control);
    else if (!strcmp(argv[1], "proc-thread")) proc_thread_test();
    else if (!strcmp(argv[1], "service-gates")) service_gate_test();
    else if (!strcmp(argv[1], "pending-peek")) pending_peek_test();
    else if (!strcmp(argv[1], "syscall-emulation")) syscall_emulation_test();
    else if (!strcmp(argv[1], "syscall-info")) syscall_info_test();
    else if (!strcmp(argv[1], "seize")) attach_test(1, 0);
    else if (!strcmp(argv[1], "seize-stopped")) {
        if (argc==2) seize_stopped_test();
        else {
            assert(!strcmp(argv[2],"pid") && !unshare(CLONE_NEWPID));
            pid_t init=fork(); assert(init>=0);
            if (!init) { assert(getpid()==1); seize_stopped_test(); _exit(0); }
            exited(init,0);
        }
    }
    else if (!strcmp(argv[1], "trace-exit")) attach_test(1, 1);
    else if (!strcmp(argv[1], "syscall")) syscall_test(argc>2 ? argv[2] : "/etc/passwd");
    else if (!strcmp(argv[1], "syscall-edit-close")) syscall_edit_close_test();
    else if (!strcmp(argv[1], "credential-transition")) credential_transition_test();
    else if (!strcmp(argv[1], "exec")) exec_test();
    else if (!strcmp(argv[1], "syscall-exec")) syscall_exec_test();
    else if (!strcmp(argv[1], "syscall-signal")) syscall_signal_test(argc>2 ? argv[2] : NULL);
    else if (!strcmp(argv[1], "syscall-suspend")) syscall_suspend_test();
    else if (!strcmp(argv[1], "mixed")) mixed_test();
    else if (!strcmp(argv[1], "wait-signal")) wait_signal_test();
    else if (!strcmp(argv[1], "kill-stopped")) kill_stopped_test();
    else if (!strcmp(argv[1], "owner-exit")) owner_test(0);
    else if (!strcmp(argv[1], "exitkill")) owner_test(1);
    else if (!strcmp(argv[1], "exitkill-terminal")) owner_test(2);
    else if (!strcmp(argv[1], "thread-exec")) exec_thread_test(0);
    else if (!strcmp(argv[1], "syscall-thread-exec")) exec_thread_test(1);
    else if (!strcmp(argv[1], "clone-untraced")) untraced_clone_test();
    else if (!strcmp(argv[1], "shared-files-debugger")) shared_files_debugger_test();
    else if (!strcmp(argv[1], "perf-event")) { if (!perf_test()) return 0; }
    else if (!strcmp(argv[1], "gdb-target")) gdb_target(0, 0);
    else if (!strcmp(argv[1], "gdb-socket-target")) gdb_socket_target();
    else if (!strcmp(argv[1], "gdb-poll-target")) gdb_poll_target();
    else if (!strcmp(argv[1], "gdb-epoll-target")) gdb_epoll_target();
    else if (!strcmp(argv[1], "gdb-thread-target")) gdb_target(1, 0);
    else if (!strcmp(argv[1], "self-dump-threads")) self_dump_threads(0);
    else if (!strcmp(argv[1], "self-dump-io")) self_dump_threads(1);
    else if (!strcmp(argv[1], "gdb-fork-target")) gdb_target(1, 1);
    else if (!strcmp(argv[1], "strace-target")) { magic_value=43; gdb_target(1, 0); }
    else if (!strcmp(argv[1], "gdb-io-target")) gdb_io_target(0);
    else if (!strcmp(argv[1], "gdb-wait-target")) gdb_io_target(1);
    else if (!strcmp(argv[1], "shm-target")) shm_target();
    else if (!strcmp(argv[1], "jit-target")) jit_target();
    else return 2;
    printf("PASS %s\n", name); return 0;
}
