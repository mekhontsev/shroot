#define _GNU_SOURCE
#include "fd_filter_program.h"
#include "notification_id.h"
#include "task_filter.h"
#include "task_quiesce.h"
#include "interception.h"
#include "test_seized_child.h"
#include "test_fd_rights.h"
#include "test_fd_count.h"
#include <assert.h>
#include <asm/hwcap.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char remote_call[],remote_return[];
extern void remote_pause(void);
extern char remote_paused[];
extern long remote_signal_pause(pid_t,int,unsigned long *);
extern char remote_signal_paused[];
#define STRINGIFY_(n) #n
#define STRINGIFY(n) STRINGIFY_(n)
__asm__(".text\n.global remote_call\nremote_call:\nsvc #0\n"
    ".global remote_return\nremote_return:\nbrk #0\n"
    ".global remote_pause\nremote_pause:\n.global remote_paused\nremote_paused:\nbrk #0\nret\n"
    ".global remote_signal_pause\nremote_signal_pause:\nmov x7,#0x4321\nmov x8,#" STRINGIFY(SYS_kill) "\nsvc #0\n"
    ".global remote_signal_paused\nremote_signal_paused:\nstr x7,[x2]\nret\n");
struct shared {
    struct md_task_filter_image image;
    int waiting,completed,first_error;
    pid_t sibling;
    int signal_epoll;
    struct epoll_event signal_event;
    char read_byte;
    struct pollfd poll;
    struct timespec sleep;
};
static struct user_pt_regs get(pid_t pid) {
    struct user_pt_regs r; struct iovec io={&r,sizeof(r)};
    assert(!ptrace(PTRACE_GETREGSET,pid,(void *)NT_PRSTATUS,&io) && io.iov_len==sizeof(r)); return r;
}
static void check_registers(const struct user_pt_regs *saved,const struct user_pt_regs *now) {
    if (!memcmp(saved,now,sizeof(*saved))) return;
    for (unsigned i=0;i<31;++i) if (saved->regs[i]!=now->regs[i])
        fprintf(stderr,"register x%u: %#llx -> %#llx\n",i,saved->regs[i],now->regs[i]);
    fprintf(stderr,"sp %#llx -> %#llx pc %#llx -> %#llx pstate %#llx -> %#llx\n",
        saved->sp,now->sp,saved->pc,now->pc,saved->pstate,now->pstate);
    assert(!memcmp(saved,now,sizeof(*saved)));
}
static pid_t wait_task(pid_t pid,int *status) {
    /* EVENT_WAIT: exact tracee stop/exit; the fixture runner bounds failure. */
    pid_t got;
    do { got=waitpid(pid,status,__WALL); } while (got<0 && errno==EINTR);
    return got;
}
static int stop(pid_t pid) {
    int status; pid_t got=wait_task(pid,&status);
    assert(got==pid); return status;
}
enum { TRACE_CALLS=PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACESECCOMP };
static void unexpected_trap(int number) { (void)number; _exit(92); }
static void child(int reader,int ep,struct shared *shared,int denied,int reading,int protected) {
    char byte;
    if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
    struct sigaction trap={.sa_handler=unexpected_trap},observed;
    sigemptyset(&trap.sa_mask); assert(!sigaction(SIGTRAP,&trap,NULL));
    sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGUSR1); sigaddset(&mask,SIGTRAP);
    assert(!sigprocmask(SIG_SETMASK,&mask,NULL));
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpgid,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOKEY),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_seccomp,0,1),
        BPF_STMT(BPF_RET|BPF_K,denied>0 ? SECCOMP_RET_ERRNO|(denied==2 ? ENOMEM : EPERM)
            : SECCOMP_RET_TRACE|MD_INTERCEPT_TASK),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
    shared->waiting=1;
    struct epoll_event event={0};
    int n=reading ? (int)read(reader,&byte,1) : epoll_wait(ep,&event,1,-1);
    shared->first_error=n<0 ? errno : 0;
    if (!reading) {
        if (n<0 && errno==EINTR) n=epoll_wait(ep,&event,1,-1);
        assert(n==1 && event.data.u64==123);
        assert(read(reader,&byte,1)==1);
    }
    assert(n==1 && byte=='q');
    assert(!sigprocmask(SIG_SETMASK,NULL,&mask) && sigismember(&mask,SIGUSR1)==1
        && sigismember(&mask,SIGUSR2)==0 && sigismember(&mask,SIGTRAP)==1);
    assert(!sigaction(SIGTRAP,NULL,&observed) && observed.sa_handler==unexpected_trap);
    assert(syscall(SYS_getpgid,0)==-1 && errno==ENOKEY);
    shared->completed=1; _exit(0);
}
static long trace(int request,pid_t pid,void *address,void *data) {
    return ptrace(request,pid,address,data);
}
static void install_at(pid_t pid,int fd,struct shared *shared,const struct user_pt_regs *saved,
        long expected,enum md_task_call_boundary boundary,int retry_thread) {
    struct md_fd_filter_gates gates={.raw=(uintptr_t)remote_return};
    struct md_task_filter call={0};
    assert(!md_task_filter_begin(&call,trace,pid,boundary,saved,
        (uintptr_t)remote_call,(uintptr_t)remote_return,&shared->image,(uintptr_t)&shared->image,
        MD_FD_SELECTOR_PROC,fd,&gates));
    int ready;
    do { ready=md_task_filter_event(&call,stop(pid)); } while (!ready);
    if (retry_thread) {
        assert(ready==1 && call.task.result==-EPERM);
        int error=md_task_filter_retry_thread(&call);
        if (error) fprintf(stderr,"thread retry at boundary %d: %s\n",boundary,strerror(-error));
        assert(!error);
        do { ready=md_task_filter_event(&call,stop(pid)); } while (!ready);
    }
    if (expected==-ENOMEM) {
        unsigned count=shared->image.code.count;
        assert(ready==1 && call.task.result==-ENOMEM);
        assert(!md_task_filter_retry_all(&call,&shared->image,MD_FD_SELECTOR_PROC,&gates));
        assert(shared->image.code.count<count && shared->image.program.len==shared->image.code.count);
        assert(call.task.arguments.number==SYS_seccomp
            && call.task.arguments.value[1]==SECCOMP_FILTER_FLAG_TSYNC && !call.thread_only);
        do { ready=md_task_filter_event(&call,stop(pid)); } while (!ready);
        assert(md_task_filter_retry_all(&call,&shared->image,MD_FD_SELECTOR_PROC,&gates)==-ENOMEM);
    }
    assert(ready==1 && call.task.result==expected);
    struct ptrace_syscall_info info={0};
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0 && info.op==(unsigned)boundary);
    if (boundary==MD_TASK_CALL_EXIT) assert(info.exit.rval==(long)saved->regs[0]);
    if (boundary==MD_TASK_CALL_SECCOMP)
        assert(call.task.cookie==(!expected && (int)saved->regs[0]==fd ? MD_INTERCEPT_PROC : 123));
}
static void install(pid_t pid,int fd,struct shared *shared,const struct user_pt_regs *saved,long expected) {
    install_at(pid,fd,shared,saved,expected,MD_TASK_CALL_USER,0);
}
static int run(int denied,int reading,int protected) {
    struct shared *shared=mmap(NULL,sizeof(*shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(shared!=MAP_FAILED);
    int data[2]; assert(!pipe2(data,O_CLOEXEC));
    int ep=epoll_create1(EPOLL_CLOEXEC); assert(ep>=0);
    struct epoll_event event={.events=EPOLLIN,.data.u64=123};
    assert(!epoll_ctl(ep,EPOLL_CTL_ADD,data[0],&event));
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_STOPPED);
    if (!pid) child(data[0],ep,shared,denied,reading,protected);
    /* Observe the intended wait's entry rather than a timed settling delay. */
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,pid,0,0));
        int status=stop(pid); assert(WIFSTOPPED(status));
        struct user_pt_regs r=get(pid);
        if (shared->waiting && r.regs[8]==(reading ? SYS_read : SYS_epoll_pwait)
                && (long)r.regs[0]==(reading ? data[0] : ep)) break;
    }
    assert(!ptrace(PTRACE_CONT,pid,0,0));
    struct md_task_quiesce *barrier=md_task_quiesce_new(trace); assert(barrier);
    assert(!md_task_quiesce_add(barrier,pid,0,PTRACE_CONT) && !md_task_quiesce_stop(barrier));
    int status=stop(pid); assert(WIFSTOPPED(status));
    assert(!md_task_quiesce_event(barrier,0,pid,status,NULL) && md_task_quiesce_ready(barrier));
    struct md_task_quiesce_stop boundary;
    assert(!md_task_quiesce_borrow(barrier,pid,&boundary) && boundary.kind==MD_TASK_QUIESCE_SYNTHETIC);
    struct user_pt_regs saved=get(pid);
    assert((unsigned)status>>16==PTRACE_EVENT_STOP);
    if (denied>=0) install(pid,data[0],shared,&saved,denied==2 ? -ENOMEM : denied ? -EPERM : 0);
    assert(write(data[1],"q",1)==1);
    assert(!md_task_quiesce_return(barrier,pid) && !md_task_quiesce_release(barrier));
    assert(!md_task_quiesce_take(barrier,&status,NULL));
    md_task_quiesce_destroy(barrier);
    unsigned intercepted=0;
    for (;;) {
        status=stop(pid);
        if (WIFEXITED(status)) break;
        assert(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_SECCOMP);
        unsigned long cookie; assert(!ptrace(PTRACE_GETEVENTMSG,pid,0,&cookie));
        struct user_pt_regs r=get(pid);
        assert(cookie==MD_INTERCEPT_PROC && r.regs[8]==SYS_read && (int)r.regs[0]==data[0]);
        ++intercepted;
        assert(!ptrace(PTRACE_CONT,pid,0,0));
    }
    assert(!WEXITSTATUS(status) && shared->completed && intercepted==(denied==0 ? 1u : 0u));
    int first_error=shared->first_error;
    close(ep); close(data[0]); close(data[1]);
    assert(!munmap(shared,sizeof(*shared)));
    return first_error;
}
struct sibling {
    struct shared *shared;
    int ready,release,reader,divergent;
};
static void *sibling(void *context) {
    struct sibling *s=context;
    if (s->divergent) {
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog p={1,code};
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&p));
    }
    s->shared->sibling=(pid_t)syscall(SYS_gettid);
    assert(write(s->ready,"r",1)==1);
    char byte;
    /* EVENT_WAIT: the owner returns from remote admission before releasing
     * this sibling; fixture alarm bounds a failed admission continuation. */
    assert(read(s->release,&byte,1)==1 && byte=='r');
    assert(read(s->reader,&byte,1)==1 && byte=='q');
    return NULL;
}
static void group(int divergent,int protected) {
    struct shared *shared=mmap(NULL,sizeof(*shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(shared!=MAP_FAILED);
    int data[2],ready[2],release[2];
    assert(!pipe2(data,O_CLOEXEC)
        && !pipe2(ready,O_CLOEXEC) && !pipe2(release,O_CLOEXEC));
    pid_t pid=md_test_fork_seized(TRACE_CALLS|PTRACE_O_TRACECLONE,MD_TEST_TRACE_RUNNING);
    if (!pid) {
        char byte;
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        struct sibling s={shared,ready[1],release[0],data[0],divergent};
        pthread_t thread; assert(!pthread_create(&thread,NULL,sibling,&s));
        assert(read(ready[0],&byte,1)==1 && byte=='r');
        remote_pause();
        assert(write(release[1],"r",1)==1);
        assert(read(data[0],&byte,1)==1 && byte=='q');
        assert(!pthread_join(thread,NULL));
        shared->completed=1; _exit(0);
    }
    pid_t other=0;
    for (;;) {
        /* EVENT_WAIT: clone, newborn or exact owner pause. No sampling delay. */
        int status; pid_t got=wait_task(-1,&status); assert(got>0 && WIFSTOPPED(status));
        unsigned event=(unsigned)status>>16;
        if (got==pid && !event && WSTOPSIG(status)==SIGTRAP) {
            struct user_pt_regs r=get(pid); assert(r.pc==(uintptr_t)remote_paused);
            break;
        }
        if (event==PTRACE_EVENT_CLONE) {
            unsigned long tid; assert(!ptrace(PTRACE_GETEVENTMSG,got,0,&tid));
            assert(got==pid && !other); other=(pid_t)tid;
        } else assert(event==PTRACE_EVENT_STOP);
        assert(!ptrace(PTRACE_CONT,got,0,0));
    }
    assert(other>0 && shared->sibling==other);
    struct user_pt_regs saved=get(pid); saved.pc+=4;
    install(pid,data[0],shared,&saved,divergent ? other : 0);
    assert(write(data[1],"qq",2)==2);
    assert(!ptrace(PTRACE_CONT,pid,0,0));
    unsigned intercepted=0,exited=0;
    while (exited<2) {
        int status; pid_t got=wait_task(-1,&status);
        assert(got==pid || got==other);
        if (WIFEXITED(status)) { assert(!WEXITSTATUS(status)); ++exited; continue; }
        assert(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_SECCOMP);
        struct user_pt_regs r=get(got); unsigned long cookie;
        assert(!ptrace(PTRACE_GETEVENTMSG,got,0,&cookie));
        assert(cookie==MD_INTERCEPT_PROC && r.regs[8]==SYS_read && (int)r.regs[0]==data[0]);
        ++intercepted; assert(!ptrace(PTRACE_CONT,got,0,0));
    }
    assert(shared->completed && intercepted==(divergent ? 0u : 2u));
    close(data[0]); close(data[1]);
    close(ready[0]); close(ready[1]); close(release[0]); close(release[1]);
    assert(!munmap(shared,sizeof(*shared)));
}
static void syscall_page_instruction(uint32_t *code,int replaced) {
    code[1]=replaced ? 0xd4200000 : 0xd4000001;
    __builtin___clear_cache((char *)code,(char *)(code+3));
}
static uint32_t *syscall_page(unsigned nr) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    uint32_t *code_page=mmap(NULL,page,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(code_page!=MAP_FAILED);
    code_page[0]=0xd2800008|(nr<<5); code_page[2]=0xd65f03c0;
    syscall_page_instruction(code_page,0); return code_page;
}
static void pending_call(int boundary,int denied,int protected,int cancelled) {
    struct shared *shared=mmap(NULL,sizeof(*shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(shared!=MAP_FAILED);
    uint32_t *code_page=syscall_page(SYS_write);
    uintptr_t remote_written=(uintptr_t)(code_page+2);
    int data[2]; assert(!pipe2(data,O_CLOEXEC|O_NONBLOCK));
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_STOPPED);
    if (!pid) {
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        struct sigaction action={.sa_handler=SIG_IGN};
        assert(!sigaction(SIGTRAP,&action,NULL));
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGTRAP);
        assert(!sigprocmask(SIG_BLOCK,&mask,NULL));
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_write,0,7),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(uintptr_t)remote_written,1,0),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)+4),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uintptr_t)remote_written>>32,1,0),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|123),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_seccomp,0,1),
            BPF_STMT(BPF_RET|BPF_K,denied ? SECCOMP_RET_ERRNO|EPERM : SECCOMP_RET_TRACE|MD_INTERCEPT_TASK),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog p={sizeof(code)/sizeof(*code),code};
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&p));
        shared->waiting=1;
        assert(((long (*)(int,const void *,size_t))code_page)(data[1],"q",1)==1);
        assert(!sigaction(SIGTRAP,NULL,&action) && action.sa_handler==SIG_IGN);
        assert(!sigprocmask(SIG_SETMASK,NULL,&mask) && sigismember(&mask,SIGTRAP));
        shared->completed=1; _exit(0);
    }
    struct user_pt_regs saved;
    int original_status;
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,pid,0,0));
        int status=stop(pid); assert(WIFSTOPPED(status));
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0);
        saved=get(pid);
        if (shared->waiting && saved.regs[8]==SYS_write && info.op==boundary) { original_status=status; break; }
    }
    if (cancelled) {
        assert(boundary==MD_TASK_CALL_ENTRY || boundary==MD_TASK_CALL_SECCOMP);
        /* Emulate a successful write without its side effect, then lend the
         * same stop to another owner. x8 deliberately remains SYS_write. */
        saved.regs[0]=1;
        struct iovec io={&saved,sizeof(saved)};
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
        int number=-1;
        io=(struct iovec){&number,sizeof(number)};
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_ARM_SYSTEM_CALL,&io));
    }
    struct md_task_quiesce *barrier=md_task_quiesce_new(trace); assert(barrier);
    assert(!md_task_quiesce_add(barrier,pid,1,0));
    struct rusage usage={.ru_maxrss=123};
    assert(!md_task_quiesce_event(barrier,0,pid,original_status,&usage));
    struct md_task_quiesce_stop borrowed;
    assert(!md_task_quiesce_borrow(barrier,pid,&borrowed)
        && borrowed.kind==MD_TASK_QUIESCE_EVENT && borrowed.status==original_status);
    /* The executing syscall is already stopped. Its source page no longer
     * contains SVC, as after lazy publication; replay must not fetch it again. */
    syscall_page_instruction(code_page,1);
    install_at(pid,data[1],shared,&saved,denied==1 ? -EPERM : 0,boundary,denied==2);
    if (cancelled) {
        int number=0;
        struct iovec io={&number,sizeof(number)};
        assert(!ptrace(PTRACE_GETREGSET,pid,(void *)NT_ARM_SYSTEM_CALL,&io));
        assert(number==-1);
    }
    syscall_page_instruction(code_page,0);
    assert(!md_task_quiesce_return(barrier,pid) && !md_task_quiesce_release(barrier));
    int replay;
    assert(md_task_quiesce_take(barrier,&replay,&usage)==pid && replay==original_status && usage.ru_maxrss==123);
    assert(!md_task_quiesce_take(barrier,&replay,NULL)); md_task_quiesce_destroy(barrier);
    if (cancelled && boundary==MD_TASK_CALL_ENTRY) {
        /* The borrower restored the owner's skipped entry. Its owner must
         * drain a harmless admitted syscall, not submit -1 to Android seccomp. */
        assert(!md_task_call_cancel_entry(trace,pid,(uintptr_t)remote_return));
        for (;;) {
            assert(!ptrace(PTRACE_SYSCALL,pid,0,0));
            int status=stop(pid); assert(WIFSTOPPED(status));
            struct ptrace_syscall_info info={0};
            assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0);
            if (info.op==PTRACE_SYSCALL_INFO_EXIT) break;
            assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP);
        }
        struct iovec io={&saved,sizeof(saved)};
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
    }
    for (;;) {
        assert(!ptrace(PTRACE_CONT,pid,0,0));
        int status=stop(pid);
        if (WIFEXITED(status)) { assert(!WEXITSTATUS(status)); break; }
        assert(boundary==PTRACE_SYSCALL_INFO_ENTRY && (unsigned)status>>16==PTRACE_EVENT_SECCOMP);
    }
    char byte[2]; assert(shared->completed);
    if (!cancelled) assert(read(data[0],byte,2)==1 && byte[0]=='q');
    assert(read(data[0],byte,2)==-1 && errno==EAGAIN);
    close(data[0]); close(data[1]);
    assert(!munmap(code_page,(size_t)sysconf(_SC_PAGESIZE)));
    assert(!munmap(shared,sizeof(*shared)));
}
struct call_events { int foreign_interrupts,group_stops,writer,interrupted; long number; };
static int call_event(struct md_task_call *call,struct call_events *events) {
    int status=stop(call->actor);
    if (events->writer>=0 && !events->interrupted && WIFSTOPPED(status)
            && !((unsigned)status>>16) && WSTOPSIG(status)==(SIGTRAP|0x80)) {
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,call->actor,sizeof(info),&info)>0);
        if (info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==(unsigned long)events->number) {
            events->interrupted=1;
            assert(!kill(call->actor,SIGSTOP));
        }
    }
    if (WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP) {
        if ((unsigned)status>>16==PTRACE_EVENT_STOP) {
            ++events->group_stops;
            assert(!ptrace(PTRACE_LISTEN,call->actor,0,0));
            if (events->writer>=0) assert(write(events->writer,"q",1)==1);
            assert(!kill(call->actor,SIGCONT)); return 0;
        }
        assert(!((unsigned)status>>16));
        return md_task_call_resume(call,SIGSTOP);
    }
    if (WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP
            && WSTOPSIG(status)==SIGTRAP && !md_task_call_expects_interrupt(call)) {
        ++events->foreign_interrupts;
        return md_task_call_resume(call,0);
    }
    return md_task_call_event(call,status);
}
/* Stop between computing a vector and using it, with no guest syscall.
 * Count only lanes where the predicate, FFR and data all survived. */
extern long vector_pause(void);
extern char vector_paused[];
__asm__(".text\n.arch_extension sve\n.global vector_pause\nvector_pause:\n"
    "ptrue p0.b\ndup z0.b,#7\nsetffr\n"
    ".global vector_paused\nvector_paused:\nbrk #0\n"
    "rdffr p1.b\nand p1.b,p0/z,p0.b,p1.b\ncmpeq p1.b,p1/z,z0.b,#7\n"
    "cntp x0,p0,p1.b\ncntb x1\nsub x0,x1,x0\nret\n.arch_extension nosve\n");
enum vector_loan { VECTOR_CONTROL, VECTOR_SINGLE, VECTOR_CHAIN, VECTOR_CANCEL };
static void vector_context(enum vector_loan borrow) {
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_RUNNING);
    if (!pid) _exit(vector_pause()!=0);
    int status=stop(pid);
    assert(WIFSTOPPED(status) && WSTOPSIG(status)==SIGTRAP);
    struct user_pt_regs saved=get(pid);
    assert(saved.pc==(uintptr_t)vector_paused);
    if (borrow!=VECTOR_CONTROL) {
        struct md_task_call call={0};
        struct md_task_call_arguments args={.number=SYS_getpid};
        assert(!md_task_call_begin(&call,trace,pid,MD_TASK_CALL_USER,&saved,
            (uintptr_t)remote_call,(uintptr_t)remote_return,&args));
        assert(call.vectors);
        if (borrow==VECTOR_CANCEL) {
            assert(!kill(pid,SIGKILL));
            do { status=stop(pid); } while (WIFSTOPPED(status));
            assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
            md_task_call_discard(&call);
            assert(!call.vectors);
            return;
        }
        int ready;
        if (borrow==VECTOR_CHAIN) {
            do { ready=md_task_call_collect(&call,stop(pid)); } while (!ready);
            assert(ready==1 && call.result==pid && call.vectors);
            assert(!md_task_call_again(&call,&args));
        }
        do { ready=md_task_call_event(&call,stop(pid)); } while (!ready);
        assert(ready==1 && call.result==pid && !call.vectors);
    }
    struct user_pt_regs restored=get(pid);
    check_registers(&saved,&restored);
    restored.pc+=4;
    struct iovec io={&restored,sizeof(restored)};
    assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
    assert(!ptrace(PTRACE_CONT,pid,0,0));
    status=stop(pid);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
}
static void task_context(int protected,int interrupted,int boundary,int collected) {
    struct shared *shared=mmap(NULL,sizeof(*shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(shared!=MAP_FAILED);
    int data[2]; assert(!pipe2(data,O_CLOEXEC));
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_RUNNING);
    if (!pid) {
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGUSR1);
        assert(!sigprocmask(SIG_BLOCK,&mask,NULL));
        int signal=signalfd(-1,&mask,SFD_NONBLOCK|SFD_CLOEXEC); assert(signal>=0);
        int ep=epoll_create1(EPOLL_CLOEXEC); assert(ep>=0);
        struct epoll_event event={.events=EPOLLIN,.data.u64=0xfdeede};
        assert(!epoll_ctl(ep,EPOLL_CTL_ADD,signal,&event));
        shared->signal_epoll=ep;
        assert(!raise(SIGUSR1));
        struct sigaction action={.sa_handler=SIG_IGN};
        assert(!sigaction(SIGTRAP,&action,NULL));
        sigaddset(&mask,SIGTRAP);
        assert(!sigprocmask(SIG_BLOCK,&mask,NULL));
        unsigned long x7;
        assert(!remote_signal_pause(getpid(),SIGSTOP,&x7) && x7==0x4321);
        assert(!sigaction(SIGTRAP,NULL,&action) && action.sa_handler==SIG_IGN);
        struct signalfd_siginfo info;
        assert(read(signal,&info,sizeof(info))==sizeof(info) && info.ssi_signo==SIGUSR1);
        assert(!sigprocmask(SIG_SETMASK,NULL,&mask) && sigismember(&mask,SIGUSR1)==1
            && sigismember(&mask,SIGUSR2)==0 && sigismember(&mask,SIGTRAP)==1);
        shared->completed=1; _exit(0);
    }
    int status=stop(pid); assert(WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
    struct user_pt_regs saved=get(pid);
    assert(saved.pc==(uintptr_t)remote_signal_paused && saved.regs[7]==0x4321);
    struct user_pt_regs original=saved;
    if (boundary!=MD_TASK_CALL_USER) {
        saved.pc=(uintptr_t)remote_call; saved.regs[8]=SYS_getpid;
        struct iovec io={&saved,sizeof(saved)};
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
        assert(!ptrace(PTRACE_SYSCALL,pid,0,0));
        assert(WSTOPSIG(stop(pid))==(SIGTRAP|0x80));
        saved=get(pid);
        /* The call is already getpid. Editing only the general register must
         * survive a loan without changing the operation that will complete. */
        saved.regs[8]=SYS_getppid;
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
    }
    struct md_task_call call={0};
    struct md_task_call_arguments args={.number=SYS_epoll_pwait,.value=
        {(unsigned long)shared->signal_epoll,(uintptr_t)&shared->signal_event,1,0,0,8}};
    if (interrupted==3) args=(struct md_task_call_arguments){.number=SYS_read,.value=
        {(unsigned long)data[0],(uintptr_t)&shared->read_byte,1}};
    if (interrupted==4) {
        shared->poll=(struct pollfd){.fd=data[0],.events=POLLIN};
        args=(struct md_task_call_arguments){.number=SYS_ppoll,.value={(uintptr_t)&shared->poll,1,0,0,8}};
    }
    if (interrupted==5) {
        shared->sleep=(struct timespec){.tv_nsec=1000000};
        args=(struct md_task_call_arguments){.number=SYS_clock_nanosleep,.value=
            {CLOCK_MONOTONIC,0,(uintptr_t)&shared->sleep,0}};
    }
    if (interrupted==1) assert(!ptrace(PTRACE_INTERRUPT,pid,0,0));
    if (interrupted==2) assert(!kill(pid,SIGSTOP));
    if (boundary!=MD_TASK_CALL_USER && interrupted>=3) assert(!kill(pid,SIGSTOP));
    assert(!md_task_call_begin(&call,trace,pid,boundary,&saved,
        (uintptr_t)remote_call,(uintptr_t)remote_return,&args));
    int ready;
    struct call_events events={.writer=interrupted>=3 ? data[1] : -1,.number=args.number,
        .interrupted=boundary!=MD_TASK_CALL_USER && interrupted>=3};
    do { ready=collected ? md_task_call_collect(&call,stop(pid)) : call_event(&call,&events); } while (!ready);
    if (ready!=1 || call.result!=(interrupted==5 ? 0 : 1))
        fprintf(stderr,"task context protected=%d interrupted=%d boundary=%d collected=%d stage=%u error=%d result=%ld\n",
            protected,interrupted,boundary,collected,call.stage,ready,call.result);
    assert(ready==1 && call.result==(interrupted==5 ? 0 : 1));
    if (interrupted>=3) assert(events.interrupted);
    if (interrupted==5) assert(call.active_number==SYS_restart_syscall);
    else if (interrupted==4) assert(shared->poll.revents==POLLIN);
    else if (interrupted==3) assert(shared->read_byte=='q');
    else assert(shared->signal_event.events==EPOLLIN && shared->signal_event.data.u64==0xfdeede);
    args=(struct md_task_call_arguments){.number=SYS_getpid};
    assert(!md_task_call_again(&call,&args));
    do { ready=collected ? md_task_call_collect(&call,stop(pid)) : call_event(&call,&events); } while (!ready);
    assert(ready==1 && call.result==pid);
    if (collected) {
        assert(md_task_call_resume(&call,0)==-EINVAL);
        assert(!md_task_call_finish(&call));
        do { ready=md_task_call_event(&call,stop(pid)); } while (!ready);
        assert(ready==1 && call.result==pid && md_task_call_finish(&call)==1);
    }
    assert(!interrupted || events.foreign_interrupts);
    assert(events.group_stops==(interrupted>=2));
    struct user_pt_regs restored=get(pid); check_registers(&saved,&restored);
    if (boundary!=MD_TASK_CALL_USER) {
        assert(!ptrace(PTRACE_SYSCALL,pid,0,0));
        assert(WSTOPSIG(stop(pid))==(SIGTRAP|0x80));
        assert((long)get(pid).regs[0]==pid);
        assert(!ptrace(PTRACE_INTERRUPT,pid,0,0));
        assert(!ptrace(PTRACE_CONT,pid,0,0));
        assert((unsigned)stop(pid)>>16==PTRACE_EVENT_STOP);
        struct iovec io={&original,sizeof(original)};
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
    }
    assert(!ptrace(PTRACE_CONT,pid,0,0));
    status=stop(pid);
    if (interrupted>=2) {
        assert(WIFSTOPPED(status) && !((unsigned)status>>16) && WSTOPSIG(status)==SIGCONT);
        siginfo_t info;
        assert(!ptrace(PTRACE_GETSIGINFO,pid,0,&info) && info.si_signo==SIGCONT
            && info.si_code==SI_USER && info.si_pid==getpid());
        assert(!ptrace(PTRACE_CONT,pid,0,SIGCONT));
        status=stop(pid);
    }
    assert(WIFEXITED(status) && !WEXITSTATUS(status) && shared->completed);
    close(data[0]); close(data[1]);
    assert(!munmap(shared,sizeof(*shared)));
}
static void caught_signal(int signal) { assert(signal==SIGUSR2); }
static void restart_exit(int protected,int interrupted) {
    struct shared *shared=mmap(NULL,sizeof(*shared),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(shared!=MAP_FAILED);
    uint32_t *code_page=syscall_page(SYS_read);
    int data[2]; assert(!pipe2(data,O_CLOEXEC));
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_STOPPED);
    if (!pid) {
        char byte;
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        struct sigaction action={.sa_handler=caught_signal,.sa_flags=SA_RESTART};
        sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR2,&action,NULL));
        shared->waiting=1;
        assert(((long (*)(int,void *,size_t))code_page)(data[0],&byte,1)==1 && byte=='q');
        shared->completed=1; _exit(0);
    }
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,pid,0,0)); assert(WIFSTOPPED(stop(pid)));
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0);
        if (shared->waiting && info.op==PTRACE_SYSCALL_INFO_ENTRY
                && info.entry.nr==SYS_read && (int)info.entry.args[0]==data[0]) break;
    }
    if (interrupted) assert(!ptrace(PTRACE_INTERRUPT,pid,0,0));
    else assert(!kill(pid,SIGUSR2));
    assert(!ptrace(PTRACE_SYSCALL,pid,0,0));
    int status=stop(pid); assert(WIFSTOPPED(status) && WSTOPSIG(status)==(SIGTRAP|0x80));
    struct user_pt_regs saved=get(pid);
    assert((long)saved.regs[0]==-512);
    assert(saved.pc==(uintptr_t)(code_page+2));
    syscall_page_instruction(code_page,1);
    uint64_t before,after;
    assert(!ptrace(PTRACE_GETSIGMASK,pid,(void *)sizeof(before),&before));
    struct md_task_call call={0};
    struct md_task_call_arguments args={.number=SYS_getpid};
    assert(!md_task_call_begin(&call,trace,pid,MD_TASK_CALL_EXIT,&saved,
        (uintptr_t)remote_call,(uintptr_t)remote_return,&args));
    int done=0;
    while (!done) { done=md_task_call_event(&call,stop(pid)); assert(done>=0); }
    assert(call.result==pid);
    assert(!md_task_call_again(&call,&args));
    do { done=md_task_call_event(&call,stop(pid)); assert(done>=0); } while (!done);
    assert(call.result==pid);
    struct user_pt_regs unchanged=get(pid); check_registers(&saved,&unchanged);
    assert(!ptrace(PTRACE_GETSIGMASK,pid,(void *)sizeof(after),&after) && before==after);
    syscall_page_instruction(code_page,0);
    if (interrupted) assert(write(data[1],"q",1)==1);
    assert(!ptrace(PTRACE_CONT,pid,0,0));
    status=stop(pid);
    if ((unsigned)status>>16==PTRACE_EVENT_STOP) {
        assert(WSTOPSIG(status)==SIGTRAP && !ptrace(PTRACE_CONT,pid,0,0));
        status=stop(pid);
    }
    if (!interrupted) {
        assert(WIFSTOPPED(status) && WSTOPSIG(status)==SIGUSR2);
        assert(write(data[1],"q",1)==1);
        assert(!ptrace(PTRACE_CONT,pid,0,SIGUSR2));
        status=stop(pid);
    }
    assert(WIFEXITED(status) && !WEXITSTATUS(status) && shared->completed);
    close(data[0]); close(data[1]);
    assert(!munmap(code_page,(size_t)sysconf(_SC_PAGESIZE)));
    assert(!munmap(shared,sizeof(*shared)));
}
static void killed_signal(int signal) { (void)signal; _exit(94); }
static void killed_injection(int protected,int boundary,int interruptible,int blocked,int caught) {
    /* No TRACEEXIT: a terminal syscall stop must not count as completion. */
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_RUNNING);
    if (!pid) {
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        struct sigaction action={.sa_handler=caught ? killed_signal : SIG_IGN};
        assert(!sigaction(SIGSYS,&action,NULL));
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGSYS);
        assert(!sigprocmask(blocked ? SIG_BLOCK : SIG_UNBLOCK,&mask,NULL));
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_THREAD),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|123),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
        assert(!syscall(SYS_tkill,syscall(SYS_gettid),SIGSTOP));
        assert(syscall(SYS_getpid)>0); _exit(93);
    }
    int status=stop(pid); assert(WSTOPSIG(status)==SIGSTOP);
    if (boundary) for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,pid,0,0)); status=stop(pid);
        struct ptrace_syscall_info info={0};
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0);
        if (info.op==(unsigned)boundary) break;
    }
    struct md_task_call call={0}; struct user_pt_regs saved=get(pid);
    struct md_task_call_arguments args={.number=SYS_getppid,
        .flags=interruptible ? MD_TASK_CALL_INTERRUPTIBLE : 0};
    assert(!md_task_call_begin(&call,trace,pid,boundary,&saved,
        (uintptr_t)remote_call,(uintptr_t)remote_return,&args));
    for (unsigned n=0;;++n) {
        assert(n<20); status=stop(pid);
        if (WIFSIGNALED(status)) { assert(WTERMSIG(status)==SIGSYS); break; }
        assert(WIFSTOPPED(status));
        int result=md_task_call_event(&call,status);
        if (result) fprintf(stderr,"killed injection boundary=%d interruptible=%d blocked=%d caught=%d stage=%u status=%#x result=%d\n",
            boundary,interruptible,blocked,caught,call.stage,status,result);
        assert(!result);
    }
    md_task_call_discard(&call);
}
static void retired_effect(int collected,int change_first,int interruptible) {
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_RUNNING);
    if (!pid) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|123),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
        assert(syscall(SYS_getpid,123UL,456UL)==713);
        _exit(0);
    }
    assert((unsigned)stop(pid)>>16==PTRACE_EVENT_SECCOMP);
    struct user_pt_regs saved=get(pid);
    /* The latched number, not debugger-visible x8, identifies the effect. */
    saved.regs[8]=SYS_getppid;
    struct iovec io={&saved,sizeof(saved)};
    assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
    struct md_task_call call={0};
    struct md_task_call_arguments args={.number=SYS_getpid,.value={change_first ? 987UL : 123UL,789},
        .flags=interruptible ? MD_TASK_CALL_INTERRUPTIBLE : 0};
    assert(!md_task_call_begin(&call,trace,pid,MD_TASK_CALL_SECCOMP,&saved,
        (uintptr_t)remote_call,(uintptr_t)remote_return,&args));
    assert(!md_task_call_retire_entry(&call));
    int status=stop(pid);
    int ready=collected ? md_task_call_collect(&call,status) : md_task_call_event(&call,status);
    if (collected) {
        assert(ready==1 && call.result==pid);
        ready=md_task_call_finish(&call);
    }
    /* Only the original x0 and syscall number are latched by the kernel.
     * Changing a later argument must not require a second entry and exit. */
    assert(ready==(!change_first && !interruptible));
    while (!ready) ready=md_task_call_event(&call,stop(pid));
    assert(ready==1 && call.result==pid && call.boundary==MD_TASK_CALL_EXIT);
    struct user_pt_regs restored=get(pid);
    check_registers(&saved,&restored);
    int number;
    struct iovec nr={&number,sizeof(number)};
    assert(!ptrace(PTRACE_GETREGSET,pid,(void *)NT_ARM_SYSTEM_CALL,&nr) && number==SYS_getpid);
    uint64_t mask;
    assert(!ptrace(PTRACE_GETSIGMASK,pid,(void *)sizeof(mask),&mask) && mask==call.mask);
    saved.regs[0]=713;
    assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&io));
    assert(!ptrace(PTRACE_CONT,pid,0,0));
    status=stop(pid);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
}
static volatile sig_atomic_t notification_signal_seen;
static void notification_signal(int signal) { notification_signal_seen=signal; }
static void notification_injection(int protected,int interrupt,int retire,int collected) {
    int sockets[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,sockets));
    pid_t pid=md_test_fork_seized(TRACE_CALLS,MD_TEST_TRACE_RUNNING);
    if (!pid) {
        assert(!close(sockets[0]));
        pid_t self=getpid();
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        if (interrupt) {
            struct sigaction action={.sa_handler=notification_signal};
            sigset_t set; sigemptyset(&set); sigaddset(&set,interrupt);
            assert(!sigaction(interrupt,&action,NULL) && !sigprocmask(SIG_UNBLOCK,&set,NULL));
        }
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|123),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
        assert(fd>=0);
        md_test_send_fd(sockets[1],fd,0);
        assert(!close(fd) && !close(sockets[1]));
        assert(syscall(SYS_getpid,0x12345678)==(retire ? 713 : self) && notification_signal_seen==interrupt); _exit(0);
    }
    assert(!close(sockets[1]));
    int status=stop(pid); assert((unsigned)status>>16==PTRACE_EVENT_SECCOMP);
    int listener=md_test_receive_fd(sockets[0],MSG_CMSG_CLOEXEC);
    assert(!close(sockets[0]));
    struct user_pt_regs saved=get(pid);
    struct md_task_call call={0}; struct md_task_call_arguments args={.number=SYS_getppid,
        .value={0x87654321,1,2,3,4,5},.flags=interrupt ? MD_TASK_CALL_INTERRUPTIBLE : 0};
    assert(!md_task_call_begin(&call,trace,pid,MD_TASK_CALL_SECCOMP,&saved,
        (uintptr_t)remote_call,(uintptr_t)remote_return,&args));
    struct seccomp_notif request={0};
    /* EVENT_WAIT: replacement admission, bounded by the fixture runner. */
    assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&request));
    assert(request.pid==(unsigned)pid && request.data.nr==SYS_getppid
        && request.data.instruction_pointer==(uintptr_t)remote_return);
    assert(request.data.args[0]==call.seccomp_first_argument && md_task_call_notification(&call,&request));
    request.data.arch^=1;
    assert(!md_task_call_notification(&call,&request));
    request.data.arch^=1;
    request.data.args[0]=request.data.args[0]==0x12345678 ? args.value[0] : 0x12345678;
    assert(!md_task_call_notification(&call,&request));
    request.data.args[0]=call.seccomp_first_argument;
    for (unsigned i=0;i<6;++i) {
        request.data.args[i]^=1; assert(!md_task_call_notification(&call,&request)); request.data.args[i]^=1;
    }
    if (interrupt) assert(!kill(pid,interrupt));
    else {
        struct seccomp_notif_resp response={.id=request.id,.error=-ENOKEY};
        assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&response));
    }
    if (retire) assert(!md_task_call_retire_entry(&call));
    int ready;
    do {
        status=stop(pid);
        ready=collected ? md_task_call_collect(&call,status) : md_task_call_event(&call,status);
    } while (!ready);
    if (ready!=1 || call.result!=(interrupt ? -512 : -ENOKEY))
        fprintf(stderr,"notification injection protected=%d interrupt=%d retire=%d collected=%d stage=%u status=%#x ready=%d result=%ld\n",
            protected,interrupt,retire,collected,call.stage,status,ready,call.result);
    assert(ready==1 && call.result==(interrupt ? -512 : -ENOKEY));
    assert(md_notification_validate(listener,request.id)==-ENOENT);
    if (collected) {
        args=(struct md_task_call_arguments){.number=SYS_gettid};
        assert(!md_task_call_again(&call,&args));
        do { ready=md_task_call_collect(&call,stop(pid)); } while (!ready);
        assert(ready==1 && call.result==pid && !md_task_call_finish(&call));
        do { ready=md_task_call_event(&call,stop(pid)); } while (!ready);
        assert(ready==1 && call.result==pid);
    }
    struct user_pt_regs restored=get(pid);
    if (memcmp(&restored,&saved,sizeof(saved)))
        fprintf(stderr,"notification restore protected=%d interrupt=%d retire=%d collected=%d\n",
            protected,interrupt,retire,collected);
    check_registers(&saved,&restored);
    uint64_t mask;
    assert(!ptrace(PTRACE_GETSIGMASK,pid,(void *)sizeof(mask),&mask) && mask==call.mask);
    if (retire) {
        assert(call.boundary==MD_TASK_CALL_EXIT);
        restored.regs[0]=713;
        struct iovec registers={&restored,sizeof(restored)};
        assert(!ptrace(PTRACE_SETREGSET,pid,(void *)NT_PRSTATUS,&registers));
    }
    assert(!ptrace(PTRACE_CONT,pid,0,0)); status=stop(pid);
    if (interrupt) {
        assert(WIFSTOPPED(status) && WSTOPSIG(status)==interrupt);
        assert(!ptrace(PTRACE_CONT,pid,0,(void *)(intptr_t)interrupt)); status=stop(pid);
    }
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!close(listener));
}
int main(void) {
    md_test_prepare_fd_export();
    unsigned before=md_test_open_fds();
    for (int collected=0;collected<2;++collected) {
        retired_effect(collected,0,0);
        retired_effect(collected,1,0);
        retired_effect(collected,0,1);
    }
    if (getauxval(AT_HWCAP)&HWCAP_SVE) {
        vector_context(VECTOR_CONTROL);
        vector_context(VECTOR_SINGLE);
        vector_context(VECTOR_CHAIN);
        vector_context(VECTOR_CANCEL);
        puts("PASS interrupted SVE computation: live lanes, predicates and FFR");
    }
    for (int protected=0;protected<2;++protected) {
        notification_injection(protected,0,0,0);
        notification_injection(protected,0,1,0);
        notification_injection(protected,SIGUSR1,0,0);
        notification_injection(protected,SIGSYS,0,0);
        notification_injection(protected,0,0,1);
        notification_injection(protected,0,1,1);
    }
    puts("PASS task-context notification: seccomp replacement admission and exact original-call restoration");
    for (int protected=0;protected<2;++protected)
        for (int boundary=MD_TASK_CALL_USER;boundary<=MD_TASK_CALL_SECCOMP;++boundary)
            for (int interruptible=0;interruptible<2;++interruptible)
                for (int blocked=0;blocked<2;++blocked) for (int caught=0;caught<2;++caught)
                    killed_injection(protected,boundary,interruptible,blocked,caught);
    puts("PASS killed task call: all boundaries, interruptible/shielded, blocked/unblocked and ignored/caught SIGSYS, protected tasks, no TRACEEXIT requirement");
    for (int protected=0;protected<2;++protected) for (int reading=0;reading<2;++reading) {
        int baseline=run(-1,reading,protected);
        /* Linux restarts pipe reads, but epoll returns EINTR after the native
         * ptrace interrupt itself. Admission must preserve both outcomes. */
        assert(baseline==(reading ? 0 : EINTR));
        assert(run(0,reading,protected)==baseline && run(1,reading,protected)==baseline
            && run(2,reading,protected)==baseline);
    }
    for (int protected=0;protected<2;++protected) for (int divergent=0;divergent<2;++divergent)
        group(divergent,protected);
    for (int protected=0;protected<2;++protected) for (int denied=0;denied<3;++denied)
        for (int boundary=PTRACE_SYSCALL_INFO_ENTRY;boundary<=PTRACE_SYSCALL_INFO_SECCOMP;++boundary)
            pending_call(boundary,denied,protected,0);
    for (int protected=0;protected<2;++protected) for (int denied=0;denied<3;++denied) {
        pending_call(MD_TASK_CALL_ENTRY,denied,protected,1);
        pending_call(MD_TASK_CALL_SECCOMP,denied,protected,1);
    }
    for (int protected=0;protected<2;++protected)
        for (int interrupted=0;interrupted<2;++interrupted) restart_exit(protected,interrupted);
    for (int protected=0;protected<2;++protected)
        for (int interrupted=0;interrupted<6;++interrupted) task_context(protected,interrupted,MD_TASK_CALL_USER,0);
    for (int protected=0;protected<2;++protected)
        for (int interrupted=3;interrupted<6;++interrupted) task_context(protected,interrupted,MD_TASK_CALL_ENTRY,0);
    for (int protected=0;protected<2;++protected)
        for (int boundary=MD_TASK_CALL_USER;boundary<=MD_TASK_CALL_ENTRY;++boundary)
            task_context(protected,0,boundary,1);
    puts("PASS task-context sequence: collected native results share custody until exact register/mask restoration");
    puts("PASS remote FD filter: protected tasks, native interrupt/restart, signal masks and seccomp policy");
    puts("PASS compact selector retry: smaller program, preserved TSYNC, bounded native refusal and exact continuation");
    puts("PASS group FD filter: TSYNC reaches every sibling; incompatible filter leaves both unchanged");
    puts("PASS FD filter continuation: replaced source, original seccomp PC and exact-once write at entry/seccomp/exit");
    puts("PASS cancelled entry: task borrowing preserves skipped syscall and emulated result before/after seccomp");
    puts("PASS restart-exit calls: recovered kernel arguments, restored registers/mask and native signal restart");
    puts("PASS task-context call: protected signalfd readiness, repeated syscall, SIG_IGN and exact register/mask restoration");
    puts("PASS task-context job control: STOP/LISTEN/CONT, read/ppoll/timer restart and original SIGCONT siginfo");
    assert(md_test_open_fds()==before);
    return 0;
}
