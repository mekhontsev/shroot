#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/sched.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include "kernel_clone.h"
#include <stdatomic.h>
#include <stddef.h>
#include <signal.h>
#include <stdint.h>
#include <limits.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include "test_seized_child.h"
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <stdlib.h>
#include <unistd.h>

static uint64_t expected_mask;
enum { BIRTH_WORKERS=6, BIRTH_STACK=32768 };
static char birth_stacks[BIRTH_WORKERS][BIRTH_STACK] __attribute__((aligned(16)));
static atomic_uint *birth_count;
static atomic_uint birth_ready, birth_start, birth_release;
static int synchronized_birth;

static void vfork_done_identity(void) {
    int channel[2]; assert(!pipe2(channel,O_CLOEXEC));
    pid_t caller=md_test_fork_seized(PTRACE_O_TRACEVFORKDONE,MD_TEST_TRACE_RUNNING);
    if (!caller) {
        close(channel[0]);
        pid_t child=vfork(); if (!child) _exit(0);
        assert(child>0 && write(channel[1],&child,sizeof(child))==sizeof(child));
        int status; assert(waitpid(child,&status,0)==child && !status);
        _exit(0);
    }
    close(channel[1]);
    unsigned long message=0;
    for (;;) {
        int status; assert(waitpid(caller,&status,__WALL)==caller);
        if (WIFEXITED(status)) { assert(!WEXITSTATUS(status)); break; }
        assert(WIFSTOPPED(status));
        if ((unsigned)status>>16==PTRACE_EVENT_VFORK_DONE) {
            assert(!message && !ptrace(PTRACE_GETEVENTMSG,caller,NULL,&message) && message>0);
        } else assert(WSTOPSIG(status)==SIGCHLD);
        assert(!ptrace(PTRACE_CONT,caller,NULL,NULL));
    }
    pid_t returned;
    assert(read(channel[0],&returned,sizeof(returned))==sizeof(returned) && message==(unsigned long)returned);
    close(channel[0]);
}

static int exiting_vfork_child(void *unused) {
    (void)unused;
    atomic_fetch_add(birth_count,1);
    /* EVENT_WAIT: the whole cohort is born before the group exits. */
    while (synchronized_birth && !atomic_load(&birth_release)) sched_yield();
    return 19;
}
static void *exiting_vfork_worker(void *arg) {
    atomic_fetch_add(&birth_ready,1);
    while (!atomic_load(&birth_start)) sched_yield();
    assert(md_test_clone(exiting_vfork_child,(char *)arg+BIRTH_STACK,CLONE_VM|CLONE_VFORK|SIGCHLD,NULL)>0);
    return NULL;
}
static void group_exit_during_birth(void) {
    vfork_done_identity();
    pid_t collector=fork(); assert(collector>=0);
    if (!collector) {
        assert(!prctl(PR_SET_CHILD_SUBREAPER,1));
        birth_count=mmap(NULL,sizeof(*birth_count),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
        assert(birth_count!=MAP_FAILED);
        for (unsigned round=0;round<8;++round) {
            atomic_store(birth_count,0);
            pid_t group=fork(); assert(group>=0);
            if (!group) {
                synchronized_birth=round%2;
                for (unsigned i=0;i<BIRTH_WORKERS;++i) {
                    pthread_t thread;
                    assert(!pthread_create(&thread,NULL,exiting_vfork_worker,birth_stacks[i]));
                }
                while (atomic_load(&birth_ready)!=BIRTH_WORKERS) sched_yield();
                atomic_store(&birth_start,1);
                /* Exit either during birth publication or during vfork completion. */
                while (atomic_load(birth_count)<(synchronized_birth ? BIRTH_WORKERS : 1U)) sched_yield();
                atomic_store(&birth_release,1);
                _exit(27);
            }
            int status;
            assert(waitpid(group,&status,0)==group && WIFEXITED(status) && WEXITSTATUS(status)==27);
            unsigned reaped=0;
            while (waitpid(-1,&status,0)>0) {
                assert(WIFEXITED(status) && WEXITSTATUS(status)==19);
                ++reaped;
            }
            assert(errno==ECHILD && reaped>0 && reaped==atomic_load(birth_count));
        }
        _exit(0);
    }
    int status;
    assert(waitpid(collector,&status,0)==collector && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS vfork group exit: each surviving child runs and is reaped exactly once");
}
static void mask_unchanged(void) {
    uint64_t mask=0;
    assert(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&mask,sizeof(mask)));
    assert(mask==expected_mask);
}
static void reaped(pid_t child) {
    int status; pid_t result;
    do result=waitpid(child,&status,0); while (result<0 && errno==EINTR);
    assert(result==child && status==0);
    mask_unchanged();
}
extern long clone_stack(struct clone_args *,size_t,void (*)(void));
__asm__(".text\n.global clone_stack\n.type clone_stack,%function\nclone_stack:\n"
    "stp x19,x30,[sp,#-16]!\nmov x19,x2\nmov x8,#435\nsvc #0\n"
    "cbnz x0,1f\nblr x19\nmov x0,#0\nmov x8,#93\nsvc #0\nbrk #0\n"
    "1: ldp x19,x30,[sp],#16\nret\n.size clone_stack,.-clone_stack\n");
static atomic_int stack_child_ran;
static atomic_ulong observed_tls;
static void on_stack(void) {
    mask_unchanged(); atomic_store_explicit(&stack_child_ran,1,memory_order_release);
}
static void on_stack_tls(void) {
    unsigned long value;
    __asm__ volatile("mrs %0,tpidr_el0" : "=r"(value));
    /* This thread deliberately has no libc TLS. Return directly to the raw
     * exit trampoline without calling libc or accessing errno. */
    atomic_store_explicit(&observed_tls,value,memory_order_release);
}
static void stack_cases(void) {
    void *stack=mmap(NULL,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(stack!=MAP_FAILED);
    for (unsigned i=0;i<2;++i) {
        struct clone_args a={.flags=CLONE_VM|(i ? CLONE_VFORK|CLONE_FILES : 0),
            .exit_signal=SIGCHLD,.stack=(uintptr_t)stack,.stack_size=65536};
        stack_child_ran=0;
        long child=clone_stack(&a,sizeof(a),on_stack);
        if (child<=0) fprintf(stderr,"clone3 stack flags=%#llx: %ld\n",(unsigned long long)a.flags,child);
        assert(child>0); reaped((pid_t)child); assert(stack_child_ran);
    }
    int tid=-1;
    struct clone_args thread={.flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND|CLONE_FILES
        |CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID,.parent_tid=(uintptr_t)&tid,.child_tid=(uintptr_t)&tid,
        .stack=(uintptr_t)stack,.stack_size=65536};
    stack_child_ran=0;
    long child=clone_stack(&thread,sizeof(thread),on_stack);
    assert(child>0);
    md_test_wait_tid(&tid,child);
    assert(atomic_load_explicit(&stack_child_ran,memory_order_acquire));
    unsigned long parent_tls,current_tls;
    __asm__ volatile("mrs %0,tpidr_el0" : "=r"(parent_tls));
    thread.flags|=CLONE_SETTLS;
    thread.tls=(uintptr_t)stack+32768;
    tid=-1;
    child=clone_stack(&thread,sizeof(thread),on_stack_tls);
    assert(child>0);
    md_test_wait_tid(&tid,child);
    assert(atomic_load_explicit(&observed_tls,memory_order_acquire)==thread.tls);
    __asm__ volatile("mrs %0,tpidr_el0" : "=r"(current_tls));
    assert(parent_tls==current_tls);
    assert(!munmap(stack,65536));
}
/* A structurally invalid clone cannot create a child. A nonzero extension
 * fails with E2BIG before flag validation on a host that lacks the field. */
static int native_field_error(struct clone_args args) {
    args.flags=CLONE_DETACHED;
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1);
    int error=errno;
    assert(error==EINVAL || error==E2BIG);
    return error==E2BIG ? E2BIG : 0;
}
static void argument_cases(int native) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    unsigned char *memory=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(memory!=MAP_FAILED && !mprotect(memory+page,page,PROT_NONE));
    size_t sizes[]={CLONE_ARGS_SIZE_VER0,CLONE_ARGS_SIZE_VER1,CLONE_ARGS_SIZE_VER2};
    for (unsigned i=0;i<sizeof(sizes)/sizeof(*sizes);++i) {
        struct clone_args input={.exit_signal=SIGCHLD};
        void *args=memory+page-sizes[i];
        memcpy(args,&input,sizes[i]);
        assert(!mprotect(memory,page,PROT_READ));
        long child=syscall(SYS_clone3,args,sizes[i]);
        if (!child) _exit(0);
        assert(child>0); reaped((pid_t)child);
        assert(!memcmp(args,&input,sizes[i]));
        assert(syscall(SYS_clone3,args,sizes[i]+1)==-1 && errno==EFAULT);
        assert(!mprotect(memory,page,PROT_READ|PROT_WRITE));
    }
    struct clone_args args={.exit_signal=SIGCHLD,.set_tid=1};
    int tid_error=native ? native_field_error(args) : 0;
    int cgroup_error=native ? native_field_error((struct clone_args){.cgroup=7}) : 0;
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==(tid_error ? tid_error : EINVAL));
    args.set_tid=0; args.set_tid_size=1;
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==(tid_error ? tid_error : EINVAL));
    args.set_tid=1;
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==(tid_error ? tid_error : EFAULT));
    args.exit_signal=UINT64_C(1)<<32;
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==(tid_error ? tid_error : EINVAL));
    args=(struct clone_args){.flags=CLONE_INTO_CGROUP|CLONE_DETACHED,
        .exit_signal=SIGCHLD,.cgroup=INT_MAX};
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==(cgroup_error ? cgroup_error : EINVAL));
    args.flags=CLONE_INTO_CGROUP|CLONE_VM|CLONE_SIGHAND|CLONE_CLEAR_SIGHAND;
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==(cgroup_error ? cgroup_error : EINVAL));
    args=(struct clone_args){.exit_signal=SIGCHLD,.cgroup=7};
    long child=syscall(SYS_clone3,&args,sizeof(args));
    if (!child) _exit(0);
    if (cgroup_error) assert(child==-1 && errno==cgroup_error);
    else { assert(child>0); reaped(child); }
    assert(args.cgroup==7);
    assert(syscall(SYS_clone3,memory,page+1)==-1 && errno==E2BIG);
    assert(!munmap(memory,2*page));
}
static volatile sig_atomic_t signal_count;
static void interrupted(int signal) {
    (void)signal;
    int saved=errno;
    int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);
    if (fd>=0) close(fd);
    ++signal_count; errno=saved;
}
static void check_clear_delivery(void) {
    /* No sigaction query or repair in the child before either delivery. */
    pid_t pid=(pid_t)syscall(SYS_getpid);
    if (syscall(SYS_kill,pid,SIGTERM) || syscall(SYS_kill,pid,SIGUSR1)) _exit(92);
    _exit(93);
}
static void legacy_flags_case(void) {
    /* clone takes the low 32 bits. In particular SIGSYS's logical disposition
     * must not be reset by a clone3-only flag in the high word. */
    struct sigaction action={.sa_handler=interrupted},old,observed;
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGSYS,&action,&old));
    long child=syscall(SYS_clone,CLONE_CLEAR_SIGHAND|CLONE_INTO_CGROUP|SIGCHLD,0,0,0,0);
    if (!child) {
        assert(!sigaction(SIGSYS,NULL,&observed) && observed.sa_handler==interrupted);
        _exit(0);
    }
    assert(child>0); reaped(child);
    assert(!sigaction(SIGSYS,&old,NULL));
}
static void clear_sighand_case(int native) {
    struct sigaction caught={.sa_handler=interrupted,.sa_flags=SA_RESTART},
        ignored={.sa_handler=SIG_IGN,.sa_flags=SA_RESTART},old[2],actual;
    sigemptyset(&caught.sa_mask); sigemptyset(&ignored.sa_mask);
    sigaddset(&caught.sa_mask,SIGUSR2); sigaddset(&ignored.sa_mask,SIGUSR2);
    assert(!sigaction(SIGUSR1,&caught,&old[0]) && !sigaction(SIGTERM,&ignored,&old[1]));
    struct clone_args args={.flags=CLONE_CLEAR_SIGHAND,.exit_signal=SIGCHLD};
    long child=syscall(SYS_clone3,&args,sizeof(args));
    if (native && child<0 && errno==EINVAL)
        puts("Native clone3: CLEAR_SIGHAND unavailable");
    else assert(child>=0);
    if (!child) {
        assert(!sigaction(SIGUSR1,NULL,&actual) && actual.sa_handler==SIG_DFL);
        assert(!actual.sa_flags && !sigismember(&actual.sa_mask,SIGUSR2));
        assert(!sigaction(SIGTERM,NULL,&actual) && actual.sa_handler==SIG_IGN);
        assert(!actual.sa_flags && !sigismember(&actual.sa_mask,SIGUSR2));
        mask_unchanged(); _exit(0);
    }
    if (child>0) {
        reaped((pid_t)child);
        void *stack=mmap(NULL,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        assert(stack!=MAP_FAILED);
        int pidfd=-1,status;
        args.flags|=CLONE_VM|CLONE_VFORK|CLONE_PIDFD;
        args.pidfd=(uintptr_t)&pidfd; args.stack=(uintptr_t)stack; args.stack_size=65536;
        child=clone_stack(&args,sizeof(args),check_clear_delivery);
        assert(child>0 && pidfd>=0 && waitpid((pid_t)child,&status,0)==child);
        assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGUSR1);
        assert(!close(pidfd) && !munmap(stack,65536));
        mask_unchanged();
    }
    assert(!sigaction(SIGUSR1,NULL,&actual) && actual.sa_handler==interrupted);
    args=(struct clone_args){.flags=CLONE_CLEAR_SIGHAND|CLONE_SIGHAND|CLONE_VM,.exit_signal=SIGCHLD};
    assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==EINVAL);
    assert(!sigaction(SIGTERM,NULL,&actual) && actual.sa_handler==SIG_IGN);
    assert(!sigaction(SIGUSR1,&old[0],NULL) && !sigaction(SIGTERM,&old[1],NULL));
}
static void signal_cases(void) {
    struct sigaction action={.sa_handler=interrupted},previous;
    sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR1,&action,&previous));
    int channel[2]; assert(!pipe(channel));
    pid_t parent=getpid(),sender=fork(); assert(sender>=0);
    if (!sender) {
        close(channel[1]); char byte;
        while (read(channel[0],&byte,1)==1) assert(!kill(parent,SIGUSR1));
        close(channel[0]); _exit(0);
    }
    close(channel[0]);
    for (unsigned i=0;i<64;++i) {
        assert(write(channel[1],"x",1)==1);
        /* Reuse the warmed clone3 site while signals cross stack/TLS preflight.
         * Its prepared replay must not enter the resident adapter again. */
        if (!(i%8)) stack_cases();
        struct clone_args args={.exit_signal=SIGCHLD};
        long child=syscall(SYS_clone3,&args,sizeof(args));
        if (!child) { mask_unchanged(); _exit(0); }
        if (child<0) perror("clone3 with pending signal");
        assert(child>0); reaped((pid_t)child);
        if (i%8==7) printf("clone3 signal progress: %u/64\n",i+1);
    }
    close(channel[1]); reaped(sender);
    assert(signal_count && !sigaction(SIGUSR1,&previous,NULL));
}
static void restrict_clone3(unsigned action) {
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),
        BPF_STMT(BPF_RET|BPF_K,action),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
}
static void denied_case(void) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        restrict_clone3(SECCOMP_RET_ERRNO|EPERM);
        struct clone_args args={.exit_signal=SIGCHLD};
        assert(syscall(SYS_clone3,&args,sizeof(args))==-1 && errno==EPERM);
        mask_unchanged();
        _exit(0);
    }
    reaped(child);
}
static void check_pidfd_exit(int fd,pid_t child) {
    assert(fd>=0 && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    struct pollfd p={fd,POLLIN,0};
    /* EVENT_WAIT: wait for this child to exit without consuming its status. */
    assert(poll(&p,1,5000)==1 && (p.revents&POLLIN));
    siginfo_t info={0};
    assert(!waitid(P_PIDFD,fd,&info,WEXITED|WNOWAIT));
    assert(info.si_pid==child && info.si_code==CLD_EXITED && info.si_status==0);
}
static void fork_case(unsigned long flags,int protected) {
    int parent=-1,child_tid=-1,pidfd=-1;
    struct clone_args args={.flags=flags,.exit_signal=SIGCHLD,
        .parent_tid=(uintptr_t)&parent,.child_tid=(uintptr_t)&child_tid,.pidfd=(uintptr_t)&pidfd};
    struct clone_args before=args;
    if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
    long child=syscall(SYS_clone3,&args,sizeof(args));
    if (child<0) fprintf(stderr,"clone3 fork flags=%#lx: %s\n",flags,strerror(errno));
    assert(child>=0 && !memcmp(&args,&before,sizeof(args)));
    mask_unchanged();
    if (!child) {
        pid_t self=(pid_t)syscall(SYS_getpid);
        if (flags&CLONE_NEWPID) assert(self==1);
        if (flags&CLONE_CHILD_SETTID) assert(child_tid==self);
        _exit(0);
    }
    if (flags&CLONE_PARENT_SETTID) {
        if (parent!=child) fprintf(stderr,"parent_tid at %p: wanted %ld, got %d (pidfd=%d)\n",(void *)&parent,child,parent,pidfd);
        assert(parent==child);
    }
    if (flags&CLONE_PIDFD) {
        check_pidfd_exit(pidfd,child);
        assert(!close(pidfd));
    }
    reaped((pid_t)child);
    if (protected) assert(!prctl(PR_SET_DUMPABLE,1));
}
static void unexpected_child_entry(void) { _exit(94); }
static void service_birth_case(int target) {
    pid_t parent=md_test_fork_seized(PTRACE_O_TRACEVFORK,MD_TEST_TRACE_RUNNING);
    int status;
    if (!parent) {
        struct sigaction action={.sa_handler=interrupted};
        sigemptyset(&action.sa_mask);
        assert(!sigaction(SIGUSR1,&action,NULL));
        void *stack=mmap(NULL,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        assert(stack!=MAP_FAILED);
        int pidfd=-1;
        struct clone_args args={.flags=CLONE_VM|CLONE_VFORK|CLONE_PIDFD|CLONE_CLEAR_SIGHAND|CLONE_INTO_CGROUP,
            .stack=(uintptr_t)stack,.stack_size=65536,.pidfd=(uintptr_t)&pidfd,.cgroup=(unsigned)target,.exit_signal=SIGCHLD};
        long child=clone_stack(&args,sizeof(args),unexpected_child_entry);
        assert(child>0 && pidfd>=0 && waitpid(child,&status,0)==child);
        assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGUSR1);
        assert(!close(pidfd) && !munmap(stack,65536));
        assert(!sigaction(SIGUSR1,NULL,&action) && action.sa_handler==interrupted);
        _exit(0);
    }
    /* EVENT_WAIT: both tasks are held at birth; queue the fatal signal before
     * the newborn's first application instruction, not after a child handshake. */
    assert(waitpid(parent,&status,__WALL)==parent && (unsigned)status>>16==PTRACE_EVENT_VFORK);
    unsigned long child=0;
    assert(!ptrace(PTRACE_GETEVENTMSG,parent,0,&child) && child);
    assert(waitpid(child,&status,__WALL)==(pid_t)child && WIFSTOPPED(status));
    assert(!kill((pid_t)child,SIGUSR1));
    assert(!ptrace(PTRACE_DETACH,child,0,0) && !ptrace(PTRACE_DETACH,parent,0,0));
    reaped(parent);
}
static void cgroup_cases(void);
static void selected_pid_cases(void) {
    pid_t selected[3]={1,0,0};
    struct clone_args init={.flags=CLONE_NEWPID,.exit_signal=SIGCHLD,
        .set_tid=(uintptr_t)selected,.set_tid_size=1};
    long child=syscall(SYS_clone3,&init,sizeof(init));
    assert(child>=0);
    if (child) { reaped((pid_t)child); return; }
    assert(syscall(SYS_getpid)==1);
    FILE *limit=fopen("/proc/sys/kernel/pid_max","re"); assert(limit);
    int maximum=0; assert(fscanf(limit,"%d",&maximum)==1 && maximum>42); fclose(limit);
    int pidfd=-1,tid=-1;
    struct clone_args a={.flags=CLONE_PIDFD|CLONE_PARENT_SETTID,.exit_signal=SIGCHLD,
        .pidfd=(uintptr_t)&pidfd,.parent_tid=(uintptr_t)&tid,
        .set_tid=(uintptr_t)selected,.set_tid_size=1};
    selected[0]=0;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EINVAL);
    selected[0]=maximum;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EINVAL);
    selected[0]=42; a.set_tid_size=3;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EINVAL);
    a.set_tid_size=1; a.flags|=CLONE_SIGHAND;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EINVAL);
    a.flags&=~CLONE_SIGHAND;
    child=syscall(SYS_clone3,&a,sizeof(a));
    if (!child) { assert(syscall(SYS_getpid)==42); _exit(0); }
    assert(child==42 && tid==42);
    check_pidfd_exit(pidfd,child);
    int retained=pidfd;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EEXIST);
    reaped(42);
    /* Reuse the number, not the identity. Keep both pidfds open while
     * the replacement is still alive and cannot have been reaped. */
    int gate[2]; assert(!pipe2(gate,O_CLOEXEC));
    tid=pidfd=-1;
    child=syscall(SYS_clone3,&a,sizeof(a));
    if (!child) {
        assert(syscall(SYS_getpid)==42 && !close(gate[1]));
        /* EVENT_WAIT: the parent releases the writer after checking both identities. */
        char byte; assert(read(gate[0],&byte,1)==0 && !close(gate[0]));
        _exit(0);
    }
    assert(child==42 && tid==42 && pidfd>=0 && pidfd!=retained);
    assert(!close(gate[0]));
    assert(syscall(SYS_pidfd_send_signal,retained,0,NULL,0)==-1 && errno==ESRCH);
    assert(!syscall(SYS_pidfd_send_signal,pidfd,0,NULL,0));
    siginfo_t info={0};
    assert(waitid(P_PIDFD,retained,&info,WEXITED|WNOHANG)==-1 && errno==ECHILD);
    assert(!close(gate[1]));
    check_pidfd_exit(pidfd,child);
    reaped(42); assert(!close(pidfd) && !close(retained));
    selected[0]=1; selected[1]=77; a.set_tid_size=2; a.flags=CLONE_NEWPID;
    child=syscall(SYS_clone3,&a,sizeof(a));
    if (!child) { assert(syscall(SYS_getpid)==1 && syscall(SYS_getppid)==0); _exit(0); }
    assert(child==77); reaped(77);
    cgroup_cases();
    _exit(0);
}
static void cgroup_descriptor_errors(void) {
    int wrong[2]; assert(!pipe(wrong));
    struct clone_args a={.flags=CLONE_INTO_CGROUP,.cgroup=(unsigned)wrong[0],.exit_signal=SIGCHLD};
    long result=syscall(SYS_clone3,&a,sizeof(a));
    int error=errno;
    if (result!=-1 || error!=EINVAL) fprintf(stderr,"clone3 with pipe: result=%ld errno=%d\n",result,error);
    assert(result==-1 && error==EINVAL);
    assert(!close(wrong[0]) && !close(wrong[1]));
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EBADF);
}
static void cgroup_cases(void) {
    char path[]="/tmp/md-clone3-XXXXXX";
    assert(mkdtemp(path));
    assert(!mount("none",path,"cgroup2",0,NULL));
    int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(root>=0);
    assert(!mkdirat(root,"child",0755));
    int target=openat(root,"child",O_PATH|O_CLOEXEC); assert(target>=0);
    service_birth_case(target);
    cgroup_descriptor_errors();
    struct clone_args a={.flags=CLONE_INTO_CGROUP,.cgroup=(unsigned)target,.exit_signal=SIGCHLD};
    int pidfd;
    a.flags|=CLONE_PIDFD; a.pidfd=(uintptr_t)&pidfd;
    for (int protected=0;protected<2;++protected) {
        int channel[2]; assert(!pipe(channel));
        pidfd=-1;
        if (protected) a.flags|=CLONE_NEWCGROUP;
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        long child=syscall(SYS_clone3,&a,sizeof(a));
        if (!child) {
            if (protected) {
                int fd=open("/proc/self/cgroup",O_RDONLY); assert(fd>=0);
                char membership[256]={0}; assert(read(fd,membership,sizeof(membership)-1)>0);
                assert(strstr(membership,"0::/\n")); close(fd);
            }
            close(channel[1]); char byte;
            assert(read(channel[0],&byte,1)==1); close(channel[0]); _exit(0);
        }
        assert(child>0); close(channel[0]);
        assert(!syscall(SYS_pidfd_send_signal,pidfd,0,NULL,0));
        int ns=ioctl(pidfd,0xff04 /* PIDFD_GET_NET_NAMESPACE */,0); assert(ns>=0);
        struct stat own,peer;
        assert(!stat("/proc/self/ns/net",&own) && !fstat(ns,&peer)
            && own.st_dev==peer.st_dev && own.st_ino==peer.st_ino);
        close(ns);
        pid_t filtered=fork(); assert(filtered>=0);
        if (!filtered) {
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_openat,3,0),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,2,0),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,1,0),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES)};
            struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
            long signal_result=syscall(SYS_pidfd_send_signal,pidfd,0,NULL,0);
            if (signal_result) fprintf(stderr,"filtered pidfd signal: pid=%ld protected=%d errno=%d\n",
                syscall(SYS_getpid),protected,errno);
            assert(!signal_result);
            _exit(0);
        }
        reaped(filtered);
        pid_t denied=fork(); assert(denied>=0);
        if (!denied) {
            assert(!setgid(1000) && !setuid(1000));
            assert(syscall(SYS_pidfd_send_signal,pidfd,0,NULL,0)==-1 && errno==EPERM);
            _exit(0);
        }
        reaped(denied);
        int fd=openat(target,"cgroup.procs",O_RDONLY); assert(fd>=0);
        char text[128]={0}; assert(read(fd,text,sizeof(text)-1)>0); close(fd);
        assert(strtol(text,NULL,10)==child);
        assert(unlinkat(root,"child",AT_REMOVEDIR)==-1 && errno==EBUSY);
        assert(write(channel[1],"x",1)==1); close(channel[1]); reaped(child);
        assert(!close(pidfd));
        if (protected) assert(!prctl(PR_SET_DUMPABLE,1));
    }
    a.flags|=CLONE_SIGHAND;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==EINVAL);
    assert(!unlinkat(root,"child",AT_REMOVEDIR));
    a.flags&=~CLONE_SIGHAND;
    assert(syscall(SYS_clone3,&a,sizeof(a))==-1 && errno==ENODEV);
    close(target); close(root);
    assert(!umount(path) && !rmdir(path));
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    if (argc>2 && !strcmp(argv[1],"--host-without-clone3")) {
        restrict_clone3(SECCOMP_RET_TRAP);
        execv(argv[2],argv+2);
        perror("start supervisor"); return 1;
    }
    if (argc==2 && !strcmp(argv[1],"--birth-exit")) { group_exit_during_birth(); return 0; }
    if (argc==2 && !strcmp(argv[1],"--cgroup-descriptor")) {
        cgroup_descriptor_errors();
        puts("PASS clone3 cgroup descriptor validation");
        return 0;
    }
    sigset_t block,previous;
    sigemptyset(&block); sigaddset(&block,SIGUSR2);
    assert(!sigprocmask(SIG_BLOCK,&block,&previous));
    assert(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&expected_mask,sizeof(expected_mask)));
    int probe=argc==2 && !strcmp(argv[1],"--probe-clone3");
    int native=argc==2 && !strcmp(argv[1],"--native");
    struct clone_args args={.exit_signal=SIGCHLD};
    long child=syscall(SYS_clone3,&args,sizeof(args));
    if (!child) _exit(0);
    if (child<0) {
        int error=errno;
        printf("clone3: errno=%d (%s)\n",error,strerror(error));
        return probe && error==ENOSYS ? 77 : 1;
    }
    reaped((pid_t)child);
    if (probe) { puts("PASS clone3 fork/wait"); return 0; }
    group_exit_during_birth();
    assert(syscall(SYS_clone3,&args,0)==-1 && errno==EINVAL);
    assert(syscall(SYS_clone3,(void *)1,sizeof(args))==-1 && errno==EFAULT);
    struct clone_args invalid={.flags=CLONE_SIGHAND,.exit_signal=SIGCHLD};
    assert(syscall(SYS_clone3,&invalid,sizeof(invalid))==-1 && errno==EINVAL);
    mask_unchanged();
    struct { struct clone_args args; unsigned long extra; } extended={.args=args,.extra=1};
    assert(syscall(SYS_clone3,&extended,sizeof(extended))==-1 && errno==E2BIG);
    extended.extra=0;
    child=syscall(SYS_clone3,&extended,sizeof(extended));
    if (!child) _exit(0);
    assert(child>0); reaped((pid_t)child);
    argument_cases(native);
    puts("PASS clone3 argument ABI");
    legacy_flags_case();
    puts("PASS legacy clone flag width");
    stack_cases();
    puts("PASS clone3 child stack");
    clear_sighand_case(native);
    puts("PASS clone3 signal disposition contract");
    signal_cases();
    puts("PASS clone3 signal delivery");
    denied_case();
    puts("PASS clone3 denied admission");
    if (!native) {
        selected_pid_cases();
        puts("PASS clone3 selected PID lifecycle");
        cgroup_cases();
        puts("PASS clone3 cgroup placement and child birth");
    }
    for (int protected=0;protected<2;++protected) {
        fork_case(0,protected);
        fork_case(CLONE_PARENT_SETTID|CLONE_CHILD_SETTID,protected);
        fork_case(CLONE_PIDFD|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID,protected);
        if (!native) fork_case(CLONE_NEWPID|CLONE_NEWNS|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNET
            |CLONE_PIDFD|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID,protected);
    }
    puts("PASS clone3 fork, TIDs, pidfd, protected callers and namespace lifecycle");
    assert(!sigprocmask(SIG_SETMASK,&previous,NULL));
    return 0;
}
