#define _GNU_SOURCE
#include "test_fd_set.h"
#include <assert.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <ucontext.h>

#ifndef MD_LIBC_NAME
#define MD_LIBC_NAME "musl"
#endif

static uint64_t now(void) {
    struct timespec t; assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;
}
static void reap(pid_t pid) {
    int status; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
}
static void *metadata_thread(void *unused) {
    (void)unused;
    for (unsigned i=0;i<1000;++i) { struct stat st; assert(!stat("marker",&st) && st.st_size==7); }
    return NULL;
}
static void *threaded_start(void *unused) { return unused; }
static void *churn_thread(void *unused) {
    for (unsigned i=0;i<32;++i) {
        int fd=open("marker",O_RDONLY);
        if (fd<0) fprintf(stderr,"churn open failed: errno=%d (%s)\n",errno,strerror(errno));
        assert(fd>=0);
        int closed=close(fd);
        if (closed) fprintf(stderr,"churn close failed: fd=%d errno=%d (%s)\n",fd,errno,strerror(errno));
        assert(!closed);
        struct stat st; assert(!stat("marker",&st) && st.st_size==7);
    }
    return unused;
}
static pthread_t storm_target;
static uintptr_t storm_stack_base;
static size_t storm_stack_size;
static int storm_done;
static unsigned storm_realtime_sent;
static volatile sig_atomic_t storm_signals[3];
static void storm_handler(int number,siginfo_t *info,void *context) {
    ucontext_t *uc=context;
    uintptr_t sp=uc->uc_mcontext.sp;
    if (sp<=storm_stack_base || sp-storm_stack_base>storm_stack_size) _exit(88);
    if (info->si_code!=SI_TKILL || (number!=SIGUSR1 && number!=SIGTRAP && number!=SIGRTMAX)) _exit(89);
    ++storm_signals[number==SIGRTMAX ? 2 : number==SIGTRAP];
}
static void *storm_sender(void *unused) {
    for (unsigned i=0;i<8192 && !__atomic_load_n(&storm_done,__ATOMIC_ACQUIRE);++i) {
        assert(!pthread_kill(storm_target,SIGUSR1));
        assert(!pthread_kill(storm_target,SIGTRAP));
        assert(!pthread_kill(storm_target,SIGRTMAX));
        ++storm_realtime_sent;
        sched_yield();
    }
    return unused;
}
static void signal_storm(int blocked_trap) {
    /* The interrupted context belongs to this thread, wherever the runtime
     * placed its private frames. Query libc before installing the handler. */
    pthread_attr_t attr;
    void *base;
    storm_target=pthread_self();
    assert(!pthread_getattr_np(storm_target,&attr));
    assert(!pthread_attr_getstack(&attr,&base,&storm_stack_size) && storm_stack_size);
    assert(!pthread_attr_destroy(&attr));
    storm_stack_base=(uintptr_t)base;
    struct sigaction action={.sa_sigaction=storm_handler,.sa_flags=SA_SIGINFO|SA_RESTART};
    sigemptyset(&action.sa_mask); sigaddset(&action.sa_mask,SIGUSR1); sigaddset(&action.sa_mask,SIGTRAP);
    sigaddset(&action.sa_mask,SIGRTMAX);
    assert(!sigaction(SIGUSR1,&action,NULL) && !sigaction(SIGTRAP,&action,NULL)
        && !sigaction(SIGRTMAX,&action,NULL));
    churn_thread(NULL);
    sigset_t trap,previous;
    sigemptyset(&trap); sigaddset(&trap,SIGTRAP);
    if (blocked_trap) assert(!pthread_sigmask(SIG_BLOCK,&trap,&previous));
    pthread_t sender; assert(!pthread_create(&sender,NULL,storm_sender,NULL));
    for (unsigned i=0;i<256;++i) churn_thread(NULL);
    __atomic_store_n(&storm_done,1,__ATOMIC_RELEASE);
    assert(!pthread_join(sender,NULL));
    if (blocked_trap) {
        sigset_t pending;
        assert(!storm_signals[1] && !sigpending(&pending) && sigismember(&pending,SIGTRAP));
        assert(!pthread_sigmask(SIG_SETMASK,&previous,NULL));
    }
    assert(storm_signals[0] && storm_signals[1] && storm_realtime_sent
        && (unsigned)storm_signals[2]==storm_realtime_sent);
    printf("PASS " MD_LIBC_NAME " signal storm: USR1=%d TRAP=%d RT=%d blocked=%d, original stack and siginfo\n",
        (int)storm_signals[0],(int)storm_signals[1],(int)storm_signals[2],blocked_trap);
}
static int channel[2];
static unsigned cancellations_cleaned;
static void cancelled_cleanup(void *unused) {
    (void)unused;
    __atomic_fetch_add(&cancellations_cleaned,1,__ATOMIC_RELAXED);
}
static pthread_barrier_t barrier;
static _Thread_local sigjmp_buf escape;
static _Thread_local volatile sig_atomic_t escape_armed;
static int escape_ready;
static void escape_handler(int signal) {
    (void)signal;
    if (escape_armed) {
        /* Restoring the signal mask can deliver a pending signal before
         * siglongjmp has restored the stack. Consume this jump only once. */
        escape_armed=0;
        siglongjmp(escape,1);
    }
}
static void *escaping_thread(void *unused) {
    (void)unused;
    if (!sigsetjmp(escape,1)) {
        escape_armed=1;
        __atomic_store_n(&escape_ready,1,__ATOMIC_RELEASE);
        for (;;) { struct stat st; assert(!stat("marker",&st)); }
    }
    assert(!escape_armed);
    int state;
    assert(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&state));
    assert(state==PTHREAD_CANCEL_ENABLE);
    assert(!pthread_setcancelstate(state,NULL));
    return NULL;
}
static void signal_abandonment(void) {
    struct sigaction action={.sa_handler=escape_handler},old;
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGUSR1,&action,&old));
    for (unsigned i=0;i<16;++i) {
        __atomic_store_n(&escape_ready,0,__ATOMIC_RELEASE);
        pthread_t thread; assert(!pthread_create(&thread,NULL,escaping_thread,NULL));
        while (!__atomic_load_n(&escape_ready,__ATOMIC_ACQUIRE)) sched_yield();
        /* Once armed, the worker can leave its stat loop only via this signal. */
        assert(!pthread_kill(thread,SIGUSR1));
        assert(!pthread_join(thread,NULL));
    }
    assert(!sigaction(SIGUSR1,&old,NULL));
}
static void *blocking_thread(void *unused) {
    (void)unused;
    int b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
    char c; read(channel[0],&c,1);
    return NULL;
}
static void *opening_thread(void *unused) {
    (void)unused;
    pthread_cleanup_push(cancelled_cleanup,NULL);
    int b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
    int fd=open("cancel-fifo",O_RDONLY|O_CLOEXEC);
    fprintf(stderr,"Unexpected cancelled FIFO completion: fd=%d errno=%d\n",fd,errno);
    if (fd>=0) close(fd);
    pthread_cleanup_pop(0);
    return NULL;
}
static void *cancelled_regular_open(void *disabled) {
    if (disabled) assert(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL));
    pthread_cleanup_push(cancelled_cleanup,NULL);
    assert(!pthread_cancel(pthread_self()));
    int fd=open("marker",disabled ? O_RDONLY : O_WRONLY|O_TRUNC);
    assert(disabled && fd>=0 && !close(fd));
    pthread_cleanup_pop(0);
    return disabled;
}
static struct md_test_fd_set observe_fds(void) {
    DIR *dir=opendir("/proc/thread-self/fd"); assert(dir);
    struct md_test_fd_set state=md_test_fd_snapshot(dir,1);
    assert(!closedir(dir));
    return state;
}
struct fd_channel_observation { struct md_test_fd_set table; int fd; uint64_t cookie; };
static void check_retirement(struct fd_channel_observation *initial,int first) {
    struct md_test_fd_set now=observe_fds();
    /* Every original slot must survive. The first open or typed result
     * may add one persistent channel at any position in the table. */
    int added;
    if (md_test_fd_additions(initial->table,now,&added,1)) {
        assert(first && initial->fd<0);
        initial->fd=added;
        int type=0; socklen_t len=sizeof(type);
        assert(fcntl(initial->fd,F_GETFD)==FD_CLOEXEC);
        assert(!getsockopt(initial->fd,SOL_SOCKET,SO_TYPE,&type,&len) && type==SOCK_SEQPACKET);
        len=sizeof(initial->cookie);
        assert(!getsockopt(initial->fd,SOL_SOCKET,SO_COOKIE,&initial->cookie,&len)
            && len==sizeof(initial->cookie) && initial->cookie);
    }
    free(initial->table.numbers);
    initial->table=now;
    if (initial->fd>=0) {
        uint64_t cookie=0; socklen_t len=sizeof(cookie);
        assert(!getsockopt(initial->fd,SOL_SOCKET,SO_COOKIE,&cookie,&len) && cookie==initial->cookie);
    }
}
static sem_t fifo_progress;
static _Thread_local volatile sig_atomic_t fifo_restart;
static const char fifo_path[]="signal-fifo";
static void fifo_signal(int signal,siginfo_t *info,void *context) {
    (void)signal; (void)info;
    const ucontext_t *uc=context;
    if (fifo_restart && uc->uc_mcontext.regs[8]==SYS_openat
            && uc->uc_mcontext.regs[1]==(uintptr_t)fifo_path) {
        int saved=errno;
        fifo_restart=0;
        if (sem_post(&fifo_progress)) _exit(92);
        errno=saved;
    }
}
static void *fifo_signalled_open(void *context) {
    int restart=(int)(uintptr_t)context;
    fifo_restart=restart;
    int b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
    int fd=open(fifo_path,O_RDONLY|O_CLOEXEC);
    if (restart) {
        assert(fd>=0);
        b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
        char byte; ssize_t n;
        do { n=read(fd,&byte,1); } while (n<0 && errno==EINTR);
        assert(n==1 && byte=='x' && !close(fd));
    } else {
        if (fd!=-1 || errno!=EINTR) fprintf(stderr,"Unexpected signalled FIFO completion: fd=%d errno=%d\n",fd,errno);
        assert(fd==-1 && errno==EINTR);
        assert(!sem_post(&fifo_progress));
    }
    return NULL;
}
static void fifo_signals(void) {
    struct fd_channel_observation before={.table=observe_fds(),.fd=-1};
    assert(!mkfifo(fifo_path,0600));
    for (unsigned round=0;round<8;++round) for (int restart=0;restart<2;++restart) {
        struct sigaction action={.sa_sigaction=fifo_signal,.sa_flags=SA_SIGINFO|(restart ? SA_RESTART : 0)},old;
        sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR1,&action,&old));
        assert(!sem_init(&fifo_progress,0,0));
        assert(!pthread_barrier_init(&barrier,NULL,2));
        pthread_t thread; assert(!pthread_create(&thread,NULL,fifo_signalled_open,(void *)(uintptr_t)restart));
        int b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
        int writer=-1;
        /* EVENT_WAIT: wait for EINTR or an interrupted FIFO open. A signal can arrive
         * before open; retry without starving the reader with pending signals. */
        for (;;) {
            int rc=pthread_kill(thread,SIGUSR1);
            assert(!rc || rc==ESRCH);
            struct timespec next;
            assert(!clock_gettime(CLOCK_REALTIME,&next));
            next.tv_nsec+=10000000;
            if (next.tv_nsec>=1000000000) { next.tv_nsec-=1000000000; ++next.tv_sec; }
            do rc=sem_timedwait(&fifo_progress,&next); while (rc && errno==EINTR);
            if (!rc) break;
            assert(errno==ETIMEDOUT);
        }
        if (restart) {
            writer=open(fifo_path,O_WRONLY|O_CLOEXEC);
            assert(writer>=0);
            /* Keep the writer alive across the reader's restarted open. */
            b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
            assert(write(writer,"x",1)==1);
        }
        assert(!pthread_join(thread,NULL));
        if (writer>=0) assert(!close(writer));
        assert(!sem_destroy(&fifo_progress));
        assert(!pthread_barrier_destroy(&barrier)); assert(!sigaction(SIGUSR1,&old,NULL));
    }
    assert(!unlink(fifo_path));
    check_retirement(&before,0);
    free(before.table.numbers);
    puts("PASS " MD_LIBC_NAME " FIFO signals: EINTR, SA_RESTART, completed endpoint and exact FD retirement");
}
static void descriptor_contracts(void) {
    int warm=open("marker",O_RDONLY|O_CLOEXEC); assert(warm>=0 && !close(warm));
    struct fd_channel_observation initial={.table=observe_fds(),.fd=-1};
    for (unsigned i=0;i<64;++i) {
        int fd=open("created",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
        assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
        assert(write(fd,"fd",2)==2);
        assert(open("created",O_CREAT|O_EXCL|O_RDWR,0600)==-1 && errno==EEXIST);
        struct stat st; assert(!fstat(fd,&st) && st.st_size==2);
        assert(!close(fd));
        fd=open("created",O_CREAT|O_RDWR|O_APPEND,0600); assert(fd>=0);
        assert(write(fd,"!",1)==1 && !fstat(fd,&st) && st.st_size==3 && !close(fd));
        fd=open("created",O_WRONLY|O_TRUNC); assert(fd>=0);
        assert(!fstat(fd,&st) && !st.st_size && !close(fd));
        assert(!unlink("created"));
        fd=open("marker",O_PATH|O_CLOEXEC); assert(fd>=0);
        int path_flags=fcntl(fd,F_GETFL); assert(path_flags>=0 && (path_flags&O_PATH));
        assert(!fstat(fd,&st) && st.st_size==7); assert(!close(fd));
        if (!i) check_retirement(&initial,1);
    }
    check_retirement(&initial,0);
    /* Ordinary opens can finish with native plans, and the host may trap
     * fsopen. An invalid dirfd exercises the original openat carrier without
     * depending on the backing filesystem's support for unnamed inodes. */
    for (unsigned i=0;i<8;++i) {
        assert(openat(-1,".",O_TMPFILE|O_RDWR|O_CLOEXEC,0600)==-1 && errno==EBADF);
    }
    check_retirement(&initial,0);
    for (unsigned i=0;i<128;++i) {
        int fd=syscall(SYS_fsopen,"tmpfs",1);
        assert(fd>=0 && fcntl(fd,F_GETFD)==FD_CLOEXEC && !close(fd));
        assert(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
        if (!i) check_retirement(&initial,1);
    }
    check_retirement(&initial,0);
    free(initial.table.numbers);
    puts("PASS " MD_LIBC_NAME " FD: exclusive creation, CLOEXEC, O_PATH and exact descriptor retirement");
}
static void relative_contracts(void) {
    assert(!mkdir("left",0700) && !mkdir("right",0700));
    int left=open("left",O_DIRECTORY|O_RDONLY),right=open("right",O_PATH|O_DIRECTORY);
    assert(left>=0 && right>=0);
    int fd=openat(left,"leaf",O_CREAT|O_EXCL|O_RDWR,0600); assert(fd>=0);
    assert(write(fd,"l",1)==1 && !close(fd));
    fd=openat(right,"leaf",O_CREAT|O_EXCL|O_RDWR,0600); assert(fd>=0);
    assert(write(fd,"rr",2)==2 && !close(fd));
    int base=dup(left); assert(base>=0);
    for (unsigned i=0;i<128;++i) {
        int source=i&1 ? right : left;
        assert(dup2(source,base)==base);
        struct stat st;
        assert(!fstatat(base,"leaf",&st,0) && st.st_size==(i&1 ? 2 : 1));
        assert(!fchdir(source));
        assert(!stat("leaf",&st) && st.st_size==(i&1 ? 2 : 1));
    }
    assert(!chdir(".."));
    assert(!rename("left","moved"));
    struct stat st; assert(!fstatat(left,"leaf",&st,0) && st.st_size==1);
    assert(!unlinkat(left,"leaf",0) && !unlinkat(right,"leaf",0));
    assert(!close(left) && !close(right) && !close(base));
    assert(!rmdir("moved") && !rmdir("right"));
    puts("PASS " MD_LIBC_NAME " paths: live dirfd replacement, cwd changes and renamed anchors");
}
static void pending_cancel_contracts(void) {
    struct fd_channel_observation descriptors={.table=observe_fds(),.fd=-1};
    unsigned cleaned=cancellations_cleaned;
    for (unsigned i=0;i<16;++i) for (unsigned disabled=0;disabled<2;++disabled) {
        void *context=disabled ? &descriptors : NULL, *result=NULL;
        pthread_t thread;
        assert(!pthread_create(&thread,NULL,cancelled_regular_open,context));
        assert(!pthread_join(thread,&result));
        assert(result==(disabled ? context : PTHREAD_CANCELED));
        struct stat intact; assert(!stat("marker",&intact) && intact.st_size==7);
        check_retirement(&descriptors,0);
    }
    free(descriptors.table.numbers);
    assert(cancellations_cleaned==cleaned+16);
    puts("PASS " MD_LIBC_NAME " cancellation: pending regular open cannot truncate; disabled cancellation preserves success");
}
static void contracts(const char *executable) {
    descriptor_contracts(); relative_contracts();
    int cloexec=open("marker",O_RDONLY|O_CLOEXEC), inherited=open("marker",O_RDONLY);
    assert(cloexec>=0 && inherited>=0);
    pid_t exec_child=fork(); assert(exec_child>=0);
    if (!exec_child) {
        char a[24],b[24]; snprintf(a,sizeof(a),"%d",cloexec); snprintf(b,sizeof(b),"%d",inherited);
        execl(executable,executable,".","exec-cloexec",a,b,NULL); _exit(90);
    }
    reap(exec_child); assert(!close(cloexec) && !close(inherited));
    puts("PASS " MD_LIBC_NAME " CLOEXEC: atomic open flags close only the selected FD across exec");
    pthread_t threads[4];
    for (unsigned i=0;i<4;++i) assert(!pthread_create(&threads[i],NULL,metadata_thread,NULL));
    for (unsigned i=0;i<4;++i) assert(!pthread_join(threads[i],NULL));
    for (unsigned i=0;i<12;++i) {
        assert(!pipe(channel)); assert(!pthread_barrier_init(&barrier,NULL,2));
        assert(!pthread_create(&threads[0],NULL,blocking_thread,NULL));
        int b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
        assert(!pthread_cancel(threads[0])); void *result=NULL;
        assert(!pthread_join(threads[0],&result) && result==PTHREAD_CANCELED);
        assert(!pthread_barrier_destroy(&barrier)); close(channel[0]); close(channel[1]);
    }
    pending_cancel_contracts();
    struct fd_channel_observation descriptors={.table=observe_fds(),.fd=-1};
    unsigned cleaned=cancellations_cleaned;
    assert(!mkfifo("cancel-fifo",0600));
    for (unsigned i=0;i<16;++i) {
        assert(!pthread_barrier_init(&barrier,NULL,2));
        assert(!pthread_create(&threads[0],NULL,opening_thread,NULL));
        int b=pthread_barrier_wait(&barrier); assert(!b || b==PTHREAD_BARRIER_SERIAL_THREAD);
        /* Mix cancellation before admission with a queued FIFO completion. */
        for (unsigned n=0;n<i*64;++n) sched_yield();
        assert(!pthread_cancel(threads[0])); void *result=NULL;
        assert(!pthread_join(threads[0],&result) && result==PTHREAD_CANCELED);
        assert(!pthread_barrier_destroy(&barrier));
    }
    assert(!unlink("cancel-fifo"));
    check_retirement(&descriptors,0);
    free(descriptors.table.numbers);
    assert(cancellations_cleaned==cleaned+16);
    puts("PASS " MD_LIBC_NAME " cancellation: FIFO open retires pending descriptors without leaks");
    fifo_signals();
    signal_abandonment();
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        metadata_thread(NULL);
        execl(executable,executable,".","exec",NULL); _exit(90);
    }
    reap(child);
    child=fork(); assert(child>=0);
    if (!child) {
        struct sock_filter instructions[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_newfstatat,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog program={sizeof(instructions)/sizeof(*instructions),instructions};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
        struct stat st; assert(stat("marker",&st)==-1 && errno==EACCES);
        int fd=open("marker",O_RDONLY); assert(fd>=0 && !fstat(fd,&st) && st.st_size==7); close(fd);
        fifo_signals();
        _exit(0);
    }
    reap(child);
    puts("PASS " MD_LIBC_NAME ": real libc metadata, threads, cancellation, signal longjmp, fork/exec and seccomp");
}
static void filtered_check(int truncated) {
    struct stat st,initial;
    int fd=open("marker",truncated ? O_RDWR : O_RDONLY); assert(fd>=0 && fd!=191);
    if (truncated) {
        /* At EOF pread need not touch the invalid destination. */
        assert(!fstat(fd,&st) && !st.st_size && write(fd,"payload",7)==7);
    }
    assert(dup2(fd,191)==191);
    memset(&initial,0xa5,sizeof(initial)); st=initial;
    assert(syscall(SYS_fstat,191,&st)==-1 && errno==EACCES);
    assert(!memcmp(&initial,&st,sizeof(st)));
    char value='x';
    assert(read(191,&value,1)==-1 && errno==EACCES && value=='x');
    assert(pread(191,&value,1,0)==-1 && errno==EACCES && value=='x');
    assert(syscall(SYS_pread64,fd,(void *)1,1,0)==-1 && errno==EFAULT);
    assert(!close(fd) && !close(191));
    assert(!stat("marker",&st) && st.st_size==7);
}
static void filtered_benchmark(void) {
    struct sock_filter instructions[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fstat,2,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_read,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_pread64,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,191,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(instructions)/sizeof(*instructions),instructions};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
    filtered_check(0);
}
int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--probe-startup")) return 0;
    alarm(90); assert(argc>=3); setbuf(stdout,NULL);
    if (!strcmp(argv[2],"prepare")) {
        assert(!chown("/",0,0) && !chmod("/",0755));
        assert(!mkdir(argv[1],0755));
        return 0;
    }
    char executable[4096]; assert(realpath(argv[0],executable));
    assert(!chdir(argv[1]));
    if (!strcmp(argv[2],"exec")) { metadata_thread(NULL); return 0; }
    if (!strcmp(argv[2],"exec-cloexec")) {
        assert(argc==5);
        assert(fcntl(atoi(argv[3]),F_GETFD)==-1 && errno==EBADF);
        assert(fcntl(atoi(argv[4]),F_GETFD)==0 && !close(atoi(argv[4])));
        return 0;
    }
    if (getenv("MD_LIBC_THREADED")) {
        pthread_t thread; assert(!pthread_create(&thread,NULL,threaded_start,NULL));
        assert(!pthread_join(thread,NULL));
    }
    int fd=open("marker",O_CREAT|O_TRUNC|O_RDWR,0600); assert(fd>=0);
    assert(write(fd,"payload",7)==7); close(fd);
    if (!strcmp(argv[2],"abi")) {
        pending_cancel_contracts();
        struct stat st; assert(!stat("marker",&st) && st.st_size==7);
        assert(stat("absent",&st)==-1 && errno==ENOENT);
        pthread_t thread; assert(!pthread_create(&thread,NULL,metadata_thread,NULL));
        assert(!pthread_join(thread,NULL));
        pid_t child=fork(); assert(child>=0);
        if (!child) { metadata_thread(NULL); _exit(0); }
        reap(child); assert(!unlink("marker"));
        puts("PASS " MD_LIBC_NAME " ABI: absent provider retains metadata, native IO, threads and fork");
        return 0;
    }
    if (!strcmp(argv[2],"check")) { contracts(executable); assert(!unlink("marker")); return 0; }
    if (!strcmp(argv[2],"signal-storm") || !strcmp(argv[2],"signal-blocked")) {
        signal_storm(!strcmp(argv[2],"signal-blocked")); assert(!unlink("marker")); return 0;
    }
    if (!strcmp(argv[2],"thread-churn")) {
        churn_thread(NULL);
        for (unsigned i=0;i<256;++i) {
            pthread_t thread; assert(!pthread_create(&thread,NULL,churn_thread,NULL));
            assert(!pthread_join(thread,NULL));
        }
        assert(!unlink("marker"));
        puts("PASS " MD_LIBC_NAME " thread churn: 256 retired owners, 8192 opens and metadata calls");
        return 0;
    }
    assert(argc==4 || (argc==5 && !strcmp(argv[4],"filtered")));
    unsigned count=(unsigned)strtoul(argv[3],NULL,10); assert(count);
    char absolute[4096]; assert(realpath("marker",absolute));
    int links=!strcmp(argv[2],"readlinks"),xattrs=!strcmp(argv[2],"xattrs");
    if (links) assert(!symlink("marker","link"));
    if (xattrs) assert(!setxattr("marker","user.benchmark","value",5,0));
    if (getenv("MD_BENCH_WARMUP")) {
        struct stat st;
        for (unsigned i=0;i<128;++i) {
            if (!strncmp(argv[2],"opens",5)) {
                int warm=open("marker",O_RDONLY); assert(warm>=0 && !close(warm));
            } else assert(!fstatat(AT_FDCWD,"marker",&st,0) && st.st_size==7);
        }
    }
    /* Install after warmup to exercise revocation of an already live entry,
     * not just absence of admission at process startup. */
    if (argc==5) filtered_benchmark();
    struct rusage before,after;
    assert(!getrusage(RUSAGE_SELF,&before));
    uint64_t begin=now();
    if (!strcmp(argv[2],"metadata") || !strcmp(argv[2],"metadata-absolute") || !strcmp(argv[2],"metadata-dirfd")) {
        struct stat st;
        const char *name=!strcmp(argv[2],"metadata-absolute") ? absolute : "marker";
        int base=!strcmp(argv[2],"metadata-dirfd") ? open(".",O_PATH|O_DIRECTORY) : AT_FDCWD;
        assert(base==AT_FDCWD || base>=0);
        for (unsigned i=0;i<count;++i) assert(!fstatat(base,name,&st,0) && st.st_size==7);
        if (base>=0) assert(!close(base));
    } else if (!strcmp(argv[2],"access")) {
        for (unsigned i=0;i<count;++i) assert(!access("marker",R_OK));
    } else if (links) {
        char value[32];
        for (unsigned i=0;i<count;++i)
            assert(readlink("link",value,sizeof(value))==6 && !memcmp(value,"marker",6));
    } else if (xattrs) {
        char value[32];
        for (unsigned i=0;i<count;++i)
            assert(getxattr("marker","user.benchmark",value,sizeof(value))==5 && !memcmp(value,"value",5));
    } else if (!strcmp(argv[2],"seeks")) {
        fd=open("marker",O_RDONLY|O_CLOEXEC); assert(fd>=0);
        for (unsigned i=0;i<count;++i) assert(lseek(fd,i%7,SEEK_SET)==i%7);
        assert(!close(fd));
    } else if (!strcmp(argv[2],"metadata-fd")) {
        fd=open("marker",O_RDONLY|O_CLOEXEC); assert(fd>=0);
        struct stat st;
        for (unsigned i=0;i<count;++i) assert(!fstat(fd,&st) && st.st_size==7);
        assert(!close(fd));
    } else if (!strcmp(argv[2],"opens") || !strcmp(argv[2],"opens-cloexec")
            || !strcmp(argv[2],"opens-write") || !strcmp(argv[2],"opens-create") || !strcmp(argv[2],"opens-truncate")) {
        int flags=!strcmp(argv[2],"opens-cloexec") ? O_CLOEXEC
            : !strcmp(argv[2],"opens-write") ? O_RDWR
            : !strcmp(argv[2],"opens-create") ? O_CREAT|O_RDWR
            : !strcmp(argv[2],"opens-truncate") ? O_TRUNC|O_RDWR : O_RDONLY;
        for (unsigned i=0;i<count;++i) {
            fd=open("marker",flags,0600); assert(fd>=0); assert(!close(fd));
        }
    } else if (!strcmp(argv[2],"files") || !strcmp(argv[2],"files-create")) {
        int flags=O_CREAT|O_RDWR|O_CLOEXEC|(!strcmp(argv[2],"files") ? O_EXCL : 0);
        for (unsigned i=0;i<count;++i) {
            fd=open("created",flags,0600); assert(fd>=0); assert(!close(fd));
            assert(!rename("created","renamed")); assert(!unlink("renamed"));
        }
    } else if (!strcmp(argv[2],"native-stream") || !strcmp(argv[2],"native-vector")) {
        int writer=open("stream",O_CREAT|O_TRUNC|O_WRONLY,0600); assert(writer>=0);
        int reader=open("stream",O_RDONLY); assert(reader>=0);
        char value[7],expected[]="payload";
        struct iovec input[]={{value,3},{value+3,4}},output[]={{expected,3},{expected+3,4}};
        int vector=!strcmp(argv[2],"native-vector");
        for (unsigned i=0;i<count;++i) {
            assert((vector ? writev(writer,output,2) : write(writer,expected,7))==7);
            assert((vector ? readv(reader,input,2) : read(reader,value,7))==7);
            assert(!memcmp(value,expected,7));
        }
        assert(!close(reader) && !close(writer) && !unlink("stream"));
    } else if (!strcmp(argv[2],"native")) {
        fd=open("marker",O_RDWR); assert(fd>=0); char value[7];
        for (unsigned i=0;i<count;++i) {
            assert(pread(fd,value,7,0)==7); assert(pwrite(fd,value,7,0)==7);
        }
        close(fd);
    } else abort();
    uint64_t elapsed=now()-begin;
    assert(!getrusage(RUSAGE_SELF,&after));
    if (argc==5) filtered_check(!strcmp(argv[2],"opens-truncate"));
    if (links) assert(!unlink("link"));
    assert(!unlink("marker"));
    long user=(after.ru_utime.tv_sec-before.ru_utime.tv_sec)*1000000L+after.ru_utime.tv_usec-before.ru_utime.tv_usec;
    long system=(after.ru_stime.tv_sec-before.ru_stime.tv_sec)*1000000L+after.ru_stime.tv_usec-before.ru_stime.tv_usec;
    printf("{\"workload\":\"%s\",\"iterations\":%u,\"nanoseconds\":%llu,\"userUs\":%ld,\"systemUs\":%ld,\"voluntarySwitches\":%ld,\"involuntarySwitches\":%ld}\n",
        argv[2],count,(unsigned long long)elapsed,user,system,
        after.ru_nvcsw-before.ru_nvcsw,after.ru_nivcsw-before.ru_nivcsw);
    return 0;
}
