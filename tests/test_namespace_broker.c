#define _GNU_SOURCE
#include "namespace_broker.h"
#include "fs_buffer.h"
#include "fd_selector.h"
#include "notification_result.h"
#include "fs_mounts.h"
#include "task_resources.h"
#include "fs_native.h"
#include "mount_instance.h"
#include "procfs_view.h"
#include "network_namespace.h"
#include "descriptor_inode.h"
#include "pinned_mount.h"
#include "fs_continuation.h"
#include "inode_internal.h"
#include "../src/cooperative_channel.h"
#include "../src/cooperative_exchange.h"
#include "test_syscall_sites.h"
#include "entry_wakeup.h"
#include "process_owner.h"
#include "test_fd_count.h"
#include "test_directory_record.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>

static atomic_int cancel_pid;
static atomic_int queued_admission;
static atomic_int created_for_delivery;
static atomic_int deferred_operation, deferred_ready, deferred_created, deferred_destroyed;
static int deferred_can_resume(struct md_fs_continuation *continuation) {
    (void)continuation;
    return atomic_load_explicit(&deferred_ready,memory_order_acquire);
}
static void deferred_resume(struct md_fs_continuation *continuation,struct md_filesystem *fs,
        struct md_fs_result *result,const struct md_fs_output *output) {
    (void)continuation; (void)fs;
    *output->continuation=NULL;
    *result=(struct md_fs_result){.fd=-1,.error=-EINTR};
}
static void deferred_destroy(struct md_fs_continuation *continuation) {
    md_fs_continuation_clear(continuation); free(continuation);
    atomic_fetch_add_explicit(&deferred_destroyed,1,memory_order_release);
}
void __real_md_fs_context_execute(struct md_fs_context *,const struct md_fs_request *,
    struct md_fs_result *,const struct md_fs_output *);
void __wrap_md_fs_context_execute(struct md_fs_context *context,const struct md_fs_request *request,
        struct md_fs_result *result,const struct md_fs_output *output) {
    int operation=atomic_load_explicit(&deferred_operation,memory_order_acquire);
    if (!operation || request->operation!=(unsigned)operation || request->actor!=getpid()) {
        __real_md_fs_context_execute(context,request,result,output);
        if (request->operation==MD_FS_OPEN && result->fd>=0
                && atomic_load_explicit(&created_for_delivery,memory_order_acquire)==-1) {
            assert((request->flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL));
            assert(write(result->fd,"held",4)==4);
            atomic_store(&created_for_delivery,result->fd+1);
            atomic_store_explicit(&queued_admission,1,memory_order_release);
        }
        return;
    }
    atomic_store(&deferred_operation,0);
    assert(output && output->continuation && !*output->continuation);
    struct md_fs_continuation *continuation=calloc(1,sizeof(*continuation)); assert(continuation);
    assert(!md_fs_continuation_capture(continuation,request));
    continuation->ready=deferred_can_resume; continuation->resume=deferred_resume;
    continuation->destroy=deferred_destroy;
    *output->continuation=continuation;
    *result=(struct md_fs_result){.fd=-1,.error=MD_OPERATION_PENDING};
    atomic_store_explicit(&deferred_created,1,memory_order_release);
}
static struct md_fd_origins *queued_table;
static pid_t queued_owner,delivery_pid;
int __real_md_fd_order_begin(struct md_fd_origins *,struct md_fd_order *,struct md_resource_wakeup *);
int __wrap_md_fd_order_begin(struct md_fd_origins *table,struct md_fd_order *turn,struct md_resource_wakeup *wake) {
    if (atomic_load_explicit(&queued_admission,memory_order_acquire)==1
            && table==queued_table && syscall(SYS_gettid)!=queued_owner) {
        atomic_store_explicit(&queued_admission,2,memory_order_release);
        /* EVENT_WAIT: the supervisor first observes active preparation. The
         * fixture alarm fails a lost wake after that changes to QUEUED. */
        while (atomic_load_explicit(&queued_admission,memory_order_acquire)!=3) sched_yield();
    }
    return __real_md_fd_order_begin(table,turn,wake);
}
static int signal_pipe[2];
static void interrupted(int signal) {
    (void)signal;
    int saved=errno;
    if (write(signal_pipe[1],"s",1)!=1) _exit(98);
    errno=saved;
}
ssize_t __real_process_vm_writev(pid_t,const struct iovec *,unsigned long,
        const struct iovec *,unsigned long,unsigned long);
ssize_t __wrap_process_vm_writev(pid_t pid,const struct iovec *local,unsigned long count,
        const struct iovec *remote,unsigned long remote_count,unsigned long flags) {
    ssize_t result=__real_process_vm_writev(pid,local,count,remote,remote_count,flags);
    int expected=pid;
    if (result>0 && atomic_compare_exchange_strong(&cancel_pid,&expected,0)) {
        assert(!kill(pid,SIGUSR1));
        /* EVENT_WAIT: the child's handler proves notification cancellation
         * before SEND; the fixture alarm fails an abandoned acknowledgement. */
        char byte;
        assert(read(signal_pipe[0],&byte,1)==1 && byte=='s');
    }
    return result;
}
static int listener(int nr) {
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,nr,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    int fd=(int)syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
    assert(fd>=0); return fd;
}
static void send_listener(int socket,int fd) {
    char byte='l',control[CMSG_SPACE(sizeof(fd))]={0};
    struct iovec vector={&byte,1};
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
        .msg_control=control,.msg_controllen=sizeof(control)};
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS;
    header->cmsg_len=CMSG_LEN(sizeof(fd)); memcpy(CMSG_DATA(header),&fd,sizeof(fd));
    assert(sendmsg(socket,&message,0)==1);
}
static int receive_listener(int socket) {
    char byte,control[CMSG_SPACE(sizeof(int))]={0};
    struct iovec vector={&byte,1};
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
        .msg_control=control,.msg_controllen=sizeof(control)};
    /* EVENT_WAIT: child publishes its actual seccomp listener; alarm bounds failure. */
    assert(recvmsg(socket,&message,MSG_CMSG_CLOEXEC)==1 && byte=='l'
        && !(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_RIGHTS
        && header->cmsg_len==CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd,CMSG_DATA(header),sizeof(fd)); return fd;
}
static void reader(int socket,int directory,int cancel,pid_t parent) {
    assert(!prctl(PR_SET_PDEATHSIG,SIGKILL));
    if (getppid()!=parent) _exit(99);
    alarm(25);
    struct sigaction action={.sa_handler=interrupted};
    sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR1,&action,NULL));
    int fd=listener(SYS_getdents64); send_listener(socket,fd); assert(!close(fd));
    char byte;
    /* EVENT_WAIT: parent publishes registry and broker before directory reads. */
    assert(read(socket,&byte,1)==1 && byte=='r');
    char data[384]; unsigned seen[96]={0},count=0;
    if (cancel) {
        long n=syscall(SYS_getdents64,directory,data,sizeof(data));
        assert(n==-1 && errno==EINTR);
    }
    assert(syscall(SYS_getdents64,directory,(void *)1,sizeof(data))==-1 && errno==EFAULT);
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    char *partial=mmap(NULL,page*2,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(partial!=MAP_FAILED && !mprotect(partial+page,page,PROT_NONE));
    assert(syscall(SYS_getdents64,directory,partial+page-16,sizeof(data))==-1 && errno==EFAULT);
    assert(!munmap(partial,page*2));
    for (;;) {
        long n=syscall(SYS_getdents64,directory,data,sizeof(data)); assert(n>=0 && (size_t)n<=sizeof(data));
        if (!n) break;
        for (size_t at=0;at<(size_t)n;) {
            struct md_directory_entry entry;
            const char *name=md_test_directory_record(data+at,(size_t)n-at,&entry); assert(name);
            if (strcmp(name,".") && strcmp(name,"..")) {
                unsigned index=md_test_directory_index(name,"entry-",3);
                assert(index<96 && !seen[index]++);
                ++count;
            }
            at+=entry.size;
        }
    }
    if (count!=96) fprintf(stderr,"directory entries: expected=96 actual=%u cancelled=%d\n",count,cancel);
    _exit(count==96 ? 0 : 97);
}
static void unexpected_delegate(const struct seccomp_notif *request) {
    fprintf(stderr,"unexpected broker fallback: nr=%d pid=%u\n",request->data.nr,request->pid);
    assert(0);
}
static void unexpected_completion(pid_t pid,struct md_broker_completion *result) {
    fprintf(stderr,"unexpected open recovery: pid=%d error=%d\n",pid,result->result.error);
    assert(0);
}
static void cancelled_open(pid_t pid,struct md_broker_completion *result) {
    assert(pid==delivery_pid && !result->notification_live && !result->result.error);
    int fd=result->opened.fd;
    assert(result->call.nr==SYS_openat && fd>=0 && atomic_exchange(&created_for_delivery,0)==fd+1);
    assert(lseek(fd,0,SEEK_CUR)==4 && write(fd,"!",1)==1);
    md_fs_buffer_open_release(&result->opened);
}
static void interrupt_delivery(struct md_namespace_broker *broker,struct md_fs_worker *worker,
        pid_t child,int socket) {
    /* EVENT_WAIT: the create ran, but the result has not taken its table turn. */
    while (atomic_load_explicit(&queued_admission,memory_order_acquire)!=2) sched_yield();
    struct md_fd_order holder={0};
    assert(md_fd_order_begin(queued_table,&holder,NULL)==1 && !md_fd_order_start(&holder));
    struct pollfd ready={.fd=md_fs_worker_fd(worker),.events=POLLIN};
    while (poll(&ready,1,0)==1) assert(!md_fs_worker_dispatch(worker));
    int stopped=0;
    assert(md_broker_native_borrow(broker,child,&stopped)==-EBUSY);
    atomic_store_explicit(&queued_admission,3,memory_order_release);
    /* EVENT_WAIT: the blocked borrower is notified while still holding the table. */
    assert(poll(&ready,1,5000)==1 && !md_fs_worker_dispatch(worker));
    assert(md_broker_native_borrow(broker,child,&stopped)==1 && !stopped);
    assert(!kill(child,SIGUSR1));
    char byte;
    assert(read(socket,&byte,1)==1 && byte=='s');
    md_broker_native_return(broker,child);
    md_fs_worker_wake(worker);
    /* The cancelled delivery must return its original OFD before the table
     * owner can progress. Reopening would lose the offset or hit EEXIST. */
    while (atomic_load(&created_for_delivery)) {
        assert(poll(&ready,1,5000)==1 && !md_fs_worker_dispatch(worker));
    }
    md_broker_completion_taken(broker,child);
    assert(!md_fd_order_complete(&holder));
    atomic_store(&queued_admission,0);
    assert(write(socket,"r",1)==1);
}
static void open_replies(const char *store,int checked) {
    unsigned before=md_test_open_fds();
    int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,sockets));
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) {
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
        alarm(25); close(sockets[0]);
        int fd=listener(SYS_openat); send_listener(sockets[1],fd); close(fd);
        char byte;
        /* EVENT_WAIT: parent publishes the broker before issuing real opens. */
        assert(read(sockets[1],&byte,1)==1 && byte=='r');
        for (unsigned i=0;i<8;++i) {
            assert(open("/missing",O_RDONLY|O_CLOEXEC)==-1 && errno==ENOENT);
            assert(open("/entries/entry-000/child",O_RDONLY)==-1 && errno==ENOTDIR);
            assert(open("/entries",O_WRONLY)==-1 && errno==EISDIR);
            assert(open("/entries/entry-000",O_CREAT|O_EXCL|O_RDWR,0600)==-1 && errno==EEXIST);
        }
        if (!checked) {
            struct sigaction action={.sa_handler=interrupted};
            signal_pipe[1]=sockets[1];
            sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR1,&action,NULL));
            assert(open("/cancel-delivery",O_CREAT|O_EXCL|O_RDWR,0600)==-1 && errno==EINTR);
            assert(read(sockets[1],&byte,1)==1 && byte=='r');
            assert(open("/cancel-delivery",O_CREAT|O_EXCL|O_RDWR,0600)==-1 && errno==EEXIST);
        }
        assert(write(sockets[1],"d",1)==1); _exit(0);
    }
    close(sockets[1]); int fd=receive_listener(sockets[0]);
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_fs_worker *worker=NULL;
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-open-errors-%d-%d",parent,child);
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&worker));
    struct md_task_resources resources={.fs=md_domain_new(),.files=md_fd_origins_new(),
        .mounts=md_fs_worker_mounts(worker)};
    assert(resources.fs && resources.files);
    struct md_identity id=md_identity_new(0,0);
    assert(!md_task_registry_publish(tasks,child,child,&id,&resources));
    struct md_namespace_broker *broker=md_broker_create(worker,1,unexpected_delegate); assert(broker);
    if (checked) md_broker_require_fd_checkpoint(broker);
    md_broker_completion_handler(broker,checked ? unexpected_completion : cancelled_open);
    if (!checked) {
        queued_owner=syscall(SYS_gettid); queued_table=resources.files; delivery_pid=child;
        atomic_store_explicit(&created_for_delivery,-1,memory_order_release);
    }
    assert(!md_broker_task(broker,child,MD_BROKER_READ|MD_BROKER_OPEN,0,0,NULL,1));
    md_broker_listen(broker,fd);
    assert(write(sockets[0],"r",1)==1);
    if (!checked) interrupt_delivery(broker,worker,child,sockets[0]);
    for (;;) {
        struct pollfd events[]={{sockets[0],POLLIN,0},{md_fs_worker_fd(worker),POLLIN,0}};
        /* EVENT_WAIT: direct replies complete without a supervisor recovery. */
        assert(poll(events,2,5000)>0);
        if (events[1].revents) assert(!md_fs_worker_dispatch(worker));
        if (events[0].revents) break;
    }
    char byte; assert(read(sockets[0],&byte,1)==1 && byte=='d');
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!md_fs_worker_error(worker)); md_broker_forget(broker,child);
    assert(!md_fs_worker_stop(worker)); md_broker_destroy(broker);
    if (!checked) {
        queued_table=NULL;
        struct md_inode_store *s=NULL;
        assert(!md_inode_store_open(store,0,&s));
        int file=md_inode_open(s,-1,"/cancel-delivery",O_RDONLY,0);
        char data[6];
        assert(file>=0 && read(file,data,sizeof(data))==5 && !memcmp(data,"held!",5));
        assert(!close(file)); md_inode_store_close(s);
        puts("PASS cancelled open delivery: original OFD recovered once behind a busy table");
    }
    md_task_registry_destroy(tasks); md_identity_release(&id);
    md_domain_release(resources.fs); md_fd_origins_release(resources.files);
    close(fd); close(sockets[0]); assert(md_test_open_fds()==before);
    printf("PASS failed open replies: ENOENT/ENOTDIR/EISDIR/EEXIST, no ptrace or task recovery, no FD leak (%s)\n",
        checked ? "checked FD receiver" : "atomic FD receiver");
}
static void run(const char *store,const char *native,int directory,int cancel) {
    unsigned before=md_test_open_fds();
    assert(lseek(directory,0,SEEK_SET)==0);
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    assert(!pipe2(signal_pipe,O_CLOEXEC));
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) { close(channel[0]); close(signal_pipe[0]); reader(channel[1],directory,cancel,parent); }
    close(channel[1]); close(signal_pipe[1]);
    int fd=receive_listener(channel[0]);
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_fs_worker *worker=NULL;
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-dir-broker-%d-%d",parent,child);
    struct md_fs_attachment attachment={.source=native,.target="/native"};
    struct md_fs_worker_launch launch={.attachments=native ? &attachment : NULL,.attachment_count=native ? 1 : 0};
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,&launch,&worker));
    struct md_task_resources resources={.fs=md_domain_new(),.files=md_fd_origins_new(),
        .mounts=md_fs_worker_mounts(worker)};
    assert(resources.fs && resources.files);
    struct md_identity identity=md_identity_new(0,0);
    assert(!md_task_registry_publish(tasks,child,child,&identity,&resources));
    struct md_namespace_broker *broker=md_broker_create(worker,1,unexpected_delegate); assert(broker);
    assert(!md_broker_task(broker,child,1,0,0,NULL,1));
    atomic_store(&cancel_pid,cancel ? child : 0);
    md_broker_listen(broker,fd);
    assert(write(channel[0],"r",1)==1);
    /* EVENT_WAIT: reader completion, bounded by the child and fixture alarms. */
    int status; assert(waitpid(child,&status,0)==child);
    assert(!md_fs_worker_error(worker));
    md_broker_forget(broker,child);
    assert(!md_fs_worker_stop(worker)); md_broker_destroy(broker);
    md_task_registry_destroy(tasks); md_identity_release(&identity);
    md_domain_release(resources.fs); md_fd_origins_release(resources.files);
    assert(!close(fd) && !close(channel[0]) && !close(signal_pipe[0]));
    assert(!atomic_load(&cancel_pid) && md_test_open_fds()==before);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
    printf("PASS broker directory publication: native=%d cancelledAfterCopy=%d faultAndPartialCopy=1 complete=96 noDescriptorLeak=1\n",native!=NULL,cancel);
}
extern char result_return[];
extern long result_call(unsigned long,unsigned long,unsigned long,unsigned long,unsigned long,unsigned long,long);
__asm__(".text\n.balign 4\n.global result_call\nresult_call:\n"
    "mov x8,x6\nsvc #0\n.global result_return\nresult_return:\nret\n");
static int discovery_listener;
static atomic_uint discovery_calls;
static void discovery_delegate(const struct seccomp_notif *request) {
    uintptr_t offset=request->data.instruction_pointer-(uintptr_t)md_test_syscall_sites;
    assert(request->data.nr==SYS_faccessat && (request->data.instruction_pointer==(uintptr_t)result_return
        || (offset<MD_TEST_SYSCALL_SITES*MD_TEST_SYSCALL_STRIDE && offset%MD_TEST_SYSCALL_STRIDE==8)));
    atomic_fetch_add(&discovery_calls,1);
    struct seccomp_notif_resp reply={.id=request->id,.error=-EAGAIN};
    assert(!ioctl(discovery_listener,SECCOMP_IOCTL_NOTIF_SEND,&reply));
}
static void discovery(const char *store) {
    unsigned before=md_test_open_fds();
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) {
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL));
        if (getppid()!=parent) _exit(99);
        alarm(25); close(channel[0]);
        int fd=listener(SYS_faccessat); send_listener(channel[1],fd); close(fd);
        char byte;
        for (unsigned i=0;i<6+MD_TEST_SYSCALL_SITES*2+6;++i) {
            /* EVENT_WAIT: parent advances this exact discovery generation. */
            assert(read(channel[1],&byte,1)==1 && byte=='r');
            unsigned site=i<6 || i>=6+MD_TEST_SYSCALL_SITES*2 ? 0 : (i-6)/2;
            md_test_syscall_fn call=i<6 ? result_call : md_test_syscall_site(site);
            long result=call(AT_FDCWD,(uintptr_t)"/entries",F_OK,0,0,0,SYS_faccessat);
            int cold=i>=6+MD_TEST_SYSCALL_SITES*2+4 || (i<6 ? i==0 || i==3 || i==4 : !(i%2));
            assert(result==(cold ? -EAGAIN : 0));
            assert(write(channel[1],"d",1)==1);
        }
        _exit(0);
    }
    close(channel[1]); discovery_listener=receive_listener(channel[0]);
    atomic_store(&discovery_calls,0);
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_fs_worker *worker=NULL;
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-discovery-%d-%d",parent,child);
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&worker));
    struct md_task_resources resources={.fs=md_domain_new(),.files=md_fd_origins_new(),
        .mounts=md_fs_worker_mounts(worker)};
    assert(resources.fs && resources.files);
    struct md_identity identity=md_identity_new(0,0);
    assert(!md_task_registry_publish(tasks,child,child,&identity,&resources));
    struct md_namespace_broker *broker=md_broker_create(worker,1,discovery_delegate); assert(broker);
    unsigned eligible=MD_BROKER_READ|MD_BROKER_DISCOVERY;
    assert(!md_broker_task(broker,child,eligible,0,0,NULL,1));
    md_broker_listen(broker,discovery_listener);
    for (unsigned i=0;i<6+MD_TEST_SYSCALL_SITES*2+6;++i) {
        if (i==2) md_broker_resample(broker,child,(uintptr_t)result_return+4);
        if (i==3) md_broker_resample(broker,child,(uintptr_t)result_return);
        if (i==4) md_broker_resample(broker,child,0);
        if (i==5) assert(!md_broker_task(broker,child,eligible,0,0,NULL,1));
        if (i==6+MD_TEST_SYSCALL_SITES*2+2) {
            md_broker_forget(broker,child);
            assert(!md_broker_task(broker,child,eligible,0,0,NULL,1));
        }
        if (i==6+MD_TEST_SYSCALL_SITES*2+4)
            assert(!md_broker_task(broker,child,MD_BROKER_COOPERATIVE|MD_BROKER_DISCOVERY,0,0,NULL,1));
        assert(write(channel[0],"r",1)==1);
        char byte;
        struct pollfd ready[]={{.fd=channel[0],.events=POLLIN},{.fd=md_fs_worker_fd(worker),.events=POLLIN}};
        /* EVENT_WAIT: execute delegated completions until the child confirms
         * its request; timeout fails the fixture rather than settling state. */
        do {
            assert(poll(ready,2,5000)>0);
            if (ready[1].revents) assert(!md_fs_worker_dispatch(worker));
        } while (!ready[0].revents);
        assert(read(channel[0],&byte,1)==1 && byte=='d');
    }
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(atomic_load(&discovery_calls)==7+MD_TEST_SYSCALL_SITES && !md_fs_worker_error(worker));
    md_broker_forget(broker,child);
    assert(!md_fs_worker_stop(worker)); md_broker_destroy(broker);
    md_task_registry_destroy(tasks); md_identity_release(&identity);
    md_domain_release(resources.fs); md_fd_origins_release(resources.files);
    assert(!close(discovery_listener) && !close(channel[0]) && md_test_open_fds()==before);
    puts("PASS broker discovery: one cold delegation, exact/all-site resampling, warm calls and eligibility refresh");
    puts("PASS broker discovery cache: 32 sites, bounded repeat suppression, evicted-site retry and new owner");
    puts("PASS broker admission: entry and discovery flags do not authorize raw notifications");
}
static void result_destroy(struct md_fd_object *object) { (void)object; }
enum result_consumer { RESULT_REPLAY, RESULT_SELECTOR, RESULT_DISCARD };
static void completed_result(const char *store,int nr,int checked,int typed,enum result_consumer consumer) {
    unsigned before=md_test_open_fds();
    struct seccomp_data call={.nr=nr,.arch=AUDIT_ARCH_AARCH64,.instruction_pointer=(uintptr_t)result_return,
        .args={6,11,22,33,44,55}};
    if (nr==SYS_gettid) {
        call.args[0]=MD_FS_BUFFER_RESULT_ADMIT;
        memset(call.args+1,0,5*sizeof(call.args[0]));
    }
    int source=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(source>=0);
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) {
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL));
        if (getppid()!=parent) _exit(99);
        alarm(25); close(channel[0]); close(source);
        int fd=listener(nr); send_listener(channel[1],fd); close(fd);
        char byte;
        /* EVENT_WAIT: parent publishes this exact result before admission. */
        assert(read(channel[1],&byte,1)==1 && (byte=='r' || byte=='u'));
        int unsupported=byte=='u';
        int slot=fcntl(channel[1],F_DUPFD_CLOEXEC,0); assert(slot>=0 && !close(slot));
        for (unsigned i=0;i<6;++i) {
            call.args[i]^=1;
            assert(result_call(call.args[0],call.args[1],call.args[2],call.args[3],call.args[4],call.args[5],nr)==-EPERM);
            call.args[i]^=1;
        }
        long result=result_call(call.args[0],call.args[1],call.args[2],call.args[3],call.args[4],call.args[5],nr);
        if (unsupported) {
            assert(result==-EINVAL && fcntl(slot,F_GETFD)==-1 && errno==EBADF);
        } else {
            assert(result==slot && fcntl(result,F_GETFD)==FD_CLOEXEC && read(result,&byte,1)==0);
        }
        assert(result_call(call.args[0],call.args[1],call.args[2],call.args[3],call.args[4],call.args[5],nr)==-EPERM);
        assert(write(channel[1],&result,sizeof(result))==sizeof(result));
        /* EVENT_WAIT: result retirement is acknowledged before receiver exit. */
        assert(read(channel[1],&byte,1)==1 && byte=='f');
        if (!unsupported) assert(!close(result));
        _exit(0);
    }
    close(channel[1]);
    int fd=receive_listener(channel[0]);
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_fs_worker *worker=NULL;
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-result-broker-%d-%d",parent,child);
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&worker));
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_namespace_broker *broker=md_broker_create(worker,1,unexpected_delegate); assert(broker);
    assert(!md_broker_task(broker,child,0,0,0,NULL,1));
    long value=-123;
    assert(!md_broker_result_finish(broker,child,&value,NULL) && value==-123);
    if (checked) md_broker_require_fd_checkpoint(broker);
    int checkpoint=checked && nr==SYS_gettid;
    assert(md_broker_result_interrupted(broker,child,-EINTR)==-EPERM);
    const struct md_fd_object_type type={.destroy=result_destroy,.selectors=1U<<MD_FD_SELECTOR_PROC};
    struct md_fd_object object;
    md_fd_object_init(&object,&type);
    assert(md_broker_result_begin(broker,child,&call,files,source,typed ? &object : NULL,O_CLOEXEC,typed ? type.selectors : 0)==checked);
    assert(md_broker_result_interrupted(broker,child,-EACCES)==(checkpoint ? -EACCES : -EPERM));
    assert(md_broker_result_begin(broker,child,&call,files,source,NULL,O_CLOEXEC,0)==-EBUSY);
    /* No request is pending. A valid flag reaches ID lookup; an unknown
     * flag fails validation before lookup. Neither outcome installs an FD. */
    struct seccomp_notif_addfd probe={.flags=SECCOMP_ADDFD_FLAG_SEND,.srcfd=source,.newfd_flags=O_CLOEXEC};
    assert(ioctl(fd,SECCOMP_IOCTL_NOTIF_ADDFD,&probe)==-1 && (errno==ENOENT || errno==EINVAL));
    int unsupported=!checked && errno==EINVAL;
    md_broker_listen(broker,fd);
    assert(write(channel[0],unsupported ? "u" : "r",1)==1);
    long result;
    /* EVENT_WAIT: child confirms the kernel result and rejection of replay. */
    assert(read(channel[0],&result,sizeof(result))==sizeof(result));
    assert(md_broker_result_interrupted(broker,child,-EINTR)==(checkpoint ? result : -EPERM));
    /* A peer may replace the slot as soon as the kernel returns it. Only a
     * result still requiring selector installation may hold that peer back. */
    struct md_fd_order peer={0};
    int installed=typed && result>=0;
    assert(md_fd_order_begin(files,&peer,NULL)==!installed);
    struct md_fd_activation activation={0};
    /* A selector checkpoint and cancellation both omit the scalar. Only
     * cancellation retires the installed slot's turn at this boundary. */
    int outcome=md_broker_result_finish(broker,child,consumer==RESULT_REPLAY ? &value : NULL,
        consumer==RESULT_DISCARD ? NULL : &activation);
    assert(outcome==(checked ? MD_RESULT_INSTALLED : MD_RESULT_REPLIED));
    assert(value==(consumer==RESULT_REPLAY ? result : -123));
    assert(!!activation.files.table==(installed && consumer!=RESULT_DISCARD));
    if (activation.files.table) {
        assert(activation.number==result && md_fd_order_state(&peer)==MD_RESOURCE_ORDER_QUEUED);
        assert(!md_fd_order_complete(&activation.files));
    }
    assert(!md_fd_order_start(&peer));
    if (installed) {
        struct md_fd_object *published=md_fd_origins_object(files,(int)result,NULL);
        assert(published==&object);
        md_fd_object_release(published);
    }
    assert(!md_fd_order_complete(&peer));
    assert(md_broker_result_interrupted(broker,child,-EINTR)==-EPERM);
    value=-123; assert(!md_broker_result_finish(broker,child,&value,NULL) && value==-123);
    assert(write(channel[0],"f",1)==1);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!md_fs_worker_error(worker)); md_broker_forget(broker,child);
    assert(!md_fs_worker_stop(worker)); md_broker_destroy(broker);
    md_task_registry_destroy(tasks); md_fd_origins_release(files);
    assert(atomic_load(&object.references)==1);
    md_fd_object_release(&object);
    assert(!close(source) && !close(fd) && !close(channel[0]) && md_test_open_fds()==before);
    printf("PASS completed FD result: carrier=%d consumer=%d exact arguments, rejected replay, confirmed result and no FD leak\n",nr,consumer);
}
static unsigned native_provider_released;
static void native_provider_release(struct md_fd_object *object) {
    (void)object; ++native_provider_released;
}
static uint64_t native_descriptor_mount(struct md_filesystem *fs,int fd) {
    struct md_fs_request q={.operation=MD_FS_FSTAT,.directory={fd,-1}};
    struct md_fs_result out={.fd=-1};
    md_fs_native_descriptor(fs,&q,&out,NULL);
    assert(!out.error && !out.info.mount_id && !out.info.attributes_mask);
    q.mode=MD_FS_STAT_MOUNT;
    md_fs_native_descriptor(fs,&q,&out,NULL);
    assert(!out.error);
    uint64_t native=0,expected;
    assert(!md_fdinfo_mount_id(fd,&native) && native);
    assert(!md_fs_native_mount(fs,native,&expected));
    struct md_statx host,guest;
    assert(!syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_MNT_ID,&host));
    md_fs_info_statx(&out.info,&guest);
    assert((guest.stx_mask&STATX_MNT_ID) && guest.stx_mnt_id==expected);
    assert(!(guest.stx_mask&STATX_MNT_ID_UNIQUE));
    assert(guest.stx_attributes_mask==(host.stx_attributes_mask&STATX_ATTR_MOUNT_ROOT));
    assert(guest.stx_attributes==(host.stx_attributes&guest.stx_attributes_mask));
    return expected;
}
static struct md_task_registry *managed_proc_tasks(const struct md_identity *id,struct md_task_resources *resources) {
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    *resources=(struct md_task_resources){.fs=md_domain_new(),.files=md_fd_origins_new()};
    assert(resources->fs && resources->files);
    assert(!md_task_registry_publish(tasks,getpid(),getpid(),id,resources));
    return tasks;
}
static void proc_pin_error(struct md_filesystem *fs,const struct md_inode_boundary *boundary,
        const struct md_fs_output *output,int error) {
    for (unsigned op=0;op<2;++op) {
        struct md_fs_request q={.operation=op ? MD_FS_STAT : MD_FS_READLINK};
        struct md_fs_result out={.fd=-1,.error=MD_FS_HOST_PATH};
        md_fs_native_boundary(fs,boundary,&q,&out,output);
        assert(out.error==error);
    }
}
static void socket_path_wait(struct md_filesystem *fs,int fd,int directory) {
    struct md_fs_context context={.filesystem=fs,.task=*fs->actor,.actor=getpid(),.peer=getpid(),
        .authenticated=1,.has_identity=1};
    context.task.mounts=fs->mounts;
    struct stat root;
    assert(!md_inode_stat(fs->store,-1,"/",0,&root));
    context.task.identity=md_identity_new(root.st_uid,root.st_gid);
    struct md_fd_order holder={0};
    assert(md_fd_order_begin(context.task.files,&holder,NULL)==1 && !md_fd_order_start(&holder));
    char path[96],resolved[PATH_MAX];
    snprintf(path,sizeof(path),"/proc/%d/fd/%d%s",getpid(),fd,directory ? "/entry-000" : "");
    assert(!md_inode_symlink(fs->store,path,-1,"/pending-socket"));
    struct md_fs_result result;
    struct md_socket_path_wait *wait=NULL;
    for (unsigned attempt=0;attempt<2;++attempt) {
        md_fs_socket_destination(&context,"/pending-socket",&result,resolved,sizeof(resolved),&wait);
        if (result.error!=MD_OPERATION_PENDING)
            fprintf(stderr,"socket path: attempt=%u error=%d fd=%d delegated=%u\n",
                attempt,result.error,result.fd,result.host_path);
        assert(result.error==MD_OPERATION_PENDING && result.fd<0 && wait && !md_fs_socket_ready(wait));
        if (!attempt) { md_fs_socket_cancel(wait); wait=NULL; }
    }
    assert(!md_inode_unlink(fs->store,-1,"/pending-socket",0));
    assert(!md_fd_order_complete(&holder) && md_fs_socket_ready(wait));
    md_fs_socket_destination(&context,"/pending-socket",&result,resolved,sizeof(resolved),&wait);
    assert(!result.error && !wait && result.fd>=0 && fcntl(result.fd,F_GETFD)==FD_CLOEXEC);
    struct stat expected,actual;
    assert(!(directory ? fstatat(fd,"entry-000",&expected,0) : fstat(fd,&expected)));
    assert(!fstat(result.fd,&actual));
    assert(expected.st_ino==actual.st_ino && expected.st_dev==actual.st_dev && !close(result.fd));
    md_identity_release(&context.task.identity);
}
static void managed_proc_pins(struct md_inode_store *store,struct md_task_registry *tasks,const char *native) {
    struct md_task_snapshot actor;
    assert(!md_task_registry_read(tasks,getpid(),0,&actor));
    struct md_task_snapshot peer={.tid=getpid()+100000,.tgid=getpid()+100000,
        .identity=md_identity_copy(&actor.identity),.fs=md_domain_new(),.files=md_fd_origins_new()};
    assert(peer.fs && peer.files);
    const struct md_task_snapshot *callers[]={&actor,&peer};
    struct md_filesystem fs={.store=store,.actor=&actor,.tasks=tasks};
    struct md_fs_attachment attachment={.source=native,.target="/native"};
    assert(!md_fs_mounts_open(&fs,&attachment,1));
    enum { PIN_DIRECTORY, PIN_FILE, SLOT_NATIVE, SLOT_INODE };
    const char *names[]={[PIN_DIRECTORY]="/native",[PIN_FILE]="/native/entry-000",
        [SLOT_NATIVE]="/native/created",[SLOT_INODE]="/created"};
    for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
        int pinless=i==SLOT_NATIVE || i==SLOT_INODE;
        struct md_fs_anchor *origin=NULL;
        struct md_fs_request open_request={.operation=MD_FS_OPEN,.directory={-1,-1},
            .path={names[i]},.flags=O_RDONLY|O_CLOEXEC|(pinless ? O_CREAT|O_EXCL : 0),
            .mode=pinless ? 0640 : 0};
        struct md_fs_result opened;
        md_fs_view_execute(&fs,&open_request,&opened,&(struct md_fs_output){.origin=&origin,.slot_origin=pinless});
        assert(!opened.error && opened.fd>=0 && origin && (md_fs_anchor_fd(origin)<0)==pinless);
        struct stat st;
        assert(!fstat(opened.fd,&st) && (i==PIN_DIRECTORY ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)));
        if (i==SLOT_INODE) assert(!md_inode_stat(store,-1,names[i],0,&st));
        struct md_fs_info expected={0};
        md_fs_anchor_mount_info(origin,&expected);
        assert(expected.mount_id);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(actor.files,origin,FD_CLOEXEC,&update));
        md_fd_origins_finish(&update,opened.fd);
        if (i!=SLOT_INODE) socket_path_wait(&fs,opened.fd,i==PIN_DIRECTORY);

        char path[96],data[256];
        snprintf(path,sizeof(path),"/proc/%d/fd/%d",getpid(),opened.fd);
        int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
        assert(watch>=0 && inotify_add_watch(watch,path,IN_OPEN|IN_CLOSE)>=0);
        struct md_fs_output output={.data=data,.capacity=sizeof(data)};
        struct inotify_event event;
        struct md_inode_boundary boundary={.path=path,.capacity=sizeof(path)};
        unsigned count=sizeof(callers)/sizeof(*callers);
        for (unsigned caller=0;caller<count;++caller) for (unsigned view=0;view<2;++view) {
            fs.actor=callers[caller];
            boundary.proc_namespace=view ? md_pid_namespace_inode(NULL) : 0;
            boundary.proc_link_mount=view ? UINT64_C(0x123456789) : 0;
            struct md_fs_request q={.operation=MD_FS_READLINK};
            struct md_fs_result out={.fd=-1,.error=MD_FS_HOST_PATH};
            md_fs_native_boundary(&fs,&boundary,&q,&out,&output);
            assert(!out.error && out.size==strlen(names[i]) && !memcmp(data,names[i],out.size));
            if (i==SLOT_INODE) {
                /* The independent FD query includes its final NUL. */
                struct md_fs_request name={.operation=MD_FS_PATH,.mode=MD_FS_PATH_DISPLAY,
                    .directory={opened.fd,-1},.origin={origin,NULL}};
                md_fs_view_execute(&fs,&name,&out,&output);
                assert(!out.error && out.size==strlen(names[i])+1 && !strcmp(data,names[i]));
            }
            assert(read(watch,&event,sizeof(event))==-1 && errno==EAGAIN);

            q=(struct md_fs_request){.operation=MD_FS_STAT,.mode=MD_FS_STAT_MOUNT};
            out=(struct md_fs_result){.fd=-1,.error=MD_FS_HOST_PATH};
            md_fs_native_boundary(&fs,&boundary,&q,&out,&output);
            assert(!out.error && out.info.inode==st.st_ino && out.info.mode==st.st_mode
                && out.info.device==st.st_dev && out.info.mount_id==expected.mount_id
                && (out.info.attributes_mask&STATX_ATTR_MOUNT_ROOT)
                && (out.info.attributes&STATX_ATTR_MOUNT_ROOT)==(expected.attributes&STATX_ATTR_MOUNT_ROOT));
            assert(read(watch,&event,sizeof(event))==-1 && errno==EAGAIN);
            if (view) {
                q.flags=AT_SYMLINK_NOFOLLOW;
                out=(struct md_fs_result){.fd=-1,.error=MD_FS_HOST_PATH};
                md_fs_native_boundary(&fs,&boundary,&q,&out,&output);
                assert(!out.error && S_ISLNK(out.info.mode) && out.info.mount_id==boundary.proc_link_mount);
                assert(read(watch,&event,sizeof(event))==-1 && errno==EAGAIN);
            }
        }
        {
            /* Matching UIDs do not grant inspection with different FSCREDS.
             * Nor may a known target TID bypass a nonexistent task alias. */
            fs.actor=&peer;
            peer.identity.gid.fs++;
            proc_pin_error(&fs,&boundary,&output,MD_FS_HOST_PATH);
            peer.identity.gid.fs--;
            char alias[96];
            snprintf(alias,sizeof(alias),"/proc/%d/task/%d/fd/%d",peer.tgid,getpid(),opened.fd);
            struct md_inode_boundary missing={.path=alias,.capacity=sizeof(alias)};
            proc_pin_error(&fs,&missing,&output,MD_FS_HOST_PATH);
            assert(read(watch,&event,sizeof(event))==-1 && errno==EAGAIN);
        }
        fs.actor=&actor;
        /* Replace the data OFD without updating its annotation. The real close
         * must be observable and neither query may report the stale object. */
        int other=open("/",O_PATH|O_CLOEXEC);
        assert(other>=0 && dup3(other,opened.fd,O_CLOEXEC)==opened.fd);
        assert(read(watch,&event,sizeof(event))==sizeof(event)
            && event.mask==(IN_CLOSE_NOWRITE|(i==PIN_DIRECTORY ? IN_ISDIR : 0)));
        assert(!close(watch));
        for (unsigned caller=0;caller<count;++caller) {
            fs.actor=callers[caller];
            proc_pin_error(&fs,&boundary,&output,-ESTALE);
        }
        fs.actor=&actor;
        assert(!close(other) && !close(opened.fd));
        assert(!md_fd_origins_close_range(actor.files,opened.fd,opened.fd,0));
        md_fs_anchor_release(origin);
    }
    md_fs_mounts_close(&fs);
    md_fd_origins_release(peer.files); md_domain_release(peer.fs); md_identity_release(&peer.identity);
    md_task_snapshot_release(&actor);
}
static void mounted_proc_link(struct md_inode_store *store,struct md_task_registry *tasks) {
    struct md_task_snapshot task;
    assert(!md_task_registry_read(tasks,getpid(),0,&task));
    struct md_task_snapshot actor={.tid=getpid()+100000,.tgid=getpid()+100000,
        .identity=md_identity_copy(&task.identity),.fs=md_domain_new()};
    struct md_filesystem fs={.store=store,.actor=&actor,.tasks=tasks};
    struct md_pid_namespace *ns=md_pid_namespace_new(NULL,task.identity.user_namespace);
    assert(ns && actor.fs);
    const struct md_view_mount view={.backing=MD_MOUNT_PROC,.pid_namespace=ns};
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    char name[96],path[128],data[128],expected[128];
    snprintf(name,sizeof(name),"/proc/%d/fd/%d",getpid(),pair[0]);
    int pin=open(name,O_PATH|O_CLOEXEC|O_NOFOLLOW); assert(pin>=0);
    struct md_inode_boundary boundary={.path=path,.capacity=sizeof(path),.proc_link_mount=1};
    assert(!store->boundary); store->boundary=&boundary;
    struct md_network_namespace *net=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    assert(net);
    for (unsigned i=0;i<2;++i) {
        ssize_t size=readlink(name,expected,sizeof(expected)); assert(size>1);
        assert(md_procfs_readlink(&fs,&view,pin,data,sizeof(data),MD_PROC_LINK_TEXT)==size && !memcmp(data,expected,size));
        struct md_fd_object *object=i ? md_descriptor_inode_new(&task.identity,S_IFIFO|0600)
            : md_network_socket_new(net);
        struct md_fd_origin_update update;
        assert(object && !md_fd_origins_prepare_object(task.files,object,0,&update));
        md_fd_origins_finish(&update,pair[0]); md_fd_object_release(object);
        assert(md_procfs_readlink(&fs,&view,pin,data,1,MD_PROC_LINK_TEXT)==1 && data[0]==expected[0]);
        data[0]='?';
        assert(md_procfs_readlink(&fs,&view,pin,data,sizeof(data),MD_PROC_LINK_TRAVERSAL)==MD_FS_HOST_PATH);
        assert(data[0]=='?' && !strcmp(path,name));
        struct md_fs_request q={.operation=MD_FS_READLINK};
        struct md_fs_result result={.fd=-1,.error=MD_FS_HOST_PATH};
        struct md_inode_boundary implicit={.path=name,.capacity=sizeof(name)};
        struct md_fs_output output={.data=data,.capacity=sizeof(data)};
        md_fs_native_boundary(&fs,&implicit,&q,&result,&output);
        assert(!result.error && result.size==(size_t)size && !memcmp(data,expected,size));
        /* An empty-path read already has a pin. No pathname walk supplied a
         * mount ID, but the same table turn must still resolve the text. */
        boundary.proc_link_mount=0;
        struct md_fs_request held={.operation=MD_FS_READLINK,.directory={pin,-1}};
        result=(struct md_fs_result){.fd=-1,.error=MD_FS_HOST_PATH};
        data[0]='?';
        md_fs_native_descriptor(&fs,&held,&result,&output);
        assert(!result.error && !result.host_fd && result.size==(size_t)size && !memcmp(data,expected,size));
        boundary.proc_link_mount=1;
        struct md_fd_order busy={0};
        assert(md_fd_order_begin(task.files,&busy,NULL)==1 && !md_fd_order_start(&busy));
        assert(md_procfs_readlink(&fs,&view,pin,data,sizeof(data),MD_PROC_LINK_TEXT)==MD_FS_HOST_PATH);
        assert(!md_fd_order_complete(&busy));
        actor.identity.uid.fs=1001;
        assert(md_procfs_readlink(&fs,&view,pin,data,sizeof(data),MD_PROC_LINK_TEXT)==MD_FS_HOST_PATH);
        actor.identity.uid.fs=task.identity.uid.fs;
        assert(!md_fd_origins_close_range(task.files,pair[0],pair[0],0));
        if (!i) {
            int pipefd[2]; assert(!pipe2(pipefd,O_CLOEXEC));
            assert(dup2(pipefd[0],pair[0])==pair[0]);
            assert(!close(pipefd[0]) && !close(pipefd[1]));
        }
    }
    md_network_namespace_release(net);
    int regular=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(regular>=0);
    assert(dup2(regular,pair[0])==pair[0] && !close(regular));
    data[0]='?';
    assert(md_procfs_readlink(&fs,&view,pin,data,sizeof(data),MD_PROC_LINK_TEXT)==MD_FS_HOST_PATH && data[0]=='?');
    assert(!strcmp(path,name));
    struct md_fs_request q={.operation=MD_FS_READLINK};
    struct md_fs_result result={.fd=-1,.error=MD_FS_HOST_PATH};
    struct md_inode_boundary plain={.path="/dev/null",.capacity=sizeof("/dev/null")};
    struct md_fs_output output={.data=data,.capacity=sizeof(data)};
    md_fs_native_boundary(&fs,&plain,&q,&result,&output);
    assert(result.error==-EINVAL && data[0]=='?');
    store->boundary=NULL;
    assert(!close(pair[0]) && !close(pair[1]) && !close(pin));
    md_pid_namespace_release(ns); md_domain_release(actor.fs);
    md_identity_release(&actor.identity); md_task_snapshot_release(&task);
}
void md_test_managed_proc_pins(const char *root) {
    char store[PATH_MAX],native[PATH_MAX],warmup[PATH_MAX];
    assert(strlen(root)+sizeof("/prepare")<=PATH_MAX && !mkdir(root,0700));
    snprintf(store,sizeof(store),"%s/store",root);
    snprintf(native,sizeof(native),"%s/native",root);
    snprintf(warmup,sizeof(warmup),"%s/prepare",root);
    /* A first store can establish the guest table's descriptor channel. */
    struct md_inode_store *s=NULL;
    assert(!md_inode_store_open(warmup,1,&s));
    md_inode_store_close(s);
    unsigned before=md_test_open_fds();
    assert(!mkdir(native,0700));
    int dir=open(native,O_DIRECTORY|O_RDONLY|O_CLOEXEC); assert(dir>=0);
    int fd=openat(dir,"entry-000",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(fd>=0 && !close(fd) && !close(dir));
    s=NULL; assert(!md_inode_store_open(store,1,&s));
    assert(!md_inode_mkdir(s,-1,"/native",0755));

    struct md_identity id=md_identity_new(1000,1000);
    struct md_task_resources resources;
    struct md_task_registry *tasks=managed_proc_tasks(&id,&resources);
    int dumpable=prctl(PR_GET_DUMPABLE); assert(dumpable>=0);
    assert(!prctl(PR_SET_DUMPABLE,1));
    managed_proc_pins(s,tasks,native);
    mounted_proc_link(s,tasks);
    assert(!prctl(PR_SET_DUMPABLE,dumpable));
    md_task_registry_destroy(tasks); md_fd_origins_release(resources.files);
    md_domain_release(resources.fs); md_identity_release(&id);
    md_inode_store_close(s);
    unsigned after=md_test_open_fds();
    if (after!=before) {
        fprintf(stderr,"managed proc pins: FDs %u -> %u\n",before,after);
        md_test_dump_fds();
    }
    assert(after==before);
    puts("PASS managed proc pins: names, mount identity, no extra watch events and stale descriptor rejection");
}
static void managed_proc_reads(const char *store,const char *native_path) {
    unsigned before=md_test_open_fds();
    struct md_identity id=md_identity_new(1000,1000);
    struct md_task_resources resources;
    struct md_task_registry *tasks=managed_proc_tasks(&id,&resources);
    struct md_task_snapshot actor={.tid=getpid()+100000,.tgid=getpid()+100000,
        .identity=id,.fs=resources.fs};
    struct md_inode_store *s=NULL; assert(!md_inode_store_open(store,0,&s));
    struct md_filesystem fs={.store=s,.actor=&actor,.tasks=tasks};
    int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets));
    char path[96],data[256],expected[256];
    snprintf(path,sizeof(path),"/proc/%d/fd/%d",getpid(),sockets[0]);
    ssize_t length=readlink(path,expected,sizeof(expected)); assert(length>0);
    struct stat native; assert(!fstat(sockets[0],&native));
    struct md_inode_boundary boundary={.path=path,.capacity=sizeof(path)};
    struct md_pid_namespace *private=md_pid_namespace_new(NULL,id.user_namespace); assert(private);
    const uint64_t views[]={0,md_pid_namespace_inode(NULL),md_pid_namespace_inode(private)};
    struct md_fs_output output={.data=data,.capacity=sizeof(data)};
    struct md_fd_order busy={0};
    const struct md_fd_object_type provider={.destroy=native_provider_release};
    struct md_fd_object typed;
    md_fd_object_init(&typed,&provider);
    int dumpable=prctl(PR_GET_DUMPABLE); assert(dumpable>=0);
    assert(!prctl(PR_SET_DUMPABLE,1));
    managed_proc_pins(s,tasks,native_path);
    for (unsigned scenario=0;scenario<7;++scenario) {
        if (scenario==1) {
            assert(md_fd_order_begin(resources.files,&busy,NULL)==1);
            assert(!md_fd_order_start(&busy));
        }
        /* Proc path inspection uses FSCREDS, not the effective UID alone. */
        if (scenario==2) actor.identity.uid.fs=1001;
        if (scenario==3) {
            struct md_fd_origin_update update;
            assert(!md_fd_origins_prepare_object(resources.files,&typed,0,&update));
            md_fd_origins_finish(&update,sockets[0]);
        }
        if (scenario==4) {
            assert(!close(sockets[0]));
            int fd=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(fd>=0);
            if (fd!=sockets[0]) { assert(dup2(fd,sockets[0])==sockets[0]); close(fd); }
            assert(!fstat(sockets[0],&native));
            length=readlink(path,expected,sizeof(expected)); assert(length>0);
            int proc=open("/proc",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(proc>=0);
            uint64_t link_mount=native_descriptor_mount(&fs,proc);
            uint64_t target_mount=native_descriptor_mount(&fs,sockets[0]);
            assert(link_mount!=target_mount && !close(proc));
            /* The same proc name selects the target, the native link or a
             * no-follow link in an explicitly selected guest proc mount. */
            for (unsigned i=0;i<3;++i) {
                struct md_inode_boundary selected=boundary;
                selected.proc_namespace=i==2 ? md_pid_namespace_inode(NULL) : 0;
                selected.proc_link_mount=i==2 ? UINT64_C(0x123456789) : 0;
                struct md_fs_request stat={.operation=MD_FS_STAT,.mode=MD_FS_STAT_MOUNT,
                    .flags=i ? AT_SYMLINK_NOFOLLOW : 0};
                struct md_fs_result result={.fd=-1,.error=MD_FS_HOST_PATH};
                md_fs_native_boundary(&fs,&selected,&stat,&result,&output);
                assert(!result.error && result.info.mount_id==
                    (i==2 ? selected.proc_link_mount : i ? link_mount : target_mount));
            }
        }
        if (scenario==5) {
            /* A native service owner is authenticated in this registry but has
             * no guest file table. Its proc observations retain kernel policy. */
            assert(!md_task_registry_publish(tasks,getpid(),getpid(),&id,NULL));
            actor.identity.uid.fs=1001;
        }
        if (scenario==6) assert(!prctl(PR_SET_DUMPABLE,0));
        for (unsigned view=0;view<3;++view) for (unsigned op=0;op<3;++op) {
            boundary.proc_namespace=views[view];
            struct md_fs_request q={.operation=op==2 ? MD_FS_READLINK : MD_FS_STAT,
                .flags=op==1 ? AT_SYMLINK_NOFOLLOW : 0};
            struct md_fs_result out={.fd=-1,.error=MD_FS_HOST_PATH};
            md_fs_native_boundary(&fs,&boundary,&q,&out,&output);
            if (view==2 || (scenario>=1 && scenario<=3) || scenario==6) {
                if (out.error!=MD_FS_HOST_PATH)
                    fprintf(stderr,"proc boundary scenario=%u operation=%u result=%d\n",scenario,op,out.error);
                assert(out.error==MD_FS_HOST_PATH); continue;
            }
            if (out.error || out.host_path || out.fd!=-1)
                fprintf(stderr,"proc boundary scenario=%u view=%u operation=%u result=%d fd=%d\n",
                    scenario,view,op,out.error,out.fd);
            assert(!out.error && !out.host_path && out.fd==-1);
            if (op==2) assert(out.size==(size_t)length && !memcmp(data,expected,out.size));
            else if (op==1) assert(S_ISLNK(out.info.mode));
            else assert(out.info.inode==native.st_ino && out.info.mode==native.st_mode);
        }
        if (scenario==1) assert(!md_fd_order_complete(&busy));
        if (scenario==2) actor.identity.uid.fs=1000;
        if (scenario==3) assert(!md_fd_origins_close_range(resources.files,sockets[0],sockets[0],0));
    }
    assert(!prctl(PR_SET_DUMPABLE,dumpable));
    md_pid_namespace_release(private);
    assert(!close(sockets[0]) && !close(sockets[1]));
    md_task_registry_destroy(tasks); md_fd_origins_release(resources.files);
    md_domain_release(resources.fs); md_identity_release(&id);
    md_fd_object_release(&typed); assert(native_provider_released==1);
    md_fs_mounts_close(&fs);
    md_inode_store_close(s);
    assert(md_test_open_fds()==before);
    puts("PASS managed proc observations: socket identity, descriptor reuse, credentials, busy table and typed provider fallback, no FD leak");
}
enum deferred_end { DEFERRED_REPLY, DEFERRED_SHUTDOWN, DEFERRED_REPLACE_QUEUED, DEFERRED_REPLACE_READY };
static void deferred_operation_lifetime(const char *store,int xattr,enum deferred_end end) {
    unsigned before=md_test_open_fds();
    pid_t pid=getpid();
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_fs_worker *worker=NULL;
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-deferred-entry-%d",pid);
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&worker));
    struct md_task_resources resources={.fs=md_domain_new(),.files=md_fd_origins_new(),
        .mounts=md_fs_worker_mounts(worker)};
    assert(resources.fs && resources.files);
    struct md_identity id=md_identity_new(0,0);
    assert(!md_task_registry_publish(tasks,pid,pid,&id,&resources));
    struct md_namespace_broker *broker=md_broker_create(worker,0,unexpected_delegate); assert(broker);
    assert(!md_broker_task(broker,pid,MD_BROKER_COOPERATIVE,0,0,NULL,1));
    struct md_entry_channel channel;
    assert(!md_broker_cooperative_bind(broker,pid,&channel,1));
    int notification=listener(SYS_reboot);
    md_broker_listen(broker,notification);
    atomic_store(&deferred_ready,0); atomic_store(&deferred_created,0); atomic_store(&deferred_destroyed,0);
    atomic_store(&deferred_operation,xattr ? MD_FS_XATTR : MD_FS_RENAME);
    channel.sequence=1;
    channel.call.number=xattr ? SYS_setxattr : SYS_renameat;
    uint64_t rename_args[6]={(unsigned long)AT_FDCWD,(uintptr_t)"old",(unsigned long)AT_FDCWD,(uintptr_t)"new"};
    uint64_t xattr_args[6]={(uintptr_t)"file",(uintptr_t)"user.test",(uintptr_t)"value",5};
    memcpy(channel.call.args,xattr ? xattr_args : rename_args,sizeof(channel.call.args));
    atomic_store_explicit(&channel.state,MD_ENTRY_REQUEST,memory_order_release);
    md_broker_resumed(broker,pid);
    /* EVENT_WAIT: the provider retains both operands before shutdown; the
     * fixture alarm fails missing admission or an abandoned completion. */
    while (!atomic_load_explicit(&deferred_created,memory_order_acquire)) sched_yield();
    assert(md_broker_task_active(broker,pid) && !atomic_load(&deferred_destroyed));
    int replace=end==DEFERRED_REPLACE_QUEUED || end==DEFERRED_REPLACE_READY;
    if (replace) {
        int status=(PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f,received=0;
        assert(md_broker_hold_event(broker,pid,status,NULL)==1);
        assert(md_broker_hold_event(broker,pid,status,NULL)==-EBUSY);
        if (xattr) assert(md_broker_hold_event(broker,pid,SIGKILL,NULL)==1);
        assert(!md_fs_worker_dispatch(worker) && !md_broker_take_event(broker,&received,NULL));
        assert(md_broker_task_active(broker,pid) && md_broker_pending_events(broker));
    }
    if (end!=DEFERRED_SHUTDOWN) {
        atomic_store_explicit(&deferred_ready,1,memory_order_release);
        md_fs_worker_wake(worker);
        while (md_broker_task_active(broker,pid)) sched_yield();
        assert(atomic_load(&channel.state)==MD_ENTRY_RESPONSE && channel.receipt==1
            && channel.outcome==MD_ENTRY_COMPLETED && channel.result==-EINTR);
        if (end==DEFERRED_REPLACE_READY) assert(!md_fs_worker_dispatch(worker));
        md_broker_forget(broker,pid);
        if (replace) {
            struct md_entry_channel fresh;
            assert(!md_broker_task(broker,pid,MD_BROKER_COOPERATIVE,0,0,NULL,0));
            assert(!md_broker_cooperative_bind(broker,pid,&fresh,1));
            fresh.sequence=1; fresh.call.number=SYS_getuid;
            md_entry_publish_request(&fresh,MD_ENTRY_REQUEST);
            md_broker_resumed(broker,pid);
            assert(!md_fs_worker_dispatch(worker));
            int status=-1;
            assert(!md_broker_take_event(broker,&status,NULL) && status==-1 && !md_broker_pending_events(broker));
            /* EVENT_WAIT: only the replacement channel can receive its own reply. */
            while (atomic_load_explicit(&fresh.state,memory_order_acquire)!=MD_ENTRY_RESPONSE
                    || md_broker_task_active(broker,pid)) sched_yield();
            assert(fresh.receipt==1 && fresh.outcome==MD_ENTRY_COMPLETED && !fresh.result);
            assert(atomic_load(&channel.state)==MD_ENTRY_CLOSED && channel.result==-EINTR);
            md_broker_forget(broker,pid);
        }
    }
    assert(!md_fs_worker_stop(worker)); md_broker_destroy(broker);
    assert(atomic_load(&deferred_destroyed)==1);
    assert(!close(notification));
    md_task_registry_destroy(tasks); md_domain_release(resources.fs);
    md_fd_origins_release(resources.files); md_identity_release(&id);
    assert(md_test_open_fds()==before);
    printf("PASS broker deferred lifetime: xattr=%d end=%d continuation and both operand FDs released\n",xattr,end);
}
static void stopped_queued_entry(const char *store,int status,int admission) {
    unsigned before=md_test_open_fds();
    pid_t pid=getpid();
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_fs_worker *worker=NULL;
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-queued-entry-%d",pid);
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&worker));
    struct md_task_resources resources={.fs=md_domain_new(),.files=md_fd_origins_new(),
        .mounts=md_fs_worker_mounts(worker)};
    assert(resources.fs && resources.files);
    struct md_identity id=md_identity_new(0,0);
    assert(!md_task_registry_publish(tasks,pid,pid,&id,&resources));
    struct md_namespace_broker *broker=md_broker_create(worker,0,unexpected_delegate); assert(broker);
    assert(!md_broker_task(broker,pid,MD_BROKER_COOPERATIVE,0,0,NULL,1));
    struct md_entry_channel channel;
    assert(!md_broker_cooperative_bind(broker,pid,&channel,1));
    assert(atomic_load(&channel.enabled) && channel.owner==pid);
    assert(!md_broker_task_active(broker,pid));
    assert(!md_broker_task_active(broker,-1));
    /* Valid but unused notification source: this case exercises direct entry. */
    int notification=listener(SYS_reboot);
    md_broker_listen(broker,notification);
    struct md_fd_order owner={0};
    assert(md_fd_order_begin(resources.files,&owner,NULL)==1 && !md_fd_order_start(&owner));
    int fd=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(fd>=0);
    /* Park an undecoded boundary before publishing work. This must revoke
     * leases without interpreting input registers as a completed effect. */
    channel.native.number=SYS_close; channel.native.result=fd;
    atomic_store(&channel.native.state,MD_NATIVE_RUNNING);
    md_fd_view_publish(&channel.descriptor,fd,FD_CLOEXEC,S_IFCHR);
    md_broker_park(broker,pid);
    assert(!md_broker_pending_events(broker) && !atomic_load(&channel.descriptor.descriptor));
    assert(atomic_load(&channel.native.state)==MD_NATIVE_RUNNING && channel.native.result==fd);
    assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
    atomic_store(&channel.native.state,MD_NATIVE_EMPTY);
    int queued_wake=status==((PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f);
    if (queued_wake) {
        queued_table=resources.files; queued_owner=syscall(SYS_gettid);
        atomic_store_explicit(&queued_admission,1,memory_order_release);
    }
    channel.sequence=1; channel.call.number=SYS_close; channel.call.args[0]=fd;
    atomic_store_explicit(&channel.state,MD_ENTRY_REQUEST,memory_order_release);
    md_broker_resumed(broker,pid);
    /* EVENT_WAIT: shared admission publication; the fixture alarm bounds loss. */
    while (atomic_load_explicit(&channel.state,memory_order_acquire)==MD_ENTRY_REQUEST) sched_yield();
    assert(atomic_load(&channel.state)==MD_ENTRY_RUNNING);
    assert(md_broker_task_active(broker,pid));
    if (queued_wake) {
        while (atomic_load_explicit(&queued_admission,memory_order_acquire)!=2) sched_yield();
        struct pollfd ready={.fd=md_fs_worker_fd(worker),.events=POLLIN};
        while (poll(&ready,1,0)==1) assert(!md_fs_worker_dispatch(worker));
        int stopped=0;
        assert(md_broker_native_borrow(broker,pid,&stopped)==-EBUSY);
        atomic_store_explicit(&queued_admission,3,memory_order_release);
        /* EVENT_WAIT: QUEUED itself wakes the borrower, before the retained
         * table turn or any guest syscall can supply another event. */
        assert(poll(&ready,1,5000)==1 && !md_fs_worker_dispatch(worker));
        assert(md_broker_native_borrow(broker,pid,&stopped)==1 && !stopped);
        md_broker_native_return(broker,pid);
        atomic_store(&queued_admission,0); queued_table=NULL;
    }
    assert(!md_broker_pending_events(broker));
    /* Event capture itself parks the admitted caller under the broker lock.
     * A separate park first would allow the worker to retire before capture. */
    assert(atomic_load(&channel.state)==MD_ENTRY_RUNNING && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    int terminal=!WIFSTOPPED(status) || (unsigned)status>>16==PTRACE_EVENT_EXIT;
    assert(md_broker_hold_event(broker,pid,terminal ? (SIGCHLD<<8)|0x7f : status,NULL)==1);
    if (terminal) {
        /* SIGKILL can replace a stopped boundary before the worker releases
         * its resources. Keep one event lease and publish only the terminal. */
        struct rusage usage={.ru_utime={.tv_sec=17}};
        assert(md_broker_hold_event(broker,pid,status,&usage)==1);
    }
    assert(md_broker_pending_events(broker));
    /* Publishing policy cannot release a kernel stop owned by retirement. */
    assert(!md_broker_task(broker,pid,MD_BROKER_COOPERATIVE,0,0,NULL,0));
    assert(md_broker_pending_events(broker));
    pid_t observed=0; int returned=0;
    while (!observed) {
        /* EVENT_WAIT: retirement publishes the exact stop before the competing
         * resource owner releases; timeout is a regression failure. */
        struct pollfd ready={.fd=md_fs_worker_fd(worker),.events=POLLIN};
        assert(poll(&ready,1,5000)==1);
        assert(!md_fs_worker_dispatch(worker));
        if (terminal) {
            struct rusage usage={.ru_utime={.tv_sec=23}};
            assert(md_broker_hold_event(broker,pid,status,&usage)==1);
        }
        int stopped=0;
        int borrowed=md_broker_native_borrow(broker,pid,&stopped);
        assert(borrowed==admission);
        /* Injection owns the held boundary until its registers are restored.
         * Publishing it early replays the old stop as an injected-call event. */
        if (borrowed==1) {
            assert(stopped && !md_broker_take_event(broker,&returned,NULL));
            assert(md_broker_pending_events(broker));
            md_broker_native_return(broker,pid);
        }
        struct rusage usage={0};
        observed=md_broker_take_event(broker,&returned,&usage);
        if (observed && terminal) assert(usage.ru_utime.tv_sec==23);
    }
    assert(observed==pid && returned==status && !md_broker_pending_events(broker));
    assert(!md_broker_task_active(broker,pid));
    assert(atomic_load(&channel.state)==MD_ENTRY_RESPONSE && channel.receipt==1
        && channel.outcome==MD_ENTRY_DECLINED);
    /* The stopped task cannot publish another ordinary call, but an owned
     * adapter may already have published a control/acknowledgement. Preserve
     * it for resume, including when a signal arrives before worker admission. */
    for (unsigned kind=MD_ENTRY_BUFFER_CONTROL;kind<=MD_ENTRY_NATIVE_REQUEST;++kind) {
        if (kind==MD_ENTRY_EXECUTION_BEGIN) continue;
        channel.sequence=2; channel.call.reserved=kind;
        atomic_store_explicit(&channel.state,MD_ENTRY_REQUEST,memory_order_release);
        assert(!md_broker_hold_event(broker,pid,status,NULL));
        assert(atomic_load(&channel.state)==MD_ENTRY_REQUEST && channel.receipt==1);
    }
    channel.call.reserved=MD_ENTRY_EXECUTION_BEGIN;
    assert(!md_broker_hold_event(broker,pid,status,NULL));
    assert(atomic_load(&channel.state)==MD_ENTRY_RESPONSE && channel.receipt==2
        && channel.outcome==MD_ENTRY_DECLINED);
    assert(md_fd_order_state(&owner)==MD_RESOURCE_ORDER_RUNNING && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    assert(!md_fd_order_complete(&owner) && !close(fd));
    md_broker_forget(broker,pid);
    assert(!md_fs_worker_stop(worker)); md_broker_destroy(broker);
    assert(!close(notification));
    md_task_registry_destroy(tasks); md_domain_release(resources.fs);
    md_fd_origins_release(resources.files); md_identity_release(&id);
    assert(md_test_open_fds()==before);
    puts("PASS stopped cooperative reservation: queued close retires without waiting for the stopped table owner or executing an effect");
}
static struct {
    struct md_namespace_broker *broker;
    struct md_fs_worker *worker;
    struct md_entry_channel channel;
    int listener,received,control,native,retained,handoff;
    pid_t owner;
} registration;
static void registration_control(pid_t pid,struct md_entry_channel *c) {
    assert(syscall(SYS_gettid)==registration.owner && pid==c->owner);
    assert((c->call.reserved==MD_ENTRY_BUFFER_CONTROL || c->call.reserved==MD_ENTRY_EFFECT_DONE)
        && atomic_load(&c->state)==MD_ENTRY_RUNNING);
    int stopped=0;
    assert(md_broker_native_borrow(registration.broker,pid,&stopped)==-EBUSY);
    if (registration.retained) return;
    if (registration.native && c->call.reserved==MD_ENTRY_BUFFER_CONTROL) {
        uint64_t args[6]={7,0,1,registration.native==2 ? (uint64_t)-1 : 0};
        md_broker_entry_effect(c,SYS_epoll_pwait,args,registration.native==2);
        assert(c->native_interruptible==(registration.native==2));
        assert(atomic_load(&c->control_awake)==(registration.native==1 ? MD_ENTRY_SCANNING : MD_ENTRY_UNWATCHED));
        return;
    }
    md_broker_entry_reply(registration.broker,c,MD_ENTRY_COMPLETED,0);
    if (registration.handoff) {
        /* The caller can publish and park before this callback retires.
         * No notification or resume will rescue its next request. */
        registration.handoff=0;
        assert(c->receipt==c->sequence && atomic_load(&c->state)==MD_ENTRY_RESPONSE);
        ++c->sequence;
        int unannounced=!md_entry_publish_request(c,MD_ENTRY_REQUEST);
        unsigned expected;
        assert(unannounced);
        assert(md_entry_prepare_reply_wait(c,0,&unannounced,&expected)==MD_REPLY_FUTEX);
        assert(expected==MD_ENTRY_REQUEST);
    }
}
static void registration_delegate(const struct seccomp_notif *request) {
    assert(request->data.nr==SYS_gettid && !registration.received++);
    struct md_entry_channel *c=&registration.channel;
    assert(!md_broker_task(registration.broker,request->pid,MD_BROKER_COOPERATIVE,0,0,NULL,1));
    assert(!md_broker_cooperative_bind(registration.broker,request->pid,c,1));
    struct seccomp_notif_resp reply={.id=request->id,.val=request->pid};
    assert(!ioctl(registration.listener,SECCOMP_IOCTL_NOTIF_SEND,&reply));
    /* Publish the next caller request while this delegated operation still
     * owns the task. Force the worker's pre-wait scan to precede retirement. */
    c->sequence=1; c->call.number=SYS_getuid;
    c->call.reserved=registration.control ? MD_ENTRY_BUFFER_CONTROL : MD_ENTRY_SYSCALL;
    atomic_store(&c->sleeping,1);
    atomic_store(&c->state,MD_ENTRY_REQUEST);
    md_broker_resumed(registration.broker,request->pid);
    if (registration.control) {
        struct md_entry_channel primer;
        if (registration.control==2) {
            assert(!md_broker_task(registration.broker,registration.owner,MD_BROKER_COOPERATIVE,0,0,NULL,1));
            assert(!md_broker_cooperative_bind(registration.broker,registration.owner,&primer,1));
            primer.sequence=1; primer.call.reserved=MD_ENTRY_BUFFER_CONTROL;
            atomic_store_explicit(&primer.state,MD_ENTRY_REQUEST,memory_order_release);
            md_broker_resumed(registration.broker,registration.owner);
        }
        assert(!!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN)==(registration.control==2));
        assert(!atomic_load(&c->control_awake));
        if (registration.control==2) {
            assert(atomic_load(&primer.state)==MD_ENTRY_RESPONSE && primer.receipt==1);
            md_broker_forget(registration.broker,registration.owner);
        }
    } else {
        /* EVENT_WAIT: worker acknowledges its park intent; alarm bounds failure. */
        while (atomic_load(&c->awake)) sched_yield();
    }
    assert(atomic_load(&c->state)==MD_ENTRY_REQUEST);
}
static void *registration_publish(void *unused) {
    (void)unused;
    struct md_entry_channel *c=&registration.channel;
    for (uint64_t sequence=4;sequence<132;++sequence) {
        c->sequence=sequence;
        atomic_store_explicit(&c->state,MD_ENTRY_REQUEST,memory_order_release);
        md_broker_resumed(registration.broker,c->owner);
        /* EVENT_WAIT: the control owner publishes this exact receipt; the
         * fixture alarm fails a lost wake across snapshot/park handoff. */
        while (atomic_load_explicit(&c->state,memory_order_acquire)!=MD_ENTRY_RESPONSE) sched_yield();
        assert(c->receipt==sequence && c->outcome==MD_ENTRY_COMPLETED);
    }
    return NULL;
}
static void registration_retirement(const char *store,int control) {
    unsigned before=md_test_open_fds();
    int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,sockets));
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) {
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
        close(sockets[0]);
        int fd=listener(SYS_gettid); send_listener(sockets[1],fd); close(fd);
        char byte;
        /* EVENT_WAIT: parent installs the broker, then retires the request. */
        assert(read(sockets[1],&byte,1)==1 && byte=='r');
        assert(syscall(SYS_gettid)==getpid());
        assert(read(sockets[1],&byte,1)==1 && byte=='c'); _exit(0);
    }
    close(sockets[1]); memset(&registration,0,sizeof(registration));
    registration.control=control; registration.owner=syscall(SYS_gettid);
    registration.listener=receive_listener(sockets[0]);
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-entry-retirement-%d",parent);
    assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&registration.worker));
    struct md_task_resources resources={.fs=md_domain_new(),.files=md_fd_origins_new(),
        .mounts=md_fs_worker_mounts(registration.worker)};
    assert(resources.fs && resources.files);
    struct md_identity identity=md_identity_new(0,0);
    assert(!md_task_registry_publish(tasks,child,child,&identity,&resources));
    registration.broker=md_broker_create(registration.worker,0,registration_delegate);
    md_broker_entry_handler(registration.broker,registration_control);
    md_broker_entry_target(registration.broker,parent);
    assert(registration.broker && !md_broker_task(registration.broker,child,MD_BROKER_READ,0,0,NULL,1));
    md_broker_listen(registration.broker,registration.listener);
    assert(write(sockets[0],"r",1)==1);
    while (!registration.received) {
        /* EVENT_WAIT: supervisor receives the delegated registration. */
        struct pollfd ready={md_fs_worker_fd(registration.worker),POLLIN,0};
        assert(poll(&ready,1,5000)==1 && !md_fs_worker_dispatch(registration.worker));
    }
    struct md_entry_channel *c=&registration.channel;
    assert(c->control_target==parent);
    for (;;) {
        if (control) md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN);
        unsigned state=atomic_load(&c->state);
        if (state==MD_ENTRY_RESPONSE) break;
        assert(state==MD_ENTRY_REQUEST || state==MD_ENTRY_RUNNING);
        const struct timespec bound={.tv_sec=5};
        /* EVENT_WAIT: retirement alone must wake the parked worker. No later
         * guest syscall or external event is allowed to rescue this request. */
        long r=syscall(SYS_futex,&c->state,FUTEX_WAIT,state,&bound,NULL,0);
        assert(!r || errno==EAGAIN || errno==EINTR);
    }
    assert(atomic_load(&c->state)==MD_ENTRY_RESPONSE && c->receipt==1
        && c->outcome==MD_ENTRY_COMPLETED && !c->result);
    if (control) for (unsigned update=0;update<2;++update) {
        enum md_entry_poll mode=update ? MD_ENTRY_READY_ONLY : MD_ENTRY_ALLOW_SPIN;
        assert(!atomic_load(&c->control_awake));
        int stopped=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f;
        assert(!md_broker_hold_event(registration.broker,child,stopped,NULL));
        c->sequence=update+2;
        atomic_store(&c->state,MD_ENTRY_REQUEST);
        assert(!md_broker_task(registration.broker,child,MD_BROKER_COOPERATIVE,0,0,NULL,0));
        md_broker_entry_wake(registration.broker,child);
        assert(!md_broker_entry_progress(registration.broker,mode));
        assert(atomic_load(&c->state)==MD_ENTRY_REQUEST);
        if (update) assert(!md_broker_task(registration.broker,child,MD_BROKER_COOPERATIVE,0,0,NULL,1));
        else md_broker_resumed(registration.broker,child);
        /* Resumption alone must target the supervisor, not the worker. */
        assert(md_broker_entry_progress(registration.broker,mode));
        assert(atomic_load(&c->state)==MD_ENTRY_RESPONSE && c->receipt==update+2
            && c->outcome==MD_ENTRY_COMPLETED && !c->result);
        /* A dispatched callback requires one resource-owner progress pass,
         * but an idle channel must not keep the supervisor spinning. */
        assert(!md_broker_entry_progress(registration.broker,mode));
    }
    if (control) {
        pthread_t publisher;
        assert(!pthread_create(&publisher,NULL,registration_publish,NULL));
        for (;;) {
            int progress=md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN);
            if (atomic_load_explicit(&c->state,memory_order_acquire)==MD_ENTRY_RESPONSE && c->receipt==131) break;
            if (progress) continue;
            /* EVENT_WAIT: either a cold enrollment or a retained hot request
             * wakes this owner; no new notification rescues a missed request. */
            struct pollfd ready={md_fs_worker_fd(registration.worker),POLLIN,0};
            assert(poll(&ready,1,5000)==1 && !md_fs_worker_dispatch(registration.worker));
        }
        assert(!pthread_join(publisher,NULL));
        for (unsigned blocking=0;blocking<2;++blocking) {
            registration.native=blocking+1;
            c->sequence=132+2*blocking; c->call.reserved=MD_ENTRY_BUFFER_CONTROL;
            assert(md_entry_publish_request(c,MD_ENTRY_REQUEST));
            md_broker_resumed(registration.broker,c->owner);
            assert(md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
            assert(atomic_load(&c->state)==MD_ENTRY_NATIVE && !atomic_load(&c->control_awake));
            assert(!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
            /* Completion after park must enroll the exact control owner,
             * whether the native operation blocked or returned immediately. */
            c->native.result=0; atomic_store(&c->native.state,MD_NATIVE_DONE);
            ++c->sequence; c->call.reserved=MD_ENTRY_EFFECT_DONE;
            assert(md_entry_publish_request(c,MD_ENTRY_REQUEST));
            md_broker_resumed(registration.broker,c->owner);
            assert(md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
            assert(atomic_load(&c->state)==MD_ENTRY_RESPONSE && c->receipt==c->sequence);
        }
        registration.native=0;
    }
    if (control==2) {
        for (unsigned i=0;i<128;++i) {
            c->sequence=136+i; c->call.reserved=MD_ENTRY_BUFFER_CONTROL;
            assert(md_entry_publish_request(c,MD_ENTRY_REQUEST));
            md_broker_entry_wake(registration.broker,INT_MAX);
            assert(!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
            md_broker_entry_wake(registration.broker,c->owner);
            md_broker_entry_wake(registration.broker,c->owner);
            assert(md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
            assert(c->receipt==136+i && atomic_load(&c->state)==MD_ENTRY_RESPONSE);
            md_broker_entry_wake(registration.broker,c->owner);
            assert(!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
        }
    }
    if (control) {
        registration.retained=1;
        ++c->sequence; c->call.reserved=MD_ENTRY_BUFFER_CONTROL;
        assert(md_entry_publish_request(c,MD_ENTRY_REQUEST));
        md_broker_resumed(registration.broker,c->owner);
        assert(md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
        assert(atomic_load(&c->state)==MD_ENTRY_RUNNING && !atomic_load(&c->control_awake));
        assert(!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
        registration.retained=0;
        md_broker_entry_reply(registration.broker,c,MD_ENTRY_COMPLETED,0);
        registration.handoff=1;
        uint64_t final=c->sequence+2;
        ++c->sequence;
        assert(md_entry_publish_request(c,MD_ENTRY_REQUEST));
        md_broker_resumed(registration.broker,c->owner);
        assert(md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
        /* A burst may hit its fairness bound between the two requests. */
        if (atomic_load(&c->state)==MD_ENTRY_REQUEST) assert(md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
        assert(atomic_load(&c->state)==MD_ENTRY_RESPONSE && c->receipt==final);
        assert(!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
    }
    assert(write(sockets[0],"c",1)==1); int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    /* A response releases the caller before worker retirement. Follow the
     * terminal event through the broker before releasing its channel. */
    int held=md_broker_hold_event(registration.broker,child,status,NULL);
    assert(held==0 || held==1);
    if (held) {
        int observed=-1;
        pid_t pid;
        while (!(pid=md_broker_take_event(registration.broker,&observed,NULL))) {
            struct pollfd ready={.fd=md_fs_worker_fd(registration.worker),.events=POLLIN};
            /* EVENT_WAIT: worker retirement publishes this child's exact exit. */
            assert(poll(&ready,1,5000)==1 && !md_fs_worker_dispatch(registration.worker));
        }
        assert(pid==child && observed==status);
    }
    md_broker_forget(registration.broker,child);
    md_broker_entry_wake(registration.broker,child);
    assert(!md_broker_entry_progress(registration.broker,MD_ENTRY_ALLOW_SPIN));
    assert(!md_fs_worker_stop(registration.worker)); md_broker_destroy(registration.broker);
    close(registration.listener); close(sockets[0]);
    md_task_registry_destroy(tasks); md_domain_release(resources.fs);
    md_fd_origins_release(resources.files); md_identity_release(&identity);
    assert(md_test_open_fds()==before);
    puts("PASS delegated retirement: published next request wakes after parked worker without another guest syscall");
}
static unsigned notification_attempts;
static long interrupted_notification(unsigned command) {
    assert(command==MD_ENTRY_WAKE);
    static const long replies[]={-EINTR,-EINTR,0,-EACCES,42};
    assert(notification_attempts<sizeof(replies)/sizeof(*replies));
    return replies[notification_attempts++];
}
static void direct_wake_transport(void) {
    notification_attempts=0;
    assert(!md_entry_notify_listener(interrupted_notification) && notification_attempts==3);
    assert(md_entry_notify_listener(interrupted_notification)==-EACCES && notification_attempts==4);
    assert(md_entry_notify_listener(interrupted_notification)==-EPROTO && notification_attempts==5);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        struct md_kernel_action ignored={.handler=(uintptr_t)SIG_IGN},restored;
        assert(!RAW4(rt_sigaction,MD_ENTRY_WAKE_SIGNAL,&ignored,0,8));
        uint64_t before,after;
        assert(!RAW4(rt_sigprocmask,SIG_SETMASK,0,&before,8));
        struct rlimit files,none;
        assert(!getrlimit(RLIMIT_NOFILE,&files));
        none=files; none.rlim_cur=0;
        assert(!setrlimit(RLIMIT_NOFILE,&none));
        assert(md_entry_wakeup_open()==-EMFILE);
        assert(!setrlimit(RLIMIT_NOFILE,&files));
        assert(!RAW4(rt_sigprocmask,SIG_SETMASK,0,&after,8) && before==after);
        assert(!RAW4(rt_sigaction,MD_ENTRY_WAKE_SIGNAL,0,&restored,8));
        assert(restored.handler==ignored.handler && !restored.mask && !restored.flags);
        int fd=md_entry_wakeup_open(); assert(fd>=0);
        const pid_t owner=getpid();
        pid_t sender=fork(); assert(sender>=0);
        if (!sender) {
            for (int i=1;i<=128;++i) assert(!md_entry_wakeup_send(owner,i));
            _exit(0);
        }
        unsigned received=0;
        while (received<128) {
            struct pollfd ready={fd,POLLIN,0};
            /* EVENT_WAIT: the exact native endpoint receives queued caller
             * hints; bounded failure catches coalescing or lost delivery. */
            assert(poll(&ready,1,5000)==1);
            int callers[32],count=md_entry_wakeup_read(fd,callers,32,NULL);
            assert(count>0);
            for (int i=0;i<count;++i) assert(callers[i]==(int)++received);
        }
        int status;
        assert(waitpid(sender,&status,0)==sender && WIFEXITED(status) && !WEXITSTATUS(status));
        int caller;
        assert(!md_entry_wakeup_read(fd,&caller,1,NULL));
        assert(md_entry_wakeup_send(INT_MAX,owner)==-ESRCH);
        struct rlimit previous,empty;
        assert(!getrlimit(RLIMIT_SIGPENDING,&previous));
        empty=previous; empty.rlim_cur=0;
        assert(!setrlimit(RLIMIT_SIGPENDING,&empty));
        assert(md_entry_wakeup_send(owner,owner)==-EAGAIN);
        assert(!setrlimit(RLIMIT_SIGPENDING,&previous));
        assert(!md_entry_wakeup_send(owner,owner));
        assert(md_entry_wakeup_read(fd,&caller,1,NULL)==1 && caller==owner);
        assert(!close(fd)); _exit(0);
    }
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS direct control wake: open rollback, queued identities, bounded reads, dead owner and queue exhaustion");
}
void md_test_namespace_broker(const char *root) {
    setbuf(stdout,NULL); alarm(60);
    direct_wake_transport();
    extern void md_test_notification_result(void);
    md_test_notification_result();
    assert(!mkdir(root,0700));
    char store[4096],native[4096];
    snprintf(store,sizeof(store),"%s/store",root); snprintf(native,sizeof(native),"%s/native",root);
    assert(!mkdir(native,0700));
    struct md_inode_store *s=NULL; assert(!md_inode_store_open(store,1,&s));
    assert(!md_inode_mkdir(s,-1,"/entries",0755));
    assert(!md_inode_mkdir(s,-1,"/native",0755));
    int directory=md_inode_open(s,-1,"/entries",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    int attached=open(native,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0 && attached>=0);
    for (unsigned i=0;i<96;++i) {
        char name[32]; snprintf(name,sizeof(name),"entry-%03u",i);
        int fd=md_inode_open(s,directory,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
        assert(fd>=0 && !close(fd));
        fd=openat(attached,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(fd>=0 && !close(fd));
    }
    md_inode_store_close(s);
    for (int cancelled=0;cancelled<2;++cancelled) {
        run(store,NULL,directory,cancelled);
        run(store,native,attached,cancelled);
        /* A native description without a guest bind uses the same cursor
         * publication contract, not an adapter replay after copying. */
        run(store,NULL,attached,cancelled);
    }
    assert(!close(directory) && !close(attached));
    for (int checked=0;checked<=1;++checked) {
        completed_result(store,SYS_fstat,checked,0,RESULT_REPLAY);
        completed_result(store,SYS_gettid,checked,0,RESULT_REPLAY);
        completed_result(store,SYS_gettid,checked,1,RESULT_REPLAY);
        completed_result(store,SYS_gettid,checked,1,RESULT_SELECTOR);
        completed_result(store,SYS_gettid,checked,1,RESULT_DISCARD);
    }
    open_replies(store,0);
    open_replies(store,1);
    managed_proc_reads(store,native);
    for (enum deferred_end end=DEFERRED_REPLY;end<=DEFERRED_REPLACE_READY;++end)
        for (int xattr=0;xattr<2;++xattr) deferred_operation_lifetime(store,xattr,end);
    stopped_queued_entry(store,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,1);
    stopped_queued_entry(store,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f,1);
    stopped_queued_entry(store,((SIGTRAP|0x80)<<8)|0x7f,1);
    stopped_queued_entry(store,(SIGCHLD<<8)|0x7f,-EBUSY);
    stopped_queued_entry(store,(SIGSEGV<<8)|0x7f,-EBUSY);
    stopped_queued_entry(store,(PTRACE_EVENT_STOP<<16)|(SIGSTOP<<8)|0x7f,-EBUSY);
    stopped_queued_entry(store,(PTRACE_EVENT_CLONE<<16)|(SIGTRAP<<8)|0x7f,-EBUSY);
    stopped_queued_entry(store,(PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f,-ESRCH);
    stopped_queued_entry(store,(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,-ESRCH);
    stopped_queued_entry(store,SIGKILL,-ESRCH);
    discovery(store); registration_retirement(store,0); registration_retirement(store,1);
    registration_retirement(store,2); alarm(0);
    puts("PASS broker directory notification ownership");
}
