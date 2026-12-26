#define _GNU_SOURCE
#include "seccomp_notify.h"
#include "fd_selector.h"
#include "notification_id.h"
#include "notification_result.h"
#include "received_fds.h"
#include "fs_wire.h"
#include "pid_namespace.h"
#include "task_resources.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void native_path_lifetime(void) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        };
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        int listener=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
        assert(listener>=0);
        char path[64]; snprintf(path,sizeof(path),"/proc/self/fd/%d",listener);
        int metadata=open(path,O_PATH|O_CLOEXEC); assert(metadata>=0);
        struct stat before,after;
        assert(!fstat(listener,&before)); assert(!close(listener));
        errno=0; assert(syscall(SYS_getppid)==-1 && errno==ENOSYS);
        assert(!fstat(metadata,&after) && before.st_dev==after.st_dev && before.st_ino==after.st_ino);
        assert(!close(metadata)); _exit(0);
    }
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS native listener oracle: O_PATH preserves metadata without retaining notification authority");
}

struct worker { struct md_control_file file; atomic_uint *seen; };
static long call(struct md_control_file file,unsigned command,void *data,size_t size,
        struct md_control_pending **pending) {
    return file.ops->ioctl_async(file.context,NULL,command,0,data,size,pending);
}
struct checked_cut { pid_t receiver; int channel, installed; };
static void interrupt_delivery(int signo) { (void)signo; }
static void cancel_installed(void *context,int listener,uint64_t id,int fd) {
    struct checked_cut *cut=context;
    assert(cut->installed==-1 && write(cut->channel,&fd,sizeof(fd))==sizeof(fd));
    cut->installed=fd;
    assert(!kill(cut->receiver,SIGUSR1));
    /* EVENT_WAIT: the exact receiver acknowledges EINTR and the installed
     * file before we attempt the now-stale physical reply. */
    char byte;
    assert(read(cut->channel,&byte,1)==1 && byte=='x');
    assert(!md_notification_retire(listener,id,fd));
}
enum delivery_cut { CHECKED_INSTALL, RECEIVER_INSTALL, SENDER_EXIT, TARGET_EXIT,
    LENT_REPLY, LENT_CLOSE, LENT_EXIT, ADMISSION_EXIT };
static void release_fixture(struct md_fd_object *object) { (void)object; }
static const struct md_fd_object_type typed_fixture={.destroy=release_fixture,.selectors=1U<<MD_FD_SELECTOR_EPOLL};
static int missing_coverage(void *context,unsigned selectors,int number) {
    (void)context;
    assert(selectors==typed_fixture.selectors && number>=-1);
    return 0;
}
static void receiver_install(int channel,int target,enum delivery_cut cut) {
    /* EVENT_WAIT: the first wait lends the receiver to the transfer. The
     * second wait returns the listener's reply. The fixture bounds both. */
    assert(syscall(SYS_getppid)==0);
    if (cut==TARGET_EXIT || cut==LENT_EXIT || cut==ADMISSION_EXIT) return;
    if (cut==LENT_REPLY) { assert(syscall(SYS_getppid)==49); return; }
    if (cut==LENT_CLOSE) { assert(syscall(SYS_getppid)==-1 && errno==ENOSYS); return; }
    struct pollfd ready={.fd=channel,.events=POLLIN};
    assert(poll(&ready,1,-1)==1 && (ready.revents&POLLIN));
    int fd; unsigned count; char byte;
    assert(md_fs_receive_fds(channel,&byte,1,&fd,1,&count)==1 && count==1);
    if (target>=0) {
        assert(dup3(fd,target,O_CLOEXEC)==target && !close(fd));
        fd=target;
    }
    assert(write(channel,&fd,sizeof(fd))==sizeof(fd));
    assert(syscall(SYS_getppid)==fd && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    assert(read(fd,&byte,1)==1 && byte=='x' && !close(fd));
}
static void delivery_cut(int fixed,enum delivery_cut stage) {
    int channel[2],data[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel) && !pipe2(data,O_CLOEXEC));
    assert(write(data[1],"x",1)==1 && !close(data[1]));
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    int listener=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
    assert(listener>=0);
    int receiver=stage!=CHECKED_INSTALL;
    if (!receiver) {
        /* No pending ID and no SEND flag: only an unknown ADDFD command
         * selects receiver staging. A real host denial must fail. */
        struct seccomp_notif_addfd probe={.srcfd=(unsigned)data[0]};
        assert(ioctl(listener,SECCOMP_IOCTL_NOTIF_ADDFD,&probe)==-1 && (errno==ENOENT || errno==EINVAL));
        receiver=errno==EINVAL;
        if (receiver) dprintf(STDOUT_FILENO,"Native ADDFD unavailable: staging receiver installation\n");
    }
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(channel[0]); close(listener);
        if (fixed) assert(dup3(channel[1],data[0],O_CLOEXEC)==data[0]);
        else close(data[0]);
        if (receiver) { receiver_install(channel[1],fixed ? data[0] : -1,stage); _exit(0); }
        struct sigaction action={.sa_handler=interrupt_delivery}; sigemptyset(&action.sa_mask);
        sigset_t set; sigemptyset(&set); sigaddset(&set,SIGUSR1);
        assert(!sigaction(SIGUSR1,&action,NULL) && !sigprocmask(SIG_UNBLOCK,&set,NULL));
        assert(syscall(SYS_getppid)==-1 && errno==EINTR);
        int fd; char byte;
        assert(read(channel[1],&fd,sizeof(fd))==sizeof(fd) && fcntl(fd,F_GETFD)==FD_CLOEXEC);
        assert(read(fd,&byte,1)==1 && !close(fd) && write(channel[1],&byte,1)==1);
        _exit(0);
    }
    close(channel[1]);
    struct seccomp_notif physical={0},message={0};
    assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&physical) && physical.pid==(unsigned)pid);
    struct checked_cut cut={pid,channel[0],-1};
    struct md_seccomp_notify *q=md_seccomp_notify_new(NULL); assert(q);
    struct md_control_file file=md_seccomp_notify_control(q);
    struct md_seccomp_notification_kernel kernel={.listener=listener,.id=physical.id,.borrowed=1,
        .files=md_fd_origins_new(),.receiver_installs=receiver,.wake_checked=receiver ? NULL : cancel_installed,.wait=&cut};
    if (stage==ADMISSION_EXIT) { kernel.receiver_installs=0; kernel.covered=missing_coverage; }
    struct md_seccomp_notification *request=NULL;
    assert(kernel.files && !md_seccomp_notify_begin_kernel(q,pid,NULL,&physical.data,&kernel,&request));
    struct md_control_pending *p=NULL;
    if (stage==LENT_CLOSE) assert(!md_seccomp_notification_lend(request));
    assert(!call(file,SECCOMP_IOCTL_NOTIF_RECV,&message,sizeof(message),&p));
    p->copied(p,0); p->dispose(p); p=NULL;
    if (stage==LENT_REPLY || stage==LENT_CLOSE || stage==LENT_EXIT) {
        if (stage!=LENT_CLOSE) assert(!md_seccomp_notification_lend(request));
        assert(md_seccomp_notification_lend(request)==-EBUSY);
        assert(!call(file,_IOR(SECCOMP_IOC_MAGIC,2,__u64),&message.id,sizeof(message.id),&p));
        assert(!call(file,_IOW(SECCOMP_IOC_MAGIC,2,__u64),&message.id,sizeof(message.id),&p));
        if (stage==LENT_EXIT) {
            md_seccomp_notification_release(request);
        } else {
            struct seccomp_notif_resp reply={.id=message.id,.val=49};
            if (stage==LENT_CLOSE) md_seccomp_notify_close(q);
            else assert(!call(file,SECCOMP_IOCTL_NOTIF_SEND,&reply,sizeof(reply),&p));
            struct seccomp_notif rearmed={0};
            assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&rearmed) && rearmed.pid==(unsigned)pid);
            assert(!md_seccomp_notification_rearm(request,0,rearmed.id));
            assert(md_seccomp_notification_rearm(request,0,rearmed.id)==-ENOENT);
            md_seccomp_notification_release(request);
        }
        assert(call(file,_IOR(SECCOMP_IOC_MAGIC,2,__u64),&message.id,sizeof(message.id),&p)==-ENOENT);
        assert(call(file,_IOW(SECCOMP_IOC_MAGIC,2,__u64),&message.id,sizeof(message.id),&p)==-ENOENT);
        int status; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
        md_seccomp_notify_close(q); md_seccomp_notify_release(q);
        md_fd_origins_release(kernel.files); close(listener); close(channel[0]); close(data[0]);
        return;
    }
    struct md_received_fds *source=NULL;
    assert(!md_received_fds_reserve(&source,1)); source->fds[source->count++]=data[0];
    struct md_fd_object typed,*origin=&typed;
    if (stage==ADMISSION_EXIT) {
        md_fd_object_init(&typed,&typed_fixture);
        assert(!md_received_fds_annotate(source,&origin,1));
        md_fd_object_release(&typed);
    }
    struct md_control_actor actor={.descriptor=source,.descriptor_number=data[0]};
    struct seccomp_notif_addfd add={.id=message.id,.srcfd=data[0],.newfd=fixed ? (unsigned)data[0] : 0U,
        .newfd_flags=O_CLOEXEC,.flags=SECCOMP_ADDFD_FLAG_SEND|(fixed ? SECCOMP_ADDFD_FLAG_SETFD : 0)};
    if (stage==SENDER_EXIT && !fixed) add.flags=0;
    struct md_fd_order blocked={0};
    if (stage==TARGET_EXIT) {
        assert(md_fd_order_begin(kernel.files,&blocked,NULL)==1);
        assert(!md_fd_order_start(&blocked));
    }
    long result=file.ops->ioctl_async(file.context,&actor,SECCOMP_IOCTL_NOTIF_ADDFD,0,&add,sizeof(add),&p);
    struct seccomp_notif_resp saved={0};
    if (!receiver) {
        assert(result>=0 && result==cut.installed && (!fixed || result==data[0]));
        p->dispose(p); p=NULL;
        assert(file.ops->ioctl_async(file.context,&actor,SECCOMP_IOCTL_NOTIF_ADDFD,0,&add,sizeof(add),&p)==-ENOENT && !p);
    } else {
        assert(result==MD_OPERATION_PENDING && p);
        if (blocked.table) {
            assert(p->interruption==MD_CONTROL_INTERRUPTIBLE);
            assert(p->resume(p,NULL,0)==MD_OPERATION_PENDING);
            assert(p->interruption==MD_CONTROL_INTERRUPTIBLE);
            assert(!md_fd_order_complete(&blocked));
        }
        assert(p->resume(p,NULL,0)==MD_OPERATION_PENDING);
        assert(p->interruption==MD_CONTROL_SETTLING);
        struct md_control_pending *other=NULL;
        assert(file.ops->ioctl_async(file.context,&actor,SECCOMP_IOCTL_NOTIF_ADDFD,0,&add,sizeof(add),&other)
            ==-EINPROGRESS && !other);
        md_received_fds_release(source); source=NULL;
        if (stage==SENDER_EXIT || (stage==ADMISSION_EXIT && fixed)) { p->dispose(p); p=NULL; }
        struct seccomp_notif_addfd transfer={0};
        if (stage==ADMISSION_EXIT) {
            unsigned required=0; int number=-2;
            const struct md_fd_order *turn=md_seccomp_notification_admission(request,&required,&number);
            assert(turn && turn->table==kernel.files && md_fd_order_state(turn)==MD_RESOURCE_ORDER_RUNNING);
            assert(required==typed_fixture.selectors && number==(fixed ? data[0] : -1));
            assert(!md_seccomp_notification_transfer(request,&transfer));
        } else {
            assert(md_seccomp_notification_transfer(request,&transfer)==1);
            assert(transfer.id==message.id && transfer.flags==add.flags && transfer.newfd==add.newfd
                && transfer.newfd_flags==O_CLOEXEC && fcntl(transfer.srcfd,F_GETFD)==FD_CLOEXEC);
        }
        struct md_fd_order next={0};
        assert(!md_fd_order_begin(kernel.files,&next,NULL));
        if (stage==TARGET_EXIT || stage==ADMISSION_EXIT) {
            int status; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
            if (stage==ADMISSION_EXIT && !fixed) {
                /* Admission succeeded, but no replacement kernel wait exists. */
                assert(!md_seccomp_notification_rearm(request,0,0));
                assert(!md_fd_origins_object(kernel.files,0,NULL));
            }
            md_seccomp_notification_release(request); request=NULL;
            result=-ENOENT;
        } else {
            int fd=transfer.srcfd;
            assert(md_fs_send_fds(channel[0],"f",1,&fd,1)==1);
            /* EVENT_WAIT: the receiver reports its actual slot and rearms
             * before we acknowledge publication against the new wait. */
            assert(read(channel[0],&fd,sizeof(fd))==sizeof(fd) && fd>=0 && (!fixed || fd==data[0]));
            struct seccomp_notif rearmed={0};
            assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&rearmed) && rearmed.pid==(unsigned)pid);
            assert(md_notification_validate(listener,physical.id)==-ENOENT);
            assert(!call(file,SECCOMP_IOCTL_NOTIF_ID_VALID,&message.id,sizeof(message.id),&other));
            assert(!md_seccomp_notification_result(request,&saved));
            assert(!md_seccomp_notification_rearm(request,fd,rearmed.id));
            assert(!md_seccomp_notification_transfer(request,&transfer));
            assert(md_seccomp_notification_rearm(request,fd,rearmed.id)==-ENOENT);
            if (!(add.flags&SECCOMP_ADDFD_FLAG_SEND)) {
                assert(!md_seccomp_notification_result(request,&saved));
                struct seccomp_notif_resp reply={.id=message.id,.val=fd};
                assert(!call(file,SECCOMP_IOCTL_NOTIF_SEND,&reply,sizeof(reply),&other));
            }
            result=fd;
        }
        /* Target retirement must not wait for the surviving ioctl owner. */
        assert(call(file,SECCOMP_IOCTL_NOTIF_ID_VALID,&message.id,sizeof(message.id),&other)==-ENOENT);
        assert(!file.ops->poll(q));
        assert(!md_fd_order_start(&next) && !md_fd_order_complete(&next));
        if (p) { assert(p->resume(p,NULL,0)==result); p->dispose(p); }
        assert(fcntl(data[0],F_GETFD)==-1 && errno==EBADF);
    }
    md_seccomp_notify_close(q);
    if (request) {
        assert(md_seccomp_notification_result(request,&saved)==1 && saved.val==result && !saved.error);
        int status; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    md_received_fds_release(source); md_seccomp_notification_release(request);
    md_fd_origins_release(kernel.files); md_seccomp_notify_release(q); close(listener); close(channel[0]);
}
static void *worker(void *context) {
    struct worker *w=context;
    for (unsigned i=0;i<64;++i) {
        struct seccomp_notif message={0}; struct md_control_pending *pending=NULL;
        assert(!call(w->file,SECCOMP_IOCTL_NOTIF_RECV,&message,sizeof(message),&pending));
        unsigned index=(unsigned)message.data.args[0]; assert(index<512);
        assert(atomic_fetch_add(&w->seen[index],1)==0);
        if (i&1) { pending->copied(pending,0); pending->dispose(pending); pending=NULL; }
        struct seccomp_notif_resp response={.id=message.id,.val=index+1};
        struct md_control_pending *send=NULL;
        assert(!call(w->file,SECCOMP_IOCTL_NOTIF_SEND,&response,sizeof(response),&send) && !send);
        if (pending) { pending->copied(pending,-EFAULT); pending->dispose(pending); }
    }
    return NULL;
}
static struct md_pid_identity *identity_in(struct md_pid_namespace *space,pid_t native) {
    struct md_pid_identity *id=NULL;
    assert(!md_pid_identity_prepare(space,&id));
    assert(!md_pid_identity_publish(id,native,native)); return id;
}
static void cancelled_before_receive(void) {
    struct md_seccomp_notify *q=md_seccomp_notify_new(NULL); assert(q);
    struct md_control_file file=md_seccomp_notify_control(q);
    const struct seccomp_data data={.nr=SYS_getpid};
    struct md_seccomp_notification *first=NULL,*second=NULL,*live=NULL;
    assert(!md_seccomp_notify_begin(q,101,NULL,&data,&first));
    assert(file.ops->poll(q)&POLLIN);
    md_seccomp_notification_release(first);
    assert(!file.ops->poll(q));
    assert(!md_seccomp_notify_begin(q,102,NULL,&data,&second));
    assert(!md_seccomp_notify_begin(q,103,NULL,&data,&live));
    md_seccomp_notification_release(second);
    /* A live request wins over stale admissions. Neither cancellation
     * authorizes POLLIN without a request, or a second delivery of it. */
    for (unsigned i=0;i<4;++i) {
        struct md_control_pending *pending=NULL; struct seccomp_notif msg={0};
        long result=call(file,SECCOMP_IOCTL_NOTIF_RECV,&msg,sizeof(msg),&pending);
        assert(pending);
        if (!i) {
            assert(!result && msg.pid==103);
            pending->copied(pending,0);
            md_seccomp_notification_release(live);
        } else {
            assert(result==(i<=2 ? -ENOENT : MD_OPERATION_PENDING));
            assert(!msg.id && !file.ops->poll(q));
        }
        pending->dispose(pending);
    }
    md_seccomp_notify_close(q); md_seccomp_notify_release(q);
    puts("PASS queued cancellation: live request first, one ENOENT per withdrawal and no phantom readiness");
}
static void notification_pid_views(void) {
    struct md_pid_namespace *parent=md_pid_namespace_new(NULL,NULL);
    struct md_pid_namespace *child=md_pid_namespace_new(parent,NULL);
    struct md_pid_namespace *sibling=md_pid_namespace_new(NULL,NULL);
    assert(parent && child && sibling);
    struct md_pid_identity *outer=identity_in(parent,100),*source=identity_in(child,101);
    struct md_pid_identity *inner=identity_in(child,102),*other=identity_in(sibling,103);
    struct md_pid_identity *readers[]={NULL,outer,inner,other};
    const unsigned expected[]={101,2,1,0};
    struct md_seccomp_notify *q=md_seccomp_notify_new(NULL); assert(q);
    struct md_control_file file=md_seccomp_notify_control(q);
    struct md_seccomp_notification *request=NULL;
    const struct seccomp_data data={.nr=SYS_getpid,.instruction_pointer=0x1234,.args={17,18,19,20,21,22}};
    assert(!md_seccomp_notify_begin(q,101,source,&data,&request));
    for (unsigned i=0;i<4;++i) {
        struct md_task_resources resources={.pid=readers[i]};
        struct md_control_actor actor={.resources=&resources};
        struct md_control_pending *pending=NULL; struct seccomp_notif received={0};
        assert(!file.ops->ioctl_async(file.context,&actor,SECCOMP_IOCTL_NOTIF_RECV,0,
            &received,sizeof(received),&pending));
        assert(received.pid==expected[i] && !memcmp(&received.data,&data,sizeof(data)));
        pending->copied(pending,-EFAULT); pending->dispose(pending);
    }
    md_seccomp_notification_release(request); request=NULL;
    struct md_task_resources resources={.pid=inner};
    struct md_control_actor actor={.resources=&resources};
    struct md_control_pending *pending=NULL; struct seccomp_notif received={0};
    /* The failed copy requeued a live request before its cancellation. */
    assert(call(file,SECCOMP_IOCTL_NOTIF_RECV,&received,sizeof(received),&pending)==-ENOENT);
    pending->dispose(pending); pending=NULL;
    assert(file.ops->ioctl_async(file.context,&actor,SECCOMP_IOCTL_NOTIF_RECV,0,
        &received,sizeof(received),&pending)==MD_OPERATION_PENDING);
    resources.pid=other;
    assert(!md_seccomp_notify_begin(q,101,source,&data,&request));
    md_pid_identity_reap(source); md_pid_identity_release(source);
    assert(!pending->resume(pending,&received,sizeof(received)) && received.pid==1);
    pending->copied(pending,0); pending->dispose(pending);
    md_seccomp_notification_release(request); md_seccomp_notify_close(q); md_seccomp_notify_release(q);
    md_pid_identity_release(outer); md_pid_identity_release(inner); md_pid_identity_release(other);
    md_pid_namespace_release(child); md_pid_namespace_release(parent); md_pid_namespace_release(sibling);
    puts("PASS notification PID views: native, ancestor, child, invisible sibling and retained receiver namespace");
}
void md_test_seccomp_notify(void) {
    native_path_lifetime();
    const struct { enum delivery_cut stage; int fixed; } cases[]={
        {CHECKED_INSTALL,0},{CHECKED_INSTALL,1},{RECEIVER_INSTALL,0},
        {SENDER_EXIT,0},{SENDER_EXIT,1},{TARGET_EXIT,1},
        {LENT_REPLY,0},{LENT_CLOSE,0},{LENT_EXIT,0},{ADMISSION_EXIT,0},{ADMISSION_EXIT,1}
    };
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        pid_t driver=fork(); assert(driver>=0);
        if (!driver) { delivery_cut(cases[i].fixed,cases[i].stage); _exit(0); }
        int status; assert(waitpid(driver,&status,0)==driver && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    puts("PASS listener ADDFD: fresh and fixed slots, receiver rearm, sender and target exit, stale IDs");
    cancelled_before_receive();
    notification_pid_views();
    struct md_seccomp_notify *q=md_seccomp_notify_new(NULL); assert(q);
    struct md_seccomp_notification *requests[512]={0};
    atomic_uint seen[512];
    for (unsigned i=0;i<512;++i) {
        atomic_init(&seen[i],0);
        assert(!md_seccomp_notify_begin(q,i+1,NULL,&(struct seccomp_data){.nr=SYS_getpid,.args={i}},&requests[i]));
    }
    struct worker w={.file=md_seccomp_notify_control(q),.seen=seen};
    pthread_t workers[8];
    for (unsigned i=0;i<8;++i) assert(!pthread_create(&workers[i],NULL,worker,&w));
    for (unsigned i=0;i<8;++i) assert(!pthread_join(workers[i],NULL));
    for (unsigned i=0;i<512;++i) {
        struct seccomp_notif_resp result;
        assert(atomic_load(&seen[i])==1 && md_seccomp_notification_result(requests[i],&result)==1);
        assert(result.val==i+1 && !result.error && !result.flags);
        md_seccomp_notification_release(requests[i]);
    }
    assert(w.file.ops->poll(w.file.context)==0);
    md_seccomp_notify_active(q,0);
    assert(w.file.ops->poll(w.file.context)==POLLHUP);
    md_seccomp_notify_close(q); md_seccomp_notify_release(q);
    for (unsigned order=0;order<3;++order) {
        q=md_seccomp_notify_new(NULL); assert(q);
        struct md_control_file file=md_seccomp_notify_control(q);
        struct md_seccomp_notification *request=NULL;
        assert(!md_seccomp_notify_begin(q,1,NULL,&(struct seccomp_data){.nr=SYS_getpid},&request));
        struct seccomp_notif received={0}; struct md_control_pending *pending=NULL;
        assert(!call(file,SECCOMP_IOCTL_NOTIF_RECV,&received,sizeof(received),&pending));
        if (order==0) md_seccomp_notification_release(request);
        if (order==1) { md_seccomp_notify_close(q); md_seccomp_notify_release(q); }
        pending->copied(pending,-EFAULT); pending->dispose(pending);
        if (order!=1) { md_seccomp_notify_close(q); md_seccomp_notify_release(q); }
        if (order!=0) md_seccomp_notification_release(request);
    }
    puts("PASS virtual notifications: eight concurrent receivers, 512 exact replies, SEND/copy-ack races, cancellation and filter-user HUP");
}
#ifdef MD_NOTIFY_TEST_MAIN
int main(void) { md_test_seccomp_notify(); return 0; }
#endif
