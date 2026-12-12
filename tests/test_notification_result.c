#include "notification_result.h"
#include "fd_channel.h"
#include "fd_inbox.h"
#include "guest_execution.h"
#include "private_fd_delivery.h"
#include "watch_broker.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int listener=-1, install_error, valid_error, send_error, interrupted, expired, sends, installs, released, split;
static struct { int attempts, plain, replies, atomic_error, plain_error, reply_error; uint64_t id; } private_io;
static struct { int attempts, first, second; } watch_io;
int __real_ioctl(int,unsigned long,...);
int __wrap_ioctl(int fd,unsigned long request,...) {
    va_list args; va_start(args,request);
    void *argument=va_arg(args,void *); va_end(args);
    if (fd==-3) {
        struct seccomp_notif_resp *r=argument;
        assert(request==SECCOMP_IOCTL_NOTIF_SEND && r->id==37 && !r->error);
        if (++watch_io.attempts==1) {
            assert(r->flags==SECCOMP_USER_NOTIF_FLAG_CONTINUE && !r->val);
            errno=watch_io.first;
        } else {
            assert(watch_io.attempts==2 && !r->flags && r->val==MD_WATCH_TASK_AFFINE);
            errno=watch_io.second;
        }
        return errno ? -1 : 0;
    }
    if (fd==-2) {
        if (request==SECCOMP_IOCTL_NOTIF_ADDFD) {
            struct seccomp_notif_addfd *a=argument;
            assert(a->id==private_io.id && a->srcfd==7 && a->newfd==4 && a->newfd_flags==O_CLOEXEC);
            if (a->flags==(SECCOMP_ADDFD_FLAG_SETFD|SECCOMP_ADDFD_FLAG_SEND)) {
                ++private_io.attempts; errno=private_io.atomic_error;
            } else {
                assert(a->flags==SECCOMP_ADDFD_FLAG_SETFD);
                ++private_io.plain; errno=private_io.plain_error;
            }
            return errno ? -1 : 4;
        }
        struct seccomp_notif_resp *r=argument;
        assert(request==SECCOMP_IOCTL_NOTIF_SEND && r->id==private_io.id && r->val==4 && !r->error && !r->flags);
        ++private_io.replies; errno=private_io.reply_error; return errno ? -1 : 0;
    }
    if (fd!=listener) return __real_ioctl(fd,request,argument);
    if (request==_IOR(SECCOMP_IOC_MAGIC,2,__u64)) {
        if (interrupted) { --interrupted; errno=EINTR; return -1; }
        if (valid_error) { errno=valid_error; return -1; }
        errno=ENOENT; return expired ? -1 : 0;
    }
    if (request==SECCOMP_IOCTL_NOTIF_ADDFD) {
        ++installs;
        struct seccomp_notif_addfd *add=argument;
        assert(add->flags==(split ? 0U : SECCOMP_ADDFD_FLAG_SEND));
        errno=install_error; return install_error ? -1 : 42;
    }
    assert(request==SECCOMP_IOCTL_NOTIF_SEND);
    if (send_error) { ++sends; errno=send_error; return -1; }
    ++sends; errno=ENOENT; return expired ? -1 : 0;
}
static void release(struct md_fd_object *object) { (void)object; ++released; }
static void private_inbox(void) {
    uint64_t name;
    int file=open("/proc/self/status",O_RDONLY|O_CLOEXEC);
    assert(file>=0 && lseek(file,3,SEEK_SET)==3);
    int inbox=md_fd_inbox_open(&name);
    assert(inbox>=0 && md_fd_inbox_offer(name,getpid()+1,file)==-EACCES);
    assert(!close(inbox));
    assert(md_fd_inbox_open(&name)==inbox && !md_fd_inbox_offer(name,getpid(),file));
    assert(md_fd_inbox_take(inbox,getpid()+1)==-EACCES);
    assert(md_fd_inbox_open(&name)==inbox && !md_fd_inbox_offer(name,getpid(),file));
    assert(!close(inbox)); /* Cancel after queueing but before installation. */
    assert(md_fd_inbox_open(&name)==inbox && !md_fd_inbox_offer(name,getpid(),file));
    int installed=md_fd_inbox_take(inbox,getpid());
    assert(installed==inbox && fcntl(installed,F_GETFD)==FD_CLOEXEC);
    assert(lseek(installed,0,SEEK_CUR)==3 && lseek(installed,1,SEEK_SET)==1);
    assert(lseek(file,0,SEEK_CUR)==1);
    assert(!close(installed) && !close(file));
}
static void watch_delivery(void) {
    struct md_watch_broker *broker=md_watch_broker_create(NULL); assert(broker);
    struct seccomp_notif q={.id=37,.data={.nr=SYS_ioctl,.args={7,FIONBIO}}};
    const struct { int first,second,result; } cases[]={
        {0,0,0},{ENOENT,0,0},{EPERM,0,-EPERM},{EACCES,0,-EACCES},
        {EINVAL,0,0},{EINVAL,ENOENT,0},{EINVAL,EINVAL,-EINVAL}
    };
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        watch_io.attempts=0; watch_io.first=cases[i].first; watch_io.second=cases[i].second;
        assert(md_watch_broker_submit(broker,NULL,-3,&q,-1)==cases[i].result);
        assert(watch_io.attempts==(cases[i].first==EINVAL ? 2 : 1));
    }
    md_watch_broker_destroy(broker);
}
static void private_delivery(void) {
    struct md_private_fd_delivery p={0};
    struct seccomp_notif_addfd add={.id=1,.srcfd=7,.newfd=4,.newfd_flags=O_CLOEXEC,
        .flags=SECCOMP_ADDFD_FLAG_SETFD|SECCOMP_ADDFD_FLAG_SEND};
    int split=0;
    private_io.id=add.id;
    assert(md_private_fd_publish(&p,&split,1,-2,add)==4 && !split && !p.step);
    private_io.atomic_error=EACCES;
    assert(md_private_fd_publish(&p,&split,1,-2,add)==-EACCES && !split);
    assert(private_io.attempts==2 && !private_io.plain && !private_io.replies);
    private_io.atomic_error=EINVAL; private_io.plain_error=EACCES;
    assert(md_private_fd_publish(&p,&split,1,-2,add)==-EACCES && !split && !p.step);
    private_io.plain_error=0; private_io.reply_error=ENOENT;
    assert(md_private_fd_publish(&p,&split,1,-2,add)==-ENOENT && split && p.step==1);
    private_io.id=++add.id; private_io.reply_error=0;
    assert(md_private_fd_publish(&p,&split,2,-2,add)==-EPROTO);
    assert(md_private_fd_publish(&p,&split,1,-2,add)==4 && !p.step);
    assert(private_io.attempts==4 && private_io.plain==2 && private_io.replies==2);
    split=0; private_io.plain_error=EINVAL;
    assert(md_private_fd_publish(&p,&split,1,-2,add)==-EINVAL && !split && !p.step);
}
static void channel_delivery(struct md_fd_origins *files) {
    struct md_fd_channel *channel=NULL,*published=NULL;
    assert(!md_fd_channel_new(&channel));
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    for (split=0;split<=1;++split) {
        int number=-1,confirmed=0,old_installs=installs,old_sends=sends;
        struct md_fd_channel_gate gate={.notification=50,.listener=listener,.checked=split};
        install_error=EMFILE;
        assert(md_fd_channel_admit(channel,files,&number,&confirmed,&gate)==-EMFILE && number==-1);
        assert(md_fd_channel_admit(channel,files,&number,&confirmed,NULL)==-ENODATA);
        install_error=0; expired=1;
        assert(md_fd_channel_admit(channel,files,&number,&confirmed,&gate)==42 && number==42);
        int slot=-1;
        assert(!md_fd_origins_channel(files,&slot,&published) && published==channel && slot==number);
        md_fd_channel_release(published); published=NULL;
        expired=0; ++gate.notification;
        assert(md_fd_channel_admit(channel,files,&number,&confirmed,NULL)==(split ? 42 : -ENODATA));
        assert(md_fd_channel_admit(channel,files,&number,&confirmed,&gate)==(split ? 42 : -EPERM));
        assert(installs==old_installs+2 && sends==old_sends+2*split);
        assert(!md_fd_origins_close_range(files,number,number,0));
    }
    split=0;
    assert(!md_fd_order_complete(&turn));
    md_fd_channel_release(channel);
}
void md_test_notification_result(void) {
    watch_delivery();
    private_inbox();
    private_delivery();
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_object origin;
    const struct md_fd_object_type type={.destroy=release};
    md_fd_object_init(&origin,&type);
    int source=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(source>=0);
    listener=dup(source); assert(listener>=0);
    struct seccomp_data call={.nr=SYS_openat,.instruction_pointer=0x1000,.args={1,2,3,4,5,6}};
    struct seccomp_notif pending={.id=17,.pid=42,.data=call},next=pending;
    next.id=18;
    assert(md_notification_rebind(listener,&pending,&next)==-EBUSY && pending.id==17);
    valid_error=EBADF;
    assert(md_notification_rebind(listener,&pending,&next)==-EBADF && pending.id==17);
    valid_error=0;
    expired=1;
    for (unsigned i=0;i<10;++i) {
        struct seccomp_notif wrong=next;
        if (i<6) wrong.data.args[i]^=1;
        else if (i==6) ++wrong.pid;
        else if (i==7) ++wrong.data.nr;
        else if (i==8) ++wrong.data.arch;
        else ++wrong.data.instruction_pointer;
        assert(md_notification_rebind(listener,&pending,&wrong)==-EINVAL && pending.id==17);
    }
    assert(md_notification_rebind(listener,&pending,&pending)==-EINVAL && pending.id==17);
    interrupted=1;
    assert(!md_notification_rebind(listener,&pending,&next) && pending.id==18 && !sends && !installs);
    assert(!interrupted);
    const int errors[]={0,ENOENT,EINPROGRESS,EBADF};
    for (unsigned i=0;i<sizeof(errors)/sizeof(*errors);++i) {
        expired=0; send_error=errors[i];
        assert(md_notification_retire(listener,19,123)==(i==0 ? 1 : i==3 ? -EBADF : 0));
    }
    assert(sends==4 && !installs); sends=0; send_error=0;
    expired=0;
    struct md_notification_result result={0};
    assert(!md_notification_result_queued(&result));
    assert(!md_notification_result_fd(&result,&call,files,source,&origin,O_CLOEXEC));
    assert(!md_notification_result_queued(&result));
    assert(md_notification_result_matches(&result,&call));
    for (unsigned i=0;i<6;++i) {
        call.args[i]^=1; assert(!md_notification_result_matches(&result,&call)); call.args[i]^=1;
    }
    install_error=ESRCH; expired=1;
    assert(md_notification_result_offer(&result,listener,1,NULL)==MD_NOTIFICATION_CANCELLED);
    assert(!result.delivered && result.source==source && !sends);
    install_error=0; expired=0;
    assert(md_notification_result_offer(&result,listener,2,NULL)==MD_NOTIFICATION_DELIVERED);
    assert(!md_notification_result_queued(&result));
    assert(result.value==42 && installs==2 && !sends);
    struct md_fd_object *published=md_fd_origins_object(files,42,NULL);
    assert(published==&origin); md_fd_object_release(published);
    assert(!md_notification_result_clear(&result));
    assert(!md_fd_origins_close_range(files,42,42,0));

    assert(!md_notification_result_fd(&result,&call,files,source,&origin,0));
    install_error=EMFILE;
    assert(md_notification_result_offer(&result,listener,3,NULL)==MD_NOTIFICATION_STATUS);
    assert(result.value==-EMFILE && !sends && installs==3);
    expired=1;
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_CANCELLED);
    expired=0;
    assert(md_notification_result_offer(&result,listener,4,NULL)==MD_NOTIFICATION_STATUS);
    assert(installs==3);
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_DELIVERED && result.value==-EMFILE);
    assert(!md_notification_result_clear(&result));

    struct md_fd_order busy={0};
    assert(md_fd_order_begin(files,&busy,NULL)==1 && !md_fd_order_start(&busy));
    assert(!md_notification_result_fd(&result,&call,files,source,&origin,0));
    install_error=0;
    assert(md_notification_result_offer(&result,listener,5,NULL)==MD_NOTIFICATION_WAIT);
    assert(md_notification_result_queued(&result));
    expired=1;
    assert(md_notification_result_progress(&result)==MD_NOTIFICATION_CANCELLED);
    assert(!md_notification_result_queued(&result));
    expired=0;
    assert(md_notification_result_offer(&result,listener,6,NULL)==MD_NOTIFICATION_WAIT);
    assert(md_notification_result_queued(&result));
    assert(!md_notification_result_clear(&result) && !md_fd_order_complete(&busy));
    assert(!md_notification_result_queued(&result));
    assert(installs==3 && sends==2 && !released && fcntl(source,F_GETFD)>=0);
    assert(!md_notification_result_status(&result,&call,-ENOENT));
    expired=1;
    assert(md_notification_result_offer(&result,listener,7,NULL)==MD_NOTIFICATION_STATUS);
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_CANCELLED);
    assert(result.active && !result.pending && !result.delivered && result.value==-ENOENT);
    expired=0;
    assert(md_notification_result_offer(&result,listener,8,NULL)==MD_NOTIFICATION_STATUS);
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_DELIVERED);
    assert(result.value==-ENOENT && installs==3 && sends==4);
    assert(!md_notification_result_clear(&result));
    split=1;
    assert(!md_notification_result_fd(&result,&call,files,source,&origin,O_CLOEXEC));
    result.checked_install=1;
    assert(md_notification_result_offer(&result,listener,9,NULL)==MD_NOTIFICATION_STATUS);
    assert(result.installed && !result.delivered && installs==4);
    published=md_fd_origins_object(files,42,NULL);
    assert(published==&origin); md_fd_object_release(published);
    expired=1;
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_CANCELLED);
    long value=-1;
    assert(md_notification_result_outcome(&result,&value)==MD_RESULT_INSTALLED && value==42);
    /* A peer takes the table turn between the effect and the retried reply.
     * The old result is a number, not authority to touch the slot again. */
    assert(!md_fd_origins_close_range(files,42,42,0));
    struct md_fd_object replacement;
    struct md_fd_origin_update replace={0};
    md_fd_object_init(&replacement,&type);
    assert(!md_fd_origins_prepare_object(files,&replacement,0,&replace));
    md_fd_origins_finish(&replace,42);
    expired=0;
    assert(md_notification_result_offer(&result,listener,10,NULL)==MD_NOTIFICATION_STATUS);
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_DELIVERED && installs==4);
    assert(md_notification_result_outcome(&result,&value)==MD_RESULT_INSTALLED && value==42);
    assert(!md_notification_result_clear(&result));
    published=md_fd_origins_object(files,42,NULL);
    assert(published==&replacement); md_fd_object_release(published);
    assert(!md_fd_origins_close_range(files,42,42,0));
    md_fd_object_release(&replacement);
    assert(!md_notification_result_fd(&result,&call,files,source,&origin,0));
    result.checked_install=1;
    install_error=EACCES;
    assert(md_notification_result_offer(&result,listener,11,NULL)==MD_NOTIFICATION_STATUS);
    assert(!result.installed && result.value==-EACCES && installs==5);
    expired=1;
    assert(md_notification_result_reply(&result)==MD_NOTIFICATION_CANCELLED);
    assert(md_notification_result_outcome(&result,NULL)==MD_RESULT_NO_REPLY);
    assert(!md_notification_result_clear(&result));
    split=expired=install_error=0;
    channel_delivery(files);
    md_fd_object_release(&origin); assert(released==2);
    md_fd_origins_release(files);
    assert(!close(listener) && !close(source)); listener=-1;
    puts("PASS notification result: exact cancelled-token replacement, queued ESRCH cancellation, retained FD, explicit scalar reply, retry and ownership");
}
