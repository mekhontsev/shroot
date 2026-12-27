#define _GNU_SOURCE
#include "fd_selector.h"
#include "fs_mount_internal.h"
#include "test_fd_accounting.h"
#include "test_fd_capacity.h"
#include "test_resource_allocation.h"
#include "task_resources.h"
#include "task_registry.h"
#include "test_registry_peer.h"
#include "event_wait.h"
#include "fd_mutation.h"
#include "fd_range.h"
#include "fd_exchange.h"
#include "fd_delivery.h"
#include "fd_receipt.h"
#include "fd_channel.h"
#include "fd_inbox.h"
#include "fd_native_pin.h"
#include "fd_view.h"
#include "descriptor_inode.h"
#include "fd_return.h"
#include "received_fds.h"
#include "fd_messages.h"
#include "control_file.h"
#include "signal_origin.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/close_range.h>
#include <unistd.h>

static int retired_gone(pid_t pid) { return pid==20003; }
static void task_reaped_sender(void) {
    uint32_t limit=md_user_namespace_limit(NULL,MD_USER_NAMESPACES);
    assert(!md_user_namespace_set_limit(NULL,MD_USER_NAMESPACES,1));
    for (unsigned namespaced=0;namespaced<2;++namespaced) for (unsigned reuse=0;reuse<2;++reuse) {
        struct md_task_registry *r=md_task_registry_create(); assert(r);
        struct md_identity id=md_identity_new(1000,1000);
        id.user_namespace=md_user_namespace_new(NULL,1000,1000,0,UINT64_MAX); assert(id.user_namespace);
        struct md_task_resources resources; assert(!md_resources_init(&resources,NULL));
        if (namespaced) {
            struct md_pid_namespace *space=md_pid_namespace_new(NULL,id.user_namespace); assert(space);
            assert(!md_pid_identity_prepare(space,&resources.pid));
            assert(!md_pid_identity_publish(resources.pid,20003,20003));
            md_pid_namespace_release(space);
        }
        assert(!md_task_registry_publish(r,20003,20003,&id,&resources));
        md_pid_identity_exit(resources.pid);
        md_task_registry_retire(r,20003,20002,&id);
        assert(!md_resources_release(&resources)); md_identity_release(&id);
        assert(!md_user_namespace_new(NULL,1000,1000,0,UINT64_MAX) && errno==ENOSPC);
        allocation_budget=0;
        md_task_registry_reap_deferred(r,20003);
        assert(!!md_task_registry_retired(r,20003).identity==namespaced);
        allocation_budget=-1;
        md_task_registry_reap_deferred(r,20003);
        md_task_registry_reap_deferred(r,20003);
        assert(!md_task_registry_retired(r,20003).identity);
        assert(md_task_registry_retired(r,20003).parent==20002);
        struct md_task_credentials credentials; struct md_task_snapshot proc;
        assert(md_task_registry_credentials(r,20003,&credentials)==-ESRCH);
        assert(md_task_registry_proc(r,20003,&proc)==-ESRCH);
        assert(md_task_registry_probe(r,20003,0,&proc)==-ESTALE);
        struct md_user_namespace *next=md_user_namespace_new(NULL,1000,1000,0,UINT64_MAX); assert(next);
        md_user_namespace_release(next);
        siginfo_t info={.si_signo=SIGCHLD,.si_code=CLD_EXITED};
        info.si_pid=20003; info.si_uid=10647; info.si_status=7;
        struct md_signal_origin origin;
        assert(md_task_registry_signal_origin(r,&info,&origin));
        assert(md_signal_origin_matches(&origin,&info) && origin.uid==1000 && origin.count==namespaced);
        if (namespaced) assert(origin.numbers[0].number==1);
        if (reuse) {
            id=md_identity_new(2000,2000);
            assert(!md_task_registry_publish(r,20003,20003,&id,NULL));
            assert(md_task_registry_signal_origin(r,&info,&origin) && origin.uid==2000 && !origin.count);
            md_identity_release(&id);
        } else {
            allocation_budget=0; md_task_registry_collect(r,retired_gone); allocation_budget=-1;
            assert(!md_task_registry_signal_origin(r,&info,&origin));
        }
        assert(!md_task_registry_has_retired(r)); md_task_registry_destroy(r);
    }
    assert(!md_user_namespace_set_limit(NULL,MD_USER_NAMESPACES,limit));
    puts("PASS reaped sender: released namespace quotas, unpinned PID values, proc/credential retirement, allocation failure and PID reuse");
}
void test_task_registry_exit(void) {
    unsigned before=md_test_open_fds();
    struct md_task_registry *registry=md_task_registry_create(); assert(registry);
    struct md_task_resources resources; assert(!md_resources_init(&resources,NULL));
    struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL); assert(space);
    assert(!md_pid_identity_prepare(space,&resources.pid));
    assert(!md_pid_identity_publish(resources.pid,20003,20003));
    struct md_pid_identity *pid=md_pid_identity_retain(resources.pid);
    struct md_identity id=md_identity_new(2000,2000);
    struct md_process_limits limits; assert(!md_process_limits_read(&limits));
    limits.nproc=(struct rlimit){2,2};
    struct md_process_member *account=md_process_member_new(&id,&limits), *child=NULL;
    assert(account && !md_process_member_fork(account,&id,0,&resources.process));
    assert(!md_task_registry_publish(registry,20003,20003,&id,&resources));
    struct md_task_credentials observed;
    struct md_task_snapshot retained,reused;
    allocation_budget=0;
    assert(md_task_registry_read(registry,20003,0,&retained)==-ENOMEM && !retained.owner);
    assert(!md_task_registry_credentials(registry,20003,&observed));
    assert(observed.group==20003 && !observed.retired && observed.identity.uid.effective==2000);
    md_task_credentials_release(&observed);
    allocation_budget=-1;
    assert(!md_task_registry_read(registry,20003,0,&retained));
    allocation_budget=0;
    assert(!md_task_registry_read(registry,20003,0,&reused));
    assert(retained.owner && reused.owner==retained.owner);
    md_task_snapshot_release(&reused);
    allocation_budget=-1;
    id.uid.effective=1234;
    struct md_cgroup_member *member=resources.cgroup;
    allocation_budget=0;
    assert(md_pid_identity_exit(pid));
    md_task_registry_retire(registry,20003,0,&id);
    md_task_registry_forget(registry,20003);
    struct md_task_snapshot live;
    assert(md_task_registry_read(registry,20003,0,&live)==-ESRCH);
    assert(md_task_registry_probe(registry,20003,0,&live)==-ESTALE);
    struct md_task_retired_view retired=md_task_registry_retired(registry,20003);
    assert(retired.identity && retired.identity->uid.effective==1234);
    assert(retired.pid==pid && retired.cgroup==member);
    assert(!md_task_registry_credentials(registry,20003,&observed));
    assert(observed.group==20003 && observed.retired && observed.identity.uid.effective==1234);
    md_task_credentials_release(&observed);
    assert(retained.identity.uid.effective==2000 && retained.files==resources.files);
    md_task_snapshot_release(&retained);
    assert(!md_resources_release(&resources));
    assert(md_task_registry_has_retired(registry));
    assert(md_process_member_fork(account,&id,0,&child)==-EAGAIN);
    md_task_registry_collect_limits(registry,retired_gone);
    assert(md_task_registry_retired(registry,20003).identity);
    assert(!md_task_registry_retired(registry,20003).process);
    allocation_budget=-1;
    assert(!md_process_member_fork(account,&id,0,&child));
    md_process_member_release(child); md_process_member_release(account);
    md_identity_release(&id);
    allocation_budget=0;
    md_task_registry_collect(registry,retired_gone);
    assert(!md_task_registry_has_retired(registry));
    assert(!md_task_registry_retired(registry,20003).identity);
    assert(md_task_registry_credentials(registry,20003,&observed)==-ESRCH);
    assert(!md_pid_namespace_lookup(space,1));
    allocation_budget=-1;
    md_pid_identity_release(pid); md_pid_namespace_release(space);
    id=md_identity_new(2000,2000);
    assert(!md_resources_init(&resources,NULL));
    assert(!md_task_registry_publish(registry,20003,20003,&id,&resources));
    md_task_registry_retire(registry,20003,0,&id);
    assert(md_task_registry_retired(registry,20003).identity);
    assert(!md_task_registry_publish(registry,20003,20003,&id,&resources));
    assert(!md_task_registry_has_retired(registry));
    assert(!md_task_registry_read(registry,20003,0,&live)); md_task_snapshot_release(&live);
    md_task_registry_forget(registry,20003);
    assert(md_task_registry_probe(registry,20003,0,&live)==-ESRCH);
    assert(!md_resources_release(&resources)); md_identity_release(&id);
    md_task_registry_destroy(registry);
    task_reaped_sender();
    assert(md_test_open_fds()==before);
    puts("PASS task exit: retained identity/cgroup, no live authority, allocation-free retirement/reaping");
}
static struct md_fs_anchor *capture(struct md_mount_namespace *view, int fd) {
    struct md_filesystem fs={.mounts=view};
    struct md_fs_anchor *origin=NULL;
    struct md_fs_output out={.origin=&origin};
    struct md_fs_result result={.fd=fd};
    md_view_capture(&fs,view,NULL,&result,&out);
    assert(!result.error && origin); close(result.fd); return origin;
}
static void put(struct md_fd_origins *table, int fd, struct md_fs_anchor *origin, unsigned flags) {
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare(table,origin,flags,&update));
    allocation_budget=0;
    md_fd_origins_finish(&update,fd);
    allocation_budget=-1;
    assert(!update.table && !update.entry);
}
static void expect(struct md_fd_origins *table, int fd, struct md_fs_anchor *expected, unsigned flags) {
    unsigned actual=UINT_MAX;
    struct md_fs_anchor *origin=md_fd_origins_get(table,fd,&actual);
    assert(origin==expected && actual==flags); md_fs_anchor_release(origin);
}
struct borrowed_file { struct md_fd_object object; struct md_fs_anchor *origin; unsigned lookups; };
static struct md_fs_anchor *borrowed_file_origin(struct md_fd_object *object) {
    struct borrowed_file *file=(struct borrowed_file *)object;
    ++file->lookups;
    return file->origin;
}
static void borrowed_file_destroy(struct md_fd_object *object) { (void)object; }
static struct md_control_file borrowed_readiness(struct md_fd_object *object) {
    (void)object; return (struct md_control_file){0};
}
struct closing_file { struct md_fd_object object; unsigned closes,destroyed; long result; };
static void closing_destroy(struct md_fd_object *object) { ++((struct closing_file *)object)->destroyed; }
static long closing_close(struct md_fd_object *object,const struct md_control_actor *actor,
        struct md_control_pending **pending) {
    assert(actor && !*pending); ++((struct closing_file *)object)->closes;
    return ((struct closing_file *)object)->result;
}
static void put_closing(struct md_fd_origins *files,int fd,struct closing_file *file) {
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare_object(files,&file->object,0,&update));
    md_fd_origins_finish(&update,fd);
}
static unsigned drain_closed(struct md_fd_closed *closed) {
    unsigned count=0;
    while (closed->first) {
        struct md_control_pending *pending=NULL;
        assert(md_fd_closed_next(closed,&(struct md_control_actor){0},&pending)==-EIO && !pending);
        ++count;
    }
    return count;
}
static void *release_peer(void *files) {
    md_fd_origins_release(files);
    return NULL;
}
static void peer_exit_during_turn(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_origins *peer=md_fd_origins_fork(files,1); assert(peer==files);
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    assert(!md_fd_origins_exclusive(&turn));
    /* Exit needs no table turn. The broker may see either count, but once
     * exclusive it must stay so: a new sharer requires this very turn. */
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,release_peer,peer));
    int first=md_fd_origins_exclusive(&turn);
    assert(md_fd_origins_exclusive(&turn)>=first);
    assert(!pthread_join(thread,NULL));
    assert(md_fd_origins_exclusive(&turn));
    assert(!md_fd_order_complete(&turn));
    md_fd_origins_release(files);
}
static void close_lifecycle(void) {
    static const struct md_fd_object_type type={.destroy=closing_destroy,.close=closing_close};
    struct closing_file file={0}; md_fd_object_init(&file.object,&type);
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_closed closed={0}; struct md_fd_mutation op;
    const long results[]={0,-EIO,-EINPROGRESS,MD_OPERATION_PENDING};
    for (unsigned i=0;i<sizeof(results)/sizeof(*results);++i) {
        file.result=results[i]; put_closing(files,10,&file);
        assert(!md_fd_origins_close_collect(files,10,10,0,&closed));
        struct md_control_pending *pending=NULL;
        long result=md_fd_closed_next(&closed,&(struct md_control_actor){0},&pending);
        assert(result==(results[i]==MD_OPERATION_PENDING ? -EPROTO : results[i]));
        assert(!pending && !closed.first && !file.destroyed);
    }
    file.result=-EIO; file.closes=0;
    put_closing(files,10,&file);
    unsigned long args[6]={10};
    assert(!md_fd_mutation_prepare(files,SYS_close,args,&op));
    assert(!md_fd_mutation_finish_closed(&op,files,-EBADF,&closed) && !closed.first && !file.closes);
    assert(!md_fd_mutation_prepare(files,SYS_close,args,&op));
    allocation_budget=0;
    assert(!md_fd_mutation_finish_closed(&op,files,-EINTR,&closed) && closed.first);
    allocation_budget=-1;
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    put_closing(files,10,&file); /* Reuse the released slot before provider completion. */
    assert(!md_fd_order_complete(&turn));
    assert(!file.closes && drain_closed(&closed)==1 && file.closes==1);
    put_closing(files,11,&file);
    args[1]=11; args[2]=O_CLOEXEC;
    assert(!md_fd_mutation_prepare(files,SYS_dup3,args,&op));
    assert(!md_fd_mutation_finish_closed(&op,files,-EINVAL,&closed) && !closed.first);
    assert(!md_fd_mutation_prepare(files,SYS_dup3,args,&op));
    allocation_budget=0;
    assert(!md_fd_mutation_finish_closed(&op,files,11,&closed));
    allocation_budget=-1;
    assert(drain_closed(&closed)==1 && file.closes==2);
    assert(!md_fd_origins_close_collect(files,10,10,1,&closed) && !closed.first);
    allocation_budget=0; md_fd_origins_exec_collect(files,&closed); allocation_budget=-1;
    assert(drain_closed(&closed)==2 && file.closes==4);
    put_closing(files,12,&file);
    struct md_fd_origins *copy=md_fd_origins_fork(files,0); assert(copy);
    assert(md_fd_origins_sole_owner(files) && md_fd_origins_sole_owner(copy));
    md_fd_origins_release(copy); /* Failed clone: no guest descriptors were closed. */
    struct md_fd_origin_update unpublished;
    assert(!md_fd_origins_prepare_object(files,&file.object,0,&unpublished));
    md_fd_origins_finish_closed(&unpublished,-ENOMEM,&closed);
    assert(!closed.first && file.closes==4);
    copy=md_fd_origins_fork(files,1); assert(copy==files);
    assert(!md_fd_origins_sole_owner(files));
    struct md_task_resources sibling={.files=copy},last={.files=files};
    md_resources_exit_files(&sibling,&closed); assert(!sibling.files && !closed.first);
    assert(md_fd_origins_sole_owner(files));
    md_resources_exit_files(&sibling,&closed); assert(!closed.first);
    md_fd_object_release(&file.object); assert(!file.destroyed);
    allocation_budget=0; md_resources_exit_files(&last,&closed); allocation_budget=-1;
    assert(!last.files && !file.destroyed);
    assert(!md_resources_release(&sibling) && !md_resources_release(&last));
    assert(drain_closed(&closed)==1 && file.closes==5 && file.destroyed==1);
    puts("PASS confirmed FD closes: allocation-free retirement, reuse, dup replacement, exec, last owner and cancelled publication");
}
static void native_continuity(struct md_mount_namespace *view) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    int data=memfd_create("fdinfo",MFD_CLOEXEC); assert(data>=0);
    struct md_fs_anchor *pin=capture(view,dup(data));
    struct md_fs_anchor *other=capture(view,data);
    assert(pin!=other && md_fs_anchor_same(pin,other));
    put(files,8,other,0);
    assert(md_fd_origins_matches_native(files,8,pin));

    /* Model a recycled inode without depending on the host allocator. Neither
     * slot annotation owns a file pin, and both have identical placement. */
    struct md_fd_identity id={pin->device,pin->inode};
    struct md_fs_anchor *held=md_view_anchor_new(NULL,view,NULL,-1,id,S_IFREG);
    struct md_fs_anchor *next=md_view_anchor_new(NULL,view,NULL,-1,id,S_IFREG);
    assert(held && next);
    assert(md_fs_anchor_same(held,next));
    put(files,8,held,0);
    struct md_fd_origin_update update={0};
    assert(!md_fd_origins_prepare_copy(files,8,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,9);
    assert(md_fd_origins_matches_native(files,9,held));
    /* A received annotation is valid in its own right. Only the old pinless
     * observation goes stale when this number is allocated again. */
    assert(!md_fd_origins_close_range(files,8,8,0));
    struct md_fd_object *received=md_fs_anchor_object(next);
    int number=8;
    assert(!md_fd_origins_prepare_batch(files,&received,0,1,&update));
    assert(!md_fd_origins_finish_batch(&update,1,&number,1));
    assert(!md_fd_origins_matches_native(files,8,held));
    assert(md_fd_origins_matches_native(files,8,next));
    assert(md_fd_origins_matches_native(files,8,pin));
    assert(md_fd_origins_matches_native(files,9,held));
    put(files,8,other,0);
    assert(!md_fd_origins_matches_native(files,8,held));
    md_fs_anchor_release(held); md_fs_anchor_release(next);
    md_fs_anchor_release(pin); md_fs_anchor_release(other);
    md_fd_origins_release(files);
}
static void native_io_proofs(struct md_mount_namespace *view,struct md_fs_anchor *directory) {
    struct md_fs_anchor *file=capture(view,memfd_create("native-io",MFD_CLOEXEC));
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_order turn={0};
    struct pollfd vector[]={{8,POLLIN,0},{9,POLLOUT,0},{-1,0,0},{127,POLLIN,0}};
    assert(!md_fd_origins_native_poll_vector(&turn,vector,4));
    put(files,8,file,0); put(files,9,directory,0);
    assert(!md_fd_origins_native_poll(&turn));
    assert(!md_fd_origins_native_io(&turn,0,8,NULL));
    assert(!md_fd_origins_close_untracked(&turn,127));
    assert(md_fd_order_begin(files,&turn,NULL)==1);
    assert(!md_fd_origins_native_io(&turn,0,8,NULL));
    assert(!md_fd_origins_close_untracked(&turn,127));
    assert(!md_fd_order_start(&turn));
    assert(md_fd_origins_native_poll(&turn));
    assert(md_fd_origins_native_poll_vector(&turn,vector,4));
    allocation_budget=0;
    struct md_fd_native native={0};
    assert(md_fd_origins_native(&turn,8,&native) && native.kind==S_IFREG && !native.flags
        && native.origin==file);
    assert(md_fd_origins_native(&turn,9,&native) && native.kind==S_IFDIR);
    assert(!md_fs_anchor_native_metadata(NULL));
    unsigned backing=file->mount->backing;
    file->mount->backing=MD_MOUNT_INODE;
    assert(!md_fs_anchor_native_metadata(file));
    file->mount->backing=MD_MOUNT_NATIVE;
    assert(md_fs_anchor_native_metadata(file));
    unsigned policy=md_mount_policy_flags(&file->mount->policy);
    assert(!md_mount_policy_set(&file->mount->policy,policy|MD_MOUNT_READONLY));
    assert(!md_fs_anchor_native_metadata(file));
    assert(!md_mount_policy_set(&file->mount->policy,policy));
    assert(md_fs_anchor_native_metadata(file));
    file->mount->backing=backing;
    struct md_fd_native data;
    assert(md_fd_origins_native_io(&turn,0,8,&data) && data.origin==file && data.kind==S_IFREG);
    assert(!md_fd_origins_native_io(&turn,0,9,&data) && !data.origin);
    assert(!md_fd_origins_native_io(&turn,0,10,NULL));
    assert(!md_fd_origins_native_io(&turn,0,-1,NULL));
    struct md_fd_observation before_close;
    assert(!md_fd_origins_observe(files,127,&before_close));
    assert(!md_fd_origins_close_untracked(&turn,8));
    assert(!md_fd_origins_close_untracked(&turn,9));
    assert(!md_fd_origins_validate(&turn,before_close.generation));
    assert(md_fd_origins_close_untracked(&turn,127));
    assert(md_fd_origins_validate(&turn,before_close.generation)==-EAGAIN);
    assert(md_fd_origins_close_untracked(&turn,-1));
    struct md_fd_absence a;
    assert(!md_fd_origins_absence(&turn,8,100,&a));
    assert(!md_fd_origins_absence(&turn,127,9,&a));
    assert(md_fd_origins_absence(&turn,127,3,&a));
    assert((a.checkable&((1u<<8)|(1u<<9)))==((1u<<8)|(1u<<9)));
    assert(a.carrier_kinds&md_fd_kind_bit(S_IFREG));
    assert(a.carrier_kinds&md_fd_kind_bit(S_IFDIR));
    assert(!md_fd_absent(&a,8) && !md_fd_absent(&a,9) && md_fd_absent(&a,3));
    allocation_budget=-1;
    int pipe_slot[2]; assert(!pipe(pipe_slot));
    int probe=fcntl(md_fs_anchor_fd(file),F_DUPFD_CLOEXEC,32);
    assert(probe>=32);
    put(files,probe,file,FD_CLOEXEC);
    assert(md_fd_origins_recheck(&turn,getpid(),probe)==-ESTALE);
    assert(md_fd_origins_native_io(&turn,0,probe,NULL));
    assert(!close(probe));
    assert(md_fd_origins_recheck(&turn,getpid(),probe)==-ENOENT);
    assert(md_fd_origins_native_io(&turn,0,probe,NULL));
    assert(fcntl(pipe_slot[0],F_DUPFD_CLOEXEC,probe)==probe);
    assert(!md_fd_origins_recheck(&turn,getpid(),probe));
    assert(!md_fd_origins_native_io(&turn,0,probe,NULL) && fcntl(probe,F_GETFD)==FD_CLOEXEC);
    assert(!close(probe) && !close(pipe_slot[0]) && !close(pipe_slot[1]));
    put(files,4095,file,FD_CLOEXEC);
    put(files,4094,file,0);
    assert(!md_fd_origins_absence(&turn,127,4095,&a));
    assert(!md_fd_origins_close_range(files,4095,4095,0));
    assert(md_fd_origins_absence(&turn,127,4095,&a));
    assert(md_fd_absent(&a,4095) && !md_fd_absent(&a,4094) && !md_fd_absent(&a,4093));
    assert(!md_fd_origins_close_range(files,4094,4094,0));
    assert(md_fd_origins_absence(&turn,127,4095,&a) && md_fd_absent(&a,4093));
    /* A completed allocating dup displaces any stale destination annotation;
     * a failed allocation changes neither the binding nor the view. */
    struct md_fd_mutation dup_op;
    unsigned long dupargs[6]={127,F_DUPFD_CLOEXEC,3};
    put(files,31,file,FD_CLOEXEC);
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,dupargs,&dup_op));
    assert(!md_fd_mutation_commit(&dup_op,files,-EMFILE,NULL,&turn,&a));
    assert(a.source<0 && md_fd_origins_native_io(&turn,0,31,NULL));
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,dupargs,&dup_op));
    assert(!md_fd_mutation_commit(&dup_op,files,31,NULL,&turn,&a));
    assert(a.source==127 && a.result==31 && !(a.occupied&(UINT64_C(1)<<31)));
    static const struct md_fd_object_type type={.destroy=borrowed_file_destroy,.origin=borrowed_file_origin};
    struct borrowed_file typed={.origin=file}; md_fd_object_init(&typed.object,&type);
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare_object(files,&typed.object,0,&update));
    md_fd_origins_finish(&update,10);
    assert(md_fd_origins_describe(&turn,10,&native) && !native.origin && !native.kind && !native.flags);
    assert(!md_fd_origins_native(&turn,10,&native));
    assert(md_fd_origins_recheck(&turn,getpid(),10)==-ESTALE);
    assert(!md_fd_origins_native_io(&turn,0,10,NULL));
    assert(!md_fd_origins_close_untracked(&turn,10));
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *pipe=md_descriptor_inode_new(&identity,S_IFIFO|0600); assert(pipe);
    assert(!md_fd_origins_prepare_object(files,pipe,0,&update));
    md_fd_origins_finish(&update,12);
    allocation_budget=0;
    assert(md_fd_origins_native_io(&turn,0,8,&data) && data.origin==file);
    assert(md_fd_origins_native_io(&turn,0,12,&data) && !data.origin);
    assert(!md_fd_origins_native_io(&turn,0,9,NULL) && !md_fd_origins_native_io(&turn,0,10,NULL));
    assert(!md_fd_origins_native_io(&turn,0,-1,NULL));
    assert(!md_fd_origins_matches_native(files,10,file));
    assert(!typed.lookups);
    expect(files,10,file,0);
    assert(typed.lookups==1);
    allocation_budget=-1;
    assert(!md_fd_origins_prepare_copy(files,12,0,&update));
    md_fd_origins_finish(&update,13);
    assert(md_fd_origins_native_io(&turn,0,13,NULL));
    assert(!md_fd_origins_abandon_range(files,12,12));
    assert(!md_fd_origins_native_io(&turn,0,12,NULL));
    md_fd_object_release(pipe); md_identity_release(&identity);
    struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
    assert(!md_fd_origins_prepare(files,file,0,&update));
    assert(!md_fd_origins_prepare_custody(&update,loan,&turn));
    md_fd_origins_finish(&update,11);
    assert(!md_fd_origins_describe(&turn,11,&native));
    assert(!md_fd_origins_native(&turn,11,&native));
    assert(!md_fd_origins_native_io(&turn,0,11,NULL));
    assert(!md_fd_origins_close_untracked(&turn,11));
    assert(md_fd_origins_recheck(&turn,getpid(),11)==-ESTALE);
    assert(!md_fd_origins_abandon_range(files,11,11));
    assert(!md_fd_origins_close_untracked(&turn,11));
    assert(!md_fd_origins_abandon_range(files,8,8));
    assert(!md_fd_origins_native(&turn,8,&native));
    assert(!md_fd_origins_native_io(&turn,0,8,NULL));
    put(files,8,file,FD_CLOEXEC); assert(md_fd_origins_native_io(&turn,0,8,NULL));
    assert(md_fd_origins_native(&turn,8,&native) && native.flags==FD_CLOEXEC);
    struct md_fd_origins *shared=md_fd_origins_fork(files,1); assert(shared==files);
    assert(!md_fd_origins_exclusive(&turn));
    assert(!md_fd_origins_native_io(&turn,getpid(),8,NULL));
    assert(!md_fd_origins_native_io(&turn,getpid(),13,NULL));
    assert(!md_fd_origins_close_untracked(&turn,127));
    assert(!md_fd_origins_absence(&turn,127,1024,&a));
    assert(md_fd_origins_recheck(&turn,getpid(),8)==-EINVAL);
    md_fd_origins_release(shared);
    assert(md_fd_origins_exclusive(&turn));
    assert(md_fd_origins_native_io(&turn,getpid(),8,NULL));
    assert(md_fd_origins_native_io(&turn,getpid(),13,NULL));
    /* Count possible readiness, not its current callback result. Dynamic
     * activation must not turn a previously admitted table into a bypass. */
    static const struct md_fd_object_type ready_type={.destroy=borrowed_file_destroy,.readiness=borrowed_readiness};
    struct md_fd_object ready; md_fd_object_init(&ready,&ready_type);
    assert(!md_fd_origins_prepare_object(files,&ready,FD_CLOEXEC,&update));
    assert(md_fd_origins_native_poll(&turn));
    md_fd_origins_finish(&update,20);
    assert(!md_fd_origins_native_poll(&turn));
    allocation_budget=0;
    assert(md_fd_origins_native_poll_vector(&turn,vector,4));
    assert(md_fd_origins_native_poll_vector(&turn,NULL,0));
    assert(!md_fd_origins_native_poll_vector(&turn,NULL,1));
    vector[2].fd=20;
    assert(!md_fd_origins_native_poll_vector(&turn,vector,4));
    vector[2].events=0; /* HUP/ERR still make this descriptor relevant. */
    assert(!md_fd_origins_native_poll_vector(&turn,vector,4));
    vector[2].fd=-20;
    assert(md_fd_origins_native_poll_vector(&turn,vector,4));
    allocation_budget=-1;
    assert(!md_fd_origins_prepare_copy(files,20,0,&update));
    md_fd_origins_finish(&update,21);
    struct md_fd_origins *copy=md_fd_origins_fork(files,0); assert(copy);
    struct md_fd_order copied={0};
    assert(md_fd_order_begin(copy,&copied,NULL)==1 && !md_fd_order_start(&copied));
    assert(!md_fd_origins_native_poll(&copied));
    assert(!md_fd_origins_close_range(files,20,20,0));
    assert(!md_fd_origins_native_poll(&turn));
    vector[2].fd=20;
    assert(md_fd_origins_native_poll_vector(&turn,vector,4));
    vector[2].fd=21;
    assert(!md_fd_origins_native_poll_vector(&turn,vector,4));
    put(files,21,file,0);
    assert(md_fd_origins_native_poll(&turn) && !md_fd_origins_native_poll(&copied));
    md_fd_origins_exec(copy);
    assert(!md_fd_origins_native_poll(&copied));
    assert(!md_fd_origins_close_range(copy,0,UINT_MAX,0));
    assert(md_fd_origins_native_poll(&copied));
    assert(!md_fd_order_complete(&copied)); md_fd_origins_release(copy);
    assert(!md_fd_origins_prepare_object(files,&ready,0,&update));
    md_fd_origins_finish(&update,-EMFILE);
    assert(md_fd_origins_native_poll(&turn));
    md_fd_object_release(&ready);
    assert(!md_fd_origins_close_range(files,8,8,0));
    assert(!md_fd_origins_native_io(&turn,0,8,NULL));
    assert(!md_fd_order_complete(&turn));
    md_fd_loan_end(loan); md_fd_loan_release(loan);
    md_fd_origins_release(files); md_fd_object_release(&typed.object); md_fs_anchor_release(file);
    puts("PASS native IO proof: regular origin, typed/unknown/directory rejection, custody, uncertainty, replacement and shared tables");
}
static void native_anonymous_io(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_order turn={0};
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK), sockets[2];
    assert(fd>=0 && !socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets));
    assert(!md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    assert(!md_fd_origins_native_io(&turn,0,fd,NULL));
    struct md_fd_origins *peer=md_fd_origins_fork(files,1); assert(peer);
    assert(!md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    md_fd_origins_release(peer);
    unsigned before=md_test_open_fds();
    allocation_budget=0;
    assert(md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    assert(!md_fd_origins_native_io(&turn,0,fd,NULL));
    allocation_budget=-1;
    /* Cold classification needs neither a data reference nor a path pin. */
    struct rlimit saved;
    assert(!getrlimit(RLIMIT_NOFILE,&saved));
    struct rlimit full=saved; full.rlim_cur=0;
    assert(!setrlimit(RLIMIT_NOFILE,&full));
    int anonymous=md_fd_origins_native_io(&turn,getpid(),fd,NULL);
    assert(!setrlimit(RLIMIT_NOFILE,&saved));
    assert(anonymous);
    assert(md_fd_origins_native_io(&turn,0,fd,NULL));
    peer=md_fd_origins_fork(files,1); assert(peer);
    assert(!md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    md_fd_origins_release(peer);
    assert(!md_fd_origins_native_io(&turn,getpid(),sockets[0],NULL));
    /* Cached answers need neither another proc lookup nor allocation. */
    allocation_budget=0;
    assert(md_fd_origins_native_io(&turn,-1,fd,NULL));
    assert(!md_fd_origins_native_io(&turn,-1,sockets[0],NULL));
    allocation_budget=-1;
    assert(md_test_open_fds()==before);
    unsigned flags=UINT_MAX;
    assert(!md_fd_origins_object(files,fd,&flags) && !flags);
    assert(!md_fd_origins_set_flags(files,fd,FD_CLOEXEC));
    assert(!md_fd_origins_object(files,fd,&flags) && !flags);
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare_copy(files,fd,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,127);
    assert(!md_fd_origins_native_io(&turn,0,127,NULL));
    struct md_fd_origins *copy=md_fd_origins_fork(files,0); assert(copy);
    struct md_fd_order copied={0};
    assert(md_fd_order_begin(copy,&copied,NULL)==1 && !md_fd_order_start(&copied));
    assert(md_fd_origins_native_io(&copied,0,fd,NULL));
    assert(!md_fd_origins_abandon_range(copy,fd,fd));
    assert(!md_fd_origins_native_io(&copied,0,fd,NULL));
    assert(!md_fd_order_complete(&copied)); md_fd_origins_release(copy);
    assert(md_fd_origins_close_untracked(&turn,fd));
    assert(!md_fd_origins_native_io(&turn,0,fd,NULL));
    assert(dup3(sockets[0],fd,O_CLOEXEC)==fd);
    assert(!md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    assert(md_fd_origins_close_untracked(&turn,fd));
    close(fd); fd=eventfd(0,EFD_CLOEXEC); assert(fd>=0);
    assert(md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    md_fd_origins_exec(files);
    assert(!md_fd_origins_native_io(&turn,0,fd,NULL));
    assert(md_fd_origins_native_io(&turn,getpid(),fd,NULL));
    assert(!md_fd_origins_prepare_object(files,NULL,0,&update));
    md_fd_origins_finish(&update,fd);
    assert(!md_fd_origins_native_io(&turn,0,fd,NULL));
    assert(!md_fd_order_complete(&turn)); md_fd_origins_release(files);
    close(fd); close(sockets[0]); close(sockets[1]);
    puts("PASS native anonymous IO: kernel proof, negative cache, allocation failure, no data pins, sharing, fork, close/reuse, dup, exec and replacement");
}
static void bounded_retirement(struct md_fs_anchor *anchor) {
    const unsigned ranges[][2]={{10,10},{60,63},{120,180},{120,181},{INT_MAX,INT_MAX},{UINT_MAX,UINT_MAX}};
    for (unsigned kind=0;kind<3;++kind) for (unsigned r=0;r<sizeof(ranges)/sizeof(*ranges);++r) {
        struct md_fd_origins *table=md_fd_origins_new(); assert(table);
        for (int fd=0;fd<256;++fd) put(table,fd,anchor,0);
        put(table,INT_MAX,anchor,0);
        struct md_fd_observation observation;
        assert(!md_fd_origins_observe(table,0,&observation));
        unsigned first=ranges[r][0],last=ranges[r][1];
        allocation_budget=0;
        assert(!(kind==2 ? md_fd_origins_abandon_range(table,first,last)
            : md_fd_origins_close_range(table,first,last,kind)));
        allocation_budget=-1;
        struct md_fd_observation after;
        assert(!md_fd_origins_observe(table,0,&after) && after.generation!=observation.generation);
        for (unsigned i=0;i<=256;++i) {
            int fd=i==256 ? INT_MAX : (int)i;
            int selected=(unsigned)fd>=first && (unsigned)fd<=last;
            expect(table,fd,selected && kind!=1 ? NULL : anchor,selected && kind==1 ? FD_CLOEXEC : 0);
        }
        md_fd_origins_release(table);
    }
    puts("PASS bounded FD retirement: collisions, wrapped/whole buckets, high ranges, flags, uncertain removal and generation");
}
static void copy_slot(struct md_fd_origins *table, int from, int to, unsigned flags) {
    struct md_fs_anchor *origin=md_fd_origins_get(table,from,NULL);
    put(table,to,origin,flags); md_fs_anchor_release(origin);
}
static void cwd_context(struct md_fs_anchor *a) {
    struct md_guest_domain *fs=md_domain_new(); assert(fs);
    struct md_fs_location root={.mount=17}, actual;
    struct md_fs_anchor *cwd=NULL;
    assert(!md_domain_set_cwd(fs,a) && !md_domain_scoped(fs));
    assert(!md_domain_set_root(fs,&root) && md_domain_scoped(fs));
    md_domain_paths(fs,&actual,&cwd);
    assert(actual.mount==17 && cwd==a); md_fs_anchor_release(cwd);
    assert(!md_domain_set_cwd(fs,NULL) && md_domain_scoped(fs));
    md_domain_paths(fs,&actual,&cwd); assert(actual.mount==17 && !cwd);
    assert(!md_domain_set_cwd(fs,a));
    root=(struct md_fs_location){0};
    assert(!md_domain_set_root(fs,&root) && !md_domain_scoped(fs));
    md_domain_paths(fs,&actual,&cwd);
    assert(!actual.mount && cwd==a); md_fs_anchor_release(cwd);
    assert(!md_domain_restrict(fs,getpid(),"/proc/self/fdinfo"));
    assert(md_domain_set_cwd(fs,a)==-EPERM);
    assert(!md_domain_chdir_root(fs));
    md_domain_paths(fs,&actual,&cwd); assert(!actual.mount && !cwd);
    md_domain_release(fs);
}
static void ownership(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    for (unsigned sharing=0;sharing<4;++sharing) {
        struct md_task_resources parent, child;
        unsigned long flags=(sharing&1 ? CLONE_FS : 0) | (sharing&2 ? CLONE_FILES : 0);
        assert(!md_resources_init(&parent,a->view));
        assert(!md_domain_set_cwd(parent.fs,a));
        put(parent.files,10,a,0); put(parent.files,71,b,FD_CLOEXEC);
        assert(!md_resources_fork(&parent,flags,NULL,&child));
        assert((parent.fs==child.fs)==!!(flags&CLONE_FS));
        assert((parent.files==child.files)==!!(flags&CLONE_FILES));
        put(child.files,10,b,0);
        expect(parent.files,10,flags&CLONE_FILES ? b : a,0);
        assert(!md_domain_set_cwd(child.fs,b));
        struct md_fs_location root;
        struct md_fs_anchor *cwd=NULL;
        md_domain_paths(parent.fs,&root,&cwd);
        assert(cwd==(flags&CLONE_FS ? b : a)); md_fs_anchor_release(cwd);
        struct md_fd_origins *old=child.files;
        struct md_resource_change change;
        assert(!md_resources_unshare_prepare(&child,CLONE_FILES,NULL,&change));
        assert(!md_resources_unshare_finish(&child,NULL,&change,-EINVAL));
        assert(child.files==old);
        assert(!md_resources_exec(&child,NULL));
        assert(child.files!=parent.files);
        expect(child.files,10,b,0); expect(child.files,71,NULL,0);
        expect(parent.files,71,b,FD_CLOEXEC);
        md_domain_paths(child.fs,&root,&cwd); assert(cwd==b); md_fs_anchor_release(cwd);
        assert((parent.fs==child.fs)==!!(flags&CLONE_FS));
        assert(!md_resources_release(&child));
        md_fd_origins_pin(parent.files);
        assert(!md_resources_unshare_prepare(&parent,CLONE_FILES,NULL,&change));
        assert(change.next.files==parent.files);
        assert(!md_resources_unshare_finish(&parent,NULL,&change,0));
        md_fd_origins_unpin(parent.files);
        assert(!md_resources_release(&parent));
    }
}
static void rollback(struct md_fs_anchor *a) {
    struct md_task_resources parent, child;
    assert(!md_resources_init(&parent,a->view));
    put(parent.files,5,a,0); put(parent.files,66,a,FD_CLOEXEC);
    assert(!md_resources_fork(&parent,CLONE_FS|CLONE_FILES,NULL,&child));
    int completed=0;
    for (int n=0;n<16;++n) {
        struct md_resource_change change;
        allocation_budget=n;
        int result=md_resources_unshare_prepare(&child,CLONE_FS|CLONE_FILES|CLONE_SYSVSEM,NULL,&change);
        allocation_budget=-1;
        assert(child.files==parent.files && child.fs==parent.fs);
        if (result) {
            assert(result==-ENOMEM && !change.next.files && !change.next.fs && !change.next.sem_undo);
        } else {
            assert(change.next.files!=parent.files && change.next.fs!=parent.fs);
            assert(!md_resources_unshare_finish(&child,NULL,&change,-ECANCELED));
            completed=1; break;
        }
        expect(parent.files,5,a,0); expect(parent.files,66,a,FD_CLOEXEC);
    }
    assert(completed);
    struct md_resource_change change;
    assert(!md_resources_unshare_prepare(&child,CLONE_FILES,NULL,&change));
    assert(!md_resources_unshare_finish(&child,NULL,&change,0));
    assert(child.files!=parent.files && child.fs==parent.fs);
    assert(!md_fd_origins_close_range(child.files,0,UINT_MAX,0));
    expect(child.files,5,NULL,0); expect(parent.files,5,a,0);
    assert(!md_resources_release(&child)); assert(!md_resources_release(&parent));
}
struct readers { struct md_fd_origins *table; struct md_fs_anchor *a, *b; pthread_barrier_t start; };
static void *read_origins(void *context) {
    struct readers *r=context;
    /* EVENT_WAIT: start the writer/reader race; the fixture runner bounds a stuck barrier/join. */
    pthread_barrier_wait(&r->start);
    for (unsigned i=0;i<10000;++i) {
        unsigned flags;
        struct md_fs_anchor *origin=md_fd_origins_get(r->table,9,&flags);
        assert((origin==r->a && !flags) || (origin==r->b && flags==FD_CLOEXEC));
        md_fs_anchor_release(origin);
    }
    return NULL;
}
static void registry_and_readers(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    struct md_task_resources resources;
    assert(!md_resources_init(&resources,a->view));
    assert(!md_domain_set_cwd(resources.fs,a));
    assert(!md_domain_scoped(resources.fs));
    struct md_identity identity=md_identity_new(0,0);
    struct md_task_registry *registry=md_task_registry_create(); assert(registry);
    pid_t owner=getpid(), group=owner+1, tid=group+2;
    assert(!md_task_registry_publish(registry,tid,group,&identity,&resources));
    struct md_task_snapshot snapshot;
    assert(md_task_registry_read(registry,tid,test_unrelated_peer(group),&snapshot)==-EPERM);
    assert(!snapshot.files && !snapshot.cwd);
    assert(!md_task_registry_read(registry,tid,owner,&snapshot));
    assert(snapshot.files==resources.files && snapshot.cwd==a);
    md_task_snapshot_release(&snapshot);
    assert(!md_task_registry_read(registry,tid,group,&snapshot));
    assert(snapshot.files==resources.files && snapshot.cwd==a && snapshot.mounts==a->view);
    assert(!md_domain_set_cwd(resources.fs,b)); assert(snapshot.cwd==a);
    md_task_registry_forget(registry,tid); md_task_registry_destroy(registry);
    md_identity_release(&identity); assert(!md_resources_release(&resources));
    put(snapshot.files,9,a,0);
    struct readers readers={.table=snapshot.files,.a=a,.b=b};
    assert(!pthread_barrier_init(&readers.start,NULL,2));
    pthread_t reader; assert(!pthread_create(&reader,NULL,read_origins,&readers));
    /* EVENT_WAIT: reader and writer enter together; runner deadline is a failure bound. */
    pthread_barrier_wait(&readers.start);
    for (unsigned i=0;i<10000;++i) {
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(snapshot.files,i%2 ? a : b,i%2 ? 0 : FD_CLOEXEC,&update));
        md_fd_origins_finish(&update,9);
    }
    assert(!pthread_join(reader,NULL)); pthread_barrier_destroy(&readers.start);
    md_task_snapshot_release(&snapshot);
}
static void ordering(struct md_fs_anchor *origin) {
    struct md_fd_origins *table=md_fd_origins_new(); assert(table);
    struct md_fd_origins *shared=md_fd_origins_fork(table,1); assert(shared==table);
    struct md_fd_order a={0}, b={0}, c={0}, d={0}, independent={0};
    assert(md_fd_order_start(&a)==-EINVAL);
    assert(md_fd_order_complete(&a)==-EINVAL);
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare(table,origin,0,&update));
    allocation_budget=0;
    assert(md_fd_order_begin(table,&a,NULL)==1);
    assert(md_fd_order_begin(table,&a,NULL)==-EBUSY);
    assert(md_fd_order_complete(&a)==-EINVAL);
    assert(!md_fd_order_start(&a));
    assert(md_fd_order_begin(shared,&b,NULL)==0);
    assert(md_fd_order_begin(table,&c,NULL)==0);
    assert(md_fd_order_begin(table,&d,NULL)==0);
    assert(md_fd_order_start(&b)==-EINVAL);
    assert(md_fd_order_complete(&b)==-EINVAL);
    allocation_budget=-1;
    struct md_fd_origins *copy=md_fd_origins_fork(table,0); assert(copy && copy!=table);
    allocation_budget=0;
    assert(md_fd_order_begin(copy,&independent,NULL)==1 && !md_fd_order_start(&independent));
    assert(!md_fd_order_complete(&independent));
    assert(!md_fd_order_cancel(&c) && md_fd_order_state(&c)==MD_RESOURCE_ORDER_IDLE);
    assert(!md_fd_order_cancel(&d) && md_fd_order_state(&d)==MD_RESOURCE_ORDER_IDLE);
    assert(md_fd_order_cancel(&a)==1 && md_fd_order_state(&a)==MD_RESOURCE_ORDER_CANCELLING);
    assert(md_fd_order_cancel(&a)==1);
    assert(md_fd_order_state(&b)==MD_RESOURCE_ORDER_QUEUED);
    /* Cancellation intent is not proof that the kernel did not install an FD. */
    md_fd_origins_finish(&update,23);
    assert(!md_fd_order_complete(&a) && md_fd_order_state(&b)==MD_RESOURCE_ORDER_READY);
    expect(table,23,origin,0);
    assert(md_fd_order_begin(table,&c,NULL)==0);
    assert(!md_fd_order_cancel(&b) && md_fd_order_state(&c)==MD_RESOURCE_ORDER_READY);
    assert(!md_fd_order_start(&c));
    assert(!md_fd_order_complete(&c));
    assert(md_fd_order_begin(table,&d,NULL)==1 && !md_fd_order_start(&d));
    assert(md_fd_order_begin(table,&a,NULL)==0);
    md_fd_origins_release(shared); md_fd_origins_release(table);
    expect(d.table,23,origin,0);
    assert(!md_fd_order_complete(&d) && md_fd_order_state(&a)==MD_RESOURCE_ORDER_READY && !d.table);
    expect(a.table,23,origin,0);
    assert(!md_fd_order_cancel(&a) && !a.table);
    allocation_budget=-1;
    md_fd_origins_release(copy);
}
static void shared_close_ticket(struct md_fs_anchor *origin) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_order issuer={0},replace={0},next={0};
    struct md_fd_close_ticket binding={0};
    const int fd=37;
    const unsigned key=MD_TICKET_FIRST+fd;
    atomic_uint word=0;
    assert(md_fd_order_begin(files,&issuer,NULL)==1 && !md_fd_order_start(&issuer));
    md_fd_close_ticket_offer(&binding,&issuer,&word,fd);
    assert(!binding.table && !atomic_load(&word));
    struct md_fd_origins *peer=md_fd_origins_fork(files,1); assert(peer==files);
    md_fd_close_ticket_offer(&binding,&issuer,&word,fd);
    assert(binding.table==files && !md_ticket_observe_active(&word) && !md_ticket_claim(&word,key+1));
    assert(!md_fd_order_complete(&issuer));
    /* Replacement wins: no close of the newly published managed slot. */
    assert(md_fd_order_begin(peer,&replace,NULL)==1 && !md_fd_order_start(&replace));
    struct md_fd_origin_update put={0}; assert(!md_fd_origins_prepare(peer,origin,0,&put));
    md_fd_origins_finish(&put,fd);
    assert(!md_ticket_claim(&word,key));
    md_fd_close_ticket_offer(&binding,&replace,&word,fd);
    assert(!atomic_load(&word));
    assert(!md_fd_origins_close_range(peer,fd,fd,0));
    md_fd_close_ticket_offer(&binding,&replace,&word,fd);
    assert(!md_fd_order_complete(&replace));
    /* Close wins: neither cancellation of the first waiter nor a second
     * request may admit replacement before the kernel effect is done. */
    assert(md_ticket_claim(&word,key));
    struct md_fd_observation seen={0}; assert(!md_fd_origins_observe(peer,fd,&seen));
    assert(!md_fd_order_begin(peer,&replace,NULL));
    assert(!md_fd_order_begin(peer,&next,NULL));
    assert(!md_fd_order_cancel(&replace));
    assert(md_fd_order_state(&next)==MD_RESOURCE_ORDER_QUEUED);
    assert(md_ticket_finish(&word) && !md_ticket_claim(&word,key));
    assert(!md_fd_close_ticket_detach(&binding));
    assert(md_fd_order_state(&next)==MD_RESOURCE_ORDER_READY && !md_fd_order_start(&next));
    assert(md_fd_origins_validate(&next,seen.generation)==-EAGAIN);
    assert(!md_fd_origins_observe(peer,fd,&seen) && !md_fd_origins_validate(&next,seen.generation));
    md_fd_close_ticket_offer(&binding,&next,&word,fd);
    assert(!md_fd_order_complete(&next) && md_ticket_claim(&word,key));
    assert(!md_ticket_finish(&word) && !md_ticket_claim(&word,key));
    /* A waiter already queued before the offer cannot be overtaken. */
    assert(md_fd_order_begin(files,&issuer,NULL)==1 && !md_fd_order_start(&issuer));
    assert(!md_fd_order_begin(peer,&replace,NULL));
    md_fd_close_ticket_offer(&binding,&issuer,&word,fd);
    assert(!md_ticket_claim(&word,key));
    assert(!md_fd_order_complete(&issuer) && !md_fd_order_start(&replace));
    md_fd_close_ticket_offer(&binding,&replace,&word,fd);
    assert(!md_fd_order_complete(&replace) && md_ticket_claim(&word,key));
    assert(md_ticket_observe_active(&word));
    assert(!md_fd_order_begin(files,&next,NULL));
    /* The holder died before sending a receipt. Its mapping and the waiting
     * turn retain independent pins even after both task owners are gone. */
    md_fd_origins_release(peer); md_fd_origins_release(files);
    assert(!md_fd_close_ticket_detach(&binding) && !atomic_load(&word));
    assert(!md_fd_order_start(&next) && !md_fd_order_complete(&next));
}
static void filesystem_ordering(struct md_fs_anchor *origin) {
    for (unsigned bits=0;bits<4;++bits) {
        unsigned flags=(bits&1 ? CLONE_FS : 0) | (bits&2 ? CLONE_FILES : 0);
        struct md_task_resources parent={0}, child={0};
        assert(!md_resources_init(&parent,origin->view));
        assert(!md_domain_set_cwd(parent.fs,origin));
        assert(!md_resources_fork(&parent,flags,NULL,&child));
        struct md_fs_order a={0}, b={0};
        struct md_fd_order files={0};
        allocation_budget=0;
        assert(md_fs_order_begin(parent.fs,&a,NULL)==1 && !md_fs_order_start(&a));
        assert(md_fd_order_begin(child.files,&files,NULL)==1 && !md_fd_order_start(&files));
        assert(md_fs_order_begin(child.fs,&b,NULL)==!(flags&CLONE_FS));
        assert(md_fs_order_cancel(&a)==1);
        assert(!md_resources_release(&parent) && !md_resources_release(&child));
        assert(!md_fs_order_complete(&a));
        assert(md_fs_order_state(&b)==MD_RESOURCE_ORDER_READY && !md_fs_order_start(&b));
        struct md_fs_location root;
        struct md_fs_anchor *cwd=NULL;
        md_domain_paths(b.fs,&root,&cwd); assert(cwd==origin); md_fs_anchor_release(cwd);
        assert(!md_fs_order_complete(&b) && !b.fs);
        assert(!md_fd_order_complete(&files));
        allocation_budget=-1;
    }
    puts("PASS independent filesystem ordering for every CLONE_FS/CLONE_FILES combination and owner teardown");
}
struct event_owner {
    struct md_fd_origins *table;
    pthread_barrier_t *start;
    unsigned *committed;
    atomic_uint *inside;
};
static void *ordered_writer(void *opaque) {
    struct event_owner *owner=opaque;
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd>=0);
    struct md_resource_wakeup *wakeup=NULL;
    assert(!md_resource_wakeup_create(fd,&wakeup));
    /* EVENT_WAIT: all producers are ready; the fixture runner bounds failure. */
    pthread_barrier_wait(owner->start);
    for (unsigned i=0;i<1000;++i) {
        struct md_fd_order op={0};
        int ready=md_fd_order_begin(owner->table,&op,wakeup); assert(ready>=0);
        if (!ready && i%3==0) {
            assert(!md_fd_order_cancel(&op));
            assert(md_fd_order_begin(owner->table,&op,wakeup)>=0);
        }
        int64_t deadline=md_event_now()+5000000000LL;
        while (md_fd_order_state(&op)!=MD_RESOURCE_ORDER_READY) {
            /* EVENT_WAIT: another owner retires its exact operation; timeout
             * fails the fixture, never grants admission. Late hints are OK. */
            assert(!md_event_wait_fd(fd,POLLIN,deadline));
            uint64_t hints;
            ssize_t n;
            do { n=read(fd,&hints,sizeof(hints)); } while (n<0 && errno==EINTR);
            assert(n==sizeof(hints));
        }
        /* READY, not a possibly stale wakeup hint, publishes the preceding
         * owner's writes. Starting this turn needs no second queue lock. */
        unsigned previous=*owner->committed;
        assert(!md_fd_order_start(&op));
        assert(*owner->committed==previous && atomic_fetch_add(owner->inside,1)==0);
        assert(!md_fd_origins_set_flags(owner->table,9,previous&1 ? FD_CLOEXEC : 0));
        *owner->committed=previous+1;
        assert(atomic_fetch_sub(owner->inside,1)==1);
        assert(!md_fd_order_complete(&op));
    }
    close(fd); md_resource_wakeup_release(wakeup); return NULL;
}
static void event_ordering(struct md_fs_anchor *origin) {
    struct md_resource_queue queue;
    struct md_resource_order observed={0}, next={0};
    assert(!md_resource_queue_init(&queue));
    assert(md_resource_order_begin(&queue,&observed,NULL)==1);
    assert(!md_resource_order_begin(&queue,&next,NULL));
    pthread_mutex_lock(&queue.lock);
    assert(md_resource_order_state(&observed)==MD_RESOURCE_ORDER_READY);
    assert(md_resource_order_state(&next)==MD_RESOURCE_ORDER_QUEUED);
    pthread_mutex_unlock(&queue.lock);
    assert(!md_resource_order_cancel(&observed));
    assert(md_resource_order_state(&next)==MD_RESOURCE_ORDER_READY);
    assert(!md_resource_order_cancel(&next));
    md_resource_queue_destroy(&queue);
    struct md_fd_origins *table=md_fd_origins_new(); assert(table);
    put(table,9,origin,0);
    pthread_barrier_t start; assert(!pthread_barrier_init(&start,NULL,3));
    unsigned committed=0; atomic_uint inside=0;
    struct event_owner owner={table,&start,&committed,&inside};
    pthread_t threads[3];
    for (unsigned i=0;i<3;++i) assert(!pthread_create(threads+i,NULL,ordered_writer,&owner));
    /* EVENT_WAIT: all producer loops retire their records; runner bounds joins. */
    for (unsigned i=0;i<3;++i) assert(!pthread_join(threads[i],NULL));
    assert(committed==3000 && !atomic_load(&inside));
    pthread_barrier_destroy(&start);
    int fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd>=0);
    struct md_resource_wakeup *wake=NULL;
    assert(!md_resource_wakeup_create(fd,&wake));
    struct md_fd_order a={0}, b={0};
    assert(md_fd_order_begin(table,&a,NULL)==1 && !md_fd_order_start(&a));
    assert(!md_fd_order_begin(table,&b,wake));
    uint64_t full=UINT64_MAX-1, count;
    assert(write(fd,&full,sizeof(full))==sizeof(full));
    assert(!md_fd_order_complete(&a));
    assert(read(fd,&count,sizeof(count))==sizeof(count) && count==full);
    assert(md_fd_order_state(&b)==MD_RESOURCE_ORDER_READY && !md_fd_order_cancel(&b));
    assert(md_fd_order_begin(table,&a,NULL)==1 && !md_fd_order_start(&a));
    assert(!md_fd_order_begin(table,&b,wake));
    /* The queued record retains the notification endpoint, not the loop. */
    close(fd); md_resource_wakeup_release(wake);
    assert(!md_fd_order_complete(&a));
    assert(md_fd_order_state(&b)==MD_RESOURCE_ORDER_READY && !md_fd_order_cancel(&b));
    md_fd_origins_release(table);
}
static void mutations(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    put(files,10,a,0); put(files,11,b,0);
    struct md_fd_mutation op;
    unsigned long args[6]={10,11,O_CLOEXEC};
    assert(!md_fd_mutation_prepare(files,SYS_dup3,args,&op));
    allocation_budget=0;
    assert(!md_fd_mutation_finish(&op,files,11));
    allocation_budget=-1;
    expect(files,11,a,FD_CLOEXEC);
    args[1]=(1UL<<32)|F_DUPFD_CLOEXEC;
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,args,&op));
    assert(!md_fd_mutation_finish(&op,files,12)); expect(files,12,a,FD_CLOEXEC);
    args[1]=(1UL<<32)|F_SETFD; args[2]=FD_CLOEXEC;
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,args,&op));
    assert(!md_fd_mutation_finish(&op,files,-EPERM)); expect(files,10,a,0);
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,args,&op));
    assert(!md_fd_mutation_finish(&op,files,0)); expect(files,10,a,FD_CLOEXEC);
    const unsigned commands[]={FIONCLEX,FIOCLEX};
    for (unsigned i=0;i<2;++i) {
        args[1]=(1UL<<32)|commands[i]; args[2]=~0UL;
        assert(!md_fd_mutation_prepare(files,SYS_ioctl,args,&op));
        assert(!md_fd_mutation_finish(&op,files,-EPERM)); expect(files,10,a,i ? 0 : FD_CLOEXEC);
        assert(!md_fd_mutation_prepare(files,SYS_ioctl,args,&op));
        allocation_budget=0;
        assert(!md_fd_mutation_finish(&op,files,0)); expect(files,10,a,i ? FD_CLOEXEC : 0);
        allocation_budget=-1;
        put(files,13,b,FD_CLOEXEC);
        args[0]=13;
        assert(!md_fd_mutation_prepare(files,SYS_ioctl,args,&op));
        assert(!md_fd_mutation_abandon(&op,files));
        expect(files,13,i ? b : NULL,i ? FD_CLOEXEC : 0);
        args[0]=10;
    }
    assert(!md_fd_mutation_prepare(files,SYS_close,args,&op));
    assert(!md_fd_mutation_finish(&op,files,-EPERM)); expect(files,10,a,FD_CLOEXEC);
    assert(!md_fd_mutation_prepare(files,SYS_close,args,&op));
    assert(!md_fd_mutation_finish(&op,files,0)); expect(files,10,NULL,0);
    args[0]=11; args[1]=12; args[2]=CLOSE_RANGE_CLOEXEC;
    assert(!md_fd_mutation_prepare(files,SYS_close_range,args,&op));
    assert(!md_fd_mutation_finish(&op,files,0));
    expect(files,11,a,FD_CLOEXEC); expect(files,12,a,FD_CLOEXEC);
    put(files,13,b,0);
    put(files,14,b,FD_CLOEXEC);
    args[1]=UINT_MAX;
    assert(!md_fd_mutation_prepare(files,SYS_close_range,args,&op));
    allocation_budget=0;
    assert(!md_fd_mutation_abandon(&op,files));
    allocation_budget=-1;
    expect(files,11,a,FD_CLOEXEC); expect(files,12,a,FD_CLOEXEC);
    expect(files,13,NULL,0); expect(files,14,b,FD_CLOEXEC);
    args[1]=12;
    /* No possible kernel result changes the table left with another owner. */
    const unsigned isolated[]={CLOSE_RANGE_UNSHARE,CLOSE_RANGE_UNSHARE|CLOSE_RANGE_CLOEXEC,0x80000000u};
    for (unsigned i=0;i<sizeof(isolated)/sizeof(*isolated);++i) {
        args[2]=isolated[i];
        assert(!md_fd_mutation_prepare(files,SYS_close_range,args,&op));
        assert(!md_fd_mutation_abandon(&op,files));
        expect(files,11,a,FD_CLOEXEC); expect(files,12,a,FD_CLOEXEC);
    }
    const unsigned long invalid_dups[][3]={{11,11,0},{(unsigned long)-1,12,0},{11,12,O_NONBLOCK},
        {INT_MAX,12,0},{11,INT_MAX,O_CLOEXEC}};
    for (unsigned i=0;i<sizeof(invalid_dups)/sizeof(*invalid_dups);++i) {
        memcpy(args,invalid_dups[i],sizeof(invalid_dups[i]));
        allocation_budget=0;
        assert(!md_fd_mutation_prepare(files,SYS_dup3,args,&op));
        assert(!md_fd_mutation_abandon(&op,files));
        allocation_budget=-1;
        expect(files,11,a,FD_CLOEXEC); expect(files,12,a,FD_CLOEXEC);
    }
    args[0]=11; args[2]=INT_MAX;
    for (unsigned i=0;i<2;++i) {
        args[1]=i ? F_DUPFD_CLOEXEC : F_DUPFD;
        allocation_budget=0;
        assert(!md_fd_mutation_prepare(files,SYS_fcntl,args,&op));
        assert(!md_fd_mutation_abandon(&op,files));
        allocation_budget=-1;
        expect(files,11,a,FD_CLOEXEC);
    }
    args[0]=11; args[1]=12; args[2]=0;
    assert(!md_fd_mutation_prepare(files,SYS_dup3,args,&op));
    assert(!md_fd_mutation_abandon(&op,files));
    expect(files,11,a,FD_CLOEXEC); expect(files,12,NULL,0);
    args[0]=11; args[1]=F_SETFD;
    args[2]=FD_CLOEXEC;
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,args,&op));
    assert(!md_fd_mutation_abandon(&op,files)); expect(files,11,a,FD_CLOEXEC);
    args[2]=0;
    assert(!md_fd_mutation_prepare(files,SYS_fcntl,args,&op));
    assert(!md_fd_mutation_abandon(&op,files)); expect(files,11,NULL,0);
    args[0]=(unsigned long)AT_FDCWD; args[2]=O_PATH|O_CLOEXEC;
    assert(!md_fd_mutation_prepare(files,SYS_openat,args,&op));
    long result=123;
    assert(!md_fd_mutation_terminal_open(&op,0,&result) && result==123);
    assert(!md_fd_origins_prepare(files,a,FD_CLOEXEC,&op.update));
    allocation_budget=0;
    assert(md_fd_mutation_terminal_open(&op,0,&result) && !result);
    assert(md_fd_mutation_terminal_open(&op,63,&result) && result==63);
    assert(md_fd_mutation_terminal_open(&op,(unsigned long)-EMFILE,&result) && result==-EMFILE);
    assert(md_fd_mutation_terminal_open(&op,(unsigned long)AT_FDCWD,&result) && result<0);
    assert(md_fd_mutation_terminal_open(&op,(unsigned)AT_FDCWD,&result) && result<0);
    result=123;
    assert(!md_fd_mutation_terminal_open(&op,INT_MAX,&result) && result==123);
    assert(!md_fd_mutation_terminal_open(&op,1UL<<32,&result) && result==123);
    assert(!md_fd_mutation_terminal_open(&op,(unsigned long)-4096,&result) && result==123);
    op.args[0]=3;
    assert(!md_fd_mutation_terminal_open(&op,3,&result) && result==123);
    op.args[0]=(unsigned)AT_FDCWD; op.args[2]=O_RDONLY;
    assert(!md_fd_mutation_terminal_open(&op,3,&result) && result==123);
    op.args[2]=O_PATH|O_CLOEXEC;
    assert(md_fd_mutation_terminal_open(&op,63,&result) && result==63);
    assert(!md_fd_mutation_finish(&op,files,result));
    allocation_budget=-1;
    expect(files,63,a,FD_CLOEXEC);
    md_fd_origins_release(files);
}
static void exchanges(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    struct md_fd_exchanges *set=md_fd_exchanges_create(); assert(set);
    struct md_fd_origins *files=md_fd_origins_new(), *other=md_fd_origins_new(); assert(files && other);
    put(files,7,a,0);
    int bases[]={7,-1}, targets[]={10,11};
    struct md_fd_exchange *owner=NULL;
    assert(!md_fd_exchange_begin(set,120,files,bases,NULL,&owner));
    uint64_t id=md_fd_exchange_id(owner); assert(id);
    assert(!md_fd_exchange_acquire(set,id,121,files));
    assert(!md_fd_exchange_acquire(set,id,120,other));
    struct md_fd_exchange *worker=md_fd_exchange_acquire(set,id,120,files); assert(worker);
    put(files,7,b,0);
    assert(md_fd_exchange_input(worker,0)==a && !md_fd_exchange_input(worker,1));
    assert(md_fd_exchange_received(owner)==-EAGAIN);
    assert(md_fd_exchange_offer(worker,b,3)==-EINVAL);
    assert(md_fd_exchange_received(worker)==-EAGAIN);
    allocation_budget=0;
    assert(md_fd_exchange_offer(worker,b,2)==-ENOMEM);
    allocation_budget=-1;
    assert(!md_fd_exchange_offer(worker,b,2));
    size_t size=md_fd_receipt_size(2);
    struct md_fd_receipt *receipt=mmap(NULL,size,PROT_READ|PROT_WRITE,
        MAP_SHARED,md_fd_exchange_receipt(worker),0);
    assert(receipt!=MAP_FAILED);
    assert(!md_fd_exchange_received(owner));
    assert(!md_fd_receipt_reset(receipt,2));
    struct md_cmsghdr *c=(void *)receipt->control;
    c->cmsg_len=MD_CMSG_LEN(sizeof(targets)); c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS;
    int invalid[]={10,10}; memcpy(MD_CMSG_DATA(c),invalid,sizeof(invalid));
    assert(md_fd_exchange_received(owner)==-EPROTO);
    memcpy(MD_CMSG_DATA(c),targets,sizeof(targets));
    assert(md_fd_exchange_offer(worker,a,1)==-EALREADY);
    md_fd_exchange_close(set,owner);
    assert(!md_fd_exchange_acquire(set,id,120,files));
    allocation_budget=0;
    assert(!md_fd_exchange_received(worker));
    allocation_budget=-1;
    expect(files,10,b,FD_CLOEXEC); expect(files,11,NULL,0);
    assert(md_fd_exchange_received(worker)==-EALREADY);
    assert(!munmap(receipt,size));
    md_fd_exchange_release(worker);
    assert(!md_fd_exchange_begin(set,120,files,bases,NULL,&owner));
    assert(md_fd_exchange_id(owner)!=id);
    allocation_budget=0;
    assert(!md_fd_exchange_offer(owner,NULL,0));
    assert(md_fd_exchange_receipt(owner)==-1);
    assert(md_fd_exchange_offer(owner,b,1)==-EALREADY);
    allocation_budget=-1;
    md_fd_exchange_close(set,owner);
    int cwd_bases[]={AT_FDCWD,7};
    owner=NULL;
    assert(md_fd_exchange_begin(set,120,files,cwd_bases,NULL,&owner)==-ENODATA && !owner);
    allocation_budget=0;
    assert(md_fd_exchange_begin(set,120,files,cwd_bases,a,&owner)==-ENOMEM && !owner);
    allocation_budget=-1;
    assert(!md_fd_exchange_begin(set,120,files,cwd_bases,a,&owner));
    assert(md_fd_exchange_cwd(owner)==1);
    worker=md_fd_exchange_acquire(set,md_fd_exchange_id(owner),120,files); assert(worker);
    put(files,7,a,0);
    md_fd_exchange_close(set,owner);
    assert(md_fd_exchange_input(worker,0)==a && md_fd_exchange_input(worker,1)==b);
    md_fd_exchange_release(worker);
    cwd_bases[1]=AT_FDCWD;
    assert(!md_fd_exchange_begin(set,120,files,cwd_bases,b,&owner));
    assert(md_fd_exchange_cwd(owner)==3 && md_fd_exchange_input(owner,0)==b
        && md_fd_exchange_input(owner,1)==b);
    md_fd_exchange_close(set,owner);
    md_fd_origins_release(files); md_fd_origins_release(other); md_fd_exchanges_destroy(set);
}
struct batch_reader {
    struct md_fd_origins *table;
    struct md_fs_anchor *a, *b;
    pthread_barrier_t start;
};
static void *read_batch(void *opaque) {
    struct batch_reader *r=opaque;
    int fds[]={40,41};
    /* EVENT_WAIT: both metadata owners are ready; runner deadline bounds failure. */
    pthread_barrier_wait(&r->start);
    for (unsigned i=0;i<10000;++i) {
        struct md_fs_anchor *pair[2];
        assert(!md_fd_origins_capture(r->table,fds,2,pair));
        assert((pair[0]==r->a && pair[1]==r->b) || (pair[0]==r->b && pair[1]==r->a));
        md_fs_anchor_release(pair[0]); md_fs_anchor_release(pair[1]);
    }
    return NULL;
}
static void batches(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    struct md_fd_origins *source=md_fd_origins_new(), *target=md_fd_origins_new();
    assert(source && target);
    put(source,7,a,0); put(source,8,b,FD_CLOEXEC);
    int fds[]={7,8,900,-1,7}, destination[]={40,41,42,43,44};
    struct md_fd_object *origins[5]={0};
    allocation_budget=0;
    assert(!md_fd_origins_capture_objects(source,fds,5,origins));
    allocation_budget=-1;
    put(source,7,b,0); md_fd_origins_release(source);
    assert(origins[0]==md_fs_anchor_object(a) && origins[1]==md_fs_anchor_object(b)
        && !origins[2] && !origins[3] && origins[4]==md_fs_anchor_object(a));
    for (unsigned i=0;i<5;++i) put(target,destination[i],b,0);
    struct md_fd_origin_update updates[5]={0};
    for (int budget=0;budget<3;++budget) {
        allocation_budget=budget;
        assert(md_fd_origins_prepare_batch(target,origins,FD_CLOEXEC,5,updates)==-ENOMEM);
        allocation_budget=-1;
        for (unsigned i=0;i<5;++i) {
            assert(!updates[i].table && !updates[i].entry);
            expect(target,destination[i],b,0);
        }
    }
    for (unsigned pass=0;pass<3;++pass) {
        if (pass==2) { put(target,43,b,0); put(target,44,b,0); }
        assert(!md_fd_origins_prepare_batch(target,origins,FD_CLOEXEC,5,updates));
        allocation_budget=0;
        int duplicate[]={40,41,40}, invalid[]={40,-1};
        assert(md_fd_origins_finish_batch(updates,5,duplicate,3)==-EPROTO);
        assert(md_fd_origins_finish_batch(updates,5,invalid,2)==-EPROTO);
        assert(md_fd_origins_finish_batch(updates,5,destination,6)==-EINVAL);
        for (unsigned i=0;i<5;++i) {
            int changed=pass && !(pass==2 && i>=3);
            struct md_fs_anchor *expected=changed ? md_fs_anchor_from_object(origins[i]) : b;
            expect(target,destination[i],expected,changed && expected ? FD_CLOEXEC : 0);
        }
        unsigned received=pass==2 ? 3 : 5;
        assert(!md_fd_origins_finish_batch(updates,5,destination,received));
        allocation_budget=-1;
        for (unsigned i=0;i<received;++i)
            expect(target,destination[i],md_fs_anchor_from_object(origins[i]),origins[i] ? FD_CLOEXEC : 0);
        for (unsigned i=received;i<5;++i) expect(target,destination[i],b,0);
        /* Peeks prepare independent deliveries from the same immutable snapshot. */
        for (unsigned i=0;i<5;++i) assert(!updates[i].table && !updates[i].entry);
    }
    struct md_fd_object *unknowns[2]={0};
    allocation_budget=0;
    assert(!md_fd_origins_prepare_batch(target,unknowns,0,2,updates));
    assert(!md_fd_origins_finish_batch(updates,2,destination,2));
    expect(target,40,NULL,0); expect(target,41,NULL,0);
    allocation_budget=-1;
    assert(!md_fd_origins_prepare_batch(target,origins,0,5,updates));
    assert(!md_fd_origins_finish_batch(updates,5,NULL,0));
    expect(target,40,NULL,0);

    struct md_fd_origins *other=md_fd_origins_new(); assert(other);
    assert(!md_fd_origins_prepare(target,a,0,updates));
    assert(!md_fd_origins_prepare(other,b,0,updates+1));
    assert(md_fd_origins_finish_batch(updates,2,destination,2)==-EINVAL);
    expect(target,40,NULL,0); expect(other,41,NULL,0);
    md_fd_origins_finish(updates,-1); md_fd_origins_finish(updates+1,-1);
    md_fd_origins_release(other);
    for (unsigned i=0;i<5;++i) md_fd_object_release(origins[i]);

    put(target,40,a,0); put(target,41,b,0);
    struct batch_reader reader={.table=target,.a=a,.b=b};
    assert(!pthread_barrier_init(&reader.start,NULL,2));
    pthread_t thread; assert(!pthread_create(&thread,NULL,read_batch,&reader));
    /* EVENT_WAIT: enter the concurrent snapshot/publication test together. */
    pthread_barrier_wait(&reader.start);
    for (unsigned i=0;i<10000;++i) {
        struct md_fd_object *pair[]={md_fs_anchor_object(i%2 ? a : b),md_fs_anchor_object(i%2 ? b : a)};
        assert(!md_fd_origins_prepare_batch(target,pair,0,2,updates));
        assert(!md_fd_origins_finish_batch(updates,2,destination,2));
    }
    assert(!pthread_join(thread,NULL)); pthread_barrier_destroy(&reader.start);
    assert(!md_fd_origins_prepare_batch(target,unknowns,0,2,updates));
    md_fd_origins_release(target);
    allocation_budget=0;
    assert(!md_fd_origins_finish_batch(updates,2,destination,2));
    allocation_budget=-1;
}
static void deliveries(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    unsigned before=md_test_open_fds();
    struct md_fd_delivery delivery={0};
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_object *origins[]={md_fs_anchor_object(a),NULL,md_fs_anchor_object(b)};
    struct md_fd_origin_update updates[3];
    int numbers[3]={-9,-9,-9};
    int fds[]={open("/",O_PATH|O_CLOEXEC),open("/",O_PATH|O_CLOEXEC),open("/",O_PATH|O_CLOEXEC)};
    for (unsigned i=0;i<3;++i) { assert(fds[i]>=0); put(files,fds[i],b,0); }
    assert(md_fd_delivery_receipt(&delivery)==-1);
    assert(md_fd_delivery_publish(&delivery)==-EINVAL);
    assert(md_fd_delivery_prepare(&delivery,files,origins,0,0,updates,numbers)==-EINVAL);
    assert(md_fd_delivery_prepare(&delivery,files,origins,0,MD_FD_RECEIPT_MAX+1,updates,numbers)==-EINVAL);
    assert(md_fd_delivery_prepare(&delivery,files,origins,2,3,updates,numbers)==-EINVAL);
    unsigned prepared_before=md_test_open_fds();
    for (int budget=0;budget<2;++budget) {
        allocation_budget=budget;
        assert(md_fd_delivery_prepare(&delivery,files,origins,FD_CLOEXEC,3,updates,numbers)==-ENOMEM);
        allocation_budget=-1;
        assert(!delivery.capacity && md_fd_delivery_receipt(&delivery)==-1);
        for (unsigned i=0;i<3;++i) {
            assert(!updates[i].table && !updates[i].entry);
            expect(files,fds[i],b,0);
        }
        assert(md_test_open_fds()==prepared_before);
    }
    struct md_test_fd_capacity exhausted=md_test_fd_slots(0);
    int error=md_fd_delivery_prepare(&delivery,files,origins,0,3,updates,numbers);
    md_test_fd_restore(exhausted);
    assert(error==-EMFILE && !delivery.capacity && md_test_open_fds()==prepared_before);
    for (unsigned i=0;i<3;++i) {
        assert(!updates[i].table && !updates[i].entry);
        expect(files,fds[i],b,0);
    }
    for (unsigned count=0;count<=3;++count) {
        assert(!md_fd_delivery_prepare(&delivery,files,origins,FD_CLOEXEC,3,updates,numbers));
        int receipt_fd=md_fd_delivery_receipt(&delivery); assert(receipt_fd>=0);
        assert(md_fd_delivery_prepare(&delivery,files,origins,0,3,updates,numbers)==-EBUSY);
        assert(md_fd_delivery_receipt(&delivery)==receipt_fd);
        allocation_budget=0;
        assert(!md_fd_delivery_publish(&delivery));
        assert(!md_fd_receipt_reset(delivery.receipt,3));
        assert(!md_fd_delivery_publish(&delivery));
        struct md_cmsghdr *c=(void *)delivery.receipt->control;
        *c=(struct md_cmsghdr){.cmsg_len=MD_CMSG_LEN(2*sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
        int invalid[]={fds[0],fds[0]};
        delivery.receipt->message.msg_controllen=MD_CMSG_LEN(sizeof(invalid));
        memcpy(MD_CMSG_DATA(c),invalid,sizeof(invalid));
        assert(md_fd_delivery_publish(&delivery)==-EPROTO);
        for (unsigned i=0;i<3;++i) expect(files,fds[i],b,0);
        assert(numbers[0]==-9);
        assert(!md_fd_receipt_reset(delivery.receipt,3));
        c=(void *)delivery.receipt->control;
        c->cmsg_len=MD_CMSG_LEN(count*sizeof(int)); c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS;
        memcpy(MD_CMSG_DATA(c),fds,count*sizeof(int));
        delivery.receipt->message.msg_controllen=MD_CMSG_LEN(count*sizeof(int));
        if (count<3) delivery.receipt->message.msg_flags=MSG_CTRUNC;
        /* An admitted delivery retains the table even after its task owner exits. */
        struct md_fd_origins *pin=md_fd_origins_pin(files);
        md_fd_origins_release(files);
        assert(md_fd_delivery_publish(&delivery)==(int)count);
        if (count) assert(md_fd_delivery_publish(&delivery)==-EALREADY);
        md_fd_delivery_dispose(&delivery);
        md_fd_delivery_dispose(&delivery);
        assert(!delivery.capacity && md_fd_delivery_receipt(&delivery)==-1);
        assert(fcntl(receipt_fd,F_GETFD)==-1 && errno==EBADF);
        for (unsigned i=0;i<3;++i) {
            struct md_fs_anchor *expected=i<count ? md_fs_anchor_from_object(origins[i]) : b;
            expect(pin,fds[i],expected,i<count && expected ? FD_CLOEXEC : 0);
            assert(fcntl(fds[i],F_GETFD)==FD_CLOEXEC);
        }
        allocation_budget=-1;
        md_fd_origins_unpin(pin);
        files=md_fd_origins_new(); assert(files);
        for (unsigned i=0;i<3;++i) { put(files,fds[i],b,0); numbers[i]=-9; }
    }
    md_fd_origins_release(files);
    for (unsigned i=0;i<3;++i) assert(!close(fds[i]));
    assert(md_test_open_fds()==before);
}
static void receipts(void) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    assert(md_fd_receipt_size(MD_FD_RECEIPT_MAX)<page);
    void *memory=mmap(NULL,page*2,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(memory!=MAP_FAILED && !mprotect((char *)memory+page,page,PROT_NONE));
    int output[MD_FD_RECEIPT_MAX+1];
    assert(!md_fd_receipt_size(0) && !md_fd_receipt_size(MD_FD_RECEIPT_MAX+1));
    assert(md_fd_receipt_reset(NULL,1)==-EINVAL);
    for (unsigned capacity=1;capacity<=MD_FD_RECEIPT_MAX;++capacity) {
        struct md_fd_receipt *receipt=(void *)((char *)memory+page-md_fd_receipt_size(capacity));
        allocation_budget=0;
        assert(!md_fd_receipt_reset(receipt,capacity));
        for (unsigned i=0;i<=MD_FD_RECEIPT_MAX;++i) output[i]=-9;
        assert(!md_fd_receipt_read(receipt,capacity,output) && output[0]==-9);
        struct md_cmsghdr *c=(void *)receipt->control;
        *c=(struct md_cmsghdr){.cmsg_len=MD_CMSG_LEN(capacity*sizeof(int)),
            .cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
        int *numbers=(void *)MD_CMSG_DATA(c);
        for (unsigned i=0;i<capacity;++i) numbers[i]=10+(int)i;
        /* Pointer fields are foreign process addresses, not parser inputs. */
        receipt->message.msg_control=(void *)1; receipt->message.msg_iov=(void *)1;
        assert(md_fd_receipt_read(receipt,capacity,output)==(int)capacity);
        for (unsigned i=0;i<capacity;++i) assert(output[i]==10+(int)i);
        assert(output[capacity]==-9);
        numbers[capacity-1]=-1;
        assert(md_fd_receipt_read(receipt,capacity,output)==-EPROTO);
        assert(output[capacity-1]==10+(int)capacity-1);
        numbers[capacity-1]=10+(int)capacity-1;
        if (capacity>2) {
            numbers[0]=0;
            numbers[1]=INT_MAX;
            assert(md_fd_receipt_read(receipt,capacity,output)==(int)capacity);
            assert(!memcmp(output,numbers,capacity*sizeof(int)) && output[capacity]==-9);
            numbers[capacity-1]=0;
            assert(md_fd_receipt_read(receipt,capacity,output)==-EPROTO);
            assert(output[capacity-1]==10+(int)capacity-1);
            numbers[0]=10; numbers[1]=11;
            numbers[capacity-1]=numbers[1];
            assert(md_fd_receipt_read(receipt,capacity,output)==-EPROTO);
            assert(output[capacity-1]==10+(int)capacity-1);
            numbers[capacity-1]=10+(int)capacity-1;
        }
        ++receipt->message.msg_controllen;
        assert(md_fd_receipt_read(receipt,capacity,output)==-EPROTO);
        --receipt->message.msg_controllen;
        --c->cmsg_len;
        assert(md_fd_receipt_read(receipt,capacity,output)==-EPROTO);
        ++c->cmsg_len;
        c->cmsg_type=SCM_CREDENTIALS;
        assert(md_fd_receipt_read(receipt,capacity,output)==-EPROTO);
        assert(output[capacity-1]==10+(int)capacity-1 && output[capacity]==-9);
        c->cmsg_type=SCM_RIGHTS;
        c->cmsg_len=MD_CMSG_LEN(sizeof(int));
        receipt->message.msg_controllen=MD_CMSG_LEN(sizeof(int));
        receipt->message.msg_flags=MSG_CTRUNC;
        assert(md_fd_receipt_read(receipt,capacity,output)==1 && output[0]==10);
        assert(!md_fd_receipt_reset(receipt,capacity));
        assert(!md_fd_receipt_read(receipt,capacity,output));
        allocation_budget=-1;
    }
    assert(!munmap(memory,page*2));
}
static void expect_export(struct md_fd_origins *table, struct md_fd_channel *expected, int number) {
    struct md_fd_channel *actual=NULL; int slot=-2;
    assert(!md_fd_origins_channel(table,&slot,&actual) && actual==expected && slot==number);
    md_fd_channel_release(actual);
}
static void export_messages(void) {
    md_test_prepare_fd_transfer();
    unsigned before=md_test_open_fds();
    for (unsigned mode=0;mode<5;++mode) {
        struct md_fd_channel *channel=NULL; assert(!md_fd_channel_new(&channel));
        int pipefd[2]; assert(!pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
        struct md_fd_channel_capture capture={0};
        if (mode!=4) assert(!md_fd_channel_capture_begin(channel,getpid(),1,&capture));
        uint64_t token=mode==1 ? 0 : mode==4 ? 41 : capture.request;
        struct iovec vector={&token,mode==2 ? 1 : sizeof(token)};
        union { struct cmsghdr align; char data[CMSG_SPACE(3*sizeof(int))]; } control={0};
        unsigned count=mode==3 ? 3 : 1;
        struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
            .msg_control=control.data,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
        struct cmsghdr *header=CMSG_FIRSTHDR(&message);
        header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS;
        header->cmsg_len=CMSG_LEN(count*sizeof(int));
        for (unsigned i=0;i<count;++i) memcpy(CMSG_DATA(header)+i*sizeof(int),pipefd+1,sizeof(int));
        assert(sendmsg(md_fd_channel_endpoint(channel),&message,MSG_NOSIGNAL)==(ssize_t)vector.iov_len);
        assert(!close(pipefd[1]));
        char byte;
        assert(read(pipefd[0],&byte,1)==-1 && errno==EAGAIN);
        if (mode!=4) {
            struct md_fd_channel_input received;
            int result=md_fd_channel_capture_finish(&capture,&received);
            if (!mode) {
                assert(!result && received.request==token && received.peer==getpid() && received.count==1);
                assert(fcntl(received.fd[0],F_GETFD)==FD_CLOEXEC);
                md_fd_channel_input_close(&received);
            } else assert(result==-EPROTO && !received.count);
            assert(!md_fd_channel_capture_begin(channel,getpid(),1,&capture));
            assert(md_fd_channel_capture_finish(&capture,&received)==-EPROTO && !received.count);
        }
        md_fd_channel_release(channel);
        assert(read(pipefd[0],&byte,1)==0);
        assert(!close(pipefd[0]));
        assert(md_test_open_fds()==before);
    }
    puts("PASS export messages: kernel sender, exact payload, malformed/truncated rights and queued-owner release preserve EOF");
}
static void capture_send(struct md_fd_channel *channel, uint64_t token, int fd, unsigned count) {
    struct iovec vector={&token,sizeof(token)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(2*sizeof(int))]; } control={0};
    assert(count && count<=2);
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
        .msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS;
    header->cmsg_len=CMSG_LEN(count*sizeof(int));
    for (unsigned i=0;i<count;++i) memcpy(CMSG_DATA(header)+i*sizeof(fd),&fd,sizeof(fd));
    assert(sendmsg(md_fd_channel_endpoint(channel),&message,MSG_NOSIGNAL)==sizeof(token));
}
static void capture_capacity(void) {
    unsigned before=md_test_open_fds();
    struct md_fd_channel *channel=NULL;
    assert(!md_fd_channel_new(&channel));
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    for (unsigned slots=0;slots<=2;++slots) {
        int p[2]; assert(!pipe2(p,O_NONBLOCK|O_CLOEXEC));
        struct md_received_fds *fds=NULL; assert(!md_received_fds_reserve(&fds,2));
        struct md_fd_channel_capture lease={0},next={0};
        assert(!md_fd_channel_capture_vector_begin(channel,getpid(),2,fds,MD_FD_CAPTURE_OUTGOING,&lease));
        capture_send(channel,lease.request,p[1],2);
        if (slots<2) assert(!md_fd_channel_capture_begin(channel,getpid(),1,&next));
        if (slots==1) capture_send(channel,next.request,p[1],1);
        assert(!close(p[1]));
        struct md_test_fd_capacity limit=md_test_fd_slots(slots);
        if (!slots) {
            /* Draining another lease latches our failure without an FD.
             * This is a receipt, not a cold lease eligible for migration. */
            md_fd_channel_capture_cancel(&next);
            int endpoint=md_fd_channel_endpoint(channel),confirmed=0;
            struct md_fd_channel_gate gate={.listener=-1,.recipient=getpid(),.slot=endpoint,.inbox=MD_FD_CHANNEL_JOIN};
            assert(md_fd_channel_admit_input(&channel,files,&endpoint,&confirmed,&gate,&lease)==-ESTALE);
        }
        int result=md_fd_channel_capture_vector_finish(&lease);
        if (slots==1) {
            struct md_fd_channel_input in={0};
            assert(!md_fd_channel_capture_finish(&next,&in) && in.count==1);
            assert(write(in.fd[0],"x",1)==1);
            md_fd_channel_input_close(&in);
            char byte; assert(read(p[0],&byte,1)==1 && byte=='x');
        }
        md_test_fd_restore(limit);
        assert(!lease.channel && !fds->truncated);
        if (slots<2) assert(result==-EMFILE && !fds->count);
        else assert(!result && fds->count==2);
        md_received_fds_release(fds);
        char byte; assert(!read(p[0],&byte,1) && !close(p[0]));
    }
    md_fd_origins_release(files);
    md_fd_channel_release(channel);
    assert(md_test_open_fds()==before);
    puts("PASS channel capacity: missing slots are not a stripped suffix, exact EOF and channel reuse");
}
static void channel_captures(void) {
    unsigned before=md_test_open_fds();
    struct md_fd_channel *channel=NULL,*other=NULL;
    assert(!md_fd_channel_new(&channel) && !md_fd_channel_new(&other));
    struct md_fd_channel_capture leases[6]={0};
    int pipes[6][2];
    for (unsigned i=0;i<6;++i) assert(!pipe2(pipes[i],O_CLOEXEC|O_NONBLOCK));
    allocation_budget=0;
    for (unsigned i=0;i<6;++i)
        assert(!md_fd_channel_capture_begin(i==5 ? other : channel,
            getpid()+(i==4),i==3 ? 2 : 1,leases+i));
    assert(leases[0].request==leases[5].request);
    assert(md_fd_channel_capture_begin(channel,getpid(),1,leases)==-EINVAL);
    /* Reverse delivery crosses independent consumers and fork-copied tables.
     * Cancelling one owner must retain packets accepted for every other one. */
    for (int i=5;i>=0;--i) capture_send(i==5 ? other : channel,leases[i].request,pipes[i][1],1);
    capture_send(channel,leases[1].request,pipes[1][1],1);
    capture_send(channel,UINT64_MAX,pipes[3][1],1);
    for (unsigned i=0;i<6;++i) assert(!close(pipes[i][1]));
    char byte;
    for (unsigned i=0;i<6;++i) assert(read(pipes[i][0],&byte,1)==-1 && errno==EAGAIN);
    md_fd_channel_capture_cancel(leases+2);
    assert(!leases[2].channel && read(pipes[2][0],&byte,1)==0);
    for (unsigned i=0;i<6;++i) {
        if (i==2) continue;
        struct md_fd_channel_input result;
        int error=md_fd_channel_capture_finish(leases+i,&result);
        assert(!leases[i].channel);
        if (i==3 || i==4) assert(error==-EPROTO && !result.count);
        else {
            assert(!error && result.count==1 && result.peer==getpid());
            assert(read(pipes[i][0],&byte,1)==-1 && errno==EAGAIN);
            md_fd_channel_input_close(&result);
        }
        assert(read(pipes[i][0],&byte,1)==0);
    }
    /* A terminal sender may never have queued anything. Its retired token
     * cannot capture a later packet or consume a new owner's valid vector. */
    assert(!md_fd_channel_capture_begin(channel,getpid(),1,leases));
    uint64_t retired=leases[0].request;
    md_fd_channel_capture_cancel(leases);
    assert(!close(pipes[2][0]));
    assert(!pipe2(pipes[2],O_CLOEXEC|O_NONBLOCK));
    assert(!md_fd_channel_capture_begin(channel,getpid(),1,leases));
    capture_send(channel,retired,pipes[2][1],1);
    capture_send(channel,leases[0].request,pipes[2][1],1);
    assert(!close(pipes[2][1]));
    struct md_fd_channel_input result;
    assert(!md_fd_channel_capture_finish(leases,&result));
    md_fd_channel_input_close(&result);
    assert(read(pipes[2][0],&byte,1)==0);
    allocation_budget=-1;
    for (unsigned i=0;i<6;++i) assert(!close(pipes[i][0]));
    md_fd_channel_release(channel); md_fd_channel_release(other);
    assert(md_test_open_fds()==before);
    puts("PASS channel captures: independent owners, reverse/duplicate delivery, wrong peer/count/channel, cancellation, late tokens and exact EOF without allocation");
}
static void cold_scalar_custody(struct md_fs_anchor *anchor) {
    unsigned before=md_test_open_fds();
    int data[2]; assert(!pipe2(data,O_CLOEXEC|O_NONBLOCK));
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    for (int step=0;step<6;++step) {
        int flags=step==1 ? FD_CLOEXEC : 0;
        struct md_fd_origins *peer=step==5 ? md_fd_origins_fork(files,1) : NULL;
        assert(step!=5 || peer==files);
        _Alignas(struct md_fd_receipt) unsigned char storage[offsetof(struct md_fd_receipt,control)+MD_CMSG_SPACE(sizeof(int))];
        struct md_fd_receipt *receipt=(void *)storage;
        assert(!md_fd_receipt_reset(receipt,1));
        struct md_fd_return r={0};
        assert(!md_fd_return_begin(&r,files,data[1],md_fs_anchor_object(anchor),flags,receipt,NULL));
        assert(md_fd_return_progress(&r,NULL)==MD_FD_RETURN_ADMIT);
        uint64_t name;
        assert(!md_fd_return_mailbox(&r,&name));
        assert(md_fd_return_slot_available(&r));
        if (peer) {
            /* The opener can die before closing an auxiliary socket. No
             * ephemeral mailbox receiver may start in a surviving table. */
            assert(!name);
            struct md_fd_order turn={0};
            struct md_fd_origin_update update={0};
            assert(!md_fd_return_take_slot(&r,&turn,&update));
            md_fd_origins_release(peer);
            md_fd_origins_finish(&update,-ECANCELED);
            assert(!md_fd_order_complete(&turn)); continue;
        }
        uint64_t cookie=0;
        int limited=0,receiver=md_fd_inbox_receiver(name,&cookie,&limited);
        assert(receiver>=0 && !limited);
        if (step>=3) {
            long error=step==3 ? md_fd_return_offer(&r,getpid()+1,cookie)
                : md_fd_return_offer(&r,getpid(),cookie^UINT64_C(0x8000000000000000));
            assert(error==(step==3 ? -EACCES : -ESTALE));
            char byte;
            assert(recv(receiver,&byte,1,MSG_DONTWAIT)==0);
            assert(!md_fd_return_slot_available(&r) && !md_fd_return_cancel(&r));
            assert(!close(receiver)); continue;
        }
        assert(!md_fd_return_offer(&r,getpid(),cookie));
        assert(md_fd_return_offer(&r,getpid(),cookie)<0);
        if (!step) {
            assert(!md_fd_return_cancel(&r) && !close(receiver));
            expect(files,receiver,NULL,0); continue;
        }
        int fd=md_fd_inbox_collect(receiver,receipt,flags);
        assert(fd>=0 && fcntl(fd,F_GETFD)==flags);
        assert(!md_fd_return_slot_available(&r));
        struct md_fd_order turn={0};
        struct md_fd_origin_update update={0};
        assert(md_fd_return_take_slot(&r,&turn,&update)<0 && !turn.table);
        if (step==1) assert(!md_fd_return_cancel(&r));
        else assert(md_fd_return_finish(&r,-EMFILE,0)==fd);
        expect(files,fd,anchor,(unsigned)flags);
        char byte; assert(write(fd,"a",1)==1 && read(data[0],&byte,1)==1 && byte=='a');
        assert(!close(fd) && !md_fd_origins_retire_slot(files,fd,NULL));
    }
    md_fd_origins_release(files);
    assert(!close(data[0]) && !close(data[1]) && md_test_open_fds()==before);
}
static void single_right_custody(void) {
    unsigned before=md_test_open_fds();
    int pair[2]; assert(!pipe2(pair,O_NONBLOCK|O_CLOEXEC));
    int path=open(".",O_PATH|O_CLOEXEC); assert(path>=0);
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_origins *peer=md_fd_origins_fork(files,1); assert(peer==files);
    /* A peer can survive a terminal stop between installation and copying
     * the descriptor word. Only kernel SCM_RIGHTS joins those two events. */
    for (int shared=1;shared>=0;--shared) {
        for (int opaque=0;opaque<2;++opaque) {
            int fd=opaque ? path : pair[1];
            struct md_fd_return transfer={0};
            assert(!md_fd_return_vector_begin(&transfer,files,&fd,1,NULL,NULL));
            assert(md_fd_return_progress(&transfer,NULL)==MD_FD_RETURN_ADMIT);
            assert(md_fd_return_try_single(&transfer)==(!shared && !opaque));
            assert(!md_fd_return_cancel(&transfer));
        }
        if (shared) md_fd_origins_release(peer);
    }
    md_fd_origins_release(files);
    assert(!close(path) && !close(pair[1]));
    char byte; assert(!read(pair[0],&byte,1) && !close(pair[0]));
    assert(md_test_open_fds()==before);
}
static void vector_custody(void) {
    unsigned before=md_test_open_fds();
    for (unsigned count=1;count<=253;count+=252) for (int cancel=0;cancel<2;++cancel) {
        struct md_fd_channel *channel=NULL; assert(!md_fd_channel_new(&channel));
        int pipefd[2]; assert(!pipe2(pipefd,O_NONBLOCK|O_CLOEXEC));
        struct md_received_fds *output=NULL;
        assert(!md_received_fds_reserve(&output,count));
        struct md_fd_channel_capture capture={0};
        assert(!md_fd_channel_capture_vector_begin(channel,getpid(),count,output,MD_FD_CAPTURE_EXACT,&capture));
        union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))]; } control={0};
        struct iovec vector={&capture.request,sizeof(capture.request)};
        struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,.msg_control=control.bytes,
            .msg_controllen=CMSG_SPACE(count*sizeof(int))};
        control.align=(struct cmsghdr){.cmsg_len=CMSG_LEN(count*sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
        for (unsigned i=0;i<count;++i) memcpy(CMSG_DATA(&control.align)+i*sizeof(int),&pipefd[1],sizeof(int));
        assert(sendmsg(md_fd_channel_endpoint(channel),&message,MSG_NOSIGNAL)==sizeof(uint64_t));
        assert(!close(pipefd[1]));
        if (cancel) md_fd_channel_capture_cancel(&capture);
        else assert(!md_fd_channel_capture_vector_finish(&capture));
        assert(output->count==(cancel ? 0 : count) && !output->truncated);
        md_received_fds_release(output);
        char byte; assert(read(pipefd[0],&byte,1)==0);
        close(pipefd[0]); md_fd_channel_release(channel);
        assert(md_test_open_fds()==before);
    }
    for (int delivered=0;delivered<2;++delivered) for (int shutdown_mode=0;shutdown_mode<3;++shutdown_mode) {
        struct md_fd_channel *channel=NULL; assert(!md_fd_channel_new(&channel));
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        int endpoint=fcntl(md_fd_channel_endpoint(channel),F_DUPFD_CLOEXEC,0); assert(endpoint>=0);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare_channel(files,channel,FD_CLOEXEC,&update));
        md_fd_origins_finish(&update,endpoint);
        int pipefd[2]; assert(!pipe2(pipefd,O_NONBLOCK|O_CLOEXEC));
        int sources[2]={pipefd[1],pipefd[1]};
        struct md_fd_return handoff={0};
        assert(!md_fd_return_vector_begin(&handoff,files,sources,2,NULL,NULL));
        assert(md_fd_return_progress(&handoff,NULL)==MD_FD_RETURN_READY);
        assert(!close(pipefd[1]));
        int installed=-1;
        if (delivered) {
            uint64_t token=0; struct iovec vector={&token,sizeof(token)};
            union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control={0};
            struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,.msg_control=control.bytes,
                .msg_controllen=CMSG_LEN(sizeof(int))};
            assert(recvmsg(endpoint,&message,MSG_CMSG_CLOEXEC)==sizeof(token) && token==handoff.request);
            assert(message.msg_flags&MSG_CTRUNC);
            memcpy(&installed,CMSG_DATA(&control.align),sizeof(installed));
            assert(fcntl(installed,F_GETFD)==FD_CLOEXEC);
        }
        if (shutdown_mode) assert(!shutdown(endpoint,SHUT_RD));
        /* Retire only outstanding custody, not the kernel-published prefix.
         * EOF on the channel is not the result of the application's copy. */
        if (shutdown_mode==2) assert(md_fd_return_finish(&handoff,-EFAULT,0)==-EFAULT);
        else assert(!md_fd_return_cancel(&handoff));
        if (installed>=0) assert(fcntl(installed,F_GETFD)==FD_CLOEXEC && !close(installed));
        char byte; assert(read(pipefd[0],&byte,1)==0);
        close(pipefd[0]); close(endpoint); md_fd_origins_release(files); md_fd_channel_release(channel);
        assert(md_test_open_fds()==before);
    }
    puts("PASS ancillary vector custody: 1/253 captures, cancelled queues, partial kernel publication and retained caller FDs");
}
static void infrastructure(void) {
    unsigned before=md_test_open_fds();
    struct md_fd_channel *channel=NULL;
    allocation_budget=0; assert(md_fd_channel_new(&channel)==-ENOMEM && !channel);
    allocation_budget=-1; assert(!md_fd_channel_new(&channel));
    struct md_fd_origins *table=md_fd_origins_new(); assert(table);
    struct md_fd_origin_update update;
    for (int budget=0;budget<2;++budget) {
        allocation_budget=budget;
        assert(md_fd_origins_prepare_channel(table,channel,FD_CLOEXEC,&update)==-ENOMEM);
        allocation_budget=-1; expect_export(table,NULL,-1);
    }
    assert(!md_fd_origins_prepare_channel(table,channel,FD_CLOEXEC,&update));
    allocation_budget=0; md_fd_origins_finish(&update,10); allocation_budget=-1;
    expect_export(table,channel,10);
    struct md_fd_mutation duplicate={0}; unsigned long args[6]={10,11,O_CLOEXEC};
    assert(!md_fd_mutation_prepare(table,SYS_dup3,args,&duplicate));
    allocation_budget=0; assert(!md_fd_mutation_finish(&duplicate,table,11)); allocation_budget=-1;
    assert(!md_fd_origins_close_range(table,10,10,0)); expect_export(table,channel,11);
    struct md_fd_origins *copy=md_fd_origins_fork(table,0), *shared=md_fd_origins_fork(table,1);
    assert(copy && shared==table);
    md_fd_origins_exec(copy); expect_export(copy,NULL,-1); expect_export(table,channel,11);
    assert(!md_fd_origins_set_flags(table,11,0)); md_fd_origins_exec(table);
    expect_export(shared,channel,11);
    put(table,11,NULL,0); expect_export(table,NULL,-1);
    assert(!md_fd_origins_prepare_channel(table,channel,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,12);
    struct md_fd_mutation closing={0}; args[0]=12;
    assert(!md_fd_mutation_prepare(table,SYS_close,args,&closing));
    assert(!md_fd_mutation_abandon(&closing,table));
    struct md_fd_channel *unknown=NULL; int slot;
    assert(md_fd_origins_channel(table,&slot,&unknown)==-ESTALE && !unknown);
    md_fd_origins_exec(table);
    assert(md_fd_origins_channel(table,&slot,&unknown)==-ESTALE && !unknown);
    assert(!md_fd_origins_close_range(table,12,12,0)); expect_export(table,NULL,-1);
    md_fd_origins_release(shared); md_fd_origins_release(copy); md_fd_origins_release(table);
    md_fd_channel_release(channel); assert(md_test_open_fds()==before);
    puts("PASS export infrastructure: shared/copied tables, dup, replacement, flags, exec, ambiguous terminal fail-closed and allocation rollback");
}
static void channel_reconciliation(void) {
    unsigned before=md_test_open_fds();
    for (unsigned mode=0;mode<6;++mode) {
        struct md_fd_channel *channel=NULL,*different=NULL;
        assert(!md_fd_channel_new(&channel) && !md_fd_channel_new(&different));
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        int number=fcntl(md_fd_channel_endpoint(channel),F_DUPFD_CLOEXEC,0); assert(number>=0);
        struct md_fd_origin_update update={0};
        assert(!md_fd_origins_prepare_channel(files,channel,FD_CLOEXEC,&update));
        md_fd_origins_finish(&update,number);
        assert(!md_fd_origins_abandon_range(files,number,number));
        if (mode==1) assert(!fcntl(number,F_SETFD,0));
        if (mode==2) {
            int file=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(file>=0);
            assert(dup3(file,number,O_CLOEXEC)==number && !close(file));
        }
        if (mode==3) assert(!close(number));
        if (mode==4) assert(dup3(md_fd_channel_endpoint(different),number,O_CLOEXEC)==number);
        unsigned present=md_test_open_fds();
        struct md_fd_channel *candidate=NULL; int slot=-1;
        allocation_budget=0;
        assert(!md_fd_origins_channel_candidate(files,&slot,&candidate) && candidate==channel && slot==number);
        struct md_fd_channel_observation o={.error=-EPERM};
        assert(md_fd_channel_resolve(candidate,files,number,&o)==-EPERM);
        struct md_fd_channel *unresolved=NULL;
        assert(md_fd_origins_channel(files,&slot,&unresolved)==-ESTALE && !unresolved);
        o=(struct md_fd_channel_observation){.length=sizeof(o.cookie)};
        int flags=fcntl(number,F_GETFD);
        if (flags<0) o.error=-errno;
        else {
            o.flags=(unsigned)flags;
            if (getsockopt(number,SOL_SOCKET,SO_COOKIE,&o.cookie,&o.length)) o.error=-errno;
        }
        if (mode==5) {
            struct md_fd_channel_observation invalid=o; invalid.length=1;
            assert(md_fd_channel_resolve(candidate,files,number,&invalid)==-EPROTO);
        }
        assert(!md_fd_channel_resolve(candidate,files,number,&o));
        assert(md_fd_channel_resolve(candidate,files,number,&o)==-ESTALE);
        md_fd_channel_release(candidate);
        allocation_budget=-1;
        assert(md_test_open_fds()==present);
        int same=mode<2 || mode==5;
        expect_export(files,same ? channel : NULL,same ? number : -1);
        if (mode!=3) assert(fcntl(number,F_GETFD)==flags && !close(number));
        md_fd_origins_release(files); md_fd_channel_release(channel); md_fd_channel_release(different);
        assert(md_test_open_fds()==before);
    }
    puts("PASS channel reconciliation: same/closed/replaced slot, CLOEXEC, denied observation, malformed reply, no allocation or guest close");
}
static void received_custody(void) {
    unsigned before=md_test_open_fds();
    int pipes[2]; assert(!pipe2(pipes,O_CLOEXEC|O_NONBLOCK));
    struct md_received_fds *sources=NULL;
    assert(md_received_fds_reserve(&sources,0)==-EINVAL && !sources);
    assert(md_received_fds_reserve(&sources,UINT_MAX)==-EINVAL && !sources);
    assert(!md_received_fds_reserve(&sources,1));
    sources->fds[sources->count++]=pipes[1];
    assert(!md_received_fds_reserve(&sources,254) && sources->count==1 && sources->fds[0]==pipes[1]);
    allocation_budget=0;
    struct md_received_fds *inspection=md_received_fds_retain(sources);
    assert(inspection==sources && sources->references==2);
    assert(md_received_fds_reserve(&sources,1024)==-EBUSY);
    md_received_fds_release(sources);
    char byte; assert(read(pipes[0],&byte,1)==-1 && errno==EAGAIN);
    assert(inspection->references==1 && fcntl(inspection->fds[0],F_GETFD)>=0);
    md_received_fds_release(inspection);
    assert(read(pipes[0],&byte,1)==0);
    allocation_budget=-1;
    assert(!close(pipes[0]) && md_test_open_fds()==before);
    puts("PASS received FD custody: immutable shared vector, allocation-free pins, owner cancellation and last-reader EOF");
}
static void received_export(void) {
    unsigned before=md_test_open_fds();
    int pipes[2],out[2]={-1,-1};
    assert(!pipe2(pipes,O_CLOEXEC));
    struct md_received_fds *sources=NULL;
    for (unsigned i=0;i<2;++i) assert(!md_received_fds_append(&sources,pipes[i],NULL));
    assert(md_received_fds_take_raw(sources,out,1)==-EPROTO);
    sources->truncated=1;
    assert(md_received_fds_take_raw(sources,out,2)==-EPROTO);
    sources->truncated=0;
    struct md_received_fds *pin=md_received_fds_retain(sources);
    assert(md_received_fds_take_raw(sources,out,2)==-EBUSY);
    md_received_fds_release(pin);
    assert(out[0]==-1 && out[1]==-1 && sources->count==2);
    allocation_budget=0;
    assert(!md_received_fds_take_raw(sources,out,2) && !sources->count);
    md_received_fds_release(sources);
    allocation_budget=-1;
    char byte;
    assert(out[0]==pipes[0] && out[1]==pipes[1]);
    assert(write(out[1],"!",1)==1 && read(out[0],&byte,1)==1 && byte=='!');
    assert(!close(out[1]) && !close(out[0]) && md_test_open_fds()==before);
}
static void received_origins(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    unsigned before=md_test_open_fds();
    struct md_received_fds *sources=NULL;
    assert(!md_received_fds_reserve(&sources,4));
    for (unsigned i=0;i<4;++i) {
        int fd=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(fd>=0);
        sources->fds[sources->count++]=fd;
    }
    struct md_fd_object *origins[]={md_fs_anchor_object(a),NULL,md_fs_anchor_object(b),md_fs_anchor_object(a)};
    struct md_fd_object *unknown[4]={0}, *selected[4];
    assert(md_received_fds_annotate(sources,origins,3)==-EINVAL);
    allocation_budget=0;
    assert(!md_received_fds_annotate(sources,unknown,4) && !sources->origins);
    assert(md_received_fds_annotate(sources,origins,4)==-ENOMEM && !sources->origins);
    allocation_budget=1;
    assert(!md_received_fds_annotate(sources,origins,4) && !allocation_budget);
    int raw[4]={-1,-1,-1,-1};
    assert(md_received_fds_take_raw(sources,raw,4)==-EOPNOTSUPP && sources->count==4 && raw[0]==-1);
    allocation_budget=0;
    assert(md_received_fds_annotate(sources,unknown,4)==-EBUSY);
    assert(md_received_fds_reserve(&sources,4)==-EBUSY);
    int indices[]={3,2,1,3}, output[]={-1,-1,-1,-1};
    assert(md_received_fds_select(sources,indices,4,output,NULL)==-EOPNOTSUPP && output[0]==-1);
    indices[3]=4;
    assert(md_received_fds_select(sources,indices,4,output,selected)==-EINVAL && output[0]==-1);
    indices[3]=3;
    assert(!md_received_fds_select(sources,indices,4,output,selected));
    assert(selected[0]==md_fs_anchor_object(a) && selected[1]==md_fs_anchor_object(b)
        && !selected[2] && selected[3]==md_fs_anchor_object(a));
    for (unsigned i=0;i<4;++i) assert(output[i]==sources->fds[indices[i]]);
    struct md_received_fds *retained=md_received_fds_retain(sources);
    assert(md_received_fds_annotate(sources,origins,4)==-EBUSY);
    md_received_fds_release(sources);
    assert(!md_received_fds_select(retained,indices,4,output,selected));
    md_received_fds_release(retained);
    allocation_budget=-1;
    assert(md_test_open_fds()==before);
    puts("PASS received origins: one lazy allocation, unknown/repeated/reordered selections, immutable custody, fail-closed unannotated consumers and rollback");
}
static void vector_preparation(struct md_fs_anchor *a, struct md_fs_anchor *b, int observed) {
    unsigned before=md_test_open_fds();
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_object *origins[]={md_fs_anchor_object(a),md_fs_anchor_object(b),NULL};
    struct md_fd_origin_update updates[3]; int numbers[3], source=open("/dev/null",O_RDONLY|O_CLOEXEC);
    assert(source>=0); int sources[]={source,source,source};
    union { struct cmsghdr align; char bytes[512]; } storage={0};
    struct md_fd_receipt *memory=(void *)storage.bytes;
    assert(md_fd_receipt_size(3)<=sizeof(storage) && !md_fd_receipt_reset(memory,3));
    struct md_fd_table_observation observation={0};
    struct md_fd_return_publication receipt={.origins=origins,.updates=updates,.numbers=numbers,
        .memory=observed ? NULL : memory,.observation=observed ? &observation : NULL,
        .directory=source,.flags=FD_CLOEXEC};
    /* One bucket array, one entry per known origin, no entry for unknowns. */
    for (int budget=0;budget<3;++budget) {
        struct md_fd_origins *candidate=md_fd_origins_new(); assert(candidate);
        struct md_fd_return operation={0}; allocation_budget=budget;
        assert(md_fd_return_vector_begin(&operation,candidate,sources,3,&receipt,NULL)==-ENOMEM);
        allocation_budget=-1;
        assert(!operation.files.table && !operation.delivery.capacity && !operation.vector);
        assert(!md_fd_return_cancel(&operation));
        struct md_fd_order turn={0}; assert(md_fd_order_begin(candidate,&turn,NULL)==1);
        assert(!md_fd_order_cancel(&turn));
        md_fd_origins_release(candidate);
    }
    struct md_fd_order blocking={0}; assert(md_fd_order_begin(files,&blocking,NULL)==1);
    assert(!md_fd_order_start(&blocking));
    struct md_fd_return operation={0};
    assert(!md_fd_return_vector_begin(&operation,files,sources,3,&receipt,NULL));
    assert(md_fd_return_progress(&operation,NULL)==MD_FD_RETURN_WAIT);
    allocation_budget=0;
    assert(!md_fd_return_cancel(&operation) && !md_fd_order_complete(&blocking));
    assert(!observation.capacity);
    allocation_budget=-1;
    md_fd_origins_release(files); close(source); assert(md_test_open_fds()==before);
    printf("PASS annotated return preparation observed=%d: allocation rollback, queued cancellation and no admission/observation before the destination turn\n",observed);
}
static void observed_delivery(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    unsigned before=md_test_open_fds();
    int directory=open("/proc/self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_object *origins[]={md_fs_anchor_object(a),md_fs_anchor_object(b),NULL};
    struct md_fd_origin_update updates[3]; int numbers[3];
    struct md_fd_table_observation observation={0};
    struct md_fd_delivery delivery={0};
    assert(!md_fd_delivery_prepare_observed(&delivery,files,origins,FD_CLOEXEC,3,updates,numbers,&observation));
    allocation_budget=0;
    assert(md_fd_delivery_publish(&delivery)==-EINVAL);
    assert(!md_fd_table_observation_begin(&observation,directory,3));
    assert(!md_fd_delivery_publish(&delivery));
    for (unsigned i=0;i<2;++i) assert(dup3(directory,observation.candidates[i],O_CLOEXEC)==observation.candidates[i]);
    assert(md_fd_delivery_publish(&delivery)==2);
    assert(md_fd_delivery_publish(&delivery)==-EALREADY);
    for (unsigned i=0;i<2;++i) {
        assert(numbers[i]==observation.candidates[i]);
        unsigned flags=0; struct md_fs_anchor *actual=md_fd_origins_get(files,numbers[i],&flags);
        assert(md_fs_anchor_object(actual)==origins[i] && flags==FD_CLOEXEC); md_fs_anchor_release(actual);
        assert(!close(numbers[i]));
    }
    md_fd_delivery_dispose(&delivery); md_fd_origins_release(files); close(directory);
    allocation_budget=-1;
    assert(md_test_open_fds()==before);
    puts("PASS observed delivery: allocation-free capture, empty retry, partial publication and once-only ownership");
}
static void observed_return_failure(struct md_fs_anchor *a) {
    unsigned before=md_test_open_fds();
    struct md_fd_channel *channel=NULL; assert(!md_fd_channel_new(&channel));
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    int endpoint=fcntl(md_fd_channel_endpoint(channel),F_DUPFD_CLOEXEC,0); assert(endpoint>=0);
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare_channel(files,channel,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,endpoint);
    int source=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(source>=0);
    for (int offered=1;offered>=0;--offered) {
        int directory=offered ? open("/proc/self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC) : source;
        assert(directory>=0);
        struct md_fd_table_observation observation={0};
        int number=-19;
        struct md_fd_object *object=md_fs_anchor_object(a);
        struct md_fd_return_publication publication={.origins=&object,.updates=&update,.numbers=&number,
            .observation=&observation,.directory=directory,.flags=FD_CLOEXEC};
        struct md_fd_return operation={0};
        assert(!md_fd_return_vector_begin(&operation,files,&source,1,&publication,NULL));
        assert(md_fd_return_progress(&operation,NULL)==(offered ? MD_FD_RETURN_READY : -ENOTDIR));
        struct md_fd_order next={0}; assert(!md_fd_order_begin(files,&next,NULL));
        if (offered) assert(!close(directory));
        else assert(!shutdown(endpoint,SHUT_RD));
        allocation_budget=0;
        assert(md_fd_return_cancel(&operation)==(offered ? -EBADF : 0));
        assert(!operation.files.table && !operation.channel && !operation.delivery.capacity && number==-19);
        assert(md_fd_order_state(&next)==MD_RESOURCE_ORDER_READY && !md_fd_order_cancel(&next));
        if (offered) {
            char byte;
            assert(recv(endpoint,&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
        }
        allocation_budget=-1;
    }
    close(source); close(endpoint); md_fd_origins_release(files); md_fd_channel_release(channel);
    assert(md_test_open_fds()==before);
    puts("PASS observed return failure: failed arming/lost directory preserve explicit errors, drain queued rights and release table/channel turns");
}
static struct md_fd_message *message_capture(struct md_fd_origins *source, unsigned count) {
    int fds[MD_FD_RECEIPT_MAX];
    for (unsigned i=0;i<count;++i) fds[i]=7+i%3;
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(source,&turn,NULL)==1 && !md_fd_order_start(&turn));
    struct md_fd_message *record=NULL;
    allocation_budget=1;
    assert(!md_fd_message_capture(source,fds,count,&record) && !allocation_budget);
    allocation_budget=-1;
    assert(!md_fd_order_complete(&turn));
    return record;
}
static void message_vector(const struct md_fd_message *record, struct md_fs_anchor *a,
        struct md_fs_anchor *b) {
    assert(md_fd_message_count(record)==MD_FD_RECEIPT_MAX);
    struct md_fd_object *const *origins=md_fd_message_origins(record);
    for (unsigned i=0;i<MD_FD_RECEIPT_MAX;++i)
        assert(origins[i]==md_fs_anchor_object(i%3==0 ? a : i%3==1 ? b : NULL));
}
static void message_custody(struct md_fs_anchor *a, struct md_fs_anchor *b) {
    unsigned before=md_test_open_fds();
    struct md_fd_origins *source=md_fd_origins_new(); assert(source);
    put(source,7,a,0); put(source,8,b,0);
    struct md_fd_messages *messages=NULL;
    struct md_fd_message *failed=NULL;
    int number=7;
    allocation_budget=0;
    assert(md_fd_messages_new(&messages)==-ENOMEM && !messages);
    assert(md_fd_message_capture(source,&number,1,&failed)==-ENOMEM && !failed);
    assert(md_fd_message_capture(source,&number,0,&failed)==-EINVAL && !failed);
    assert(md_fd_message_capture(source,&number,UINT_MAX,&failed)==-EINVAL && !failed);
    allocation_budget=-1;
    assert(!md_fd_messages_new(&messages) && md_fd_messages_fd(messages)==-1);
    assert(!md_fd_messages_dispatch(messages) && !md_fd_messages_count(messages));
    struct md_fd_message *record=message_capture(source,MD_FD_RECEIPT_MAX);
    struct md_fd_message *duplicate=message_capture(source,MD_FD_RECEIPT_MAX);
    struct md_fd_message *replacement=message_capture(source,MD_FD_RECEIPT_MAX);
    put(source,7,b,0); md_fd_origins_release(source);
    message_vector(record,a,b);
    int carrier[2], pipefd[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,carrier)
        && !pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
    struct md_ipc_connection connection={.link={1,2,3},.side=1}, wrong=connection;
    assert(md_fd_messages_publish(messages,record,&connection,pipefd[0],pipefd[0])==-ENOTSOCK);
    assert(md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[1])==-EINVAL);
    assert(!fcntl(pipefd[0],F_SETFD,0));
    assert(md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0])==-EINVAL);
    assert(!fcntl(pipefd[0],F_SETFD,FD_CLOEXEC));
    assert(md_fd_messages_publish(messages,record,&connection,carrier[0],-1)==-EBADF);
    assert(md_fd_messages_fd(messages)==-1 && !md_fd_messages_count(messages));
    /* Cold admission cannot hide EMFILE or consume the caller's monitor. */
    struct rlimit old, limited;
    assert(!getrlimit(RLIMIT_NOFILE,&old)); limited=old;
    if (limited.rlim_cur>MD_TEST_FD_LIMIT) limited.rlim_cur=MD_TEST_FD_LIMIT;
    assert(!setrlimit(RLIMIT_NOFILE,&limited));
    struct md_test_fd_fill fill={0};
    md_test_fd_fill(&fill,carrier[0]);
    assert(md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0])==-EMFILE);
    assert(md_fd_messages_fd(messages)==-1 && !md_fd_messages_count(messages)
        && fcntl(pipefd[0],F_GETFD)==FD_CLOEXEC);
    assert(!setrlimit(RLIMIT_NOFILE,&old));
    md_test_fd_drain(&fill);
    allocation_budget=0;
    assert(!md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0]));
    assert(md_fd_messages_publish(messages,duplicate,&connection,carrier[0],pipefd[0])==-EEXIST);
    assert(md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0])==-ESTALE);
    struct md_fd_message *pin=NULL;
    wrong.side=0;
    assert(md_fd_messages_find(messages,&wrong,carrier[0],&pin)==-EXDEV && !pin);
    wrong=connection; ++wrong.link[0];
    assert(md_fd_messages_find(messages,&wrong,carrier[0],&pin)==-EXDEV && !pin);
    assert(md_fd_messages_find(messages,&connection,carrier[1],&pin)==-ENODATA && !pin);
    assert(!md_fd_messages_find(messages,&connection,carrier[0],&pin) && pin==record);
    md_fd_message_release(record);
    assert(!close(pipefd[1]) && md_fd_messages_dispatch(messages)==1);
    assert(!md_fd_messages_count(messages) && !md_fd_messages_dispatch(messages));
    assert(md_fd_messages_find(messages,&connection,carrier[0],&failed)==-ENODATA && !failed);
    message_vector(pin,a,b);
    assert(md_fd_messages_publish(messages,pin,&connection,carrier[0],-1)==-ESTALE);
    md_fd_message_release(pin);
    /* Queued readiness from a withdrawn record cannot expire its successor,
     * even when the same carrier cookie is reused by the authority. */
    assert(!pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
    assert(!md_fd_messages_publish(messages,duplicate,&connection,carrier[0],pipefd[0]));
    assert(!close(pipefd[1]) && !md_fd_messages_withdraw(messages,duplicate));
    assert(md_fd_messages_withdraw(messages,duplicate)==-ENOENT);
    md_fd_message_release(duplicate);
    assert(!pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
    assert(!md_fd_messages_publish(messages,replacement,&connection,carrier[0],pipefd[0]));
    assert(!md_fd_messages_dispatch(messages) && md_fd_messages_count(messages)==1);
    assert(write(pipefd[1],"x",1)==1 && md_fd_messages_dispatch(messages)==-EPROTO);
    assert(md_fd_messages_count(messages)==1 && !md_fd_messages_dispatch(messages));
    assert(!md_fd_messages_find(messages,&connection,carrier[0],&failed) && failed==replacement);
    md_fd_message_release(failed);
    assert(!close(pipefd[1]) && md_fd_messages_dispatch(messages)==1);
    md_fd_messages_free(messages);
    message_vector(replacement,a,b); md_fd_message_release(replacement);
    assert(!close(carrier[0]) && !close(carrier[1]));
    allocation_budget=-1;
    assert(md_test_open_fds()==before);
    puts("PASS message origins: exact-sized capture, allocation/EMFILE rollback, directional lookup, pinned EOF retirement, stale events and malformed monitor");
}
static void message_batches(struct md_fs_anchor *a) {
    unsigned before=md_test_open_fds();
    struct md_fd_origins *source=md_fd_origins_new(); assert(source);
    put(source,7,a,0);
    struct md_fd_messages *messages=NULL; assert(!md_fd_messages_new(&messages));
    struct md_ipc_connection connection={.link={4},.side=0};
    enum { RECORDS=80 };
    int writers[RECORDS];
    for (unsigned i=0;i<RECORDS;++i) {
        struct md_fd_message *record=message_capture(source,1);
        int carrier[2], pipefd[2];
        assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,carrier)
            && !pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
        assert(!md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0]));
        md_fd_message_release(record);
        assert(!close(carrier[0]) && !close(carrier[1])); writers[i]=pipefd[1];
    }
    assert(md_fd_messages_count(messages)==RECORDS);
    allocation_budget=0;
    for (unsigned i=0;i<RECORDS;++i) assert(!close(writers[i]));
    for (unsigned i=0;i<RECORDS/16;++i) assert(md_fd_messages_dispatch(messages)==16);
    assert(!md_fd_messages_dispatch(messages) && !md_fd_messages_count(messages));
    allocation_budget=-1;
    struct md_fd_message *record=message_capture(source,1);
    md_fd_origins_release(source);
    int carrier[2], pipefd[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,carrier)
        && !pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
    assert(!md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0]));
    allocation_budget=0;
    md_fd_messages_free(messages);
    assert(md_fd_message_count(record)==1 && md_fd_message_origins(record)[0]==md_fs_anchor_object(a));
    assert(fcntl(pipefd[0],F_GETFD)==-1 && errno==EBADF);
    assert(!close(carrier[0]) && !close(carrier[1]) && !close(pipefd[1]));
    allocation_budget=-1;
    messages=NULL;
    assert(!md_fd_messages_new(&messages));
    assert(md_fd_messages_publish(messages,record,&connection,-1,-1)==-ESTALE);
    md_fd_messages_free(messages); md_fd_message_release(record);
    assert(md_test_open_fds()==before);
    puts("PASS message registry: bounded 16-event dispatch, colliding buckets, owner teardown with pinned worker vector, no carrier retention");
}
struct message_reader { struct md_fd_message *record; int ready; };
static void *read_message(void *opaque) {
    struct message_reader *reader=opaque;
    /* EVENT_WAIT: owner cancellation precedes inspection; timeout fails the
     * fixture, while the supervisor retains the pin through worker join. */
    assert(!md_event_wait_fd(reader->ready,POLLIN,md_event_now()+5000000000LL));
    uint64_t ready; assert(read(reader->ready,&ready,sizeof(ready))==sizeof(ready));
    assert(md_fd_message_count(reader->record)==1);
    struct md_fs_anchor *origin=md_fs_anchor_from_object(md_fd_message_origins(reader->record)[0]);
    struct stat identity;
    assert(origin && !fstat(md_fs_anchor_fd(origin),&identity) && S_ISDIR(identity.st_mode));
    return NULL;
}
static void message_worker(void) {
    unsigned before=md_test_open_fds();
    struct md_mount_namespace *view=md_mount_namespace_new(); assert(view);
    struct md_fs_anchor *origin=capture(view,open("/",O_PATH|O_CLOEXEC));
    struct md_fd_origins *source=md_fd_origins_new(); assert(source);
    put(source,7,origin,0);
    struct md_fd_message *record=message_capture(source,1);
    md_fd_origins_release(source); md_fs_anchor_release(origin); md_mount_namespace_release(view);
    struct md_fd_messages *messages=NULL; assert(!md_fd_messages_new(&messages));
    struct md_ipc_connection connection={.link={5},.side=1};
    int carrier[2], pipefd[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,carrier)
        && !pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
    assert(!md_fd_messages_publish(messages,record,&connection,carrier[0],pipefd[0]));
    struct message_reader reader={.record=md_fd_message_retain(record),
        .ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK)};
    assert(reader.ready>=0);
    pthread_t worker; assert(!pthread_create(&worker,NULL,read_message,&reader));
    md_fd_message_release(record); md_fd_messages_free(messages);
    assert(!close(carrier[0]) && !close(carrier[1]) && !close(pipefd[1]));
    uint64_t ready=1; assert(write(reader.ready,&ready,sizeof(ready))==sizeof(ready));
    /* EVENT_WAIT: immutable inspection finishes; runner bounds a stuck join. */
    assert(!pthread_join(worker,NULL));
    md_fd_message_release(reader.record);
    assert(!close(reader.ready) && md_test_open_fds()==before);
    puts("PASS message worker: source table, mount owner and registry die before inspection; supervisor pin ends after join");
}
static void provisional_custody(struct md_fs_anchor *anchor) {
    for (unsigned flags=0;flags<=FD_CLOEXEC;++flags) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
        struct md_fd_origin_update update;
        struct md_fd_order turn={0};
        assert(!md_fd_origins_prepare(files,anchor,flags,&update));
        assert(md_fd_origins_prepare_custody(&update,loan,&turn)==-EBUSY);
        assert(md_fd_order_begin(files,&turn,NULL)==1);
        assert(md_fd_origins_prepare_custody(&update,loan,&turn)==-EBUSY);
        assert(!md_fd_order_start(&turn));
        allocation_budget=0;
        assert(md_fd_origins_prepare_custody(&update,loan,&turn)==-ENOMEM);
        allocation_budget=-1;
        assert(!md_fd_origins_prepare_custody(&update,loan,&turn));
        allocation_budget=0;
        md_fd_origins_release_custody(&update);
        md_fd_origins_finish(&update,10);
        assert(!md_fd_origins_has_loans(files)); expect(files,10,anchor,flags);
        allocation_budget=-1;
        assert(!md_fd_origins_prepare(files,anchor,flags,&update));
        assert(!md_fd_origins_prepare_custody(&update,loan,&turn));
        allocation_budget=0;
        md_fd_origins_finish(&update,11);
        assert(md_fd_origins_loan_matches(&turn,11,loan)==1);
        md_fd_loan_end(loan);
        int number=-1;
        assert(md_fd_origins_loan_next(&turn,&number)==1 && number==11);
        assert(!md_fd_origins_close_range(files,11,11,0) && !md_fd_origins_has_loans(files));
        assert(!md_fd_order_complete(&turn));
        md_fd_loan_release(loan); md_fd_origins_release(files);
        allocation_budget=-1;
    }
    puts("PASS provisional FD custody: table-turn admission, actual CLOEXEC flags, allocation failure, publication and exact retirement");
}
static void native_loans(void) {
    for (int budget=0;budget<=3;++budget) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
        struct md_fd_order turn={0};
        assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
        struct md_fd_origin_update update={0};
        assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
        allocation_budget=budget;
        int result=md_fd_origins_prepare_loan(&update,loan);
        allocation_budget=-1;
        assert(result==(budget<3 ? -ENOMEM : 0));
        md_fd_origins_finish(&update,result ? result : 14);
        if (!result) {
            assert(md_fd_origins_loan_matches(&turn,14,loan)==1);
            unsigned long args[6]={14,(1UL<<32)|FIOCLEX,~0UL};
            struct md_fd_loan *held=NULL; int selected=-1;
            assert(!md_fd_mutation_loan(&turn,SYS_ioctl,args,&selected,&held) && !held);
            args[1]=(1UL<<32)|FIONCLEX;
            assert(md_fd_mutation_loan(&turn,SYS_ioctl,args,&selected,&held)==1);
            assert(selected==14 && held==loan);
            md_fd_loan_release(held);
            md_fd_loan_end(loan);
            int number=-1;
            assert(md_fd_origins_loan_next(&turn,&number)==1 && number==14);
            assert(!md_fd_origins_close_range(files,14,14,0));
        }
        assert(!md_fd_origins_has_loans(files));
        md_fd_loan_end(loan); md_fd_loan_release(loan);
        assert(!md_fd_order_complete(&turn)); md_fd_origins_release(files);
    }
    puts("PASS metadata-free native FD loans: allocation failures, publication and exact retirement");
}
static void native_input_pin(void) {
    unsigned pin_before=md_test_open_fds();
    int pipe_fds[2];
    assert(!pipe2(pipe_fds,O_NONBLOCK|O_CLOEXEC));
    struct md_fd_object *pin=md_fd_native_pin_new(pipe_fds[1]);
    assert(pin);
    struct stat pinned, original;
    assert(!fstat(pipe_fds[1],&original));
    assert(!fstat(md_fd_native_pin_descriptor(pin),&pinned));
    assert(original.st_dev==pinned.st_dev && original.st_ino==pinned.st_ino);
    assert(!md_fs_anchor_from_object(pin));
    close(pipe_fds[1]);
    char byte;
    assert(read(pipe_fds[0],&byte,1)==0);
    md_fd_object_release(pin);
    allocation_budget=0;
    assert(!md_fd_native_pin_new(pipe_fds[0]) && errno==ENOMEM);
    allocation_budget=-1;
    close(pipe_fds[0]);
    assert(!pipe2(pipe_fds,O_NONBLOCK|O_CLOEXEC));
    struct md_identity root=md_identity_new(0,0);
    struct md_test_fd_capacity one=md_test_fd_slots(1);
    struct md_fd_input inputs[2]={0};
    assert(!md_fd_input_capture(pipe_fds[1],&root,inputs,0));
    assert(!md_fd_input_capture(pipe_fds[0],&root,inputs,1));
    md_test_fd_restore(one);
    pin=inputs[0].pin;
    assert(pin && md_descriptor_inode_is(pin));
    assert(inputs[1].pin==pin);
    md_fd_object_release(inputs[1].pin);
    assert(!fstat(pipe_fds[1],&original));
    assert(!md_descriptor_inode_chown(pin,&root,71,72));
    assert(!md_descriptor_inode_chmod(pin,&root,0640));
    assert(!fstat(md_fd_native_pin_descriptor(pin),&pinned));
    assert(pinned.st_uid==original.st_uid && pinned.st_gid==original.st_gid && pinned.st_mode==original.st_mode);
    assert(!md_descriptor_inode_stat(pin,&root,&pinned));
    assert(pinned.st_uid==71 && pinned.st_gid==72 && pinned.st_mode==(S_IFIFO|0640));
    close(pipe_fds[1]);
    assert(read(pipe_fds[0],&byte,1)==0);
    md_fd_object_release(pin); close(pipe_fds[0]);
    for (int budget=0;budget<2;++budget) {
        assert(!pipe2(pipe_fds,O_NONBLOCK|O_CLOEXEC));
        allocation_budget=budget;
        struct md_fd_input input={0};
        int error=md_fd_input_capture(pipe_fds[1],&root,&input,0);
        allocation_budget=-1;
        if (input.pin) { assert(!error); md_fd_object_release(input.pin); }
        else assert(error==-ENOMEM);
        close(pipe_fds[0]); close(pipe_fds[1]);
    }
    md_identity_release(&root);
    assert(md_test_open_fds()==pin_before);
}
static void publish_marked(struct md_fd_order *turn,struct md_fd_attempt *attempt,int fd) {
    assert(md_fd_attempt_finish(turn,attempt,fd)==1);
    assert(md_fd_mark_read(turn,fd)==1);
    assert(!md_fd_origins_set_flags(turn->table,fd,FD_CLOEXEC));
    assert(!md_fd_mark_read(turn,fd));
}
static void interrupted_range(void) {
    struct md_fd_origins *files=md_fd_origins_new();
    struct md_fd_order turn={0};
    struct md_fd_pending_mark *log=NULL;
    assert(files && md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    int numbers[]={31,32,63,64,94,95,96,INT_MAX-1},copy[8];
    assert(md_fd_journal_prepare(&log,numbers,8,31,96)==-EINVAL && !log);
    assert(md_fd_journal_prepare(&log,(int[]){31,31},2,31,96)==-EINVAL && !log);
    allocation_budget=1;
    assert(md_fd_journal_prepare(&log,numbers,8,31,UINT_MAX)==-ENOMEM && !log);
    allocation_budget=-1;
    assert(!md_fd_journal_prepare(&log,numbers,8,31,UINT_MAX));
    /* No operations during terminal publication may need more memory.
     * The old flags remain visible until the owner commits or dies. */
    assert(!md_fd_copy_marks(&turn,NULL,0));
    allocation_budget=0;
    md_fd_journal_finish(&turn,&log,MD_FD_INTERRUPTED);
    allocation_budget=-1;
    assert(!log && md_fd_copy_marks(&turn,copy,8)==8);
    for (unsigned i=0;i<8;i++) {
        unsigned seen=0;
        for (unsigned j=0;j<8;j++) seen+=copy[j]==numbers[i];
        assert(seen==1 && md_fd_mark_read(&turn,copy[i])==1);
        assert(!md_fd_flags_direct(files,copy[i]) && !md_fd_origins_close_untracked(&turn,copy[i]));
    }
    assert(md_fd_flags_direct(files,33));
    struct md_fd_absence absence={0};
    assert(md_fd_origins_absence(&turn,4,5,&absence));
    assert(md_fd_absent(&absence,4) && md_fd_absent(&absence,5));
    for (unsigned i=0;i<8;i++) assert(!md_fd_absent(&absence,numbers[i]));
    assert(!md_fd_journal_prepare(&log,numbers,3,31,63));
    md_fd_journal_finish(&turn,&log,MD_FD_ROLLED_BACK);
    assert(md_fd_copy_marks(&turn,NULL,0)==8);
    assert(!md_fd_origins_close_range(files,32,63,0));
    assert(md_fd_mark_read(&turn,31)==1 && !md_fd_mark_read(&turn,32));
    assert(!md_fd_mark_read(&turn,63) && md_fd_mark_read(&turn,64)==1);
    struct md_fd_origin_update update;
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *object=md_descriptor_inode_new(&identity,S_IFIFO|0600);
    assert(object && !md_fd_origins_prepare_object(files,object,0,&update));
    md_fd_origins_adopt(&update,64,0);
    unsigned flags=0;
    struct md_fd_object *adopted=md_fd_origins_object(files,64,&flags);
    assert(adopted==object && flags==FD_CLOEXEC && md_fd_mark_read(&turn,64)==1);
    md_fd_object_release(adopted);
    assert(!md_fd_origins_set_flags(files,64,0) && !md_fd_mark_read(&turn,64));
    adopted=md_fd_origins_object(files,64,&flags);
    assert(adopted==object && !flags);
    md_fd_object_release(adopted); md_fd_object_release(object); md_identity_release(&identity);
    assert(!md_fd_origins_retire_slot(files,64,NULL));
    assert(!md_fd_origins_retire_slot(files,95,NULL) && !md_fd_mark_read(&turn,95));
    assert(md_fd_copy_marks(&turn,NULL,0)==4);
    assert(!md_fd_journal_prepare(&log,numbers+4,3,94,96));
    md_fd_journal_finish(&turn,&log,MD_FD_APPLIED);
    assert(md_fd_copy_marks(&turn,NULL,0)==2 && md_fd_mark_read(&turn,31)==1);
    assert(!md_fd_origins_close_range(files,INT_MAX-1,UINT_MAX,0));
    assert(md_fd_copy_marks(&turn,NULL,0)==1);
    md_fd_origins_exec(files);
    assert(!md_fd_copy_marks(&turn,NULL,0));
    assert(md_fd_origins_absence(&turn,4,5,&absence) && md_fd_absent(&absence,95));
    assert(!md_fd_order_complete(&turn));
    md_fd_origins_release(files);
}
static void pending_flags(void) {
    struct md_fd_origins *files=md_fd_origins_new();
    struct md_fd_order turn={0};
    struct md_fd_attempt a={0},b={0};
    assert(files && md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    assert(md_fd_mark_prepare(&turn,10)==-EOPNOTSUPP && !md_fd_mark_read(&turn,10));
    allocation_budget=0;
    assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
    assert(md_fd_mark_prepare(&turn,10)==-ENOMEM && !md_fd_mark_read(&turn,10));
    allocation_budget=-1;
    assert(!md_fd_mark_prepare(&turn,10));
    md_fd_marks_finish(&turn,0);
    assert(!md_fd_mark_read(&turn,10) && !md_fd_attempt_finish(&turn,&a,10));
    assert(!md_fd_attempt_begin(&turn,&a));
    assert(!md_fd_mark_prepare(&turn,10) && !md_fd_mark_prepare(&turn,11));
    md_fd_marks_finish(&turn,1);
    assert(!md_fd_mark_read(&turn,9) && md_fd_mark_read(&turn,10)==1);
    int copied[2];
    assert(md_fd_copy_marks(&turn,NULL,0)==2 && md_fd_copy_marks(&turn,copied,2)==2);
    assert((copied[0]==10 && copied[1]==11) || (copied[0]==11 && copied[1]==10));
    assert(!md_fd_attempt_finish(&turn,&a,-1));
    assert(!md_fd_copy_marks(&turn,NULL,0));
    assert(md_fd_mark_read(&turn,10)==2 && md_fd_mark_read(&turn,11)==2);
    assert(!md_fd_attempt_begin(&turn,&a));
    assert(md_fd_mark_read(&turn,10)==3);
    /* A fresh attempt can reuse the cancelled number while b is live. */
    assert(!md_fd_attempt_finish(&turn,&a,10));
    publish_marked(&turn,&b,11);
    assert(!md_fd_mark_read(&turn,11));
    assert(!md_fd_attempt_begin(&turn,&b) && !md_fd_mark_prepare(&turn,12));
    md_fd_marks_finish(&turn,1);
    assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==12);
    assert(!md_fd_origins_set_flags(files,12,0) && !md_fd_attempt_finish(&turn,&b,12));
    assert(!md_fd_copy_marks(&turn,NULL,0));
    /* A younger attempt cannot have released the older reservation, even
     * when it dies before the second mark has finished staging. */
    for (int staged=0;staged<2;++staged) {
        assert(!md_fd_attempt_begin(&turn,&a));
        assert(!md_fd_mark_prepare(&turn,10));
        md_fd_marks_finish(&turn,1);
        assert(!md_fd_attempt_begin(&turn,&b));
        assert(!md_fd_mark_prepare(&turn,11));
        if (staged) md_fd_attempt_terminal(&b,-1);
        md_fd_marks_finish(&turn,1);
        if (!staged) assert(!md_fd_attempt_finish(&turn,&b,-1));
        assert(md_fd_mark_read(&turn,10)==1 && md_fd_mark_read(&turn,11)==2);
        assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==10);
        publish_marked(&turn,&a,10);
        assert(!md_fd_mark_read(&turn,11));
    }
    /* A new allocation needs a free slot; replacing a descriptor does not.
     * A range close may itself have released an installed file. */
    for (unsigned trial=0;trial<5;++trial) {
        assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
        assert(!md_fd_mark_prepare(&turn,10) && !md_fd_mark_prepare(&turn,11));
        md_fd_marks_finish(&turn,1);
        md_fd_attempt_terminal(&b,-1);
        assert(!md_fd_copy_marks(&turn,NULL,0));
        if (trial==4) assert(!md_fd_origins_close_range(files,11,11,0));
        struct md_fd_mutation op;
        long nr=trial==3 ? SYS_dup3 : trial==2 ? SYS_dup : SYS_fcntl;
        unsigned long args[6]={4,trial==3 ? 11 : trial==1 ? F_DUPFD_CLOEXEC : F_DUPFD,0};
        assert(!md_fd_mutation_prepare(files,nr,args,&op));
        assert(!md_fd_mutation_finish(&op,files,-EMFILE) && !md_fd_copy_marks(&turn,NULL,0));
        assert(!md_fd_mutation_prepare(files,nr,args,&op));
        assert(!md_fd_mutation_finish(&op,files,11));
        assert(!md_fd_mark_read(&turn,11));
        if (trial<3) assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==10);
        else assert(!md_fd_copy_marks(&turn,NULL,0));
        publish_marked(&turn,&a,10);
    }
    /* A kernel-selected result is evidence even without an origin.
     * A caller-selected replacement may have overwritten an installed file. */
    for (int selected=0;selected<=1;++selected) {
        assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
        assert(!md_fd_mark_prepare(&turn,10) && !md_fd_mark_prepare(&turn,11));
        md_fd_marks_finish(&turn,1);
        md_fd_attempt_terminal(&b,-1);
        struct md_fd_origin_update update={0};
        assert(!md_fd_origins_prepare(files,NULL,0,&update));
        md_fd_origins_finish(&update,-EMFILE);
        assert(!md_fd_copy_marks(&turn,NULL,0) && md_fd_mark_read(&turn,11)==2);
        assert(!md_fd_origins_prepare(files,NULL,0,&update));
        if (selected) md_fd_origins_finish_closed(&update,11,NULL);
        else md_fd_origins_finish(&update,11);
        assert(!md_fd_mark_read(&turn,11));
        if (selected) assert(!md_fd_copy_marks(&turn,NULL,0));
        else assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==10);
        publish_marked(&turn,&a,10);
    }
    /* An unobserved native allocation reuses the dead waiter's slot.
     * A successful syscall exit is evidence before the adapter queues its
     * receipt. It gives no authority over a later replacement. */
    for (int trial=0;trial<4;++trial) {
        int local=trial&1;
        int64_t journal=-1;
        assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
        if (local) a.journal=&journal;
        assert(!md_fd_mark_prepare(&turn,10) && !md_fd_mark_prepare(&turn,11));
        md_fd_marks_finish(&turn,1);
        md_fd_attempt_terminal(&b,-1);
        assert(md_fd_copy_capacity(&turn)==2);
        assert(!md_fd_copy_marks(&turn,NULL,0) && md_fd_mark_read(&turn,11)==2);
        if (local) journal=10;
        else atomic_store(&a.published,10);
        if (trial<2) {
            assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==10);
            assert(md_fd_mark_read(&turn,10)==1 && !md_fd_mark_read(&turn,11));
        }
        md_fd_mark_replaced(&turn,10);
        assert(!md_fd_copy_marks(&turn,NULL,0));
        assert(!md_fd_mark_read(&turn,10) && !md_fd_mark_read(&turn,11));
        assert(!md_fd_attempt_finish(&turn,&a,10));
    }
    /* Two losses need two distinct vacancies. The last one settles the
     * remaining bit without another probe, even after a younger admission. */
    {
        struct md_fd_attempt c={0};
        assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
        assert(!md_fd_attempt_begin(&turn,&c));
        for (int fd=10;fd<=12;++fd) assert(!md_fd_mark_prepare(&turn,fd));
        md_fd_marks_finish(&turn,1);
        md_fd_attempt_terminal(&b,-1);
        md_fd_attempt_terminal(&c,-1);
        assert(!md_fd_attempt_begin(&turn,&b));
        assert(md_fd_mark_below(&turn,INT_MAX,MD_FD_MARK_UNKNOWN)==12);
        assert(md_fd_mark_below(&turn,12,MD_FD_MARK_FREE)==11);
        assert(!md_fd_copy_marks(&turn,NULL,0));
        assert(md_fd_mark_below(&turn,11,MD_FD_MARK_FREE)==-1);
        assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==10);
        publish_marked(&turn,&a,10);
        md_fd_attempt_terminal(&b,-1);
    }
    /* A still-reserved bit identifies an old attempt only if no younger
     * allocator could reuse it, and no death invalidated the observation. */
    for (int race=0;race<3;++race) {
        struct md_fd_attempt c={0};
        assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
        if (race==1) assert(!md_fd_attempt_begin(&turn,&c));
        assert(!md_fd_mark_prepare(&turn,10) && !md_fd_mark_prepare(&turn,11));
        md_fd_marks_finish(&turn,1);
        if (race==2) assert(!md_fd_attempt_begin(&turn,&c));
        /* A previous range close means that vacancy alone is inconclusive. */
        assert(!md_fd_origins_close_range(files,11,11,0));
        assert(!md_fd_attempt_finish(&turn,&b,-1));
        assert(md_fd_mark_below(&turn,INT_MAX,MD_FD_MARK_UNKNOWN)==11);
        assert(md_fd_mark_below(&turn,11,MD_FD_MARK_FREE)==10);
        if (race==1) md_fd_attempt_terminal(&c,-1);
        assert(md_fd_mark_below(&turn,10,MD_FD_MARK_RESERVED)==-1);
        assert(md_fd_copy_marks(&turn,copied,2)==(race ? 0u : 1u));
        assert(!md_fd_mark_read(&turn,11));
        if (race==2) md_fd_attempt_terminal(&c,-1);
        publish_marked(&turn,&a,10);
    }
    /* A killed publisher has no setter receipt. The file is live even
     * when another attempt is cancelled and no allocator remains. */
    for (unsigned trial=0;trial<4;++trial) {
        assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_attempt_begin(&turn,&b));
        assert(!md_fd_mark_prepare(&turn,10) && !md_fd_mark_prepare(&turn,11));
        md_fd_marks_finish(&turn,1);
        md_fd_attempt_terminal(&b,11);
        md_fd_attempt_terminal(&a,-1);
        assert(!md_fd_mark_read(&turn,10) && md_fd_mark_read(&turn,11)==1);
        assert(md_fd_flags_direct(files,10) && !md_fd_flags_direct(files,11));
        assert(md_fd_copy_marks(&turn,copied,2)==1 && copied[0]==11);
        assert(!md_fd_origins_close_untracked(&turn,11));
        if (!trial) assert(!md_fd_origins_close_range(files,10,12,0));
        else if (trial==1) assert(!md_fd_origins_set_flags(files,11,0));
        else if (trial==2) assert(!md_fd_origins_retire_slot(files,11,NULL));
        else md_fd_origins_exec(files);
        assert(!md_fd_mark_read(&turn,11) && !md_fd_copy_marks(&turn,NULL,0));
        assert(md_fd_flags_direct(files,11));
    }
    /* The terminal event need not wait for the range owner's turn. */
    for (int commit=0;commit<=1;++commit) {
        assert(!md_fd_attempt_begin(&turn,&a));
        assert(!md_fd_mark_prepare(&turn,10));
        struct md_fd_order queued={0};
        assert(!md_fd_order_begin(files,&queued,NULL));
        md_fd_marks_finish(&queued,0);
        assert(!md_fd_order_cancel(&queued));
        md_fd_attempt_terminal(&a,10);
        assert(!md_fd_copy_marks(&turn,NULL,0));
        md_fd_marks_finish(&turn,commit);
        assert(md_fd_mark_read(&turn,10)==(unsigned)commit);
        assert(!md_fd_origins_retire_slot(files,10,NULL));
    }
    /* A peer can close the installed file before the allocator reports
     * that number. Unlike close_range, close tells us it found a file. */
    for (int late=0;late<=1;++late) {
        assert(!md_fd_attempt_begin(&turn,&b) && !md_fd_mark_prepare(&turn,12));
        md_fd_marks_finish(&turn,1);
        struct md_fd_mutation op;
        unsigned long args[6]={12,12};
        assert(!md_fd_mutation_prepare(files,SYS_close_range,args,&op));
        assert(!md_fd_mutation_finish(&op,files,0) && md_fd_mark_read(&turn,12)==1);
        assert(!md_fd_mutation_prepare(files,SYS_close,args,&op));
        assert(!md_fd_mutation_finish(&op,files,-EBADF) && md_fd_mark_read(&turn,12)==1);
        assert(!md_fd_mutation_prepare(files,SYS_close,args,&op));
        assert(!md_fd_mutation_finish(&op,files,late ? -EIO : 0));
        assert(!md_fd_mark_read(&turn,12) && !md_fd_attempt_finish(&turn,&b,12));
    }
    assert(!md_fd_attempt_begin(&turn,&a) && !md_fd_mark_prepare(&turn,13));
    md_fd_marks_finish(&turn,1);
    assert(!md_fd_order_complete(&turn));
    md_fd_origins_release(files);
    md_fd_attempt_terminal(&a,-1);
    assert(!a.table);
}
void test_fd_origins(void) {
    unsigned before=md_test_open_fds();
    interrupted_range();
    pending_flags();
    native_input_pin();
    native_loans();
    peer_exit_during_turn();
    close_lifecycle();
    extern void test_task_receive(int *);
    extern void test_epoll_owner(int *);
    test_epoll_owner(&allocation_budget);
    test_task_receive(&allocation_budget);
    received_custody();
    received_export();
    message_worker();
    export_messages();
    infrastructure();
    channel_reconciliation();
    channel_captures();
    capture_capacity();
    single_right_custody();
    vector_custody();
    assert(md_test_open_fds()==before);
    struct md_mount_namespace *first=md_mount_namespace_new(), *second=md_mount_namespace_new();
    assert(first && second);
    struct md_fs_anchor *a=capture(first,open("/",O_PATH|O_CLOEXEC));
    struct md_fs_anchor *b=capture(second,open("/",O_PATH|O_CLOEXEC));
    cold_scalar_custody(a);
    native_continuity(first);
    native_io_proofs(first,a);
    native_anonymous_io();
    provisional_custody(a);
    bounded_retirement(a);
    received_origins(a,b); vector_preparation(a,b,0); vector_preparation(a,b,1);
    observed_delivery(a,b); observed_return_failure(a);
    message_custody(a,b); message_batches(a);
    shared_close_ticket(a); filesystem_ordering(a);
    struct stat x,y; assert(!fstat(a->fd,&x) && !fstat(b->fd,&y));
    assert(x.st_dev==y.st_dev && x.st_ino==y.st_ino && a->view!=b->view);
    struct md_fd_origins *table=md_fd_origins_new(); assert(table);
    struct md_fd_origin_update update;
    for (int n=0;n<2;++n) {
        allocation_budget=n;
        int r=md_fd_origins_prepare(table,a,0,&update);
        allocation_budget=-1;
        assert(r==-ENOMEM && !update.table && !update.entry);
        expect(table,10,NULL,0);
    }
    put(table,10,a,FD_CLOEXEC); copy_slot(table,10,71,0);
    assert(!md_fd_origins_prepare(table,b,0,&update));
    md_fd_origins_finish(&update,-EIO); expect(table,10,a,FD_CLOEXEC);
    put(table,10,b,0); expect(table,71,a,0); expect(table,10,b,0);
    copy_slot(table,999,10,0); expect(table,10,NULL,0);
    put(table,INT_MAX,b,0); put(table,10,b,0);
    assert(!md_fd_origins_close_range(table,71,UINT_MAX,1));
    expect(table,71,a,FD_CLOEXEC); expect(table,INT_MAX,b,FD_CLOEXEC);
    assert(!md_fd_origins_set_flags(table,71,0));
    md_fd_origins_exec(table);
    expect(table,71,a,0); expect(table,INT_MAX,NULL,0); expect(table,10,b,0);
    assert(md_fd_origins_close_range(table,2,1,0)==-EINVAL);
    assert(md_fd_origins_prepare(table,a,2,&update)==-EINVAL);
    assert(md_fd_origins_set_flags(table,71,2)==-EINVAL);
    assert(!md_fd_origins_close_range(table,10,10,0)); expect(table,10,NULL,0);
    int stream[2]; assert(!pipe2(stream,O_CLOEXEC|O_NONBLOCK));
    struct md_fs_anchor *pipe_origin=capture(first,stream[1]);
    put(table,12,pipe_origin,0); md_fs_anchor_release(pipe_origin);
    char byte; assert(read(stream[0],&byte,1)==0); close(stream[0]);
    md_fd_origins_release(table);
    cwd_context(a); ownership(a,b); rollback(a); registry_and_readers(a,b); ordering(a); event_ordering(a);
    mutations(a,b); exchanges(a,b); batches(a,b); deliveries(a,b); receipts();
    table=md_fd_origins_new(); assert(table);
    assert(!md_fd_origins_prepare(table,a,0,&update));
    md_fd_origins_release(table);
    md_fs_anchor_release(a); md_fs_anchor_release(b);
    md_mount_namespace_release(first); md_mount_namespace_release(second);
    md_fd_origins_finish(&update,5);
    assert(md_test_open_fds()==before);
    puts("PASS sparse FD origins: prepared publication, cancellation, alias replacement, flags, ranges and EOF");
    puts("PASS independent CLONE_FILES/CLONE_FS, unshare rollback, exec CLOEXEC and retained cwd");
    puts("PASS allocation-failure rollback, allocation-free publication and concurrent retained snapshots");
    puts("PASS per-file-table ordering: cancellation awaits kernel completion, independent owners progress, no allocations");
    puts("PASS cross-loop ordering: 3000 publications, concurrent cancellation, saturated wake and owner teardown");
    puts("PASS descriptor mutations and authenticated RPC exchange: prepare rollback, owner loss and exact publication");
    puts("PASS RPC cwd origins: retained mixed/two-base snapshots, unknown rejection and allocation rollback");
    puts("PASS origin vectors: sender lifetime, repeated/unknown sources, peek reuse, prefix publication, invalid receipts and atomic snapshots");
    puts("PASS retained receipt capacities 1..253: bounded parsing, foreign pointers, invalid/duplicate numbers and unchanged error output");
    puts("PASS shared FD delivery: preparation rollback, retry, partial publication, owner loss, once-only commit and caller FD lifetime");
}
