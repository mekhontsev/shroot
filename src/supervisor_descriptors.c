#define _GNU_SOURCE
#include "cooperative_channel.h"
#include "adapter_buffer.h"
#include "cgroup.h"
#include "clone_call.h"
#include "control_epoll.h"
#include "control_file.h"
#include "control_ioctl.h"
#include "descriptor_calls.h"
#include "descriptor_inode.h"
#include "device_events.h"
#include "event_wait.h"
#include "fd_capture.h"
#include "fd_client.h"
#include "fd_exchange.h"
#include "fd_filter.h"
#include "fd_filter_program.h"
#include "fd_mutation.h"
#include "fd_numbers.h"
#include "fd_object.h"
#include "fd_origins.h"
#include "fd_table_observation.h"
#include "task_descriptor.h"
#include "fd_selector.h"
#include "file_open.h"
#include "fs_anchor.h"
#include "fs_buffer.h"
#include "fs_buffer_service.h"
#include "fs_location.h"
#include "fs_mount_internal.h"
#include "fs_operation.h"
#include "guest_debugger.h"
#include "guest_domain.h"
#include "guest_execution.h"
#include "guest_identity.h"
#include "interception.h"
#include "interception_buffers.h"
#include "interception_memory.h"
#include "ipc_credentials.h"
#include "ipc_pid.h"
#include "linux_abi.h"
#include "mount_copy_service.h"
#include "network_internal.h"
#include "network_namespace.h"
#include "network_packet.h"
#include "network_route.h"
#include "pair_receipt.h"
#include "pid_calls.h"
#include "pid_descriptor.h"
#include "pid_namespace.h"
#include "proc_file.h"
#include "proc_namespace.h"
#include "process_limits.h"
#include "task_status.h"
#include "received_fds.h"
#include "resource_order.h"
#include "signal_pending.h"
#include "supervisor_actors.h"
#include "supervisor_debug.h"
#include "supervisor_descriptors.h"
#include "fd_range.h"
#include "supervisor_domain.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_internal.h"
#include "supervisor_io.h"
#include "supervisor_proc.h"
#include "supervisor_seccomp.h"
#include "supervisor_signals.h"
#include "supervisor_task.h"
#include "sysv_shm.h"
#include "task_helper.h"
#include "task_registry.h"
#include "task_resources.h"
#include <linux/audit.h>
#include <linux/close_range.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
static int resources_unshare_prepare(struct thread *t,unsigned long flags);
static void fd_native_start(struct thread *t);
static void fd_entry_complete(struct thread *t,long result);
static void close_event_complete(struct thread *t);
static void close_return(struct thread *t);
static int close_begin(struct thread *t,const struct user_pt_regs *returned,int errors);
static int close_entry_begin(struct thread *t,long result,int errors,void (*complete)(struct thread *,long));
static void close_control_reply(struct thread *t,long result);
static int network_namespace_capture(void *context,struct md_network_target_reference reference,
        struct md_network_namespace **out);
static void control_capture_step(struct thread *t,unsigned command,long value);
static void pidfd_result(struct thread *t,struct md_pid_identity *identity,pid_t native,long error);
static void pidfd_capture_step(struct thread *t,unsigned command,long value);
static void pidfd_begin(struct thread *t);
static int pidfd_export(struct thread *t);

static int fd_capture_source(struct thread *t,const struct md_fd_order *turn,struct thread **source) {
    if (t->pid!=t->tgid && t->descriptor_process<0) {
        if (!t->thread_pidfd_unavailable) {
            int fd=md_task_thread_pidfd_open(t->pid);
            if (fd>=0) t->descriptor_process=fd;
            else if (fd==-EINVAL) t->thread_pidfd_unavailable=1;
            else return fd;
        }
        if (t->thread_pidfd_unavailable) {
            /* A process pidfd names the correct slots only while both tasks
             * own this very table. Its turn excludes exec and table splits. */
            struct thread *leader=find_thread(t->tgid);
            if (!leader || leader->tgid!=t->tgid || !turn->table || turn->table!=t->resources.files
                    || turn->table!=leader->resources.files || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING)
                return -ENOTSUP;
            *source=leader;
            return 0;
        }
    }
    *source=t;
    return 0;
}

static int fd_capture_result(struct thread *t,struct thread *source,int result) {
    /* Leader exit can discard its files while the caller is live. */
    return source!=t && (result==-ESRCH || result==-EBADF) ? -ENOTSUP : result;
}

int fd_copy_ordered(struct thread *t,const struct md_fd_order *turn,int number) {
    if (number<0) return -EBADF;
    struct thread *source;
    int error=fd_capture_source(t,turn,&source);
    if (error) return error;
    int fd=md_task_descriptor_copy(source->pid,number,&source->descriptor_process);
    return fd_capture_result(t,source,fd);
}

int fd_publish_slot(struct thread *t,const struct user_pt_regs *regs,int source,unsigned flags,
        md_task_helper_complete callback,void *context) {
    struct md_interception_buffer scratch={0};
    int error=task_observe_exit(t);
    if (!error) error=md_buffers_take(md_memory_buffers(t->memory),&scratch);
    if (!error) {
        struct md_task_helper_request request={.kind=MD_TASK_HELPER_PUBLISH,
            .publication_limit=md_process_native_nofile(t->resources.process),
            .publication_fd=source,.flags=flags&O_CLOEXEC};
        error=md_task_helper_begin(helpers,t->pid,t->tgid,regs,&abi,
            t->memory,&scratch,&request,callback,context);
    }
    CHECK(!md_buffer_release(&scratch));
    if (!error) t->kernel_stopped=0;
    return error;
}

int fd_capture_ordered(struct thread *t,const struct md_fd_order *turn,const int *numbers,
        unsigned count,struct md_received_fds **out) {
    struct thread *source;
    int result=fd_capture_source(t,turn,&source);
    if (!result) result=fd_capture_result(t,source,
        md_fd_capture_native(source->pid,&source->descriptor_process,numbers,count,out));
    return md_task_descriptor_needs_export(result) ? 0 : result;
}

struct foreign_duplicate {
    struct md_fd_origins *files;
    struct md_fd_order source;
    struct md_fd_object *object;
    uint64_t generation;
    pid_t target;
    int admitted, missing;
};

static void foreign_duplicate_release(struct thread *t) {
    struct foreign_duplicate *copy=t->descriptors.foreign;
    if (!copy) return;
    CHECK(!md_fd_order_release(&copy->source));
    md_fd_object_release(copy->object);
    md_fd_origins_unpin(copy->files);
    free(copy); t->descriptors.foreign=NULL;
}

static int foreign_duplicate_ready(struct thread *t) {
    struct foreign_duplicate *copy=t->descriptors.foreign;
    if (copy->admitted) return 1;
    struct md_fd_origins *tables[2]={t->resources.files,copy->files};
    struct md_fd_order *turns[2]={&t->descriptors.order,&copy->source};
    unsigned count=copy->files && copy->files!=t->resources.files ? 2 : 1;
    if (count==2 && (uintptr_t)tables[0]>(uintptr_t)tables[1]) {
        tables[0]=copy->files; tables[1]=t->resources.files;
        turns[0]=&copy->source; turns[1]=&t->descriptors.order;
    }
    /* Every cross-table duplicate acquires the same pointer order. No table
     * is held while resolving an untracked pidfd or capturing its identity. */
    for (unsigned i=0;i<count;++i) {
        if (!turns[i]->table) {
            int ready=md_fd_order_begin(tables[i],turns[i],fd_wakeup);
            if (ready<0) return ready;
        }
        enum md_resource_order_state state=md_fd_order_state(turns[i]);
        if (state==MD_RESOURCE_ORDER_READY) CHECK(!md_fd_order_start(turns[i]));
        else if (state!=MD_RESOURCE_ORDER_RUNNING) return 0;
    }
    int error=md_fd_origins_validate(&t->descriptors.order,copy->generation);
    struct thread *target=copy->files ? find_thread(copy->target) : NULL;
    if (!error && copy->files && (!target || target->resources.files!=copy->files)) error=-EAGAIN;
    if (error) return error;
    copy->admitted=1;
    return 1;
}

void fd_return(struct thread *t,struct user_pt_regs *regs,long result) {
    if (t->phase==GUEST_NOTIFICATION) {
        struct guest_notification *n=t->seccomp.notification;
        CHECK(n && n->continuation==NOTIFY_FD);
        enum md_task_call_boundary boundary=n->call.boundary;
        guest_notification_discard(t); t->phase=IDLE;
        return_task_value(t,regs,result,boundary);
    } else if (t->entry.control && t->entry.execution) control_return(t,NULL,result,0);
    else return_value(t,regs,result);
}

static void fd_image_release(struct thread *t) {
    if (t->descriptors.exec_member) {
        md_process_exec_end(t->descriptors.exec_member);
        t->descriptors.exec_member=NULL;
    }
    CHECK(!md_resource_order_release(&t->descriptors.image_order));
}

static void fork_image_discard(struct thread *t) {
    md_fd_selector_release(t->descriptors.fork_selector); t->descriptors.fork_selector=NULL;
    t->descriptors.fork_memory=(struct md_memory_birth){0};
}

static int copy_prepare(struct thread *t,int exec) {
    const struct md_fd_order *turn=&t->descriptors.order;
    size_t count=md_fd_copy_capacity(turn);
    if (!count) return 0;
    CHECK(!t->descriptors.copied);
    struct fd_copied_flags *copy=calloc(1,sizeof(*copy)+count*sizeof(int));
    if (!copy) return -ENOMEM;
    copy->exec=exec;
    copy->count=count;
    t->descriptors.copied=copy;
    return 0;
}

static void copy_discard(struct thread *t) {
    struct fd_copied_flags *copy=t->descriptors.copied;
    if (!copy) return;
    if (copy->call.stage) md_task_checkpoint_restore(&checkpoints,t->pid);
    md_task_call_discard(&copy->call);
    free(copy); t->descriptors.copied=NULL;
}

static void copy_finish(struct thread *t,int committed) {
    struct fd_copied_flags *copy=t->descriptors.copied;
    if (!committed) { copy_discard(t); return; }
    /* No new mark can start under this turn, but native returns and
     * allocator deaths can change which reserved slots are confirmed.
     * Resolve them after the kernel copy, before releasing the source. */
    size_t capacity=copy->count;
    copy->count=md_fd_copy_marks(&t->descriptors.order,copy->number,capacity);
    CHECK(copy->count<=capacity);
    if (!copy->count) copy_discard(t);
}

static struct md_pair_receipt *pair_frame(struct supervisor_pair *pair) {
    struct md_buffer_span span;
    CHECK(!md_buffer_span(&pair->buffer,&span) && span.size>=sizeof(struct md_pair_receipt));
    return span.data;
}

static void pair_discard(struct supervisor_pair *pair) {
    md_fs_buffer_cancel(&pair->identity);
    for (unsigned i=0;i<2;++i) {
        loan_discard_custody(pair->updates+i,pair->loans+i);
        md_fd_origins_finish(pair->updates+i,-1);
    }
    CHECK(!md_buffer_release(&pair->buffer));
}

static int pair_publish(struct supervisor_pair *pair,const int ends[2]) {
    if (!md_fd_numbers_distinct(ends,2)) return -EPROTO;
    for (unsigned i=0;i<2;++i) {
        md_fd_origins_release_custody(pair->updates+i);
        loan_release_reserved(pair->loans+i);
    }
    return md_fd_origins_finish_batch(pair->updates,2,ends,2);
}

/* Terminal inspection precedes retirement of the task's registers and
 * shared mapping. Never infer installation from two reserved numbers. */
void fd_pair_terminal(struct thread *t) {
    struct supervisor_pair *pair=&t->descriptors.pair;
    struct md_pair_receipt *frame=pair_frame(pair);
    unsigned state=atomic_load_explicit(&frame->create.state,memory_order_acquire);
    int delivered=atomic_load_explicit(&frame->delivered,memory_order_acquire);
    if (state==MD_NATIVE_RUNNING || (state==MD_NATIVE_DONE && !frame->create.result && !delivered)) {
        struct user_pt_regs regs;
        if (!registers(t->pid,&regs)) return;
        if (state==MD_NATIVE_RUNNING) {
            long result;
            if (md_native_stopped(state,regs.pc,(long)regs.regs[0],abi.native_begin,abi.native_call,
                    abi.native_end,&result)!=MD_NATIVE_DONE || result) return;
        } else delivered=regs.pc==abi.pair_stored;
    } else if (state!=MD_NATIVE_DONE || frame->create.result) return;
    if (!md_fd_numbers_distinct(frame->ends,2)) return;
    if (delivered) CHECK(!pair_publish(pair,frame->ends));
    else for (unsigned i=0;i<2;++i) pair->loans[i]->number=frame->ends[i];
}

/* Live failure must retire both slots before returning EFAULT. Once the
 * first close starts the loans, not the creation journal, own rollback. */
static void pair_retire_next(struct thread *t,long result) {
    struct supervisor_pair *pair=&t->descriptors.pair;
    if (result<0) { cancel_tree(125); return; }
    for (unsigned i=0;i<2;++i) if (pair->loans[i]) {
        struct task_action *loan=pair->loans[i];
        pair->loans[i]=NULL;
        md_fd_origins_finish(pair->updates+i,loan->number);
        loan_retire(loan,t,&t->descriptors.order,pair_retire_next);
        return;
    }
    CHECK(!md_fd_order_complete(&t->descriptors.order));
    t->descriptors.job=0;
    control_return(t,&t->descriptors.registers,0,0);
}

void fd_discard(struct thread *t) {
    copy_discard(t);
    t->descriptors.flag_query=0;
    md_fd_attempt_terminal(&t->descriptors.attempt,-1);
    /* No setter was admitted until its entire journal was reserved.
     * A terminal event supersedes any missing setter or rollback receipt. */
    int interrupted=t->descriptors.journal!=NULL;
    if (interrupted) {
        md_fd_journal_finish(&t->descriptors.order,&t->descriptors.journal,MD_FD_INTERRUPTED);
        if (t->descriptors.running) {
            CHECK(t->descriptors.mutation.nr==SYS_fcntl && t->descriptors.mutation.args[1]==F_SETFD);
            md_fd_mutation_discard(&t->descriptors.mutation);
            t->descriptors.running=0;
        }
    }
    if (t->descriptors.job==MD_FD_USE) md_fd_marks_finish(&t->descriptors.order,interrupted);
    /* A temporary close may borrow this descriptor turn. Reconcile its native
     * receipt before cancellation admits another mutation of the same slot. */
    task_action_discard(t);
    foreign_duplicate_release(t);
    md_process_member_release(t->process_op.reservation); t->process_op.reservation=NULL;
    retry_clear(t,RETRY_FD);
    fork_image_discard(t);
    if (t->descriptors.job==MD_FD_PAIR_BEGIN || t->descriptors.pair.identity)
        pair_discard(&t->descriptors.pair);
    md_pid_identity_release(t->process_op.pid_reservation); t->process_op.pid_reservation=NULL;
    md_mount_copy_cancel(&t->descriptors.mount_copy);
    if (t->descriptors.task) {
        md_fs_buffer_cancel(&t->fs.call);
        t->descriptors.task=t->descriptors.running=0;
        return;
    }
    if (t->descriptors.running && t->descriptors.cwd && t->descriptors.mutation.nr!=SYS_openat)
        CHECK(!md_domain_set_cwd(t->descriptors.fs_order.fs,NULL));
    md_fs_anchor_release(t->descriptors.origin); t->descriptors.origin=NULL;
    CHECK(!md_fs_order_release(&t->descriptors.fs_order));
    if (t->descriptors.running) CHECK(!md_fd_mutation_abandon(&t->descriptors.mutation,t->descriptors.order.table));
    else md_fd_mutation_discard(&t->descriptors.mutation);
    if (t->descriptors.order.table) {
        int running=md_fd_order_cancel(&t->descriptors.order);
        /* Called only after a terminal task event, never merely on timeout. */
        if (running==1) {
            if (t->descriptors.job==MD_FD_RECEIVE) CHECK(!md_fd_exchange_received(t->descriptors.exchange));
            CHECK(!md_fd_order_complete(&t->descriptors.order));
        }
    }
    t->descriptors.running=0; t->descriptors.job=0; t->descriptors.cwd=0; t->descriptors.capture=0;
    t->descriptors.duplicate_attempted=0; t->descriptors.duplicate_result=-1;
    md_fd_exchange_close(fd_exchanges,t->descriptors.exchange); t->descriptors.exchange=NULL;
    fd_image_release(t);
}

static int duplicate_selectors_ready(struct thread *t) {
    return md_fd_selector_has_mask(t->descriptors.selector,MD_FD_SANDBOX_SELECTORS,-1)==1;
}

static int range_turn(const struct thread *t) {
    return t->descriptors.job==MD_FD_USE && t->execution.request.nr==SYS_close_range;
}
static int flag_turn(const struct thread *t) {
    return range_turn(t) || t->descriptors.job==MD_FD_ATTEMPT_END;
}

static int range_copy(const struct thread *t,const struct seccomp_data *call) {
    if (!range_turn(t) || !(t->execution.request.args[2]&CLOSE_RANGE_UNSHARE)) return 0;
    if (call->nr==SYS_unshare) return call->args[0]==CLONE_FILES;
    return call->nr==SYS_close_range && call->args[0]==UINT_MAX && call->args[1]==UINT_MAX
        && call->args[2]==CLOSE_RANGE_UNSHARE;
}

void fd_finish(struct thread *t, long result) {
    if (t->descriptors.task) {
        /* The adapter must acknowledge execution. Fatal filter exits can
         * expose unchanged arguments as if they were a syscall result. */
        t->descriptors.task=t->descriptors.running=0;
        return;
    }
    long nr=t->descriptors.mutation.nr;
    /* A range close racing publication may have removed the installed
     * file before its deferred flag setter got the turn. */
    if (t->descriptors.job==MD_FD_ATTEMPT_END && nr==SYS_fcntl && result==-EBADF)
        md_fd_mark_replaced(&t->descriptors.order,(int)t->descriptors.mutation.args[0]);
    if (t->descriptors.copied) copy_finish(t,md_clone_call(nr) ? result>0 : !result);
    int exec=nr==SYS_execve || nr==SYS_execveat;
    if (exec || nr==SYS_unshare || (nr==SYS_close_range && (t->descriptors.mutation.args[2]&CLOSE_RANGE_UNSHARE))) {
        CHECK(!md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,result));
        if (t->resources.files!=t->descriptors.order.table) md_broker_files_changed(broker,t->pid);
    }
    if (md_clone_call(nr)) {
        CHECK(!md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,-ECANCELED));
        md_process_member_release(t->process_op.reservation); t->process_op.reservation=NULL;
        md_pid_identity_release(t->process_op.pid_reservation); t->process_op.pid_reservation=NULL;
        fork_image_discard(t);
    }
    if (exec && !result) md_fd_origins_exec_collect(t->resources.files,&t->close.closed);
    if (t->descriptors.cwd && nr!=SYS_openat && !result)
        CHECK(!md_domain_set_cwd(t->descriptors.fs_order.fs,md_domain_restricted(t->descriptors.fs_order.fs) ? NULL : t->descriptors.origin));
    md_fs_anchor_release(t->descriptors.origin); t->descriptors.origin=NULL;
    struct md_fd_absence absence={.source=-1};
    int view=result>=0 && entry_pending(t) && !t->descriptors.job
        && md_descriptor_duplicate_call(nr,(unsigned)t->descriptors.call.args[1]);
    int shared=view && !md_fd_origins_sole_owner(t->resources.files)
        && t->descriptors.mutation.update.table==t->resources.files && !t->descriptors.mutation.update.entry;
    /* A shared range publishes metadata once, never a partial prefix. */
    if (t->descriptors.journal) md_fd_mutation_discard(&t->descriptors.mutation);
    else CHECK(!md_fd_mutation_commit(&t->descriptors.mutation,t->resources.files,result,&t->close.closed,
        view ? &t->descriptors.order : NULL,view ? &absence : NULL));
    if (absence.source>=0 && !t->close.closed.first) {
        int minimum=nr==SYS_fcntl ? (int)t->descriptors.call.args[2] : 0;
        uint64_t conflicts=md_fd_suffix_conflicts(&absence,minimum);
        absence.checkable=md_fd_checked_prefix(&absence,minimum,(int)result);
        struct stat st;
        if (nr==SYS_dup3 || !conflicts || (conflicts&~absence.checkable)
                || md_task_descriptor_stat(t->pid,(int)result,&st)
                || (absence.carrier_kinds&md_fd_kind_bit(st.st_mode)))
            absence.checkable=0;
        else {
            absence.carrier_device=st.st_dev;
            absence.carrier_inode=st.st_ino;
        }
        absence.duplicates=duplicate_selectors_ready(t);
        md_broker_entry_absence(broker,t->pid,t->entry.control,&absence);
    } else if (shared && !t->close.closed.first) {
        md_broker_entry_close_offer(broker,t->pid,t->entry.control,&t->descriptors.order,(int)result);
    }
    if (nr==SYS_pidfd_getfd && result==-ENOSYS && t->descriptors.foreign)
        t->descriptors.foreign->missing=1;
    else foreign_duplicate_release(t);
    if (t->descriptors.fs_order.fs) CHECK(!md_fs_order_complete(&t->descriptors.fs_order));
    if (t->descriptors.job==MD_FD_DUPLICATE_BEGIN)
        t->descriptors.duplicate_result=nr==SYS_close || result<0 ? -1 : (int)result;
    else if (t->descriptors.capture && result>=0 && (int)t->descriptors.call.args[4]==MD_FS_BUFFER_SOURCE
            && (t->fs.open.source_parent || t->fs.open.selectors
                || ((t->fs.open.flags&O_APPEND) && !(t->descriptors.call.args[2]&O_APPEND)))) {
        /* Verify a named pin or restore deferred append before the installed
         * number can be replaced. Ordinary O_PATH captures finish here. */
        CHECK(!md_fd_activation_take(&t->fs.activation,&t->descriptors.order,(int)result));
    }
    else if (!flag_turn(t)) CHECK(!md_fd_order_complete(&t->descriptors.order));
    t->descriptors.running=0; t->descriptors.cwd=0; t->descriptors.capture=0;
    fd_image_release(t);
}

void mount_copy_complete(struct md_mount_copy_request *request, int actor, int error) {
    struct thread *t=find_thread(actor);
    if (!t || t->descriptors.mount_copy!=request) return;
    t->descriptors.mount_copy=NULL;
    if (!error) error=md_mount_copy_take(request,&t->resource_change.next.mounts,&t->resource_change.next.fs);
    if (t->descriptors.job==MD_FD_USE && t->execution.request.nr==SYS_setns) {
        setns_complete(t,error); return;
    }
    if (error) {
        CHECK(!md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,error));
        fd_discard(t); fd_return(t,&t->descriptors.registers,error); return;
    }
    fd_native_start(t);
}

static int resources_unshare_prepare(struct thread *t,unsigned long flags) {
    int error=md_resources_unshare_prepare(&t->resources,flags,&t->identity,&t->resource_change);
    if (error==-ENOSPC && (flags&CLONE_NEWUSER) && md_task_registry_has_retired(tasks)) {
        /* An unrelated in-flight wait can postpone normal PID collection. */
        md_task_registry_collect_limits(tasks,pid_gone);
        error=md_resources_unshare_prepare(&t->resources,flags,&t->identity,&t->resource_change);
    }
    return error;
}

static int pair_order(struct thread *t) {
    struct supervisor_pair *pair=&t->descriptors.pair;
    if (!md_fd_origins_sole_owner(t->resources.files)) {
        /* Wait for frame capacity before joining the table queue. A holder
         * of the last available frame can itself be waiting for this table. */
        struct md_interception_buffers *pool=md_memory_buffers(t->memory);
        int error=md_buffers_take(pool,&pair->buffer);
        if (error==-EAGAIN) { retry_buffer_slot(t,RETRY_FD,pool,MD_BUFFER_ORDINARY); return 0; }
        if (error) return error;
        *pair_frame(pair)=(struct md_pair_receipt){.ends={-1,-1},
            .capture_cookies=t->execution.request.nr==SYS_socketpair && task_checkpoint_restricted(t)};
        uintptr_t peer=md_memory_buffer_address(t->memory,&pair->buffer);
        if (!peer) return -EINVAL;
        t->descriptors.request.args[0]=peer;
    }
    return md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup);
}

static int pair_register(struct thread *t,const int *ends,uint64_t cookies[2]) {
    if (ends) {
        /* Either a shared-table turn or its stopped sole owner holds these
         * slots. No worker has been submitted if local cookies are needed. */
        for (unsigned i=0;i<2;++i) {
            int fd=fd_copy_ordered(t,&t->descriptors.order,ends[i]);
            if (fd<0) return md_task_descriptor_needs_export(fd) || fd==-EMFILE || fd==-ENFILE
                ? MD_PAIR_NEED_COOKIES : fd;
            int error=md_ipc_socket_cookie(fd,cookies+i);
            close(fd);
            if (error) return error;
        }
    }
    return md_fs_buffer_pair_begin(buffer_service,t->pid,t->resources.fs,cookies,&t->descriptors.pair.identity);
}

static int pair_ready(const struct thread *t,const struct md_pair_receipt *frame,unsigned operation,uint64_t id) {
    if (t->phase!=DISPATCHING || t->descriptors.pair.identity) return 0;
    if (operation==MD_FD_PAIR_ABORT) {
        if (id || !frame) return 0;
    } else if (operation!=MD_FD_PAIR_IDENTITY || (id!=MD_PAIR_CAPTURE && id!=MD_PAIR_COOKIES)
            || t->execution.request.nr!=SYS_socketpair || (int)t->execution.request.args[0]!=AF_UNIX
            || !t->endpoint[0]) return 0;
    if (!frame) return md_fd_origins_sole_owner(t->resources.files);
    return t->descriptors.job==MD_FD_PAIR_BEGIN
        && md_fd_order_state(&t->descriptors.order)==MD_RESOURCE_ORDER_RUNNING
        && atomic_load_explicit(&frame->create.state,memory_order_acquire)==MD_NATIVE_DONE
        && !frame->create.result && md_fd_numbers_distinct(frame->ends,2)
        && !atomic_load_explicit(&frame->delivered,memory_order_acquire);
}

static int pair_prepare(struct thread *t) {
    struct supervisor_pair *pair=&t->descriptors.pair;
    int pipe=t->execution.request.nr==SYS_pipe2;
    int managed=pipe || md_network_namespace_managed(t->resources.network);
    struct md_fd_object *inode=pipe ? md_descriptor_inode_new(&t->identity,S_IFIFO|0600)
        : managed ? md_network_socket_new(t->resources.network) : NULL;
    if (managed && !inode) return -ENOMEM;
    unsigned flags=t->execution.request.args[1]&O_CLOEXEC ? FD_CLOEXEC : 0;
    struct md_fd_object *objects[2]={inode,inode};
    int error=md_fd_origins_prepare_batch(t->resources.files,objects,flags,2,pair->updates);
    if (pair->buffer.pool) for (unsigned i=0;i<2 && !error;++i) {
        if (!inode) error=md_fd_origins_reserve_slot(pair->updates+i,flags);
        if (!error) error=loan_prepare_custody(pair->updates+i,&t->descriptors.order,pair->loans+i);
    }
    if (!error) error=md_fd_object_selectors(inode);
    md_fd_object_release(inode);
    return error;
}

void fd_start(struct thread *t) {
    retry_clear(t,RETRY_FD);
    if (t->descriptors.job==MD_FD_PAIR_BEGIN && !t->descriptors.order.table) {
        int ready=pair_order(t);
        if (ready<0) {
            pair_discard(&t->descriptors.pair); t->descriptors.job=0;
            control_return(t,&t->descriptors.registers,ready,0); return;
        }
        if (!t->descriptors.order.table) return;
    }
    if (t->descriptors.foreign) {
        int ready=foreign_duplicate_ready(t);
        if (!ready) { retry_wait(t,RETRY_FD); return; }
        if (ready<0) {
            fd_discard(t); control_return(t,&t->descriptors.registers,ready,0); return;
        }
    }
    if (!t->descriptors.order.table && t->descriptors.image_order.queue) {
        enum md_resource_order_state state=md_resource_order_state(&t->descriptors.image_order);
        if (state==MD_RESOURCE_ORDER_READY) CHECK(!md_resource_order_start(&t->descriptors.image_order));
        else if (state!=MD_RESOURCE_ORDER_RUNNING) { retry_wait(t,RETRY_FD); return; }
        CHECK(md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup)>=0);
    }
    if (md_fd_order_state(&t->descriptors.order)==MD_RESOURCE_ORDER_QUEUED
            || md_fs_order_state(&t->descriptors.fs_order)==MD_RESOURCE_ORDER_QUEUED) {
        retry_wait(t,RETRY_FD); return;
    }
    if (md_fd_order_state(&t->descriptors.order)==MD_RESOURCE_ORDER_READY)
        CHECK(!md_fd_order_start(&t->descriptors.order));
    struct user_pt_regs *r=&t->descriptors.registers;
    const struct seccomp_data *call=&t->descriptors.call;
    if (t->descriptors.job==MD_FD_ATTEMPT_BEGIN || t->descriptors.job==MD_FD_ATTEMPT_END) {
        int result=t->descriptors.job==MD_FD_ATTEMPT_BEGIN
            ? md_fd_attempt_begin(&t->descriptors.order,&t->descriptors.attempt)
            : md_fd_attempt_finish(&t->descriptors.order,&t->descriptors.attempt,
                (int)t->descriptors.request.args[1]);
        if (!result && t->descriptors.job==MD_FD_ATTEMPT_BEGIN) entry_allocation_begin(t);
        if (!result && t->descriptors.job==MD_FD_ATTEMPT_END && (long)t->descriptors.request.args[1]<0) {
            result=md_fd_mark_below(&t->descriptors.order,INT_MAX,MD_FD_MARK_UNKNOWN)+1;
            t->descriptors.request.args[0]=(unsigned)result;
        }
        /* Only the task-affine flag setter may borrow the receipt turn.
         * In particular the blocking allocation itself never owns it. */
        if (result<=0) {
            CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
        }
        control_return(t,r,result,0); return;
    }
    if (t->descriptors.job==MD_FD_RECHECK_SLOT) {
        int error=md_fd_origins_recheck(&t->descriptors.order,t->pid,(int)t->descriptors.request.args[0]);
        CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
        control_return(t,r,error,0); return;
    }
    if ((!t->descriptors.job || t->descriptors.job==MD_FD_DUPLICATE_BEGIN || range_turn(t))
            && !fd_loans_ready(t)) return;
    int needs_fs=t->descriptors.job==MD_FD_INPUT ? (int)t->descriptors.request.args[1]==AT_FDCWD || (int)t->descriptors.request.args[2]==AT_FDCWD
        : t->descriptors.job==MD_FD_USE ? t->execution.request.nr==SYS_setns
        : !t->descriptors.job && (t->descriptors.cwd || md_clone_call(call->nr)
            || (call->nr==SYS_unshare && (call->args[0]&(CLONE_FS|CLONE_NEWNS|CLONE_NEWUSER))));
    if (needs_fs) {
        if (!t->descriptors.fs_order.fs) {
            int ready=md_fs_order_begin(t->resources.fs,&t->descriptors.fs_order,fd_wakeup);
            CHECK(ready>=0);
            /* EVENT_WAIT: the CLONE_FS owner completes its exact mutation;
             * terminal task cleanup cancels both ordered resource records. */
            if (!ready) { retry_wait(t,RETRY_FD); return; }
        }
        CHECK(!md_fs_order_start(&t->descriptors.fs_order));
    }
    if (t->descriptors.job && !range_copy(t,call)) {
        long result=0;
        if (t->descriptors.job==MD_FD_DUPLICATE_BEGIN) {
            struct md_fd_observation view;
            struct foreign_duplicate *copy=t->descriptors.foreign;
            struct md_fd_origins *source=copy ? copy->files : t->resources.files;
            if (source) {
                result=md_fd_origins_observe(source,(int)t->execution.request.args[copy ? 1 : 0],&view);
                if (!result) result=view.selectors;
            }
        }
        if (t->descriptors.job==MD_FD_PAIR_BEGIN) {
            result=pair_prepare(t);
            if (result<0) pair_discard(&t->descriptors.pair);
        }
        if (t->descriptors.job==MD_FD_INPUT) {
            int bases[2]={(int)t->descriptors.request.args[1],(int)t->descriptors.request.args[2]};
            struct md_fs_anchor *cwd=NULL;
            if (needs_fs) md_domain_paths(t->descriptors.fs_order.fs,NULL,&cwd);
            result=md_fd_exchange_begin(fd_exchanges,t->pid,t->resources.files,bases,cwd,&t->descriptors.exchange);
            md_fs_anchor_release(cwd);
            if (t->descriptors.fs_order.fs) CHECK(!md_fs_order_complete(&t->descriptors.fs_order));
            if (!result) result=(long)md_fd_exchange_id(t->descriptors.exchange);
        }
        if (result<0) {
            foreign_duplicate_release(t);
            CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
        }
        control_return(t,r,result,t->descriptors.request.args[0]);
        return;
    }
    int error=0;
    if (call->nr==SYS_execve || call->nr==SYS_execveat)
        error=md_resources_exec_prepare(&t->resources,t->identity.user_namespace,&t->resource_change);
    else if (call->nr==SYS_unshare
            || (call->nr==SYS_close_range && (call->args[2]&CLOSE_RANGE_UNSHARE)))
        error=resources_unshare_prepare(t,call->nr==SYS_unshare ? call->args[0] : CLONE_FILES);
    if (md_clone_call(call->nr) && md_resources_namespace_flags(t->process_op.cloning))
        error=resources_unshare_prepare(t,md_resources_namespace_flags(t->process_op.cloning));
    if (!error && (t->resource_change.copy_mounts || t->resource_change.check_root)) {
        error=md_mount_copy_submit(mount_copy_service,t->pid,t->resources.mounts,t->resources.fs,
            t->resource_change.identity_pending ? t->resource_change.identity.user_namespace : t->identity.user_namespace,
            t->resource_change.copy_mounts,t->resource_change.check_root,&t->descriptors.mount_copy);
        /* EVENT_WAIT: worker publishes an independent mount/FS candidate;
         * terminal cancellation retires it without changing the task's view. */
        if (!error) return;
    }
    if (error) {
        CHECK(!md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,error));
        fd_discard(t); fd_return(t,r,error); return;
    }
    fd_native_start(t);
}

static int fd_release_untracked_close(struct thread *t,int number) {
    if (!md_fd_origins_close_untracked(&t->descriptors.order,number)) return 0;
    CHECK(!md_fd_order_complete(&t->descriptors.order));
    if (statistics) ++statistics->untracked_close;
    return 1;
}

static void fd_native_start(struct thread *t) {
    struct user_pt_regs *r=&t->descriptors.registers;
    const struct seccomp_data *call=&t->descriptors.call;
    if (call->nr==SYS_fcntl && (unsigned)call->args[1]==F_GETFD
            && !t->descriptors.job && (t->phase==IDLE || t->phase==GUEST_NOTIFICATION) && abi.range_fallback) {
        unsigned plan=md_fd_mark_read(&t->descriptors.order,(int)call->args[0]);
        if (plan) {
            /* The reader borrows this turn through its actual F_GETFD and
             * any bitmap observations. No gap for a close or a restart. */
            t->descriptors.job=MD_FD_USE;
            t->descriptors.flag_query=plan;
            if (t->phase==GUEST_NOTIFICATION) { guest_notification_discard(t); t->phase=IDLE; }
            execution_begin(t,call,r,"pending-fd-flags");
            return;
        }
    }
    if (!t->descriptors.job && !t->descriptors.cwd && !t->descriptors.capture && t->phase==IDLE
            && (call->nr==SYS_close || (call->nr==SYS_fcntl && (unsigned)call->args[1]==F_SETFD))
            && !t->debug.options && !t->debug.call_active && !t->debug.step_call
            && !md_debugger_traced(debugger,t->pid)) {
        struct md_fd_native native;
        if (call->nr==SYS_close) {
            if (fd_release_untracked_close(t,(int)call->args[0])) { native_continue(t); return; }
        } else if (md_fd_origins_exclusive(&t->descriptors.order)
                && md_fd_origins_native(&t->descriptors.order,(int)call->args[0],&native)
                && (call->args[2]&FD_CLOEXEC)==native.flags) {
            /* Kernel denial or success leaves the same metadata. No peer can
             * change this private table before the admitted call executes. */
            CHECK(!md_fd_order_complete(&t->descriptors.order));
            if (statistics) ++statistics->unchanged_fd_flags;
            native_continue(t); return;
        }
    }
    int admission=0;
    if (md_clone_call(call->nr) && !t->process_op.reservation) {
        admission=md_process_member_fork(t->resources.process,&t->identity,t->process_op.cloning,&t->process_op.reservation);
        if (admission==-EAGAIN && md_task_registry_has_retired(tasks)) {
            md_task_registry_collect_limits(tasks,pid_gone);
            admission=md_process_member_fork(t->resources.process,&t->identity,t->process_op.cloning,&t->process_op.reservation);
        }
    }
    else if (call->nr==SYS_execve || call->nr==SYS_execveat) {
        admission=md_process_member_exec(t->resources.process);
        if (admission==-EAGAIN && md_task_registry_has_retired(tasks)) {
            md_task_registry_collect_limits(tasks,pid_gone);
            admission=md_process_member_exec(t->resources.process);
        }
    }
    if (!admission && md_clone_call(call->nr) && !(t->process_op.cloning&CLONE_INTO_CGROUP)
            && t->resources.cgroup && !t->resource_change.next.cgroup) {
        t->resource_change.next.cgroup=md_cgroup_member_fork(t->resources.cgroup);
        if (!t->resource_change.next.cgroup) admission=-errno;
    }
    if (admission) {
        md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,admission);
        fd_discard(t); fd_return(t,r,admission); return;
    }
    if (md_clone_call(call->nr) && !t->process_op.pid_reservation) {
        struct md_pid_namespace *space=t->resource_change.next.pid_children
            ? t->resource_change.next.pid_children : t->resources.pid_children;
        struct md_clone_request *request=NULL;
        if (t->process_op.clone_prepared) {
            struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span)); request=span.data;
        }
        unsigned count=request ? request->args.set_tid_size : 0;
        unsigned depth=md_pid_namespace_depth(space), selected=count<depth ? count : depth;
        const struct md_identity *id=t->resource_change.identity_pending ? &t->resource_change.identity : &t->identity;
        int error=(t->process_op.cloning&CLONE_THREAD) && space!=md_pid_identity_namespace(t->resources.pid)
            ? -EINVAL : count>depth+1 ? -EINVAL
            : request && t->process_op.legacy_birth && count>depth ? -ENOSYS
            : md_pid_identity_prepare_selected(space,id,request ? request->tids : NULL,selected,&t->process_op.pid_reservation);
        if (!error && request && (t->process_op.cloning&CLONE_INTO_CGROUP))
            error=md_resources_clone_cgroup_prepare(&t->resources,t->process_op.cloning,t->process_op.clone_cgroup,
                &t->identity,&t->resource_change);
        if (error) {
            md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,error);
            fd_discard(t); fd_return(t,r,error); return;
        }
    }
    unsigned long args[6];
    for (unsigned i=0;i<6;++i) args[i]=call->args[i];
    int error=0;
    int exec=call->nr==SYS_execve || call->nr==SYS_execveat;
    if (abi.range_fallback && (exec || (md_clone_call(call->nr) && !(t->process_op.cloning&CLONE_FILES))
            || (call->nr==SYS_unshare && (args[0]&CLONE_FILES))
            || (call->nr==SYS_close_range && (args[2]&CLOSE_RANGE_UNSHARE))))
        error=copy_prepare(t,exec);
    if (!error) error=md_fd_mutation_prepare(t->resources.files,call->nr,args,&t->descriptors.mutation);
    if (!error && call->nr==SYS_pidfd_getfd) {
        struct foreign_duplicate *copy=t->descriptors.foreign;
        if (!copy || !copy->admitted) error=-EPROTO;
        else {
            struct md_fd_object *object=md_fd_origins_object(copy->files,(int)call->args[1],NULL);
            error=md_fd_origins_prepare_object(t->resources.files,object,FD_CLOEXEC,&t->descriptors.mutation.update);
            md_fd_object_release(object);
        }
    }
    if (!error && call->nr==SYS_epoll_create1) {
        struct md_control_epoll *queue=md_control_epoll_new();
        error=queue ? md_fd_origins_prepare_object(t->resources.files,md_control_epoll_object(queue),
            call->args[0]&EPOLL_CLOEXEC ? FD_CLOEXEC : 0,&t->descriptors.mutation.update) : -ENOMEM;
        md_control_epoll_release(queue);
    }
    if (!error && call->nr==SYS_pidfd_open) {
        struct thread *target=find_thread((pid_t)call->args[0]);
        if (target && target->resources.pid) {
            struct md_fd_object *object=md_pid_descriptor_new(call->args[1]&MD_PIDFD_THREAD
                ? target->resources.pid : target->resources.pid_group);
            error=object ? md_fd_origins_prepare_object(t->resources.files,object,FD_CLOEXEC,&t->descriptors.mutation.update) : -ENOMEM;
            md_fd_object_release(object);
        }
    }
    if (!error && t->descriptors.cwd && call->nr==SYS_fchdir)
        t->descriptors.origin=md_fd_origins_get(t->resources.files,(int)call->args[0],NULL);
    if (!error && t->descriptors.cwd && call->nr==SYS_chdir && t->fs.buffer.pool
            && t->fs.open.task_path==MD_FS_TASK_CHDIR
            && call->args[0]==md_memory_buffer_address(t->memory,&t->fs.buffer)+offsetof(struct md_fs_buffer_frame,source))
        t->descriptors.origin=md_fs_anchor_retain(t->fs.open.origin);
    if (!error && t->descriptors.capture) {
        if ((int)call->args[4]==MD_FS_BUFFER_SOURCE) t->descriptors.origin=md_fs_anchor_retain(t->fs.open.origin);
        else if ((int)call->args[4]==AT_FDCWD) {
            md_domain_paths(t->descriptors.fs_order.fs,NULL,&t->descriptors.origin);
        } else t->descriptors.origin=md_fd_origins_get(t->resources.files,(int)call->args[4],NULL);
        struct md_fd_object *object=(int)call->args[4]==MD_FS_BUFFER_SOURCE
            ? md_fs_buffer_open_object(&t->fs.open) : md_fs_anchor_object(t->descriptors.origin);
        error=md_fd_origins_prepare_object(t->resources.files,object,
            call->args[2]&O_CLOEXEC ? FD_CLOEXEC : 0,&t->descriptors.mutation.update);
        SUPERVISOR_TRACE("PROBE path-capture pid=%d base=%d known=%d\n",t->pid,(int)call->args[4],t->descriptors.origin!=NULL);
    }
    if (error) {
        md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,-ECANCELED);
        fd_discard(t); fd_return(t,r,error); return;
    }
    if (md_clone_call(call->nr)) {
        /* A child may outlive its creator without a collected birth stop.
         * Preserve the creator's final registers before entering clone. */
        task_require_exit(t);
        /* Snapshot before kernel clone. Concurrent TSYNC may reach the parent
         * after the child copied its filters; a later metadata snapshot would
         * incorrectly claim that the child inherited that new selector. */
        t->descriptors.fork_selector=md_fd_selector_fork(t->descriptors.selector,!!(t->process_op.cloning&CLONE_THREAD));
        if (!t->descriptors.fork_selector) {
            md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,-ENOMEM);
            fd_discard(t); fd_return(t,r,-ENOMEM); return;
        }
        t->descriptors.fork_memory=md_memory_birth_prepare(t->memory,!!(t->process_op.cloning&CLONE_VM));
        execution_retain(t,call,r); t->phase=OBSERVING;
        uintptr_t parent=call->args[2];
        if (t->process_op.clone_prepared) {
            struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span));
            parent=((struct clone_args *)span.data)->parent_tid;
        }
        /* Legacy clone has one output slot for both PIDFD and PARENT_SETTID.
         * Let the kernel install the pidfd, and publish the TID through the
         * existing parent/child ordering even without a logical PID view. */
        int split=t->process_op.clone_prepared && t->process_op.legacy_birth && (t->process_op.cloning&CLONE_PIDFD);
        t->process_op.parent_address=(t->process_op.pid_reservation || split)
            && (t->process_op.cloning&CLONE_PARENT_SETTID) ? parent : 0;
    }
    if (t->process_op.clone_prepared ? !t->process_op.legacy_birth
            : t->resource_change.namespaces || (call->nr==SYS_clone && (t->process_op.cloning&CLONE_UNTRACED))) {
        struct user_pt_regs native=*r;
        if (t->process_op.clone_prepared) {
            struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span));
            struct clone_args *args=span.data;
            unsigned depth=md_pid_namespace_depth(t->resource_change.next.pid_children
                ? t->resource_change.next.pid_children : t->resources.pid_children);
            unsigned selected=args->set_tid_size<depth ? args->set_tid_size : depth;
            native.regs[0]=md_memory_buffer_address(t->memory,&t->fs.buffer);
            CHECK(native.regs[0]);
            native.regs[1]=md_clone3_host_args(args,native.regs[0],t->resource_change.namespaces,selected);
            if (((struct md_clone_request *)args)->clear_at_birth) args->flags&=~(uint64_t)CLONE_CLEAR_SIGHAND;
        } else native.regs[0]&=~(uint64_t)t->resource_change.namespaces;
        /* Guest debugger policy cannot detach a child from runtime ownership. */
        if (call->nr==SYS_clone) native.regs[0]&=~(uint64_t)CLONE_UNTRACED;
        if (call->nr==SYS_unshare && t->resource_change.copy_mounts) native.regs[0]|=CLONE_FS;
        if (call->nr==SYS_unshare && t->resource_change.identity_pending) native.regs[0]|=CLONE_FS|CLONE_THREAD;
        if (call->nr==SYS_unshare && (t->resource_change.namespaces&CLONE_NEWPID)) native.regs[0]|=CLONE_THREAD;
        if (call->nr==SYS_unshare && (t->resource_change.namespaces&CLONE_NEWIPC)) native.regs[0]|=CLONE_SYSVSEM;
        if (!set_registers(t->pid,&native)) return;
    }
    /* Argument replay is internal. Restore the application's mask only after
     * admission, immediately before kernel clone copies it into the child. */
    if (t->process_op.clone_prepared && !restore_mask(t)) return;
    if (exec && t->resources.process) {
        t->descriptors.exec_member=t->resources.process;
        md_process_exec_begin(t->descriptors.exec_member);
    }
    t->descriptors.running=1;
    if (t->phase==GUEST_NOTIFICATION) guest_notification_continue_native(t);
    else if (t->entry.control) {
        uint64_t args[6]; memcpy(args,call->args,sizeof(args));
        entry_effect(t,call->nr,args,fd_entry_complete);
    } else resume(t->pid,0);
}

static int range_arm(struct thread *t,const struct seccomp_data *range,int fd) {
    const struct md_fd_range_archive *log=t->fs.range_archive;
    unsigned count;
    const int *numbers;
    if (log) {
        numbers=log->fds;
        count=log->count;
    } else {
        struct md_buffer_span span;
        int error=md_buffer_span(&t->fs.buffer,&span);
        if (error) return error;
        const struct md_fd_range_page *page=span.data;
        if (span.size<sizeof(*page)) return -EOVERFLOW;
        count=page->count;
        if (count>sizeof(page->numbers)/sizeof(int)) return -EINVAL;
        numbers=page->numbers;
    }
    if (!count || numbers[0]!=fd) return -EINVAL;
    return md_fd_journal_prepare(&t->descriptors.journal,numbers,count,
        (unsigned)range->args[0],(unsigned)range->args[1]);
}

static int image_order_required(const struct thread *t,long nr) {
    if (!md_clone_call(nr) && nr!=SYS_execve && nr!=SYS_execveat) return 0;
    if (md_memory_readonly_buffers(t->memory)) return 1;
    /* A peer can publish the first mapping while a private fork is in flight.
     * CLONE_VM takes no snapshot and only needs the filter ordering above. */
    return md_clone_call(nr) && !(t->process_op.cloning&CLONE_VM) && t->memory
        && (!md_memory_sole_owner(t->memory) || md_memory_has_policy(t->memory)
            || md_shm_space_used(t->shm_space));
}

void fd_begin(struct thread *t,const struct seccomp_data *call,const struct user_pt_regs *r,unsigned operation) {
    long nr=call->nr;
    if (nr==SYS_fcntl && (unsigned)call->args[1]==F_GETFD && t->phase!=GUEST_NOTIFICATION
            && md_fd_flags_direct(t->resources.files,(int)call->args[0])) {
        native_continue(t); return;
    }
    if (nr==SYS_close_range && t->ready && t->entered && t->phase==IDLE && !t->descriptors.job
            && operation==MD_INTERCEPT_FD && (abi.range_fallback==MD_INTERCEPTION_RANGE_ALL
                || (abi.range_fallback && md_range_mark_flags((unsigned)call->args[2])
                    && (unsigned)call->args[0]<=(unsigned)call->args[1]))) {
        execution_begin(t,call,r,"close-range"); return;
    }
    if ((nr==SYS_dup3 || nr==SYS_close_range) && t->phase==IDLE && !t->descriptors.job
            && operation==MD_INTERCEPT_FD && md_fd_mutation_impossible(nr,call->args[0],call->args[1],call->args[2])) {
        native_continue(t); return;
    }
    /* Birth, FS topology and file-table unsharing change the kernel carrier.
     * Ordinary slot mutations need only the ordered effect and its receipt. */
    if ((md_clone_call(nr) || nr==SYS_execve || nr==SYS_execveat || nr==SYS_unshare
            || operation==MD_INTERCEPT_CAPTURE || operation==MD_INTERCEPT_CWD
            || (nr==SYS_close_range && (call->args[2]&CLOSE_RANGE_UNSHARE)))
            && entry_context(t,md_clone_call(nr) ? MD_CONTEXT_BIRTH
                : nr==SYS_execve || nr==SYS_execveat ? MD_CONTEXT_EXEC : MD_CONTEXT_NAMESPACE)) return;
    if (t->fs.result_active && t->fs.open.selectors && nr==SYS_close && call->instruction_pointer==RAW_GATE)
        buffer_result_take(t,NULL);
    if (t->fs.activation.files.table) {
        /* The adapter can undo only the actual installation. Reuse its
         * turn through the normal close effect, including provider cleanup. */
        if (operation!=MD_INTERCEPT_FD || nr!=SYS_close || call->instruction_pointer!=RAW_GATE
                || (int)call->args[0]!=t->fs.activation.number || t->descriptors.running
                || t->descriptors.job || t->descriptors.order.table) {
            struct user_pt_regs rejected;
            if (r) rejected=*r;
            fd_return(t,r ? &rejected : NULL,-EPERM); return;
        }
        CHECK(!md_fd_order_move(&t->fs.activation.files,&t->descriptors.order));
        descriptor_retain(t,call,r);
        fd_native_start(t); return;
    }
    if (flag_turn(t)) {
        /* The mark and its rollback are one mutation relative to fork,
         * exec and slot replacements. Observe each real F_SETFD result
         * without queuing behind the adapter's own turn. */
        const struct seccomp_data *range=&t->execution.request;
        int copy=range_copy(t,call);
        int setter=nr==SYS_fcntl && (unsigned)call->args[1]==F_SETFD;
        if (range_turn(t)) {
            setter=setter && md_range_mark_flags((unsigned)range->args[2])
                && (unsigned)call->args[0]>=(unsigned)range->args[0]
                && (unsigned)call->args[0]<=(unsigned)range->args[1]
                && !(call->args[2]&~(uint64_t)FD_CLOEXEC)
                && (!(range->args[2]&CLOSE_RANGE_UNSHARE) || !call->args[2]);
        } else setter=setter && call->args[0]==t->descriptors.request.args[1] && call->args[2]==FD_CLOEXEC;
        if (operation!=MD_INTERCEPT_FD || t->phase!=DISPATCHING || t->descriptors.running
                || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING
                || t->descriptors.order.table!=t->resources.files
                || (!copy && !setter)) {
            struct user_pt_regs rejected;
            if (r) rejected=*r;
            fd_return(t,r ? &rejected : NULL,-EPERM); return;
        }
        if (range_turn(t) && setter && call->args[2] && !t->descriptors.journal) {
            int error=range_arm(t,range,(int)call->args[0]);
            if (error) {
                struct user_pt_regs rejected;
                if (r) rejected=*r;
                fd_return(t,r ? &rejected : NULL,error); return;
            }
        }
        descriptor_retain(t,call,r);
        if (copy) fd_start(t);
        else fd_native_start(t);
        return;
    }
    if (t->descriptors.job==MD_FD_DUPLICATE_BEGIN) {
        /* The adapter already owns discovery/admission and the table turn.
         * Observe its exact duplicate or rollback close under that same turn;
         * unrelated native mutations cannot borrow it. */
        int duplicate=!t->descriptors.duplicate_attempted && nr==t->execution.request.nr;
        unsigned arguments=nr==SYS_dup ? 1 : 3;
        if (duplicate) for (unsigned i=0;i<arguments;++i)
            if (call->args[i]!=t->execution.request.args[i]) duplicate=0;
        struct foreign_duplicate *copy=t->descriptors.foreign;
        if (copy && copy->missing && copy->files==t->resources.files && nr==SYS_fcntl
                && call->args[0]==t->execution.request.args[1] && call->args[1]==F_DUPFD_CLOEXEC
                && !call->args[2]) duplicate=1;
        int rollback=t->descriptors.duplicate_attempted && t->descriptors.duplicate_result>=0
            && nr==SYS_close && (int)call->args[0]==t->descriptors.duplicate_result;
        if (operation!=MD_INTERCEPT_FD || t->phase!=DISPATCHING || t->descriptors.running
                || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING || (!duplicate && !rollback)) {
            struct user_pt_regs rejected;
            if (r) rejected=*r;
            fd_return(t,r ? &rejected : NULL,-EPERM); return;
        }
        t->descriptors.duplicate_attempted=1; descriptor_retain(t,call,r);
        fd_native_start(t); return;
    }
    if (operation==MD_INTERCEPT_CWD && nr==SYS_chdir
            && md_fs_buffer_task_pending(t->fs.call)) {
        CHECK(!t->descriptors.order.table && !t->descriptors.running && t->phase==DISPATCHING);
        int error=call->args[0]!=md_memory_buffer_address(t->memory,&t->fs.buffer)
            +offsetof(struct md_fs_buffer_frame,source) ? -EPERM : md_fs_buffer_task_start(t->fs.call);
        descriptor_retain(t,call,r);
        if (error) { return_value(t,&t->descriptors.registers,error); return; }
        t->descriptors.task=t->descriptors.running=1;
        resume(t->pid,0); return;
    }
    if (!t->resources.files) { native_continue(t); return; }
    CHECK(!t->descriptors.order.table && !t->descriptors.running);
    t->descriptors.job=0;
    t->descriptors.capture=operation==MD_INTERCEPT_CAPTURE;
    if (t->descriptors.capture) task_require_exit(t);
    t->descriptors.cwd=operation==MD_INTERCEPT_CWD || (t->descriptors.capture && (int)call->args[4]==AT_FDCWD);
    descriptor_retain(t,call,r);
    if (image_order_required(t,nr) && !t->memory_op.order.queue) {
        CHECK(!t->descriptors.image_order.queue);
        CHECK(md_memory_order_begin(t->memory,&t->descriptors.image_order,fd_wakeup)>=0);
        /* EVENT_WAIT: mapping and filter publication precede the FD turn. Birth
         * releases at its event, not the later vfork return; the child may exec
         * while its parent is still waiting. Native data IO acquires no turn. */
        fd_start(t); return;
    }
    int ready=md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup);
    CHECK(ready>=0);
    if (ready) fd_start(t); else retry_wait(t,RETRY_FD);
    /* EVENT_WAIT: another operation owns this file table. fd_ready signals its
     * exact completion; the launch deadline cancels the owned process tree. */
}

int fd_notification_continue(struct thread *t,unsigned long route) {
    if (!t->resources.files) return 0;
    const struct seccomp_data *call=&t->execution.request;
    long nr=call->nr;
    unsigned command=(unsigned)call->args[1];
    int duplicate=md_descriptor_duplicate_call(nr,command);
    /* CONTINUE owns a restored stop, not a fresh native entry. Resuming it
     * directly would evaluate the application call again after TSYNC. Keep
     * selector discovery and range fallback with their regular adapter. */
    if ((route==MD_INTERCEPT_DISPATCH && duplicate)
            || (route==MD_INTERCEPT_FD && nr==SYS_close_range)) {
        guest_notification_discard(t); t->phase=IDLE;
        execution_begin(t,call,&t->execution.registers,"continued-fd");
        return 1;
    }
    if (route&MD_INTERCEPT_CLOSE) route=MD_INTERCEPT_FD;
    if (route!=MD_INTERCEPT_FD || !(duplicate || nr==SYS_close || md_fd_flags_operation(nr,command))) return 0;
    /* The reply is not lendable while waiting for the file-table turn. */
    t->seccomp.notification->continuation=NOTIFY_FD;
    fd_begin(t,call,&t->execution.registers,MD_INTERCEPT_FD);
    return 1;
}

static int try_file_turn(struct thread *t,struct md_fd_order *turn) {
    int ready=md_fd_order_begin(t->resources.files,turn,fd_wakeup);
    CHECK(ready>=0);
    if (!ready) { CHECK(!md_fd_order_cancel(turn)); return 0; }
    CHECK(!md_fd_order_start(turn));
    return 1;
}

int fd_close_compact(struct thread *t,unsigned long cookie,const struct ptrace_syscall_info *info) {
    if ((!(cookie&MD_INTERCEPT_CLOSE) && cookie!=MD_INTERCEPT_FD)
            || t->phase!=IDLE || t->descriptors.job || t->descriptors.running || t->descriptors.order.table
            || t->descriptors.fs_order.fs || !t->resources.files
            || t->debug.options || t->debug.call_active || t->debug.step_call
            || md_debugger_traced(debugger,t->pid) || md_fd_origins_has_loans(t->resources.files)) return 0;
    int number;
    if (info) {
        if (info->op!=PTRACE_SYSCALL_INFO_SECCOMP || info->arch!=AUDIT_ARCH_AARCH64
                || info->seccomp.nr!=SYS_close) return 0;
        number=(int)info->seccomp.args[0];
    } else {
        /* Only our own filter can encode the descriptor. An application TRACE
         * cookie is not authority, even if it happens to match this encoding. */
        if (effective_filter(t) || !(cookie&MD_INTERCEPT_CLOSE)) return 0;
        number=(int)(cookie&MD_INTERCEPT_CLOSE_MAX);
    }
    if (!try_file_turn(t,&t->descriptors.order)) return 0;
    if (statistics) ++statistics->calls[SYS_close].trace;
    if (fd_release_untracked_close(t,number)) { resume(t->pid,0); return 1; }
    /* No register rewrite or helper is needed. Keep the same table turn until
     * the actual close result, including EBADF and late writeback errors. */
    unsigned long args[6]={(unsigned long)(long)number};
    CHECK(!md_fd_mutation_prepare(t->resources.files,SYS_close,args,&t->descriptors.mutation));
    t->descriptors.cwd=t->descriptors.capture=0; t->descriptors.running=1;
    if (statistics) ++statistics->compact_close;
    resume(t->pid,0); return 1;
}

int fd_duplicate_begin(struct thread *t,const struct seccomp_data *call,const struct user_pt_regs *r,unsigned long cookie) {
    long nr=call->nr;
    if (cookie!=MD_INTERCEPT_DISPATCH || t->phase!=IDLE || !t->ready
            || !t->resources.files || t->descriptors.job || t->descriptors.running || t->descriptors.order.table
            || t->descriptors.fs_order.fs || t->debug.options || t->debug.call_active || t->debug.step_call
            || md_debugger_traced(debugger,t->pid)) return 0;
    if (!md_descriptor_duplicate_call(nr,(unsigned)call->args[1])) return 0;
    if (duplicate_selectors_ready(t)) {
        fd_begin(t,call,r,MD_INTERCEPT_FD);
        return 1;
    }
    /* A selector for an unrelated object also routes every dup here. Keep the
     * source observation and native mutation in one turn. If selector setup
     * or loan retirement is needed, the adapter reselects under its own turn. */
    if (!try_file_turn(t,&t->descriptors.order)) return 0;
    struct md_fd_observation source;
    if (md_fd_origins_has_loans(t->resources.files)
            || md_fd_origins_observe(t->resources.files,(int)call->args[0],&source)
            || source.selectors) {
        CHECK(!md_fd_order_complete(&t->descriptors.order));
        return 0;
    }
    t->descriptors.cwd=t->descriptors.capture=0;
    descriptor_retain(t,call,r);
    fd_native_start(t);
    return 1;
}

int fd_native_classify(struct thread *t,const struct seccomp_data *call,unsigned cookie) {
    if (call->arch!=AUDIT_ARCH_AARCH64 || !md_descriptor_native_candidate(call->nr,(unsigned)call->args[1])
            || t->descriptors.job || t->descriptors.running || t->descriptors.order.table || t->descriptors.fs_order.fs
            || t->debug.call_active || t->debug.step_call || (debugger && md_debugger_step(debugger,t->pid))) return 0;
    unsigned long nr=call->nr;
    int poll=nr==SYS_ppoll || nr==SYS_pselect6;
    int epoll=nr==SYS_epoll_pwait || nr==SYS_epoll_pwait2;
    if (t->signals.host && ((poll && call->args[nr==SYS_ppoll ? 3 : 5])
            || (epoll && call->args[4]))) return 0;
    if (epoll ? cookie!=MD_INTERCEPT_READINESS && cookie!=MD_INTERCEPT_DISPATCH
            : poll ? cookie!=MD_INTERCEPT_DISPATCH
            : cookie!=MD_INTERCEPT_PROC && cookie!=MD_INTERCEPT_WATCH) return 0;
    struct md_fd_order turn={0};
    if (!try_file_turn(t,&turn)) return 0;
    /* The sole table owner cannot replace the slot before its continuation.
     * No turn is held across blocking IO. Read actual syscall arguments,
     * never trust an application's TRACE data. */
    /* Poll already classifies under this turn before native fallback. If no
     * object can provide readiness, the same decision needs no guest vector.
     * The kernel retains pointer, limit, timeout and signal-mask validation. */
    int native=0,probe=0;
    if (epoll) {
        struct md_fd_object *object=md_fd_origins_object(t->resources.files,(int)call->args[0],NULL);
        int pure=md_control_epoll_native_wait(object);
        native=pure
            && (!md_control_epoll_from_object(object) || (nr==SYS_epoll_pwait && !(int)call->args[3]));
        probe=pure && !native && nr==SYS_epoll_pwait && t->phase==IDLE
            && !call->args[4] && !effective_filter(t)
            && !t->machine.syscall_exit && !t->machine.retry_svc;
        md_fd_object_release(object);
    } else if (poll) native=md_fd_origins_native_poll(&turn);
    else {
        struct md_fd_native slot={0};
        int fd=(int)call->args[0];
        /* A selector survives close. With no filesystem worker there is
         * no anonymous watch owner outside this ordered table (same rule
         * as proc_lookup_start). Do not probe or cache a reused host FD. */
        native=!filesystem && md_descriptor_io_call(nr) ? md_fd_origins_table_io(&turn,fd,&slot)
            : md_fd_origins_native_io(&turn,t->pid,fd,&slot);
        if (slot.origin && entry_pending(t) && !md_fd_origins_has_loans(turn.table))
            md_broker_entry_native_slot(broker,t->pid,t->entry.control,fd,&slot);
    }
    if (native && poll && entry_pending(t) && md_fd_origins_exclusive(&turn))
        md_broker_entry_native_poll(broker,t->pid,t->entry.control);
    if (!native && nr==SYS_ppoll) {
        /* Common short vectors need no adapter round trip merely because an
         * unrelated FD has a provider. As in the full poll path, classification
         * ends before the kernel wait; the kernel validates the original input.
         * Failed/partial remote reads and larger vectors retain that full path. */
        struct pollfd items[32];
        uint64_t count=call->args[1];
        if (count<=sizeof(items)/sizeof(*items)) {
            struct iovec local={items,count*sizeof(*items)},
                remote={(void *)(uintptr_t)call->args[0],local.iov_len};
            if (!count || process_vm_readv(t->pid,&local,1,&remote,1,0)==(ssize_t)local.iov_len)
                native=md_fd_origins_native_poll_vector(&turn,items,count);
        }
    }
    CHECK(!md_fd_order_complete(&turn));
    return native ? 1 : probe ? 2 : 0;
}
int fd_native_io(struct thread *t,const struct ptrace_syscall_info *info) {
    struct seccomp_data call=syscall_observation(info);
    int action=fd_native_classify(t,&call,info->seccomp.ret_data);
    if (action==2) {
        /* A ready native queue needs neither an adapter stack nor a captured
         * descriptor. Probe in the caller so signalfd and the application's
         * output pointer retain kernel semantics. An empty result has no
         * effect and falls through to owned blocking admission. */
        struct user_pt_regs regs;
        if (!registers(t->pid,&regs)) return 1;
        execution_retain(t,&call,&regs);
        t->execution.epoll_started=(int)call.args[3]>0 ? md_event_now() : 0;
        regs.regs[3]=0;
        if (set_registers(t->pid,&regs)) { t->phase=EPOLL_PROBE; resume(t->pid,0); }
        return 1;
    }
    if (!action) return 0;
    if (statistics) { ++statistics->native_io; ++statistics->calls[call.nr].trace; }
    /* A TSYNC peer could interrupt an admitted wait and restart it under
     * a newer policy. A sole mm owner cannot acquire such a peer while
     * blocked: CLONE_THREAD requires CLONE_VM. Keep that wait native. */
    if (t->phase==IDLE && effective_filter(t) && !md_memory_sole_owner(t->memory)) {
        uint64_t args[6]; memcpy(args,call.args,sizeof(args));
        if (md_execution_native_context(call.nr,args)==MD_CONTEXT_WAIT)
            t->phase=NATIVE_WAIT;
    }
    resume(t->pid,0); return 1;
}

static void fd_control_needs_stop(struct thread *t) {
    struct md_entry_channel *channel=t->entry.control;
    CHECK(channel && !entry_pending(t) && !t->entry.effect);
    t->entry.control=NULL; t->entry.origin=ENTRY_ORDINARY;
    md_broker_entry_reply(broker,channel,MD_ENTRY_DECLINED,0);
}

static int fd_observe_exit(struct thread *t,struct user_pt_regs *r) {
    if (t->terminal_observation && !t->trace_options_dirty) return 1;
    if (t->entry.control) { fd_control_needs_stop(t); return 0; }
    int error=task_observe_exit(t);
    if (error) control_return(t,r,error,0);
    return !error;
}

void fd_control(struct thread *t,const struct supervisor_control_request *control,struct user_pt_regs *r) {
    if (t->entry.stop.resume) {
        entry_resume_control(t,control,r,&t->descriptors.request); return;
    }
    unsigned operation=(unsigned)control->command;
    uint64_t id=control->args[0];
    long result=0;
    if (operation==MD_FD_KIND) {
        if (t->phase!=DISPATCHING || id || (long)control->args[1]<INT_MIN
                || (long)control->args[1]>INT_MAX || control->args[2]) result=-EINVAL;
        else {
            struct md_fd_object *object=md_fd_origins_object(t->resources.files,(int)control->args[1],NULL);
            struct md_proc_file *file=md_proc_file_from_object(object);
            result=md_proc_file_filesystem_paths(file) ? MD_DESCRIPTOR_FILESYSTEM
                : file ? md_proc_file_kind(file)+1 : md_descriptor_inode_is(object) ? MD_DESCRIPTOR_ANONYMOUS : 0;
            md_fd_object_release(object);
        }
    } else if (operation==MD_FD_MARK_PENDING) {
        const struct seccomp_data *range=&t->execution.request;
        unsigned long fd=control->args[1];
        if (!range_turn(t) || t->phase!=DISPATCHING || id || control->args[2] || fd>=INT_MAX
                || (unsigned)range->args[2]!=CLOSE_RANGE_CLOEXEC
                || fd<(unsigned)range->args[0] || fd>(unsigned)range->args[1]) result=-EINVAL;
        else result=md_fd_mark_prepare(&t->descriptors.order,(int)fd);
    } else if (operation==MD_FD_MARK_RECHECK) {
        if (t->descriptors.job!=MD_FD_ATTEMPT_END || t->phase!=DISPATCHING
                || !id || id!=t->descriptors.request.args[0] || control->args[1]>MD_FD_MARK_RESERVED || control->args[2]
                || (long)t->descriptors.request.args[1]!=-1) result=-EINVAL;
        else {
            result=md_fd_mark_below(&t->descriptors.order,(int)id-1,(enum md_fd_mark_evidence)control->args[1])+1;
            t->descriptors.request.args[0]=(unsigned)result;
        }
    } else if (operation==MD_FD_ATTEMPT_BEGIN || operation==MD_FD_ATTEMPT_END) {
        long nr=t->execution.request.nr,fd=(long)control->args[1];
        int begin=operation==MD_FD_ATTEMPT_BEGIN;
        if (!abi.range_fallback || t->phase!=DISPATCHING || (nr!=SYS_accept && nr!=SYS_accept4)
                || t->descriptors.order.table || t->descriptors.running || t->descriptors.job
                || !!t->descriptors.attempt.table==begin || !t->resources.files || id || control->args[2]
                || (begin ? fd!=0 : fd< -1 || fd>=INT_MAX)) result=-EINVAL;
        else {
            if (begin && !fd_observe_exit(t,r)) return;
            if (r) t->descriptors.registers=*r;
            t->descriptors.request=*control; t->descriptors.job=operation;
            int ready=md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup);
            if (ready<0) { t->descriptors.job=0; result=ready; }
            else { if (ready) fd_start(t); else retry_wait(t,RETRY_FD); return; }
        }
    } else if (operation==MD_FD_RECHECK_SLOT) {
        if (!t->entry.control || t->phase!=IDLE || t->entry.execution || !t->ready
                || t->descriptors.order.table || t->descriptors.running || t->descriptors.job
                || id>=MD_FD_EXACT_SLOTS || control->args[1] || control->args[2]) result=-EINVAL;
        else {
            t->descriptors.request=*control; t->descriptors.job=operation;
            int ready=md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup);
            if (ready<0) { t->descriptors.job=0; result=ready; }
            else { if (ready) fd_start(t); else retry_wait(t,RETRY_FD); return; }
        }
    } else if (operation==MD_FD_DUPLICATE_BEGIN) {
        long nr=t->execution.request.nr;
        unsigned command=(unsigned)t->execution.request.args[1];
        int duplicate=nr==SYS_pidfd_getfd || md_descriptor_duplicate_call(nr,command);
        if (t->phase!=DISPATCHING || !duplicate || id || (nr==SYS_pidfd_getfd && !t->descriptors.foreign)
                || control->args[1] || control->args[2]
                || t->descriptors.order.table || t->descriptors.running || t->descriptors.job) result=-EINVAL;
        else {
            if (r) t->descriptors.registers=*r;
            t->descriptors.request=*control; t->descriptors.job=operation;
            t->descriptors.duplicate_attempted=0; t->descriptors.duplicate_result=-1;
            if (t->descriptors.foreign) { fd_start(t); return; }
            int ready=md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup);
            if (ready<0) { t->descriptors.job=0; result=ready; }
            else { if (ready) fd_start(t); else retry_wait(t,RETRY_FD); return; }
        }
    } else if (operation==MD_FD_DUPLICATE_END) {
        if (id || control->args[1] || control->args[2] || t->descriptors.job!=MD_FD_DUPLICATE_BEGIN || t->descriptors.running
                || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING) result=-EINVAL;
        else if (!r && !t->entry.execution && t->close.closed.first) {
            /* Base shields its C adapter. Provider waits need that adapter's
             * actual stop to restore the application mask, not registers from
             * a running channel caller. Decline before releasing its turn;
             * the exact control then arrives through the kernel continuation. */
            fd_control_needs_stop(t);
            return;
        }
        else {
            foreign_duplicate_release(t);
            CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
            t->descriptors.duplicate_attempted=0; t->descriptors.duplicate_result=-1;
        }
    } else if (operation==MD_FD_SELECTOR_EXIT) {
        if (t->phase!=DISPATCHING || !id || id>INT_MAX || control->args[1] || control->args[2]) result=-EINVAL;
        else if (md_task_helper_retiring(helpers,t->tgid,(pid_t)id)) {
            /* EVENT_WAIT: the exact helper's terminal wait event releases
             * this caller. The launch deadline bounds failure/cancellation. */
            t->descriptors.selector_exit=(pid_t)id;
            retry_wait(t,RETRY_TASK_ACTION);
            SUPERVISOR_TRACE("PROBE selector exit wait pid=%d helper=%d\n",t->pid,t->descriptors.selector_exit);
            return;
        } else if (syscall(SYS_tgkill,t->tgid,(pid_t)id,0)==-1 && errno==ESRCH) {
            /* The exit can already have been collected before this trap. */
            result=0;
        } else result=-ENOTSUP;
    } else if (operation==MD_FD_SELECTOR_QUERY || operation==MD_FD_SELECTOR_INSTALL
            || operation==MD_FD_SELECTOR_BEFORE_ALLOCATION) {
        const struct md_fd_order *turn=md_fd_order_state(&t->descriptors.order)==MD_RESOURCE_ORDER_RUNNING
            ? &t->descriptors.order : &t->fs.returned.files;
        int allocating=operation==MD_FD_SELECTOR_BEFORE_ALLOCATION;
        if (t->phase!=DISPATCHING || id>=MD_FD_SELECTOR_KINDS || (long)control->args[1]< -1
                || (long)control->args[1]>INT_MAX || control->args[2]
                || (allocating && (id!=MD_FD_SELECTOR_IOCTL || (long)control->args[1]!=-1
                    || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING))) result=-EINVAL;
        else if (allocating && md_fd_origins_exclusive(turn)) result=0;
        else {
            if (operation==MD_FD_SELECTOR_INSTALL && t->fs.result_active)
                buffer_result_take(t,NULL);
            result=selector_has(t,(unsigned)id,(int)control->args[1]);
            if (operation!=MD_FD_SELECTOR_QUERY && result>=0) {
                if (result) result=0;
                else if (t->action) result=-EBUSY;
                /* Coverage includes peers sharing the table. Only installing a
                 * missing selector needs registers; replay before creating the action. */
                else if (!r) { fd_control_needs_stop(t); return; }
                else if (!task_action_new(t)) result=-ENOMEM;
                else {
                    t->action->continuation=*r;
                    t->action->kind=(enum md_fd_selector_kind)id;
                    t->action->number=(int)control->args[1];
                    task_action_start(t); return;
                }
            }
        }
    } else if (operation==MD_FD_INPUT || operation==MD_FD_RECEIVE || operation==MD_FD_USE || operation==MD_FD_PAIR_BEGIN) {
        if ((operation==MD_FD_PAIR_BEGIN && (t->phase!=DISPATCHING
                    || (t->execution.request.nr!=SYS_pipe2 && (t->execution.request.nr!=SYS_socketpair
                        || (int)t->execution.request.args[0]!=AF_UNIX))))
                || t->descriptors.order.table || (operation==MD_FD_USE || operation==MD_FD_PAIR_BEGIN ? id || control->args[1] || control->args[2]
                : operation==MD_FD_INPUT ? t->descriptors.exchange!=NULL
                : !id || id!=md_fd_exchange_id(t->descriptors.exchange))) result=-EINVAL;
        else if (t->resources.files) {
            if (operation==MD_FD_PAIR_BEGIN && !md_fd_origins_sole_owner(t->resources.files)
                    && !fd_observe_exit(t,r)) return;
            if (operation==MD_FD_USE && t->execution.request.nr==SYS_close_range
                    && (unsigned)t->execution.request.args[2]==CLOSE_RANGE_CLOEXEC
                    && !fd_observe_exit(t,r)) return;
            if (r) t->descriptors.registers=*r;
            t->descriptors.request=*control; t->descriptors.job=operation;
            if (operation==MD_FD_PAIR_BEGIN) { fd_start(t); return; }
            if (range_turn(t)) t->descriptors.call=t->execution.request;
            int ready=md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup);
            if (ready<0) { t->descriptors.job=0; result=ready; }
            else { if (ready) fd_start(t); else retry_wait(t,RETRY_FD); return; }
        }
    } else if (operation==MD_FD_PAIR_IDENTITY || operation==MD_FD_PAIR_ABORT) {
        struct supervisor_pair *pair=&t->descriptors.pair;
        struct md_pair_receipt *frame=pair->buffer.pool ? pair_frame(pair) : NULL;
        if (!pair_ready(t,frame,operation,id)) result=-EINVAL;
        else if (operation==MD_FD_PAIR_IDENTITY) {
            if (r) t->descriptors.registers=*r;
            int ends[2]={(int)control->args[1],(int)control->args[2]};
            const int *capture=id==MD_PAIR_CAPTURE ? (frame ? frame->ends : ends) : NULL;
            result=capture && !md_fd_numbers_distinct(capture,2) ? -EINVAL :
                pair_register(t,capture,(uint64_t[2]){control->args[1],control->args[2]});
            if (!result) return;
        } else {
            if (r) t->descriptors.registers=*r;
            for (unsigned i=0;i<2;++i) pair->loans[i]->number=frame->ends[i];
            CHECK(!md_buffer_release(&pair->buffer));
            pair_retire_next(t,0); return;
        }
    } else if (operation==MD_FD_PAIR_END) {
        if (id || t->descriptors.job!=MD_FD_PAIR_BEGIN || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING) result=-EINVAL;
        else {
            struct supervisor_pair *pair=&t->descriptors.pair;
            if (pair->buffer.pool) {
                struct md_pair_receipt *frame=pair_frame(pair);
                if (atomic_load_explicit(&frame->delivered,memory_order_acquire))
                    result=pair_publish(pair,frame->ends);
            } else if ((int)control->args[1]!=-1 || (int)control->args[2]!=-1)
                result=pair_publish(pair,(int[2]){control->args[1],control->args[2]});
            pair_discard(pair);
            CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
        }
    } else if (operation==MD_FD_RELEASE) {
        int marked=t->descriptors.flag_query>1 && (unsigned)t->execution.request.args[1]==F_GETFD;
        if (id || control->args[1]>(unsigned)(range_turn(t) || marked) || control->args[2]
                || (t->descriptors.job!=MD_FD_USE && t->descriptors.job!=MD_FD_ATTEMPT_END)
                || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING) result=-EINVAL;
        else {
            if (marked && control->args[1])
                md_fd_mark_replaced(&t->descriptors.order,(int)t->execution.request.args[0]);
            t->descriptors.flag_query=0;
            if (t->descriptors.journal)
                md_fd_journal_finish(&t->descriptors.order,&t->descriptors.journal,
                    control->args[1] ? MD_FD_ROLLED_BACK : MD_FD_APPLIED);
            if (range_turn(t)) md_fd_marks_finish(&t->descriptors.order,!control->args[1]);
            if (t->descriptors.fs_order.fs) CHECK(!md_fs_order_complete(&t->descriptors.fs_order));
            CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
        }
    } else if (!id || id!=md_fd_exchange_id(t->descriptors.exchange)) result=-ESTALE;
    else if (operation==MD_FD_SENT || operation==MD_FD_RECEIVED) {
        if (t->descriptors.job!=(operation==MD_FD_SENT ? MD_FD_INPUT : MD_FD_RECEIVE)
                || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING) result=-EINVAL;
        else {
            if (operation==MD_FD_RECEIVED) result=md_fd_exchange_received(t->descriptors.exchange);
            CHECK(!md_fd_order_complete(&t->descriptors.order)); t->descriptors.job=0;
        }
    } else if (operation==MD_FD_END) {
        if (t->descriptors.order.table) result=-EBUSY;
        else { md_fd_exchange_close(fd_exchanges,t->descriptors.exchange); t->descriptors.exchange=NULL; }
    } else result=-EINVAL;
    if (result<0) SUPERVISOR_TRACE("PROBE fd-control pid=%d op=%u id=%llu result=%ld\n",t->pid,operation,
        (unsigned long long)id,result);
    if (r) r->regs[0]=result;
    if (operation==MD_FD_DUPLICATE_END && !result
            && (t->entry.control ? close_entry_begin(t,0,0,close_control_reply) : close_begin(t,r,0))) return;
    control_return(t,r,result,id);
}

void close_detach(struct thread *t) {
    retry_clear(t,RETRY_CLOSE);
    if (t->close.pending) { t->close.pending->dispose(t->close.pending); t->close.pending=NULL; }
    struct md_control_actor actor={.pid=t->pid,.identity=&t->identity,.resources=&t->resources,.wakeup=fd_wakeup};
    while (t->close.closed.first) {
        struct md_control_pending *pending=NULL;
        md_fd_closed_next(&t->close.closed,&actor,&pending);
        if (pending) pending->dispose(pending);
    }
    t->close.done=0; t->close.event=0; t->close.complete=NULL;
}

static void close_entry_ready(struct thread *t,long error) {
    void (*complete)(struct thread *,long)=t->close.complete;
    long result=t->close.result;
    CHECK(complete);
    if (error) {
        if (t->close.errors && !result) result=error;
        close_detach(t);
    } else { t->close.complete=NULL; t->close.done=0; }
    complete(t,result);
}

static void fd_entry_reply(struct thread *t,long result) {
    if (t->entry.execution) control_return(t,NULL,result,0);
    else entry_complete(t,result);
}

static void close_control_reply(struct thread *t,long result) {
    control_return(t,NULL,result,0);
}

static int close_entry_begin(struct thread *t,long result,int errors,void (*complete)(struct thread *,long)) {
    if (!t->close.closed.first) return 0;
    CHECK(!t->close.complete && t->entry.control);
    t->close.result=result; t->close.errors=errors;
    t->close.complete=complete;
    close_progress(t);
    /* EVENT_WAIT: provider completion or signal releases the retained reply;
     * the native mutation is committed and its table turn has already ended. */
    if (t->close.complete) CHECK(entry_wait_begin(t,INT64_MAX,close_entry_ready));
    return 1;
}

/* A native allocator can install its result between source admission and
 * the kernel copy. Only the private table knows whether the file made it.
 * A reservation alone copies as a hole; do not retain its bit for reuse. */
static struct md_task_call_arguments copied_effect(const struct fd_copied_flags *copy) {
    int fd=copy->number[copy->count-1];
    if (copy->exec) return (struct md_task_call_arguments){.number=SYS_close,.value={fd}};
    return (struct md_task_call_arguments){.number=SYS_fcntl,.value={fd,F_SETFD,FD_CLOEXEC}};
}
static int copied_result(struct thread *t,long result) {
    struct fd_copied_flags *copy=t->descriptors.copied;
    /* A late close error cannot keep a socket installed. Never retry
     * close; in particular EINTR is not an unstarted flag setter. */
    if (!copy->exec && result==-EINTR) return 1;
    if (result && result!=-EBADF && !(copy->exec && md_fd_close_committed(result))) {
        /* The kernel copy has committed. A host denial cannot be rolled
         * back or reported as a failed fork/exec. Do not expose a partial
         * table or abandon unrelated tasks on the same supervisor. */
        int stopped=copy->call.stage!=0;
        fprintf(stderr,"Shroot: private fd table pid=%d fd=%d operation=%s result=%ld\n",
            t->pid,copy->number[copy->count-1],copy->exec ? "close" : "setfd",result);
        copy_discard(t);
        CHECK(!kill(t->pid,SIGKILL) || errno==ESRCH);
        if (stopped && tracee_request(t,PTRACE_CONT,NULL,NULL,"private-fd-table-failed")) {
            t->kernel_resume=PTRACE_CONT; t->kernel_stopped=0;
        }
        return 0;
    }
    --copy->count;
    return 1;
}

static void fd_entry_return(struct thread *t,long result) {
    /* C duplication retains its mutation turn until selector publication.
     * END owns provider retirement after releasing that turn, in both entry
     * transports; waiting here could block the provider's own FD operation. */
    if (t->descriptors.job!=MD_FD_DUPLICATE_BEGIN
            && close_entry_begin(t,result,t->descriptors.call.nr==SYS_close,fd_entry_reply)) return;
    fd_entry_reply(t,result);
}

static void fd_entry_copied(struct thread *t,long result) {
    struct fd_copied_flags *copy=t->descriptors.copied;
    if (!t->entry.effect_cancelled && !copied_result(t,result)) return;
    if (copy->count) {
        struct md_task_call_arguments args=copied_effect(copy);
        entry_effect(t,args.number,args.value,fd_entry_copied);
        return;
    }
    copy_discard(t);
    fd_entry_return(t,0);
}

static void fd_entry_complete(struct thread *t,long result) {
    /* A cancelled effect never entered the kernel. In particular, it is not
     * close(EINTR), which commits slot removal on Linux. */
    fd_finish(t,t->entry.effect_cancelled ? -ECANCELED : result);
    if (t->descriptors.copied) {
        struct md_task_call_arguments args=copied_effect(t->descriptors.copied);
        entry_effect(t,args.number,args.value,fd_entry_copied);
        return;
    }
    if (t->entry.effect_cancelled && t->entry.execution) result=RESTART_SIGNAL;
    fd_entry_return(t,result);
}

static void close_event_complete(struct thread *t) {
    t->close.event=0; t->close.done=0;
    resume(t->pid,0);
}

static void close_return(struct thread *t) {
    struct user_pt_regs regs=t->close.registers;
    regs.regs[0]=(uint64_t)t->close.result;
    if (!set_registers(t->pid,&regs) || !signal_mask(t,t->close.mask,"close-restore-mask")) return;
    t->signals.shielded=t->close.mask_shielded;
    t->phase=t->close.phase; t->close.done=0;
    if (t->phase==IDLE && t->entered && t->image.process_image) {
        if (debug_syscall_exit(t,&regs)) return;
        t->debug.step_call=md_debugger_step(debugger,t->pid);
    }
    resume(t->pid,0);
}

void close_progress(struct thread *t) {
    retry_clear(t,RETRY_CLOSE);
    struct md_control_actor actor={.pid=t->pid,.identity=&t->identity,.resources=&t->resources,.wakeup=fd_wakeup};
    while (t->close.pending || t->close.closed.first) {
        long result=t->close.pending ? t->close.pending->resume(t->close.pending,NULL,0)
            : md_fd_closed_next(&t->close.closed,&actor,&t->close.pending);
        if (result==MD_OPERATION_PENDING) { retry_wait(t,RETRY_CLOSE); return; }
        if (t->close.pending) { t->close.pending->dispose(t->close.pending); t->close.pending=NULL; }
        if (result<0 && t->close.errors && !t->close.result) t->close.result=result;
    }
    t->close.done=1;
    if (t->close.complete) {
        if (t->entry.wait_complete) entry_wait_complete(t,0);
        else close_entry_ready(t,0);
        return;
    }
    if (t->close.event) { close_event_complete(t); return; }
    if (t->phase==CLOSE_WAITING && !t->listening)
        tracee_request(t,PTRACE_INTERRUPT,NULL,NULL,"close-provider-ready");
}

void close_event_begin(struct thread *t,unsigned event,unsigned long message) {
    if (event==PTRACE_EVENT_EXIT) md_cgroup_member_account_exit(t->resources.cgroup);
    t->close.event=event; t->close.message=message; t->close.errors=0;
    /* EVENT_WAIT: terminal provider replies before exec continuation/exit.
     * The ptrace event already owns the stop; no guest memory or FD turn is
     * retained. Fatal termination abandons the wait, not accepted requests. */
    if (event==PTRACE_EVENT_EXIT && WIFSIGNALED((int)message)) {
        close_detach(t); t->close.event=event;
        close_event_complete(t); return;
    }
    close_progress(t);
}

static int close_begin(struct thread *t,const struct user_pt_regs *returned,int errors) {
    if (!t->close.closed.first) return 0;
    struct user_pt_regs captured;
    if (!returned) {
        if (!registers(t->pid,&captured)) return 1;
        returned=&captured;
    }
    t->close.registers=*returned; t->close.result=(long)returned->regs[0]; t->close.phase=t->phase; t->close.errors=errors;
    close_progress(t);
    if (t->close.done && t->close.result==(long)returned->regs[0]) { t->close.done=0; return 0; }
    t->close.mask_shielded=t->signals.shielded;
    if (!save_signal_mask(t,&t->close.mask,"close-get-mask")
            || !shield(t)) return 1;
    if (t->close.done) { close_return(t); return 1; }
    /* EVENT_WAIT: a confirmed close waits for its provider, without retaining
     * the FD-table turn. Signals interrupt this wait but never replay close. */
    wait_poll_start(t,CLOSE_WAIT_ENTRY);
    return 1;
}

void close_wait_complete(struct thread *t) {
    if (!shield(t)) return;
    if (!t->close.done) {
        /* The slot is already closed. Retain terminal provider work, but let
         * the interrupted caller return; another thread may reuse that slot. */
        close_detach(t);
        if (t->close.errors && !t->close.result) t->close.result=-EINTR;
    }
    close_return(t);
}

static int network_namespace_capture(void *context,struct md_network_target_reference reference,
        struct md_network_namespace **out) {
    struct thread *t=context;
    if (reference.kind==MD_NETWORK_TARGET_PID) {
        struct thread *target=find_thread(native_pid(t,reference.value));
        if (!target || !target->born || !target->resources.network) return -ESRCH;
        *out=md_network_namespace_retain(target->resources.network); return 0;
    }
    if (reference.kind!=MD_NETWORK_TARGET_FD) return -EINVAL;
    struct md_proc_file *file=proc_file_capture(t,reference.value);
    const struct md_namespace_reference *ref=md_proc_file_namespace_reference(file);
    int error=!ref || ref->kind!=MD_NAMESPACE_NETWORK || (md_proc_file_flags(file)&O_PATH) ? -EINVAL : 0;
    if (!error) *out=md_network_namespace_retain(ref->value.network);
    md_proc_file_release(file); return error;
}

void control_input_discard(struct thread *t) {
    md_fd_capture_cancel(&t->control.capture);
    md_received_fds_release(t->control.input); t->control.input=NULL;
    md_fd_object_release(t->control.origin); t->control.origin=NULL;
    if (t->fs.descriptor_operation==MD_BUFFER_CONTROL_CAPTURE) {
        CHECK(!md_fd_order_release(&t->fs.descriptor_order));
        t->fs.descriptor_operation=0;
    }
}

static void control_capture_finish(struct thread *t,int error) {
    if (!error) error=md_received_fds_annotate(t->control.input,&t->control.origin,1);
    CHECK(!md_fd_order_complete(&t->fs.descriptor_order));
    t->fs.descriptor_operation=0;
    if (error) control_input_discard(t);
    buffer_reply(t,error);
}
static void control_capture_private(struct thread *t,struct md_task_helper_result result) {
    t->control.input=result.received;
    control_capture_finish(t,(int)result.value);
}
static void control_capture_step(struct thread *t,unsigned command,long value) {
    struct md_buffer_span span;
    struct md_control_file file=md_proc_file_control(t->proc.file);
    struct md_control_ioctl spec={0};
    int error=md_buffer_span(&t->fs.buffer,&span);
    if (!error) error=!md_control_ioctl_available(file) ? -ENOTTY
        : file.ops->ioctl_spec(file.context,(unsigned)t->execution.request.args[1],&spec);
    struct md_fd_capture_frame *frame=NULL;
    if (!error) {
        long bytes=md_control_ioctl_size(&spec);
        if (bytes<0 || !(spec.direction&MD_CONTROL_FD)) error=-EINVAL;
        else {
            size_t offset=md_control_ioctl_capture_offset((size_t)bytes);
            if (offset+sizeof(*frame)>span.size) error=-EINVAL;
            else frame=(void *)((char *)span.data+offset);
        }
    }
    if (!error && command==MD_BUFFER_CONTROL_CAPTURE) {
        memcpy(&t->control.input_number,(char *)span.data+spec.descriptor,sizeof(int));
        t->control.origin=md_fd_origins_object(t->resources.files,t->control.input_number,NULL);
        error=fd_capture_ordered(t,&t->fs.descriptor_order,&t->control.input_number,1,&t->control.input);
        if (error>0) error=0;
    }
    if (!error && !t->control.input) {
        if (command==MD_BUFFER_CONTROL_CAPTURE_SENT) {
            error=task_capture_input_sent(t,&t->control.capture,value,&t->fs.descriptor_order,
                t->control.input_number,control_capture_private);
            if (error==MD_OPERATION_PENDING) return;
        }
        if (!error && command==MD_BUFFER_CONTROL_CAPTURE_OBSERVED)
            error=md_fd_capture_observed(&t->control.capture,t->resources.files,frame);
        if (!error) error=md_fd_capture_progress(&t->control.capture,t->resources.files,t->tgid,1,MD_FD_CAPTURE_EXACT,frame);
        if (error>0) { buffer_reply(t,error); return; }
        if (!error) {
            t->control.input=md_fd_capture_take(&t->control.capture);
            if (!t->control.input) error=-EPROTO;
        }
    }
    control_capture_finish(t,error);
}

void buffer_descriptor_start(struct thread *t) {
    retry_clear(t,RETRY_DESCRIPTOR);
    if (md_fd_order_state(&t->fs.descriptor_order)!=MD_RESOURCE_ORDER_READY) { retry_wait(t,RETRY_DESCRIPTOR); return; }
    CHECK(t->phase==DISPATCHING && !md_fd_order_start(&t->fs.descriptor_order));
    if (t->fs.descriptor_operation==MD_BUFFER_CONTROL_CAPTURE) {
        control_capture_step(t,MD_BUFFER_CONTROL_CAPTURE,0); return;
    }
    if (t->fs.descriptor_operation==MD_FS_BUFFER_EXEC_RETAIN) {
        t->fs.descriptor_operation=0;
        int error=exec_images_retain(t);
        if (error==MD_OPERATION_PENDING) return;
        CHECK(!md_fd_order_complete(&t->fs.descriptor_order));
        buffer_reply(t,error); return;
    }
    int network=t->fs.descriptor_operation==MD_BUFFER_NETWORK_CALL;
    int fd=network ? (int)t->execution.request.args[0] : (int)t->fs.descriptor_argument;
    struct md_fd_object *object=md_fd_origins_object(t->resources.files,fd,NULL);
    struct md_buffer_span span;
    long result=md_buffer_span(&t->fs.buffer,&span),nr=t->execution.request.nr;
    if (!result && network) {
        unsigned long args[6]; domain_network_arguments(&t->execution.request,args);
        struct md_network_target resolver={.context=t,.resolve=network_namespace_capture};
        struct md_network_request *request=span.data;
        int sending=nr==SYS_sendto || nr==SYS_sendmsg;
        const struct md_network_send *destination=sending ? &request->destination : NULL;
        size_t capacity=span.size>offsetof(struct md_network_request,data)
            ? span.size-offsetof(struct md_network_request,data) : 0;
        void *data=(unsigned char *)span.data+offsetof(struct md_network_request,data);
        if (span.size<sizeof(*request)) result=-EOVERFLOW;
        else if (t->fs.descriptor_argument>capacity) result=-EMSGSIZE;
        else if (md_device_events_is(object)) {
            uint32_t groups=0;
            result=md_network_netlink_destination(destination,&groups);
            if (!result) result=groups ? -EOPNOTSUPP
                : md_device_events_call(object,nr,args,data,capacity,t->fs.descriptor_argument,visible_pid(t,t->tgid));
        } else result=md_network_socket_call(object,&t->identity,nr,args,data,capacity,
            t->fs.descriptor_argument,visible_pid(t,t->tgid),destination,t->resources.pid_group,&resolver);
    } else if (!result) {
        if (!md_descriptor_inode_is(object)) result=-EBADF;
        else if (nr==SYS_fchown || nr==SYS_fchownat) {
            unsigned offset=nr==SYS_fchown ? 1 : 2;
            result=md_descriptor_inode_chown(object,&t->identity,
                (uint32_t)t->execution.request.args[offset],(uint32_t)t->execution.request.args[offset+1]);
        } else if (nr==SYS_fchmod || nr==SYS_fchmodat || nr==SYS_fchmodat2)
            result=md_descriptor_inode_chmod(object,&t->identity,(mode_t)t->execution.request.args[nr==SYS_fchmod ? 1 : 2]);
        else if (nr==SYS_fstat || nr==SYS_newfstatat || nr==SYS_statx)
            result=md_descriptor_inode_stat(object,&t->identity,span.data);
        else result=-EOPNOTSUPP;
    }
    md_fd_object_release(object);
    CHECK(!md_fd_order_complete(&t->fs.descriptor_order));
    t->fs.descriptor_operation=0;
    buffer_reply(t,result);
}

void buffer_descriptor_begin(struct thread *t,const struct supervisor_control_request *control) {
    CHECK(!t->fs.descriptor_order.table);
    t->fs.descriptor_operation=(unsigned)control->command;
    t->fs.descriptor_argument=control->args[0];
    int error=md_fd_order_begin(t->resources.files,&t->fs.descriptor_order,fd_wakeup);
    if (error<0) { t->fs.descriptor_operation=0; buffer_reply(t,error); return; }
    /* EVENT_WAIT: preceding close/dup publication, cancelled on task death.
     * A private export takes this turn until the source slots are captured.
     * All turns end before the adapter copies the result to userspace. */
    buffer_descriptor_start(t);
}

void descriptors_buffer_control(struct thread *t,const struct supervisor_control_request *control) {
    long result=-EINVAL;
    switch (control->command) {
    case MD_BUFFER_FD_CAPACITY:
    case MD_BUFFER_FD_RANGE: {
        const struct seccomp_data *call=&t->execution.request;
        if (t->phase!=DISPATCHING || call->nr!=SYS_close_range) break;
        int closing=!(call->args[2]&CLOSE_RANGE_CLOEXEC);
        if (closing && (abi.range_fallback!=MD_INTERCEPTION_RANGE_ALL || control->args[1]!=MD_RANGE_ENUMERATE)) break;
        if (control->command==MD_BUFFER_FD_CAPACITY) {
            if (!control->args[0] && !control->args[1]) result=md_task_fd_capacity(t->pid);
            break;
        }
        struct md_buffer_span span;
        result=md_buffer_span(&t->fs.buffer,&span);
        if (result) break;
        if (span.size<sizeof(struct md_fd_range_page)) { result=-EOVERFLOW; break; }
        unsigned first=(unsigned)call->args[0];
        if (control->args[1]!=MD_RANGE_ENUMERATE) {
            if (control->args[1]!=MD_RANGE_APPEND && control->args[1]!=MD_RANGE_LOAD) { result=-EINVAL; break; }
            result=md_fd_range_archive_page(&t->fs.range_archive,(unsigned)control->args[1],
                control->args[0],first,(unsigned)call->args[1],span.data);
            break;
        }
        /* Preflight of a split checks the currently installed files under
         * the turn. It never uses this list as the result of the split. */
        result=closing || md_fd_origins_sole_owner(t->resources.files)
                || (range_turn(t) && (call->args[2]&CLOSE_RANGE_UNSHARE))
            ? md_fd_range_reader_read(&t->fs.range,t->pid,first,(unsigned)call->args[1],
                (int64_t)control->args[0],span.data) : MD_FD_RANGE_SHARED;
        if (result==MD_FD_RANGE_NO_DIRECTORY) {
            long slots=md_task_fd_capacity(t->pid);
            ((struct md_fd_range_page *)span.data)->slots=slots>0 ? (unsigned)slots : 0;
        }
        break;
    }
    case MD_BUFFER_DESCRIPTOR_META: {
        if (t->phase!=DISPATCHING || !t->fs.buffer.pool || (long)control->args[1]!=t->execution.request.nr) break;
        buffer_descriptor_begin(t,control); return;
    }
    case MD_BUFFER_PIDFD_NAMESPACE:
        if (t->phase!=DISPATCHING || t->proc.file
                || (t->execution.request.nr!=SYS_ioctl && t->execution.request.nr!=SYS_setns)
                || control->args[0]!=t->execution.request.args[0] || control->args[1]!=t->execution.request.args[1]
                || (t->execution.request.nr==SYS_ioctl && !md_pidfd_namespace_command((unsigned)control->args[1]))) break;
        pidfd_begin(t); return;
    case MD_BUFFER_PIDFD_SIGNAL:
        if (t->phase!=DISPATCHING || t->execution.request.nr!=SYS_pidfd_send_signal || control->args[0] || control->args[1]) break;
        pidfd_begin(t); return;
    case MD_BUFFER_PIDFD_COPY:
        if (t->phase!=DISPATCHING || t->execution.request.nr!=SYS_pidfd_getfd
                || t->descriptors.foreign || control->args[0] || control->args[1]) break;
        pidfd_begin(t); return;
    case MD_BUFFER_PIDFD_EXPORT:
        if (t->phase!=DISPATCHING || t->execution.request.nr!=SYS_pidfd_getfd
                || !t->fs.buffer.pool || control->args[0] || control->args[1]) break;
        result=pidfd_export(t);
        if (result==MD_OPERATION_PENDING) return;
        break;
    case MD_BUFFER_PIDFD_READY:
    case MD_BUFFER_PIDFD_SENT:
    case MD_BUFFER_PIDFD_OBSERVED:
        if (t->phase!=DISPATCHING || !t->descriptors.pidfd_capture.count || control->args[1]) break;
        pidfd_capture_step(t,(unsigned)control->command,(long)control->args[0]); return;
    case MD_BUFFER_CONTROL_MAP: {
        if (t->phase!=DISPATCHING || !t->proc.file || t->execution.request.nr!=SYS_mmap
                || !t->fs.buffer.pool || t->control.pending || t->control.mapping_fd>=0
                || control->args[0] || control->args[1]) break;
        struct md_control_file file=md_proc_file_control(t->proc.file);
        if (!file.ops || !file.ops->mapping) { result=-ENODEV; break; }
        struct md_control_actor actor={.pid=t->pid,.identity=&t->identity,
            .resources=&t->resources,.wakeup=fd_wakeup};
        result=file.ops->mapping(file.context,&actor,(unsigned)t->execution.request.args[2],
            (unsigned)t->execution.request.args[3],&t->control.pending);
        if (t->control.pending) {
            if (result==MD_OPERATION_PENDING) {
                t->control.size=0; retry_wait(t,RETRY_CONTROL); control_park(t); return;
            }
            t->control.pending->dispose(t->control.pending); t->control.pending=NULL;
        } else if (result==MD_OPERATION_PENDING) result=-EPROTO;
        control_reply(t,result); return;
    }
    case MD_BUFFER_CONTROL_CAPTURE:
        if (t->phase!=DISPATCHING || !t->proc.file || !t->fs.buffer.pool || t->execution.request.nr!=SYS_ioctl
                || t->control.input || t->control.origin || t->control.capture.count || control->args[0] || control->args[1]) break;
        buffer_descriptor_begin(t,control); return;
    case MD_BUFFER_CONTROL_CAPTURE_READY:
    case MD_BUFFER_CONTROL_CAPTURE_SENT:
    case MD_BUFFER_CONTROL_CAPTURE_OBSERVED:
        if (t->phase!=DISPATCHING || !t->control.capture.count || control->args[1]
                || t->fs.descriptor_operation!=MD_BUFFER_CONTROL_CAPTURE
                || md_fd_order_state(&t->fs.descriptor_order)!=MD_RESOURCE_ORDER_RUNNING) break;
        control_capture_step(t,(unsigned)control->command,(long)control->args[0]); return;
    case MD_BUFFER_CONTROL_IOCTL_LAYOUT:
    case MD_BUFFER_CONTROL_IOCTL: {
        if (t->phase!=DISPATCHING || !t->proc.file || t->execution.request.nr!=SYS_ioctl
                || control->args[0] || control->args[1]) break;
        struct md_control_file file=md_proc_file_control(t->proc.file);
        if (!md_control_ioctl_available(file)) { result=-ENOTTY; break; }
        struct md_control_ioctl spec={0};
        unsigned command=(unsigned)t->execution.request.args[1];
        result=file.ops->ioctl_spec(file.context,command,&spec);
        if (result) break;
        long size=md_control_ioctl_size(&spec);
        if (size<0) { result=size; break; }
        if ((spec.direction&MD_CONTROL_RETURN_FD) && !file.ops->ioctl_open) { result=-EPROTO; break; }
        struct md_buffer_span span;
        result=md_buffer_span(&t->fs.buffer,&span);
        if (!result && (size_t)size>span.size) result=-EOVERFLOW;
        if (control->command==MD_BUFFER_CONTROL_IOCTL_LAYOUT) {
            if (!result && span.size<sizeof(spec)) result=-EOVERFLOW;
            if (!result) memcpy(span.data,&spec,sizeof(spec));
            break;
        }
        if (t->control.pending || t->control.publication) { result=-EBUSY; break; }
        struct md_control_actor actor={.pid=t->pid,.identity=&t->identity,.resources=&t->resources,.wakeup=fd_wakeup,
            .descriptor=t->control.input,.descriptor_number=t->control.input_number};
        if (!result && (spec.direction&MD_CONTROL_FD)) {
            int number; memcpy(&number,(char *)span.data+spec.descriptor,sizeof(number));
            if (!actor.descriptor || actor.descriptor->count!=1 || number!=actor.descriptor_number) result=-EBADF;
        }
        if (!result && (spec.direction&MD_CONTROL_RETURN_FD)) {
            struct md_control_file view={0};
            int fd=file.ops->ioctl_open(file.context,&actor,command,span.data,(size_t)size,&view);
            if (fd<0) { result=fd; break; }
            struct md_fs_buffer_open opened={.fd=fd,.flags=O_CLOEXEC};
            if (view.ops) {
                opened.fd=-1;
                opened.object=md_proc_file_control_object(view.ops,view.context,
                    &(struct md_control_opener){.identity=&t->identity,.network=t->resources.network},
                    O_RDWR|O_CLOEXEC,NULL,&opened.fd);
                result=!opened.object ? -errno : opened.fd<0 ? -EPROTO : 0;
                md_control_file_release(view);
                if (result) { md_fs_buffer_open_release(&opened); break; }
            }
            result=buffer_stage_rights(t,opened);
            break;
        }
        if (!result && !md_control_ioctl_constant(&spec,span.data)) result=file.ops->ioctl_async
            ? file.ops->ioctl_async(file.context,&actor,command,t->execution.request.args[2],span.data,(size_t)size,&t->control.pending)
            : file.ops->ioctl(file.context,&actor,command,t->execution.request.args[2],span.data,(size_t)size);
        SUPERVISOR_TRACE("PROBE control-ioctl pid=%d command=%x result=%ld pending=%d\n",t->pid,command,result,t->control.pending!=NULL);
        if ((result>=0 || (result==MD_OPERATION_PENDING && t->control.pending))
                && !!(spec.direction&MD_CONTROL_ACK)!=!!(t->control.pending && t->control.pending->copied))
            result=-EPROTO;
        if (t->control.pending) {
            if (result==MD_OPERATION_PENDING) {
                /* EVENT_WAIT: device-provider completion or request deadline;
                 * no file-table/OFD turn is held across a userspace reply. */
                t->control.size=(size_t)size; retry_wait(t,RETRY_CONTROL); control_park(t); return;
            }
            control_pending_complete(t,result);
        } else if (result==MD_OPERATION_PENDING) result=-EPROTO;
        break;
    }
    }
    buffer_reply(t,result); adapter_progress();
}

static int pidfd_export_allowed(struct thread *t,struct thread *actor) {
    struct foreign_duplicate *copy=t->descriptors.foreign;
    struct thread *target=copy ? find_thread(copy->target) : NULL;
    if (!copy || !target || target->resources.files!=copy->files
            || actor->resources.files!=copy->files || actor->tgid!=target->tgid) return -ESRCH;
    return inspect_allowed(t->pid,target->pid,0) ? 0 : -EPERM;
}

static void pidfd_export_complete(struct thread *t,struct md_task_helper_result result) {
    struct foreign_duplicate *copy=t->descriptors.foreign;
    int error=(int)result.value;
    if (!error && !copy) error=-EPROTO;
    int fd;
    if (!error) error=md_received_fds_take_raw(result.received,&fd,1);
    if (!error) {
        struct md_fs_buffer_open opened={.fd=fd,.flags=O_CLOEXEC,.object=copy->object};
        copy->object=NULL;
        error=buffer_stage_rights(t,opened);
    }
    md_received_fds_release(result.received);
    buffer_reply(t,error);
}

static int pidfd_export(struct thread *t) {
    struct foreign_duplicate *copy=t->descriptors.foreign;
    if (!copy || !copy->admitted || !copy->missing || t->descriptors.running
            || t->descriptors.job!=MD_FD_DUPLICATE_BEGIN
            || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING) return -EINVAL;
    /* Only a live, registered guest task can supply a description. Never
     * reconstruct an OFD from its pathname or infer access to an outsider. */
    if (!copy->files) return -ENOSYS;
    int number=(int)t->execution.request.args[1];
    if (number<0) return -EBADF;
    if (copy->files==t->resources.files) return MD_PIDFD_LOCAL_DUP;
    struct thread *actor=find_thread(copy->target);
    if (!actor || copy->source.table!=actor->resources.files) return -ESRCH;
    /* A ptrace borrow can interrupt a target blocked in a native receive,
     * changing MSG_WAITALL into a short read. A same-table thread is an
     * equivalent OFD carrier and leaves the pidfd target's call untouched. */
    for (struct thread *peer=threads;peer;peer=peer->next)
        if (peer!=actor && peer->pid && peer->tgid==actor->tgid
                && peer->resources.files==copy->files && task_action_borrowable(peer,t)) {
            actor=peer; break;
        }
    copy->object=md_fd_origins_object(copy->files,number,NULL);
    return task_export_from(t,actor,&copy->source,&number,1,pidfd_export_allowed,pidfd_export_complete);
}

static void pidfd_result(struct thread *t,struct md_pid_identity *identity,pid_t native,long error) {
    struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span));
    struct md_pidfd_frame *frame=span.data;
    int namespace=t->execution.request.nr==SYS_ioctl;
    int joining=t->execution.request.nr==SYS_setns;
    int copying=t->execution.request.nr==SYS_pidfd_getfd;
    struct thread *target=native>0 ? find_thread(native) : NULL;
    if (!error && joining && !native) error=-EINVAL;
    /* A pidfd's flag contract precedes target liveness and ptrace admission. */
    if (!error && joining) error=md_resources_setns_process_flags((unsigned)t->execution.request.args[1]);
    if (!error && copying && (unsigned)t->execution.request.args[2]) error=-EINVAL;
    if (!error && !joining && !namespace && !native) error=-EBADF;
    if (!error && (native<0 || (identity && (!target
            || (target->resources.pid_group!=identity && target->resources.pid!=identity))))) error=-ESRCH;
    if (!error && target && !target->born) error=-ESRCH;
    if (!error && !target && !copying) error=namespace ? MD_CALL_NATIVE : -ESRCH;
    else if (!error && copying) {
        if (target && !inspect_allowed(t->pid,target->pid,0)) error=-EPERM;
        struct md_fd_observation view;
        if (!error) error=md_fd_origins_observe(t->resources.files,(int)t->execution.request.args[0],&view);
        struct foreign_duplicate *copy=error ? NULL : calloc(1,sizeof(*copy));
        if (!error && !copy) error=-ENOMEM;
        if (!error) {
            copy->target=native; copy->generation=view.generation;
            copy->files=target ? md_fd_origins_pin(target->resources.files) : NULL;
            t->descriptors.foreign=copy;
        }
    } else if (!error && joining) {
        if (!inspect_allowed(t->pid,target->pid,0)) error=-EPERM;
        else error=md_resources_setns_process_prepare(&t->resources,&t->identity,&target->resources,
            target->identity.user_namespace,(unsigned)t->execution.request.args[1],&t->resource_change);
    } else if (!error && namespace) {
        unsigned command=(unsigned)t->execution.request.args[1];
        if (t->execution.request.args[2]) error=-EINVAL;
        else if (target!=t && !proc_allowed(t->pid,target->pid)) error=-EACCES;
        else if (command==0xff07 || command==0xff08) error=-EOPNOTSUPP;
        else {
            static const enum md_namespace_kind kinds[]={MD_NAMESPACE_CGROUP,MD_NAMESPACE_IPC,
                MD_NAMESPACE_MOUNT,MD_NAMESPACE_NETWORK,MD_NAMESPACE_PID,MD_NAMESPACE_PID_CHILDREN,
                MD_NAMESPACE_USER,MD_NAMESPACE_USER,MD_NAMESPACE_USER,MD_NAMESPACE_UTS};
            struct md_namespace_reference ref;
            error=md_namespace_borrow(kinds[command-0xff01],&target->resources,target->identity.user_namespace,&ref);
            if (error==-EXDEV) error=MD_CALL_NATIVE;
            if (!error) {
                t->proc.file=md_proc_file_open_namespace(&ref,&t->identity,O_RDONLY|O_CLOEXEC);
                if (!t->proc.file) error=-errno;
            }
        }
    } else if (!error) {
        int signal=(int)t->execution.request.args[1],code=frame->info.si_code;
        if (signal<0 || signal>=NSIG || t->execution.request.args[3]) error=-EINVAL;
        else if (!signal_allowed(t,target,signal)) error=-EPERM;
        else if (t->execution.request.args[2] && (code>=0 || code==SI_TKILL) && target->tgid!=t->tgid) error=-EPERM;
        else error=init_signal_suppressed(t,target,signal);
        if (!error && signal==SIGSYS && target->signals.host) {
            siginfo_t info=frame->info;
            if (!t->execution.request.args[2]) {
                info=(siginfo_t){.si_signo=SIGSYS,.si_code=SI_USER};
                info.si_pid=t->tgid; info.si_uid=getuid();
            }
            error=signal_logical_enqueue(target,MD_SIGNAL_SHARED,&info);
            if (!error) error=1;
        }
    }
    if (joining) { setns_prepared(t,(int)error); return; }
    frame->result=error;
    buffer_reply(t,MD_PIDFD_DONE);
}

static void pidfd_capture_finish(struct thread *t,struct md_received_fds *captured,int error) {
    pid_t native=0;
    if (!error) error=!captured || captured->count!=1 ? -EPROTO : md_pid_descriptor_read(captured->fds[0],&native);
    pidfd_result(t,NULL,native,error);
    md_received_fds_release(captured);
}
static void pidfd_capture_private(struct thread *t,struct md_task_helper_result result) {
    pidfd_capture_finish(t,result.received,(int)result.value);
}
static void pidfd_capture_step(struct thread *t,unsigned command,long value) {
    struct md_buffer_span span;
    int error=md_buffer_span(&t->fs.buffer,&span);
    struct md_pidfd_frame *frame=error ? NULL : span.data;
    if (!error && command==MD_BUFFER_PIDFD_SENT) {
        error=task_capture_input_sent(t,&t->descriptors.pidfd_capture,value,&t->descriptors.order,
            (int)t->execution.request.args[0],pidfd_capture_private);
        if (error==MD_OPERATION_PENDING) return;
    }
    if (!error && command==MD_BUFFER_PIDFD_OBSERVED)
        error=md_fd_capture_observed(&t->descriptors.pidfd_capture,t->resources.files,&frame->capture);
    if (!error) error=md_fd_capture_progress(&t->descriptors.pidfd_capture,t->resources.files,t->tgid,
        1,MD_FD_CAPTURE_EXACT,&frame->capture);
    if (error>0) { buffer_reply(t,error); return; }
    struct md_received_fds *captured=error ? NULL : md_fd_capture_take(&t->descriptors.pidfd_capture);
    md_fd_capture_cancel(&t->descriptors.pidfd_capture);
    pidfd_capture_finish(t,captured,error);
}

static void pidfd_begin(struct thread *t) {
    if (!t->fs.buffer.pool || t->descriptors.pidfd_capture.count || t->descriptors.job!=MD_FD_USE
            || md_fd_order_state(&t->descriptors.order)!=MD_RESOURCE_ORDER_RUNNING) { buffer_reply(t,-EINVAL); return; }
    if (t->execution.request.nr==SYS_setns) {
        if (md_fs_order_state(&t->descriptors.fs_order)!=MD_RESOURCE_ORDER_RUNNING) { buffer_reply(t,-EINVAL); return; }
        struct md_proc_file *file=proc_file_capture(t,(int)t->execution.request.args[0]);
        const struct md_namespace_reference *ref=md_proc_file_namespace_reference(file);
        unsigned types=(unsigned)t->execution.request.args[1];
        int error=0;
        if (file && (md_proc_file_flags(file)&O_PATH)) error=-EBADF;
        if (!error && (ref ? ref->kind==MD_NAMESPACE_USER : !!(types&CLONE_NEWUSER)))
            for (struct thread *other=threads;other;other=other->next)
                if (other!=t && other->pid && other->tgid==t->tgid) { error=-EINVAL; break; }
        if (!error && ref) error=md_resources_setns_prepare(&t->resources,&t->identity,ref,types,&t->resource_change);
        int handled=error || ref;
        md_proc_file_release(file);
        if (handled) { setns_prepared(t,error); return; }
    }
    struct md_fd_object *object=md_fd_origins_object(t->resources.files,(int)t->execution.request.args[0],NULL);
    struct md_pid_identity *identity=md_pid_descriptor_identity(object);
    if (identity) {
        pidfd_result(t,identity,md_pid_identity_native(identity),0); md_fd_object_release(object); return;
    }
    md_fd_object_release(object);
    int number=(int)t->execution.request.args[0];
    struct md_received_fds *captured=NULL;
    int ready=fd_capture_ordered(t,&t->descriptors.order,&number,1,&captured);
    if (ready) {
        pidfd_capture_finish(t,captured,ready<0 ? ready : 0);
        return;
    }
    pidfd_capture_step(t,MD_BUFFER_PIDFD_READY,0);
}

int descriptor_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r, unsigned long cookie) {
    if (cookie != MD_INTERCEPT_DISPATCH || call->nr != SYS_lseek) return 0;
    CHECK(t->ready && t->phase == IDLE);
    int fd = duplicate_fd(t->pid, (int)call->args[0]);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return 0; }
    /* A retained open-file description needs no namespace lookup or guest
     * memory access. Never cache FD numbers or resume against a replaceable FD.
     * Original seccomp admission and domain checks precede this operation. */
    off_t result = lseek(fd, (off_t)call->args[1], (int)call->args[2]);
    long value = result < 0 ? -errno : result;
    close(fd);
    if (statistics) statistics->native_seeks++;
    return_value(t, r, value); return 1;
}

int fd_capture_valid(const struct thread *t,const struct seccomp_data *call) {
    const __u64 *args=call->args;
    if (call->instruction_pointer!=abi.capture_gate || call->nr!=SYS_openat || (int)args[0]!=AT_FDCWD || args[3])
        return 0;
    if ((int)args[4]!=MD_FS_BUFFER_SOURCE)
        return (args[2]==(O_PATH|O_CLOEXEC) || args[2]==(O_PATH|O_DIRECTORY|O_CLOEXEC))
            && ((int)args[4]>=0 || (int)args[4]==AT_FDCWD);
    /* Caller-owned terminal opens can retry append admission with the same
     * pinned offer. Other captures publish only an O_PATH description. */
    int caller_flags=args[2]==(unsigned long)t->fs.open.flags
        || ((t->fs.open.flags&O_APPEND)
            && args[2]==(unsigned long)(t->fs.open.flags&~O_APPEND));
    return t->fs.open.fd>=0
        && (t->fs.open.completion.kind==MD_OPEN_CALLER ? caller_flags
            : args[2]==(unsigned long)(O_PATH|(t->fs.open.flags&(O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW))))
        && args[1]==md_memory_buffer_address(t->memory,&t->fs.buffer)+offsetof(struct md_fs_buffer_frame,source);
}

static int fd_native_return(struct thread *t,long nr) {
    if (!t->descriptors.job && close_begin(t,NULL,nr==SYS_close)) return 1;
    if (md_clone_call(nr) || nr==SYS_execve || nr==SYS_execveat) return 0;
    /* Bootstrap descriptor operations are not completion of the guest
     * exec; only an entered image exposes stops. */
    if (t->phase==IDLE && t->entered && t->image.process_image) {
        if (debug_syscall_exit(t,NULL)) return 1;
        t->debug.step_call=md_debugger_step(debugger,t->pid);
    }
    resume(t->pid,0); return 1;
}

void fd_copy_begin(struct thread *t,enum md_task_call_boundary boundary) {
    struct fd_copied_flags *copy=t->descriptors.copied;
    struct user_pt_regs regs;
    if (!registers(t->pid,&regs)) return;
    struct md_task_call_arguments args=copied_effect(copy);
    int error=md_task_checkpoint_suspend(&checkpoints,t->pid);
    if (!error) error=md_task_call_begin(&copy->call,native_trace,t->pid,boundary,&regs,
        abi.task_call,abi.task_return,&args);
    if (error) { CHECK(error==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
}

int fd_copy_event(struct thread *t,int status) {
    struct fd_copied_flags *copy=t->descriptors.copied;
    struct md_task_call *call=&copy->call;
    unsigned event=(unsigned)status>>16;
    if (!call->stage || !WIFSTOPPED(status) || event==PTRACE_EVENT_EXEC || event==PTRACE_EVENT_EXIT) return 0;
    if (task_call_signal(t,call,status)) return 1;
    int ready=copy->count>1 ? md_task_call_collect(call,status) : md_task_call_event(call,status);
    if (ready>0) {
        if (!copied_result(t,call->result)) return 1;
        if (copy->count) {
            struct md_task_call_arguments args=copied_effect(copy);
            ready=md_task_call_again(call,&args);
        } else {
            int startup=call->boundary==MD_TASK_CALL_USER,sig=copy->signal;
            copy_discard(t); t->kernel_stopped=1;
            if (startup) resume(t->pid,sig);
            else CHECK(fd_native_return(t,t->descriptors.call.nr));
            return 1;
        }
    }
    if (ready<0) { CHECK(ready==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
    return 1;
}

int descriptors_native_exit(struct thread *t) {
    if (t->descriptors.running && !t->entry.effect) {
        long result;
        if (!stopped_result(t,&result)) return 1;
        /* A successful birth normally consumes this reservation before the
         * syscall exit. Group death can replace that stop while x0 still
         * holds the child PID. Only the terminal owner may publish it then. */
        if (result>0 && t->process_op.reservation && tracee_stop_displaced(t)) return 1;
        long nr=t->descriptors.task ? t->descriptors.call.nr : t->descriptors.mutation.nr;
        fd_finish(t,result);
        if (t->descriptors.copied) { fd_copy_begin(t,MD_TASK_CALL_EXIT); return 1; }
        return fd_native_return(t,nr);
    }
    return 0;
}

int descriptors_close_exit(struct thread *t,pid_t pid) {
    if (t->phase==CLOSE_WAIT_ENTRY) {
        if (t->close.done) {
            wait_cancel_entry(t,CLOSE_WAITING);
            return 1;
        }
        uint64_t wait_mask=t->close.phase==DISPATCHING ? t->execution.mask : t->close.mask;
        if (!signal_mask(t,wait_mask,"close-wait-mask")) return 1;
        t->phase=CLOSE_WAITING; resume(pid,0); return 1;
    }
    if (t->phase==CLOSE_WAITING) { close_wait_complete(t); return 1; }
    return 0;
}
