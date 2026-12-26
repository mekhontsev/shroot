#define _GNU_SOURCE
#include "raw.h"
#include "notification_id.h"
#include "adapter_buffer.h"
#include "adapter_frame.h"
#include "cooperative_native.h"
#include "event_signal.h"
#include "fd_capture.h"
#include "fd_channel.h"
#include "fd_install.h"
#include "fd_object.h"
#include "fd_origins.h"
#include "fd_return.h"
#include "file_metadata.h"
#include "file_open.h"
#include "fs.h"
#include "fs_anchor.h"
#include "fs_buffer.h"
#include "fs_buffer_service.h"
#include "fs_continuation.h"
#include "fs_operation.h"
#include "fs_path_call.h"
#include "fs_syscall.h"
#include "fs_worker.h"
#include "guest_debugger.h"
#include "guest_domain.h"
#include "guest_execution.h"
#include "guest_identity.h"
#include "interception.h"
#include "interception_buffers.h"
#include "interception_memory.h"
#include "landlock_policy.h"
#include "linux_abi.h"
#include "mount_namespace.h"
#include "namespace_broker.h"
#include "notification_result.h"
#include "pending.h"
#include "proc_file.h"
#include "proc_paths.h"
#include "process_image_view.h"
#include "process_limits.h"
#include "task_status.h"
#include "queue_signal.h"
#include "received_fds.h"
#include "resource_order.h"
#include "seccomp_capture.h"
#include "signal_delivery.h"
#include "supervisor_actors.h"
#include "supervisor_debug.h"
#include "supervisor_descriptors.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_internal.h"
#include "supervisor_identity.h"
#include "supervisor_io.h"
#include "supervisor_memory.h"
#include "supervisor_notifications.h"
#include "supervisor_proc.h"
#include "supervisor_readiness.h"
#include "supervisor_seccomp.h"
#include "supervisor_task.h"
#include "supervisor_transfer.h"
#include "syscall_result.h"
#include "sysv_ipc.h"
#include "task_descriptor.h"
#include "task_helper.h"
#include "task_registry.h"
#include <linux/audit.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/timerfd.h>

struct buffer_completion { long value, released; };
struct buffer_publication {
    pid_t caller;
    int activate;
    struct md_fd_order files;
    struct md_fd_origin_update update;
    struct md_task_publication vector;
    struct md_fd_delivery delivery;
    struct md_interception_buffer output;
    struct receive_owner *detached_receive;
};
static void load_path(struct thread *t);
static void export_reply(struct thread *t, long endpoint, uint64_t token);
static void export_stat_complete(struct thread *t,const struct md_fs_result *result,int error);
static void export_stat_begin(struct thread *t);
static void export_finish(struct thread *t);
static int capture_foreign_start(struct thread *t,struct capture_owner *owner);
static void capture_start(struct thread *t, struct md_fs_buffer_request *request);
static void buffer_result_begin(struct thread *t,int direct);
static void buffer_result_replay(struct thread *t);
static void buffer_complete_stopped(struct thread *t);
static struct buffer_completion buffer_finish(struct thread *t,long copied);
static void direct_status_complete(struct thread *t,const struct md_fs_result *result,int error);
static void direct_complete(struct thread *t,int error);

int buffer_release(struct thread *t) {
    int error=md_buffer_release(&t->fs.buffer);
    /* Prepared input belongs to this lease, not to the next adapter call. */
    if (!error) {
        if (t->fs.range.actor) md_fd_range_reader_close(&t->fs.range);
        if (t->fs.range_archive) md_fd_range_archive_release(&t->fs.range_archive);
        t->execution.prepared=0;
    }
    return error;
}

static void buffer_publication_release(struct thread *t) {
    if (t->fs.result_active) {
        CHECK(md_broker_result_finish(broker,t->pid,NULL,NULL)>=0);
        t->fs.result_active=0;
    }
    if (t->fs.activation.files.table) CHECK(!md_fd_order_complete(&t->fs.activation.files));
}

void adapter_discard(struct thread *t) {
    md_debugger_wait_discard(debugger,t->pid);
    debugger_wait_release(t);
    transfer_discard(t);
    entry_wait_end(t);
    ipc_unwatch(t);
    t->process_op.clone_prepared=0;
    md_fs_anchor_release(t->process_op.clone_cgroup); t->process_op.clone_cgroup=NULL;
    md_memory_exposure_end(&t->memory_op.exposure,1);
    for (unsigned i=0;i<2;i++) {
        md_pending_cancel(&t->retries[i].node);
        t->retries[i].mask=0;
    }
    t->descriptors.selector_exit=0;
    close_detach(t);
    task_action_discard(t);
    readiness_release(t);
    if (t->control.pending) control_pending_complete(t,-ECANCELED);
    control_publication_finish(t,-ECANCELED);
    t->control.done=0;
    t->execution.wait_resume=IDLE;
    if (t->proc.lookup.table) CHECK(!md_fd_order_cancel(&t->proc.lookup));
    control_input_discard(t);
    if (t->fs.descriptor_order.table) CHECK(!md_fd_order_cancel(&t->fs.descriptor_order));
    t->fs.descriptor_operation=0;
    memory_capture_discard(t);
    CHECK(!md_proc_file_io_cancel(&t->proc.io));
    md_proc_file_release(t->proc.file); t->proc.file=NULL; t->proc.waiting=t->proc.direct=0;
    md_fd_object_release(t->control.map_object); t->control.map_object=NULL;
    outgoing_discard(t);
    memory_buffers_discard(t);
    md_fd_capture_cancel(&t->descriptors.pidfd_capture);
    memory_operation_discard(t);
    if (t->fs.publication) {
        struct buffer_publication *p=t->fs.publication;
        p->caller=0;
        if (p->vector.count) {
            CHECK(!md_fd_order_move(&t->fs.returned.files,&p->files));
            p->detached_receive=t->io.receive;
            t->io.receive=NULL;
        }
        t->fs.publication=NULL;
        CHECK(!md_task_helper_detach(helpers,t->pid));
    }
    CHECK(!md_fd_return_cancel(&t->fs.returned));
    receive_discard(t);
    t->fs.return_waiting=0;
    buffer_publication_release(t);
    proc_image_finish(t,-ECANCELED);
    if (t->control.mapping_fd>=0) { close(t->control.mapping_fd); t->control.mapping_fd=-1; }
    md_fs_buffer_cancel(&t->fs.call);
    if (t->capture) {
        t->capture->caller=0; t->capture=NULL;
        CHECK(!md_task_helper_detach(helpers,t->pid));
    }
    md_fs_buffer_open_release(&t->fs.open);
    md_ipc_transport_close(&t->io.transport);
    CHECK(!buffer_release(t));
    t->fs.waiting=0;
    t->fs.rights_delivered=0;
    t->fs.direct=DIRECT_NONE;
}

int duplicate_fd(pid_t pid, int descriptor) {
    /* No table turn is supplied here: only the exact task is authoritative. */
    struct thread *t=find_thread(pid);
    return t ? md_task_descriptor_copy(pid,descriptor,&t->descriptor_process) : -ESRCH;
}

void export_begin(struct thread *t, const struct seccomp_notif *q) {
    CHECK(t->phase == IDLE || t->phase == DISPATCHING);
    t->notification=*q;
    t->metadata = (struct metadata_operation){.previous = t->phase,
        .channel = -1, .descriptor = -1, .installed_fd = -1,
        .output_size = q->data.nr == SYS_openat ? 0 : sizeof(struct stat),
        .output = q->data.args[q->data.nr == SYS_newfstatat ? 2 : 1]};
    t->phase = EXPORT_CANCEL;
    tracee_request(t, PTRACE_INTERRUPT, NULL, NULL, "interrupt-notification");
}

void export_start(struct thread *t,const struct user_pt_regs *observed) {
    struct metadata_operation *op = &t->metadata;
    op->mask_shielded=t->signals.shielded;
    CHECK(md_notification_validate(listener,t->notification.id)==-ENOENT);
    if (t->metadata_restart && op->previous==IDLE) op->saved=t->metadata_restart->saved;
    else if (observed) op->saved=*observed;
    else if (!registers(t->pid, &op->saved)) return;
    op->saved.pc = t->notification.data.instruction_pointer;
    op->saved.regs[8] = t->notification.data.nr;
    for (unsigned i = 0; i < 6; i++) op->saved.regs[i] = t->notification.data.args[i];
    if (!save_signal_mask(t,&op->mask,"get-mask")
            || !shield(t)) return;
    struct user_pt_regs regs = op->saved;
    regs.pc = EXPORT; regs.regs[30] = abi.exported_entry;
    regs.regs[0] = t->notification.data.args[0];
    if (!set_registers(t->pid, &regs)) return;
    t->phase = EXPORTING; resume(t->pid, 0);
}

void replay(struct thread *t) {
    struct metadata_operation *op = &t->metadata;
    /* Reenter kernel admission without recursively invoking a published payload.
     * The alias retains the original policy identity and continuation. */
    struct user_pt_regs regs = op->saved;
    regs.pc=md_svc_registry_replay(md_memory_svc(t->memory),regs.pc);
    if (!set_registers(t->pid, &regs)) return;
    t->phase = EXPORT_ENTRY; resume(t->pid, 0);
}

static void export_path_complete(struct thread *t,int error) {
    t->metadata.error=error;
    replay(t);
}

static void load_path(struct thread *t) {
    struct metadata_operation *op=&t->metadata;
    if (op->error) { replay(t); return; }
    transfer_begin(t,&op->saved,t->notification.data.args[1],t->path_buffer,sizeof(t->path_buffer),
        MD_TRANSFER_STRING,export_path_complete);
}

static void export_reply(struct thread *t, long endpoint, uint64_t token) {
    struct user_pt_regs regs=t->metadata.control;
    regs.regs[0]=endpoint; regs.regs[1]=token;
    t->metadata.waiting=0;
    if (set_registers(t->pid,&regs)) resume(t->pid,0);
}

void export_progress(struct thread *t) {
    retry_clear(t,RETRY_EXPORT);
    struct metadata_operation *op=&t->metadata;
    if (!op->waiting) return;
    if (md_fd_order_state(&op->files)==MD_RESOURCE_ORDER_READY)
        CHECK(!md_fd_order_start(&op->files));
    if (md_fd_order_state(&op->files)!=MD_RESOURCE_ORDER_RUNNING) { retry_wait(t,RETRY_EXPORT); return; }
    int error=0;
    if (!op->transport) {
        op->channel_confirmed=0;
        error=md_fd_origins_channel(op->files.table,&op->channel,&op->transport);
        if (error==-ESTALE) {
            error=md_fd_origins_channel_candidate(op->files.table,&op->channel,&op->transport);
            if (!error) op->checking=1;
        }
        if (!error && !op->transport) error=md_fd_channel_new(&op->transport);
    }
    if (error) { export_reply(t,error,0); return; }
    if (op->checking) { export_reply(t,op->channel,0); return; }
    if (!op->capture.channel)
        error=md_fd_channel_capture_begin(op->transport,t->tgid,1,&op->capture);
    export_reply(t,error ? error : op->channel<0 ? MD_EXPORT_ADMIT : op->channel,
        error || op->channel<0 ? 0 : op->capture.request);
}

int export_admitting(const struct thread *t) {
    const struct metadata_operation *op=&t->metadata;
    return (t->phase==EXPORTING || t->phase==PROC_OPENING)
        && op->transport && op->capture.channel && !op->checking
        && md_fd_order_state(&op->files)==MD_RESOURCE_ORDER_RUNNING;
}

void export_control(struct thread *t, const struct user_pt_regs *regs) {
    struct metadata_operation *op=&t->metadata;
    op->control=*regs;
    int error=-EINVAL;
    if ((t->phase==EXPORTING || t->phase==PROC_OPENING) && !op->waiting) {
        if (regs->regs[0]==MD_EXPORT_BEGIN
                && !regs->regs[1] && !regs->regs[2] && !regs->regs[3] && !regs->regs[4]
                && !op->checking) {
            error=0;
            if (!op->files.table) error=md_fd_order_begin(t->resources.files,&op->files,fd_wakeup);
        } else if (regs->regs[0]==MD_EXPORT_READY && !regs->regs[1] && !regs->regs[2] && !regs->regs[3]
                && export_admitting(t)) {
            int raw=(int)regs->regs[4];
            if (raw<=0 && raw>=-4095)
                error=raw && !op->channel_confirmed ? raw : op->channel>=0 ? 0 : -EPROTO;
        } else if (regs->regs[0]==MD_EXPORT_OBSERVED && op->checking
                && md_fd_order_state(&op->files)==MD_RESOURCE_ORDER_RUNNING) {
            struct md_fd_channel_observation observation={.cookie=regs->regs[1],
                .flags=regs->regs[2],.length=regs->regs[3],.error=regs->regs[4]};
            error=md_fd_channel_resolve(op->transport,op->files.table,op->channel,&observation);
            if (!error) {
                md_fd_channel_release(op->transport); op->transport=NULL;
                op->channel=-1; op->checking=0;
            }
        }
    }
    if (error<0) { export_reply(t,error,0); return; }
    op->waiting=1;
    /* EVENT_WAIT: exact file-table turn. No mapped slot is held or needed;
     * terminal task cleanup cancels the lease and drains only its rights. */
    export_progress(t);
}

static void export_stat_complete(struct thread *t,const struct md_fs_result *result,int error) {
    struct metadata_operation *op=&t->metadata;
    if (!error && result) error=result->error;
    if (error==-EXDEV) error=0;
    else if (!error && result) md_fs_info_stat(&result->info,&op->value);
    op->error=op->step==METADATA_PROC_STAT && error==-EBADF ? -ENOENT : error;
    op->stat_call=NULL;
    replay(t);
}

static void export_stat_begin(struct thread *t) {
    struct metadata_operation *op=&t->metadata;
    int error=fstat(op->descriptor,&op->value) ? -errno : 0;
    /* Loader admission uses native metadata. Guest metadata uses the same
     * worker receipts as other captured requests: never synchronously wait for
     * the worker while the supervisor may own its quiescence barrier. */
    if (!error && t->endpoint[0] && (t->phase==PROC_OPENING
            || t->notification.data.instruction_pointer!=RAW_GATE)) {
        error=md_fs_buffer_stat_begin(buffer_service,t->pid,t->resources.fs,op->descriptor,&op->stat_call);
        if (!error) { op->descriptor=-1; return; }
    }
    close(op->descriptor); op->descriptor=-1;
    export_stat_complete(t,NULL,error);
}

static void export_captured(struct thread *t,int error,int fd) {
    struct metadata_operation *op=&t->metadata;
    if (!error) {
        if (t->phase==PROC_OPENING && op->descriptor>=0) close(op->descriptor);
        op->descriptor=fd;
    }
    op->error=op->step==METADATA_PROC_STAT && error==-EBADF ? -ENOENT : error;
    if (op->error) replay(t);
    else if (t->notification.data.nr==SYS_fstat || t->phase==PROC_OPENING) export_stat_begin(t);
    else load_path(t);
}

static void export_private_complete(struct thread *t,struct md_task_helper_result result) {
    int fd=-1,error=(int)result.value;
    if (!error) error=md_received_fds_take_raw(result.received,&fd,1);
    md_received_fds_release(result.received);
    export_captured(t,error,fd);
}

static void export_finish(struct thread *t) {
    struct metadata_operation *op = &t->metadata;
    struct user_pt_regs regs;
    if (!registers(t->pid, &regs)) return;
    long sent = (long)regs.regs[0];
    if (op->step==METADATA_PROC_OPEN || op->step==METADATA_RECEIVE) {
        /* A mapped receipt already published the new slot. A task-local
         * proc open publishes here, under the original table turn. */
        op->returned=op->saved; op->returned.regs[0]=sent;
        if (sent<0) op->error=(int)sent;
        else if (op->step==METADATA_PROC_OPEN)
            CHECK(!md_fd_origins_retire_slot(op->files.table,(int)sent,NULL));
        store_next(t); return;
    }
    if (sent==-ETOOMANYREFS && export_admitting(t)) {
        /* The sender's in-flight rights quota is not a metadata limit.
         * Keep the original file-table turn until the exact slot is captured. */
        int number=t->phase==PROC_OPENING ? op->proc_directory : (int)t->notification.data.args[0];
        md_fd_channel_capture_cancel(&op->capture);
        int error=task_export_retry_held(t,&op->files,number,export_private_complete);
        if (error!=MD_OPERATION_PENDING) export_captured(t,error,-1);
        return;
    }
    struct md_fd_channel_input input={0};
    int error=md_fd_channel_capture_finish(&op->capture,&input);
    if (sent!=sizeof(uint64_t)) error=sent<0 ? (int)sent : -EIO;
    int fd=-1;
    if (!error) { fd=input.fd[0]; input.count=0; }
    md_fd_channel_input_close(&input);
    export_captured(t,error,fd);
}

static void export_store_complete(struct thread *t,int error) {
    t->metadata.error=error;
    t->metadata.copied=t->metadata.output_size;
    store_next(t);
}

void store_next(struct thread *t) {
    struct metadata_operation *op = &t->metadata;
    if (op->error || op->copied == op->output_size) {
        struct user_pt_regs regs = op->returned;
        if (op->error) regs.regs[0] = (uint64_t)(long)op->error;
        if (t->metadata_restart && op->previous==IDLE) {
            release_operation(t); ++protected_stats;
            metadata_restart_return(t,(long)regs.regs[0]); return;
        }
        if (!set_registers(t->pid, &regs)
                || !signal_mask(t,op->mask,"restore-mask")) return;
        t->signals.shielded=op->mask_shielded;
        release_operation(t);
        t->phase = op->previous; protected_stats++; resume(t->pid, 0); return;
    }
    transfer_begin(t,&op->returned,op->output,&op->value,op->output_size,
        MD_TRANSFER_WRITE,export_store_complete);
}

static void retained_begin(struct thread *t,const struct seccomp_notif *q,enum metadata_step step,int fd) {
    struct metadata_operation *op=&t->metadata;
    if (step==METADATA_RECEIVE) {
        /* The lookup has already selected the exact description. Release
         * the input turn before waiting for a buffer and the output turn. */
        release_operation(t);
        op->descriptor=fd;
    } else op->proc_directory=fd;
    op->step=step; t->notification=*q;
    t->phase=PROC_CANCEL;
    tracee_request(t,PTRACE_INTERRUPT,NULL,NULL,"interrupt-retained-result");
}

void retained_start(struct thread *t) {
    struct metadata_operation *op=&t->metadata;
    CHECK(md_notification_validate(listener,t->notification.id)==-ENOENT);
    struct user_pt_regs regs=op->saved;
    regs.regs[30]=abi.exported_entry;
    if (op->step==METADATA_RECEIVE) {
        regs.pc=abi.receive_open;
        regs.regs[0]=t->notification.data.args[2];
    } else {
        regs.pc=op->step==METADATA_PROC_OPEN ? abi.proc_open : EXPORT;
        regs.regs[0]=op->proc_directory;
        if (op->step==METADATA_PROC_OPEN) regs.regs[1]=t->notification.data.args[2];
    }
    if (!set_registers(t->pid,&regs)) return;
    t->phase=PROC_OPENING; resume(t->pid,0);
}

static int install_borrowed(struct md_fd_order *files,uint64_t id,int source,unsigned flags) {
    struct md_fd_install install={0};
    CHECK(!md_fd_install_borrow(&install,files,listener,id,source,NULL,flags));
    if (split_fd_delivery) CHECK(!md_fd_install_target(&install,0,0));
    int result=md_fd_install_progress(&install);
    CHECK(!install.retire_error && result!=MD_FD_INSTALL_WAIT);
    return result;
}

void retained_result(struct thread *t, const struct seccomp_notif *q) {
    struct metadata_operation *op = &t->metadata;
    int fd = -1;
    if (!op->error && op->step==METADATA_CAPTURE) {
        int flags = q->data.nr == SYS_openat ? (int)q->data.args[2] : O_PATH;
        if (q->data.nr == SYS_newfstatat) {
            if ((unsigned)q->data.args[3] & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)) op->error = -ENOTSUP;
            if (q->data.args[3] & AT_SYMLINK_NOFOLLOW) flags |= O_NOFOLLOW;
        }
        if (!op->error && q->data.nr==SYS_newfstatat && !(unsigned)q->data.args[3]) {
            /* A verified retained caller-FD directory selects task-affine
             * metadata directly. No openat2 magic-link failure is required. */
            int target=md_domain_proc_fd_number(op->descriptor,t->tgid,t->path_buffer);
            if (target>=0) { retained_begin(t,q,METADATA_PROC_STAT,target); return; }
        }
        if (!op->error && q->data.nr == SYS_openat
                && md_domain_proc_fd_query(op->descriptor, t->path_buffer, flags)) {
            /* Self access belongs to the caller, including O_PATH results
             * which cannot be delivered through notification ADDFD. */
            retained_begin(t,q,METADATA_PROC_OPEN,(int)q->data.args[0]); return;
        }
        if (!op->error) {
            fd = md_domain_open_retained(op->descriptor, t->tgid, t->path_buffer, flags);
        }
        if (fd < 0 && !op->error) op->error = fd;
        if (!op->error && q->data.nr == SYS_newfstatat && fstat(fd, &op->value)) op->error = -errno;
    }
    retained_calls++;
    if (op->error) retained_errors++;
    SUPERVISOR_TRACE("PROBE retained pid=%d nr=%d fd=%llu path=%s result=%d flags=%#llx\n",
        t->pid, q->data.nr, q->data.args[0], op->error ? "<error>" : t->path_buffer, op->error,
        q->data.args[q->data.nr == SYS_openat ? 2 : 3]);
    if (!op->error && q->data.nr == SYS_openat) {
        if (fd_inbox_required()) { retained_begin(t,q,METADATA_RECEIVE,fd); return; }
        int result=install_borrowed(&op->files,q->id,fd,q->data.args[2]&O_CLOEXEC);
        close(fd); fd=-1;
        if (result>=0 || result==MD_FD_INSTALL_CANCELLED) {
            if (result>=0 && split_fd_delivery) {
                /* The table mutation is final even if its scalar reply expires. */
                op->installed_fd=result;
                CHECK(md_notification_retire(listener,q->id,result)>=0);
            }
            t->phase=EXPORT_RETURN; return;
        }
        op->error=result;
    }
    if (fd >= 0) close(fd);
    struct seccomp_notif_resp reply = {.id = q->id, .error = op->error};
    CHECK(!ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &reply) || errno == ENOENT);
    t->phase = EXPORT_RETURN;
}

static int bootstrap_inbox_required;
int fd_inbox_required(void) { return bootstrap_inbox_required; }
int bootstrap_arguments(const struct seccomp_notif *q) {
    if (q->data.args[5]) return 0;
    if (q->data.args[3]) return bootstrap_inbox_required && q->data.args[4]<=INT_MAX;
    return !q->data.args[4];
}
int bootstrap_publish(struct thread *t,const struct seccomp_notif *q,unsigned step,struct seccomp_notif_addfd add) {
    struct md_private_fd_delivery *pending=&t->image.bootstrap_fd;
    if (!bootstrap_inbox_required) {
        int fd=md_private_fd_publish(pending,&split_fd_delivery,step,listener,add);
        /* Only the first buffer has unconditional, valid arguments: no
         * SETFD, no target and a live memfd. Both SEND and plain ADDFD
         * rejected the shape. Never interpret a denial as missing support. */
        if (step!=BOOTSTRAP_DATA || split_fd_delivery || pending->step
                || !md_private_fd_absent(fd)) return fd;
        bootstrap_inbox_required=1;
        split_fd_delivery=1;
        if (filesystem) md_fs_worker_require_receiver(filesystem);
    }
    if (!q->data.args[3]) {
        struct seccomp_notif_resp retry={.id=q->id,.val=MD_FD_INBOX_REQUIRED};
        if (ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&retry)) return -errno;
        return -ENOENT;
    }
    return md_private_fd_offer(pending,step,listener,add,t->tgid,q->data.args[3],q->data.args[4]);
}

void buffer_setup(struct thread *t, const struct seccomp_notif *q) {
    size_t page=(size_t)getpagesize();
    int readonly=q->data.args[2]==MD_STARTUP_READONLY;
    unsigned step=readonly ? BOOTSTRAP_READONLY : BOOTSTRAP_DATA;
    size_t size=readonly ? (sizeof(struct md_seccomp_image)+page-1)/page*page*MD_SECCOMP_IMAGE_SLOTS
        : (sizeof(union md_adapter_frame)+page-1)/page*page
            *(MD_ADAPTER_BUFFER_SLOTS+MD_ADAPTER_CONTROL_SLOTS+MD_ADAPTER_CHANNEL_SLOTS);
    struct seccomp_notif_resp reply={.id=q->id};
    if (!t->ready || t->entered || t->phase!=IDLE
            || q->data.instruction_pointer!=RAW_GATE
            || !bootstrap_arguments(q)) reply.error=-EPERM;
    else if (q->data.args[1]!=size || q->data.args[2]>MD_STARTUP_READONLY) reply.error=-EPERM;
    else if (t->image.prepared_buffer && t->image.prepared_buffer!=step) reply.error=-EBUSY;
    else if (!t->image.prepared_buffer) {
        if (readonly) reply.error=md_memory_readonly_prepare(t->memory,MD_SECCOMP_IMAGE_SLOTS,sizeof(struct md_seccomp_image));
        else {
            reply.error=md_memory_buffers_prepare(t->memory,MD_ADAPTER_BUFFER_SLOTS+MD_ADAPTER_CHANNEL_SLOTS,sizeof(union md_adapter_frame),
                offsetof(struct md_fs_buffer_frame,value),MD_ADAPTER_CONTROL_SLOTS);
            if (!reply.error) reply.error=md_buffers_partition_channels(md_memory_buffers(t->memory),MD_ADAPTER_CHANNEL_SLOTS);
        }
        if (!reply.error) t->image.prepared_buffer=step;
    }
    if (!reply.error) {
        struct seccomp_notif_addfd add={.id=q->id,.flags=SECCOMP_ADDFD_FLAG_SEND,
            .srcfd=md_buffers_fd(readonly ? md_memory_readonly_buffers(t->memory) : md_memory_buffers(t->memory)),.newfd_flags=O_CLOEXEC};
        /* Exec unshared the table. Bootstrap maps and closes this FD before
         * application entry; an interrupted step owns its backing until replay. */
        int fd=bootstrap_publish(t,q,step,add);
        if (split_fd_delivery) md_broker_require_fd_checkpoint(broker);
        if (fd>=0) { t->image.prepared_buffer=0; return; }
        if (fd==-ENOENT) return;
        reply.error=fd;
    }
    CHECK(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply) || errno==ENOENT);
}

void external_stat(void) {
    struct seccomp_notif q = {0};
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &q)) {
        CHECK(errno == ENOENT || errno == EINTR); return;
    }
    if (statistics) {
        if ((unsigned)q.data.nr < 512) statistics->calls[q.data.nr].notification++;
        else statistics->unknown++;
    }
    handle_notification(&q);
}

void buffer_reply_signal(struct thread *t, long result, const siginfo_t *signal) {
    uintptr_t extra=t->fs.request.args[0];
    if (t->fs.request.command==MD_BUFFER_PROC_START || t->fs.request.command==MD_BUFFER_EPOLL_BEGIN
            || t->fs.request.command==MD_BUFFER_READINESS_WAIT
            || md_adapter_buffer_query(t->fs.request.command))
        extra=md_memory_buffer_address(t->memory,&t->fs.buffer);
    if (t->entry.control) {
        CHECK(!signal);
        CHECK(entry_reply(t,result,extra)); return;
    }
    struct user_pt_regs r=t->fs.registers;
    r.regs[0]=result; r.regs[1]=extra;
    if (signal) CHECK(!md_signal_delivery_hold(&t->signals.delivery,signal));
    if (set_registers(t->pid,&r)) resume(t->pid,0);
}

void buffer_reply(struct thread *t, long result) {
    buffer_reply_signal(t,result,NULL);
}

static int capture_foreign_start(struct thread *t,struct capture_owner *owner) {
    if (!owner->subject.task) {
        struct md_proc_path path=md_proc_path_for(owner->target.path,t->pid,t->tgid);
        if (path.kind!=MD_PROC_FOREIGN) return 0;
        struct md_task_credentials target;
        int error=md_task_registry_credentials(tasks,path.process,&target);
        if (error) return 0;
        int allowed=!target.retired && md_identity_capable_in(&t->identity,target.identity.user_namespace,CAP_SYS_PTRACE);
        if (allowed) owner->subject=(struct md_fs_task_subject){path.process,target.generation};
        md_task_credentials_release(&target);
        if (!allowed) return 0;
    }
    if (owner->subject.task==t->pid || owner->subject.task==t->tgid) return 0;
    struct task_action *action=task_action_new(t);
    if (!action) return -ENOMEM;
    action->capture=owner; owner->foreign=1;
    /* Selection starts later: the callback must not recursively complete and
     * free its capture before this admission returns. */
    CHECK(!md_event_signal(fd_ready));
    return 1;
}

void capture_complete(void *context, struct md_task_helper_result result) {
    struct capture_owner *owner=context;
    struct thread *t=owner->caller ? find_thread(owner->caller) : NULL;
    if (t && t->capture!=owner) t=NULL;
    if (t && owner->resume_turn)
        CHECK(!md_fd_order_move(&owner->source,owner->resume_turn));
    if (owner->source.table) CHECK(!md_fd_order_complete(&owner->source));
    if (owner->export_count && !result.value && (!result.received || result.received->count!=owner->export_count))
        result.value=-EPROTO;
    SUPERVISOR_TRACE("PROBE capture-complete caller=%d subject=%d path=%s flags=%#x metadata=%d directory=%zu value=%ld fd=%d\n",
        owner->caller,owner->subject.task,owner->target.path ? owner->target.path : "(fd)",owner->target.flags,owner->metadata,
        owner->directory_limit,result.value,result.descriptor);
    if (t && !owner->foreign
            && (result.value==-ENOENT || result.value==-EACCES || result.value==-EPERM)) {
        t->kernel_stopped=1;
        int retry=capture_foreign_start(t,owner);
        if (retry>0) return;
        if (retry<0) result.value=retry;
    }
    if (t) { t->capture=NULL; t->kernel_stopped=1; }
    if (owner->complete) {
        if (t) owner->complete(t,result);
        else {
            if (result.descriptor>=0) close(result.descriptor);
            md_received_fds_release(result.received);
        }
    } else CHECK(!md_fs_buffer_capture_finish(owner->request,result.descriptor,(int)result.value,&result.metadata,
        result.directory,result.directory_size));
    free(owner);
}

struct md_task_helper_request capture_helper_request(const struct capture_owner *owner) {
    return (struct md_task_helper_request){.kind=MD_TASK_HELPER_CAPTURE,
        .path=owner->target.path,.flags=owner->target.flags,.capture_metadata=owner->metadata,
        .directory_limit=owner->directory_limit,
        .dentry_only=(owner->target.flags&O_PATH) && md_fs_buffer_inspects_dentry(owner->request)};
}
static void capture_start(struct thread *t, struct md_fs_buffer_request *request) {
    CHECK(!t->capture && !t->memory_op.mapping);
    SUPERVISOR_TRACE("PROBE buffer-capture pid=%d\n",t->pid);
    struct capture_owner *owner=calloc(1,sizeof(*owner));
    int error=owner ? md_fs_buffer_capture_start(request) : -ENOMEM;
    if (!error) {
        *owner=(struct capture_owner){.caller=t->pid,.request=request,.result={.descriptor=-1}};
        error=md_fs_buffer_capture_target(request,&owner->target,&owner->metadata,&owner->directory_limit,&owner->subject);
    }
    int capacity=!error && md_process_native_nofile(t->resources.process)<2;
    if (capacity && !owner->subject.task) {
        struct md_task_credentials credentials;
        error=md_task_registry_credentials(tasks,t->pid,&credentials);
        if (!error) {
            owner->subject=(struct md_fs_task_subject){t->pid,credentials.generation};
            md_task_credentials_release(&credentials);
        }
    }
    if (!error && owner->subject.task && (capacity
            || (owner->subject.task!=t->pid && owner->subject.task!=t->tgid))) {
        struct task_action *action=task_action_new(t);
        if (!action) error=-ENOMEM;
        else {
            t->capture=owner; action->capture=owner; owner->foreign=1;
            task_action_start(t); return;
        }
    }
    if (!error) error=task_observe_exit(t);
    if (!error) {
        struct md_task_helper_request capture=capture_helper_request(owner);
        error=md_task_helper_begin(helpers,t->pid,t->tgid,&t->fs.registers,&abi,
            t->memory,&t->fs.buffer,&capture,capture_complete,owner);
    }
    if (error) {
        free(owner);
        CHECK(!md_fs_buffer_capture_finish(request,-1,error,NULL,NULL,0));
    } else { t->capture=owner; t->kernel_stopped=0; }
}

int direct_addfd(const struct thread *t, const struct md_fs_buffer_frame *frame) {
    return !t->broker_event.held && (t->fs.direct==DIRECT_OPEN || t->fs.direct==DIRECT_PREPARE_RESULT) && frame->transfer==MD_FS_BUFFER_ADDFD
        && !t->fs.open.selectors && t->fs.open.completion.kind==MD_OPEN_READY;
}

static int buffer_result_needs_replay(const struct thread *t,int direct) {
    /* An open may have completed before TSYNC. Publish through the owned
     * carrier when available, never present it as a new guest open. */
    return !direct && effective_filter(t) && md_broker_filesystem_call(t->execution.request.nr)
        && !guest_service_gates_bound(t);
}

static void buffer_result_begin(struct thread *t,int direct) {
    struct seccomp_data call={.nr=direct ? SYS_fstat : SYS_gettid,.arch=AUDIT_ARCH_AARCH64,
        .instruction_pointer=direct ? t->execution.request.instruction_pointer : abi.buffer_admit};
    int replay=buffer_result_needs_replay(t,direct);
    t->fs.result_replay=replay;
    if (replay) {
        struct md_buffer_span span;
        CHECK(!md_buffer_span(&t->fs.buffer,&span));
        ((struct md_fs_buffer_frame *)span.data)->transfer=MD_FS_BUFFER_REPLAY_ADDFD;
        call.nr=t->execution.request.nr; call.instruction_pointer=t->execution.request.instruction_pointer;
    }
    if (direct || replay) for (unsigned i=0;i<6;++i) call.args[i]=t->execution.request.args[i];
    else call.args[0]=MD_FS_BUFFER_RESULT_ADMIT;
    unsigned flags=direct ? t->execution.request.args[2] : t->fs.open.flags;
    int checked=md_broker_result_begin(broker,t->pid,&call,t->resources.files,
        t->fs.open.fd,md_fs_buffer_open_object(&t->fs.open),flags&O_CLOEXEC,t->fs.open.selectors);
    CHECK(checked>=0);
    t->fs.result_active=1;
    if (checked && !direct && !replay) {
        struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span));
        ((struct md_fs_buffer_frame *)span.data)->transfer=MD_FS_BUFFER_CHECKED_ADDFD;
    }
}

/* ADDFD_SEND may resume the adapter before broker publication completes.
 * Collect the turn under the broker lock at the existing selector checkpoint
 * (or replay exit), never by reading a broker-owned record concurrently. */
int buffer_result_take(struct thread *t,long *value) {
    int delivered=md_broker_result_finish(broker,t->pid,value,&t->fs.activation);
    CHECK(delivered>=0);
    t->fs.result_active=0;
    return delivered;
}

static void buffer_replay_request(const struct thread *t,uintptr_t pc,struct user_pt_regs *regs) {
    /* A resident call borrows the stopped adapter's stack; Base retains
     * the guest frame. Neither frame supplies the latched syscall number. */
    *regs=t->entry.execution ? t->fs.registers : t->execution.registers;
    syscall_issue_operands(regs,&t->execution.request);
    regs->pc=pc;
}

static struct user_pt_regs *buffer_replay_visible(struct thread *t,struct user_pt_regs *scratch) {
    if (!t->entry.execution) return &t->execution.registers;
    buffer_replay_request(t,t->execution.request.instruction_pointer,scratch);
    return scratch;
}

static void buffer_result_replay(struct thread *t) {
    if (t->entry.control && entry_require_stop(t,MD_CONTEXT_DESCRIPTOR,0,buffer_result_replay)) return;
    t->fs.result_replay=0;
    struct user_pt_regs regs;
    buffer_replay_request(t,RAW_GATE-4,&regs);
    if (set_registers(t->pid,&regs)) {
        t->phase=RESULT_REPLAY_ENTRY; resume(t->pid,0);
    }
}

static void buffer_complete_stopped(struct thread *t) {
    /* The helper can finish while the caller is entering this checkpoint.
     * Its readiness callback then has no parked wait to interrupt. Consume
     * that retained result here, instead of waiting for a second completion. */
    if (md_fs_buffer_open_ready(t->fs.call)) {
        CHECK(!md_fs_buffer_open_resume(t->fs.call)); return;
    }
    buffer_complete(t->fs.call,t->pid,t->entry.error);
}

static void file_wait_shared(struct thread *t,long result) {
    if (!md_fs_buffer_open_ready(t->fs.call)) {
        CHECK(result<0);
        /* EVENT_WAIT: the helper must acknowledge cancellation before its
         * output or owned endpoint can be retired. A completed open wins. */
        CHECK(!md_fs_buffer_open_interrupt(t->fs.call));
        return;
    }
    entry_wait_end(t);
    if (md_fs_buffer_open_interrupted(t->fs.call)) t->execution.restart=RESTART_SIGNAL;
    CHECK(!md_fs_buffer_open_resume(t->fs.call));
}

void buffer_complete(struct md_fs_buffer_request *request, pid_t pid, int error) {
    struct thread *t=find_thread(pid);
    if (t && t->descriptors.pair.identity==request) {
        t->descriptors.pair.identity=NULL;
        control_return(t,&t->descriptors.registers,error==-ENOTSUP ? 0 : error,0);
        return;
    }
    if (t && t->proc.snapshot==request) {
        proc_snapshot_complete(t,request,error); return;
    }
    if (t && t->metadata.stat_call==request) {
        const struct md_fs_result *result=md_fs_buffer_status_result(request);
        CHECK(result);
        export_stat_complete(t,result,error); return;
    }
    CHECK(t && t->fs.call==request);
    enum md_fs_receipt receipt=md_fs_buffer_receipt(request);
    if (receipt==MD_FS_SETTLED) {
        /* The caller copied the reply before sending its receipt. Retire
         * its frame here; the worker's own pin lasts through this callback. */
        t->fs.call=NULL;
        int released=buffer_cleanup(t);
        buffer_reply(t,error ? error : released);
        return;
    }
    if (md_fs_buffer_open_waiting(request) && t->entry.execution && t->entry.control) {
        if (md_fs_buffer_open_ready(request)) file_wait_shared(t,0);
        else CHECK(entry_wait_begin(t,INT64_MAX,file_wait_shared));
        return;
    }
    if (md_fs_buffer_open_waiting(request) || md_fs_buffer_capture_pending(request)) {
        t->entry.error=error;
        if (entry_require_stop(t,md_fs_buffer_open_waiting(request) ? MD_CONTEXT_WAIT : MD_CONTEXT_DESCRIPTOR,
                0,buffer_complete_stopped)) return;
    }
    if (md_fs_buffer_open_waiting(request)) {
        if (md_fs_buffer_open_ready(request)) {
            if (t->phase==FILE_INTERRUPTING) file_wait_complete(t);
            else if (t->phase==FILE_WAITING && !t->listening)
                tracee_request(t,PTRACE_INTERRUPT,NULL,NULL,"open-ready");
            return;
        }
        CHECK(t->kernel_stopped);
        if (t->fs.direct==DIRECT_OPEN && !save_signal_mask(t,&t->execution.mask,"open-wait-mask")) return;
        if (!shield(t)) return;
        /* EVENT_WAIT: child completion interrupts this empty native poll;
         * guest signals request interruption without losing completed opens. */
        wait_poll_start(t,FILE_WAIT_ENTRY);
        return;
    }
    if (t->fs.direct==DIRECT_STATUS) {
        const struct md_fs_result *result=md_fs_buffer_status_result(request);
        CHECK(result);
        t->fs.call=NULL;
        direct_status_complete(t,result,error); return;
    }
    if (md_fs_buffer_capture_pending(request)) { capture_start(t,request); return; }
    if (receipt!=MD_FS_COPYING && !md_fs_buffer_export_pending(request)
            && !md_fs_buffer_snapshot_pending(request) && !md_fs_buffer_task_pending(request)) t->fs.call=NULL;
    if (!error) {
        struct md_received_fds *expanded=NULL;
        struct md_landlock_policy *landlock=md_fs_buffer_landlock_take(request);
        if (landlock) {
            md_landlock_release(t->resources.landlock); t->resources.landlock=landlock;
            CHECK(!md_task_registry_publish(tasks,t->pid,t->tgid,&t->identity,&t->resources));
        }
        int inspected=md_fs_buffer_inspect_take(request,&expanded);
        CHECK(inspected>=0);
        if (inspected) {
            CHECK(t->io.receive && t->io.receive->ready);
            md_received_fds_release(t->io.receive->expanded);
            t->io.receive->expanded=expanded;
        }
        int anonymous=0;
        CHECK(md_fs_buffer_exec_take(request,t->image.images,&t->image.mount_flags,&anonymous,
            &t->image.prepared_executable_origin,&t->execfd_origin,&t->image.setid)>=0);
        if (anonymous) {
            CHECK(!t->image.prepared_executable);
            t->image.prepared_executable=md_process_executable_new(t->image.images[0]);
            if (!t->image.prepared_executable) { error=-errno; exec_images_release(t); }
        }
        if (!error && !t->entered && t->image.images[0]>=0) exec_images_activate(t);
        if (!md_fs_buffer_task_pending(request)) CHECK(md_fs_buffer_open_take(request,&t->fs.open)>=0);
    }
    if (!error && t->fs.open.fd>=0 && !t->fs.open.task_path) {
        struct md_buffer_span span;
        CHECK(!md_buffer_span(&t->fs.buffer,&span));
        struct md_fs_buffer_frame *frame=span.data;
        if (frame->transfer==MD_FS_BUFFER_ADDFD) {
            if (fd_inbox_required()) frame->transfer=MD_FS_BUFFER_RIGHTS;
            else buffer_result_begin(t,direct_addfd(t,frame));
        }
    }
    SUPERVISOR_TRACE("PROBE buffer-call pid=%d operation=%llu error=%d descriptor=%d\n",pid,t->fs.request.args[0],error,t->fs.open.fd>=0);
    if (t->fs.direct==DIRECT_OPEN) { direct_complete(t,error); return; }
    buffer_reply(t,error);
}

int buffer_cleanup(struct thread *t) {
    identity_discard(t);
    if (t->execution.request.nr==SYS_ioctl) control_input_discard(t);
    control_publication_finish(t,-ECANCELED);
    md_fs_anchor_release(t->process_op.clone_cgroup); t->process_op.clone_cgroup=NULL;
    readiness_release(t);
    if (t->io.outgoing) {
        if (t->io.outgoing->stage!=OUTGOING_READY
                && !(t->io.outgoing->brokered && t->io.outgoing->stage==OUTGOING_CAPTURE)) return -EBUSY;
        outgoing_release(t->io.outgoing); t->io.outgoing=NULL;
    }
    md_fs_buffer_cancel(&t->fs.call);
    buffer_publication_release(t);
    md_fs_buffer_open_release(&t->fs.open);
    t->fs.result_replay=0;
    md_ipc_transport_close(&t->io.transport);
    if (t->control.mapping_fd>=0) { close(t->control.mapping_fd); t->control.mapping_fd=-1; }
    t->fs.rights_delivered=0;
    return buffer_release(t);
}

static struct buffer_completion buffer_finish(struct thread *t,long copied) {
    long value=t->proc.io.file ? md_proc_file_io_finish(&t->proc.io,copied) : copied ? -EINVAL : 0;
    /* An invalid copy receipt must not leave a provider referring to a slot
     * which cleanup is about to return. Retire without acknowledging bytes. */
    if (value && t->proc.io.file) {
        int error=t->proc.io.executed || t->proc.io.transferred
            ? md_proc_file_io_finish(&t->proc.io,0) : md_proc_file_io_cancel(&t->proc.io);
        if (error) return (struct buffer_completion){value,error};
    }
    long released=buffer_cleanup(t);
    return (struct buffer_completion){value,released};
}

long buffer_result_finish(struct thread *t,long copied,long result) {
    if (t->readiness) result=readiness_output_finish(t,result);
    control_publication_finish(t,result);
    int delivered=t->proc.io.file && (t->proc.io.operation==MD_PROC_FILE_READ || t->proc.io.operation==MD_PROC_FILE_GETDENTS)
        && (t->proc.io.transferred || (copied>0 && copied<=t->proc.io.result && t->proc.io.offered));
    struct buffer_completion completed=buffer_finish(t,copied);
    if (completed.value && !delivered) result=completed.value;
    if (result==MD_CALL_NATIVE && completed.released<0) return completed.released;
    return result<0 ? result : completed.released<0 ? completed.released : result;
}

int buffer_stage_rights(struct thread *t,struct md_fs_buffer_open opened) {
    struct md_buffer_span span;
    int error=t->fs.open.fd>=0 ? -EBUSY : md_buffer_span(&t->fs.buffer,&span);
    if (!error && span.size<sizeof(struct md_fs_buffer_frame)) error=-EINVAL;
    if (error) { md_fs_buffer_open_release(&opened); return error; }
    struct md_fs_buffer_frame *frame=span.data;
    frame->reply.delivery=MD_FS_REPLIED;
    frame->reply.result=(struct md_fs_result){.fd=-1,
        .selectors=md_fs_buffer_open_selectors(&opened)};
    frame->transfer=MD_FS_BUFFER_RIGHTS;
    t->fs.open=opened;
    return 0;
}

int buffer_install_right(struct thread *t,const struct md_fd_channel_gate *gate) {
    struct md_fd_return *r=&t->fs.returned;
    if (r->state!=MD_FD_RETURN_SINGLE || md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING)
        return -EPERM;
    if (!gate) return r->confirmed ? r->number : -ENODATA;
    if (!r->confirmed) {
        struct md_buffer_span span;
        if (md_buffer_span(&t->fs.buffer,&span)) return -EINVAL;
        const struct md_fs_buffer_frame *frame=span.data;
        int result=install_borrowed(&r->files,gate->notification,r->vector[0],
            frame->receive.flags&MSG_CMSG_CLOEXEC ? O_CLOEXEC : 0);
        if (result==MD_FD_INSTALL_CANCELLED) return 0;
        if (result<0) return result;
        r->number=result; r->confirmed=1;
        if (!gate->checked) return result;
    }
    /* A split reply can expire after installation. Never install again. */
    CHECK(md_notification_retire(listener,gate->notification,r->number)>=0);
    return r->number;
}

void buffer_return_progress(struct thread *t) {
    retry_clear(t,RETRY_RETURN);
    if (!t->fs.return_waiting) return;
    int result=md_fd_return_progress(&t->fs.returned,fd_wakeup);
    if (result==MD_FD_RETURN_WAIT) { retry_wait(t,RETRY_RETURN); return; }
    if (result>=0) {
        struct md_buffer_span span;
        CHECK(!md_buffer_span(&t->fs.buffer,&span));
        struct md_fs_buffer_frame *frame=span.data;
        if (result==MD_FD_RETURN_CHECK) {
            frame->channel.number=t->fs.returned.endpoint;
            frame->channel.observation=(struct md_fd_channel_observation){0};
            result=MD_FS_BUFFER_CHANNEL_CHECK;
        } else {
            struct md_fd_return *r=&t->fs.returned;
            frame->receive.number=r->endpoint;
            frame->receive.mapped=r->delivery.receipt!=NULL;
            result=result==MD_FD_RETURN_ADMIT && !fd_inbox_required() && md_fd_return_try_single(r)
                ? MD_FS_BUFFER_RIGHT_INSTALL : 0;
            if (!result && r->endpoint<0 && !r->vector) {
                result=md_fd_return_mailbox(r,&frame->inbox.name);
            }
        }
    }
    t->fs.return_waiting=0;
    buffer_reply(t,result);
}

static void buffer_finish_control(struct thread *t) {
    if (!t->entry.execution && entry_require_stop(t,MD_CONTEXT_PROCESS,0,buffer_finish_control)) return;
    long result=buffer_result_finish(t,(long)t->fs.request.args[0],(long)t->fs.request.args[1]);
    /* A resident adapter still owns its C frame. Return to it; END retires the
     * syscall. Only a Base adapter can bypass its frame at a terminal checkpoint. */
    if (t->entry.execution) buffer_reply(t,result);
    else dispatch_complete(t,result);
    adapter_progress();
}

static void fs_export_received(struct thread *t,struct md_task_helper_result result) {
    md_fs_buffer_export_received(t->fs.call,(int)result.value,result.received);
    adapter_progress();
}

static void publication_complete(void *context,struct md_task_helper_result result) {
    struct buffer_publication *p=context;
    struct thread *t=p->caller ? find_thread(p->caller) : NULL;
    md_fd_origins_finish(&p->update,(int)result.value);
    if (t && t->fs.publication==p && p->activate && result.value>=0)
        CHECK(!md_fd_activation_take(&t->fs.activation,&p->files,(int)result.value));
    else CHECK(!md_fd_order_complete(&p->files));
    if (t && t->fs.publication==p) {
        t->fs.publication=NULL;
        t->kernel_stopped=1;
        t->fs.rights_delivered=1;
        buffer_reply(t,result.value);
    }
    free(p);
    adapter_progress();
}

static void vector_complete(void *context,struct md_task_helper_result result) {
    struct buffer_publication *p=context;
    struct thread *t=p->caller ? find_thread(p->caller) : NULL;
    struct md_buffer_span span;
    CHECK(!md_buffer_span(&p->output,&span));
    struct md_fs_buffer_frame *frame=span.data;
    if (!result.value) {
        frame->receive.capacity=p->vector.used;
        frame->receive.flags=p->vector.flags;
        if (p->delivery.receipt) {
            p->delivery.receipt->message.msg_controllen=p->vector.used;
            p->delivery.receipt->message.msg_flags=p->vector.flags;
            int installed=md_fd_delivery_publish(&p->delivery);
            if (installed<0) result.value=installed;
        }
    }
    md_fd_delivery_dispose(&p->delivery);
    CHECK(!md_buffer_release(&p->output));
    if (t && t->fs.publication==p) {
        t->fs.publication=NULL;
        t->kernel_stopped=1;
        buffer_reply(t,result.value);
    } else {
        CHECK(!md_fd_order_complete(&p->files));
        receive_release(p->detached_receive);
    }
    free(p);
    adapter_progress();
}

static void publish_vector(struct thread *t) {
    if (entry_require_stop(t,MD_CONTEXT_DESCRIPTOR,0,publish_vector)) return;
    struct md_fd_return *r=&t->fs.returned;
    struct buffer_publication *p=calloc(1,sizeof(*p));
    struct md_buffer_span span;
    int error=p ? md_buffer_pin(&t->fs.buffer,&p->output) : -ENOMEM;
    if (!error) error=md_buffer_span(&p->output,&span);
    if (!error) error=task_observe_exit(t);
    if (!error) {
        struct md_fs_buffer_frame *frame=span.data;
        size_t limit=r->delivery.receipt ? MD_CMSG_LEN(r->count*sizeof(int)) : MD_CMSG_SPACE(r->count*sizeof(int));
        p->caller=t->pid;
        p->vector=(struct md_task_publication){.fds=r->vector,.count=r->count,
            .scratch=sizeof(frame->input),
            .capacity=frame->receive.capacity<limit ? frame->receive.capacity : limit,
            .control=r->delivery.receipt ? md_memory_buffer_address(t->memory,&t->fs.buffer)
                +offsetof(struct md_fs_buffer_frame,receipt)+offsetof(struct md_fd_receipt,control)
                : frame->receive.control};
        struct md_task_helper_request request={.kind=MD_TASK_HELPER_PUBLISH,.publication=&p->vector,
            .publication_limit=md_process_native_nofile(t->resources.process),
            .flags=frame->receive.flags&MSG_CMSG_CLOEXEC ? O_CLOEXEC : 0};
        error=md_task_helper_begin(helpers,t->pid,t->tgid,&t->fs.registers,&abi,
            t->memory,&p->output,&request,vector_complete,p);
    }
    if (!error) {
        r->state=MD_FD_RETURN_DIRECT;
        p->delivery=r->delivery;
        r->delivery=(struct md_fd_delivery){0};
        t->fs.publication=p;
        t->kernel_stopped=0;
        return;
    }
    if (p) CHECK(!md_buffer_release(&p->output));
    free(p);
    buffer_reply(t,error);
    adapter_progress();
}

static void publish_scalar(struct thread *t) {
    if (entry_require_stop(t,MD_CONTEXT_DESCRIPTOR,0,publish_scalar)) return;
    struct buffer_publication *p=calloc(1,sizeof(*p));
    int error=-ENOMEM;
    if (p) {
        p->activate=t->fs.returned.activation!=NULL;
        error=md_fd_return_take_slot(&t->fs.returned,&p->files,&p->update);
    }
    if (!error) {
        p->caller=t->pid;
        error=fd_publish_slot(t,&t->fs.registers,t->fs.open.fd,t->fs.open.flags,publication_complete,p);
    }
    if (!error) {
        t->fs.publication=p;
        return;
    }
    if (p && p->files.table) {
        md_fd_origins_finish(&p->update,-1);
        CHECK(!md_fd_order_complete(&p->files));
    }
    free(p);
    CHECK(!md_fd_return_cancel(&t->fs.returned));
    t->fs.rights_delivered=1;
    buffer_reply(t,error);
    adapter_progress();
}

void fs_buffer_control(struct thread *t,const struct supervisor_control_request *control) {
    long result=-EINVAL;
    int snapshot=md_fs_buffer_snapshot_pending(t->fs.call);
    switch (control->command) {
    case MD_FS_BUFFER_RESULT_SETTLE:
        if (!control->args[1]) result=md_broker_result_interrupted(broker,t->pid,(long)control->args[0]);
        break;
    case MD_FS_BUFFER_RESULT_REPLAY: {
        if (!t->fs.result_replay || t->phase!=DISPATCHING || t->fs.open.fd<0
                || control->args[0] || control->args[1]) { result=-EPERM; break; }
        buffer_result_replay(t);
        return;
    }
    case MD_BUFFER_TAKE:
        if (t->fs.buffer.pool || control->args[1]) break;
        if (t->phase==DISPATCHING && t->execution.request.nr==SYS_ppoll) {
            /* The process owner commits every NOFILE update after native
             * success and shares it across threads. No foreign prlimit/proc
             * read or guest-filtered helper syscall belongs in each poll. */
            if (t->execution.request.args[1]>md_process_native_nofile(t->resources.process)) {
                result=-EINVAL; break;
            }
        }
        t->fs.waiting=1; buffer_take(t);
        /* EVENT_WAIT: a task or worker releases a mapped slot. Owned process
         * cancellation ends the wait; no polling or guest retry is required. */
        return;
    case MD_FS_BUFFER_CALL:
        if (!t->fs.buffer.pool || t->fs.open.fd>=0) break;
        if (control->args[1]) {
            if (control->args[1]!=MD_FS_BUFFER_CHECK_CAPACITY || !md_fs_operation_slot_open(control->args[0])) break;
            rlim_t limit=md_process_native_nofile(t->resources.process);
            if (!limit) { result=-EMFILE; break; }
            if (!md_task_fd_headroom(t->pid,limit)) {
                struct md_buffer_span span;
                CHECK(!md_buffer_span(&t->fs.buffer,&span));
                struct md_fs_buffer_frame *frame=span.data;
                frame->open_limit=limit>INT_MAX ? INT_MAX : (unsigned)limit;
                result=MD_FS_BUFFER_CHECK_CAPACITY; break;
            }
        }
        result=md_fs_buffer_begin(buffer_service,t->pid,t->resources.fs,(unsigned)control->args[0],&t->fs.buffer,&t->fs.call);
        if (!result) {
            /* EVENT_WAIT: filesystem context admission and exact worker
             * completion; launch cancellation detaches, never replays a call. */
            adapter_progress(); return;
        }
        break;
    case MD_FS_BUFFER_EXEC_PREPARE:
        if (!t->fs.buffer.pool || t->fs.open.fd>=0 || control->args[0]!=MD_FS_OPEN_IMAGE || control->args[1]
                || t->image.images[0]>=0 || t->image.images[1]>=0 || t->image.images[2]>=0
                || !((t->phase==IDLE && !t->entered && !t->image.mapped)
                    || (t->phase==DISPATCHING
                        && (t->execution.request.nr==SYS_execve || t->execution.request.nr==SYS_execveat)))) break;
        result=md_fs_buffer_exec_begin(buffer_service,t->pid,t->resources.fs,&t->fs.buffer,&t->fs.call,
            md_debugger_traced(debugger,t->pid));
        if (!result) { adapter_progress(); return; }
        break;
    case MD_FS_BUFFER_EXEC_RETAIN:
        if (buffer_service || t->phase!=DISPATCHING || !t->entered
                || (t->execution.request.nr!=SYS_execve && t->execution.request.nr!=SYS_execveat)
                || t->image.images[0]>=0 || t->image.images[1]>=0 || t->image.images[2]>=0) break;
        buffer_descriptor_begin(t,control); return;
    case MD_FS_BUFFER_EXEC_CANCEL:
        if (control->args[0] || control->args[1] || (t->phase!=DISPATCHING && (t->phase!=IDLE || t->entered))) break;
        exec_images_release(t); result=0; break;
    case MD_FS_BUFFER_SNAPSHOT_BEGIN:
        if (!t->fs.buffer.pool || t->fs.open.fd>=0 || control->args[0]>UINT_MAX || control->args[1]) break;
        result=md_fs_buffer_snapshot_begin(buffer_service,t->pid,t->resources.fs,
            &t->fs.buffer,(unsigned)control->args[0],&t->fs.call);
        if (!result) { adapter_progress(); return; }
        break;
    case MD_FS_BUFFER_SNAPSHOT_APPEND:
    case MD_FS_BUFFER_SNAPSHOT_FINISH:
        if (!snapshot || control->args[0] || control->args[1]) break;
        result=md_fs_buffer_snapshot_advance(t->fs.call,control->command==MD_FS_BUFFER_SNAPSHOT_FINISH);
        /* EVENT_WAIT: worker appends captured bytes or publishes the result;
         * cancellation retains ownership until the worker completes. */
        if (!result) return;
        md_fs_buffer_cancel(&t->fs.call);
        break;
    case MD_BUFFER_RELEASE:
        if (control->args[0] || control->args[1]) break;
        result=buffer_cleanup(t); break;
    case MD_FS_BUFFER_TASK_DONE:
        if (control->args[1] || t->descriptors.running) break;
        result=md_fs_buffer_task_finish(&t->fs.call,(long)control->args[0]);
        break;
    case MD_BUFFER_FINISH: {
        long value=(long)control->args[1];
        if (t->phase!=DISPATCHING || (long)control->args[0]<-4095
                || (value<-4095 && value!=MD_CALL_NATIVE
                    && value!=RESTART_SIGNAL && value!=RESTART_PREPARATION)) break;
        buffer_finish_control(t); return;
    }
    case MD_FS_BUFFER_ACK:
        if (!md_fs_buffer_ack_pending(t->fs.call) || control->args[1]
                || (long)control->args[0]>0 || (long)control->args[0]<-4095) break;
        result=md_fs_buffer_ack(t->fs.call,(int)control->args[0]);
        /* EVENT_WAIT: worker commits or rejects reserved records/cursor;
         * process cancellation retires an unconfirmed delivery. */
        if (!result) return;
        buffer_cleanup(t);
        break;
    case MD_FS_BUFFER_SENT: {
        if (control->args[1] || (long)control->args[0]>0 || (long)control->args[0]<-4095) break;
        int error=(int)control->args[0];
        if (error==-ETOOMANYREFS || error==-EMFILE) {
            int numbers[2]; unsigned count=0;
            struct md_fd_order *turn=md_fs_buffer_export_sources(t->fs.call,numbers,&count);
            if (turn) {
                /* The transport needs a slot, not the operation itself.
                 * Snapshot the same table turn without consuming guest FDs. */
                error=error==-EMFILE ? task_export_private(t,turn,numbers,count,fs_export_received)
                    : task_export_retry(t,turn,numbers,count,fs_export_received);
                if (error==MD_OPERATION_PENDING) return;
            }
        }
        result=md_fs_buffer_export_sent(t->fs.call,error);
        if (!result) { adapter_progress(); return; }
        break;
    }
    case MD_FS_BUFFER_CHANNEL_OBSERVED:
        if (!t->fs.buffer.pool || control->args[0] || control->args[1]) break;
        if (t->fs.call) {
            result=md_fs_buffer_channel_observed(t->fs.call);
            if (!result) { adapter_progress(); return; }
        } else if (t->fs.returned.checking) {
            struct md_buffer_span span;
            result=md_buffer_span(&t->fs.buffer,&span);
            if (result) break;
            const struct md_fs_buffer_frame *frame=span.data;
            result=md_fd_return_observed(&t->fs.returned,&frame->channel.observation);
            if (!result) { t->fs.return_waiting=1; buffer_return_progress(t); return; }
        }
        break;
    case MD_FS_BUFFER_RIGHTS_BEGIN: {
        if (!t->fs.buffer.pool || control->args[0] || control->args[1] || t->fs.rights_delivered) break;
        if (t->phase==PROC_OPENING && t->metadata.step==METADATA_RECEIVE && t->metadata.descriptor>=0) {
            struct md_fs_buffer_open opened={.fd=t->metadata.descriptor,.flags=t->notification.data.args[2]};
            t->metadata.descriptor=-1;
            result=buffer_stage_rights(t,opened);
            if (result) break;
        }
        if (t->fs.open.fd<0) break;
        struct md_buffer_span span;
        result=md_buffer_span(&t->fs.buffer,&span);
        if (result) break;
        struct md_fs_buffer_frame *frame=span.data;
        if (frame->transfer!=MD_FS_BUFFER_RIGHTS) { result=-EINVAL; break; }
        int flags=t->fs.open.flags&O_CLOEXEC ? FD_CLOEXEC : 0;
        struct md_fd_object *object=md_fs_buffer_open_object(&t->fs.open);
        frame->reply.result.selectors=md_fs_buffer_open_selectors(&t->fs.open);
        result=md_fd_return_begin(&t->fs.returned,t->resources.files,t->fs.open.fd,
            object,flags,(void *)frame->receipt,fd_wakeup);
        if (result) break;
        if (t->fs.open.selectors) t->fs.returned.activation=&t->fs.activation;
        t->fs.return_waiting=1;
        /* EVENT_WAIT: destination table and shared channel become available;
         * terminal cleanup publishes the exact receipt and drains queued rights. */
        buffer_return_progress(t); return;
    }
    case MD_FS_BUFFER_RIGHTS_READY: {
        const struct md_fd_return *r=&t->fs.returned;
        if (!r->files.table || r->state!=MD_FD_RETURN_PENDING || t->fs.publication || control->args[1]) break;
        if (!r->vector) { result=md_fd_return_offer(&t->fs.returned,t->tgid,control->args[0]); break; }
        if (control->args[0] || !r->admission || !t->io.receive || r->endpoint>=0) break;
        publish_vector(t); return;
    }
    case MD_FS_BUFFER_RIGHTS_DONE: {
        if (!t->fs.buffer.pool || (long)control->args[0]<-4095) break;
        const struct md_fd_return *r=&t->fs.returned;
        /* A receive owns this buffer just for publication. Scalar opens
         * still need the same frame to settle the filesystem operation. */
        int release=control->args[1]==MD_BUFFER_RELEASE;
        long error=(long)control->args[0];
        int delegate=control->args[1]==MD_FS_BUFFER_SLOT_HELPER && (error==-EMFILE || error==-ETOOMANYREFS
            || (!error && r->state==MD_FD_RETURN_HELPER));
        if ((control->args[1] && !release && !delegate) || (release && !t->io.receive)
                || (r->files.table && release!=!!r->vector)) break;
        if (delegate && md_fd_return_slot_available(r)) {
            publish_scalar(t); return;
        }
        struct md_buffer_span span;
        result=md_buffer_span(&t->fs.buffer,&span);
        if (result) break;
        const struct md_fs_buffer_frame *frame=span.data;
        result=!t->fs.returned.files.table && (long)control->args[0]<0 ? (long)control->args[0]
            : md_fd_return_finish(&t->fs.returned,(long)control->args[0],frame->receive.token);
        if (release) {
            long error=buffer_cleanup(t);
            if (error && (!result || result==-EMFILE)) result=error;
        } else t->fs.rights_delivered=1;
        break;
    }
    }
    buffer_reply(t,result); adapter_progress();
}

static unsigned direct_path_operation(const struct thread *t) {
    unsigned operation=md_fs_path_operation(t->execution.request.nr);
    /* TRACE admitted the original call. A scalar result needs no further
     * kernel admission; publishing an FD can require a different syscall. */
    if (!operation || !t->endpoint[0] || t->fs.direct || t->fs.buffer.pool
            || t->seccomp.guest_filter_count || (operation==MD_FS_OPEN
                && (launch_entry.kernel_filtered || (md_open_effectful(t->execution.request.args[2])
                    && !md_task_fd_headroom(t->pid,md_process_native_nofile(t->resources.process)))))
            || t->debug.options || t->debug.call_active || t->debug.step_call) return 0;
    return operation;
}

/* Keep both PATH_MAX buffers off the stack of unrelated stops. */
__attribute__((noinline)) static int direct_capture(struct thread *t,unsigned operation) {
    const struct seccomp_data *call=&t->execution.request;
    if (!md_fs_name_flags_valid(call->nr,call->args[2],call->args[4])) {
        return_scalar(t,-EINVAL); return 1;
    }
    struct md_fs_request q={.operation=operation,.directory={-1,-1}};
    unsigned paths=md_fs_path_parameters(&q,call->nr,call->args[2],call->args[3],call->args[4]);
    CHECK(paths);
    int status=q.operation!=MD_FS_OPEN;
    char captured[2][PATH_MAX];
    for (unsigned i=0;i<paths;++i) {
        char *path=captured[i];
        if (read_string(t->pid,call->args[i ? 3 : 1],path,PATH_MAX)) return 0;
        if (!*path && (i || !md_fs_empty_path_operand(call->nr,call->args[4]))) {
            return_scalar(t,-ENOENT); return 1;
        }
        q.path[i]=path; q.directory[i]=-1;
        if (*path!='/') {
            int base=(int)call->args[i ? 2 : 0];
            if (base<0 && base!=AT_FDCWD) return 0;
            q.directory[i]=base;
        }
    }
    int managed=md_domain_scoped(t->resources.fs)
        || md_mount_namespace_managed_paths(t->resources.mounts) || t->resources.landlock;
    if (paths==1 && !managed && md_host_path(q.path[0])) return 0;
    int error;
    if (status) {
        error=md_fs_buffer_invoke_status(buffer_service,t->pid,t->resources.fs,&q,&t->fs.call);
    } else {
        if (md_buffers_take(md_memory_buffers(t->memory),&t->fs.buffer)) return 0;
        struct md_buffer_span span;
        CHECK(!md_buffer_span(&t->fs.buffer,&span));
        struct md_fs_buffer_frame *frame=span.data;
        memset(&frame->input,0,offsetof(struct md_fs_buffer_input,path));
        memset(frame->input.capture_length,0,sizeof(frame->input.capture_length));
        memset(frame->input.capture_flags,0,sizeof(frame->input.capture_flags));
        frame->input.base[0]=q.directory[0]; frame->input.base[1]=-1;
        frame->input.length[0]=strlen(q.path[0])+1;
        memcpy(frame->input.path[0],q.path[0],frame->input.length[0]);
        frame->input.flags=q.flags; frame->input.mode=q.mode; frame->input.attributes=q.attributes;
        error=md_fs_buffer_invoke(buffer_service,t->pid,t->resources.fs,q.operation,&t->fs.buffer,&t->fs.call);
        if (!error) { t->fs.direct_flags=q.flags; t->fs.direct_mode=q.mode; }
    }
    if (error) { CHECK(!buffer_release(t)); return 0; }
    if (status && !skip(t->pid)) { md_fs_buffer_cancel(&t->fs.call); return 1; }
    t->fs.direct=status ? DIRECT_STATUS : DIRECT_OPEN; t->phase=DISPATCHING;
    buffer_capture(t,&t->execution.registers); t->fs.request.args[0]=q.operation;
    if (statistics) {
        if (status) ++statistics->direct_status;
        else ++statistics->direct_open;
    }
    /* EVENT_WAIT: worker completion or task death owns the captured request.
     * No guest instruction runs before completion; mutations are never replayed. */
    adapter_progress(); return 1;
}

int direct_begin(struct thread *t) {
    unsigned operation=direct_path_operation(t);
    return operation && direct_capture(t,operation);
}

static void direct_status_complete(struct thread *t,const struct md_fs_result *result,int error) {
    CHECK(!t->fs.call && !t->fs.buffer.pool && t->kernel_stopped);
    int delegate=error==MD_FS_BUFFER_NEEDS_TASK || (!error && result->host_path);
    long value=error ? error : result->error;
    t->fs.direct=DIRECT_NONE;
    if (delegate) {
        if (statistics) ++statistics->direct_fallback;
        if (save_signal_mask(t,&t->execution.mask,"direct-fallback-mask")
                && shield(t)) dispatch_with_stack(t);
        return;
    }
    struct user_pt_regs regs=t->execution.registers; regs.regs[0]=value;
    if (!set_registers(t->pid,&regs)) return;
    t->phase=IDLE;
    if (!completed_event_resume(t)) resume(t->pid,0);
}

static void direct_complete(struct thread *t,int error) {
    CHECK(!t->fs.call && t->kernel_stopped);
    struct md_buffer_span span;
    CHECK(!md_buffer_span(&t->fs.buffer,&span));
    const struct md_fs_buffer_frame *frame=span.data;
    int delegate=error==MD_FS_BUFFER_NEEDS_TASK || (!error && frame->reply.result.host_path);
    long value=error ? error : frame->reply.result.error;
    if (!error && !delegate && !value) {
        if (direct_addfd(t,frame)) {
            /* Only the kernel's syscall selector changes. The existing fstat
             * listener admits the exact pending result before normal decoding;
             * x8, arguments, PC, stack and flags retain the application context.
             * Exit observation still owns cancellation and retained FD cleanup. */
            int nr=SYS_fstat; struct iovec number={&nr,sizeof(nr)};
            if (!tracee_request(t,PTRACE_SETREGSET,(void *)NT_ARM_SYSTEM_CALL,&number,"direct-admit-syscall")) return;
            t->fs.direct=DIRECT_ADMIT;
            if (statistics) ++statistics->direct_admit;
            resume(t->pid,0); return;
        }
        t->fs.direct=DIRECT_PREPARE_RESULT;
        if (save_signal_mask(t,&t->execution.mask,"direct-result-mask")
                && shield(t) && skip(t->pid)) dispatch_with_stack(t);
        return;
    }
    CHECK(!buffer_cleanup(t)); t->fs.direct=DIRECT_NONE;
    if (delegate) {
        if (statistics) ++statistics->direct_fallback;
        if (save_signal_mask(t,&t->execution.mask,"direct-fallback-mask")
                && shield(t) && skip(t->pid)) dispatch_with_stack(t);
        return;
    }
    struct user_pt_regs regs=t->execution.registers; regs.regs[0]=value;
    if (!skip(t->pid) || !set_registers(t->pid,&regs)) return;
    t->phase=IDLE;
    if (!completed_event_resume(t)) resume(t->pid,0);
}

void file_wait_complete(struct thread *t) {
    struct user_pt_regs returned;
    if (!registers(t->pid,&returned)) return;
    if (!shield(t)) return;
    if (!md_fs_buffer_open_ready(t->fs.call)) {
        /* EVENT_WAIT: the exact helper acknowledges interruption. Keep this
         * task stopped, not the supervisor or other guest threads. A completed
         * endpoint wins; only an unpaired open retains kernel SA_RESTART. */
        t->phase=FILE_INTERRUPTING;
        CHECK(!md_fs_buffer_open_interrupt(t->fs.call));
        return;
    }
    t->phase=DISPATCHING;
    if (!md_fs_buffer_open_interrupted(t->fs.call)) {
        /* Direct publication captures its own shield. Do not let it mistake
         * this wait's temporary mask for the application's saved mask. */
        if (t->fs.direct==DIRECT_OPEN && !restore_mask(t)) return;
        CHECK(!md_fs_buffer_open_resume(t->fs.call));
        return;
    }
    /* The helper confirmed that no endpoint was admitted. The kernel owns
     * the application's restart decision; the adapter never replays a path. */
    CHECK(!buffer_cleanup(t)); t->fs.direct=DIRECT_NONE;
    t->broker_event.held=0;
    long value=(long)returned.regs[0];
    if (value==-EINTR || md_syscall_restarting(value)) restart_call(t,&t->execution.registers,t->execution.mask,RESTART_SIGNAL);
    else {
        struct user_pt_regs regs=t->execution.registers; regs.regs[0]=value<0 ? value : -EIO;
        if (!set_registers(t->pid,&regs) || !restore_mask(t)) return;
        md_memory_stack_return(t->memory,t->execution.stack); t->execution.stack=0;
        t->phase=IDLE; resume(t->pid,0);
    }
}

static void fs_result_complete(struct thread *t,long status) {
    /* The notification can queue behind a table owner admitting this peer.
     * Drain its requirements here, before returning to either continuation. */
    if (t->descriptors.deferred_selector
            && selector_synchronize(t,MD_TASK_CALL_EXIT,status,fs_result_complete)) return;
    pid_t pid=t->pid;
    int direct=t->fs.direct==DIRECT_ADMIT;
    long value;
    int delivered=buffer_result_take(t,&value);
    if (!delivered || (direct && delivered==MD_RESULT_INSTALLED)) {
        struct user_pt_regs regs;
        if (!registers(pid,&regs)) return;
        if (!delivered) value=(long)regs.regs[0];
        else if ((long)regs.regs[0]!=value) {
            regs.regs[0]=value;
            if (!set_registers(pid,&regs)) return;
        }
    }
    if (!direct) {
        if (!delivered && md_syscall_restarting(value)) {
            /* A group stop cancelled admission. Keep the completed open
             * and replace only its expired notification. */
            buffer_result_begin(t,0);
            buffer_result_replay(t); return;
        }
        t->phase=DISPATCHING; buffer_reply(t,value); return;
    }
    if (value==-EINTR || md_syscall_restarting(value)) {
        if (statistics) ++statistics->direct_retry;
        /* Retry only the cancelled publication under the signal shield. */
        buffer_result_begin(t,0);
        t->fs.direct=DIRECT_PREPARE_RESULT;
        if (save_signal_mask(t,&t->execution.mask,"direct-retry-mask")
                && shield(t) && skip(pid)) dispatch_with_stack(t);
        return;
    }
    CHECK(!buffer_cleanup(t)); t->fs.direct=DIRECT_NONE;
    t->phase=IDLE; resume(pid,0);
}

void fs_result_event(struct thread *t) {
    if (t->phase!=RESULT_REPLAY_ENTRY) { fs_result_complete(t,0); return; }
    /* Restore the original context before kernel seccomp so IP- and
     * argument-dependent rules see the guest call. */
    struct user_pt_regs scratch;
    if (!set_registers(t->pid,buffer_replay_visible(t,&scratch))) return;
    t->phase=RESULT_REPLAY_EXIT; resume(t->pid,0);
}

int fs_wait_exit(struct thread *t,pid_t pid) {
    if (t->phase==FILE_WAIT_ENTRY) {
        if (md_fs_buffer_open_ready(t->fs.call)) {
            wait_cancel_entry(t,FILE_WAITING);
            return 1;
        }
        if (!restore_mask(t)) return 1;
        t->phase=FILE_WAITING; resume(pid,0); return 1;
    }
    if (t->phase==FILE_WAITING) { file_wait_complete(t); return 1; }
    return 0;
}

int fs_export_exit(struct thread *t,pid_t pid) {
    if (t->phase == EXPORT_ENTRY) {
        t->phase = EXPORT_NOTIFY;
        resume(pid, 0); return 1;
    }
    if (t->phase == EXPORT_RETURN || t->phase == EXPORT_NOTIFY) {
        struct metadata_operation *op = &t->metadata;
        if (!registers(pid, &op->returned)) return 1;
        if (t->phase==EXPORT_RETURN && op->installed_fd>=0)
            op->returned.regs[0]=op->installed_fd;
        else if (t->phase == EXPORT_NOTIFY || (long)op->returned.regs[0] < 0)
            op->error = (int)op->returned.regs[0];
        /* A newer policy can complete the replay without notifying us,
         * even with ERRNO|0. Preserve that result and leave output alone. */
        if (t->phase == EXPORT_NOTIFY) op->copied = op->output_size;
        store_next(t); return 1;
    }
    return 0;
}

int fs_checkpoint(struct thread *t,uintptr_t checkpoint) {
    if (checkpoint == EXPORTED && (t->phase == EXPORTING || t->phase == PROC_OPENING)) {
        export_finish(t); return 1;
    }
    return 0;
}
