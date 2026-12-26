#define _GNU_SOURCE
#include "linux_abi.h"
#include "fd_native_pin.h"
#include "host_open.h"
#include "fs_buffer_service.h"
#include "directory_cursor.h"
#include "fs_buffer.h"
#include "fs_worker.h"
#include "fs_engine.h"
#include "fs_open_result.h"
#include "fs_continuation.h"
#include "task_resources.h"
#include "task_descriptor.h"
#include "fd_channel.h"
#include "fd_inbox.h"
#include "inode_watch.h"
#include "ofd_order.h"
#include "file_open_job.h"
#include "fifo_description.h"
#include "pty_events.h"
#include "exec_prepare.h"
#include "file_snapshot.h"
#include "ipc_credentials.h"
#include "shm_bridge.h"
#include "received_fds.h"
#include "ipc_received.h"
#include "ipc_capsule.h"
#include "descriptor_inode.h"
#include "proc_file.h"
#include "proc_paths.h"
#include "procfs_view.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/wait.h>
#include "task_wait.h"
#include <unistd.h>

/* A supervisor-owned request waits on exactly one source. Only resource
 * turns need a progress pass; other owners deliver explicit events. */
enum request_list { WAIT_TURN, ACTIVE, WAIT_CHILD, LIST_COUNT };
struct md_fs_buffer_service {
    struct md_fs_worker *worker;
    struct md_task_wait *wait;
    struct md_task_registry *tasks;
    struct md_resource_wakeup *wake;
    struct md_fs_buffer_request *requests[LIST_COUNT];
    struct md_ipc_capsules *capsules; /* filesystem worker until stop/join */
    md_control_factory control;
    md_control_query control_query;
    md_control_capture control_capture;
    md_exec_capture exec_capture;
    md_proc_path_capture path_capture;
    md_fs_descriptor_capture descriptor_capture;
    int silent_path_pin;
    void (*complete)(struct md_fs_buffer_request *, pid_t, int);
    int (*admit)(pid_t);
    int (*restricted)(pid_t);
};
void md_fs_buffer_admission(struct md_fs_buffer_service *s,int (*admit)(pid_t)) { s->admit=admit; }
void md_fs_buffer_restricted(struct md_fs_buffer_service *s,int (*restricted)(pid_t)) { s->restricted=restricted; }
void md_fs_buffer_descriptor_capture(struct md_fs_buffer_service *s,md_fs_descriptor_capture capture) {
    s->descriptor_capture=capture;
}
struct md_fs_buffer_request {
    struct md_fs_work work;
    struct md_fs_buffer_service *service;
    struct md_fs_buffer_request *next, **previous;
    struct md_interception_buffer buffer;
    struct md_fd_order files;
    struct md_fd_order proc_files;
    struct md_fs_order order;
    struct md_ofd_order cursor;
    int captured_only;
    int status_only;
    union {
        uint64_t pair_cookies[2];
        struct md_fs_result status_result;
        struct {
            struct stat identity;
            int reader;
        } watch;
    };
    int adopted;
    int restricted;
    int64_t position;
    struct md_fs_context context;
    enum { STATUS_NONE, STATUS_CAPTURING, STATUS_CAPTURED } status_capture;
    char status_path[64];
    struct md_fs_continuation *continuation;
    struct md_exec_preparation *execution;
    struct md_fs_buffer_frame *output;
    struct md_fs_request request;
    struct md_fs_buffer_open opened;
    struct md_open_job opening;
    struct md_task_wait_member wait_member;
    int opening_wait;
    int fifo_control;
    struct md_command_images images;
    struct md_exec_image *setid;
    struct md_fs_anchor *image_origin;
    struct md_fs_anchor *execfd_origin;
    struct md_program *proc_image;
    struct md_file_snapshot snapshot;
    enum { SNAPSHOT_NONE, SNAPSHOT_BEGIN, SNAPSHOT_APPEND, SNAPSHOT_FINISH, SNAPSHOT_COPY } snapshot_phase;
    int snapshot_waiting;
    size_t snapshot_size;
    struct md_fs_anchor *input[2];
    struct md_task_snapshot *root[2];
    struct md_program *proc_object[2];
    struct md_fd_object *reopened;
    struct md_fd_object *control_input;
    int control_descriptor;
    struct md_landlock_policy *landlock;
    int captured[2];
    struct md_received_fds *received;
    struct md_received_fds *expanded;
    unsigned received_count;
    struct md_fd_channel *export;
    int channel_checking;
    struct md_fd_channel_capture export_capture;
    unsigned export_mask,export_pins;
    unsigned capture_mask;
    unsigned capture_active;
    int capturing;
    int export_number, exporting, export_confirmed, inbox;
    enum { WATCH_DIRECT, WATCH_CHECK, WATCH_EXPORT } watch_phase;
    pid_t actor;
    int submitted, error, executable;
    atomic_int cancelled;
    enum md_fs_receipt receipt;
    int reserved, delivered;
    int task_pending, task_started;
    char path[];
};
int md_fs_buffer_waiting_files(const struct md_fs_buffer_request *r) {
    return r && md_fd_order_state(&r->files)==MD_RESOURCE_ORDER_QUEUED;
}
static int retains_context(const struct md_fs_buffer_request *r) {
    return r->request.operation==MD_FS_CHROOT
        || (r->request.operation==MD_FS_MOUNT && r->request.mode==MD_FS_MOUNT_PIVOT) || (r->request.operation==MD_FS_TASK_PATH
        && r->request.mode==MD_FS_TASK_FCHDIR);
}
void md_fs_buffer_open_release(struct md_fs_buffer_open *o) {
    md_fs_close_open(o->fd,&o->completion);
    if (o->source_parent) close((int)o->source_parent-1);
    md_fs_anchor_release(o->origin);
    md_fd_object_release(o->object);
    *o=(struct md_fs_buffer_open){.fd=-1};
}
struct md_fd_object *md_fs_buffer_open_object(const struct md_fs_buffer_open *o) {
    return o->object ? o->object : md_fs_anchor_object(o->origin);
}
unsigned md_fs_buffer_open_selectors(struct md_fs_buffer_open *o) {
    return o->selectors=md_fd_object_selectors(md_fs_buffer_open_object(o));
}
int md_fs_buffer_open_take(struct md_fs_buffer_request *r, struct md_fs_buffer_open *out) {
    if (!r || !out || out->fd>=0 || out->origin || out->object || out->source_parent) return -EINVAL;
    if (r->task_pending) return 0;
    if (r->opened.fd<0) return 0;
    *out=r->opened; r->opened=(struct md_fs_buffer_open){.fd=-1}; return 1;
}
static void detach(struct md_fs_buffer_request *r) {
    if (!r->previous) return;
    *r->previous=r->next;
    if (r->next) r->next->previous=r->previous;
}
static void track(struct md_fs_buffer_request *r,enum request_list list) {
    detach(r);
    r->previous=&r->service->requests[list];
    r->next=*r->previous;
    if (r->next) r->next->previous=&r->next;
    *r->previous=r;
}
static void dispose(struct md_fs_buffer_request *r) {
    detach(r);
    md_task_wait_untrack(r->service->wait,&r->wait_member);
    if (r->continuation) r->continuation->destroy(r->continuation);
    md_exec_preparation_destroy(r->execution);
    if (r->fifo_control>=0) close(r->fifo_control);
    if (r->control_descriptor>=0) close(r->control_descriptor);
    md_landlock_release(r->landlock);
    if (r->task_started) md_domain_set_cwd(r->context.task.fs,NULL);
    md_fd_channel_capture_cancel(&r->export_capture);
    if (r->inbox>=0) close(r->inbox);
    md_fs_order_release(&r->order);
    md_fd_order_release(&r->proc_files);
    md_fd_order_release(&r->files);
    md_ofd_order_release(&r->cursor);
    for (unsigned i=0;i<2;++i) {
        md_fs_anchor_release(r->input[i]);
        if (r->root[i]) { md_task_snapshot_release(r->root[i]); free(r->root[i]); }
        if (r->proc_object[i]) {
            if (r->proc_object[i]->fd>=0) close(r->proc_object[i]->fd);
            md_fs_anchor_release(r->proc_object[i]->origin);
            free(r->proc_object[i]);
        }
        if (r->captured[i]>=0) close(r->captured[i]);
    }
    md_fs_context_end(&r->context);
    md_fd_object_release(r->reopened);
    md_fd_object_release(r->control_input);
    md_received_fds_release(r->received);
    md_received_fds_release(r->expanded);
    md_fd_channel_release(r->export);
    md_fs_buffer_open_release(&r->opened);
    md_command_images_close(&r->images);
    md_exec_image_release(r->setid);
    md_fs_anchor_release(r->image_origin);
    md_fs_anchor_release(r->execfd_origin);
    if (r->proc_image) {
        if (r->proc_image->fd>=0) close(r->proc_image->fd);
        md_fs_anchor_release(r->proc_image->origin);
        free(r->proc_image);
    }
    md_file_snapshot_close(&r->snapshot);
    md_buffer_release(&r->buffer);
    free(r);
}
int md_fs_buffer_task_pending(const struct md_fs_buffer_request *r) {
    return r && r->task_pending;
}
int md_fs_buffer_task_start(struct md_fs_buffer_request *r) {
    if (!md_fs_buffer_task_pending(r) || r->request.operation!=MD_FS_TASK_PATH || r->task_started
            || md_fs_order_state(&r->order)!=MD_RESOURCE_ORDER_RUNNING) return -EINVAL;
    r->task_started=1; return 0;
}
int md_fs_buffer_task_finish(struct md_fs_buffer_request **owner, long result) {
    struct md_fs_buffer_request *r=owner ? *owner : NULL;
    if (!md_fs_buffer_task_pending(r) || result>0 || result < -4095) return -EINVAL;
    int error=0;
    if (!result && r->request.operation==MD_FS_SHM_CHANNEL) {
        error=md_shm_bridge_hello(r->captured[0],r->opened.fd,r->request.value,r->request.value_size);
    } else if (!result) {
        if (!r->task_started) return -EINVAL;
        error=md_domain_set_cwd(r->context.task.fs,
            md_domain_restricted(r->context.task.fs) ? NULL : r->opened.origin);
    }
    r->task_started=0; *owner=NULL; dispose(r); return error;
}
static int finish(struct md_fs_buffer_request *r, int delivered) {
    r->receipt=MD_FS_SETTLING; r->delivered=delivered;
    int error=md_fs_worker_submit(r->service->worker,&r->work);
    if (!error) r->submitted=1;
    return error;
}
enum md_fs_receipt md_fs_buffer_receipt(const struct md_fs_buffer_request *r) {
    return r ? r->receipt : MD_FS_NO_RECEIPT;
}
int md_fs_buffer_ack(struct md_fs_buffer_request *r, int copied) {
    if (!md_fs_buffer_ack_pending(r) || copied>0 || copied < -4095) return -EINVAL;
    return finish(r,!copied);
}
int md_fs_buffer_snapshot_pending(const struct md_fs_buffer_request *r) {
    return r && r->snapshot_waiting;
}
int md_fs_buffer_snapshot_advance(struct md_fs_buffer_request *r, int finish) {
    if (!md_fs_buffer_snapshot_pending(r)) return -EINVAL;
    if (!finish) {
        size_t size=r->output->snapshot.size;
        if (!size || size>sizeof(r->output->snapshot.data)) return -EINVAL;
        memcpy(r->path,r->output->snapshot.data,size);
        r->snapshot_size=size;
    }
    r->snapshot_phase=finish ? SNAPSHOT_FINISH : SNAPSHOT_APPEND;
    r->snapshot_waiting=0;
    int error=md_fs_worker_submit(r->service->worker,&r->work);
    if (!error) r->submitted=1;
    return error;
}
static int ready(struct md_fs_work *work) {
    struct md_fs_buffer_request *r=(void *)work;
    return r->cancelled || !r->service->admit || r->service->admit(r->actor);
}
static int export_begin(struct md_fs_buffer_request *);
static int complete(struct md_fs_work *work) {
    struct md_fs_buffer_request *r=(void *)work;
    r->submitted=0;
    if (r->receipt==MD_FS_SETTLING) r->receipt=MD_FS_SETTLED;
    if (!r->cancelled && !r->error && r->watch_phase==WATCH_EXPORT) {
        /* No reservation yet. Only now does this request need the actual
         * reader. Its slot is still ordered; the worker never saw its number. */
        r->watch_phase=WATCH_DIRECT;
        r->request.directory[0]=r->watch.reader;
        r->export_mask=1;
        r->error=export_begin(r);
        if (!r->error) return 0;
    }
    if (!r->cancelled && (r->opening_wait || r->capturing)) {
        r->service->complete(r,r->actor,0);
        return 0;
    }
    if (!r->cancelled && r->executable && r->error==MD_EXEC_CAPTURE_PROC && r->proc_image) {
        r->error=r->service->exec_capture
            ? r->service->exec_capture(r->actor,r->proc_image) : -EOPNOTSUPP;
        if (!r->error) {
            /* EVENT_WAIT: preparation resumes with the authorized image;
             * cancellation releases its ownership without a guest FD. */
            r->error=md_fs_worker_submit(r->service->worker,&r->work);
            if (!r->error) { r->submitted=1; return 0; }
        }
    }
    if (!r->cancelled && !r->error
            && (r->snapshot_phase==SNAPSHOT_BEGIN || r->snapshot_phase==SNAPSHOT_APPEND)) {
        /* EVENT_WAIT: the caller copies the next chunk or completes the file.
         * Task cancellation closes the construction FD outside its table. */
        r->snapshot_waiting=1;
        r->service->complete(r,r->actor,0);
        return 0;
    }
    if (r->request.operation==MD_FS_CHROOT || r->request.operation==MD_FS_MOUNT) {
        if (r->order.fs) {
            int error=md_fs_order_complete(&r->order);
            if (!r->error) r->error=error;
        }
        if (r->files.table) {
            int error=md_fd_order_complete(&r->files);
            if (!r->error) r->error=error;
        }
    }
    if (!r->cancelled && !r->error && r->opened.fd>=0
            && (r->request.operation==MD_FS_SHM_CHANNEL
                || (r->request.operation==MD_FS_TASK_PATH && r->request.mode==MD_FS_TASK_FCHDIR))) {
        /* EVENT_WAIT: native task completion; cancellation releases exact owners. */
        r->task_pending=1;
        r->service->complete(r,r->actor,0);
        return 0;
    }
    if (!r->cancelled && !r->error && r->opened.completion.kind && r->opened.completion.kind!=MD_OPEN_CALLER) {
        int error=md_open_job_start(&r->opening,r->opened.fd,r->request.flags,r->opened.completion);
        if (!error) {
            track(r,WAIT_CHILD);
            md_task_wait_track(r->service->wait,&r->wait_member,r->opening.pid);
            close(r->opened.fd); r->opened.fd=-1;
            if (r->opened.completion.kind==MD_OPEN_PIPE) r->fifo_control=r->opened.completion.control;
            r->opened.completion=(struct md_open_completion){0};
            r->opening_wait=1;
            r->service->complete(r,r->actor,0);
            return 0;
        }
        r->error=error;
    }
    if (r->reserved && r->receipt==MD_FS_NO_RECEIPT) {
        if (r->cancelled) {
            /* The reply was never offered to the task. Restore its records. */
            if (!finish(r,0)) return 0;
        } else {
            r->receipt=MD_FS_COPYING;
            r->service->complete(r,r->actor,r->error);
            return 0;
        }
    }
    if (!r->cancelled) r->service->complete(r,r->actor,r->error);
    dispose(r); return 0;
}
/* Worker dispatch has already admitted its completion. Only a result that
 * originated on the supervisor needs to check readiness here. */
static int complete_direct(struct md_fs_buffer_request *r) {
    if (ready(&r->work)) return complete(&r->work);
    r->submitted=1;
    md_fs_worker_publish(r->service->worker,&r->work);
    return 0;
}
int md_fs_buffer_children(const struct md_fs_buffer_service *s) {
    return s && s->requests[WAIT_CHILD];
}
int md_fs_buffer_open_waiting(const struct md_fs_buffer_request *r) {
    return r && r->opening_wait;
}
int md_fs_buffer_open_ready(const struct md_fs_buffer_request *r) {
    return md_fs_buffer_open_waiting(r) && !r->opening.pid;
}
int md_fs_buffer_open_interrupt(struct md_fs_buffer_request *r) {
    if (!md_fs_buffer_open_waiting(r)) return -EINVAL;
    return r->opening.pid ? md_open_job_interrupt(&r->opening) : 0;
}
int md_fs_buffer_open_interrupted(const struct md_fs_buffer_request *r) {
    return md_fs_buffer_open_ready(r) && r->output->reply.result.error==-EINTR;
}
int md_fs_buffer_open_resume(struct md_fs_buffer_request *r) {
    if (!md_fs_buffer_open_ready(r)) return -EINVAL;
    r->opening_wait=0;
    /* A task checkpoint can precede delivery of a deferred child event.
     * Its queued completion still owns both the reply and request lifetime. */
    if (r->submitted) return 0;
    return complete_direct(r);
}
int md_fs_buffer_child(struct md_fs_buffer_service *s, pid_t pid, int status) {
    if (!s) return 0;
    struct md_fs_buffer_request *r=s->requests[WAIT_CHILD];
    while (r && r->opening.pid!=pid) r=r->next;
    if (!r) return 0;
    if (!WIFEXITED(status) && !WIFSIGNALED(status)) return -EPROTO;
    md_task_wait_untrack(s->wait,&r->wait_member);
    track(r,ACTIVE);
    struct md_open_observation observation={0};
    int result=md_open_job_finish(&r->opening,status,&observation);
    if (result>=0) {
        r->opened.fd=result;
        if (!r->cancelled && observation.initial_reader) {
            r->opened.object=md_fifo_description_new(r->opened.origin,result,r->fifo_control,observation.writers);
            if (!r->opened.object) result=-errno;
            else r->output->reply.result.selectors=md_fs_buffer_open_selectors(&r->opened);
        }
    }
    if (r->fifo_control>=0) { close(r->fifo_control); r->fifo_control=-1; }
    if (result<0) {
        if (r->opened.fd>=0) { close(r->opened.fd); r->opened.fd=-1; }
        r->output->reply.result.error=result;
        r->output->transfer=MD_FS_BUFFER_NO_FD;
    }
    complete_direct(r);
    return 1;
}
static void submit(struct md_fs_buffer_request *r, int error) {
    if (r->files.table && r->watch_phase!=WATCH_CHECK) {
        int released=md_fd_order_complete(&r->files);
        if (!error) error=released;
    }
    if (!error) error=md_fs_worker_submit(r->service->worker,&r->work);
    if (error) { r->error=error; complete_direct(r); }
    else r->submitted=1;
}
int md_fs_buffer_export_pending(const struct md_fs_buffer_request *r) {
    return r && (r->exporting || r->channel_checking);
}
int md_fs_buffer_export_install(struct md_fs_buffer_request *r,const struct md_fd_channel_gate *gate) {
    if (!r || !r->exporting || !r->export
            || md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING) return -EPERM;
    return md_fd_channel_admit_input(&r->export,r->files.table,&r->export_number,&r->export_confirmed,
        gate,&r->export_capture);
}
struct md_fd_order *md_fs_buffer_export_sources(struct md_fs_buffer_request *r,
        int numbers[2],unsigned *count) {
    if (!r || !r->exporting) return NULL;
    *count=0;
    for (unsigned i=0;i<2;++i)
        if (r->export_mask&(1U<<i)) numbers[(*count)++]=r->request.directory[i];
    return &r->files;
}
static void export_received(struct md_fs_buffer_request *r,int *fds,unsigned *count) {
    unsigned index=0;
    for (unsigned i=0;i<2;++i)
        if (r->export_mask&(1U<<i)) r->request.directory[i]=r->captured[i]=fds[index++];
    *count=0;
}
void md_fs_buffer_export_received(struct md_fs_buffer_request *r,int error,struct md_received_fds *received) {
    r->exporting=0;
    if (r->inbox>=0) { close(r->inbox); r->inbox=-1; }
    md_fd_channel_capture_cancel(&r->export_capture);
    if (!error) export_received(r,received->fds,&received->count);
    md_received_fds_release(received);
    submit(r,error);
}
int md_fs_buffer_export_sent(struct md_fs_buffer_request *r, int error) {
    if (!r || !r->exporting || error>0 || error < -4095) return -EINVAL;
    r->exporting=0;
    if (r->inbox>=0) {
        if (error) close(r->inbox);
        else {
            int fd=md_fd_inbox_take(r->inbox,r->context.peer);
            if (fd<0) error=fd;
            else r->request.directory[0]=r->captured[0]=fd;
        }
        r->inbox=-1;
        submit(r,error); return 0;
    }
    struct md_fd_channel_input message;
    int received=md_fd_channel_capture_finish(&r->export_capture,&message);
    if (!error) error=received;
    if (!error) export_received(r,message.fd,&message.count);
    md_fd_channel_input_close(&message);
    submit(r,error); return 0;
}
static int export_begin(struct md_fs_buffer_request *r) {
    r->export_confirmed=0;
    int error=md_fd_origins_channel(r->files.table,&r->export_number,&r->export);
    if (error==-ESTALE) {
        error=md_fd_origins_channel_candidate(r->files.table,&r->export_number,&r->export);
        if (error) return error;
        r->channel_checking=1;
        r->output->channel.number=r->export_number;
        r->output->channel.observation=(struct md_fd_channel_observation){0};
        r->service->complete(r,r->actor,MD_FS_BUFFER_CHANNEL_CHECK);
        return 0;
    }
    /* A proc cursor must not discover its transport on rewind. A single
     * input to open must not occupy the result slot. Observations and
     * reads of received watches must likewise leave no transport behind. */
    if (!error && !r->export && r->export_mask==1 &&
            (md_fs_operation_slot_open(r->request.operation)
                || (md_fs_operation_cursor(r->request.operation) && !md_fs_anchor_stored_directory(r->input[0]))
                || r->request.operation==MD_FS_IPC || r->request.operation==MD_FS_IPC_PEER
                || r->request.operation==MD_FS_WATCH_READ || r->request.operation==MD_FS_WATCH_CONTAINS
                || r->request.operation==MD_FS_WATCH_BYTES || r->request.operation==MD_FS_WATCH_REMOVE
                || r->export_pins)) {
        r->inbox=md_fd_inbox_open(&r->output->inbox.name);
        if (r->inbox<0) return r->inbox;
        r->output->inbox.recipient=getpid();
        r->output->input.base[0]=r->request.directory[0];
        r->exporting=1;
        r->service->complete(r,r->actor,MD_FS_BUFFER_ONESHOT_EXPORT);
        return 0;
    }
    if (!error && !r->export) error=md_fd_channel_new(&r->export);
    if (error) return error;
    error=md_fd_channel_capture_begin(r->export,r->context.peer,
        !!(r->export_mask&1)+!!(r->export_mask&2),&r->export_capture);
    if (error) return error;
    r->output->export.request=r->export_capture.request;
    r->output->export.mask=r->export_mask;
    r->output->export.number=r->export_number;
    /* A proc operand initially has base -1. Only publish actual guest slots
     * selected for export under this turn, never a worker's captured FD. */
    for (unsigned i=0;i<2;++i)
        if (r->export_mask&(1U<<i)) r->output->input.base[i]=r->request.directory[i];
    r->exporting=1;
    /* EVENT_WAIT: caller exports the selected inputs then acknowledges send;
     * task death drains/discards its queue entry and releases the table turn. */
    r->service->complete(r,r->actor,MD_FS_BUFFER_EXPORT);
    return 0;
}
int md_fs_buffer_capture_pending(const struct md_fs_buffer_request *r) {
    return r && r->capturing;
}
int md_fs_buffer_inspects_dentry(const struct md_fs_buffer_request *r) {
    return r && (r->request.operation==MD_FS_FSTAT || r->request.operation==MD_FS_ACCESS);
}
int md_fs_buffer_capture_start(struct md_fs_buffer_request *r) {
    if (!r || r->capturing!=1 || r->cancelled) return -EINVAL;
    if (r->status_capture!=STATUS_CAPTURING && !(r->continuation && r->continuation->task_input)
            && (md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING
                || md_fs_order_state(&r->order)!=MD_RESOURCE_ORDER_RUNNING)) return -EINVAL;
    r->capturing=2; return 0;
}
int md_fs_buffer_capture_target(const struct md_fs_buffer_request *r, struct md_fs_task_capture *out,int *metadata,size_t *directory_limit,
        struct md_fs_task_subject *subject) {
    if (!r || !r->capturing || !out) return -EINVAL;
    if (metadata) *metadata=0;
    if (directory_limit) *directory_limit=0;
    if (subject) *subject=(struct md_fs_task_subject){0};
    if (r->status_capture==STATUS_CAPTURING) {
        *out=(struct md_fs_task_capture){r->status_path,O_CLOEXEC}; return 0;
    }
    if (r->continuation && r->continuation->task_input) {
        *out=r->continuation->task_input->request;
        if (subject) *subject=r->continuation->task_input->subject;
        if (metadata) *metadata=1;
        if (directory_limit) *directory_limit=r->continuation->task_input->directory_limit;
        return out->path ? 0 : -EINVAL;
    }
    if (!r->capture_mask) return -EINVAL;
    *out=r->request.capture[r->capture_mask&1 ? 0 : 1];
    return out->path ? 0 : -EINVAL;
}
/* A proc alias is not a silent substitute for an exported FD on all hosts.
 * Test a private inode, never a guest file. Unknown means use real export. */
static int probe_silent_path_pin(void) {
    int fd=memfd_create("shroot-path-probe",MFD_CLOEXEC);
    if (fd<0) return 0;
    int watch=inotify_init1(IN_CLOEXEC|IN_NONBLOCK);
    char path[64]; md_descriptor_path(path,0,(unsigned)fd);
    int quiet=0;
    if (watch>=0 && inotify_add_watch(watch,path,IN_OPEN|IN_CLOSE_NOWRITE)>=0) {
        int pin=open(path,O_PATH|O_CLOEXEC);
        if (pin>=0) {
            close(pin);
            struct inotify_event event;
            quiet=read(watch,&event,sizeof(event))<0 && errno==EAGAIN;
        }
    }
    if (watch>=0) close(watch);
    close(fd);
    return quiet;
}
static int slot_can_pin(struct md_fs_buffer_request *r,unsigned index) {
    const struct md_fs_request *q=&r->request;
    const struct md_fs_anchor *origin=q->origin[index];
    switch (q->operation) {
    case MD_FS_FSTAT: case MD_FS_READLINK:
        if (!origin || md_fs_anchor_fd(origin)>=0) break;
        /* fall through */
    case MD_FS_REOPEN: case MD_FS_PATH: case MD_FS_STATFS:
        if (!md_fs_anchor_regular_slot(origin)) return 0;
        break;
    default:
        return 0;
    }
    /* The supervisor serializes fallback capture for this service. */
    if (!r->service->silent_path_pin)
        r->service->silent_path_pin=probe_silent_path_pin() ? 1 : -1;
    if (r->service->silent_path_pin>0) return 1;
    r->export_pins|=1U<<index;
    return 0;
}
static int capture_slot(struct md_fs_buffer_request *r,unsigned index,int number,int *process) {
    int fd=r->service->descriptor_capture ? r->service->descriptor_capture(r->actor,&r->files,number)
        : md_task_descriptor_copy(r->actor,number,process);
    if (fd<0 && md_task_descriptor_needs_export(fd) && slot_can_pin(r,index)) {
        /* The caller's table turn still authenticates this slot. A regular
         * file reopen needs the inode, not the old OFD or a guest channel
         * occupying the last free result slot. Retain export on proc denial. */
        int pin=md_task_descriptor_pin(r->actor,number);
        if (pin>=0) return pin;
    }
    return fd;
}
static int observe_watch(struct md_fs_buffer_request *r,int number) {
    struct md_fs_request *q=&r->request;
    if ((!md_fs_watch_observes(q->operation) && q->operation!=MD_FS_WATCH_READ)
            || r->input[0] || !md_fd_origins_exclusive(&r->files)
            || md_task_descriptor_stat(r->actor,number,&r->watch.identity)) return 0;
    q->directory[0]=-1;
    if (q->operation==MD_FS_WATCH_READ) {
        r->watch_phase=WATCH_CHECK;
        r->watch.reader=number;
    } else q->watch_stat=&r->watch.identity;
    return 1;
}
static void capture_next(struct md_fs_buffer_request *,int);
static void capture_begin(struct md_fs_buffer_request *r) {
    unsigned first=r->capture_mask&1 ? 0 : 1;
    r->capture_active=1U<<first;
    if (r->capture_mask==3 && r->request.capture[0].flags==r->request.capture[1].flags
            && !strcmp(r->request.capture[0].path,r->request.capture[1].path)) r->capture_active=3;
    r->capturing=1;
    if (r->capture_active==3 && !r->request.origin[first]) first=1;
    if (r->request.origin[first] && md_fs_anchor_fd(r->request.origin[first])<0) {
        /* The proc owner authorized this slot, but no private pin holds the
         * inode. Capture under its own turn, never waiting on a peer table
         * while holding the caller's. Both active operands name the same slot. */
        const char *path=r->request.capture[first].path;
        struct md_proc_path p=md_proc_path_for(path,r->context.task.tid,r->context.task.tgid);
        struct md_task_snapshot target={0};
        int error=md_task_registry_read(r->service->tasks,p.process,0,&target);
        /* In /proc/PID/task/TID, a local TID alone does not prove that the
         * prefix belongs to its thread group. Let proc resolve other prefixes. */
        int local=!error && target.tgid==r->context.task.tgid
            && target.files==r->context.task.files && target.files==r->files.table
            && (p.kind==MD_PROC_FD || md_proc_path_for(path,target.tid,target.tgid).kind==MD_PROC_FD);
        if (!error && target.files!=r->files.table && r->files.table!=r->context.task.files)
            error=-ESTALE;
        if (!error && target.files!=r->files.table) {
            int ready=md_fd_order_begin(target.files,&r->proc_files,NULL);
            error=ready>0 ? md_fd_order_start(&r->proc_files) : ready<0 ? ready : -EAGAIN;
        }
        for (unsigned i=0;i<2 && !error;++i) if ((r->capture_active&(1U<<i)) && r->request.origin[i]
                && !md_fd_origins_matches_native(target.files,p.descriptor,r->request.origin[i])) error=-ESTALE;
        md_task_snapshot_release(&target);
        if (error) { md_fs_buffer_capture_finish(r,-1,error,NULL,NULL,0); return; }
        if (local) {
            if ((r->request.capture[first].flags&O_DIRECTORY) && md_fs_anchor_kind(r->request.origin[first])!=S_IFDIR) {
                md_fs_buffer_capture_finish(r,-1,-ENOTDIR,NULL,NULL,0); return;
            }
            int process=-1;
            int fd=capture_slot(r,first,p.descriptor,&process);
            md_task_descriptor_release(&process);
            if (!md_task_descriptor_needs_export(fd)) {
                md_fs_buffer_capture_finish(r,fd,fd<0 ? fd : 0,NULL,NULL,0);
                return;
            }
            for (unsigned i=0;i<2;++i) if (r->capture_active&(1U<<i)) {
                r->request.directory[i]=p.descriptor;
                r->request.capture[i]=(struct md_fs_task_capture){0};
            }
            r->export_mask|=r->capture_active;
            r->capturing=0;
            capture_next(r,0); return;
        }
        /* Even CLONE_FILES across processes is not proc access authority.
         * Keep the target turn while the caller opens the real proc path. */
    }
    r->service->complete(r,r->actor,0);
}
static void select_proc_origin(struct md_fs_buffer_request *r,unsigned index,struct md_fs_anchor *origin) {
    r->request.origin[index]=origin;
    int fd=md_fs_anchor_fd(origin);
    if (fd<0) return;
    r->request.directory[index]=fd;
    r->request.capture[index]=(struct md_fs_task_capture){0};
    r->capture_mask&=~(1U<<index);
}
static int fdinfo_subject(struct md_fs_request *q) {
    if (q->operation!=MD_FS_FDINFO || !q->capture[0].path) return 0;
    struct md_proc_path file=md_proc_path_for(q->capture[0].path,0,0);
    if (file.foreign_kind!=MD_PROC_FDINFO || *file.tail) return -EINVAL;
    if (q->capture[1].path) {
        struct md_proc_path target=md_proc_path_for(q->capture[1].path,0,0);
        if (target.foreign_kind!=MD_PROC_FD || *target.tail || file.process!=target.process
                || file.descriptor!=target.descriptor) return -EINVAL;
    } else if (file.process!=q->actor || file.descriptor!=q->directory[1]) return -EINVAL;
    q->fdinfo_slot.task=file.process; q->fdinfo_slot.number=file.descriptor;
    return 0;
}
static int fdinfo_capture_target(struct md_fs_buffer_request *r) {
    if (!r->request.fdinfo_slot.task || r->capture_active!=1 || r->capture_mask!=3
            || !md_fs_anchor_carrier_kind(r->control_input)) return 0;
    /* The caller has opened the actual fdinfo and control_capture authorized
     * this subject. Only metadata is needed: the anchor of a single native
     * carrier identifies its inode, not its open-description state. Flags,
     * offset and driver fields always come from the captured proc record.
     * Never wait on a peer table while holding the caller's turn. */
    struct md_fd_origins *table=NULL;
    if (md_task_registry_files(r->service->tasks,r->request.fdinfo_slot.task,0,&table)) return 0;
    struct md_fd_order peer={0},*turn=&r->files;
    int error=0;
    if (table!=turn->table) {
        turn=&peer;
        int ready=md_fd_order_begin(table,turn,NULL);
        if (ready<0) { error=ready; goto done; }
        if (!ready || (error=md_fd_order_start(turn))) {
            int cancelled=md_fd_order_cancel(turn);
            if (!error) error=cancelled;
            goto done;
        }
    }
    struct md_fd_native native;
    if (md_fd_origins_native(turn,r->request.fdinfo_slot.number,&native)
            && md_fs_anchor_object(native.origin)==r->control_input) {
        r->request.directory[1]=md_fs_anchor_fd(native.origin);
        r->request.origin[1]=native.origin;
        r->request.fdinfo_slot.native_origin=1;
        r->request.capture[1]=(struct md_fs_task_capture){0};
        r->capture_mask&=~2U;
    }
    if (peer.table) error=md_fd_order_complete(&peer);
done:
    md_fd_origins_unpin(table);
    return error;
}
int md_fs_buffer_capture_finish(struct md_fs_buffer_request *r, int descriptor, int error,const struct stat *metadata,
        void *directory,size_t directory_size) {
    if (!r || !r->capturing || error>0 || error < -4095 || (!error && descriptor<0)) {
        free(directory);
        if (descriptor>=0) close(descriptor);
        return -EINVAL;
    }
    r->capturing=0;
    if (r->cancelled) {
        free(directory);
        if (descriptor>=0) close(descriptor);
        dispose(r); return 0;
    }
    if (r->proc_files.table) {
        int released=md_fd_order_release(&r->proc_files);
        if (!error) error=released;
    }
    struct md_fs_task_input *input=r->continuation ? r->continuation->task_input : NULL;
    if (directory && input && !input->completed && !error && directory_size<=input->directory_limit) {
        input->directory=directory; input->directory_size=directory_size;
    } else {
        if (directory && !error) error=-EPROTO;
        free(directory);
    }
    if (r->status_capture==STATUS_CAPTURING) {
        r->status_capture=STATUS_CAPTURED;
        if (!error) error=md_task_snapshot_status_install(&r->context.task,descriptor);
        else if (descriptor>=0) close(descriptor);
        submit(r,error); return 0;
    }
    if (input) {
        if (input->completed) { if (descriptor>=0) close(descriptor); return -EPROTO; }
        if (!error && !metadata) error=-EPROTO;
        if (metadata) input->metadata=*metadata;
        input->descriptor=descriptor; input->error=error; input->completed=1;
        submit(r,0); return 0;
    }
    if (!error) error=fdinfo_capture_target(r);
    if (!error) {
        int owned=0;
        for (unsigned i=0;i<2;++i) if (r->capture_active&(1U<<i)) {
            r->request.directory[i]=descriptor;
            r->request.capture[i]=(struct md_fs_task_capture){0};
            if (!owned) { r->captured[i]=descriptor; owned=1; }
        }
        if (!owned) { close(descriptor); error=-EPROTO; }
    } else if (descriptor>=0) close(descriptor);
    capture_next(r,error);
    return 0;
}
static void capture_next(struct md_fs_buffer_request *r,int error) {
    r->capture_mask&=~r->capture_active;
    r->capture_active=0;
    if (!error && r->capture_mask) { capture_begin(r); return; }
    int released=retains_context(r) ? 0 : md_fs_order_complete(&r->order);
    if (!error) error=released;
    if (!error && r->export_mask) {
        error=export_begin(r);
        if (!error) return;
    }
    submit(r,error);
}
int md_fs_buffer_channel_observed(struct md_fs_buffer_request *r) {
    if (!r || !r->channel_checking || md_fd_order_state(&r->files)!=MD_RESOURCE_ORDER_RUNNING) return -EINVAL;
    int error=md_fd_channel_resolve(r->export,r->files.table,r->export_number,&r->output->channel.observation);
    md_fd_channel_release(r->export); r->export=NULL; r->export_number=-1;
    r->channel_checking=0;
    if (!error) error=export_begin(r);
    if (error) submit(r,error);
    return 0;
}
static int inspect_received(struct md_fs_buffer_request *r) {
    int indices[MD_FD_RECEIPT_MAX]; memcpy(indices,r->path,r->received_count*sizeof(*indices));
    return md_ipc_received_message(&r->service->capsules,&r->context,r->received,
        indices,r->received_count,&r->output->received_message,&r->expanded);
}
int md_fs_buffer_inspect_take(struct md_fs_buffer_request *r, struct md_received_fds **out) {
    if (!r || !out || *out) return -EINVAL;
    if (!r->received) return 0;
    if (r->submitted || r->error) return -EINVAL;
    *out=r->expanded; r->expanded=NULL; return 1;
}
static int control_open(void *context,const struct md_control_file_ops *ops,void *data,
        const struct md_identity *identity,int flags,struct md_fs_anchor *origin) {
    struct md_fs_buffer_request *r=context;
    if (!r->service->control) return -EOPNOTSUPP;
    if (r->opened.object) return -EBUSY;
    const struct md_control_opener opener={.identity=identity,.network=r->context.task.network};
    r->opened.object=r->service->control(ops,data,&opener,flags,origin,&r->control_descriptor);
    return r->opened.object ? 0 : -errno;
}
void md_fs_buffer_control_factory(struct md_fs_buffer_service *s,md_control_factory factory) {
    s->control=factory;
}
void md_fs_buffer_control_query(struct md_fs_buffer_service *s,md_control_query query) {
    s->control_query=query;
}
void md_fs_buffer_control_capture(struct md_fs_buffer_service *s,md_control_capture capture) {
    s->control_capture=capture;
}
void md_fs_buffer_exec_capture(struct md_fs_buffer_service *s,md_exec_capture capture) {
    s->exec_capture=capture;
}
void md_fs_buffer_path_capture(struct md_fs_buffer_service *s,md_proc_path_capture capture) {
    s->path_capture=capture;
}
static int resolve_proc_objects(struct md_fs_buffer_request *r) {
    for (unsigned i=0;i<2;++i) if (r->proc_object[i]) {
        struct md_program *image=r->proc_object[i];
        if (image->fd>=0) {
            r->captured[i]=image->fd; image->fd=-1;
            r->input[i]=image->origin; image->origin=NULL;
        } else {
            struct md_fs_request q={.actor=r->context.actor,.peer=r->context.peer,.operation=MD_FS_OPEN_OBJECT,
                .directory={-1,-1},.path={image->identity.object,NULL},.flags=O_PATH|O_CLOEXEC};
            struct md_fs_output out={.origin=&r->input[i]};
            struct md_fs_result result;
            md_fs_context_execute(&r->context,&q,&result,&out);
            int fd=md_fs_take_ready(&result,-EPROTO);
            if (fd<0) return fd;
            r->captured[i]=fd;
        }
        r->request.directory[i]=r->captured[i];
        r->request.origin[i]=r->input[i];
        free(image); r->proc_object[i]=NULL;
    }
    for (unsigned i=0;i<2;++i) if (r->root[i]) {
        int error=md_fs_context_root(&r->context,r->root[i],&r->input[i]);
        if (error) return error;
        r->request.origin[i]=r->input[i];
        r->request.directory[i]=md_fs_anchor_fd(r->input[i]);
        md_task_snapshot_release(r->root[i]); free(r->root[i]); r->root[i]=NULL;
    }
    return 0;
}
static void prepare_open(struct md_fs_buffer_request *,struct md_filesystem *);
static int continuation_ready(struct md_fs_work *work) {
    struct md_fs_buffer_request *r=(void *)work;
    int ready=atomic_load(&r->cancelled) ? -ECANCELED : r->execution ? md_exec_preparation_ready(r->execution)
        : r->continuation->ready(r->continuation);
    if (ready<=0 || !retains_context(r)) return ready;
    /* The worker owns the request until publication. Reacquire only after the
     * daemon's reply; a daemon sharing CLONE_FS must be free to answer first. */
    if (!r->order.fs) {
        int error=md_fs_order_begin(r->context.task.fs,&r->order,md_fs_worker_wakeup(r->service->worker));
        if (error<=0) return error;
    }
    if (md_fs_order_state(&r->order)!=MD_RESOURCE_ORDER_READY) return 0;
    int error=md_fs_order_start(&r->order);
    return error ? error : ready;
}
static int execute_context(struct md_fs_buffer_request *r,struct md_fs_result *result,struct md_fs_output *output) {
    struct md_fs_continuation *previous=r->continuation;
    output->continuation=&r->continuation;
    output->task_capture=r->output!=NULL;
    if (previous) md_fs_context_resume(&r->context,previous,result,output);
    else md_fs_context_execute(&r->context,&r->request,result,output);
    if (result->requires_task_capture && !r->output) {
        r->error=MD_FS_BUFFER_NEEDS_TASK; return 1;
    }
    if (result->requires_task_status && r->output && !previous && r->status_capture==STATUS_NONE) {
        /* Admission has not touched the filesystem. Retain the exact task and
         * operands while obtaining a native handle from its own thread group. */
        snprintf(r->status_path,sizeof(r->status_path),"/proc/%d/status",r->actor);
        r->status_capture=STATUS_CAPTURING; r->capturing=1;
        return 0;
    }
    if (md_fs_continuation_pending(previous,&r->continuation,result)) {
        if (r->order.fs) {
            int error=md_fs_order_complete(&r->order);
            if (error) { r->error=error; return 0; }
        }
        if (r->continuation->task_input && !r->continuation->task_input->completed) r->capturing=1;
        else r->work.await=continuation_ready;
        return 0;
    }
    return 1;
}
static int cursor_ready(struct md_fs_work *work) {
    struct md_fs_buffer_request *r=(void *)work;
    if (atomic_load(&r->cancelled)) return -ECANCELED;
    if (md_ofd_order_state(&r->cursor)!=MD_RESOURCE_ORDER_READY) return 0;
    int error=md_ofd_order_start(&r->cursor);
    return error ? error : 1;
}
/* The blocked caller alone keeps this slot open. An identity can decide an
 * empty read or native fallback, never consume the queue's readiness byte. */
static void check_watch_reader(struct md_fs_buffer_request *r) {
    const struct md_fs_request probe={.actor=r->actor,.peer=r->context.peer,
        .operation=MD_FS_WATCH_BYTES,.flags=MD_FS_WATCH_PROBE,
        .directory={-1,-1},.watch_stat=&r->watch.identity};
    struct md_fs_result result;
    md_fs_context_execute(&r->context,&probe,&result,NULL);
    if (!result.error && result.position) { r->watch_phase=WATCH_EXPORT; return; }
    if (!result.error) result.error=-EAGAIN;
    r->output->reply.result=result;
    r->output->reply.delivery=MD_FS_REPLIED;
}
static void run(struct md_fs_work *work, struct md_filesystem *fs, int error) {
    struct md_fs_buffer_request *r=(void *)work;
    r->error=error;
    if (error) {
        if (r->continuation) { r->continuation->destroy(r->continuation); r->continuation=NULL; }
        md_exec_preparation_destroy(r->execution); r->execution=NULL;
        return;
    }
    if (r->adopted) {
        r->adopted=0;
        prepare_open(r,fs); return;
    }
    if (r->receipt==MD_FS_SETTLING) {
        if (r->request.operation==MD_FS_GETDENTS) {
            if (r->delivered) r->error=md_directory_seek_exact(r->captured[0],r->position);
        } else r->error=md_inode_watch_complete(fs->store,r->captured[0],r->delivered);
        r->reserved=0;
        return;
    }
    if (md_fs_operation_cursor(r->request.operation) && !r->cursor.owner) {
        /* Only the worker can execute an unreserved seek immediately. A
         * supervisor-side lookup would race readers admitted before run(). */
        int ready=md_ofd_order_begin(fs->cursors,r->captured[0],
            r->request.operation==MD_FS_GETDENTS,&r->cursor,fs->wakeup);
        if (ready<0) { r->error=ready; return; }
        if (!ready) { work->await=cursor_ready; return; }
        if (r->cursor.owner) {
            r->error=md_ofd_order_start(&r->cursor);
            if (r->error) return;
        }
    }
    r->context.filesystem=fs;
    r->error=resolve_proc_objects(r);
    if (r->error) return;
    if (r->received) { r->error=inspect_received(r); return; }
    if (r->snapshot_phase==SNAPSHOT_BEGIN || r->snapshot_phase==SNAPSHOT_COPY) {
        r->error=md_file_snapshot_begin(&r->snapshot,fs->store,r->snapshot.flags);
        if (!r->error && r->snapshot_phase==SNAPSHOT_COPY) {
            int fd=md_file_snapshot_finish(&r->snapshot,r->path,r->snapshot_size);
            if (fd<0) r->error=fd;
            else { r->opened.fd=fd; r->opened.flags=r->snapshot.flags; }
        }
        return;
    }
    if (r->snapshot_phase==SNAPSHOT_APPEND) {
        r->error=md_file_snapshot_append(&r->snapshot,r->path,r->snapshot_size);
        return;
    }
    if (r->status_only) {
        /* The walker still needs scratch space to report an unexecuted
         * provider boundary. Only its delegation marker leaves this worker. */
        char boundary[PATH_MAX];
        struct md_fs_output output={.data=boundary,.capacity=sizeof(boundary)};
        execute_context(r,&r->status_result,&output);
        return;
    }
    if (r->executable) {
        r->error=md_fs_command_prepare(&r->context,&r->request,&r->proc_image,&r->output->command,&r->images,
            &r->image_origin,&r->execfd_origin,&r->setid,&r->execution);
        if (r->error==MD_OPERATION_PENDING) { r->error=0; r->work.await=continuation_ready; }
        return;
    }
    struct md_fs_response *reply=&r->output->reply;
    if (r->reopened && !(r->request.flags&O_PATH)) {
        int mode=r->request.flags&MD_O_ACCMODE;
        r->error=md_descriptor_inode_access(r->reopened,&r->context.task.identity,
            mode==O_RDONLY ? R_OK : mode==O_WRONLY ? W_OK : R_OK|W_OK);
        if (r->error) return;
    }
    r->output->transfer=MD_FS_BUFFER_NO_FD;
    if (r->watch_phase==WATCH_CHECK) { check_watch_reader(r); return; }
    struct md_fs_output output={.data=reply->data,.capacity=sizeof(reply->data),
        .reopens_path=1,
        .caller_open=md_fs_worker_caller_open(r->service->worker,&r->request),
        .reserve_watch=r->request.operation==MD_FS_WATCH_READ,
        .directory_position=r->request.operation==MD_FS_GETDENTS ? &r->position : NULL,
        .origin=md_fs_operation_has_origin(r->request.operation) ? &r->opened.origin : NULL,
        .object=&r->opened.object,
        .slot_origin=md_fs_operation_slot_open(r->request.operation),
        .control=control_open,.control_context=r,.landlock=&r->landlock};
    if (md_fs_operation_value(r->request.operation)) {
        output.data=r->output->value; output.capacity=sizeof(r->output->value);
    }
    if (r->snapshot_phase==SNAPSHOT_FINISH) {
        int fd=md_file_snapshot_finish(&r->snapshot,NULL,0);
        if (fd<0) { r->error=fd; return; }
        reply->result=(struct md_fs_result){.fd=fd};
        md_fs_context_capture_result(&r->context,&reply->result,&r->opened.origin);
        r->request.flags=r->snapshot.flags;
    } else if (!execute_context(r,&reply->result,&output)) return;
    r->reserved=(output.reserve_watch || output.directory_position)
        && !reply->result.error && !reply->result.host_path;
    r->opened.fd=reply->result.fd; reply->result.fd=-1;
    if (!reply->result.error && r->opened.fd>=0 && r->control_descriptor>=0) {
        close(r->opened.fd); r->opened.fd=r->control_descriptor; r->control_descriptor=-1;
    }
    r->opened.completion=reply->result.open_completion;
    reply->result.open_completion=(struct md_open_completion){0};
    prepare_open(r,fs);
}
static int named_link_source(struct md_fs_buffer_request *r,const struct stat *expected) {
    char path[PATH_MAX];
    int error=md_host_fd_name(r->opened.fd,path,sizeof(path));
    if (error) return error;
    char *name=strrchr(path,'/');
    if (path[0]!='/' || !name || !name[1]) return -EXDEV;
    *name++=0;
    int parent=open(*path ? path : "/",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (parent<0) return -errno;
    struct stat current;
    error=fstatat(parent,name,&current,AT_SYMLINK_NOFOLLOW) ? -errno
        : current.st_dev!=expected->st_dev || current.st_ino!=expected->st_ino ? -ESTALE : 0;
    if (!error) error=md_descriptor_at(r->output->source,sizeof(r->output->source),getpid(),parent,name);
    if (error) { close(parent); return error; }
    r->opened.source_parent=(unsigned)parent+1;
    r->output->source_verify=1;
    r->output->source_device=expected->st_dev;
    r->output->source_inode=expected->st_ino;
    return 0;
}
static void prepare_open(struct md_fs_buffer_request *r,struct md_filesystem *fs) {
    struct md_fs_response *reply=&r->output->reply;
    r->output->source_verify=0;
    if (r->opened.fd>=0) {
        /* Path producers write the string; the client also checks the bound. */
        r->output->source[sizeof(r->output->source)-1]=0;
        if (!r->error && !reply->result.error && r->opened.origin && !r->opened.object) {
            r->error=md_pty_events_open(&fs->pty_events,r->opened.fd,r->opened.origin,r->request.flags,
                &r->opened.completion,&r->opened.object);
            if (r->error) return;
        }
        if (r->reopened) {
            md_fs_anchor_release(r->opened.origin); r->opened.origin=NULL;
            md_fd_object_release(r->opened.object);
            r->opened.object=md_fd_object_retain(r->reopened);
        }
        reply->result.selectors=md_fs_buffer_open_selectors(&r->opened);
        if (r->request.operation==MD_FS_SOCKET_ADDRESS) {
            r->output->transfer=MD_FS_BUFFER_ANCHOR;
            r->output->source_flags=r->opened.flags=O_PATH|O_CLOEXEC;
            md_descriptor_path(r->output->source,getpid(),r->opened.fd);
            reply->delivery=MD_FS_REPLIED;
            return;
        }
        if (r->request.operation==MD_FS_SHM_CHANNEL) {
            r->output->transfer=MD_FS_BUFFER_TASK_SOCKET;
            reply->delivery=MD_FS_REPLIED;
            return;
        }
        if (r->request.operation==MD_FS_TASK_PATH) {
            if (r->opened.completion.kind) { r->error=-EPROTO; return; }
            r->opened.task_path=r->request.mode;
            r->output->transfer=MD_FS_BUFFER_TASK_PATH;
            md_descriptor_path(r->output->source,getpid(),r->opened.fd);
            reply->delivery=MD_FS_REPLIED;
            return;
        }
        r->opened.flags=md_fs_publication_flags(&r->request);
        if (r->request.operation==MD_FS_FSOPEN || r->request.operation==MD_FS_FSPICK) {
            /* Both return a sealed carrier for a userspace filesystem context.
             * Transfer that existing OFD; there is no native mount call to replay. */
            r->output->transfer=MD_FS_BUFFER_RIGHTS;
            reply->delivery=MD_FS_REPLIED;
            return;
        }
        if (r->opened.completion.kind==MD_OPEN_CALLER) {
            r->opened.flags=md_open_plan_path(r->output->source,(unsigned)getpid(),
                (unsigned)r->opened.fd,r->opened.flags,r->opened.completion.mode);
            r->output->source_flags=r->opened.flags;
            r->output->transfer=MD_FS_BUFFER_CALLER_OPEN;
            reply->delivery=MD_FS_REPLIED; return;
        }
        if (r->opened.completion.kind) {
            /* The worker retains the pin; ADDFD publishes the completed OFD. */
            r->output->transfer=MD_FS_BUFFER_ADDFD;
            reply->delivery=MD_FS_REPLIED;
            return;
        }
        int flags=fcntl(r->opened.fd,F_GETFL);
        if (flags<0) { r->error=-errno; return; }
        r->output->transfer=(flags&O_PATH) ? MD_FS_BUFFER_ANCHOR : MD_FS_BUFFER_ADDFD;
        if (!(flags&O_PATH)) {
            reply->delivery=MD_FS_REPLIED;
            return;
        }
        /* Path admission has already applied NOFOLLOW. Native providers may
         * normalize it while reopening a non-symlink pin; retain those flags
         * instead of forcing an SCM_RIGHTS transfer of that O_PATH result.
         * Android can permit metadata opens but deny file_receive for them. */
        if (!(flags&O_NOFOLLOW)) r->opened.flags&=~O_NOFOLLOW;
        r->output->source_flags=O_PATH|(r->opened.flags&(O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW));
        if (r->opened.flags&O_NOFOLLOW) {
            struct stat st;
            if (fstat(r->opened.fd,&st)) { r->error=-errno; return; }
            if (S_ISDIR(st.st_mode)) {
                md_open_plan_path(r->output->source,getpid(),r->opened.fd,r->output->source_flags,st.st_mode);
            } else {
                int source=md_inode_descriptor_source(fs->store,r->opened.fd,
                    r->output->source,sizeof(r->output->source),r->restricted);
                if (source) {
                    if (source==-EXDEV) {
                        /* Reopening a proc magic link would lose NOFOLLOW,
                         * including for non-links. Preserve the actual OFD. */
                        const char *link=S_ISLNK(st.st_mode)
                            ? md_procfs_static_link(r->opened.fd) : NULL;
                        if (link) snprintf(r->output->source,sizeof(r->output->source),"%s",link);
                        else if (S_ISLNK(st.st_mode)) {
                            /* SCM_RIGHTS can silently discard accessible host
                             * links. Pin their parent; the caller checks the
                             * opened inode before exposing a mutable name. */
                            int named=named_link_source(r,&st);
                            if (named) r->output->transfer=MD_FS_BUFFER_RIGHTS;
                        }
                        else r->output->transfer=MD_FS_BUFFER_RIGHTS;
                    }
                    else { r->error=source; return; }
                }
            }
        } else md_descriptor_path(r->output->source,getpid(),r->opened.fd);
    }
    reply->delivery=MD_FS_REPLIED;
}
struct md_fs_buffer_service *md_fs_buffer_service_new(struct md_fs_worker *worker,
        struct md_task_registry *tasks, struct md_resource_wakeup *wake, struct md_task_wait *wait,
        void (*callback)(struct md_fs_buffer_request *,pid_t,int)) {
    if (!worker || !tasks || !wake || !wait || !callback) return NULL;
    struct md_fs_buffer_service *s=calloc(1,sizeof(*s));
    if (s) *s=(struct md_fs_buffer_service){.worker=worker,.tasks=tasks,.wake=wake,.wait=wait,.complete=callback};
    return s;
}
void md_fs_buffer_service_destroy(struct md_fs_buffer_service *s) {
    if (!s) return;
    for (unsigned i=0;i<LIST_COUNT;++i)
        while (s->requests[i]) dispose(s->requests[i]);
    md_ipc_capsules_free(s->capsules);
    free(s);
}
static struct md_fs_buffer_request *request_new(struct md_fs_buffer_service *s,pid_t actor,size_t extra) {
    struct md_fs_buffer_request *r=calloc(1,sizeof(*r)+extra);
    if (!r) return NULL;
    atomic_init(&r->cancelled,0);
    r->work=(struct md_fs_work){.run=run,.complete=complete,.ready=ready};
    r->service=s; r->actor=actor; r->opened.fd=r->control_descriptor=r->fifo_control=r->inbox=-1;
    r->restricted=!s->restricted || s->restricted(actor);
    r->images=(struct md_command_images)MD_COMMAND_IMAGES_EMPTY;
    r->snapshot.fd=-1; r->captured[0]=r->captured[1]=-1;
    return r;
}
static int request_context(struct md_fs_buffer_request *r,struct md_guest_domain *fs) {
    int error=md_task_registry_read(r->service->tasks,r->actor,0,&r->context.task);
    if (error) return error;
    if (r->context.task.fs!=fs) return -ESTALE;
    r->request.peer=r->context.peer=r->context.task.tgid;
    return 0;
}
/* A single followed /proc/PID/fd/N has no input in the caller's table.
 * Queue on the table that can replace N, before acquiring CLONE_FS. This
 * selects an ordering domain only: capture still authorizes the target. */
static struct md_fd_origins *capture_table(struct md_fs_buffer_request *r) {
    const struct md_fs_request *q=&r->request;
    if (q->operation!=MD_FS_PATH || q->mode!=MD_FS_PATH_DISPLAY
            || q->directory[0]!=-1 || q->directory[1]!=-1 || r->capture_mask!=1
            || q->path[1] || !q->capture[0].path) return NULL;
    const struct md_fs_task_capture *capture=&q->capture[0];
    if ((capture->flags&(O_PATH|O_NOFOLLOW))!=O_PATH) return NULL;
    struct md_proc_path path=md_proc_path_for(capture->path,r->actor,r->context.task.tgid);
    if (path.foreign_kind!=MD_PROC_FD || *path.tail) return NULL;
    struct md_fd_origins *table=NULL;
    md_task_registry_files(r->service->tasks,path.process,0,&table);
    return table;
}
static int request_admit(struct md_fs_buffer_request *r,struct md_guest_domain *fs,
        struct md_fs_buffer_request **out) {
    int error=request_context(r,fs);
    if (!error) {
        struct md_fd_origins *target=r->capture_mask ? capture_table(r) : NULL;
        error=md_fd_order_begin(target ? target : r->context.task.files,&r->files,r->service->wake);
        if (target) md_fd_origins_unpin(target);
        if (error>0) error=0;
    }
    if (error) { dispose(r); return error; }
    track(r,WAIT_TURN); *out=r;
    return 0;
}
int md_fs_buffer_invoke_status(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        const struct md_fs_request *q,struct md_fs_buffer_request **out) {
    if (!s || !out || *out || !q || (q->operation!=MD_FS_UNLINK && q->operation!=MD_FS_RENAME
            && q->operation!=MD_FS_LINK && q->operation!=MD_FS_MKDIR)) return -EINVAL;
    size_t lengths[2]={0};
    for (unsigned i=0;i<2;++i) if (q->path[i]) {
        lengths[i]=strnlen(q->path[i],PATH_MAX)+1;
        if (lengths[i]>PATH_MAX) return -ENAMETOOLONG;
    }
    struct md_fs_buffer_request *r=request_new(s,actor,lengths[0]+lengths[1]);
    if (!r) return -ENOMEM;
    r->captured_only=r->status_only=1;
    r->request=(struct md_fs_request){.actor=actor,.operation=q->operation,.flags=q->flags,
        .mode=q->mode,.directory={q->directory[0],q->directory[1]},.attributes=q->attributes};
    size_t offset=0;
    for (unsigned i=0;i<2;++i) if (lengths[i]) {
        memcpy(r->path+offset,q->path[i],lengths[i]);
        r->request.path[i]=r->path+offset; offset+=lengths[i];
    }
    int error=md_fs_request_validate(&r->request);
    if (error) { dispose(r); return error; }
    return request_admit(r,fs,out);
}
const struct md_fs_result *md_fs_buffer_status_result(const struct md_fs_buffer_request *r) {
    return r && r->status_only ? &r->status_result : NULL;
}
static int submit_active(struct md_fs_buffer_request *r,struct md_fs_buffer_request **out) {
    track(r,ACTIVE);
    int error=md_fs_worker_submit(r->service->worker,&r->work);
    if (error) return error;
    r->submitted=1; *out=r;
    return 0;
}
static int submit_captured(struct md_fs_buffer_request *r,struct md_guest_domain *fs,
        struct md_fs_buffer_request **out) {
    int error=request_context(r,fs);
    if (error) return error;
    r->context.actor=r->actor;
    r->context.authenticated=r->context.has_identity=1;
    return submit_active(r,out);
}
static void register_pair(struct md_fs_work *work,struct md_filesystem *fs,int error) {
    struct md_fs_buffer_request *r=(void *)work;
    struct md_ipc_credentials *ipc;
    r->error=error ? error : md_fs_ipc_authority(fs,&ipc);
    if (!r->error) r->error=md_ipc_credentials_pair(ipc,&r->context.task.identity,
        r->context.task.pid_group,r->context.peer,r->pair_cookies);
}
int md_fs_buffer_pair_begin(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        const uint64_t cookies[2],struct md_fs_buffer_request **out) {
    if (!s || !out || *out || !cookies[0] || !cookies[1] || cookies[0]==cookies[1]) return -EINVAL;
    struct md_fs_buffer_request *r=request_new(s,actor,0);
    if (!r) return -ENOMEM;
    r->work.run=register_pair;
    memcpy(r->pair_cookies,cookies,sizeof(r->pair_cookies));
    int error=submit_captured(r,fs,out);
    if (error) dispose(r);
    return error;
}
int md_fs_buffer_stat_begin(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        int descriptor,struct md_fs_buffer_request **out) {
    if (!s || !out || *out || descriptor<0) return -EINVAL;
    struct md_fs_buffer_request *r=request_new(s,actor,0);
    if (!r) return -ENOMEM;
    r->status_only=1; r->captured[0]=descriptor;
    r->request=(struct md_fs_request){.actor=actor,.operation=MD_FS_FSTAT,
        .directory={descriptor,-1},.path={"",""}};
    int error=submit_captured(r,fs,out);
    if (error) { r->captured[0]=-1; dispose(r); }
    return error;
}
static int open_frame(struct md_fs_buffer_service *s,pid_t actor,const struct md_interception_buffer *buffer,
        struct md_fs_buffer_request **out) {
    struct md_buffer_span span;
    int error=md_buffer_span(buffer,&span);
    if (error) return error;
    if (span.size<sizeof(struct md_fs_buffer_frame)) return -EINVAL;
    struct md_fs_buffer_request *r=request_new(s,actor,0);
    if (!r) return -ENOMEM;
    r->output=span.data;
    error=md_buffer_pin(buffer,&r->buffer);
    if (error) { dispose(r); return error; }
    *out=r;
    return 0;
}
int md_fs_buffer_reopen(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        const struct md_interception_buffer *buffer,const struct md_fs_request *request,
        struct md_fd_object *source,struct md_fs_buffer_request **out) {
    if (!s || !request || !source || !out || *out) return -EINVAL;
    struct md_fs_buffer_request *r;
    int error=open_frame(s,actor,buffer,&r);
    if (error) return error;
    r->control_input=md_fd_object_retain(source);
    r->request=*request; r->request.actor=actor;
    error=submit_captured(r,fs,out);
    if (error) dispose(r);
    return error;
}
static int snapshot_submit(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        unsigned flags,const struct md_interception_buffer *buffer,const void *bytes,size_t size,
        struct md_fs_buffer_request **out) {
    if (!s || !out || *out || (!bytes && size) || size>SIZE_MAX-sizeof(struct md_fs_buffer_request)) return -EINVAL;
    int error=md_file_snapshot_flags(flags);
    if (error) return error;
    struct md_fs_buffer_frame *frame=NULL;
    if (buffer) {
        struct md_buffer_span span;
        error=md_buffer_span(buffer,&span);
        if (error) return error;
        if (span.size<sizeof(*frame)) return -EINVAL;
        frame=span.data;
    }
    struct md_fs_buffer_request *r=request_new(s,actor,frame ? sizeof(frame->snapshot.data) : size);
    if (!r) return -ENOMEM;
    if (size) memcpy(r->path,bytes,size);
    r->request=(struct md_fs_request){.actor=actor,.operation=MD_FS_TEMPORARY,.directory={-1,-1}};
    r->snapshot.flags=flags; r->snapshot_size=size;
    r->snapshot_phase=frame ? SNAPSHOT_BEGIN : SNAPSHOT_COPY;
    r->output=frame;
    if (buffer) error=md_buffer_pin(buffer,&r->buffer);
    /* No guest FD, pathname or cwd participates before publication. */
    if (!error) error=submit_captured(r,fs,out);
    if (error) dispose(r);
    return error;
}
int md_fs_buffer_snapshot_copy(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        unsigned flags,const void *bytes,size_t size,struct md_fs_buffer_request **out) {
    return snapshot_submit(s,actor,fs,flags,NULL,bytes,size,out);
}
int md_fs_buffer_snapshot_begin(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        const struct md_interception_buffer *buffer,unsigned flags,struct md_fs_buffer_request **out) {
    if (!buffer) return -EINVAL;
    return snapshot_submit(s,actor,fs,flags,buffer,NULL,0,out);
}
static int begin(struct md_fs_buffer_service *s, pid_t actor, struct md_guest_domain *fs, unsigned operation,
        const struct md_interception_buffer *buffer, struct md_fs_buffer_request **out, int executable) {
    if (!s || !out || *out) return -EINVAL;
    struct md_buffer_span span;
    int error=md_buffer_span(buffer,&span);
    if (error) return error;
    if (span.size<sizeof(struct md_fs_buffer_frame)) return -EINVAL;
    const struct md_fs_buffer_frame *input=span.data;
    struct md_fs_request q={.actor=actor,.operation=operation,
        .directory={input->input.base[0],input->input.base[1]},
        .flags=input->input.flags,.mode=input->input.mode,.resolve=input->input.resolve,
        .capacity=input->input.capacity,.offset=input->input.offset,.attributes=input->input.attributes,
        .value_size=input->input.value_size};
    size_t lengths[2]={input->input.length[0],input->input.length[1]};
    size_t captures[2]={input->input.capture_length[0],input->input.capture_length[1]};
    size_t capture_bytes=0;
    for (unsigned i=0;i<2;++i) {
        if (captures[i]>PATH_MAX || (captures[i] && executable)) return -EINVAL;
        capture_bytes+=captures[i];
        q.capture[i].flags=input->input.capture_flags[i];
        if (!captures[i] && q.capture[i].flags) return -EINVAL;
    }
    char objects[2][33]={{0}};
    size_t object_bytes=0;
    for (unsigned i=0;i<2;++i) if (input->input.object[i][0]) {
        memcpy(objects[i],input->input.object[i],sizeof(objects[i]));
        if (executable || q.directory[i]!=-1 || !md_hex_id(objects[i])) return -EINVAL;
        object_bytes+=sizeof(objects[i]);
    }
    if (executable) {
        if (operation!=MD_FS_OPEN_IMAGE || !lengths[0] || q.directory[1]!=-1
                || q.flags&~O_NOFOLLOW || q.mode&~(MD_EXEC_INACCESSIBLE|MD_EXEC_OBJECT)
                || q.capacity || q.resolve || q.offset<0 || q.offset>INT_MAX
                || (!!(q.mode&MD_EXEC_OBJECT)!=!!lengths[1])) return -EINVAL;
    } else if (!md_fs_operation_valid(operation) || (operation==MD_FS_OPEN && !lengths[0])) return -EINVAL;
    for (unsigned i=0;i<2;++i)
        if (lengths[i]>PATH_MAX || (q.directory[i]<0 && q.directory[i]!=-1 && q.directory[i]!=AT_FDCWD))
            return -EINVAL;
    for (unsigned i=0;i<2;++i)
        if ((md_fs_operation_data_inputs(operation)&(1U<<i)) && q.directory[i]==AT_FDCWD)
            return -EBADF;
    if (q.value_size>MD_FS_VALUE_MAX || (q.value_size && !md_fs_operation_value_input(operation))) return -EINVAL;
    struct md_fs_buffer_request *r=request_new(s,actor,lengths[0]+lengths[1]+q.value_size+object_bytes+capture_bytes);
    if (!r) return -ENOMEM;
    r->executable=executable;
    r->request=q;
    /* This flag comes from debugger admission, never the writable request.
     * Tracers resolve the initial loader's symbols using the ELF PT_INTERP. */
    if (executable==2) r->request.mode|=MD_EXEC_TRACED;
    error=md_buffer_pin(buffer,&r->buffer);
    if (!error) {
        r->output=span.data;
        size_t offset=0;
        for (unsigned i=0;i<2 && !error;++i) {
            if (captures[i]) {
                char *path=r->path+offset;
                memcpy(path,input->input.capture_path[i],captures[i]);
                if (memchr(path,0,captures[i])!=path+captures[i]-1) error=-EINVAL;
                r->request.capture[i].path=path; offset+=captures[i];
                r->capture_mask|=1U<<i;
            }
            if (objects[i][0]) {
                memcpy(r->path+offset,objects[i],sizeof(objects[i]));
                r->request.object[i]=r->path+offset; offset+=sizeof(objects[i]);
            }
            if (lengths[i]) {
                char *path=r->path+offset;
                memcpy(path,input->input.path[i],lengths[i]);
                if (memchr(path,0,lengths[i])!=path+lengths[i]-1) error=-EINVAL;
                r->request.path[i]=path; offset+=lengths[i];
            }
        }
        if (!error && q.value_size) {
            memcpy(r->path+offset,input->value,q.value_size);
            r->request.value=r->path+offset;
        }
        if (!error && executable) {
            if ((!*r->request.path[0] && q.directory[0]<0)
                    || ((q.mode&MD_EXEC_OBJECT) && strlen(r->request.path[1])!=32)) error=-EINVAL;
        } else if (!error) error=md_fs_request_validate(&r->request);
        if (!error) error=fdinfo_subject(&r->request);
    }
    if (error) { dispose(r); return error; }
    return request_admit(r,fs,out);
}
int md_fs_buffer_begin(struct md_fs_buffer_service *s, pid_t actor, struct md_guest_domain *fs, unsigned operation,
        const struct md_interception_buffer *buffer, struct md_fs_buffer_request **out) {
    return begin(s,actor,fs,operation,buffer,out,0);
}
int md_fs_buffer_invoke(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,unsigned operation,
        const struct md_interception_buffer *buffer,struct md_fs_buffer_request **out) {
    int error=begin(s,actor,fs,operation,buffer,out,0);
    if (!error) (*out)->captured_only=1;
    return error;
}
int md_fs_buffer_adopt(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,unsigned operation,unsigned flags,
        const struct md_interception_buffer *buffer,struct md_fs_result *result,struct md_fs_buffer_open *opened,
        struct md_fs_buffer_request **out) {
    if (!s || !out || *out || !opened || opened->fd<0 || !result || result->error || result->host_path) return -EINVAL;
    struct md_fs_buffer_request *r;
    int error=open_frame(s,actor,buffer,&r);
    if (error) return error;
    r->request=(struct md_fs_request){.actor=actor,.operation=operation,.flags=flags,.directory={-1,-1}};
    error=request_context(r,fs);
    if (error) { dispose(r); return error; }
    r->output->reply.result=*result; r->output->reply.result.fd=-1;
    r->output->reply.result.open_completion=(struct md_open_completion){0};
    r->output->transfer=MD_FS_BUFFER_NO_FD;
    r->opened=*opened; r->adopted=1;
    error=submit_active(r,out);
    if (error) { r->opened=(struct md_fs_buffer_open){.fd=-1}; dispose(r); return error; }
    *opened=(struct md_fs_buffer_open){.fd=-1};
    return 0;
}
int md_fs_buffer_inspect_begin(struct md_fs_buffer_service *s, pid_t actor, struct md_guest_domain *fs,
        const struct md_interception_buffer *buffer, struct md_received_fds *sources,
        struct md_fs_buffer_request **out) {
    if (!s || !out || *out || !sources || !sources->count) return -EINVAL;
    struct md_buffer_span span;
    int error=md_buffer_span(buffer,&span);
    if (error) return error;
    if (span.size<sizeof(struct md_fs_buffer_frame)) return -EINVAL;
    struct md_fs_buffer_frame *frame=span.data;
    unsigned count=frame->rights.count;
    if (!count || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    struct md_fs_buffer_request *r=request_new(s,actor,count*sizeof(int));
    if (!r) return -ENOMEM;
    r->output=frame;
    r->received=md_received_fds_retain(sources); r->received_count=count;
    memcpy(r->path,frame->rights.index,count*sizeof(int));
    for (unsigned i=0;i<count && !error;++i) {
        int index; memcpy(&index,r->path+i*sizeof(index),sizeof(index));
        if (index<1 || (unsigned)index>=sources->count) error=-EBADF;
    }
    if (!error) error=md_buffer_pin(buffer,&r->buffer);
    if (!error) error=submit_captured(r,fs,out);
    if (error) dispose(r);
    return error;
}
int md_fs_buffer_exec_begin(struct md_fs_buffer_service *s, pid_t actor, struct md_guest_domain *fs,
        const struct md_interception_buffer *buffer, struct md_fs_buffer_request **out,int traced) {
    return begin(s,actor,fs,MD_FS_OPEN_IMAGE,buffer,out,traced ? 2 : 1);
}
struct md_landlock_policy *md_fs_buffer_landlock_take(struct md_fs_buffer_request *r) {
    if (r->error || r->output->reply.result.error) return NULL;
    struct md_landlock_policy *policy=r->landlock;
    r->landlock=NULL; return policy;
}
int md_fs_buffer_exec_take(struct md_fs_buffer_request *r, int out[3], unsigned *mount_flags, int *anonymous,
        struct md_fs_anchor **origin,struct md_fs_anchor **execfd_origin,struct md_exec_image **setid) {
    if (!r) return -EINVAL;
    if (!r->executable) return 0;
    if (!out || !mount_flags || !anonymous || !origin || *origin || !execfd_origin || *execfd_origin || !setid || *setid) return -EINVAL;
    if (r->error || r->images.program<0 || out[0]>=0 || out[1]>=0 || out[2]>=0) return -EINVAL;
    out[0]=r->images.program; out[1]=r->images.loader; out[2]=r->images.execfd;
    *mount_flags=r->images.mount_flags;
    *anonymous=r->images.anonymous;
    *origin=r->image_origin; r->image_origin=NULL;
    *execfd_origin=r->execfd_origin; r->execfd_origin=NULL;
    *setid=r->setid; r->setid=NULL;
    r->images=(struct md_command_images)MD_COMMAND_IMAGES_EMPTY; return 1;
}
static struct md_fs_anchor *capture_origin(struct md_fs_buffer_request *r,unsigned index) {
    const struct md_fs_task_capture *capture=&r->request.capture[index];
    if (!capture->path || (capture->flags&O_NOFOLLOW)) return NULL;
    struct md_proc_path path=md_proc_path_for(capture->path,r->context.task.tid,r->context.task.tgid);
    enum md_proc_kind kind=md_proc_target_kind(&path);
    if (kind!=MD_PROC_FD || !path.tail || *path.tail) return NULL;
    struct md_task_snapshot target={0};
    if (md_task_registry_read(r->service->tasks,path.process,r->context.task.tgid,&target)) return NULL;
    /* The held table turn also orders a sharing peer's close/unshare. Keep
     * provenance only for that exact owner; the captured FD is checked again
     * by the filesystem, and kernel proc lookup still enforces access. */
    struct md_fs_anchor *origin=target.files==r->files.table
        ? md_fd_origins_get(r->files.table,path.descriptor,NULL) : NULL;
    md_task_snapshot_release(&target);
    return origin;
}
static int capture_native_path(struct md_fs_buffer_request *r,unsigned index,const struct md_proc_path *path) {
    const struct md_fs_task_capture *capture=&r->request.capture[index];
    if (!(capture->flags&O_PATH) || md_domain_restricted(r->context.task.fs)) return 0;
    struct md_task_snapshot target={0};
    if (md_task_registry_read(r->service->tasks,path->process,r->context.task.tgid,&target)) return 0;
    struct md_fd_native native={0};
    /* Same-process proc lookup needs no ptrace permission. The held table
     * turn preserves this exact dentry across a peer's close or unshare. */
    int found=target.tgid==r->context.task.tgid && target.files==r->files.table
        && !md_domain_restricted(target.fs) && md_fd_origins_native(&r->files,path->descriptor,&native);
    if (found) r->input[index]=md_fs_anchor_retain(native.origin);
    md_task_snapshot_release(&target);
    if (!found) return 0;
    if ((capture->flags&O_DIRECTORY) && native.kind!=S_IFDIR && md_fs_anchor_fd(native.origin)>=0) return -ENOTDIR;
    select_proc_origin(r,index,r->input[index]);
    return 1;
}
static long proc_display(struct md_fs_buffer_request *r,struct md_fd_object *object) {
    if (!object || r->request.operation!=MD_FS_PATH || r->request.mode!=MD_FS_PATH_DISPLAY) return 0;
    return md_proc_file_display(object,r->output->reply.data,sizeof(r->output->reply.data));
}
static int capture_proc_object(struct md_fs_buffer_request *r,unsigned index,long *display) {
    const struct md_fs_task_capture *capture=&r->request.capture[index];
    if (!capture->path || (capture->flags&O_NOFOLLOW)) return 0;
    struct md_proc_path path=md_proc_path_for(capture->path,r->context.task.tid,r->context.task.tgid);
    enum md_proc_kind kind=md_proc_target_kind(&path);
    if (r->request.operation==MD_FS_FDINFO && index==1) {
        /* Retain the authorized object through the source capture. Typed
         * objects still need an independent pin of their kernel carrier. */
        if (r->service->control_capture && r->service->control_query) {
            int found=r->service->control_capture(r->actor,capture->path,&r->control_input);
            if (found<0) return found;
            /* Implicit proc leaves ordinary foreign fdinfo native. Only a
             * named proc OFD needs its readiness carrier filtered here. */
            if (!r->request.offset) {
                r->request.control=md_proc_file_fdinfo_metadata(r->control_input);
                return r->request.control.ops ? 0 : -EXDEV;
            }
            if (found) {
                found=r->service->control_query(r->control_input,r->request.operation,&r->request.control);
                if (found<0) return found;
            }
        }
        return 0;
    }
    if (kind==MD_PROC_FD && path.tail && !*path.tail) {
        int found=capture_native_path(r,index,&path);
        if (found) return found;
    }
    if (kind==MD_PROC_FD && !*path.tail && (capture->flags&O_PATH)
            && r->service->control_capture) {
        struct md_fd_object *object=NULL;
        int found=r->service->control_capture(r->actor,capture->path,&object);
        if (found<0) return found;
        if (!(capture->flags&O_DIRECTORY)) *display=proc_display(r,object);
        if (*display) { md_fd_object_release(object); return 1; }
        r->input[index]=md_fs_anchor_retain(md_fs_anchor_from_object(object));
        md_fd_object_release(object);
        if (!r->input[index]) return 0;
        if ((capture->flags&O_DIRECTORY) && md_fs_anchor_fd(r->input[index])>=0
                && md_fs_anchor_kind(r->input[index])!=S_IFDIR)
            return -ENOTDIR;
        /* Capture authorizes the owner and selects its retained object. A
         * directory's mount/provider is as essential as a typed file's name;
         * reopening its native carrier would discard that namespace. */
        select_proc_origin(r,index,r->input[index]);
        return 1;
    }
    if ((kind!=MD_PROC_ROOT && kind!=MD_PROC_CWD && kind!=MD_PROC_EXE) || !path.tail || *path.tail) return 0;
    int error;
    if (kind==MD_PROC_CWD) {
        if (!r->service->path_capture) return -EOPNOTSUPP;
        struct md_task_snapshot target={0};
        error=r->service->path_capture(r->actor,path.process,kind,&target);
        if (error==-EXDEV) return 0;
        if (error) return error;
        r->input[index]=target.cwd; target.cwd=NULL;
        md_task_snapshot_release(&target);
        if (!r->input[index]) return 0;
        r->request.origin[index]=r->input[index];
        r->request.directory[index]=md_fs_anchor_fd(r->input[index]);
    } else if (kind==MD_PROC_EXE) {
        if (!r->service->exec_capture) return -EOPNOTSUPP;
        struct md_program *image=calloc(1,sizeof(*image));
        if (!image) return -ENOMEM;
        image->fd=-1;
        r->proc_object[index]=image;
        snprintf(image->identity.path,sizeof(image->identity.path),"%s",capture->path);
        error=r->service->exec_capture(r->actor,image);
    } else {
        if (!r->service->path_capture) return -EOPNOTSUPP;
        r->root[index]=calloc(1,sizeof(*r->root[index]));
        if (!r->root[index]) return -ENOMEM;
        error=r->service->path_capture(r->actor,path.process,kind,r->root[index]);
    }
    if (error) return error;
    r->capture_mask&=~(1U<<index);
    r->request.capture[index]=(struct md_fs_task_capture){0};
    return 1;
}
int md_fs_buffer_progress(struct md_fs_buffer_service *s) {
    if (!s) return 0;
    for (struct md_fs_buffer_request *r=s->requests[WAIT_TURN],*next; r; r=next) {
        next=r->next;
        if (md_fd_order_state(&r->files)==MD_RESOURCE_ORDER_READY) {
            if (!ready(&r->work)) continue;
            int error=md_fd_order_start(&r->files);
            if (error) return error;
            error=md_fs_order_begin(r->context.task.fs,&r->order,s->wake);
            if (error<0) {
                int released=md_fd_order_complete(&r->files);
                if (released) return released;
                track(r,ACTIVE);
                r->error=error; complete_direct(r); continue;
            }
            if (!error) continue;
        } else if (md_fs_order_state(&r->order)!=MD_RESOURCE_ORDER_READY || !ready(&r->work)) continue;
        int error=md_fs_order_start(&r->order);
        if (error) return error;
        track(r,ACTIVE);
        md_fs_anchor_release(r->context.task.cwd);
        md_domain_paths(r->context.task.fs,&r->context.task.root,&r->context.task.cwd);
        int process=-1;
        long display=0;
        unsigned data=md_fs_operation_data_inputs(r->request.operation);
        if (r->executable && !*r->request.path[0]) data=1;
        for (unsigned i=0;i<2 && !error;++i) {
            int base=r->request.directory[i];
            int bind_source=(i==1 && r->request.operation==MD_FS_MOUNT && r->request.mode==MD_FS_MOUNT_BIND)
                || (!i && r->request.operation==MD_FS_OPEN_TREE);
            if (bind_source && (r->capture_mask&(1U<<i)) && s->control_capture && s->control_query) {
                int found=s->control_capture(r->actor,r->request.capture[i].path,&r->control_input);
                if (found<0) { error=found; break; }
                if (found) {
                    found=s->control_query(r->control_input,r->request.operation,&r->request.control);
                    if (!found) {
                        r->input[i]=md_fs_anchor_retain(md_fs_anchor_from_object(r->control_input));
                        if (!r->input[i]) { error=-EOPNOTSUPP; break; }
                        select_proc_origin(r,i,r->input[i]);
                        continue;
                    } else if (found<0) { error=found; break; }
                    r->capture_mask&=~(1U<<i);
                    r->request.capture[i]=(struct md_fs_task_capture){0};
                    continue;
                }
            }
            if (r->capture_mask&(1U<<i)) {
                int captured=capture_proc_object(r,i,&display);
                if (display) break;
                if (captured<0) { error=captured; break; }
                if (captured) continue;
                r->input[i]=r->request.operation==MD_FS_FDINFO ? NULL : capture_origin(r,i);
                r->request.origin[i]=r->input[i];
            }
            if (base>=0 && ((!i && (r->request.operation==MD_FS_FSCONFIG || r->request.operation==MD_FS_FSMOUNT
                        || r->request.operation==MD_FS_BPF || r->request.operation==MD_FS_LANDLOCK))
                    || (i==1 && r->request.operation==MD_FS_FDINFO)
                    || (i==1 && r->request.operation==MD_FS_MOUNT && r->request.mode==MD_FS_MOUNT_FUSE)
                    || (bind_source
                        && r->request.path[i] && !*r->request.path[i]))
                    && s->control_query) {
                r->control_input=md_fd_origins_object(r->files.table,base,NULL);
                int found=s->control_query(r->control_input,r->request.operation,&r->request.control);
                if (found<0) { error=found; break; }
                if (found && r->request.operation!=MD_FS_FDINFO) continue;
            }
            struct md_fd_native native;
            if (i==1 && r->request.fdinfo_slot.task && base>=0 && md_fd_origins_native(&r->files,base,&native)) {
                r->input[i]=md_fs_anchor_retain(native.origin);
                r->request.fdinfo_slot.native_origin=1;
                if (!r->request.control.ops && md_fs_anchor_regular_slot(native.origin)) {
                    /* fdinfo_subject matched the caller and slot. Capture the
                     * real proc record, not the OFD it describes; the reader
                     * rechecks this exact annotation under its own table turn. */
                    r->request.origin[i]=r->input[i];
                    r->request.directory[i]=-1;
                    continue;
                }
            } else if (base==AT_FDCWD) r->input[i]=md_fs_anchor_retain(r->context.task.cwd);
            else if (base>=0) r->input[i]=md_fd_origins_get(r->files.table,base,NULL);
            if (!i && base>=0 && r->request.operation==MD_FS_FSTAT) {
                r->control_input=md_fd_origins_object(r->files.table,base,NULL);
                int found=s->control_query ? s->control_query(r->control_input,r->request.operation,&r->request.control) : 0;
                if (found<0 || (!found && md_fs_anchor_virtual(r->input[i]))) {
                    error=found ? found : -EOPNOTSUPP; break;
                }
            }
            if (!i && base>=0 && !r->input[i] && r->request.operation==MD_FS_MOUNT && s->control_query) {
                struct md_fd_object *object=md_fd_origins_object(r->files.table,base,NULL);
                struct md_control_file file={0};
                int found=s->control_query(object,r->request.operation,&file);
                if (found>0 && file.ops->origin) r->input[i]=md_fs_anchor_retain(file.ops->origin(file.context));
                if (found>0 && !r->input[i]) error=-EOPNOTSUPP;
                else if (found<0) error=found;
                md_fd_object_release(object);
                if (error) break;
            }
            if (!i && base>=0 && r->request.operation==MD_FS_REOPEN) {
                struct md_fd_object *object=md_fd_origins_object(r->files.table,base,NULL);
                if (md_descriptor_inode_is(object)) r->reopened=object;
                else md_fd_object_release(object);
            }
            if (base!=-1) {
                r->request.origin[i]=r->input[i];
                int path_fd=md_fs_anchor_fd(r->input[i]);
                if (path_fd>=0 && !(data&(1U<<i))) {
                    r->request.directory[i]=path_fd;
                } else if (r->captured_only) {
                    error=MD_FS_BUFFER_NEEDS_TASK;
                } else if (base>=0) {
                    struct md_fd_object *object=!(data&(1U<<i))
                        ? md_fd_origins_object(r->files.table,base,NULL) : NULL;
                    display=proc_display(r,object);
                    if (display) { md_fd_object_release(object); break; }
                    int pin=md_fd_native_pin_descriptor(object);
                    int fd=pin<0 ? capture_slot(r,i,base,&process)
                        : fcntl(pin,F_DUPFD_CLOEXEC,3);
                    if (pin>=0 && fd<0) fd=-errno;
                    md_fd_object_release(object);
                    if (fd>=0) r->request.directory[i]=r->captured[i]=fd;
                    else if (md_task_descriptor_needs_export(fd)) {
                        if (i || !observe_watch(r,base)) r->export_mask|=1U<<i;
                    }
                    else error=fd;
                } else {
                    r->capture_mask|=1U<<i;
                    r->request.capture[i]=(struct md_fs_task_capture){".",O_PATH|O_DIRECTORY};
                }
            }
        }
        md_task_descriptor_release(&process);
        if (!error && r->request.operation==MD_FS_FDINFO && r->request.control.ops
                && r->request.control.ops->proc_path) {
            /* Keep the authorized OFD, not just its possibly shared provider.
             * control_input owns it until the worker has taken a weak reference. */
            r->request.control=md_proc_file_fdinfo_metadata(r->control_input);
            if (!r->request.control.ops) error=-ESTALE;
        }
        if (display) {
            /* The authorized OFD supplied the complete name. Neither a
             * carrier export nor a worker path walk can add provenance. */
            r->output->reply.result=(struct md_fs_result){.fd=-1,
                .error=display<0 ? (int)display : 0,.size=display>0 ? (size_t)display : 0};
            r->output->reply.delivery=MD_FS_REPLIED;
            r->output->transfer=MD_FS_BUFFER_NO_FD;
            r->error=md_fs_order_complete(&r->order);
            int released=md_fd_order_complete(&r->files);
            if (!r->error) r->error=released;
            complete_direct(r);
            continue;
        }
        r->context.actor=r->actor; r->context.authenticated=r->context.has_identity=1;
        if (!error && r->captured_only && (r->capture_mask || r->export_mask)) error=MD_FS_BUFFER_NEEDS_TASK;
        if (!error && r->capture_mask) {
            /* EVENT_WAIT: private-table cwd capture and exact helper reaping.
             * Cancellation retains both turns until helper completion. */
            capture_begin(r);
            continue;
        }
        /* Root replacement and task-affine fchdir publish CLONE_FS mutations,
         * rather than captured reads. Keep their context until completion. */
        int released=retains_context(r) ? 0 : md_fs_order_complete(&r->order);
        if (released) return released;
        if (!error && r->export_mask) {
            error=export_begin(r);
            if (!error) continue;
        }
        submit(r,error);
    }
    return 0;
}
void md_fs_buffer_cancel(struct md_fs_buffer_request **owner) {
    if (!owner || !*owner) return;
    struct md_fs_buffer_request *r=*owner; *owner=NULL;
    r->cancelled=1;
    /* A submitted worker can still be changing the task capture state. */
    if (r->submitted) { md_fs_worker_wake(r->service->worker); return; }
    if (r->capturing==2) return;
    if (r->opening.pid) {
        /* EVENT_WAIT: SIGKILL terminates this request's isolated open; its
         * terminal child event releases the retained mapping and origins. */
        md_open_job_cancel(&r->opening);
        return;
    }
    /* Once offered, a lost acknowledgement cannot prove that bytes were not
     * copied. Retire the reservation instead of duplicating delivered events. */
    if (r->reserved && !finish(r,md_fs_buffer_ack_pending(r))) return;
    dispose(r);
}
void md_fs_buffer_describe(struct md_fs_buffer_service *s, int fd) {
    if (!s) return;
    /* A worker continuation can retire and reacquire its FS turn. */
    for (unsigned i=0;i<LIST_COUNT;++i)
        for (struct md_fs_buffer_request *r=s->requests[i];r;r=r->next)
            dprintf(fd,"PROBE buffer-pending actor=%d operation=%u files=%d fs=%d submitted=%d cancelled=%d receipt=%d\n",
                r->actor,r->request.operation,md_fd_order_state(&r->files),
                r->submitted ? -1 : (int)md_fs_order_state(&r->order),
                r->submitted,r->cancelled,r->receipt);
}
