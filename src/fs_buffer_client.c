#include "socket_abi.h"
#include "socket_control.h"
#include "fs_buffer.h"
#include "file_calls.h"
#include "open_request.h"
#include "adapter_buffer.h"
#include "fs_wire.h"
#include "interception.h"
#include "fd_filter.h"
#include "fd_inbox.h"
#include "descriptor_capture.h"
#include "guest_execution.h"
#include "namespace_internal.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/resource.h>

long md_guest_channel_result(unsigned purpose,long result,int capture) {
    int joined=-1;
    if (result==MD_FD_INBOX_REQUIRED) result=md_guest_channel_inbox(purpose,capture ? &joined : NULL);
    if (result<0) result=md_guest_buffer_control(MD_FS_BUFFER_CHANNEL_SETTLE,purpose,(unsigned long)result);
    if (result<0 && joined>=0) md_fd_inbox_close(joined);
    return result;
}

static long admit_transfer(unsigned purpose) {
    return md_guest_channel_result(purpose,md_guest_buffer_admit(purpose),purpose==MD_FS_BUFFER_EXPORT);
}
extern long md_guest_open_anchor(int, const char *, int, unsigned, int);
static long open_anchor(void *context,const char *path,int flags) {
    (void)context;
    return md_guest_open_anchor(AT_FDCWD,path,flags,0,MD_FS_BUFFER_SOURCE);
}
int md_fs_buffer_accepts(const struct md_fs_request *q) {
    return md_adapter_buffer_ready() && q && md_fs_operation_valid(q->operation);
}
static long check_channels(struct md_fs_buffer_frame *frame, long result) {
    /* EVENT_WAIT: each reply selects one ambiguous slot under the table turn;
     * cancellation keeps that slot uncertain, never admits another channel. */
    while (result==MD_FS_BUFFER_CHANNEL_CHECK) {
        int fd=frame->channel.number;
        struct md_fd_channel_observation *o=&frame->channel.observation;
        *o=(struct md_fd_channel_observation){.length=sizeof(o->cookie)};
        long flags=RAW3(fcntl,fd,F_GETFD,0);
        o->error=flags<0 ? (int)flags : (int)RAW5(getsockopt,fd,SOL_SOCKET,SO_COOKIE,&o->cookie,&o->length);
        if (!o->error) o->flags=(unsigned)flags;
        result=md_guest_buffer_control(MD_FS_BUFFER_CHANNEL_OBSERVED,0,0);
    }
    return result;
}
static long activate_fd(long fd,unsigned selectors) {
    if (fd<0 || !selectors) return fd;
    long error=md_fd_filter_arm_mask(selectors,(int)fd);
    if (!error) return fd;
    RAW1(close,fd);
    return error;
}
static long receive_cold_fd(struct md_fs_buffer_frame *frame,unsigned flags,int *delegate) {
    if (!frame->inbox.name) { *delegate=1; return 0; }
    uint64_t cookie=0;
    int socket=md_fd_inbox_receiver(frame->inbox.name,&cookie,delegate);
    if (socket<0) return socket;
    long error=md_guest_buffer_control(MD_FS_BUFFER_RIGHTS_READY,cookie,0);
    if (error) {
        md_fd_inbox_close(socket);
        if (error!=MD_FD_INBOX_NEEDS_SLOT) return error;
        *delegate=1;
        return -EMFILE;
    }
    return md_fd_inbox_collect(socket,(void *)frame->receipt,flags&O_CLOEXEC);
}
long md_adapter_receive_fd(struct md_fs_buffer_frame *frame, unsigned flags) {
    struct md_fd_receipt *receipt=(void *)frame->receipt;
    int error=md_fd_receipt_reset(receipt,1);
    if (error) return error;
    frame->receive.token=0; frame->receive.number=-1;
    receipt->vector=(struct iovec){&frame->receive.token,sizeof(frame->receive.token)};
    long result=check_channels(frame,md_guest_buffer_control(MD_FS_BUFFER_RIGHTS_BEGIN,0,0));
    if (!result) result=md_fd_filter_before_allocation(frame->reply.result.selectors);
    int delegate=0;
    if (!result) result=frame->receive.number<0 ? receive_cold_fd(frame,flags,&delegate)
        : RAW3(recvmsg,frame->receive.number,&receipt->message,
            MSG_DONTWAIT|((flags&O_CLOEXEC) ? MSG_CMSG_CLOEXEC : 0));
    result=md_guest_buffer_control(MD_FS_BUFFER_RIGHTS_DONE,(unsigned long)result,delegate ? MD_FS_BUFFER_SLOT_HELPER : 0);
    return activate_fd(result,frame->reply.result.selectors);
}
static long receive_result(struct md_fs_buffer_frame *frame, const struct md_fs_request *q,
        struct md_fs_response *out, int (*deliver)(void *, const void *, size_t), void *context) {
    long result=0;
    out->delivery=frame->reply.delivery;
    out->result=frame->reply.result;
    const void *data=md_fs_operation_value(q->operation) ? (const void *)frame->value : frame->reply.data;
    size_t capacity=md_fs_operation_value(q->operation) ? sizeof(frame->value) : sizeof(out->data);
    unsigned transfer=frame->transfer;
    unsigned descriptors=transfer!=MD_FS_BUFFER_NO_FD;
    if (out->delivery!=MD_FS_REPLIED || out->result.fd!=-1 || out->result.open_completion.kind
            || transfer>MD_FS_BUFFER_CHECKED_ADDFD
            || (q->on_pin && descriptors && transfer!=MD_FS_BUFFER_ANCHOR)
            || !md_fs_result_valid(q,&out->result,data,capacity,descriptors)) result=-EPROTO;
    else if (transfer==MD_FS_BUFFER_TASK_SOCKET) {
        if (q->operation!=MD_FS_SHM_CHANNEL) return -EPROTO;
        /* Retain native signal/restart semantics. On any failure, releasing
         * the buffer cancels the unsent grant, including on a restart. */
        unsigned long args[6]={(unsigned long)q->directory[0],(uintptr_t)q->value,q->value_size};
        long connected=md_guest_native_call(SYS_connect,args);
        if (connected) return connected;
        out->result.error=(int)md_guest_buffer_control(MD_FS_BUFFER_TASK_DONE,0,0);
    }
    else if (transfer==MD_FS_BUFFER_TASK_PATH) {
        if (q->operation!=MD_FS_TASK_PATH || frame->source[sizeof(frame->source)-1]
                || !md_prefix(frame->source,"/proc/")) result=-EPROTO;
        else if (md_fs_task_directory(q->mode)) {
            long changed=RAW1(chdir,frame->source);
            long completed=q->mode==MD_FS_TASK_FCHDIR
                ? md_guest_buffer_control(MD_FS_BUFFER_TASK_DONE,(unsigned long)changed,0) : 0;
            out->result.error=(int)(completed ? completed : changed);
        }
        else if (q->mode==MD_FS_TASK_TRUNCATE) out->result.error=(int)RAW2(truncate,frame->source,q->offset);
        else result=-EPROTO;
    }
    else if (transfer==MD_FS_BUFFER_ADDFD || transfer==MD_FS_BUFFER_REPLAY_ADDFD || transfer==MD_FS_BUFFER_CHECKED_ADDFD) {
        long fd=transfer==MD_FS_BUFFER_REPLAY_ADDFD
            ? md_guest_buffer_control(MD_FS_BUFFER_RESULT_REPLAY,0,0)
            : md_guest_buffer_admit(MD_FS_BUFFER_RESULT_ADMIT);
        if (fd<0 && transfer==MD_FS_BUFFER_CHECKED_ADDFD)
            fd=md_guest_buffer_control(MD_FS_BUFFER_RESULT_SETTLE,(unsigned long)fd,0);
        if (fd<0) out->result.error=(int)fd;
        else out->result.fd=(int)fd;
    } else if (transfer==MD_FS_BUFFER_RIGHTS) {
        long fd=md_adapter_receive_fd(frame,md_fs_publication_flags(q));
        if (fd<0) out->result.error=(int)fd;
        else out->result.fd=(int)fd;
    } else if (transfer==MD_FS_BUFFER_ANCHOR || transfer==MD_FS_BUFFER_CALLER_OPEN) {
        if (frame->source[sizeof(frame->source)-1] || !md_prefix(frame->source,"/proc/")) result=-EPROTO;
        else if (transfer==MD_FS_BUFFER_ANCHOR
                && (!(frame->source_flags&O_PATH)
                    || (frame->source_flags&~(O_PATH|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW)))) result=-EPROTO;
        else if (q->on_pin) {
            if (transfer!=MD_FS_BUFFER_ANCHOR || frame->source_verify || q->operation!=MD_FS_SOCKET_ADDRESS)
                result=-EPROTO;
            else q->on_pin->use(q->on_pin->context,frame->source);
        } else {
            long fd=md_open_pinned_path(frame->source,frame->source_flags,open_anchor,NULL);
            if (fd>=0 && frame->source_verify) {
                struct stat st;
                long checked=RAW2(fstat,fd,&st);
                if (!checked && !md_fs_buffer_source_matches(frame,st.st_dev,st.st_ino)) checked=-ESTALE;
                if (checked<0) { RAW1(close,fd); fd=checked; }
            }
            if (fd<0) out->result.error=(int)fd;
            else out->result.fd=(int)fd;
        }
    }
    if (!result && transfer!=MD_FS_BUFFER_RIGHTS && !out->result.error && out->result.fd>=0) {
        long fd=activate_fd(out->result.fd,out->result.selectors);
        if (fd<0) { out->result.error=(int)fd; out->result.fd=-1; }
    }
    if (!result && !out->result.error && (out->result.size || deliver))
        result=md_fs_deliver_payload(out,data,deliver,context);
    return result;
}
long md_guest_buffer_result(unsigned flags,unsigned mode,struct md_fs_buffer_frame *frame) {
    struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},.flags=flags,.mode=mode};
    struct md_fs_response out;
    long result=receive_result(frame,&q,&out,NULL,NULL);
    if (result) return result;
    if (out.result.error) return out.result.error;
    return md_namespace_open_result(&out.result,(int)flags);
}
static long release_response(long result,const struct md_fs_response *out) {
    long released=md_adapter_buffer_release();
    /* A buffer cleanup error cannot retract a published application FD. */
    if (result || (out && !out->result.error && out->result.fd>=0)) return result;
    return released;
}
/* Only the caller can see holes in its table. Start at the upper bound:
 * one F_GETFD usually suffices even with many low descriptors open. */
static long open_capacity(unsigned end) {
    while (end) {
        long flags=RAW2(fcntl,--end,F_GETFD);
        if (flags==-EBADF) return 0;
        if (flags<0) return flags;
    }
    return -EMFILE;
}
static long exchange(const struct md_fs_request *q, struct md_fs_response *out,
        int (*deliver)(void *, const void *, size_t), void *context, unsigned command,
        struct md_command_recipe *recipe, unsigned long prepared) {
    long address=prepared ? (long)prepared : md_adapter_buffer_take();
    if (address<0) return address;
    struct md_fs_buffer_frame *frame=(void *)address;
    long result=0;
    frame->input.base[0]=q->directory[0]; frame->input.base[1]=q->directory[1];
    frame->input.flags=q->flags; frame->input.mode=q->mode; frame->input.capacity=q->capacity;
    frame->input.resolve=q->resolve; frame->input.offset=q->offset;
    frame->input.attributes=q->attributes;
    frame->input.value_size=q->value_size;
    if (q->value_size>MD_FS_VALUE_MAX) result=-EINVAL;
    else if (q->value_size) result=md_read_memory(frame->value,q->value,q->value_size);
    frame->input.length[0]=frame->input.length[1]=0;
    for (unsigned i=0;i<2 && !result;++i) {
        frame->input.capture_length[i]=0;
        frame->input.capture_flags[i]=q->capture[i].flags;
        if (q->capture[i].path) {
            size_t n=md_length(q->capture[i].path);
            if (n>=PATH_MAX) { result=-ENAMETOOLONG; break; }
            frame->input.capture_length[i]=n+1;
            memcpy(frame->input.capture_path[i],q->capture[i].path,n+1);
        }
        frame->input.object[i][0]=0;
        if (q->object[i]) {
            if (!md_hex_id(q->object[i])) { result=-EINVAL; break; }
            memcpy(frame->input.object[i],q->object[i],33);
        }
        if (!q->path[i]) continue;
        size_t n=0;
        while (q->path[i][n] && n<PATH_MAX-1) ++n;
        if (q->path[i][n]) result=-ENAMETOOLONG;
        else {
            frame->input.length[i]=n+1;
            memcpy(frame->input.path[i],q->path[i],n+1);
        }
    }
    if (!result) {
        int check=command==MD_FS_BUFFER_CALL && md_fs_operation_slot_open(q->operation)
            && (q->operation==MD_FS_CREATE || md_open_effectful(q->flags));
        result=md_guest_buffer_control(command,q->operation,check ? MD_FS_BUFFER_CHECK_CAPACITY : 0);
        if (check && result==MD_FS_BUFFER_CHECK_CAPACITY) {
            /* The worker has not received a request yet. */
            result=open_capacity(frame->open_limit);
            if (!result) result=md_guest_buffer_control(command,q->operation,0);
        }
        result=check_channels(frame,result);
    }
    if (result==MD_FS_BUFFER_ONESHOT_EXPORT) {
        long sent=md_fd_inbox_offer(frame->inbox.name,frame->inbox.recipient,frame->input.base[0]);
        result=md_guest_buffer_control(MD_FS_BUFFER_SENT,(unsigned long)sent,0);
    } else if (result==MD_FS_BUFFER_EXPORT) {
        uint64_t request=frame->export.request;
        unsigned mask=frame->export.mask;
        long fd=frame->export.number;
        long sent=-EPROTO;
        if (request && mask && !(mask&~3U)) {
            struct md_fs_rights rights={0};
            /* An admitted proc link can select a live slot that wasn't a
             * numeric operand of the original request. */
            for (unsigned i=0;i<2;++i)
                if (mask&(1U<<i)) rights.fd[rights.count++]=frame->input.base[i];
            if (fd<0) {
                fd=md_descriptor_capture_validate(rights.fd,rights.count);
                if (!fd) fd=admit_transfer(MD_FS_BUFFER_EXPORT);
            }
            sent=fd<0 ? fd : md_fs_send((int)fd,&request,sizeof(request),&rights);
            if (sent>=0) sent=sent==sizeof(request) ? 0 : -EIO;
        }
        result=md_guest_buffer_control(MD_FS_BUFFER_SENT,(unsigned long)sent,0);
    }
    if (!result && recipe) memcpy(recipe,&frame->command,sizeof(*recipe));
    if (!result && out) {
        result=receive_result(frame,q,out,deliver,context);
        if (md_fs_operation_receipt(q->operation) && !out->result.error && !out->result.host_path) {
            /* A receipt ends this lease, including on rejected copies. */
            long committed=md_guest_buffer_control(MD_FS_BUFFER_ACK,(unsigned long)result,0);
            if (committed) out->delivery=MD_FS_UNCONFIRMED;
            return result ? result : committed;
        }
    }
    return prepared ? result : release_response(result,out);
}
long md_fs_buffer_proc_link(int process, void *out, int capacity) {
    if (process<=0 || capacity<=0) return -EINVAL;
    long address=md_adapter_buffer_take();
    if (address<0) return address;
    struct md_fs_buffer_frame *frame=(void *)address;
    long result=md_guest_buffer_control(MD_FS_BUFFER_PROC_LINK,(unsigned)process,MD_PROC_LINK_NAME);
    if (result>=0) {
        if (result>=PATH_MAX || (size_t)result>=sizeof(frame->reply.data)) result=-EPROTO;
        else result=md_file_link_result(out,capacity,frame->reply.data,(size_t)result);
    }
    long released=md_adapter_buffer_release();
    return result<0 ? result : released ? released : result;
}
long md_fs_buffer_snapshot(unsigned flags, long (*produce)(void *, void *, size_t), void *context) {
    if (!produce) return -EINVAL;
    long address=md_adapter_buffer_take();
    if (address<0) return address;
    struct md_fs_buffer_frame *frame=(void *)address;
    long result=md_guest_buffer_control(MD_FS_BUFFER_SNAPSHOT_BEGIN,flags,0);
    while (!result) {
        long size=produce(context,frame->snapshot.data,sizeof(frame->snapshot.data));
        if (size<0) { result=size; break; }
        if (!size) break;
        if ((size_t)size>sizeof(frame->snapshot.data)) { result=-EOVERFLOW; break; }
        frame->snapshot.size=(size_t)size;
        result=md_guest_buffer_control(MD_FS_BUFFER_SNAPSHOT_APPEND,0,0);
    }
    struct md_fs_response out;
    if (!result) result=md_guest_buffer_control(MD_FS_BUFFER_SNAPSHOT_FINISH,0,0);
    if (!result) {
        struct md_fs_request q={.operation=MD_FS_TEMPORARY,.directory={-1,-1},.flags=flags};
        result=receive_result(frame,&q,&out,NULL,NULL);
        if (!result) result=out.result.error;
    }
    result=release_response(result,&out);
    return result ? result : out.result.fd;
}
long md_fs_buffer_call(const struct md_fs_request *q, struct md_fs_response *out,
        int (*deliver)(void *, const void *, size_t), void *context) {
    if (!md_fs_buffer_accepts(q)) return -EINVAL;
    return exchange(q,out,deliver,context,MD_FS_BUFFER_CALL,NULL,0);
}
static long rights_frame(struct md_rights_output *out) {
    if (out->frame) return 0;
    long address=md_adapter_buffer_take();
    if (address<0) return address;
    out->frame=(void *)address;
    return 0;
}
long md_fs_buffer_inspect(const int *indices, unsigned count, struct md_received_message *plan,
        struct md_rights_output *out) {
    if (!count || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    long result=rights_frame(out);
    if (result) return result;
    struct md_fs_buffer_frame *frame=out->frame;
    frame->rights.count=count; memcpy(frame->rights.index,indices,count*sizeof(int));
    result=md_guest_buffer_control(MD_FS_BUFFER_RECEIVED_INSPECT,0,0);
    if (result) return result;
    /* A second control record may outlive this frame. Snapshot the used
     * ranges only, before handing it to the first publication. */
    unsigned n=frame->received_message.count;
    if (n>MD_RECEIVED_ENTRIES) return -EPROTO;
    md_received_message_copy(plan,&frame->received_message,count,n);
    if (plan->first[0] || plan->first[count]!=n) return -EPROTO;
    for (unsigned i=0;i<count;++i)
        if (plan->first[i]>plan->first[i+1]) return -EPROTO;
    if (plan->truncated) *out->out_flags|=MSG_CTRUNC;
    return 0;
}
static long receive_rights(struct md_fs_buffer_frame *frame, struct md_msghdr *message, unsigned flags) {
    flags&=MSG_CMSG_CLOEXEC;
    if (frame->receive.number>=0)
        return RAW3(recvmsg,frame->receive.number,message,MSG_DONTWAIT|flags);
    frame->receive.control=(uintptr_t)message->msg_control;
    frame->receive.capacity=message->msg_controllen;
    frame->receive.flags=flags;
    long result=md_guest_buffer_control(MD_FS_BUFFER_RIGHTS_READY,0,0);
    if (result<0) return result;
    message->msg_controllen=frame->receive.capacity;
    message->msg_flags=frame->receive.flags;
    return 0;
}
/* The descriptor words commit before the header, and
 * only a complete header advances the control cursor. */
static long write_rights(void *control,size_t capacity,int *numbers,unsigned count,size_t *used) {
    size_t bytes=count*sizeof(int);
    struct md_cmsghdr h={.cmsg_len=MD_CMSG_LEN(bytes),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    char *start=control;
    *used=0;
    long error=md_write_memory(start+MD_CMSG_LEN(0),numbers,bytes);
    if (error) return error;
    if (!md_write_memory(start+offsetof(struct md_cmsghdr,cmsg_level),&h.cmsg_level,sizeof(h.cmsg_level))
            && !md_write_memory(start+offsetof(struct md_cmsghdr,cmsg_type),&h.cmsg_type,sizeof(h.cmsg_type))
            && !md_write_memory(start,&h.cmsg_len,sizeof(h.cmsg_len))) {
        size_t space=MD_CMSG_SPACE(bytes);
        *used=space<capacity ? space : capacity;
    }
    return 0;
}

static long publish_one(void *control,size_t capacity,int *out_flags,size_t *used) {
    long installed=admit_transfer(MD_FS_BUFFER_RIGHT_INSTALL);
    if (installed<0) return installed;
    int number=(int)installed;
    /* The table turn excludes reuse until RIGHTS_DONE. Before the word
     * reaches the caller this exact installation is ours to retire. A
     * later header fault does not retract a published descriptor. */
    long error=write_rights(control,capacity,&number,1,used);
    if (!error) return 0;
    long closed=RAW1(close,number);
    if (closed<0) return closed;
    if (error!=-EFAULT) return error;
    *out_flags|=MSG_CTRUNC;
    return 0;
}

static long publish_mapped(struct md_fs_buffer_frame *frame, unsigned count, const unsigned char *selectors,
        void *control, size_t capacity, unsigned flags, int *out_flags, size_t *used) {
    struct md_fd_receipt *receipt=(void *)frame->receipt;
    unsigned writable=0;
    int numbers[MD_FD_RECEIPT_MAX];
    void *words=(char *)control+MD_CMSG_LEN(0);
    /* Match static partial-control faults without changing unused output. The
     * shared receipt, never preflight bytes, owns the installed prefix even if
     * another thread remaps the destination or the caller dies during copying. */
    if (!md_write_memory(words,words,count*sizeof(int))) writable=count;
    while (writable<count) {
        void *slot=(char *)control+MD_CMSG_LEN(0)+writable*sizeof(int);
        if (md_write_memory(slot,slot,sizeof(int))) break;
        ++writable;
    }
    receipt->message.msg_controllen=writable ? MD_CMSG_LEN(writable*sizeof(int)) : 0;
    long received=receive_rights(frame,&receipt->message,flags);
    if (received<0) return received;
    int delivered=md_fd_receipt_read(receipt,count,numbers);
    if (delivered<0) return delivered;
    long error=0;
    for (int i=0;i<delivered && !error;++i)
        if (selectors[i]) error=md_fd_filter_arm_mask(selectors[i],numbers[i]);
    *used=0;
    if (delivered && !error) {
        error=write_rights(control,capacity,numbers,(unsigned)delivered,used);
        if (error==-EFAULT) error=0; /* Already installed in the kernel receipt. */
    }
    if ((unsigned)delivered<count) *out_flags|=MSG_CTRUNC;
    return error ? error : received;
}
long md_fs_buffer_publish(enum md_received_source source, const int *indices, const unsigned char *selectors,
        unsigned count, struct md_rights_output *out) {
    if (!count || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    size_t capacity=out->capacity-out->used;
    /* Only offer the visible prefix. Unpublished rights stay in receive
     * custody; they need no channel capacity, slot selectors or receipt. */
    unsigned fit=md_socket_control_capacity(capacity);
    if (count>fit) { *out->out_flags|=MSG_CTRUNC; count=fit; }
    if (!count) return 0;
    void *control=(char *)out->control+out->used;
    int has_selectors=0;
    for (unsigned i=0;i<count;++i) has_selectors|=selectors[i];
    unsigned requirements=(unsigned)has_selectors;
    if (has_selectors) {
        long ready=md_fd_filter_prepared((unsigned)has_selectors);
        if (ready<0) return ready;
        if (ready) has_selectors=0;
    }
    long acquired=rights_frame(out);
    if (acquired) return acquired;
    struct md_fs_buffer_frame *frame=out->frame;
    frame->rights.count=count; frame->rights.source=source;
    memcpy(frame->rights.index,indices,count*sizeof(int));
    frame->receive.token=0; frame->receive.number=-1; frame->receive.mapped=0;
    frame->receive.flags=out->flags;
    struct md_fd_receipt *receipt=(void *)frame->receipt;
    long initialized=md_fd_receipt_reset(receipt,count);
    if (initialized) return initialized;
    receipt->vector=(struct iovec){&frame->receive.token,sizeof(frame->receive.token)};
    long result=check_channels(frame,md_guest_buffer_control(MD_FS_BUFFER_RECEIVED_RIGHTS,0,0));
    int single=result==MD_FS_BUFFER_RIGHT_INSTALL;
    if (single) result=0;
    /* Prepared sandbox filters need neither a limit query nor a free-slot
     * scan. Otherwise the table turn spans selector preparation and kernel
     * copy; only descriptors that can fit are armed, never speculative FDs. */
    if (!result) result=md_fd_filter_before_allocation(requirements);
    if (!result && has_selectors) {
        struct rlimit limit;
        result=RAW4(prlimit64,0,RLIMIT_NOFILE,NULL,&limit);
        unsigned next=0;
        for (unsigned fd=0;!result && next<count && fd<limit.rlim_cur && fd<INT_MAX;++fd) {
            long occupied=RAW2(fcntl,fd,F_GETFD);
            if (occupied==-EBADF) {
                if (selectors[next]) result=md_fd_filter_arm_mask(selectors[next],(int)fd);
                ++next;
            } else if (occupied<0) result=occupied;
        }
    }
    struct iovec vector={&frame->receive.token,sizeof(frame->receive.token)};
    struct md_msghdr message={.msg_iov=&vector,.msg_iovlen=1,.msg_control=control,.msg_controllen=capacity};
    size_t delivered=0;
    int mapped=frame->receive.mapped;
    if (!result) result=single ? publish_one(control,capacity,out->out_flags,&delivered)
        : mapped
        ? publish_mapped(frame,count,selectors,control,capacity,out->flags,out->out_flags,&delivered)
        : receive_rights(frame,&message,out->flags);
    out->frame=NULL;
    long finished=md_guest_buffer_control(MD_FS_BUFFER_RIGHTS_DONE,(unsigned long)result,MD_BUFFER_RELEASE);
    if (result>=0 && !finished) {
        if (single || mapped) out->used+=delivered;
        else { out->used+=message.msg_controllen; *out->out_flags|=message.msg_flags&MSG_CTRUNC; }
    } else if (result==-EMFILE && finished==-EMFILE) { *out->out_flags|=MSG_CTRUNC; finished=0; }
    return finished;
}
long md_fs_buffer_exec_prepare(const struct md_fs_request *q, struct md_command_recipe *recipe,
        unsigned long prepared) {
    return exchange(q,NULL,NULL,NULL,MD_FS_BUFFER_EXEC_PREPARE,recipe,prepared);
}
void md_fs_buffer_exec_cancel(void) {
    md_guest_buffer_control(MD_FS_BUFFER_EXEC_CANCEL,0,0);
}
