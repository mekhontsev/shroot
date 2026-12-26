#define _GNU_SOURCE
#include "socket_abi.h"
#include "socket_ancillary.h"
#include "socket_calls.h"
#include "socket_control.h"
#include "socket_payload.h"
#include "socket_namespace.h"
#include "socket_identity.h"
#include "owner_ids.h"
#include "pid_calls.h"
#include "ipc_credentials.h"
#include "watch_calls.h"
#include "fs_rpc.h"
#include "fs_buffer.h"
#include "adapter_buffer.h"
#include "task_send.h"
#include "task_receive.h"
#include "task_outgoing.h"
#include "interception.h"
#include "raw.h"
#include "descriptor_capture.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>

static struct md_cmsghdr *next_header(const struct md_msghdr *m, const struct md_cmsghdr *h) {
    size_t offset = (const char *)h - (const char *)m->msg_control;
    if (offset > m->msg_controllen || h->cmsg_len < MD_CMSG_LEN(0) || h->cmsg_len > m->msg_controllen-offset) return NULL;
    size_t step = MD_CMSG_ALIGN(h->cmsg_len);
    if (step > m->msg_controllen-offset || m->msg_controllen-offset-step < sizeof(*h)) return NULL;
    return (void *)((char *)m->msg_control+offset+step);
}
/* The kernel still transports data and SCM_RIGHTS. An explicit guest credential
 * message adds one sealed, connection-scoped identity capability; the receiving
 * adapter removes it before publishing ancillary data. No stream framing. */
static void *buffer(size_t size, void *local, size_t capacity) {
    if (size <= capacity) return local;
    if (size > 16*1024*1024) return NULL;
    long p = RAW6(mmap, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p < 0 ? NULL : (void *)p;
}
static void release(void *p, void *local, size_t size) { if (p && p != local) RAW2(munmap,p,size); }
void md_socket_control_close(struct md_socket_control *control) {
    release(control->data,control->local,control->bytes);
}
/* Native messages retain their original control layout and descriptor
 * numbers. Translate only explicit claims; the kernel checks the sender. */
long md_socket_control_open(struct md_socket_control *control,struct md_msghdr *message) {
    control->bytes=message->msg_controllen;
    if (control->bytes>INT_MAX) return -ENOBUFS;
    control->data=buffer(control->bytes,control->local,sizeof(control->local));
    if (!control->data) return -ENOMEM;
    long error=md_read_memory(control->data,message->msg_control,control->bytes);
    message->msg_control=control->data;
    if (!error) for (struct md_cmsghdr *h=MD_CMSG_FIRSTHDR(message);h;h=next_header(message,h)) {
        if (h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_CREDENTIALS) continue;
        size_t offset=(char *)h-(char *)control->data;
        if (h->cmsg_len!=MD_CMSG_LEN(sizeof(struct ucred)) || h->cmsg_len>control->bytes-offset) {
            error=-EINVAL; break;
        }
        struct ucred cred;
        memcpy(&cred,MD_CMSG_DATA(h),sizeof(cred));
        if (cred.uid==UINT32_MAX || cred.gid==UINT32_MAX) { error=-EINVAL; break; }
        error=md_owner_ids(MD_OWNER_CANONICAL,&cred.uid,&cred.gid);
        if (error) break;
        if (cred.pid>0) {
            long pid=md_pid_native(cred.pid);
            if (pid<0) { error=pid; break; }
            cred.pid=(pid_t)pid;
        }
        memcpy(MD_CMSG_DATA(h),&cred,sizeof(cred));
    }
    if (error) md_socket_control_close(control);
    return error;
}
long md_socket_capture_inputs(long state, struct md_fd_capture_frame *f, const int *numbers, unsigned count) {
    static const struct md_descriptor_capture_protocol p={MD_FS_BUFFER_IPC_ADMIT,MD_FS_BUFFER_IPC_CAPTURE_READY,
        MD_FS_BUFFER_IPC_CAPTURE_SENT,MD_FS_BUFFER_IPC_CAPTURE_OBSERVED,MD_IPC_TASK_IO,NULL};
    return md_descriptor_capture_inputs(state,f,numbers,count,&p);
}
static long io_transfer(struct md_ipc_io_message *io, void *memory, size_t size,
        size_t offset, int control, int reading, int large) {
    char *small=control ? io->control : io->data;
    size_t capacity=control ? sizeof(io->control) : sizeof(io->data);
    while (size) {
        size_t n=size<capacity ? size : capacity;
        if (!large && (offset>capacity || n>capacity-offset)) return -EINVAL;
        void *part=small+(large ? 0 : offset);
        io->offset=offset; io->length=n;
        io->transfer=(control ? MD_IPC_IO_CONTROL_BYTES : 0)|(reading ? MD_IPC_IO_READ_BYTES : 0);
        long error=reading && large ? md_guest_buffer_control(MD_FS_BUFFER_IPC_IO_COPY,0,0) : 0;
        if (!error) error=reading ? md_write_memory(memory,part,n) : md_read_memory(part,memory,n);
        if (!error && !reading && large) error=md_guest_buffer_control(MD_FS_BUFFER_IPC_IO_COPY,0,0);
        if (error) return error;
        memory=(char *)memory+n; size-=n; offset+=n;
    }
    return 0;
}
long md_socket_vectors_open(struct md_socket_vectors *vectors, struct md_msghdr *m) {
    if (m->msg_iovlen>MD_UIO_MAXIOV) return -EMSGSIZE;
    vectors->bytes=m->msg_iovlen*sizeof(struct iovec);
    vectors->items=buffer(vectors->bytes,vectors->local,sizeof(vectors->local));
    if (!vectors->items) return -ENOMEM;
    long error=md_read_memory(vectors->items,m->msg_iov,vectors->bytes);
    if (error) release(vectors->items,vectors->local,vectors->bytes);
    else m->msg_iov=vectors->items;
    return error;
}
void md_socket_vectors_close(struct md_socket_vectors *vectors) {
    release(vectors->items,vectors->local,vectors->bytes);
}
long md_socket_payload_prepare(struct md_ipc_io_message *io,const struct md_msghdr *m,int sending,size_t *requested) {
    long error=md_socket_payload_layout(io,m);
    if (error) return error;
    if (requested) *requested=io->size;
    /* Inline messages need no host allocation or intermediate acknowledgement.
     * Admission and IO share the commit; large/batch transfers retain staging. */
    error=md_ipc_io_inline(io) ? 0 : md_guest_buffer_control(MD_FS_BUFFER_IPC_IO_PREPARE,0,0);
    if (error) return error;
    if (!sending) return 0;
    size_t offset=0;
    for (size_t i=0;i<m->msg_iovlen;++i) {
        struct iovec v=m->msg_iov[i];
        if (v.iov_len>io->size-offset) return -EINVAL;
        error=io_transfer(io,v.iov_base,v.iov_len,offset,0,0,io->size>sizeof(io->data));
        if (error) return error;
        offset+=v.iov_len;
    }
    error=io_transfer(io,m->msg_control,io->control_size,0,1,0,io->control_size>sizeof(io->control));
    if (error) return error;
    if (md_read_memory(&io->address,m->msg_name,io->address_size)) return -EFAULT;
    return 0;
}
long md_socket_payload_scatter(struct md_ipc_io_message *io, struct md_msghdr *m, long result) {
    if (result<0) return result;
    size_t copied=0, remaining=(size_t)result<io->size ? (size_t)result : io->size;
    for (size_t i=0;remaining && i<m->msg_iovlen;++i) {
        struct iovec v=m->msg_iov[i];
        size_t n=v.iov_len<remaining ? v.iov_len : remaining;
        long error=io_transfer(io,v.iov_base,n,copied,0,1,io->size>sizeof(io->data));
        if (error) return error;
        copied+=n; remaining-=n;
    }
    if (io->control_size>m->msg_controllen || io->address_size>sizeof(io->address)) return -EPROTO;
    long error=io_transfer(io,m->msg_control,io->control_size,0,1,1,m->msg_controllen>sizeof(io->control));
    if (error) return error;
    if (m->msg_name && md_write_memory(m->msg_name,&io->address,
            m->msg_namelen<io->address_size ? m->msg_namelen : io->address_size)) return -EFAULT;
    m->msg_controllen=io->control_size; m->msg_namelen=io->address_size; m->msg_flags=io->flags;
    return result;
}
/* Snapshot the entire declared span, including padding, before interpreting
 * any rights. Removing rights only moves later headers towards the start. */
static long capture_control(struct md_task_outgoing_frame *frame,const struct md_msghdr *original,
        char *control,size_t capacity,size_t *misc,size_t *credential_offset) {
    size_t size=original->msg_controllen;
    if (!size) return 0;
    if (size>capacity) return -EINVAL;
    long error=md_read_memory(control,original->msg_control,size);
    if (error) return error;
    for (size_t pos=0;size-pos>=sizeof(struct md_cmsghdr);) {
        struct md_cmsghdr h;
        memcpy(&h,control+pos,sizeof(h));
        if (h.cmsg_len<MD_CMSG_LEN(0) || h.cmsg_len>size-pos) return -EINVAL;
        size_t step=MD_CMSG_ALIGN(h.cmsg_len);
        if (h.cmsg_level==SOL_SOCKET && h.cmsg_type==SCM_RIGHTS) {
            size_t count=(h.cmsg_len-MD_CMSG_LEN(0))/sizeof(int);
            if (count>MD_TASK_SEND_INPUTS-frame->input.count) return -EINVAL;
            memcpy(frame->input.keep+frame->input.count,control+pos+MD_CMSG_LEN(0),count*sizeof(int));
            frame->input.count+=count;
        } else {
            if (step>capacity-*misc) return -EINVAL;
            if (pos!=*misc) memmove(control+*misc,control+pos,h.cmsg_len);
            memset(control+*misc+h.cmsg_len,0,step-h.cmsg_len);
            if (h.cmsg_level==SOL_SOCKET && h.cmsg_type==SCM_CREDENTIALS) {
                if (frame->options.credentials || h.cmsg_len!=MD_CMSG_LEN(sizeof(struct ucred))) return -EINVAL;
                frame->options.credentials=1;
                *credential_offset=*misc+MD_CMSG_LEN(0);
                memcpy(&frame->options.claimed,control+*credential_offset,sizeof(struct ucred));
            }
            *misc+=step;
        }
        if (step>size-pos) break;
        pos+=step;
    }
    return 0;
}
static long send_captured(const struct md_msghdr *original, const unsigned long *a,
        void *control,size_t capacity,int mapped,const struct iovec *sendto,
        const struct sockaddr_un *named,size_t *requested) {
    long address=md_adapter_buffer_take();
    if (address<0) return address;
    struct md_task_outgoing_frame *frame=(void *)address;
    frame->message=*original;
    frame->options=(struct md_ipc_send_options){.addressed=original->msg_name!=NULL,
        .length=original->msg_name ? original->msg_namelen : 0};
    frame->input=(struct md_task_send){.message=(uintptr_t)&frame->message,
        .token_slot=(uintptr_t)control+MD_CMSG_LEN(0),
        .socket=(int)a[0],.flags=(int)a[2],.count=1,.keep={(int)a[0]}};
    if (sendto) { frame->input.sendto=1; frame->input.payload=*sendto; }
    long result=0;
    if (frame->options.length>(named ? sizeof(*named) : sizeof(frame->options.address))) result=-EINVAL;
    else if (named) memcpy(&frame->options.address,named,frame->options.length);
    else if (frame->options.length)
        result=md_read_memory(&frame->options.address,original->msg_name,frame->options.length);
    size_t misc=0, credential_offset=0;
    if (!result) result=capture_control(frame,original,control,capacity,&misc,&credential_offset);
    if (!result) result=md_socket_capture_inputs(md_guest_buffer_control(MD_FS_BUFFER_SEND_PREPARE,0,0),
        &frame->scratch.capture.capture,frame->input.keep,frame->input.count);
    if (!result) {
        unsigned data=frame->input.count-1;
        unsigned expected=(frame->transport==MD_IPC_TRANSPORT_ORIGINS_V1 && data ? 1 : data)
            +frame->destination.credentials;
        size_t rights=frame->rights ? MD_CMSG_SPACE(frame->rights*sizeof(int)) : 0;
        if (frame->rights>MD_FD_RECEIPT_MAX || frame->rights!=expected || rights>capacity-misc) result=-EPROTO;
        else {
            if (frame->options.credentials) {
                /* The worker validates the logical claim for both boundaries.
                 * Only adapted peers receive its identity capsule; native peers
                 * always see the actual sender, never guest root credentials. */
                struct ucred native={(pid_t)RAW0(getpid),(uid_t)RAW0(getuid),(gid_t)RAW0(getgid)};
                memcpy((char *)control+credential_offset,&native,sizeof(native));
            }
            if (misc) memmove((char *)control+rights,control,misc);
            /* recvmsg in the private helper fills the initial rights block. */
            frame->message.msg_control=rights+misc ? control : NULL;
            frame->message.msg_controllen=rights+misc;
            if (frame->destination.credentials) {
                struct md_cmsghdr *h=control;
                memset(control,0,rights);
                *h=(struct md_cmsghdr){.cmsg_len=MD_CMSG_LEN(frame->rights*sizeof(int)),
                    .cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
            }
            if (frame->options.addressed) {
                frame->message.msg_name=&frame->destination.address;
                frame->message.msg_namelen=frame->destination.length;
            }
            if (frame->destination.credentials) {
                struct md_socket_vectors vectors;
                struct md_msghdr view=frame->message;
                frame->scratch.capture.io.batch_count=0;
                result=md_socket_vectors_open(&vectors,&view);
                if (!result) {
                    result=md_socket_payload_prepare(&frame->scratch.capture.io,&view,1,requested);
                    md_socket_vectors_close(&vectors);
                }
            }
            /* COMMIT consumes the lease. A mapped control vector still needs
             * its caller to unmap it after the send. */
            if (!result) return md_guest_buffer_control(MD_FS_BUFFER_SEND_COMMIT,mapped,0);
        }
    }
    long released=md_adapter_buffer_release();
    return result<0 ? result : released ? released : result;
}
long md_socket_ancillary_send(const struct md_msghdr *m,const unsigned long *a,size_t *requested) {
    size_t size=MD_CMSG_ALIGN(m->msg_controllen)+MD_CMSG_SPACE(MD_FD_RECEIPT_MAX*sizeof(int));
    _Alignas(struct md_cmsghdr) char local[4096];
    void *storage = size < m->msg_controllen ? NULL : buffer(size,local,sizeof(local));
    if (!storage) return -ENOMEM;
    long r=send_captured(m,a,storage,size,storage!=local,NULL,NULL,requested);
    release(storage,local,size); return r;
}
long md_socket_ancillary_named(const struct md_msghdr *header,const unsigned long *a,
        const struct sockaddr_un *name,size_t *requested) {
    /* A brokered datagram to an adapted endpoint carries the original
     * sender's identity. The application still supplies no ancillary data. */
    _Alignas(struct md_cmsghdr) char control[MD_CMSG_SPACE(sizeof(int))];
    if (header) return send_captured(header,a,control,sizeof(control),0,NULL,name,requested);
    struct iovec payload={(void *)a[1],a[2]};
    struct md_msghdr message={.msg_name=(void *)a[4],.msg_namelen=(unsigned)a[5],.msg_iov=&payload,.msg_iovlen=1};
    unsigned long args[6]={a[0],(uintptr_t)&message,a[3]};
    return send_captured(&message,args,control,sizeof(control),0,&payload,name,NULL);
}
static void append(struct md_rights_output *output, int type, int level, const void *data, size_t size) {
    size_t capacity=output->capacity, used=output->used;
    size_t room = used < capacity ? capacity-used : 0;
    if (room < MD_CMSG_LEN(size)) *output->out_flags |= MSG_CTRUNC;
    if (room < sizeof(struct md_cmsghdr)) return;
    size_t copied = room-MD_CMSG_LEN(0) < size ? room-MD_CMSG_LEN(0) : size;
    struct md_cmsghdr h = {.cmsg_len=MD_CMSG_LEN(copied),.cmsg_level=level,.cmsg_type=type};
    /* Ancillary copy faults leave the payload delivered, with no advance of
     * the control cursor. SCM_RIGHTS has its own per-descriptor commit below. */
    char *start=(char *)output->control+used;
    if (md_write_memory(start,&h,sizeof(h)) < 0
            || md_write_memory(start+MD_CMSG_LEN(0),data,copied) < 0) return;
    size_t step = MD_CMSG_SPACE(copied);
    output->used+=step < room ? step : room;
}
/* A direct write carries no sender token. Resolve its kernel PID and both
 * real IDs in the same turn using the receive lease, never on the write path. */
static long kernel_sender(struct md_rights_output *output,struct ucred *sender) {
    unsigned long ids=md_owner_pair(sender->uid,sender->gid);
    long result;
    if (output->frame) result=md_guest_buffer_control(MD_BUFFER_SENDER,sender->pid,ids);
    else {
        struct md_adapter_input input=md_adapter_buffer_begin(MD_BUFFER_SENDER,sender->pid,ids);
        output->frame=input.buffer; result=input.value;
    }
    if (!result) memcpy(sender,output->frame,sizeof(*sender));
    return result;
}
static long publish_control(const struct md_fs *fs,struct md_msghdr m,unsigned receive_flags,
        struct md_rights_output *output) {
    struct ucred claimed={0}; int have_claim=0, sender=-1;
    int indices[MD_FD_RECEIPT_MAX]; struct md_received_message plan; unsigned entries=0;
    plan.count=0;
    for (struct md_cmsghdr *h=MD_CMSG_FIRSTHDR(&m);h;h=next_header(&m,h)) {
        if (h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS) continue;
        size_t count=(h->cmsg_len-MD_CMSG_LEN(0))/sizeof(int);
        if (count>MD_FD_RECEIPT_MAX-entries) return -EPROTO;
        memcpy(indices+entries,MD_CMSG_DATA(h),count*sizeof(int)); entries+=count;
    }
    if (entries && fs->endpoint[0]) {
        long error=md_fs_buffer_inspect(indices,entries,&plan,output);
        if (error) return error;
    } else if (entries) {
        /* Native peers exchange kernel rights only, never worker tokens. */
        for (unsigned i=0;i<entries;++i) {
            plan.first[i]=i;
            plan.entries[i]=(struct md_received_info){.index=indices[i]};
        }
        plan.first[entries]=entries;
    }
    /* Identify capabilities before rebuilding headers: the kernel can coalesce
     * ordinary descriptors and the identity descriptor into one SCM_RIGHTS. */
    for (unsigned i=0;i<plan.count;++i) if (plan.entries[i].flags&MD_RECEIVED_CREDENTIALS) {
        claimed=plan.entries[i].credentials; have_claim=1; sender=plan.entries[i].index;
    }
    unsigned entry=0;
    void *out=output->control;
    for (struct md_cmsghdr *h=MD_CMSG_FIRSTHDR(&m); h; h=next_header(&m,h)) {
        const void *data=MD_CMSG_DATA(h); size_t n=h->cmsg_len-MD_CMSG_LEN(0);
        if (h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_CREDENTIALS && n==sizeof(claimed)) {
            if (!have_claim) {
                memcpy(&claimed,data,sizeof(claimed));
                long result=claimed.pid>0 ? kernel_sender(output,&claimed) : md_socket_visible_peer(fs,&claimed);
                if (result) return result;
            }
            data=&claimed;
        }
        if (h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_PIDFD && n==sizeof(int)) {
            int index; memcpy(&index,data,sizeof(index));
            if (index<0) {
                append(output,SCM_PIDFD,SOL_SOCKET,data,n);
                continue;
            }
            const unsigned char selector=0;
            if (have_claim) {
                if (sender<0) return -EPROTO;
                index=sender;
            }
            size_t start=output->used;
            output->flags=receive_flags|MSG_CMSG_CLOEXEC;
            long result=md_fs_buffer_publish(have_claim ? MD_RECEIVED_APPLICATION : MD_RECEIVED_KERNEL,
                &index,&selector,1,output);
            if (result<0) return result;
            if (output->used>start) {
                int type=SCM_PIDFD;
                long error=md_write_memory((char *)out+start+offsetof(struct md_cmsghdr,cmsg_type),&type,sizeof(type));
                if (error) return error;
            }
            continue;
        }
        if (h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS) {
            size_t count=0; unsigned char selectors[MD_FD_RECEIPT_MAX];
            for (size_t i=0;i<n/sizeof(int);i++,entry++) {
                for (unsigned j=plan.first[entry];j<plan.first[entry+1];++j) {
                    const struct md_received_info *info=&plan.entries[j];
                    if (info->flags&MD_RECEIVED_CREDENTIALS) continue;
                    if (count==MD_FD_RECEIPT_MAX || info->index<0) return -EPROTO;
                    selectors[count]=(unsigned char)info->selectors;
                    indices[count++]=info->index;
                }
            }
            if (!count) continue;
            output->flags=receive_flags;
            long result=md_fs_buffer_publish(fs->endpoint[0] ? MD_RECEIVED_APPLICATION : MD_RECEIVED_KERNEL,
                indices,selectors,count,output);
            if (result<0) return result;
            continue;
        }
        append(output,h->cmsg_type,h->cmsg_level,data,n);
    }
    return 0;
}
static long publish(const struct md_fs *fs, const struct md_msghdr *original,
        struct md_msghdr m, void *destination, unsigned receive_flags, void **lease) {
    struct md_rights_output output={.control=original->msg_control,
        .capacity=original->msg_control ? original->msg_controllen : 0,.out_flags=&m.msg_flags,.frame=*lease};
    long copied=m.msg_controllen ? publish_control(fs,m,receive_flags,&output) : 0;
    *lease=output.frame;
    if (copied) return copied;
    struct md_msghdr *target=destination;
    if (original->msg_name) {
        unsigned length=m.msg_namelen;
        copied=md_namespace_socket_restore(fs,m.msg_name,&length,lease);
        if (!copied) copied=md_socket_address_result(original->msg_name,original->msg_namelen,
            &target->msg_namelen,m.msg_name,length);
    }
    if (!copied) copied=md_write_memory(&target->msg_flags,&m.msg_flags,sizeof(m.msg_flags));
    if (!copied) copied=md_write_memory(&target->msg_controllen,&output.used,sizeof(output.used));
    return copied;
}
static long receive_capture(struct md_task_receive_frame *frame) {
    return md_socket_capture_inputs(md_guest_buffer_control(MD_FS_BUFFER_TASK_RECEIVE,0,0),
        &frame->capture,&frame->input.socket,1);
}
/* Bounded scratch fits in the existing 512 KiB adapter stack. Empty receives
 * then own no mappings to retire after the native result is known. */
enum { INLINE_RECEIVE_BATCH=128 };
struct batch_item {
    struct md_msghdr original;
    struct md_socket_vectors vectors;
    int opened;
    void *buffer;
    size_t size;
    struct sockaddr_storage address;
    _Alignas(struct md_cmsghdr) char local[256];
};
static long publish_entry(const struct md_fs *fs,const struct md_task_receive *input,
        const struct batch_item *item,const struct md_mmsghdr *message,struct md_mmsghdr *target,void **lease) {
    long error=publish(fs,&item->original,message->msg_hdr,&target->msg_hdr,
        (unsigned)input->flags,lease);
    return error ? error : md_write_memory(&target->msg_len,&message->msg_len,sizeof(message->msg_len));
}

/* The private receiver writes payloads in place but returns headers separately.
 * When publishing entry i, preserve only bytes already written by a later
 * completed payload. Slot ownership still comes from the private control data. */
struct payload_range { uintptr_t start,end; };
static struct payload_range payload_range(const void *p,size_t size) {
    /* AArch64 address tags are not part of the virtual address. Keep the
     * original tagged pointer for the actual fault-aware copies. */
    uintptr_t start=(uintptr_t)p & (UINTPTR_MAX>>8);
    return (struct payload_range){start,start+size};
}
static int overlaps(struct payload_range a,struct payload_range b) {
    return a.start<b.end && b.start<a.end;
}
static struct payload_range payload_bounds(const struct md_mmsghdr *message) {
    struct payload_range all={UINTPTR_MAX,0};
    size_t left=message->msg_len;
    for (size_t i=0;left && i<message->msg_hdr.msg_iovlen;++i) {
        struct iovec v=message->msg_hdr.msg_iov[i];
        size_t n=v.iov_len<left ? v.iov_len : left;
        if (!n) continue;
        struct payload_range r=payload_range(v.iov_base,n);
        if (r.start<all.start) all.start=r.start;
        if (r.end>all.end) all.end=r.end;
        left-=n;
    }
    return all;
}
struct batch_output {
    struct payload_range range;
    char *saved;
};
static long copy_intersections(struct batch_output *out,const struct md_mmsghdr *messages,
        const struct payload_range *bounds,unsigned count,int restore) {
    for (unsigned i=0;i<count;++i) {
        if (!overlaps(bounds[i],out->range)) continue;
        const struct md_msghdr *m=&messages[i].msg_hdr;
        size_t left=messages[i].msg_len;
        for (size_t j=0;left && j<m->msg_iovlen;++j) {
            struct iovec v=m->msg_iov[j];
            size_t n=v.iov_len<left ? v.iov_len : left;
            left-=n;
            struct payload_range r=payload_range(v.iov_base,n);
            uintptr_t lo=r.start>out->range.start ? r.start : out->range.start;
            uintptr_t hi=r.end<out->range.end ? r.end : out->range.end;
            if (lo>=hi) continue;
            void *data=(char *)v.iov_base+(lo-r.start);
            char *saved=out->saved+(lo-out->range.start);
            long error=restore ? md_write_memory(data,saved,hi-lo) : md_read_memory(saved,data,hi-lo);
            if (error) return error;
        }
    }
    return 0;
}
static __attribute__((noinline)) long publish_private_batch(const struct md_fs *fs,
        const struct md_task_receive *input,const struct batch_item *items,struct md_mmsghdr *target,
        void **lease,unsigned completed,long result) {
    const struct md_mmsghdr *messages=(void *)input->messages;
    struct payload_range bounds[MD_IPC_IO_BATCH],all={UINTPTR_MAX,0};
    for (unsigned i=1;i<completed;++i) {
        bounds[i]=payload_bounds(&messages[i]);
        if (bounds[i].start<all.start) all.start=bounds[i].start;
        if (bounds[i].end>all.end) all.end=bounds[i].end;
    }
    for (unsigned i=0;i<completed;++i) {
        const struct md_msghdr *m=&items[i].original;
        unsigned later=completed-i-1;
        char header[sizeof(*target)],address[sizeof(struct sockaddr_storage)],local[2048];
        struct batch_output outputs[3];
        unsigned count=0;
        size_t capacity=m->msg_control && messages[i].msg_hdr.msg_controllen ? m->msg_controllen : 0;
        void *control=NULL;
        if (later) {
            struct payload_range r=payload_range(&target[i],sizeof(*target));
            if (overlaps(all,r)) outputs[count++]=(struct batch_output){r,header};
            if (m->msg_name && m->msg_namelen) {
                size_t size=m->msg_namelen<sizeof(address) ? m->msg_namelen : sizeof(address);
                r=payload_range(m->msg_name,size);
                if (overlaps(all,r)) outputs[count++]=(struct batch_output){r,address};
            }
            if (capacity && overlaps(all,r=payload_range(m->msg_control,capacity))) {
                control=buffer(capacity,local,sizeof(local));
                if (!control) return i ? (long)i : -ENOMEM;
                outputs[count++]=(struct batch_output){r,control};
            }
        }
        long error=0;
        for (unsigned j=0;!error && j<count;++j)
            error=copy_intersections(&outputs[j],messages+i+1,bounds+i+1,later,0);
        if (!error) error=publish_entry(fs,input,items+i,messages+i,target+i,lease);
        for (unsigned j=0;!error && j<count;++j)
            error=copy_intersections(&outputs[j],messages+i+1,bounds+i+1,later,1);
        release(control,local,capacity);
        if (error) return i ? (long)i : error;
    }
    return result;
}
static long receive_batch_owned(const struct md_fs *fs, struct md_task_receive input,
        struct batch_item *items, struct md_mmsghdr *target, void **lease) {
    struct md_task_receive_frame *frame=*lease;
    struct md_mmsghdr *messages=(void *)input.messages;
    struct md_ipc_io_message *io=&frame->io;
    frame->io_completed=0;
    io->batch_count=0;
    io->timed=input.timeout!=0; io->timeout=(struct timespec){0};
    long result=input.timeout ? md_read_memory(&io->timeout,(void *)input.timeout,sizeof(io->timeout)) : 0;
    unsigned prepared=0;
    while (!result && prepared<input.count) {
        struct batch_item *item=&items[prepared];
        struct md_msghdr *view=&messages[prepared].msg_hdr;
        result=md_socket_invalid_name(view) ? -EINVAL : md_socket_vectors_open(&item->vectors,view);
        struct md_ipc_io_layout *layout=&io->layouts[prepared++];
        if (!result) {
            item->opened=1;
            if (item->vectors.items!=item->vectors.local) input.finish_error=0;
            result=md_socket_payload_layout(io,view);
        }
        if (result==-EFAULT || result==-EMSGSIZE || result==-EINVAL) {
            *layout=(struct md_ipc_io_layout){.vector_error=(int)result}; result=0;
            break;
        }
        if (!result) *layout=(struct md_ipc_io_layout){.size=io->size,
            .control_size=io->control_size,.address_size=io->address_size};
    }
    if (!result) {
        io->batch_count=input.count;
        input.batch_prepared=prepared; input.inline_receive=1;
    }
    frame->input=input;
    long captured=receive_capture(frame);
    int brokered=captured==MD_IPC_TASK_IO;
    if (captured && !brokered) return captured;
    if (brokered && result) return result;
    result=frame->result;
    unsigned completed=0;
    struct timespec timeout={0};
    if (brokered) {
        if (!frame->io_completed || io->batch_count>prepared) return -EPROTO;
        completed=io->batch_count;
        timeout=io->timeout;
    } else {
        /* A timeout-copy fault does not undo the helper's completed entries. */
        while (completed<input.count && messages[completed].msg_len!=UINT_MAX) ++completed;
        if (completed>1) return publish_private_batch(fs,&input,items,target,lease,completed,result);
    }
    /* A later payload can overwrite an earlier header. Finish one record
     * before scattering the next. Publishing rights can retire the lease;
     * only the captured IO owner, not the mapped frame, spans records. */
    for (unsigned i=0;i<completed;++i) {
        struct md_mmsghdr *message=&messages[i];
        if (brokered) {
            if (!*lease) {
                long address=md_adapter_buffer_take();
                if (address<0) { result=i ? (long)i : address; break; }
                *lease=(void *)address;
            }
            io=&((struct md_task_receive_frame *)*lease)->io;
            io->batch_index=i;
            long length=md_guest_buffer_control(MD_FS_BUFFER_IPC_IO_SELECT,0,0);
            length=md_socket_payload_scatter(io,&message->msg_hdr,length);
            if (length<0) { result=i ? (long)i : length; break; }
            message->msg_len=(unsigned)length;
        }
        long error=publish_entry(fs,&input,items+i,message,target+i,lease);
        if (error<0) { result=i ? (long)i : error; break; }
    }
    if (brokered && input.timeout && result>0 && md_write_memory((void *)input.timeout,&timeout,sizeof(timeout)))
        return -EFAULT;
    return result;
}
static long receive_owned(struct md_task_receive input, int *accepted, void **lease,unsigned long prepared) {
    *accepted=0;
    long address=prepared ? (long)prepared : md_adapter_buffer_take();
    if (address<0) return address;
    struct md_task_receive_frame *frame=(void *)address;
    *lease=frame;
    struct md_msghdr inline_view={0};
    struct iovec inline_vectors[8];
    long result;
    if (prepared && frame->prepared) {
        frame->prepared=0;
        *accepted=1;
        return md_socket_payload_scatter(&frame->io,(void *)input.messages,frame->result);
    }
    frame->io_completed=0;
    frame->io.batch_count=0;
    inline_view=*(struct md_msghdr *)input.messages;
    /* Prepare small receives before capture so its completion can also
     * perform IO. Invalid/large vectors keep the existing admission path. */
    if (inline_view.msg_iovlen<=sizeof(inline_vectors)/sizeof(*inline_vectors)
            && !md_read_memory(inline_vectors,inline_view.msg_iov,
                inline_view.msg_iovlen*sizeof(*inline_vectors))) {
        inline_view.msg_iov=inline_vectors;
        input.inline_receive=!md_socket_payload_layout(&frame->io,&inline_view) && md_ipc_io_inline(&frame->io);
    }
    frame->input=input;
    result=receive_capture(frame);
    if (result==MD_IPC_TASK_IO) {
        if (frame->io_completed) {
            *accepted=1;
            result=md_socket_payload_scatter(&frame->io,&inline_view,frame->result);
            struct md_msghdr *m=(void *)input.messages;
            m->msg_namelen=inline_view.msg_namelen; m->msg_controllen=inline_view.msg_controllen;
            m->msg_flags=inline_view.msg_flags;
        } else {
            struct md_msghdr *m=(void *)input.messages;
            struct md_msghdr view=*m;
            struct md_socket_vectors vectors;
            frame->io.batch_count=0;
            result=md_socket_vectors_open(&vectors,&view);
            if (!result) {
                result=md_socket_payload_prepare(&frame->io,&view,0,NULL);
                if (!result) {
                    result=md_guest_buffer_control(MD_FS_BUFFER_IPC_RECEIVE,0,0);
                    *accepted=1;
                    result=md_socket_payload_scatter(&frame->io,&view,result);
                    m->msg_namelen=view.msg_namelen; m->msg_controllen=view.msg_controllen; m->msg_flags=view.msg_flags;
                }
                md_socket_vectors_close(&vectors);
            }
        }
    } else if (!result) { *accepted=1; result=frame->result; }
    return result;
}
long md_socket_ancillary_receive(const struct md_fs *fs,const unsigned long *a,unsigned long prepared) {
    struct md_msghdr original;
    struct md_task_receive_frame *frame=(void *)prepared;
    int captured=frame && frame->prepared;
    long r=0;
    if (captured) original=frame->original;
    else r=md_read_memory(&original,(void *)a[1],sizeof(original));
    if (r<0) return md_socket_invoke(SYS_recvmsg,a);
    if (md_socket_invalid_name(&original)) return -EINVAL;
    size_t capacity=original.msg_control?original.msg_controllen:0;
    size_t size=md_task_receive_capacity(capacity);
    if (!size) return -ENOBUFS;
    _Alignas(struct md_cmsghdr) char local[2048]; void *storage=buffer(size,local,sizeof(local));
    if (!storage) return -ENOMEM;
    memset(storage,0,size);
    struct md_msghdr m=original; m.msg_control=storage; m.msg_controllen=size;
    if (captured) m.msg_iov=frame->vectors;
    struct sockaddr_storage address={0};
    if (original.msg_name) { m.msg_name=&address; m.msg_namelen=sizeof(address); }
    int accepted=0; void *lease=NULL;
    r=receive_owned((struct md_task_receive){.socket=(int)a[0],.messages=(uintptr_t)&m,
        .accepts_rights=md_socket_control_capacity(capacity)!=0,
        .flags=(int)a[2],.count=1,.finish_error=storage==local},&accepted,&lease,prepared);
    if (accepted && r >= 0) {
        long error=publish(fs,&original,m,(void *)a[1],(unsigned)a[2],&lease);
        if (error < 0) r=error;
    }
    release(storage,local,size);
    return lease ? md_adapter_buffer_finish(0,r) : r;
}
long md_socket_ancillary_batch(const struct md_fs *fs, const unsigned long *a,unsigned long input_buffer) {
    unsigned count=(unsigned)a[2];
    if (!count || (!fs->endpoint[0] && !fs->project_ids)) return md_socket_invoke(SYS_recvmmsg,a);
    if (count > MD_IPC_IO_BATCH) count=MD_IPC_IO_BATCH;
    size_t size=count*(sizeof(struct batch_item)+sizeof(struct md_mmsghdr));
    _Alignas(struct md_mmsghdr) char local[INLINE_RECEIVE_BATCH*(sizeof(struct batch_item)+sizeof(struct md_mmsghdr))];
    void *memory=buffer(size,local,sizeof(local));
    if (!memory) return -ENOMEM;
    memset(memory,0,size);
    struct md_mmsghdr *messages=memory;
    struct batch_item *items=(void *)(messages+count);
    long error=0; unsigned prepared=0;
    int finish_error=memory==local, accepts_rights=0;
    for (; prepared<count; prepared++) {
        struct batch_item *item=&items[prepared];
        messages[prepared].msg_len=UINT_MAX;
        error=md_read_memory(&messages[prepared].msg_hdr,
            (void *)(a[1]+prepared*sizeof(*messages)),sizeof(struct md_msghdr));
        if (error < 0) {
            /* Keep failed input validation inside the native batch, after its
             * successful prefix and before consuming the faulting message. */
            messages[prepared++].msg_hdr=(struct md_msghdr){.msg_iov=NULL,.msg_iovlen=1};
            break;
        }
        item->original=messages[prepared].msg_hdr;
        if (md_socket_invalid_name(&item->original)) { ++prepared; break; }
        size_t capacity=item->original.msg_control?item->original.msg_controllen:0;
        accepts_rights|=md_socket_control_capacity(capacity)!=0;
        item->size=md_task_receive_capacity(capacity);
        if (!item->size) { error=-ENOBUFS; break; }
        item->buffer=buffer(item->size,item->local,sizeof(item->local));
        if (!item->buffer) { error=-ENOMEM; break; }
        if (item->buffer!=item->local) finish_error=0;
        messages[prepared].msg_hdr.msg_control=item->buffer;
        messages[prepared].msg_hdr.msg_controllen=item->size;
        if (item->original.msg_name) {
            messages[prepared].msg_hdr.msg_name=&item->address;
            messages[prepared].msg_hdr.msg_namelen=sizeof(item->address);
        }
    }
    void *lease=NULL;
    long result=error;
    if (prepared) {
        long address=input_buffer ? (long)input_buffer : md_adapter_buffer_take();
        if (address<0) result=address;
        else {
            lease=(void *)address;
            result=receive_batch_owned(fs,(struct md_task_receive){.socket=(int)a[0],
                .messages=(uintptr_t)messages,.count=prepared,.batch=1,.flags=(int)a[3],.timeout=a[4],
                .finish_error=finish_error,.accepts_rights=accepts_rights},items,(void *)a[1],&lease);
        }
    }
    for (unsigned i=0;i<count;i++) {
        if (items[i].opened) md_socket_vectors_close(&items[i].vectors);
        release(items[i].buffer,items[i].local,items[i].size);
    }
    release(memory,local,size);
    return lease ? md_adapter_buffer_finish(0,result) : result;
}
