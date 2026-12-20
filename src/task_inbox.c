#define _GNU_SOURCE
#include "task_inbox.h"
#include "fd_channel.h"
#include "fd_origins.h"
#include "fd_inbox.h"
#include "fd_receipt.h"
#include "interception_memory.h"
#include "task_call.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

enum { OPEN, CONNECT, RECEIVE, PLACE, CLOSE_RIGHT, CLOSE_SOCKET, CLOSE_LAST, DONE };
struct parcel {
    struct sockaddr_un address;
    socklen_t length;
    uint64_t token;
    struct md_fd_receipt receipt;
};
static int issue(struct md_task_inbox *p,struct md_task_call *call,unsigned stage,
        long nr,unsigned long a,unsigned long b,unsigned long c) {
    p->stage=stage;
    return md_task_call_again(call,&(struct md_task_call_arguments){.number=nr,.value={a,b,c}});
}
void md_task_inbox_dispose(struct md_task_inbox *p) {
    if (p->channel) {
        md_fd_channel_output_end(p->channel,&p->output,p->token);
        md_fd_channel_release(p->channel);
        p->channel=NULL;
    }
    if (p->server>=0) close(p->server);
    md_buffer_release(&p->buffer);
    p->server=-1;
}
static int finish(struct md_task_inbox *p,struct md_task_call *call) {
    if (p->received>=0 && p->received!=p->result)
        return issue(p,call,CLOSE_RIGHT,SYS_close,p->received,0,0);
    if (p->client>=0 && p->client!=p->result)
        return issue(p,call,CLOSE_SOCKET,SYS_close,p->client,0,0);
    md_task_inbox_dispose(p);
    p->stage=DONE;
    return 1;
}
static int receive(struct md_task_inbox *p,struct md_task_call *call,struct parcel *data,int endpoint) {
    uintptr_t address=p->remote+offsetof(struct parcel,receipt);
    struct md_fd_receipt *r=&data->receipt;
    md_fd_receipt_reset(r,1);
    r->vector.iov_base=(void *)(address+offsetof(struct md_fd_receipt,byte));
    if (p->channel) {
        r->vector=(struct iovec){(void *)(p->remote+offsetof(struct parcel,token)),sizeof(data->token)};
        data->token=0;
    }
    r->message.msg_iov=(void *)(address+offsetof(struct md_fd_receipt,vector));
    r->message.msg_control=(void *)(address+offsetof(struct md_fd_receipt,control));
    return issue(p,call,RECEIVE,SYS_recvmsg,endpoint,address,
        MSG_DONTWAIT|(p->request.newfd_flags&O_CLOEXEC ? MSG_CMSG_CLOEXEC : 0));
}
/* The install already owns the table turn. Reuse a confirmed endpoint
 * without taking another table turn or consuming the destination slot.
 * A fork peer can own the output queue: never wait for it in this stop. */
static int offer(struct md_task_inbox *p,struct md_fd_origins *files,int *endpoint) {
    int error=md_fd_origins_channel(files,endpoint,&p->channel);
    if (error || !p->channel) return error==-ESTALE ? 0 : error;
    int started=md_fd_channel_output_start(p->channel,&p->output,NULL);
    if (started>0) {
        error=md_fd_channel_output_send(p->channel,p->request.srcfd,&p->token);
        return error ? error : 1;
    }
    md_fd_channel_output_end(p->channel,&p->output,0);
    md_fd_channel_release(p->channel);
    p->channel=NULL;
    return started;
}
int md_task_inbox_begin(struct md_task_inbox *p,pid_t recipient,struct md_interception_memory *memory,
        struct md_fd_origins *files,
        const struct seccomp_notif_addfd *add,struct md_task_call *call) {
    *p=(struct md_task_inbox){.request=*add,.recipient=recipient,.server=-1,.client=-1,.received=-1};
    int flags=fcntl(add->srcfd,F_GETFL);
    int error=flags<0 ? -errno : (flags&O_PATH) ? -EBADF : 0;
    if (!error) error=md_buffers_take(md_memory_buffers(memory),&p->buffer);
    struct md_buffer_span span;
    if (!error) error=md_buffer_span(&p->buffer,&span);
    if (!error) {
        p->remote=md_memory_buffer_address(memory,&p->buffer);
        if (!p->remote || span.size<offsetof(struct parcel,receipt)+md_fd_receipt_size(1)) error=-EFAULT;
    }
    if (!error) {
        int endpoint=-1;
        error=offer(p,files,&endpoint);
        if (error>0) return receive(p,call,span.data,endpoint);
    }
    if (!error) {
        struct parcel *data=span.data;
        p->server=md_fd_inbox_listen(&data->address,&data->length);
        if (p->server<0) error=p->server;
    }
    if (error) { p->result=error; return finish(p,call); }
    return issue(p,call,OPEN,SYS_socket,AF_UNIX,SOCK_NONBLOCK|SOCK_CLOEXEC|SOCK_SEQPACKET,0);
}
int md_task_inbox_advance(struct md_task_inbox *p,struct md_task_call *call) {
    int value=(int)call->result;
    struct md_buffer_span span;
    int error=md_buffer_span(&p->buffer,&span);
    if (error) return error;
    struct parcel *data=span.data;
    const struct seccomp_notif_addfd *add=&p->request;
    if (p->stage==CLOSE_LAST) {
        p->client=-1;
        if (value<0) p->result=value;
        finish(p,call);
        return value<0 ? 1 : MD_TASK_INBOX_LAST_SLOT;
    }
    if (p->stage==CLOSE_RIGHT) p->received=-1;
    else if (p->stage==CLOSE_SOCKET) p->client=-1;
    else if (value<0) p->result=value;
    else switch (p->stage) {
    case OPEN:
        p->client=value;
        return issue(p,call,CONNECT,SYS_connect,p->client,p->remote,data->length);
    case CONNECT: {
        error=md_fd_inbox_submit(p->server,p->recipient,add->srcfd);
        if (error) { p->result=error; break; }
        return receive(p,call,data,p->client);
    }
    case RECEIVE: {
        error=md_fd_receipt_one(&data->receipt,&p->received);
        int valid=p->channel ? value==sizeof(data->token) && data->token==p->token
            : value==1 && data->receipt.byte=='f';
        /* CTRUNC with no right is proof that no installation took place.
         * Only a one-shot socket can give back the requested slot. */
        if (valid && error==-EMFILE && !p->channel &&
                (!(add->flags&SECCOMP_ADDFD_FLAG_SETFD) || add->newfd==(unsigned)p->client))
            return issue(p,call,CLOSE_LAST,SYS_close,p->client,0,0);
        if (error || !valid) {
            p->result=error ? error : -EPROTO;
            break;
        }
        /* Only the one-shot socket occupies the first free slot. */
        int target=add->flags&SECCOMP_ADDFD_FLAG_SETFD ? (int)add->newfd
            : p->channel ? p->received : p->client;
        if (target!=p->received)
            return issue(p,call,PLACE,SYS_dup3,p->received,target,add->newfd_flags);
        p->result=p->received;
        break;
    }
    case PLACE: p->result=value; break;
    default: return -EPROTO;
    }
    return finish(p,call);
}
