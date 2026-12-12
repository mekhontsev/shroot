#define _GNU_SOURCE
#include "fd_inbox.h"
#include "fs_wire.h"
#include "raw.h"
#include <errno.h>
#include <sys/socket.h>

/* Linux autobind returns a NUL and five hex digits. Carry it in a register
 * so the transport also works before any request buffer has been mapped. */
enum { NAME_BYTES=5, ADDRESS_SIZE=offsetof(struct sockaddr_un,sun_path)+1+NAME_BYTES };
static int open_socket(void) {
    return (int)RAW3(socket,AF_UNIX,MD_INBOX_TYPE,0);
}
int md_fd_inbox_listen(struct sockaddr_un *address,socklen_t *length) {
    *address=(struct sockaddr_un){.sun_family=AF_UNIX};
    int socket=open_socket();
    if (socket<0) return socket;
    long error=RAW3(bind,socket,address,sizeof(address->sun_family));
    *length=sizeof(*address);
    if (!error) error=RAW3(getsockname,socket,address,length);
    if (!error && (*length!=ADDRESS_SIZE || address->sun_family!=AF_UNIX || address->sun_path[0])) error=-EPROTO;
    if (!error) error=RAW2(listen,socket,1);
    if (error) {
        md_fd_inbox_close(socket);
        return (int)error;
    }
    return socket;
}
int md_fd_inbox_open(uint64_t *name) {
    struct sockaddr_un address;
    socklen_t length;
    int socket=md_fd_inbox_listen(&address,&length);
    if (socket<0) return socket;
    *name=0;
    memcpy(name,address.sun_path+1,NAME_BYTES);
    return socket;
}
static int authenticate(int socket,pid_t expected) {
    pid_t actual=0;
    long error=md_fs_peer(socket,&actual);
    if (error<0) return (int)error;
    return expected>0 && actual==expected ? 0 : -EACCES;
}
static int send_right(int socket,pid_t recipient,int source) {
    long error=authenticate(socket,recipient);
    if (!error) {
        long n;
        do n=md_fs_send_fds(socket,"f",1,&source,1); while (n==-EINTR);
        error=n==1 ? 0 : n<0 ? n : -EIO;
    }
    return (int)error;
}
int md_fd_inbox_offer(uint64_t name,pid_t recipient,int source) {
    if (!name || name>>(8*NAME_BYTES) || recipient<=0 || source<0) return -EINVAL;
    struct sockaddr_un address={.sun_family=AF_UNIX};
    memcpy(address.sun_path+1,&name,NAME_BYTES);
    int socket=open_socket();
    if (socket<0) return socket;
    /* A bad input number may have been the first free slot. */
    long error=socket==source ? -EBADF : RAW3(connect,socket,&address,ADDRESS_SIZE);
    if (!error) error=send_right(socket,recipient,source);
    md_fd_inbox_close(socket);
    return (int)error;
}
long md_fd_inbox_name(int socket) {
    struct sockaddr_un a;
    socklen_t size=sizeof(a);
    long r=RAW3(getsockname,socket,&a,&size);
    if (r<0) return r;
    if (size!=ADDRESS_SIZE || a.sun_family!=AF_UNIX || a.sun_path[0]) return -EPROTO;
    uint64_t name=0; memcpy(&name,a.sun_path+1,NAME_BYTES); return (long)name;
}
int md_fd_inbox_join(uint64_t name,pid_t recipient) {
    if (!name || name>=MD_FD_CHANNEL_JOIN) return -EINVAL;
    struct sockaddr_un a={.sun_family=AF_UNIX};
    int fd=open_socket();
    if (fd<0) return fd;
    long r=RAW3(bind,fd,&a,sizeof(a.sun_family));
    memcpy(a.sun_path+1,&name,NAME_BYTES);
    if (!r) r=RAW3(connect,fd,&a,ADDRESS_SIZE);
    if (!r) r=send_right(fd,recipient,fd);
    if (r<0) { md_fd_inbox_close(fd); return (int)r; }
    return fd;
}
static int accept_peer(int inbox) {
    int socket;
    do socket=(int)RAW4(accept4,inbox,NULL,NULL,MD_INBOX_FLAGS); while (socket==-EINTR);
    return socket;
}
int md_fd_inbox_accept(int inbox,pid_t recipient) {
    int socket=accept_peer(inbox);
    if (socket<0) return socket;
    int error=authenticate(socket,recipient);
    if (!error) return socket;
    md_fd_inbox_close(socket);
    return error;
}
int md_fd_inbox_joined(int listener,pid_t peer,int pair[2]) {
    int server=md_fd_inbox_accept(listener,peer);
    if (server<0) return server;
    int client=-1; char byte=0; unsigned count=0;
    long n=md_fs_receive_fds(server,&byte,1,&client,1,&count);
    int r=n<0 ? (int)n : n!=1 || count!=1 || byte!='f' ? -EPROTO : 0;
    if (!r) {
        long pid=md_fs_private_peer(client);
        r=pid<0 ? (int)pid : pid!=RAW0(getpid) ? -EACCES : 0;
    }
    /* Authenticate the received OFD as the opposite end of this exact
     * connection, not just another socket owned by the same process. */
    struct sockaddr_un a={0}; socklen_t size=sizeof(a);
    if (!r) r=(int)RAW3(getpeername,server,&a,&size);
    if (!r) {
        long name=md_fd_inbox_name(client);
        uint64_t actual=0; memcpy(&actual,a.sun_path+1,NAME_BYTES);
        if (name<0) r=(int)name;
        else if (size!=ADDRESS_SIZE || a.sun_family!=AF_UNIX || a.sun_path[0]
                || actual!=(uint64_t)name) r=-EPROTO;
    }
    if (r) {
        md_fd_inbox_close(server); if (count) md_fd_inbox_close(client);
    } else { pair[0]=server; pair[1]=client; }
    return r;
}
int md_fd_inbox_submit(int inbox,pid_t recipient,int source) {
    int socket=accept_peer(inbox);
    if (socket<0) return socket;
    int error=send_right(socket,recipient,source);
    md_fd_inbox_close(socket);
    return error;
}
int md_fd_inbox_receive(int inbox,pid_t sender,struct md_fd_receipt *receipt) {
    int socket=md_fd_inbox_accept(inbox,sender);
    /* Release capacity before recvmsg. Only the rights receipt identifies
     * the installed FD: the receive itself can consume a slot. */
    md_fd_inbox_close(inbox);
    if (socket<0) return socket;
    int result,fd;
    md_fd_receipt_reset(receipt,1);
    long n;
    do n=RAW3(recvmsg,socket,&receipt->message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); while (n==-EINTR);
    int count=md_fd_receipt_read(receipt,1,&fd);
    if (n==1 && count==1 && receipt->byte=='f') result=fd;
    else {
        if (count==1) { md_fd_inbox_close(fd); md_fd_receipt_reset(receipt,1); }
        result=n<0 ? (int)n : (receipt->message.msg_flags&MSG_CTRUNC) ? -EMFILE : -EPROTO;
    }
    md_fd_inbox_close(socket);
    return result;
}
int md_fd_inbox_take(int inbox,pid_t sender) {
    _Alignas(struct md_fd_receipt) unsigned char storage[offsetof(struct md_fd_receipt,control)+MD_CMSG_SPACE(sizeof(int))];
    return md_fd_inbox_receive(inbox,sender,(void *)storage);
}
