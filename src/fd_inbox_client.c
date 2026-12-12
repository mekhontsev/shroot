#define _GNU_SOURCE
#include "fd_inbox.h"
#include "interception.h"
#include "raw.h"
#include "task_call_arguments.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>

static long channel_notice(unsigned purpose,uint64_t name,int number,uint64_t cookie) {
    if (purpose==MD_GUEST_FD_CHANNEL)
        return RAW6(prctl,purpose,0,0,name,number,cookie);
    struct md_task_call_arguments request={.number=SYS_gettid,
        .value={purpose,0,0,name,(unsigned)number,cookie}};
    return md_guest_buffer_replay(&request);
}
long md_guest_channel_inbox(unsigned purpose,int *joined) {
    uint64_t name;
    int inbox=md_fd_inbox_open(&name);
    if (inbox<0) return inbox;
    long result=channel_notice(purpose,name,inbox,0);
    if (result<=INT_MAX || (int)result!=inbox) {
        md_fd_inbox_close(inbox);
        return result<0 ? result : -EPROTO;
    }
    pid_t supervisor=(pid_t)(result>>32);
    int fd=md_fd_inbox_take(inbox,supervisor);
    if (fd==-EMFILE && joined) {
        /* The caller could open its listener but not accept a second FD.
         * Connect from its single slot; the supervisor accepts and retains
         * both endpoints just as for a transported socketpair. */
        result=channel_notice(purpose,MD_FD_CHANNEL_JOIN,inbox,0);
        if (result<0) return result;
        fd=md_fd_inbox_join((uint64_t)result,supervisor);
        name=MD_FD_CHANNEL_JOIN;
    }
    if (fd<0) return fd;
    uint64_t cookie=0;
    socklen_t length=sizeof(cookie);
    result=RAW5(getsockopt,fd,SOL_SOCKET,SO_COOKIE,&cookie,&length);
    if (!result && (length!=sizeof(cookie) || !cookie || (name!=MD_FD_CHANNEL_JOIN && fd!=inbox))) result=-EPROTO;
    if (result<0) {
        md_fd_inbox_close(fd);
        return result;
    }
    /* A lost acknowledgement leaves an uncertain channel, not authority to
     * close this number. The table owner resolves its cookie on next use. */
    if (name==MD_FD_CHANNEL_JOIN) *joined=fd;
    return channel_notice(purpose,name,fd,cookie);
}

/* Bootstrap and the private helper are sole owners of their respective
 * tables. Neither may enter application code with an unfinished transfer. */
long md_private_fd_receive(unsigned operation,unsigned long argument,unsigned kind) {
    uint64_t name;
    int inbox=md_fd_inbox_open(&name);
    if (inbox<0) return inbox;
    long result;
    if (operation==MD_GUEST_TASK_HELPER) {
        struct md_task_call_arguments request={.number=SYS_gettid,
            .value={operation,argument,kind,name,(unsigned)inbox}};
        do result=md_guest_buffer_replay(&request); while (result==-EINTR);
    } else {
        do result=RAW5(prctl,operation,argument,kind,name,inbox); while (result==-EINTR);
    }
    if (result<=INT_MAX) {
        md_fd_inbox_close(inbox);
        /* Checking an executable need not replace it. */
        return result<0 || (operation==MD_GUEST_MAP_IMAGE && kind==MD_IMAGE_PROGRAM && !result)
            ? result : -EPROTO;
    }
    int fd=md_fd_inbox_take(inbox,(pid_t)(result>>32));
    if (fd<0) return fd;
    /* An unconstrained transfer follows the receipt. Only explicit SETFD
     * requests can replace another slot. AT_EXECFD is already registered
     * with the image owner, so its slot must match without replacement. */
    int execfd=operation==MD_GUEST_MAP_IMAGE && kind==MD_IMAGE_TAKE_EXECFD;
    int expected=inbox,target=fd;
    if (operation==MD_GUEST_MAP_IMAGE && kind==MD_IMAGE_PROGRAM) expected=target=(int)argument;
    if (operation==MD_GUEST_TASK_HELPER && argument!=MD_HELPER_FD_RECEIVER) expected=target=(int)result;
    if (target<0 || (int)result!=expected || (execfd && fd!=inbox)) result=-EPROTO;
    else if (target!=fd) {
        result=RAW3(dup3,fd,target,O_CLOEXEC);
        if (result==-EBADF) result=-EMFILE;
    }
    else if (execfd) result=RAW3(fcntl,fd,F_SETFD,0);
    if (result<0 || fd!=target) md_fd_inbox_close(fd);
    return result<0 ? result : target;
}
