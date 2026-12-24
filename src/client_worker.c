#define _GNU_SOURCE
#include "client_protocol.h"
#include "fd_cleanup.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>

static int client_message(unsigned phase,int error) {
    struct shroot_client_message message={SHROOT_CLIENT_MAGIC,phase,error,0};
    long n;
    do { n=RAW6(sendto,SHROOT_CLIENT_FD,&message,sizeof(message),MSG_NOSIGNAL,NULL,0); } while (n==-EINTR);
    return n==sizeof(message) ? 0 : n<0 ? (int)n : -EIO;
}

int md_client_admit(unsigned owners) {
    if (owners>INT_MAX-SHROOT_CLIENT_OWNERS) return -EINVAL;
    int r=(int)RAW3(fcntl,SHROOT_CLIENT_FD,F_SETFD,FD_CLOEXEC);
    if (r) return r;
    /* The client packs stdio, control and lifetime descriptors contiguously. */
    unsigned first=SHROOT_CLIENT_OWNERS+owners;
    for (unsigned fd=SHROOT_CLIENT_OWNERS;fd<first;++fd)
        if (RAW2(fcntl,fd,F_GETFD)<0) return -EBADF;
    r=(int)md_close_fds_except(first,NULL,0,MD_FD_CLEANUP_PROC);
    if (!r) r=client_message(SHROOT_CLIENT_BEGIN,0);
    if (r) return r;
    struct shroot_client_message admission;
    long n;
    /* EVENT_WAIT: the client retains the child pidfd before authorizing work.
     * Disconnect cancels admission before accessing storage or the program. */
    do { n=RAW6(recvfrom,SHROOT_CLIENT_FD,&admission,sizeof(admission),MSG_TRUNC,NULL,NULL); } while (n==-EINTR);
    if (n!=sizeof(admission) || admission.magic!=SHROOT_CLIENT_MAGIC ||
            admission.phase!=SHROOT_CLIENT_ADMIT || admission.error || admission.reserved) return -EPROTO;
    return 0;
}

int md_client_complete(int error) {
    return client_message(SHROOT_CLIENT_DONE,error);
}
