#ifndef MD_LAUNCH_OBSERVER_H
#define MD_LAUNCH_OBSERVER_H
#include <signal.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* A wake is a hint, not authorization. Only the observer listens, and both
 * ends check kernel credentials before exchanging any data. */
enum { MD_OBSERVER_WAKE=SIGURG, MD_ACTIVITY_LIMIT=512 };
static inline socklen_t md_observer_address(struct sockaddr_un *address,const char *id) {
    static const char prefix[]="\0shroot.activity.1.";
    address->sun_family=AF_UNIX;
    memcpy(address->sun_path,prefix,sizeof(prefix)-1);
    memcpy(address->sun_path+sizeof(prefix)-1,id,32);
    return offsetof(struct sockaddr_un,sun_path)+sizeof(prefix)-1+32;
}
static inline int md_observer_peer(int fd,int pid) {
    struct ucred peer;
    socklen_t size=sizeof(peer);
    return pid>0 && !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size)
        && size==sizeof(peer) && peer.pid==pid && peer.uid==getuid();
}
int md_launch_observe(const char *store,const char *id,int output);
#endif
