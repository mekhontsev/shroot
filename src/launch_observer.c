#define _GNU_SOURCE
#include "launch_observer.h"
#include "launch_registry.h"
#include <errno.h>
#include <poll.h>
#include <sys/syscall.h>

static int monitor(int listener,int process,int pid,int output) {
    if (syscall(SYS_pidfd_send_signal,process,MD_OBSERVER_WAKE,NULL,0)) return -errno;
    struct pollfd events[]={{listener,POLLIN,0},{process,POLLIN,0},{output,0,0}};
    int channel=-1, result=0, request=0;
    while (1) {
        /* EVENT_WAIT: attach or sample reply has a deadline. Between replies
         * the observer alone controls the sampling cadence. */
        int n=poll(events,3,request ? 100 : 5000);
        if (n<0 && errno==EINTR) continue;
        if (n<0) { result=-errno; break; }
        if (events[1].revents || events[2].revents) break;
        if (!n && !request) { result=-ETIMEDOUT; break; }
        if (channel<0) {
            channel=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
            if (channel<0) { result=-errno; break; }
            if (!md_observer_peer(channel,pid)) { result=-EACCES; break; }
            events[0]=(struct pollfd){channel,POLLIN,0};
            request=1;
        } else if (events[0].revents) {
            char frame[MD_ACTIVITY_LIMIT];
            ssize_t length=recv(channel,frame,sizeof(frame),MSG_TRUNC);
            if (length<=0) { result=length<0 ? -errno : 0; break; }
            if (request || (size_t)length>sizeof(frame) || frame[length-1]!='\n') { result=-EPROTO; break; }
            ssize_t sent;
            do { sent=write(output,frame,length); } while (sent<0 && errno==EINTR);
            if (sent!=length) { result=sent<0 ? -errno : -EIO; break; }
            request=1;
            continue;
        }
        if (send(channel,"?",1,MSG_NOSIGNAL)<0) { result=-errno; break; }
        request=0;
    }
    if (channel>=0) close(channel);
    return result;
}
int md_launch_observe(const char *store,const char *id,int output) {
    struct md_launch_info info;
    int process=md_launch_open(store,id,&info);
    if (process<0) return process;
    int result=-EOPNOTSUPP;
    if (info.version==MD_LAUNCH_OBSERVABLE) {
        int listener=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
        struct sockaddr_un address;
        socklen_t length=md_observer_address(&address,id);
        if (listener<0 || bind(listener,(struct sockaddr *)&address,length) || listen(listener,1))
            result=errno==EADDRINUSE ? -EBUSY : -errno;
        else result=monitor(listener,process,info.pid,output);
        if (listener>=0) close(listener);
    }
    close(process);
    return result;
}
