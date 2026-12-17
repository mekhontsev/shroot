#ifndef MD_INPUT_QUEUE_H
#define MD_INPUT_QUEUE_H
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* The device lock protects the queue and its single poll notification.
 * The owner supplies typed storage and decides how to recover from overflow. */
struct md_input_queue {
    unsigned head,count,offered;
    int fd[2],notified;
};

static inline int md_input_queue_init(struct md_input_queue *q,int opened) {
    *q=(struct md_input_queue){.fd={-1,-1}};
    return opened ? socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,q->fd) : 0;
}
static inline void md_input_queue_close(struct md_input_queue *q) {
    if (q->fd[0]>=0) { close(q->fd[0]); close(q->fd[1]); }
}
static inline void md_input_queue_notify(struct md_input_queue *q,int ready) {
    if (q->notified==ready || q->fd[0]<0) return;
    char byte=1;
    ssize_t n;
    do {
        n=ready ? send(q->fd[1],&byte,1,MSG_DONTWAIT|MSG_NOSIGNAL)
            : recv(q->fd[0],&byte,1,MSG_DONTWAIT);
    } while (n<0 && errno==EINTR);
    if (n==1 || (!ready && (n==0 || errno==EAGAIN))) q->notified=ready;
}
static inline long md_input_queue_read(struct md_input_queue *q,const void *events,
        unsigned capacity,size_t unit,void *out,size_t bytes) {
    if (!q->count) return -EAGAIN;
    size_t count=bytes/unit;
    if (count>q->count) count=q->count;
    size_t first=capacity-q->head;
    if (first>count) first=count;
    memcpy(out,(const char *)events+q->head*unit,first*unit);
    if (count>first) memcpy((char *)out+first*unit,events,(count-first)*unit);
    q->offered=(unsigned)count;
    return (long)(count*unit);
}
static inline void md_input_queue_commit(struct md_input_queue *q,unsigned capacity,size_t unit,size_t copied) {
    size_t count=copied/unit;
    if (count>q->offered) count=q->offered;
    q->head=(q->head+count)%capacity;
    q->count-=count;
    q->offered=0;
}
#endif
