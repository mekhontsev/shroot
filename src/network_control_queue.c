#include "network_control_queue.h"
#include "network_forward.h"
#include "packet_carrier.h"
#include <errno.h>
#include <linux/netlink.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>

enum { REPLY_PACKET=8192, REPLY_BUDGET=16, QUEUE_BYTES=4*1024*1024 };
struct md_control_reply {
    struct md_control_reply *next;
    size_t size, sent;
    unsigned char data[];
};
void md_network_control_clear(struct md_network_control_queue *q) {
    md_network_event_remove(q->event); q->event=NULL;
    while (q->head) {
        struct md_control_reply *p=q->head; q->head=p->next; free(p);
    }
    q->tail=NULL; q->bytes=0;
}
static void drain(struct md_network_control_queue *q,unsigned budget) {
    for (unsigned i=0;q->head && i<budget;++i) {
        struct md_control_reply *p=q->head;
        size_t bytes=0;
        while (p->sent+bytes<p->size) {
            const struct nlmsghdr *h=(const void *)(p->data+p->sent+bytes);
            size_t next=NLMSG_ALIGN(h->nlmsg_len);
            if (bytes && bytes+next>REPLY_PACKET) break;
            bytes+=next;
        }
        int error=md_packet_reply(q->peer,p->data+p->sent,bytes);
        if (error==-EAGAIN || error==-EWOULDBLOCK) return;
        if (error) { q->error=error; md_network_control_clear(q); return; }
        p->sent+=bytes;
        if (p->sent==p->size) {
            q->head=p->next; q->bytes-=p->size; free(p);
            if (!q->head) q->tail=NULL;
        }
    }
    if (!q->head) { md_network_event_remove(q->event); q->event=NULL; }
}
void md_network_control_refill(struct md_network_control_queue *q) {
    /* Each receive normally frees one slot. Don't probe a full socket
     * again after replacing that datagram. */
    drain(q,1);
}
static void ready(void *context,uint32_t events) {
    (void)events;
    drain(context,REPLY_BUDGET);
}
int md_network_control_publish(struct md_network_control_queue *q,struct md_network_fabric *fabric,
        int peer,const void *data,size_t size) {
    if (q->error) return q->error;
    if (!size) return 0;
    if (size>QUEUE_BYTES-q->bytes) return -ENOBUFS;
    long remaining=(long)size;
    const struct nlmsghdr *first=data,*h=first;
    for (;NLMSG_OK(h,remaining);h=NLMSG_NEXT(h,remaining))
        if (NLMSG_ALIGN(h->nlmsg_len)>MD_NETWORK_PACKET_MAX) return -EMSGSIZE;
    if (remaining) return -EINVAL;
    int idle=!q->head;
    int direct=idle && (size<=REPLY_PACKET || NLMSG_ALIGN(first->nlmsg_len)==size);
    if (direct) {
        int error=md_packet_reply(peer,data,size);
        if (error!=-EAGAIN && error!=-EWOULDBLOCK) return error;
    }
    struct md_control_reply *p=malloc(sizeof(*p)+size);
    if (!p) return -ENOMEM;
    *p=(struct md_control_reply){.size=size}; memcpy(p->data,data,size);
    if (idle) {
        int error=md_network_event_add(fabric,peer,EPOLLOUT,ready,q,&q->event);
        if (error) { free(p); return error; }
        q->peer=peer;
    }
    if (q->tail) q->tail->next=p; else q->head=p;
    q->tail=p; q->bytes+=size;
    /* A client may poll immediately after sendmsg. Start a newly admitted
     * multipart reply inline, but only a receive or EPOLLOUT can make a
     * blocked head writable. Appending work must not retry it. */
    if (idle && !direct) drain(q,REPLY_BUDGET);
    return q->error;
}
