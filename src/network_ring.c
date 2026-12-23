#define _GNU_SOURCE
#include "network_ring.h"
#include "network_internal.h"
#include "network_forward.h"
#include "packet_carrier.h"
#include "event_signal.h"
#include "interception_memory.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

/* The fabric serializes producers. Only ownership words are read from the
 * shared mapping; all offsets, counts and geometry stay producer-private. */
struct md_network_ring {
    int fd,timer,armed,frozen;
    struct md_network_event_source *timeout;
    struct tpacket_req3 request;
    unsigned char *base;
    size_t length;
    unsigned mappings,head,slots,per_block,net,first;
    unsigned packets,used,last;
    uint64_t sequence;
    struct timespec start,end;
};
struct ring_lease {
    struct md_mapping_lease lease;
    struct md_network_ethernet *socket;
    struct md_fd_object *object;
};
static void unmap_ring(struct md_mapping_lease *lease) {
    struct ring_lease *pin=(void *)lease;
    struct md_network_ethernet *s=pin->socket;
    pthread_mutex_lock(&s->space->fabric->lock);
    --s->ring->mappings;
    pthread_mutex_unlock(&s->space->fabric->lock);
    md_fd_object_release(pin->object);
    free(pin);
}
int md_network_ring_map(struct md_network_ethernet *s,struct md_fd_object *object,
        size_t length,uint64_t offset,struct md_mapping_lease **lease) {
    if (offset) return -EINVAL;
    struct ring_lease *pin=malloc(sizeof(*pin));
    if (!pin) return -ENOMEM;
    pthread_mutex_lock(&s->space->fabric->lock);
    int fd=-EINVAL;
    if (s->ring && length==s->ring->length) {
        fd=fcntl(s->ring->fd,F_DUPFD_CLOEXEC,3);
        if (fd<0) fd=-errno;
        else {
            ++s->ring->mappings;
            *pin=(struct ring_lease){{1,unmap_ring},s,md_fd_object_retain(object)};
            *lease=&pin->lease;
        }
    }
    pthread_mutex_unlock(&s->space->fabric->lock);
    if (fd<0) free(pin);
    return fd;
}

static void *slot(const struct md_network_ring *r,unsigned index) {
    return r->base+(index/r->per_block)*r->request.tp_block_size
        +(index%r->per_block)*r->request.tp_frame_size;
}
static int owned(const struct md_network_ethernet *s,unsigned index) {
    void *p=slot(s->ring,index);
    const struct tpacket_block_desc *block=p;
    const struct tpacket2_hdr *frame=p;
    const uint32_t *status=s->version==TPACKET_V3 ? &block->hdr.bh1.block_status : &frame->tp_status;
    return __atomic_load_n(status,__ATOMIC_ACQUIRE)!=TP_STATUS_KERNEL;
}
static int ready(struct md_network_ethernet *s) {
    const struct md_network_ring *r=s->ring;
    if (r) return owned(s,r->head ? r->head-1 : r->slots-1);
    struct pollfd p={.fd=s->carrier->receiver,.events=POLLIN};
    int result;
    do { result=poll(&p,1,0); } while (result<0 && errno==EINTR);
    return result>0 && p.revents;
}
static void signal_data(struct md_network_ethernet *s) {
    if (s->event>=0) md_event_signal(s->event);
}
static long sample(void *context) {
    struct md_network_ethernet *s=context;
    pthread_mutex_lock(&s->space->fabric->lock);
    int data=ready(s);
    if (!data && s->event>=0) md_event_acknowledge(s->event);
    pthread_mutex_unlock(&s->space->fabric->lock);
    return POLLOUT|POLLWRNORM|(data ? POLLIN|POLLRDNORM : 0);
}
static int descriptor(void *context,int *fd) {
    struct md_network_ethernet *s=context;
    pthread_mutex_lock(&s->space->fabric->lock);
    if (s->event<0) {
        s->event=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
        if (s->event>=0 && ready(s)) signal_data(s);
    }
    *fd=s->event;
    int error=s->event<0 ? -errno : 0;
    pthread_mutex_unlock(&s->space->fabric->lock);
    return error;
}
struct md_control_file md_network_ring_readiness(struct md_network_ethernet *s) {
    static const struct md_control_file_ops ops={.poll=sample,.poll_descriptor=descriptor};
    return (struct md_control_file){.ops=&ops,.context=s};
}

static void advance(struct md_network_ethernet *s) {
    struct md_network_ring *r=s->ring;
    if (++r->head==r->slots) r->head=0;
    signal_data(s);
}
static void retire(struct md_network_ethernet *s,unsigned flags) {
    struct md_network_ring *r=s->ring;
    if (!r->packets) return;
    struct tpacket_block_desc *block=slot(r,r->head);
    block->version=TPACKET_V3;
    block->offset_to_priv=sizeof(*block);
    struct tpacket_hdr_v1 *h=&block->hdr.bh1;
    h->num_pkts=r->packets;
    h->offset_to_first_pkt=r->first;
    h->blk_len=r->used;
    h->seq_num=++r->sequence;
    h->ts_first_pkt.ts_sec=r->start.tv_sec;
    h->ts_first_pkt.ts_nsec=r->start.tv_nsec;
    h->ts_last_pkt.ts_sec=r->end.tv_sec;
    h->ts_last_pkt.ts_nsec=r->end.tv_nsec;
    __atomic_store_n(&h->block_status,TP_STATUS_USER|flags,__ATOMIC_RELEASE);
    r->packets=0;
    advance(s);
}
static void expire(void *context,uint32_t events) {
    struct md_network_ethernet *s=context;
    (void)events;
    uint64_t ticks;
    ssize_t n;
    do { n=read(s->ring->timer,&ticks,sizeof(ticks)); } while (n<0 && errno==EINTR);
    if (n!=sizeof(ticks)) return;
    s->ring->armed=0;
    retire(s,TP_STATUS_BLK_TMO);
}
static void arm(struct md_network_ethernet *s) {
    struct md_network_ring *r=s->ring;
    if (r->armed) return;
    unsigned ms=r->request.tp_retire_blk_tov;
    if (!ms) ms=8;
    struct itimerspec timer={.it_value={ms/1000,1000000L*(ms%1000)}};
    int result;
    do { result=timerfd_settime(r->timer,0,&timer,NULL); } while (result && errno==EINTR);
    if (result) retire(s,TP_STATUS_BLK_TMO);
    else r->armed=1;
}
static void discard(struct md_network_ring *r) {
    if (!r) return;
    if (r->timeout) md_network_event_remove(r->timeout);
    if (r->timer>=0) close(r->timer);
    if (r->base && r->base!=MAP_FAILED) munmap(r->base,r->length);
    if (r->fd>=0) close(r->fd);
    free(r);
}
void md_network_ring_close(struct md_network_ethernet *s) {
    discard(s->ring); s->ring=NULL;
    if (s->event>=0) close(s->event);
}
static int configure(struct md_network_ethernet *s,const void *data,size_t size) {
    int blocks=s->version==TPACKET_V3;
    struct tpacket_req3 req={0};
    size_t bytes=blocks ? sizeof(req) : sizeof(struct tpacket_req);
    if (size<bytes) return -EINVAL;
    memcpy(&req,data,bytes);
    if (s->ring && (s->ring->mappings || req.tp_block_nr)) return -EBUSY;
    if (!req.tp_block_nr) {
        if (req.tp_frame_nr) return -EINVAL;
        discard(s->ring); s->ring=NULL;
        return 0;
    }
    if (!blocks && s->version!=TPACKET_V2) return -EOPNOTSUPP;
    if (req.tp_feature_req_word) return -EOPNOTSUPP;
    unsigned net=TPACKET_ALIGN((blocks ? TPACKET3_HDRLEN : TPACKET2_HDRLEN)+16)+s->reserve;
    size_t first=blocks ? sizeof(struct tpacket_block_desc)+(((size_t)req.tp_sizeof_priv+7)&~7UL) : 0;
    if (!req.tp_block_size || req.tp_block_size%getpagesize() || net>USHRT_MAX
            || first+net>=req.tp_block_size || req.tp_frame_size<net
            || req.tp_frame_size%TPACKET_ALIGNMENT) return -EINVAL;
    unsigned per_block=req.tp_block_size/req.tp_frame_size;
    if (!per_block || (uint64_t)per_block*req.tp_block_nr!=req.tp_frame_nr) return -EINVAL;
    size_t length=(size_t)req.tp_block_size*req.tp_block_nr;
    if (length>64U*1024*1024) return -ENOMEM;
    struct md_network_ring *r=calloc(1,sizeof(*r));
    if (!r) return -ENOMEM;
    *r=(struct md_network_ring){.fd=-1,.timer=-1,.request=req,.length=length,.first=first,.net=net,
        .per_block=blocks ? 1 : per_block,.slots=blocks ? req.tp_block_nr : req.tp_frame_nr};
    r->fd=memfd_create("packet-rx",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    int error=0;
    if (r->fd<0 || ftruncate(r->fd,length) || fcntl(r->fd,F_ADD_SEALS,F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL))
        error=-errno;
    if (!error) {
        r->base=mmap(NULL,length,PROT_READ|PROT_WRITE,MAP_SHARED,r->fd,0);
        if (r->base==MAP_FAILED) error=-errno;
    }
    if (!error && blocks) {
        r->timer=timerfd_create(CLOCK_MONOTONIC,TFD_NONBLOCK|TFD_CLOEXEC);
        error=r->timer<0 ? -errno : md_network_event_add(s->space->fabric,r->timer,EPOLLIN,expire,s,&r->timeout);
    }
    if (error) discard(r);
    else s->ring=r;
    return error;
}
long md_network_ring_option(struct md_network_ethernet *s,int set,unsigned option,
        void *data,size_t capacity,size_t size) {
    if (set && option==PACKET_RX_RING) return configure(s,data,size);
    if (!set && option==PACKET_STATISTICS) {
        size_t bytes=s->version==TPACKET_V3 ? sizeof(s->stats) : sizeof(struct tpacket_stats);
        if (capacity<bytes) return -EINVAL;
        memcpy(data,&s->stats,bytes);
        s->stats=(struct tpacket_stats_v3){0};
        return (long)bytes;
    }
    int value;
    if (capacity<sizeof(value)) return -EINVAL;
    if (!set && option==PACKET_HDRLEN) {
        if (size<sizeof(value)) return -EINVAL;
        memcpy(&value,data,sizeof(value));
        switch (value) {
        case TPACKET_V1: value=sizeof(struct tpacket_hdr); break;
        case TPACKET_V2: value=sizeof(struct tpacket2_hdr); break;
        case TPACKET_V3: value=sizeof(struct tpacket3_hdr); break;
        default: return -EINVAL;
        }
    } else {
        int *field=option==PACKET_VERSION ? &s->version : option==PACKET_RESERVE ? &s->reserve : NULL;
        if (!field) return -EOPNOTSUPP;
        if (set) {
            if (s->ring) return -EBUSY;
            if (size!=sizeof(value)) return -EINVAL;
            memcpy(&value,data,sizeof(value));
            if (value<0 || value>(option==PACKET_VERSION ? TPACKET_V3 : USHRT_MAX)) return -EINVAL;
            *field=value;
            return 0;
        }
        value=*field;
    }
    memcpy(data,&value,sizeof(value));
    return sizeof(value);
}

static void frame_v2(struct md_network_ethernet *s,const struct md_network_packet *header,
        unsigned mac,const void *data,unsigned size,unsigned snap) {
    struct md_network_ring *r=s->ring;
    if (owned(s,r->head)) { ++s->stats.tp_drops; return; }
    unsigned char *base=slot(r,r->head);
    struct tpacket2_hdr *h=(void *)base;
    if (snap>r->request.tp_frame_size-mac) snap=r->request.tp_frame_size-mac;
    memset(base+sizeof(h->tp_status),0,TPACKET_ALIGN(sizeof(*h))-sizeof(h->tp_status));
    h->tp_len=size; h->tp_snaplen=snap;
    h->tp_mac=mac; h->tp_net=r->net;
    h->tp_sec=header->arrival.tv_sec; h->tp_nsec=header->arrival.tv_nsec;
    memcpy(base+TPACKET_ALIGN(sizeof(*h)),&header->ethernet,sizeof(header->ethernet));
    memcpy(base+mac,data,snap);
    unsigned flags=TP_STATUS_USER|TP_STATUS_TS_SOFTWARE|(s->stats.tp_drops ? TP_STATUS_LOSING : 0);
    __atomic_store_n(&h->tp_status,flags,__ATOMIC_RELEASE);
    advance(s);
}
static void frame_v3(struct md_network_ethernet *s,const struct md_network_packet *header,
        unsigned mac,const void *data,unsigned size,unsigned snap) {
    struct md_network_ring *r=s->ring;
    unsigned limit=r->request.tp_block_size;
    if (snap>limit-r->first-mac) snap=limit-r->first-mac;
    unsigned bytes=(mac+snap+7)&~7U;
    if (r->packets && bytes>limit-r->used) retire(s,0);
    if (!r->packets && owned(s,r->head)) {
        if (!r->frozen) ++s->stats.tp_freeze_q_cnt;
        r->frozen=1; ++s->stats.tp_drops; return;
    }
    unsigned char *base=slot(r,r->head);
    r->end=header->arrival;
    if (!r->packets) {
        r->frozen=0;
        r->used=r->first; r->start=r->end;
    } else {
        struct tpacket3_hdr *previous=(void *)(base+r->last);
        previous->tp_next_offset=r->used-r->last;
    }
    struct tpacket3_hdr *h=(void *)(base+r->used);
    *h=(struct tpacket3_hdr){.tp_sec=r->end.tv_sec,.tp_nsec=r->end.tv_nsec,
        .tp_snaplen=snap,.tp_len=size,.tp_mac=mac,.tp_net=r->net,
        .tp_status=TP_STATUS_USER|TP_STATUS_TS_SOFTWARE|(s->stats.tp_drops ? TP_STATUS_LOSING : 0)};
    memcpy(base+r->used+TPACKET_ALIGN(sizeof(*h)),&header->ethernet,sizeof(header->ethernet));
    memcpy(base+r->used+mac,data,snap);
    r->last=r->used; r->used+=bytes; ++r->packets;
    if (limit-r->used<=r->net) retire(s,0);
    else if (r->packets==1) arm(s);
}
void md_network_capture(struct md_network_ethernet *s,const struct md_network_packet *header,
        const void *data,size_t size) {
    unsigned snap=md_socket_filter_snaplen(&s->carrier->filter,data,size);
    if (!snap) return;
    ++s->stats.tp_packets;
    if (!s->ring) {
        struct md_packet_body body={.data=data,.size=snap};
        if (md_packet_notify(s->carrier->peer,header,&body,&s->overflow)) ++s->stats.tp_drops;
        else signal_data(s);
        return;
    }
    unsigned mac=s->ring->net-header->auxiliary.tp_net;
    if (s->version==TPACKET_V3) frame_v3(s,header,mac,data,size,snap);
    else frame_v2(s,header,mac,data,size,snap);
}
