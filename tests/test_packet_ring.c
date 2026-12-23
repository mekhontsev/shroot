#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int open_loopback(int type) {
    int fd=socket(AF_PACKET,type|SOCK_NONBLOCK,htons(ETH_P_ALL));
    struct sockaddr_ll link={.sll_family=AF_PACKET,.sll_ifindex=1,.sll_protocol=htons(ETH_P_ALL)};
    assert(fd>=0 && !bind(fd,(void *)&link,sizeof(link)));
    return fd;
}
static void verify_address(void *record,size_t header,unsigned mac,unsigned net,
        const unsigned char *expected,unsigned count) {
    const struct sockaddr_ll *s=(void *)((char *)record+TPACKET_ALIGN(header));
    assert(s->sll_family==AF_PACKET && s->sll_ifindex==1 && s->sll_protocol==htons(0x88b5));
    assert(s->sll_pkttype!=PACKET_OUTGOING);
    assert(mac>=TPACKET_ALIGN(header)+sizeof(*s)+4 && net==mac+ETH_HLEN);
    assert(!memcmp((char *)record+mac,expected,count));
}
static void exercise(int version) {
    int tx=open_loopback(SOCK_RAW),rx=open_loopback(SOCK_RAW);
    int ep=epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev={.events=EPOLLIN,.data.fd=rx};
    assert(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,rx,&ev));
    int length=version,reserve=4,ignore=1;
    socklen_t n=sizeof(length);
    assert(!getsockopt(rx,SOL_PACKET,PACKET_HDRLEN,&length,&n) && n==sizeof(length));
    assert(length==(int)(version==TPACKET_V2 ? sizeof(struct tpacket2_hdr) : sizeof(struct tpacket3_hdr)));
    assert(!setsockopt(rx,SOL_PACKET,PACKET_VERSION,&version,sizeof(version)));
    assert(!setsockopt(rx,SOL_PACKET,PACKET_RESERVE,&reserve,sizeof(reserve)));
    assert(!setsockopt(rx,SOL_PACKET,PACKET_IGNORE_OUTGOING,&ignore,sizeof(ignore)));
    struct sock_filter instructions[]={
        BPF_STMT(BPF_LD|BPF_H|BPF_ABS,12),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0x88b5,0,1),
        BPF_STMT(BPF_RET|BPF_K,38),BPF_STMT(BPF_RET|BPF_K,0)};
    struct sock_fprog filter={.len=4,.filter=instructions};
    assert(!setsockopt(rx,SOL_SOCKET,SO_ATTACH_FILTER,&filter,sizeof(filter)));
    unsigned page=getpagesize();
    struct tpacket_req3 req={.tp_block_size=page,.tp_block_nr=1,.tp_frame_size=page,.tp_frame_nr=2,
        .tp_retire_blk_tov=25,.tp_sizeof_priv=13},zero={0};
    size_t bytes=version==TPACKET_V2 ? sizeof(struct tpacket_req) : sizeof(req);
    assert(setsockopt(rx,SOL_PACKET,PACKET_RX_RING,&req,bytes)<0 && errno==EINVAL);
    req.tp_frame_nr=1;
    assert(!setsockopt(rx,SOL_PACKET,PACKET_RX_RING,&req,bytes));
    int rw=PROT_READ|PROT_WRITE;
    assert(mmap(NULL,page*2,rw,MAP_SHARED,rx,0)==MAP_FAILED && errno==EINVAL);
    unsigned char *base=mmap(NULL,page,rw,MAP_SHARED,rx,0);
    assert(base!=MAP_FAILED);
    assert(setsockopt(rx,SOL_PACKET,PACKET_RX_RING,&zero,bytes)<0 && errno==EBUSY);
    struct pollfd p={.fd=rx,.events=POLLIN};
    unsigned char frame[96]={[12]=0x88,[13]=0xb6,[14]=0x47};
    assert(send(tx,frame,sizeof(frame),0)==sizeof(frame));
    assert(!poll(&p,1,0));
    int queue=open_loopback(SOCK_RAW);
    assert(!setsockopt(queue,SOL_PACKET,PACKET_IGNORE_OUTGOING,&ignore,sizeof(ignore)));
    assert(!setsockopt(queue,SOL_SOCKET,SO_ATTACH_FILTER,&filter,sizeof(filter)));
    assert(send(tx,frame,sizeof(frame),0)==sizeof(frame));
    struct pollfd pending={.fd=queue,.events=POLLIN};
    assert(!poll(&pending,1,0));
    struct tpacket_stats queued;
    n=sizeof(queued);
    assert(!getsockopt(queue,SOL_PACKET,PACKET_STATISTICS,&queued,&n));
    assert(!queued.tp_packets && !queued.tp_drops);
    assert(!setsockopt(queue,SOL_SOCKET,SO_LOCK_FILTER,&ignore,sizeof(ignore)));
    assert(setsockopt(queue,SOL_SOCKET,SO_DETACH_FILTER,&ignore,sizeof(ignore))<0 && errno==EPERM);
    assert(!setsockopt(queue,SOL_SOCKET,SO_TIMESTAMPNS,&ignore,sizeof(ignore)));
    assert(!setsockopt(rx,SOL_SOCKET,SO_TIMESTAMPNS,&ignore,sizeof(ignore)));
    frame[13]=0xb5;
    assert(send(tx,frame,sizeof(frame),0)==sizeof(frame));
    /* EVENT_WAIT: a frame or a partially full block becomes user-owned. */
    assert(epoll_wait(ep,&ev,1,3000)==1 && ev.data.fd==rx && (ev.events&EPOLLIN));
    assert(poll(&p,1,0)==1 && (p.revents&POLLIN));
    unsigned char data[sizeof(frame)];
    struct iovec vector={data,sizeof(data)};
    _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(struct timespec))];
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
    assert(recvmsg(queue,&message,0)==38 && !memcmp(data,frame,38));
    assert(!getsockopt(queue,SOL_PACKET,PACKET_STATISTICS,&queued,&n));
    assert(queued.tp_packets==1 && !queued.tp_drops);
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);
    assert(c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SO_TIMESTAMPNS);
    assert(c->cmsg_len==CMSG_LEN(sizeof(struct timespec)));
    struct timespec stamp;
    memcpy(&stamp,CMSG_DATA(c),sizeof(stamp));
    close(queue);
    uint32_t *status;
    if (version==TPACKET_V2) {
        struct tpacket2_hdr *h=(void *)base;
        status=&h->tp_status;
        assert(__atomic_load_n(status,__ATOMIC_ACQUIRE)&TP_STATUS_USER);
        assert(h->tp_len==sizeof(frame) && h->tp_snaplen==38 && h->tp_sec && h->tp_nsec<1000000000);
        assert(h->tp_sec==stamp.tv_sec && h->tp_nsec==stamp.tv_nsec);
        verify_address(h,sizeof(*h),h->tp_mac,h->tp_net,frame,38);
    } else {
        struct tpacket_block_desc *b=(void *)base;
        status=&b->hdr.bh1.block_status;
        assert(__atomic_load_n(status,__ATOMIC_ACQUIRE)&TP_STATUS_BLK_TMO);
        assert(b->version==TPACKET_V3 && b->hdr.bh1.num_pkts==1 && b->hdr.bh1.seq_num==1);
        assert(b->hdr.bh1.offset_to_first_pkt>=b->offset_to_priv+req.tp_sizeof_priv);
        struct tpacket3_hdr *h=(void *)(base+b->hdr.bh1.offset_to_first_pkt);
        assert(!h->tp_next_offset && h->tp_len==sizeof(frame) && h->tp_snaplen==38);
        assert(h->tp_sec && h->tp_nsec<1000000000);
        assert(h->tp_sec==stamp.tv_sec && h->tp_nsec==stamp.tv_nsec);
        verify_address(h,sizeof(*h),h->tp_mac,h->tp_net,frame,38);
        b->hdr.bh1.offset_to_first_pkt=UINT32_MAX;
        b->hdr.bh1.blk_len=UINT32_MAX;
    }
    assert(send(tx,frame,sizeof(frame),0)==sizeof(frame));
    struct tpacket_stats_v3 stats;
    n=sizeof(stats);
    assert(!getsockopt(rx,SOL_PACKET,PACKET_STATISTICS,&stats,&n));
    assert(stats.tp_packets==2 && stats.tp_drops==1);
    assert(!getsockopt(rx,SOL_PACKET,PACKET_STATISTICS,&stats,&n));
    assert(!stats.tp_packets && !stats.tp_drops);
    __atomic_store_n(status,TP_STATUS_KERNEL,__ATOMIC_RELEASE);
    assert(!poll(&p,1,0));
    assert(!epoll_wait(ep,&ev,1,0));
    int fds[2];
    assert(!pipe(fds));
    pid_t child=fork();
    assert(child>=0);
    if (!child) {
        close(fds[1]); close(rx); close(ep);
        char c;
        assert(read(fds[0],&c,1)==1);
        assert(__atomic_load_n(status,__ATOMIC_ACQUIRE)&TP_STATUS_USER);
        _exit(0);
    }
    close(fds[0]);
    assert(!munmap(base,page));
    assert(setsockopt(rx,SOL_PACKET,PACKET_RX_RING,&zero,bytes)<0 && errno==EBUSY);
    assert(send(tx,frame,sizeof(frame),0)==sizeof(frame));
    assert(poll(&p,1,3000)==1 && (p.revents&POLLIN));
    close(rx); close(ep); close(tx);
    assert(write(fds[1],"x",1)==1); close(fds[1]);
    int code;
    assert(waitpid(child,&code,0)==child && WIFEXITED(code) && !WEXITSTATUS(code));
}
int test_packet_ring_guest(void) {
    exercise(TPACKET_V2);
    exercise(TPACKET_V3);
    puts("PASS packet rings: BPF, timestamps, drops, wakeups, fork and final unmap");
    return 0;
}
