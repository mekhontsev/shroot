#ifndef MD_TEST_NETLINK_REPLY_H
#define MD_TEST_NETLINK_REPLY_H

#include <assert.h>
#include <linux/netlink.h>
#include <sys/socket.h>

static inline const struct nlmsgerr *test_netlink_ack(const struct nlmsghdr *h,long remaining) {
    assert(NLMSG_OK(h,remaining) && h->nlmsg_type==NLMSG_ERROR);
    assert(h->nlmsg_len>=NLMSG_LENGTH(sizeof(struct nlmsgerr)));
    const struct nlmsgerr *ack=NLMSG_DATA(h);
    assert(ack->msg.nlmsg_seq==h->nlmsg_seq);
    return ack;
}

static inline void test_netlink_dump_done(const struct nlmsghdr *h,long remaining) {
    assert(NLMSG_OK(h,remaining) && h->nlmsg_type==NLMSG_DONE && (h->nlmsg_flags&NLM_F_MULTI));
    assert(!(h->nlmsg_flags&NLM_F_DUMP_INTR));
    assert(h->nlmsg_len>=NLMSG_LENGTH(sizeof(int)) && NLMSG_ALIGN(h->nlmsg_len)==remaining);
    assert(!*(const int *)NLMSG_DATA(h));
}

/* A single successful dump ends with DONE, never just with the last data record. */
static inline int test_netlink_dump_item(const struct nlmsghdr *h,long remaining,unsigned type,unsigned payload) {
    assert(NLMSG_OK(h,remaining));
    if (h->nlmsg_type==NLMSG_DONE) { test_netlink_dump_done(h,remaining); return 0; }
    assert(!(h->nlmsg_flags&NLM_F_DUMP_INTR) && NLMSG_ALIGN(h->nlmsg_len)<=remaining);
    assert(h->nlmsg_type==type && (h->nlmsg_flags&NLM_F_MULTI) && h->nlmsg_len>=NLMSG_LENGTH(payload));
    return 1;
}

static inline ssize_t test_netlink_receive_packet(int fd,void *reply,size_t capacity) {
    ssize_t received=recv(fd,reply,capacity,MSG_TRUNC);
    assert(received>0 && (size_t)received<=capacity);
    return received;
}

/* A reply can span multiple datagrams. Each datagram must end on a record boundary. */
static inline unsigned test_netlink_receive_dump(int fd,unsigned sequence,unsigned type,unsigned payload) {
    union { struct nlmsghdr header; unsigned char data[65536]; } reply;
    unsigned count=0;
    for (;;) {
        long remaining=test_netlink_receive_packet(fd,&reply,sizeof(reply));
        const struct nlmsghdr *h=&reply.header;
        while (remaining) {
            assert(NLMSG_OK(h,remaining) && h->nlmsg_seq==sequence);
            if (!test_netlink_dump_item(h,remaining,type,payload)) return count;
            h=NLMSG_NEXT(h,remaining);
            ++count;
        }
    }
}

#endif
