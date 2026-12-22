#ifndef MD_TEST_NETWORK_FIXTURE_H
#define MD_TEST_NETWORK_FIXTURE_H
#include "network_internal.h"
#include "network_packet.h"
#include <assert.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>

static inline struct md_network_namespace *test_network_published(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    assert(n);
    n->publish_ports=1;
    return n;
}

struct test_route_event {
    struct md_network_packet envelope;
    union { struct nlmsghdr header; unsigned char bytes[2048]; } message;
};

static inline int test_route_event_read(int fd,struct test_route_event *e) {
    ssize_t n=recv(fd,e,sizeof(*e),MSG_DONTWAIT|MSG_TRUNC);
    if(n<0) { assert(errno==EAGAIN || errno==EWOULDBLOCK); return 0; }
    assert((size_t)n>=sizeof(e->envelope) && (size_t)n<=sizeof(*e));
    long remaining=n-(long)sizeof(e->envelope);
    const struct nlmsghdr *h=&e->message.header;
    assert(NLMSG_OK(h,remaining) && NLMSG_ALIGN(h->nlmsg_len)==remaining && !h->nlmsg_seq);
    return 1;
}

static inline const void *test_route_event_body(const struct test_route_event *e,unsigned group,unsigned type,size_t payload) {
    const struct nlmsghdr *h=&e->message.header;
    assert(e->envelope.group==group && h->nlmsg_type==type && h->nlmsg_len>=NLMSG_LENGTH(payload));
    return NLMSG_DATA(h);
}

static inline void test_network_v4(struct md_network_interface *link,uint32_t ip,unsigned prefix) {
    assert(!md_network_interface_address(link,(struct md_network_ip_assignment){.address=md_ip_v4(ip),.prefix=prefix,
        .scope=link->kind==MD_LINK_LOOPBACK ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE,.flags=IFA_F_PERMANENT},0,0));
}
static inline struct md_network_route_entry *test_network_default(struct md_network_namespace *n,unsigned family) {
    for (unsigned i=0;i<n->route_count;++i) if (!n->routes[i].prefix && n->routes[i].destination.family==family) return &n->routes[i];
    return NULL;
}
#endif
