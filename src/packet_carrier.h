#pragma once
#include "network_packet.h"
#include "socket_filter.h"

/* The description owns the publisher and a handle for changing the filter
 * on the exact receive queue. The guest owns the returned descriptor. */
struct md_packet_carrier {
    int peer,receiver;
    struct md_socket_filter filter;
    enum md_packet_prefix prefix;
    unsigned options;
};
int md_packet_carrier_open(struct md_packet_carrier *,int,enum md_packet_prefix);
void md_packet_carrier_close(struct md_packet_carrier *);
/* Full envelopes only. A generated header and a borrowed payload still form
 * one datagram. The spans are borrowed only for this nonblocking call. */
struct md_packet_body {
    const void *data;
    size_t size;
    const void *tail;
    size_t tail_size;
};
int md_packet_reply(int peer,const void *data,size_t size);
int md_packet_notify(int peer,const struct md_network_packet *header,const struct md_packet_body *,int *overflow);
int md_packet_carrier_option(long,const unsigned long *,int netlink);
/* Serialized by the owning socket's lock, including concurrent publication. */
long md_packet_carrier_sockopt(struct md_packet_carrier *,long,const unsigned long *,void *,size_t,size_t);
