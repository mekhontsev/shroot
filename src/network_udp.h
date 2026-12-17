#pragma once
#include "network_checksum.h"
#include "network_ip.h"

/* The IP payload can extend past the UDP datagram. Only the declared
 * bytes participate in the checksum and reach datagram sockets. */
static inline unsigned md_udp_length(const unsigned char *header,size_t available,int v6) {
    if (available<8 || (v6 && !header[6] && !header[7])) return 0;
    unsigned length=(unsigned)header[4]*256+header[5];
    return length>=8 && length<=available ? length : 0;
}
static inline int md_udp_checksum_valid(struct md_ip_address source,struct md_ip_address destination,
        const unsigned char *data,unsigned length) {
    if (!data[6] && !data[7]) return source.family==AF_INET;
    uint32_t sum=md_checksum_add(IPPROTO_UDP+length,source.bytes,md_ip_size(source));
    sum=md_checksum_add(sum,destination.bytes,md_ip_size(destination));
    return !md_checksum_finish(md_checksum_add(sum,data,length));
}
