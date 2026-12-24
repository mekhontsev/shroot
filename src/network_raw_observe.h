#ifndef MD_NETWORK_RAW_OBSERVE_H
#define MD_NETWORK_RAW_OBSERVE_H
#include "network_filter.h"
#include "network_packet.h"
#include <stddef.h>
#include <string.h>
struct md_network_namespace;
struct md_network_interface;
/* Short gets return a prefix. ICMP filter sets also accept a partial mask. */
static inline long md_raw_option_bytes(void *option,size_t width,int set,void *data,size_t length) {
    if (length>width) length=width;
    if (!length) return 0;
    if (set) { memcpy(option,data,length); return 0; }
    memcpy(data,option,length);
    return (long)length;
}
static inline struct md_filter_packet md_network_raw_tuple(struct md_ip_address source,
        struct md_ip_address destination,unsigned protocol,const void *data,size_t size) {
    struct md_filter_packet p={.source=source,.destination=destination,.protocol=protocol,.state=8};
    if (size<8 && protocol==(source.family==AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6)) return p;
    p.transport_size=size<sizeof(p.transport) ? (unsigned)size : sizeof(p.transport);
    memcpy(p.transport,data,p.transport_size);
    if ((protocol==IPPROTO_UDP || protocol==IPPROTO_TCP) && size>=4) {
        memcpy(&p.source_port,data,2);
        memcpy(&p.destination_port,(const char *)data+2,2);
    }
    return p;
}
/* Build once, at the first matching socket. All readers of the packet share
 * the arrival timestamp even if they enable SO_TIMESTAMP after enqueue. */
static inline void md_network_raw_envelope(struct md_network_packet *out,unsigned index,unsigned hops,
        struct md_ip_address source,struct md_ip_address destination) {
    *out=(struct md_network_packet){.ip={.interface=index,.hops=hops}};
    clock_gettime(CLOCK_REALTIME,&out->arrival);
    memcpy(out->ip.source,source.bytes,md_ip_size(source));
    memcpy(out->ip.destination,destination.bytes,md_ip_size(destination));
}
/* Validated, reassembled data; no policy evaluation or automatic replies. */
void md_network_raw4_observe(struct md_network_namespace *,const struct md_network_interface *,const void *,size_t);
void md_network_raw6_observe(struct md_network_namespace *,const struct md_network_interface *,
    struct md_ip_address,struct md_ip_address,unsigned,unsigned,const void *,size_t);
#endif
