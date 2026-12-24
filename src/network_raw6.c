#define _GNU_SOURCE
#include "network_raw6.h"
#include "network_checksum.h"
#include "network_udp.h"
#include "packet_carrier.h"
#include "network_internal.h"
#include "network_ethernet.h"
#include "network_flow.h"
#include "network_forward.h"
#include "network_stack.h"
#include "socket_abi.h"
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>

void md_network_raw6_attach(struct md_network_raw6 *s,struct md_network_namespace *n,int peer,int protocol) {
    *s=(struct md_network_raw6){.space=n,.peer=peer,.protocol=protocol,.multicast=MD_NETWORK_MULTICAST_INITIALIZER,
        .checksum=protocol==IPPROTO_ICMPV6 ? 2 : -1,.unicast_hops=-1,.next=n->raw6};
    n->raw6=s;
}
void md_network_raw6_detach(struct md_network_raw6 *s) {
    struct md_network_raw6 **at=&s->space->raw6;
    while (*at && *at!=s) at=&(*at)->next;
    if (*at) *at=s->next;
    md_error_enable(&s->errors,0);
    md_network_multicast_destroy(&s->multicast);
}
int md_network_raw6_options(const struct md_network_raw6 *s) {
    return MD_NETWORK_PACKET_IPV6 | (s->receive_info ? MD_NETWORK_PACKET_IPV6_INFO : 0)
        | (s->receive_hops ? MD_NETWORK_PACKET_IPV6_HOPS : 0);
}
static struct md_ip_address ip(const void *a) { return md_ip_load(AF_INET6,a); }
static uint32_t pseudo_header(const void *source,const void *destination,
        unsigned protocol,size_t size) {
    uint32_t sum=md_checksum_add((uint32_t)size+protocol,source,16);
    return md_checksum_add(sum,destination,16);
}
static uint16_t checksum(const struct ip6_hdr *h,const void *data,size_t size) {
    uint32_t sum=pseudo_header(&h->ip6_src,&h->ip6_dst,h->ip6_nxt,size);
    return htons(md_checksum_finish(md_checksum_add(sum,data,size)));
}
static struct md_filter_packet packet_tuple(const struct ip6_hdr *h,const void *data,size_t size) {
    return md_network_raw_tuple(ip(&h->ip6_src),ip(&h->ip6_dst),h->ip6_nxt,data,size);
}
static int packet_policy(struct md_network_namespace *n,struct md_network_interface *link,
        const struct ip6_hdr *h,const void *data,size_t size,int input) {
    struct md_filter_packet packet=packet_tuple(h,data,size);
    struct md_filter_wire wire={.data=(const unsigned char *)data-sizeof(*h),.length=size+sizeof(*h),.header=sizeof(*h)};
    if (n->fabric->packet_mode) packet.wire=&wire;
    return md_network_flow_packet_policy(n,link,&packet,input,size);
}
static void reply(struct md_network_namespace *n,struct md_network_interface *link,const struct ethhdr *ether,
        const struct ip6_hdr *input,uint8_t type,const void *payload,size_t size,struct md_ip_address source) {
    size_t length=sizeof(struct ethhdr)+sizeof(struct ip6_hdr)+size;
    unsigned char *frame=malloc(length);
    if (!frame) return;
    struct ethhdr e={.h_proto=htons(ETH_P_IPV6)};
    memcpy(e.h_source,link->info.address,6); memcpy(e.h_dest,ether->h_source,6);
    struct ip6_hdr h={.ip6_flow=htonl(6U<<28),.ip6_plen=htons((uint16_t)size),
        .ip6_nxt=IPPROTO_ICMPV6,.ip6_hlim=255,.ip6_src=source.v6,.ip6_dst=input->ip6_src};
    if (md_ip_unspecified(ip(&h.ip6_dst))) {
        h.ip6_dst=(struct in6_addr){{{0xff,2,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}};
        memcpy(e.h_dest,(unsigned char[]){0x33,0x33,0,0,0,1},6);
    }
    memcpy(frame,&e,sizeof(e)); memcpy(frame+sizeof(e),&h,sizeof(h));
    unsigned char *body=frame+sizeof(e)+sizeof(h);
    memcpy(body,payload,size); body[0]=type; body[2]=body[3]=0;
    uint16_t check=checksum(&h,body,size); memcpy(body+2,&check,2);
    if (packet_policy(n,link,&h,body,size,0)) { free(frame); return; }
    /* Only echo replies and neighbor advertisements enter here. Neither can
     * generate another automatic reply, so bridge traversal cannot recurse. */
    if (link->kind!=MD_LINK_LOOPBACK && md_network_interface_has(link,ip(&h.ip6_dst)))
        md_network_raw6_receive(n,link,frame,length);
    else md_network_ethernet_transmit(n,link,NULL,frame,length);
    free(frame);
}
static int subscribed(struct md_network_namespace *n,struct md_network_interface *link,struct md_ip_address destination) {
    return md_ip_multicast(destination) && md_network_multicast_subscribed(n,link,destination);
}
void md_network_raw6_receive(struct md_network_namespace *n,struct md_network_interface *link,
        const void *frame,size_t length) {
    if (link->ipv6.disabled || length<sizeof(struct ethhdr)+sizeof(struct ip6_hdr)+8) return;
    const struct ethhdr *ether=frame;
    struct ip6_hdr h; memcpy(&h,(const char *)frame+sizeof(*ether),sizeof(h));
    size_t size=ntohs(h.ip6_plen);
    if ((h.ip6_vfc>>4)!=6 || (h.ip6_nxt!=IPPROTO_ICMPV6 && h.ip6_nxt!=IPPROTO_UDP) || size<8
            || size>length-sizeof(*ether)-sizeof(h)) return;
    const unsigned char *data=(const void *)((const char *)frame+sizeof(*ether)+sizeof(h));
    if (IN6_IS_ADDR_MULTICAST(&h.ip6_src)) return;
    struct md_ip_address source=ip(&h.ip6_src),destination=ip(&h.ip6_dst);
    int local=md_network_interface_has(link,destination);
    if (!local && !subscribed(n,link,destination)) return;
    if (h.ip6_nxt==IPPROTO_UDP) {
        unsigned bytes=md_udp_length(data,size,1);
        if (!bytes || !md_udp_checksum_valid(source,destination,data,bytes)) return;
        struct md_filter_packet packet=packet_tuple(&h,data,size);
        if (md_network_forward_datagram(n,link->info.index,&packet,h.ip6_hlim,data+8,bytes-8)) return;
    } else if (checksum(&h,data,size) || packet_policy(n,link,&h,data,size,1)) return;
    md_network_raw6_observe(n,link,source,destination,h.ip6_nxt,h.ip6_hlim,data,size);
    if (h.ip6_nxt!=IPPROTO_ICMPV6) return;
    if (data[0]<128 && n->raw6)
        md_network_icmp_error(n,link,source,destination,data,size,NULL,NULL);
    if (data[0]==ICMP6_ECHO_REQUEST && !data[1] && local && !md_ip_unspecified(source)) {
        reply(n,link,ether,&h,ICMP6_ECHO_REPLY,data,size,destination);
    } else if (data[0]==ND_NEIGHBOR_SOLICIT && !data[1] && h.ip6_hlim==255 && size>=24) {
        struct md_ip_address target=md_ip_load(AF_INET6,data+8);
        if (md_ip_multicast(target) || !md_network_interface_has(link,target)) return;
        for (size_t at=24;at<size;) {
            if (size-at<2 || !data[at+1] || (size_t)data[at+1]*8>size-at) return;
            if (md_ip_unspecified(source) && data[at]==ND_OPT_SOURCE_LINKADDR) return;
            at+=(size_t)data[at+1]*8;
        }
        unsigned char body[32]={0};
        body[4]=(md_network_forwarding(n,AF_INET6,link->info.index) ? 0x80 : 0)
            | (md_ip_unspecified(source) ? 0 : 0x40) | 0x20;
        memcpy(body+8,target.bytes,16); body[24]=ND_OPT_TARGET_LINKADDR; body[25]=1;
        memcpy(body+26,link->info.address,6);
        reply(n,link,ether,&h,ND_NEIGHBOR_ADVERT,body,sizeof(body),target);
    }
}
static void observe(struct md_network_namespace *n,const struct md_network_interface *link,
        struct md_ip_address source,struct md_ip_address destination,unsigned protocol,unsigned hops,
        const void *data,size_t size,struct udphdr *udp) {
    if(!n->raw6) return;
    struct md_network_packet envelope;
    struct md_packet_body body={.data=data,.size=size};
    int prepared=0;
    for(struct md_network_raw6 *s=n->raw6;s;s=s->next) {
        if((unsigned)s->protocol!=protocol || !md_network_device_matches(s->device,link)
                || !md_network_device_matches(s->local_scope,link)
                || (!IN6_IS_ADDR_UNSPECIFIED(&s->local) && !md_ip_equal(ip(&s->local),destination))
                || (s->connected && (!md_network_device_matches(s->remote_scope,link)
                    || !md_ip_equal(ip(&s->remote),source)))
                || (md_ip_multicast(destination) && !s->multicast.all && !md_network_multicast_joined(&s->multicast,link,destination))
                || (s->protocol==IPPROTO_ICMPV6 && (!size || ICMP6_FILTER_WILLBLOCK(*(const unsigned char *)data,&s->filter)))) continue;
        if (!prepared) {
            if (udp) {
                uint32_t sum=pseudo_header(&source.v6,&destination.v6,protocol,sizeof(*udp)+size);
                sum=md_checksum_add(sum,udp,sizeof(*udp));
                udp->check=htons(md_checksum_finish(md_checksum_add(sum,data,size)));
                if (!udp->check) udp->check=UINT16_MAX;
                body=(struct md_packet_body){.data=udp,.size=sizeof(*udp),.tail=data,.tail_size=size};
            }
            md_network_raw_envelope(&envelope,link->info.index,hops,source,destination);
            prepared=1;
        }
        md_packet_notify(s->peer,&envelope,&body,&s->overflow);
    }
}
void md_network_raw6_observe(struct md_network_namespace *n,const struct md_network_interface *link,
        struct md_ip_address source,struct md_ip_address destination,unsigned protocol,unsigned hops,const void *data,size_t size) {
    observe(n,link,source,destination,protocol,hops,data,size,NULL);
}
void md_network_raw6_reply(struct md_network_namespace *n,struct md_network_interface *link,
        const struct md_inet_address *source,const struct md_inet_address *destination,const void *data,size_t size) {
    if (!n->raw6 || link->ipv6.disabled || source->ip.family!=AF_INET6 || destination->ip.family!=AF_INET6
            || size>65527 || md_ip_multicast(source->ip)) return;
    if (!md_network_interface_has(link,destination->ip) && !subscribed(n,link,destination->ip)) return;
    struct udphdr udp={.source=source->port,.dest=destination->port,.len=htons((uint16_t)(size+sizeof(udp)))};
    observe(n,link,source->ip,destination->ip,IPPROTO_UDP,64,data,size,&udp);
}
struct send_options {
    struct in6_pktinfo info;
    int hops, traffic_class;
};
static int send_options(const struct md_network_send *to,struct send_options *out) {
    *out=(struct send_options){.hops=-1,.traffic_class=-1};
    if (!to) return 0;
    if (to->control_size>sizeof(to->control)) return -EMSGSIZE;
    for (size_t at=0;to->control_size-at>=sizeof(struct md_cmsghdr);) {
        const struct md_cmsghdr *c=(const void *)(to->control+at);
        if (c->cmsg_len<MD_CMSG_LEN(0) || c->cmsg_len>to->control_size-at) return -EINVAL;
        if (c->cmsg_level!=IPPROTO_IPV6) return -EOPNOTSUPP;
        if (c->cmsg_type==IPV6_PKTINFO) {
            if (c->cmsg_len!=MD_CMSG_LEN(sizeof(out->info))) return -EINVAL;
            memcpy(&out->info,MD_CMSG_DATA(c),sizeof(out->info));
        } else if (c->cmsg_type==IPV6_HOPLIMIT || c->cmsg_type==IPV6_TCLASS) {
            int value;
            if (c->cmsg_len!=MD_CMSG_LEN(sizeof(value))) return -EINVAL;
            memcpy(&value,MD_CMSG_DATA(c),sizeof(value));
            if (value< -1 || value>255) return -EINVAL;
            if (c->cmsg_type==IPV6_HOPLIMIT) out->hops=value;
            else out->traffic_class=value;
        } else return -EOPNOTSUPP;
        size_t step=MD_CMSG_ALIGN(c->cmsg_len);
        if (step>to->control_size-at) break;
        at+=step;
    }
    return 0;
}
static long send_packet(struct md_network_raw6 *s,const void *data,size_t size,const struct md_network_send *to) {
    if (s->protocol==IPPROTO_ICMPV6 && size<sizeof(struct icmp6_hdr)) return -EINVAL;
    if (s->checksum>=0 && ((size_t)s->checksum>size || size-(size_t)s->checksum<2)) return -EINVAL;
    if (size>65535) return -EMSGSIZE;
    struct send_options options;
    int error=send_options(to,&options);
    if (error) return error;
    struct sockaddr_in6 address={.sin6_family=AF_INET6,.sin6_addr=s->remote,.sin6_scope_id=s->remote_scope.index};
    int addressed=to && to->size;
    if (addressed) {
        if (to->size<sizeof(address) || to->size>sizeof(to->value)) return -EINVAL;
        memcpy(&address,to->value,sizeof(address));
        if (address.sin6_family!=AF_INET6) return -EAFNOSUPPORT;
    } else if (!s->connected) return -EDESTADDRREQ;
    struct md_ip_address destination=ip(&address.sin6_addr);
    if (md_ip_unspecified(destination)) destination=md_ip_loopback(AF_INET6);
    unsigned index=address.sin6_scope_id ? address.sin6_scope_id : s->device.index;
    if (options.info.ipi6_ifindex) {
        if (address.sin6_scope_id && address.sin6_scope_id!=(unsigned)options.info.ipi6_ifindex) return -EINVAL;
        index=options.info.ipi6_ifindex;
    }
    if (index && s->device.index && index!=s->device.index) return -EINVAL;
    int multicast=md_ip_multicast(destination);
    int use_group=!index && multicast;
    if (!index) index=multicast ? s->multicast.output.index : s->local_scope.index;
    struct md_network_route_entry route={0};
    struct md_network_interface *link=md_network_route_lookup(s->space,destination,index,&route);
    if (!link && index) link=md_network_interface_find(s->space,index,NULL);
    if (!link) return index ? -ENODEV : -ENETUNREACH;
    if (!md_network_device_matches(s->device,link) || !md_network_device_matches(s->local_scope,link)
            || (!addressed && !md_network_device_matches(s->remote_scope,link))
            || (use_group && !md_network_device_matches(s->multicast.output,link))) return -ENODEV;
    if (!(link->info.flags&IFF_UP)) return -ENETDOWN;
    if (link->ipv6.disabled) return -EADDRNOTAVAIL;
    unsigned mtu=link->info.mtu<link->ipv6.mtu ? link->info.mtu : link->ipv6.mtu;
    if (size+sizeof(struct ip6_hdr)>mtu) return md_error_mtu(&s->errors,destination,link->info.index,mtu);
    struct md_ip_address source=ip(IN6_IS_ADDR_UNSPECIFIED(&options.info.ipi6_addr) ? &s->local : &options.info.ipi6_addr);
    if (md_ip_unspecified(source)) source=multicast ? md_network_interface_source(link,destination)
        : md_network_route_source(s->space,link,&route,destination);
    if (md_ip_unspecified(source)) return -EADDRNOTAVAIL;
    if (md_ip_linklocal(source) ? !md_network_interface_has(link,source)
            : !md_network_local_interface(s->space,source,0)) return -EADDRNOTAVAIL;
    size_t length=sizeof(struct ethhdr)+sizeof(struct ip6_hdr)+size;
    unsigned char *frame=malloc(length);
    if (!frame) return -ENOMEM;
    struct ethhdr ether={.h_proto=htons(ETH_P_IPV6)};
    memcpy(ether.h_source,link->info.address,6);
    int stack=md_network_stack_has_link(s->space,link->info.index) && !md_network_interface_has(link,destination);
    int found=stack || multicast;
    if (multicast) { ether.h_dest[0]=ether.h_dest[1]=0x33; memcpy(ether.h_dest+2,destination.bytes+12,4); }
    else if(!stack) {
        struct md_network_interface *neighbor=md_network_interface_has(link,destination) ? link
            : md_network_neighbor(s->space,link,destination);
        if (neighbor) { memcpy(ether.h_dest,neighbor->info.address,6); found=1; }
    }
    error=found ? 0 : -ENETUNREACH;
    if (!error) {
        unsigned traffic_class=options.traffic_class<0 ? (unsigned)s->traffic_class : (unsigned)options.traffic_class;
        struct ip6_hdr h={.ip6_flow=htonl((6U<<28)|(traffic_class<<20)),.ip6_plen=htons((uint16_t)size),
            .ip6_nxt=(uint8_t)s->protocol,.ip6_hlim=options.hops>=0 ? (unsigned)options.hops
                : multicast ? (unsigned)s->multicast.hops
                : s->unicast_hops<0 ? link->ipv6.hop_limit : (unsigned)s->unicast_hops,
            .ip6_src=source.v6,.ip6_dst=destination.v6};
        memcpy(frame,&ether,sizeof(ether)); memcpy(frame+sizeof(ether),&h,sizeof(h));
        unsigned char *body=frame+sizeof(ether)+sizeof(h);
        memcpy(body,data,size);
        if (s->checksum>=0) {
            body[s->checksum]=body[s->checksum+1]=0;
            uint16_t check=checksum(&h,body,size);
            if (!check && s->protocol==IPPROTO_UDP) check=UINT16_MAX;
            memcpy(body+s->checksum,&check,2);
        }
        error=packet_policy(s->space,link,&h,body,size,0);
        if (!error && link->kind!=MD_LINK_LOOPBACK && (md_network_interface_has(link,destination)
                || (multicast && s->multicast.loop)))
            md_network_raw6_receive(s->space,link,frame,length);
        if (!error && (!md_network_interface_has(link,destination) || link->kind==MD_LINK_LOOPBACK))
            error=stack ? md_network_stack_send_ip(s->space,link->info.index,frame+ETH_HLEN,length-ETH_HLEN)
                : md_network_ethernet_transmit(s->space,link,NULL,frame,length);
    }
    free(frame); return error ? error : (long)size;
}
long md_network_raw6_call(struct md_network_raw6 *s,long nr,const unsigned long *a,void *data,size_t capacity,size_t size,
        const struct md_network_send *destination) {
    if (nr==SYS_sendto || nr==SYS_sendmsg || nr==SYS_write) return send_packet(s,data,size,destination);
    if (nr==SYS_bind || nr==SYS_connect) {
        if (size<sizeof(sa_family_t)) return -EINVAL;
        struct sockaddr_in6 address={0};
        memcpy(&address,data,size<sizeof(address) ? size : sizeof(address));
        if (nr==SYS_connect && address.sin6_family==AF_UNSPEC) { s->connected=0; return 0; }
        if (size<sizeof(address)) return -EINVAL;
        if (address.sin6_family!=AF_INET6) return -EAFNOSUPPORT;
        if (nr==SYS_bind && s->bound) return -EINVAL;
        struct md_network_interface *scoped=address.sin6_scope_id
            ? md_network_interface_find(s->space,address.sin6_scope_id,NULL) : NULL;
        if (address.sin6_scope_id && !scoped) return -ENODEV;
        if (nr==SYS_connect) {
            s->remote=address.sin6_addr; s->remote_scope=md_network_device_of(scoped); s->connected=1; return 0;
        }
        if (IN6_IS_ADDR_LINKLOCAL(&address.sin6_addr) && !scoped && !s->device.index) return -EINVAL;
        if (!IN6_IS_ADDR_UNSPECIFIED(&address.sin6_addr)) {
            int found=0;
            for (unsigned i=0;i<s->space->count;++i) if ((!address.sin6_scope_id
                    || address.sin6_scope_id==s->space->links[i].info.index)
                    && md_network_interface_has(&s->space->links[i],ip(&address.sin6_addr))) found=1;
            if (!found) return -EADDRNOTAVAIL;
        }
        s->local=address.sin6_addr; s->local_scope=md_network_device_of(scoped); s->bound=1; return 0;
    }
    if (nr==SYS_getsockname || nr==SYS_getpeername) {
        if (capacity<sizeof(struct sockaddr_in6)) return -EINVAL;
        if (nr==SYS_getpeername && !s->connected) return -ENOTCONN;
        struct sockaddr_in6 address={.sin6_family=AF_INET6,.sin6_port=htons((uint16_t)s->protocol),
            .sin6_addr=nr==SYS_getsockname ? s->local : s->remote,
            .sin6_scope_id=nr==SYS_getsockname ? s->local_scope.index : s->remote_scope.index};
        memcpy(data,&address,sizeof(address)); return sizeof(address);
    }
    int set=nr==SYS_setsockopt;
    if (!set && nr!=SYS_getsockopt) return -EOPNOTSUPP;
    if (a[1]==IPPROTO_IPV6 && a[2]==IPV6_RECVERR)
        return md_error_option(&s->errors,AF_INET6,set,data,set ? size : capacity);
    if (a[1]==IPPROTO_ICMPV6 && a[2]==ICMP6_FILTER) {
        if (s->protocol!=IPPROTO_ICMPV6) return -ENOPROTOOPT;
        return md_raw_option_bytes(&s->filter,sizeof(s->filter),set,data,set ? size : capacity);
    }
    if ((a[1]==IPPROTO_IPV6 || a[1]==IPPROTO_RAW) && a[2]==IPV6_CHECKSUM) {
        if (!set) return md_raw_option_bytes(&s->checksum,sizeof(s->checksum),0,data,capacity);
        /* RFC 3542 restricts ICMPv6 writes at SOL_IPV6, not Linux SOL_RAW. */
        if (size<sizeof(int) || (a[1]==IPPROTO_IPV6 && s->protocol==IPPROTO_ICMPV6)) return -EINVAL;
        int value;
        memcpy(&value,data,sizeof(value));
        if (value>=0 && (value&1)) return -EINVAL;
        s->checksum=value<0 ? -1 : value; return 0;
    }
    if (a[1]==IPPROTO_IPV6 && md_network_multicast_option(a[1],a[2])) {
        socklen_t length=(socklen_t)(set ? size : capacity);
        int error=md_network_multicast_option_io(s->space,&s->multicast,AF_INET6,s->device,set,a[1],a[2],data,&length);
        return error ? error : set ? 0 : (long)length;
    }
    int *field=NULL,low=0,high=1;
    if (a[1]==IPPROTO_IPV6) {
        switch (a[2]) {
        case IPV6_UNICAST_HOPS: field=&s->unicast_hops; low=-1; high=255; break;
        case IPV6_RECVHOPLIMIT: field=&s->receive_hops; break;
        case IPV6_RECVPKTINFO: field=&s->receive_info; break;
        case IPV6_TCLASS: field=&s->traffic_class; low=-1; high=255; break;
        default: return -ENOPROTOOPT;
        }
    } else if (a[1]==SOL_SOCKET && a[2]==SO_BROADCAST) field=&s->broadcast;
    if (!field) return -ENOPROTOOPT;
    if (!set) { if (capacity<sizeof(int)) return -EINVAL; memcpy(data,field,sizeof(int)); return sizeof(int); }
    int value; if (size<sizeof(value)) return -EINVAL; memcpy(&value,data,sizeof(value));
    if (value<low || value>high) return -EINVAL;
    if (value==-1 && a[2]==IPV6_TCLASS) value=0;
    *field=value; return 0;
}
