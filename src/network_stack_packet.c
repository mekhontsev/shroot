#include "network_stack_internal.h"
#include "network_raw_observe.h"
#include "network_udp.h"
#include "lwip/inet_chksum.h"
#include "lwip/ip.h"
#include "lwip/prot/icmp6.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/sys.h"
#include <errno.h>
#include <stdlib.h>

err_t md_stack_packet_view(const struct pbuf *p,unsigned offset,unsigned size,struct md_stack_view *view) {
    if(offset>p->tot_len || size>p->tot_len-offset) return ERR_IF;
    view->copy=NULL;
    if(!size) { view->data=(const unsigned char *)""; return ERR_OK; }
    if(offset+size<=p->len) {
        view->data=(const unsigned char *)p->payload+offset;
        return ERR_OK;
    }
    if(offset>=p->len) {
        view->data=pbuf_get_contiguous(p,NULL,0,(u16_t)size,(u16_t)offset);
        if(view->data) return ERR_OK;
    }
    void *copy=malloc(size);
    if(!copy) return ERR_MEM;
    if(pbuf_copy_partial(p,copy,(u16_t)size,(u16_t)offset)!=size) { free(copy); return ERR_IF; }
    view->data=view->copy=copy;
    return ERR_OK;
}
void md_stack_packet_reject(struct md_stack_interface *i,struct pbuf *original,unsigned protocol,
        struct md_network_rejection rejection) {
    struct md_network_namespace *n=i->owner->space;
    struct md_network_interface *link=md_network_interface_find(n,i->index,NULL);
    struct md_ip_address source=md_stack_address(ip_current_src_addr()),destination=md_stack_address(ip_current_dest_addr());
    unsigned header=ip_current_header_tot_len();
    if(!rejection.type || !link || md_ip_unspecified(source) || md_ip_multicast(source)
            || md_ip_multicast(destination) || md_network_interface_broadcast(link,source)
            || md_network_interface_broadcast(link,destination)
            || (original->flags&(PBUF_FLAG_LLBCAST|PBUF_FLAG_LLMCAST))) return;
    unsigned type=pbuf_get_at(original,(u16_t)header);
    if((protocol==IPPROTO_ICMPV6 && type<128)
            || (protocol==IPPROTO_ICMP && (type==3 || type==4 || type==5 || type==11 || type==12))) return;
    /* Only refusals consult the clock. Bound error amplification per namespace;
     * admitted packet and ordinary socket IO have no additional timer work. */
    uint32_t now=sys_now();
    if((uint32_t)(now-i->owner->rejection_epoch)>=1000) {
        i->owner->rejection_epoch=now; i->owner->rejection_count=0;
    }
    if(i->owner->rejection_count>=32) return;
    ++i->owner->rejection_count;
    if(rejection.type==MD_REJECT_TCP) {
        unsigned char tcp[20];
        if(protocol!=IPPROTO_TCP || pbuf_copy_partial(original,tcp,20,(u16_t)header)!=20 || (tcp[13]&4)) return;
        uint32_t seq,ack; uint16_t sport,dport;
        memcpy(&seq,tcp+4,4); memcpy(&ack,tcp+8,4); memcpy(&sport,tcp,2); memcpy(&dport,tcp+2,2);
        unsigned advance=original->tot_len-header-(tcp[12]>>4)*4+!!(tcp[13]&2)+!!(tcp[13]&1);
        tcp_rst_netif(&i->netif,(tcp[13]&16) ? ntohl(ack) : 0,ntohl(seq)+advance,
            ip_current_dest_addr(),ip_current_src_addr(),ntohs(dport),ntohs(sport));
        return;
    }
    int v6=ip_current_is_v6();
    if(rejection.type!=(v6 ? MD_REJECT_ICMP6 : MD_REJECT_ICMP4)) return;
    unsigned overhead=(v6 ? 40 : 20)+8;
    unsigned maximum=v6 ? 1280 : 576;
    if(i->netif.mtu<maximum) maximum=i->netif.mtu;
    if(maximum<overhead+header+8) return;
    unsigned quote=original->tot_len<maximum-overhead ? original->tot_len : maximum-overhead;
    struct pbuf *reply=pbuf_alloc(PBUF_IP,(u16_t)(8+quote),PBUF_RAM);
    if(!reply) return;
    unsigned char *icmp=reply->payload;
    memset(icmp,0,8); icmp[0]=v6 ? 1 : 3; icmp[1]=rejection.code;
    pbuf_copy_partial(original,icmp+8,(u16_t)quote,0);
    if(v6) {
        const ip_addr_t *src=ip6_select_source_address(&i->netif,ip6_current_src_addr());
        if(src) {
            uint16_t sum=ip6_chksum_pseudo(reply,IPPROTO_ICMPV6,reply->tot_len,ip_2_ip6(src),ip6_current_src_addr());
            memcpy(icmp+2,&sum,2);
            ip6_output_if(reply,ip_2_ip6(src),ip6_current_src_addr(),64,0,IPPROTO_ICMPV6,&i->netif);
        }
    } else {
        const ip4_addr_t *src=md_network_interface_has(link,destination)
            ? ip4_current_dest_addr() : netif_ip4_addr(&i->netif);
        uint16_t sum=inet_chksum_pbuf(reply); memcpy(icmp+2,&sum,2);
        ip4_output_if(reply,src,ip4_current_src_addr(),64,0,IPPROTO_ICMP,&i->netif);
    }
    pbuf_free(reply);
}
static int checked_transport(struct pbuf *p,unsigned header,unsigned protocol,struct md_stack_transport *t) {
    unsigned size=p->tot_len-header;
    unsigned minimum=protocol==IPPROTO_TCP ? 20 : 8;
    if(size<minimum) return 0;
    if(protocol==IPPROTO_TCP || protocol==IPPROTO_UDP) {
        unsigned char scratch[20];
        const unsigned char *fields=pbuf_get_contiguous(p,scratch,sizeof(scratch),(u16_t)minimum,(u16_t)header);
        if(!fields) return 0;
        memcpy(&t->source_port,fields,2); memcpy(&t->destination_port,fields+2,2);
        t->protocol=protocol;
        if(protocol==IPPROTO_TCP) {
            unsigned length=(unsigned)(fields[12]>>4)*4;
            if(length<20 || length>size) return 0;
            t->tcp_flags=fields[13]; t->payload=size-length;
        } else {
            unsigned length=md_udp_length(fields,size,ip_current_is_v6());
            if(!length) return 0;
            t->payload=length-8;
            if(!fields[6] && !fields[7]) return 1;
            if(length<size) {
                struct md_stack_view view;
                if(md_stack_packet_view(p,header,length,&view)) return 0;
                int valid=md_udp_checksum_valid(md_stack_address(ip_current_src_addr()),
                    md_stack_address(ip_current_dest_addr()),view.data,length);
                free(view.copy);
                return valid;
            }
        }
    }
    if(pbuf_remove_header(p,header)) return 0;
    u16_t sum=protocol==IPPROTO_ICMP ? inet_chksum_pbuf(p)
        : ip_chksum_pseudo(p,(u8_t)protocol,(u16_t)size,ip_current_src_addr(),ip_current_dest_addr());
    pbuf_add_header_force(p,header);
    return !sum;
}
static void observe(struct md_network_namespace *n,struct md_network_interface *link,
        struct pbuf *p,unsigned header,unsigned protocol) {
    int v6=ip_current_is_v6();
    if(v6 ? !n->raw6 : !n->raw4) return;
    unsigned skip=v6 ? header : 0;
    struct md_stack_view view;
    if(md_stack_packet_view(p,skip,p->tot_len-skip,&view)) return;
    if(v6) {
        md_network_raw6_observe(n,link,md_stack_address(ip_current_src_addr()),md_stack_address(ip_current_dest_addr()),
            protocol,IP6H_HOPLIM(ip6_current_header()),view.data,p->tot_len-header);
    } else md_network_raw4_observe(n,link,view.data,p->tot_len);
    free(view.copy);
}
static int group_datagram(struct md_network_namespace *n,struct md_network_interface *link,
        struct pbuf *p,unsigned header,const struct md_stack_transport *t) {
    struct md_stack_view view;
    if(md_stack_packet_view(p,0,p->tot_len,&view)) return 0;
    struct md_filter_wire wire={.data=view.data,.length=p->tot_len,.header=header};
    struct md_filter_packet tuple={.source=md_stack_address(ip_current_src_addr()),.destination=md_stack_address(ip_current_dest_addr()),
        .source_port=t->source_port,.destination_port=t->destination_port,.protocol=IPPROTO_UDP,.state=8,
        .wire=n->fabric->packet_mode ? &wire : NULL};
    unsigned hops=ip_current_is_v6() ? IP6H_HOPLIM(ip6_current_header()) : IPH_TTL(ip4_current_header());
    int error=md_network_forward_datagram(n,link->info.index,&tuple,hops,view.data+header+8,t->payload);
    free(view.copy);
    return !error;
}
static void refused_connection(struct md_stack_interface *i,struct pbuf *p,unsigned header,unsigned protocol) {
    if(protocol!=IPPROTO_ICMP && protocol!=IPPROTO_ICMPV6) return;
    int v6=protocol==IPPROTO_ICMPV6;
    unsigned char icmp[8],ip[40],tcp[8];
    if(pbuf_copy_partial(p,icmp,8,(u16_t)header)!=8 || icmp[0]!=(v6 ? 1 : 3)) return;
    struct md_network_rejection rejection={.type=v6 ? MD_REJECT_ICMP6 : MD_REJECT_ICMP4,.code=icmp[1]};
    if(!md_network_reject_valid(rejection.type,rejection.code)) return;
    unsigned offset=header+8,minimum=v6 ? 40 : 20;
    if(pbuf_copy_partial(p,ip,(u16_t)minimum,(u16_t)offset)!=minimum || ip[0]>>4!=(v6 ? 6 : 4)) return;
    struct md_filter_packet tuple={.source=md_ip_load(v6 ? AF_INET6 : AF_INET,ip+(v6 ? 8 : 12)),
        .destination=md_ip_load(v6 ? AF_INET6 : AF_INET,ip+(v6 ? 24 : 16))};
    if(!md_ip_equal(tuple.source,md_stack_address(ip_current_dest_addr()))) return;
    unsigned next=ip[v6 ? 6 : 9],length=v6 ? 40 : (ip[0]&15)*4;
    if(length<minimum || (!v6 && ((ip[6]&0x1f) || ip[7]))) return;
    offset+=length;
    /* Quoted IPv6 extension chains are bounded by the received packet. */
    while(v6 && (next==IPPROTO_HOPOPTS || next==IPPROTO_ROUTING || next==IPPROTO_DSTOPTS || next==IPPROTO_FRAGMENT)) {
        unsigned char extension[8];
        if(pbuf_copy_partial(p,extension,8,(u16_t)offset)!=8) return;
        if(next==IPPROTO_FRAGMENT && (extension[2] || (extension[3]&0xf8))) return;
        length=next==IPPROTO_FRAGMENT ? 8 : ((unsigned)extension[1]+1)*8;
        if(length>p->tot_len-offset) return;
        offset+=length; next=extension[0];
    }
    if(next!=IPPROTO_TCP || offset>p->tot_len || pbuf_copy_partial(p,tcp,8,(u16_t)offset)!=8) return;
    memcpy(&tuple.source_port,tcp,2); memcpy(&tuple.destination_port,tcp+2,2);
    uint32_t sequence; memcpy(&sequence,tcp+4,4);
    md_stack_channel_refused(i,&tuple,ntohl(sequence),md_network_reject_error(rejection));
}
int md_stack_packet_input(struct pbuf *p,struct netif *netif,unsigned protocol) {
    struct md_stack_interface *i=netif->state;
    struct md_network_namespace *n=i->owner->space;
    struct md_network_interface *link=md_network_interface_find(n,i->index,NULL);
    unsigned header=ip_current_header_tot_len();
    if(!link || link->policy_id!=i->policy || header>p->tot_len) goto drop;
    struct md_stack_transport t;
    int transport=protocol==IPPROTO_TCP || protocol==IPPROTO_UDP;
    if((transport || protocol==IPPROTO_ICMP || protocol==IPPROTO_ICMPV6)
            && !checked_transport(p,header,protocol,&t)) goto drop;
    if(i->edge && (!transport || md_ip_multicast(md_stack_address(ip_current_dest_addr()))
            || md_network_interface_broadcast(link,md_stack_address(ip_current_dest_addr())))) goto drop;
    if(protocol==IPPROTO_UDP && (md_ip_multicast(md_stack_address(ip_current_dest_addr()))
            || md_network_interface_broadcast(link,md_stack_address(ip_current_dest_addr())))) {
        if(group_datagram(n,link,p,header,&t)) observe(n,link,p,header,protocol);
        goto drop;
    }
    struct md_stack_view view={0};
    struct md_filter_wire wire={.length=p->tot_len,.header=header};
    if(n->fabric->packet_mode) {
        if(md_stack_packet_view(p,0,wire.length,&view)) goto drop;
        wire.data=view.data;
    }
    if(!transport) {
        struct md_filter_packet tuple={.source=md_stack_address(ip_current_src_addr()),.destination=md_stack_address(ip_current_dest_addr()),
            .protocol=protocol,.state=8,.wire=wire.data ? &wire : NULL};
        tuple.transport_size=p->tot_len-header;
        if(tuple.transport_size>sizeof(tuple.transport)) tuple.transport_size=sizeof(tuple.transport);
        pbuf_copy_partial(p,tuple.transport,(u16_t)tuple.transport_size,(u16_t)header);
        /* Non-local IP never enters a transport listener. Only another
         * managed interface may carry it; there is no host raw socket. */
        if(!md_ip_multicast(tuple.destination) && !md_network_local_interface(n,tuple.destination,1)) {
            if(tuple.wire) {
                struct md_network_flow_path path;
                int error=md_network_flow_route(n,&tuple,1,i->index,&path);
                if(error) md_stack_packet_reject(i,p,protocol,tuple.rejection);
                else if(path.packet_space && !tuple.snat && !tuple.dnat)
                    md_network_stack_route_ip(n,path.packet_output,&tuple);
            }
            free(view.copy); goto drop;
        }
        if(md_network_flow_packet_policy(n,link,&tuple,1,p->tot_len-header)) {
            free(view.copy); md_stack_packet_reject(i,p,protocol,tuple.rejection); goto drop;
        }
    } else if(md_stack_channel_input(i,p,&t,wire.data ? &wire : NULL)) {
        free(view.copy); return 1;
    }
    free(view.copy);
    if(!i->edge) observe(n,link,p,header,protocol);
    /* Raw readers keep the full IP payload. lwIP checks and delivers the
     * entire remaining pbuf, so trim UDP padding only on this handoff. */
    if(protocol==IPPROTO_UDP && header+8+t.payload<p->tot_len)
        pbuf_realloc(p,(u16_t)(header+8+t.payload));
    refused_connection(i,p,header,protocol);
    /* Guest routing daemons see these through raw sockets. Do not let lwIP
     * create a second, unreported route/MTU configuration from the same RA. */
    if(protocol==IPPROTO_ICMPV6) {
        int type=pbuf_get_at(p,(u16_t)header);
        if(type==ICMP6_TYPE_RA || type==ICMP6_TYPE_RD) goto drop;
    }
    return 0;
drop:
    pbuf_free(p); return 1;
}
static int output_policy(struct md_stack_interface *i,const unsigned char *data,unsigned length) {
    struct md_network_namespace *n=i->owner->space;
    unsigned version=length ? data[0]>>4 : 0;
    unsigned header=version==4 ? (data[0]&15)*4 : 40;
    if((version!=4 && version!=6) || header<20 || header>length) return -EINVAL;
    unsigned protocol=data[version==4 ? 9 : 6];
    if(version==6) {
        while(protocol==IPPROTO_HOPOPTS || protocol==IPPROTO_ROUTING || protocol==IPPROTO_DSTOPTS
                || protocol==IPPROTO_FRAGMENT) {
            if(length-header<8) return -EINVAL;
            const unsigned char *extension=data+header;
            if(protocol==IPPROTO_FRAGMENT && (extension[2] || (extension[3]&0xf8))) return 0;
            unsigned size=protocol==IPPROTO_FRAGMENT ? 8 : ((unsigned)extension[1]+1)*8;
            if(size>length-header) return -EINVAL;
            header+=size; protocol=extension[0];
        }
    }
    int transport=protocol==IPPROTO_TCP || protocol==IPPROTO_UDP;
    if(!n->fabric->packet_mode && protocol!=IPPROTO_ICMP && protocol!=IPPROTO_ICMPV6) return 0;
    struct md_filter_wire wire={.data=data,.length=length,.header=header};
    struct md_filter_packet tuple={.protocol=protocol,.state=8,.wire=n->fabric->packet_mode ? &wire : NULL,
        .source=md_ip_load(version==4 ? AF_INET : AF_INET6,data+(version==4 ? 12 : 8)),
        .destination=md_ip_load(version==4 ? AF_INET : AF_INET6,data+(version==4 ? 16 : 24))};
    if(transport) {
        if(length-header<4) return -EINVAL;
        memcpy(&tuple.source_port,data+header,2); memcpy(&tuple.destination_port,data+header+2,2);
        if(i->group && protocol==IPPROTO_UDP) {
            struct md_network_interface *link=md_network_interface_find(n,i->index,NULL);
            tuple.mark=i->group->mark; tuple.state=i->group->state;
            return link ? md_network_flow_packet_policy(n,link,&tuple,0,length-header) : -ENODEV;
        }
        return md_stack_channel_output(i,&tuple,&wire);
    }
    tuple.transport_size=length-header<sizeof(tuple.transport) ? length-header : sizeof(tuple.transport);
    memcpy(tuple.transport,data+header,tuple.transport_size);
    struct md_network_interface *link=md_network_interface_find(n,i->index,NULL);
    return link ? md_network_flow_packet_policy(n,link,&tuple,0,length-header) : -ENODEV;
}
int md_stack_packet_output(struct pbuf *p,struct netif *netif) {
    struct md_stack_interface *i=netif->state;
    struct md_network_namespace *n=i->owner->space;
    /* Retain direction history even if the first filter arrives mid-flow. */
    if(i->edge || (!n->fabric->packet_mode && (!n->filter || !n->filter->chain_count))) return 0;
    struct md_stack_view view;
    if(md_stack_packet_view(p,0,p->tot_len,&view)) return -ENOMEM;
    int error=output_policy(i,view.data,p->tot_len);
    free(view.copy);
    /* Silent loss belongs to TCP's normal retransmission machinery. */
    return error==-EACCES ? 1 : error;
}
