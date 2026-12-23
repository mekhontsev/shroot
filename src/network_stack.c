#define _GNU_SOURCE
#include "network_stack_internal.h"
#include "lwip/ip4_frag.h"
#include "event_signal.h"
#include "network_tun.h"
#include "network_ethernet.h"
#include "network_neighbor.h"
#include "lwip/etharp.h"
#include <linux/if_arp.h>
#include <linux/sockios.h>
#include "lwip/ethip6.h"
#include "lwip/igmp.h"
#include "lwip/nd6.h"
#include "lwip/ip.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/if.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

struct md_stack_packet {
    struct md_stack_packet *next;
    struct pbuf *buffer;
    unsigned index;
    uint64_t policy;
    int edge;
};
int md_stack_error(err_t e) {
    switch(e) {
    case ERR_OK:return 0;
    case ERR_MEM:case ERR_BUF:return -ENOBUFS;
    case ERR_TIMEOUT:return -ETIMEDOUT;
    case ERR_RTE:return -ENETUNREACH;
    case ERR_USE:return -EADDRINUSE;
    case ERR_RST:return -ECONNRESET;
    case ERR_CLSD:return -EPIPE;
    case ERR_ABRT:return -ECONNABORTED;
    case ERR_CONN:return -ENOTCONN;
    case ERR_WOULDBLOCK:case ERR_INPROGRESS:return -EAGAIN;
    default:return -EINVAL;
    }
}
ip_addr_t md_stack_ip(struct md_ip_address a) {
    ip_addr_t out={0}; IP_SET_TYPE_VAL(out,a.family==AF_INET6 ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4);
    if(a.family==AF_INET6) memcpy(ip_2_ip6(&out)->addr,a.bytes,16);
    else ip4_addr_set_u32(ip_2_ip4(&out),a.v4);
    return out;
}
static struct md_stack_interface *interface_side(struct md_network_stack *s,unsigned index,int edge) {
    for(struct md_stack_interface *i=s->interfaces;i;i=i->next) if(i->index==index && i->edge==edge) return i;
    return NULL;
}
struct md_stack_interface *md_stack_interface(struct md_network_stack *s,unsigned index) {
    return interface_side(s,index,0);
}
struct md_stack_interface *md_stack_edge(struct md_network_stack *s,unsigned index) {
    return interface_side(s,index,1);
}
int md_network_stack_has_link(struct md_network_namespace *n,unsigned index) {
    return n->stack && md_stack_interface(n->stack,index);
}
static int send_ip(struct md_network_namespace *n,unsigned index,const void *data,size_t size,
        const struct md_filter_packet *hop) {
    struct md_stack_interface *i=n->stack ? md_stack_interface(n->stack,index) : NULL;
    if(!i) return -ENETDOWN;
    /* Only the transport owner, never a raw IP writer, may originate a
     * native socket. The virtual uplink is not a host packet device. */
    struct md_network_interface *link=md_network_interface_find(n,index,NULL);
    if(!link || (link->kind==MD_LINK_UPLINK &&
            (!hop || !md_network_stack_publication(n,index,hop,1)))) return -ENETUNREACH;
    if(size>65535 || size<20) return -EMSGSIZE;
    const unsigned char *bytes=data;
    unsigned version=bytes[0]>>4;
    if((version!=4 && version!=6) || (version==6 && size<40)) return -EINVAL;
    if(size>i->netif.mtu && (version==6 || (bytes[6]&0x40))) return -EMSGSIZE;
    struct md_lwip_context *previous=md_lwip_enter(n->stack->context);
    struct pbuf *p=pbuf_alloc(PBUF_LINK,(u16_t)size,PBUF_RAM);
    err_t error=ERR_MEM;
    if(p) {
        pbuf_take(p,data,(u16_t)size);
        if(hop) {
            md_network_wire_coordinates(hop,p->payload,size);
            bytes=p->payload;
        }
        if(version==4) {
            ip4_addr_t destination; memcpy(&destination.addr,bytes+16,4);
            error=size>i->netif.mtu ? ip4_frag(p,&i->netif,&destination)
                : i->netif.output(&i->netif,p,&destination);
        } else {
            ip6_addr_t destination={0}; memcpy(destination.addr,bytes+24,16);
            ip6_addr_assign_zone(&destination,IP6_UNICAST,&i->netif);
            error=i->netif.output_ip6(&i->netif,p,&destination);
        }
        pbuf_free(p);
    }
    md_stack_arm(n->stack); md_lwip_leave(previous); return md_stack_error(error);
}
int md_network_stack_send_ip(struct md_network_namespace *n,unsigned index,const void *data,size_t size) {
    return send_ip(n,index,data,size,NULL);
}
int md_network_stack_route_ip(struct md_network_namespace *n,unsigned index,const struct md_filter_packet *p) {
    return send_ip(n,index,p->wire->data,p->wire->length,p);
}
int md_network_stack_group(struct md_network_namespace *n,unsigned index,const struct md_filter_packet *packet,
        unsigned hops,int loop,const void *data,size_t size) {
    struct md_stack_interface *i=n->stack ? md_stack_interface(n->stack,index) : NULL;
    if(!i || !packet->source_port) return -ENETDOWN;
    if(size>(packet->source.family==AF_INET ? 65507 : 65487)) return -EMSGSIZE;
    struct md_lwip_context *previous=md_lwip_enter(n->stack->context);
    struct pbuf *p=pbuf_alloc(PBUF_TRANSPORT,(u16_t)size,PBUF_RAM);
    err_t status=ERR_MEM;
    if(p) {
        /* Endpoint admission owns the port. A send-only PCB with an assigned
         * port never joins the stack's receive or bind lists. */
        ip_addr_t src=md_stack_ip(packet->source),dst=md_stack_ip(packet->destination);
        struct udp_pcb pcb={.local_ip=src,.remote_ip=dst,.local_port=ntohs(packet->source_port),.ttl=hops};
#if LWIP_MULTICAST_TX_OPTIONS
        udp_set_multicast_ttl(&pcb,hops);
#endif
        pbuf_take(p,data,(u16_t)size);
        i->group=packet; i->group_loop=loop; i->group_local=!hops;
        status=udp_sendto_if_src(&pcb,p,&dst,ntohs(packet->destination_port),&i->netif,&src);
        i->group=NULL;
        pbuf_free(p);
    }
    md_stack_arm(n->stack); md_lwip_leave(previous);
    return md_stack_error(status);
}
void md_stack_arm(struct md_network_stack *s) {
    /* A pending expiration also owns its deadline until timer_ready
     * consumes it. Packet traffic must not keep rearming a due timer. */
    uint32_t due=0;
    int armed=md_lwip_timer_due(&due);
    if(armed==s->timer_armed && (!armed || due==s->timer_due)) return;
    struct itimerspec timer={0};
    if(armed) {
        u32_t delay=sys_timeouts_sleeptime();
        timer.it_value.tv_sec=delay/1000;
        timer.it_value.tv_nsec=(delay%1000)*1000000L;
        if(!delay) timer.it_value.tv_nsec=1;
    }
    int result;
    do { result=timerfd_settime(s->timer,0,&timer,NULL); } while(result<0 && errno==EINTR);
    if(!result) { s->timer_armed=armed; s->timer_due=due; }
}
static err_t output(struct netif *netif,struct pbuf *p) {
    struct md_stack_interface *i=netif->state;
    struct md_network_namespace *n=i->owner->space;
    struct md_network_interface *link=md_network_interface_find(n,i->index,NULL);
    if(!link || link->policy_id!=i->policy) return ERR_IF;
    if(i->ethernet && i->noarp && p->tot_len>=14 && pbuf_get_at(p,12)==0x08 && pbuf_get_at(p,13)==0x06)
        return ERR_OK;
    struct md_stack_view view;
    err_t status=md_stack_packet_view(p,0,p->tot_len,&view);
    if(status) return status;
    if(i->group) {
        /* The sender's local copy is independent of physical fanout. A
         * loopback device already returns its own outgoing frames. */
        if(i->group_loop && (i->group_local || link->kind!=MD_LINK_LOOPBACK))
            md_network_stack_input(n,link,view.data,p->tot_len);
        if(i->group_local || (!i->group_loop && link->kind==MD_LINK_LOOPBACK)) {
            free(view.copy); return ERR_OK;
        }
    }
    if(!i->ethernet && n->ethernet) md_network_observe_ip(n,link,view.data,p->tot_len,1);
    int error=i->edge ? md_network_ethernet_receive(n,link,view.data,p->tot_len)
        : link->kind==MD_LINK_UPLINK && !i->group ? md_network_ethernet_uplink(n,link,view.data,p->tot_len)
        : i->ethernet ? md_network_ethernet_transmit(n,link,NULL,view.data,p->tot_len)
        : md_network_tun_output(n,i->index,view.data,p->tot_len);
    free(view.copy); return error ? ERR_IF : ERR_OK;
}
static err_t output4(struct netif *n,struct pbuf *p,const ip4_addr_t *a) { (void)a; return output(n,p); }
static err_t output6(struct netif *n,struct pbuf *p,const ip6_addr_t *a) { (void)a; return output(n,p); }
static err_t ethernet_route(struct netif *n,struct pbuf *p,struct md_ip_address destination) {
    struct md_stack_interface *i=n->state;
    struct md_network_namespace *space=i->owner->space;
    if(space->neighbors) {
        struct md_network_interface *link=md_network_interface_find(space,i->index,NULL);
        struct md_network_route_entry route={0};
        md_network_route_lookup(space,destination,i->index,&route);
        struct eth_addr mac;
        if(link && md_network_neighbor_mac(space,link,md_ip_unspecified(route.gateway) ? destination : route.gateway,mac.addr))
            return ethernet_output(n,p,(const struct eth_addr *)n->hwaddr,&mac,destination.family==AF_INET6 ? ETHTYPE_IPV6 : ETHTYPE_IP);
    }
    if(i->noarp && !md_ip_multicast(destination))
        return ethernet_output(n,p,(const struct eth_addr *)n->hwaddr,(const struct eth_addr *)n->hwaddr,
            destination.family==AF_INET6 ? ETHTYPE_IPV6 : ETHTYPE_IP);
    ip_addr_t ip=md_stack_ip(destination);
    return destination.family==AF_INET6 ? ethip6_output(n,p,ip_2_ip6(&ip)) : etharp_output(n,p,ip_2_ip4(&ip));
}
static err_t ethernet4(struct netif *n,struct pbuf *p,const ip4_addr_t *a) { return ethernet_route(n,p,md_ip_v4(a->addr)); }
static err_t ethernet6(struct netif *n,struct pbuf *p,const ip6_addr_t *a) { return ethernet_route(n,p,md_ip_load(AF_INET6,a->addr)); }
static err_t init_interface(struct netif *n) {
    struct md_stack_interface *i=n->state;
    n->name[0]='m'; n->name[1]='d'; n->mtu=1500; n->hwaddr_len=6;
    n->flags=NETIF_FLAG_BROADCAST|NETIF_FLAG_IGMP|NETIF_FLAG_MLD6;
    if(i->ethernet) n->flags|=NETIF_FLAG_ETHARP|NETIF_FLAG_ETHERNET;
    n->output=i->ethernet ? ethernet4 : output4;
    n->output_ip6=i->ethernet ? ethernet6 : output6;
    n->linkoutput=output; return ERR_OK;
}
static const ip4_addr_t *gateway4(struct netif *netif,const ip4_addr_t *a) {
    struct md_stack_interface *i=netif->state;
    struct md_network_route_entry r={0};
    struct md_network_interface *link=md_network_route_lookup(i->owner->space,md_ip_v4(a->addr),i->index,&r);
    if(!link || md_ip_unspecified(r.gateway)) return NULL;
    i->gateway4.addr=r.gateway.v4; return &i->gateway4;
}
static const ip6_addr_t *gateway6(struct netif *netif,const ip6_addr_t *a) {
    struct md_stack_interface *i=netif->state;
    struct md_network_route_entry r={0};
    struct md_network_interface *link=md_network_route_lookup(i->owner->space,md_ip_load(AF_INET6,a->addr),i->index,&r);
    if(!link || md_ip_unspecified(r.gateway)) return NULL;
    memcpy(i->gateway6.addr,r.gateway.bytes,16);
    ip6_addr_assign_zone(&i->gateway6,IP6_UNICAST,netif); return &i->gateway6;
}
static void synchronize(struct md_stack_interface *i,struct md_network_interface *link) {
    struct netif *n=&i->netif;
    int noarp=link->kind==MD_LINK_LOOPBACK || link->kind==MD_LINK_UPLINK || !!(link->info.flags&IFF_NOARP);
    if(i->noarp!=noarp) {
        etharp_cleanup_netif(n); nd6_cleanup_netif(n);
        i->noarp=noarp;
    }
    n->mtu=(u16_t)(link->info.mtu>65535 ? 65535 : link->info.mtu);
    memcpy(n->hwaddr,link->info.address,6);
    ip4_addr_t address={0},mask={0},gateway={0};
    unsigned v6=0;
    for(unsigned at=0;!i->edge && at<link->address_count;++at) {
        const struct md_network_ip_assignment *a=&link->addresses[at];
        if(a->address.family==AF_INET && !address.addr) {
            address.addr=a->address.v4;
            mask.addr=htonl(a->prefix ? UINT32_MAX<<(32-a->prefix) : 0);
        } else if(a->address.family==AF_INET6 && v6<LWIP_IPV6_NUM_ADDRESSES && !link->ipv6.disabled) {
            ip6_addr_t ip={0}; memcpy(ip.addr,a->address.bytes,16);
            ip6_addr_assign_zone(&ip,IP6_UNICAST,n);
            netif_ip6_addr_set(n,v6,&ip);
            netif_ip6_addr_set_state(n,v6,(a->flags&IFA_F_TENTATIVE) ? IP6_ADDR_TENTATIVE
                : (a->flags&IFA_F_DEPRECATED) ? IP6_ADDR_DEPRECATED : IP6_ADDR_PREFERRED);
            ++v6;
        }
    }
    while(v6<LWIP_IPV6_NUM_ADDRESSES) netif_ip6_addr_set_state(n,v6++,IP6_ADDR_INVALID);
    netif_set_addr(n,&address,&mask,&gateway);
    if(link->info.flags&IFF_UP) netif_set_up(n); else netif_set_down(n);
    if(md_network_interface_snapshot(i->owner->space,link).flags&IFF_RUNNING) netif_set_link_up(n);
    else netif_set_link_down(n);
}
void md_network_stack_changed(struct md_network_namespace *n) {
    struct md_network_stack *s=n->stack; if(!s) return;
    struct md_lwip_context *previous=md_lwip_enter(s->context);
    struct md_stack_interface **at=&s->interfaces;
    while(*at) {
        struct md_stack_interface *i=*at;
        struct md_network_interface *link=md_network_interface_find(n,i->index,NULL);
        if(!link || link->policy_id!=i->policy) {
            *at=i->next;
            md_stack_channels_unlink(i);
            netif_remove(&i->netif); free(i);
        } else { synchronize(i,link); at=&i->next; }
    }
    if(s->interfaces) netif_set_default(&s->interfaces->netif);
    md_stack_arm(s); md_lwip_leave(previous);
}
static void timer_ready(void *context,uint32_t events) {
    (void)events; struct md_network_stack *s=context;
    uint64_t value;
    ssize_t bytes;
    do { bytes=read(s->timer,&value,sizeof(value)); } while(bytes<0 && errno==EINTR);
    if(bytes!=sizeof(value)) return; /* Another callback may have rearmed the timer. */
    s->timer_armed=0;
    struct md_lwip_context *previous=md_lwip_enter(s->context);
    sys_check_timeouts(); md_stack_arm(s); md_lwip_leave(previous);
}
static void packets_ready(void *context,uint32_t events) {
    (void)events; struct md_network_stack *s=context;
    md_event_acknowledge(s->event);
    struct md_lwip_context *previous=md_lwip_enter(s->context);
    for(unsigned budget=0;s->head && budget<64;++budget) {
        struct md_stack_packet *packet=s->head;
        struct pbuf *p=packet->buffer;
        s->head=packet->next; s->bytes-=p->tot_len; --s->packets;
        if(!s->head) s->tail=&s->head;
        struct md_stack_interface *i=interface_side(s,packet->index,packet->edge);
        if(!i || i->policy!=packet->policy || i->netif.input(p,&i->netif)!=ERR_OK) pbuf_free(p);
        if(s->opening) { md_lwip_free(s->opening); s->opening=NULL; }
        free(packet);
    }
    if(s->head) md_event_signal(s->event);
    sys_check_timeouts(); md_stack_arm(s); md_lwip_leave(previous);
}
static void destroy_stack(struct md_network_stack *s) {
    md_network_event_remove(s->event_source); md_network_event_remove(s->timer_source);
    md_stack_channels_retire(s);
    struct md_lwip_context *previous=md_lwip_enter(s->context);
    while(s->head) { struct md_stack_packet *p=s->head; s->head=p->next; pbuf_free(p->buffer); free(p); }
    md_lwip_leave(previous);
    while(s->interfaces) { struct md_stack_interface *i=s->interfaces; s->interfaces=i->next; free(i); }
    md_lwip_context_free(s->context);
    if(s->event>=0) close(s->event);
    if(s->timer>=0) close(s->timer);
    free(s);
}
void md_network_stack_retire(struct md_network_namespace *n) {
    if(!n->stack) return;
    destroy_stack(n->stack);
    n->stack=NULL;
    atomic_store_explicit(&n->packet_enabled,0,memory_order_release);
}
static int new_stack(struct md_network_namespace *n,struct md_network_stack **out) {
    struct md_network_stack *s=calloc(1,sizeof(*s)); if(!s) return -ENOMEM;
    s->space=n; s->tail=&s->head; s->timer=s->event=-1;
    s->context=md_lwip_context_new();
    int error=s->context ? 0 : -errno;
    if(!error) {
        if(n->fabric->packet_mode) {
            struct md_lwip_context *previous=md_lwip_enter(s->context);
            s->syn_slot=tcp_ext_arg_alloc_id();
            s->context->defer_synack=md_stack_defer_synack;
            md_lwip_leave(previous);
        }
        s->context->gateway4=gateway4; s->context->gateway6=gateway6;
        s->context->input=md_stack_packet_input;
        s->context->output=md_stack_packet_output;
        s->event=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
        if(s->event<0) error=-errno;
    }
    if(!error) {
        s->timer=timerfd_create(CLOCK_MONOTONIC,TFD_NONBLOCK|TFD_CLOEXEC);
        if(s->timer<0) error=-errno;
    }
    if(!error) error=md_network_event_add(n->fabric,s->event,EPOLLIN,packets_ready,s,&s->event_source);
    if(!error) error=md_network_event_add(n->fabric,s->timer,EPOLLIN,timer_ready,s,&s->timer_source);
    if(error) { destroy_stack(s); return error; }
    *out=s; return 0;
}
void md_network_stack_finish(struct md_network_stack_update *update,int commit) {
    struct md_network_stack *s=update->stack;
    if(!s) return;
    update->stack=NULL;
    if(!s->space->stack) {
        if(!commit) { destroy_stack(s); return; }
        s->space->stack=s;
        atomic_store_explicit(&s->space->packet_enabled,1,memory_order_release);
    } else if(!commit) {
        struct md_lwip_context *previous=md_lwip_enter(s->context);
        while(s->interfaces!=update->previous) {
            struct md_stack_interface *i=s->interfaces;
            s->interfaces=i->next; netif_remove(&i->netif); free(i);
        }
        md_lwip_leave(previous);
    }
}
static int add_interface(struct md_network_stack *s,const struct md_network_interface *link,int edge) {
    struct md_stack_interface *i=calloc(1,sizeof(*i));
    if(!i) return -ENOMEM;
    i->owner=s; i->index=link->info.index; i->policy=link->policy_id;
    i->ethernet=link->kind!=MD_LINK_TUN; i->edge=edge;
    if(!netif_add(&i->netif,NULL,NULL,NULL,i,init_interface,i->ethernet ? ethernet_input : ip_input)) {
        free(i); return -ENOBUFS;
    }
    i->next=s->interfaces; s->interfaces=i;
    /* netif_add ignores igmp_start failure. The all-systems group is mandatory. */
    return netif_igmp_data(&i->netif) ? 0 : -ENOMEM;
}
int md_network_stack_prepare(struct md_network_namespace *n,unsigned first,struct md_network_stack_update *update) {
    *update=(struct md_network_stack_update){0};
    struct md_network_stack *s=n->stack;
    if(!s) {
        while(!n->fabric->packet_mode && first<n->count && n->links[first].kind!=MD_LINK_TUN && n->links[first].kind!=MD_LINK_TAP
                && n->links[first].kind!=MD_LINK_VXLAN) ++first;
        if(first==n->count) return 0;
        int error=new_stack(n,&s);
        if(error) return error;
        first=0;
    }
    /* Registration prepends down interfaces only. Do not apply addresses,
     * change the default route or retire old channels before publication. */
    update->stack=s; update->previous=s->interfaces;
    struct md_lwip_context *previous=md_lwip_enter(s->context);
    int error=0;
    for(unsigned k=first;k<n->count;++k) {
        const struct md_network_interface *link=&n->links[k];
        if(!n->fabric->packet_mode && (link->kind==MD_LINK_LOOPBACK || link->kind==MD_LINK_UPLINK)) continue;
        /* The far side of the virtual cable owns transport only. It has
         * neither a guest device number nor a second set of guest hooks. */
        if(link->kind==MD_LINK_UPLINK) error=add_interface(s,link,1);
        if(!error) error=add_interface(s,link,0);
        if(error) break;
    }
    md_lwip_leave(previous);
    if(error) md_network_stack_finish(update,0);
    return error;
}
int md_network_stack_start(struct md_network_namespace *n) {
    struct md_network_stack_update update;
    int error=md_network_stack_prepare(n,0,&update);
    if(error) return error;
    md_network_stack_finish(&update,1);
    md_network_stack_changed(n);
    return 0;
}
static int queue_input(struct md_network_namespace *n,struct md_network_interface *link,const void *data,size_t size,int edge) {
    struct md_network_stack *s=n->stack;
    if(!s || !interface_side(s,link->info.index,edge)) return -ENETDOWN;
    const unsigned char *bytes=data;
    if((link->info.flags&IFF_NOARP) && link->info.type==ARPHRD_ETHER
            && size>=14 && bytes[12]==0x08 && bytes[13]==0x06) return 0;
    if(size>65535) return -EMSGSIZE;
    if(s->packets>=1024 || size>4*1024*1024-s->bytes) return -ENOBUFS;
    struct md_stack_packet *p=malloc(sizeof(*p)); if(!p) return -ENOMEM;
    struct md_lwip_context *previous=md_lwip_enter(s->context);
    struct pbuf *buffer=pbuf_alloc(PBUF_RAW,(u16_t)size,PBUF_RAM);
    md_lwip_leave(previous);
    if(!buffer) { free(p); return -ENOMEM; }
    memcpy(buffer->payload,data,size);
    *p=(struct md_stack_packet){.buffer=buffer,.index=link->info.index,.policy=link->policy_id,.edge=edge};
    int empty=!s->head;
    *s->tail=p; s->tail=&p->next; ++s->packets; s->bytes+=size;
    if(empty) md_event_signal(s->event);
    return 0;
}
int md_network_stack_input(struct md_network_namespace *n,struct md_network_interface *link,const void *data,size_t size) {
    return queue_input(n,link,data,size,0);
}
int md_network_stack_uplink(struct md_network_namespace *n,struct md_network_interface *link,const void *data,size_t size) {
    if(link->kind!=MD_LINK_UPLINK || n->mode!=MD_NETWORK_ROUTED) return -ENETUNREACH;
    return queue_input(n,link,data,size,1);
}
int md_network_stack_arp(struct md_network_namespace *n,unsigned command,struct arpreq *request) {
    if(request->arp_pa.sa_family!=AF_INET) return -EAFNOSUPPORT;
    if(!memchr(request->arp_dev,0,sizeof(request->arp_dev))) return -ENODEV;
    struct sockaddr_in address; memcpy(&address,&request->arp_pa,sizeof(address));
    struct md_network_interface *link=request->arp_dev[0] ? md_network_interface_find(n,0,request->arp_dev)
        : md_network_route_find(n,md_ip_v4(address.sin_addr.s_addr),NULL);
    if(!link) return -ENODEV;
    struct md_stack_interface *i=n->stack ? md_stack_interface(n->stack,link->info.index) : NULL;
    if(link->info.type!=ARPHRD_ETHER) return -EOPNOTSUPP;
    if(command==SIOCSARP && (request->arp_flags&~(ATF_COM|ATF_PERM))) return -EOPNOTSUPP;
    if(command==SIOCSARP && request->arp_ha.sa_family!=ARPHRD_ETHER) return -EINVAL;
    struct eth_addr mac; memcpy(mac.addr,request->arp_ha.sa_data,6);
    if(command==SIOCSARP && (mac.addr[0]&1)) return -EINVAL;
    ip4_addr_t ip={.addr=address.sin_addr.s_addr};
    int permanent=!!(request->arp_flags&ATF_PERM);
    if(command==SIOCSARP && !permanent && (!i || !i->ethernet)) return -EOPNOTSUPP;
    int known=md_network_neighbor_arp(n,link,command,md_ip_v4(ip.addr),mac.addr,permanent);
    if(known<0) return known;
    unsigned operation=command==SIOCSARP ? MD_LWIP_ARP_SET : command==SIOCDARP ? MD_LWIP_ARP_DELETE : MD_LWIP_ARP_GET;
    int result=0;
    if(known) permanent=1;
    else {
        if(!i || !i->ethernet) return command==SIOCSARP ? -EOPNOTSUPP : -ENXIO;
        struct md_lwip_context *previous=md_lwip_enter(n->stack->context);
        result=md_lwip_arp(&i->netif,&ip,&mac,operation,&permanent);
        md_stack_arm(n->stack); md_lwip_leave(previous);
    }
    if(result) return result==ERR_VAL && command!=SIOCSARP ? -ENXIO : md_stack_error(result);
    if(command==SIOCGARP) {
        request->arp_flags=ATF_COM|(permanent ? ATF_PERM : 0);
        request->arp_ha.sa_family=ARPHRD_ETHER; memcpy(request->arp_ha.sa_data,mac.addr,6);
        memcpy(request->arp_dev,link->info.name,IFNAMSIZ);
    }
    return 0;
}
void md_network_stack_neighbor_forget(struct md_network_namespace *n,unsigned index,struct md_ip_address ip) {
    struct md_stack_interface *i=n->stack ? md_stack_interface(n->stack,index) : NULL;
    if(!i || !i->ethernet) return;
    struct md_lwip_context *previous=md_lwip_enter(n->stack->context);
    if(ip.family==AF_INET) {
        ip4_addr_t address={.addr=ip.v4}; struct eth_addr mac; int permanent=0;
        md_lwip_arp(&i->netif,&address,&mac,MD_LWIP_ARP_DELETE,&permanent);
    } else {
        ip_addr_t address=md_stack_ip(ip);
        md_lwip_neighbor6_forget(&i->netif,ip_2_ip6(&address));
    }
    md_stack_arm(n->stack); md_lwip_leave(previous);
}
