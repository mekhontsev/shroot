#include "network_flow.h"
#include "network_checksum.h"
#include "network_tracking.h"
#include "network_forward.h"
#include "network_nflog.h"
#include "network_policy.h"
#include "network_stack.h"
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/rtnetlink.h>
#include <linux/if_packet.h>
#include <linux/if.h>
#include <netinet/in.h>
#include <string.h>
#include <stdlib.h>

struct md_network_namespace *md_network_space_find(struct md_network_fabric *f,uint64_t inode) {
    for (struct md_network_namespace *n=f->spaces;n;n=n->next) if (n->inode==inode) return n;
    return NULL;
}
struct md_network_interface *md_network_local_interface(struct md_network_namespace *n,struct md_ip_address ip,int up) {
    for (unsigned i=0;i<n->count;++i) {
        struct md_network_interface *l=&n->links[i];
        if ((!up || (l->info.flags&IFF_UP)) && md_network_interface_has(l,ip)) return l;
    }
    return NULL;
}
static void interface(struct md_filter_packet *p,const struct md_network_interface *link,int input) {
    char *name=input ? p->input_name : p->output_name;
    memset(name,0,16);
    if (input) p->input=link ? link->info.index : 0;
    else { p->output=link ? link->info.index : 0; p->masquerade_address=md_network_interface_source(link,p->destination); }
    if (link) memcpy(name,link->info.name,strnlen(link->info.name,15));
}
static void physical(struct md_filter_packet *p,const struct md_network_interface *link,unsigned direction) {
    p->physical[direction]=link ? link->info.index : 0;
    memset(p->physical_name[direction],0,16);
    if (link) memcpy(p->physical_name[direction],link->info.name,strnlen(link->info.name,15));
}
static void replace(unsigned char *copy,unsigned length,unsigned offset,const void *data,unsigned size) {
    if (offset<length) memcpy(copy+offset,data,size<length-offset ? size : length-offset);
}
static void checksum(unsigned char *copy,unsigned length,const unsigned char *original,unsigned offset,
        uint32_t delta,int udp) {
    if (offset>=length) return;
    uint16_t old;
    memcpy(&old,original+offset,sizeof(old));
    if (udp && !old) return;
    uint16_t value=htons(md_checksum_finish(delta+(uint16_t)~ntohs(old)));
    if (udp && !value) value=UINT16_MAX;
    replace(copy,length,offset,&value,sizeof(value));
}
static int forward_hop(const struct md_filter_wire *wire) {
    if (!wire) return 0;
    unsigned offset=wire->length && wire->data[0]>>4==4 ? 8 : 7;
    return wire->length<=offset || wire->data[offset]<=1 ? -ETIMEDOUT : 0;
}
/* The IP packet belongs to the transport. Translate only the caller's
 * snapshot, using the full original even when snaplen cuts a field in half. */
void md_network_wire_coordinates(const struct md_filter_packet *p,unsigned char *copy,unsigned length) {
    const struct md_filter_wire *wire=p->wire;
    unsigned size=md_ip_size(p->source),offset=size==4 ? 12 : 8;
    int udp=p->protocol==IPPROTO_UDP;
    if (wire->header<offset+size*2 || wire->length<wire->header) return;
    const unsigned char *ip=wire->data,*ports=ip+wire->header;
    uint16_t changed[]={p->source_port,p->destination_port};
    uint32_t delta=0;
    if (p->forwarded) {
        unsigned ttl=size==4 ? 8 : 7;
        if (length>ttl) copy[ttl]=ip[ttl]-1;
    }
    if (memcmp(ip+offset,p->source.bytes,size) || memcmp(ip+offset+size,p->destination.bytes,size)) {
        delta=md_checksum_finish(md_checksum_add(0,ip+offset,2*size));
        delta=md_checksum_add(md_checksum_add(delta,p->source.bytes,size),p->destination.bytes,size);
        replace(copy,length,offset,p->source.bytes,size);
        replace(copy,length,offset+size,p->destination.bytes,size);
    }
    /* IPv4 TTL is the high byte of a header word. Its decrement affects
     * only the header checksum, not the transport pseudo-header. */
    if (size==4 && (delta || p->forwarded))
        checksum(copy,length,ip,10,delta+(p->forwarded ? UINT16_MAX-256U : 0),0);
    if ((!udp && p->protocol!=IPPROTO_TCP) || wire->length<wire->header+(udp ? 8U : 20U)) return;
    if (memcmp(ports,changed,4)) {
        delta+=md_checksum_finish(md_checksum_add(0,ports,4));
        delta=md_checksum_add(delta,changed,4);
        replace(copy,length,wire->header,changed,4);
    }
    if (delta) checksum(copy,length,ip,wire->header+(udp ? 6 : 16),delta,udp);
}
static unsigned reverse_hook(unsigned hook) {
    switch (hook) {
    case NF_INET_PRE_ROUTING: return NF_INET_POST_ROUTING;
    case NF_INET_POST_ROUTING: return NF_INET_PRE_ROUTING;
    case NF_INET_LOCAL_IN: return NF_INET_LOCAL_OUT;
    case NF_INET_LOCAL_OUT: return NF_INET_LOCAL_IN;
    default: return hook;
    }
}
static struct md_filter_rewrite tuple(const struct md_filter_packet *p) {
    return (struct md_filter_rewrite){.source=p->source,.destination=p->destination,
        .source_port=p->source_port,.destination_port=p->destination_port};
}
void md_network_flow_nat_ports(const struct md_network_flow_path *path,uint64_t space,
        const struct md_filter_packet *p,struct md_network_nat_ports *ports) {
    if (path->original.protocol!=p->protocol) return;
    for (unsigned i=0;i<path->count;++i) {
        const struct md_network_flow_step *step=&path->steps[i];
        if (step->space!=space) continue;
        struct md_filter_rewrite tuples[]={tuple(&step->packet),step->after};
        for (unsigned k=0;k<2;++k) {
            const struct md_filter_rewrite *t=&tuples[k];
            int forward=md_ip_equal(t->source,p->source) && md_ip_equal(t->destination,p->destination)
                && t->destination_port==p->destination_port;
            int reverse=md_ip_equal(t->destination,p->source) && md_ip_equal(t->source,p->destination)
                && t->source_port==p->destination_port;
            if (forward || reverse) {
                unsigned port=ntohs(forward ? t->source_port : t->destination_port);
                ports->used[port/64]|=UINT64_C(1)<<(port%64);
            }
        }
    }
}
struct route_context {
    struct md_network_namespace *space;
    const struct md_network_flow_path *path;
    const struct md_filter_rewrite *retained;
};
int md_network_tuple_matches(const struct md_filter_packet *p,const struct md_filter_packet *tuple,unsigned reverse) {
    return p->protocol==tuple->protocol
        && p->source_port==(reverse ? tuple->destination_port : tuple->source_port)
        && p->destination_port==(reverse ? tuple->source_port : tuple->destination_port)
        && md_ip_equal(p->source,reverse ? tuple->destination : tuple->source)
        && md_ip_equal(p->destination,reverse ? tuple->source : tuple->destination);
}
static int source_nat(void *opaque,struct md_filter_packet *p,uint16_t low,uint16_t high) {
    const struct route_context *context=opaque;
    if (context->retained) { p->source_port=context->retained->source_port; return 0; }
    return md_network_forward_nat_port(context->space,p,low,high);
}
static int native_local(const struct route_context *context,struct md_ip_address address) {
    return context->path->native_space==context->space->inode
        && md_ip_equal(address,context->path->native_address);
}
static unsigned address_type(const struct route_context *context,struct md_ip_address address) {
    return native_local(context,address) ? RTN_LOCAL : md_network_address_type(context->space,address);
}
static struct md_filter_route_result filter_route(void *opaque,const struct md_filter_packet *p,unsigned flags) {
    const struct route_context *context=opaque;
    struct md_network_namespace *n=context->space;
    struct md_ip_address address=flags&NFTA_FIB_F_SADDR ? p->source : p->destination;
    unsigned index=flags&NFTA_FIB_F_OIF ? p->output : 0;
    if (address.family==AF_INET6 && (flags&NFTA_FIB_F_IIF)) index=p->input;
    struct md_network_interface *link=md_network_policy_route(n,
        flags&NFTA_FIB_F_SADDR ? p->destination : p->source,address,
        flags&NFTA_FIB_F_MARK ? p->mark : 0,index,NULL,NULL);
    if (!index && native_local(context,address)) link=md_network_interface_find(n,1,NULL);
    struct md_filter_route_result result={.type=RTN_UNREACHABLE};
    if (link) {
        /* A link-local address on another link is not local to this route. */
        result.type=md_ip_linklocal(address)
            ? (md_network_interface_has(link,address) ? RTN_LOCAL : RTN_UNICAST)
            : address_type(context,address);
        if (!(flags&NFTA_FIB_F_IIF) || link->info.index==p->input) {
            result.interface=link->info.index;
            memcpy(result.name,link->info.name,sizeof(result.name));
        }
    }
    return result;
}
static void filter_log(void *opaque,const struct md_filter_packet *p,const struct md_filter_log *log) {
    struct route_context *context=opaque;
    md_network_nflog_emit(context->space,p,log);
}
/* The last visit owns the retained mark for this namespace unless a live
 * TCP tracking entry owns it. A route may re-enter an earlier namespace. */
static uint32_t *path_mark(struct md_network_flow_path *path,uint64_t space) {
    for (unsigned i=path->count;i>0;--i)
        if (path->steps[i-1].space==space) return &path->steps[i-1].ctmark;
    return NULL;
}
static int hook(struct md_network_namespace *n,unsigned which,struct md_filter_packet *p,struct md_network_flow_path *path) {
    if (path->count && path->steps[path->count-1].space!=n->inode) {
        uint32_t *mark=path_mark(path,n->inode);
        p->ctmark=mark ? *mark : 0;
    }
    struct route_context context={.space=n,.path=path};
    p->source_fib_type=address_type(&context,p->source);
    p->fib_type=address_type(&context,p->destination);
    if (path->count==MD_NETWORK_FLOW_STEPS) return -ELOOP;
    struct md_network_flow_step *step=&path->steps[path->count++];
    *step=(struct md_network_flow_step){.space=n->inode,.hook=which,.packet=*p,.ctmark=p->ctmark};
    step->packet.wire=NULL;
    step->after=tuple(p);
    struct md_network_filter *f=n->filter;
    if (!f || !f->chain_count) return 0;
    /* Native connected IO bypasses both directions. A policy on replies also
     * requires mediation, even when every outbound hook accepts the request. */
    unsigned directions=(1U<<which)|(1U<<reverse_hook(which));
    if (f->plan[p->destination.family==AF_INET6].mediated_hooks&directions) path->mediated=1;
    int priority=0;
    p->planning=path->packet_policy && !p->wire;
    p->route_context=&context; p->route=filter_route; p->source_nat=source_nat; p->log=filter_log;
    step->choice=path->choices.count;
    struct md_filter_walk walk={.choices=&path->choices};
    int error=md_filter_evaluate_transition(f,which,p,NULL,&priority,&walk);
    p->route_context=NULL; p->route=NULL; p->source_nat=NULL; p->log=NULL;
    p->planning=0;
    step->after=tuple(p); step->after.priority=priority;
    step->ctmark=p->ctmark;
    if (p->snat || p->dnat) path->mediated=1;
    return error;
}
static struct md_network_interface *bridge_peer(struct md_network_namespace *n,const struct md_network_interface *bridge,
        struct md_ip_address destination,struct md_network_namespace **space) {
    for (struct md_network_namespace *s=n->fabric->spaces;s;s=s->next) {
        struct md_network_interface *in=md_network_local_interface(s,destination,1);
        if (!in || in->kind!=MD_LINK_VETH) continue;
        struct md_network_interface *peer=md_network_interface_find(n,in->peer,NULL);
        if (peer && peer->master==bridge->info.index && (peer->info.flags&IFF_UP)) { *space=s; return in; }
    }
    return NULL;
}
int md_network_flow_packet_policy(struct md_network_namespace *n,const struct md_network_interface *link,
        struct md_filter_packet *p,int input,size_t bytes) {
    if (!n->filter || !n->filter->chain_count) return 0;
    struct md_filter_accounting accounting={0};
    struct md_network_flow_path path={0};
    p->accounting=&accounting;
    p->fib_type=md_network_address_type(n,p->destination);
    p->packet_type=p->fib_type==RTN_MULTICAST ? PACKET_MULTICAST
        : p->fib_type==RTN_BROADCAST ? PACKET_BROADCAST : PACKET_HOST;
    interface(p,input ? link : NULL,1); interface(p,input ? NULL : link,0);
    int error=hook(n,input ? NF_INET_PRE_ROUTING : NF_INET_LOCAL_OUT,p,&path);
    if (!error) error=hook(n,input ? NF_INET_LOCAL_IN : NF_INET_POST_ROUTING,p,&path);
    /* Raw packets are already materialized. A tuple-only NAT change must not
     * masquerade as rewriting their headers and checksum. */
    if (!error && (p->snat || p->dnat)) error=-EOPNOTSUPP;
    md_filter_account(&accounting,bytes); free(accounting.cells); p->accounting=NULL;
    return error;
}
int md_network_flow_group_output(struct md_network_namespace *n,struct md_network_interface *out,
        struct md_filter_packet *p,struct md_network_flow_path *path) {
    *path=(struct md_network_flow_path){.generation=n->fabric->policy_generation,.mediated=1};
    p->packet_type=md_ip_multicast(p->destination) ? PACKET_MULTICAST : PACKET_BROADCAST;
    p->fib_type=md_ip_multicast(p->destination) ? RTN_MULTICAST : RTN_BROADCAST;
    interface(p,NULL,1); interface(p,out,0);
    path->original=*p;
    int error=hook(n,NF_INET_LOCAL_OUT,p,path);
    if (!error) error=hook(n,NF_INET_POST_ROUTING,p,path);
    if (!error && (p->snat || p->dnat)) error=-EOPNOTSUPP;
    path->translated=*p; return error;
}
int md_network_flow_group_input(struct md_network_namespace *n,struct md_network_interface *in,
        struct md_network_flow_path *path) {
    struct md_filter_packet p=path->translated;
    interface(&p,in,1); interface(&p,NULL,0);
    int error=hook(n,NF_INET_PRE_ROUTING,&p,path);
    if (!error) error=md_network_ingress(n,in,p.source,p.destination,p.mark);
    if (!error) error=hook(n,NF_INET_LOCAL_IN,&p,path);
    if (!error && (p.snat || p.dnat)) error=-EOPNOTSUPP;
    path->translated=p; path->destination=n->inode; return error;
}
/* End a transport leg at the device. Its receiving namespace owns ingress;
 * walking it here as well would apply policy twice. */
static void packet_egress(struct md_network_flow_path *path,struct md_network_namespace *n,
        const struct md_network_interface *out) {
    path->packet_space=n->inode;
    path->packet_output=out->info.index;
    path->mediated=1;
}
int md_network_flow_route(struct md_network_namespace *from,struct md_filter_packet *p,int external,
        unsigned output,struct md_network_flow_path *path) {
    *path=(struct md_network_flow_path){.generation=from->fabric->policy_generation,
        .packet_policy=from->fabric->packet_mode};
    /* Only a native listener owns the accepted destination. Carry it across
     * the uplink under the live channel's tuple, never an interface alone. */
    const struct md_network_flow_path *publisher=NULL;
    if (external && output && p->wire) {
        struct md_network_interface *in=md_network_interface_find(from,output,NULL);
        if (in && in->kind==MD_LINK_UPLINK) {
            publisher=md_network_stack_publication(from,output,p,0);
            if (!publisher) return -EACCES;
        }
    }
    if (external && (!output || publisher)) {
        path->native_space=from->inode; path->native_address=p->destination;
        if (!output && path->packet_policy) {
            for (unsigned i=0;i<from->count;++i) if (from->links[i].kind==MD_LINK_UPLINK) {
                packet_egress(path,from,&from->links[i]);
                path->native_ingress=1;
                path->original=path->translated=*p;
                return 0;
            }
            return -ENETUNREACH;
        }
    }
    struct route_context context={.space=from,.path=path};
    struct md_network_namespace *n=from;
    /* Packet ingress supplies its input link, not a socket's output binding. */
    unsigned selected=external ? 0 : output;
    if (md_ip_multicast(p->destination)) p->packet_type=PACKET_MULTICAST;
    else if (md_network_address_type(n,p->destination)==RTN_BROADCAST) p->packet_type=PACKET_BROADCAST;
    struct md_network_route_entry origin={0};
    int route_error=0;
    struct md_network_interface *out=md_network_policy_route(n,p->source,p->destination,p->mark,selected,&origin,&route_error);
    if (!external && !out) return route_error;
    if (selected) path->output_binding=md_network_device_of(out);
    if (!external && md_ip_unspecified(p->source)) p->source=md_network_route_source(n,out,&origin,p->destination);
    /* The FIB owner selects the source and scoped binding; local OUTPUT
     * traverses loopback even when the address belongs to another link. */
    if (!external && out && md_network_interface_has(out,p->destination))
        out=md_network_interface_find(n,1,NULL);
    if (!external) path->transport=md_network_route_transport(out,&origin);
    interface(p,external && p->wire ? NULL : out,0);
    p->fib_type=address_type(&context,p->destination);
    path->original=*p;
    path->original.wire=NULL;
    int arrived=external;
    unsigned ingress_port=0;
    if (external) interface(p,output ? md_network_interface_find(n,output,NULL)
        : md_ip_is_loopback(p->source) ? md_network_interface_find(n,1,NULL) : md_network_route_find(n,p->source,NULL),1);
    int error=hook(n,external ? NF_INET_PRE_ROUTING : NF_INET_LOCAL_OUT,p,path);
    if (!error && publisher && publisher->require_dnat && !p->dnat) error=-ECONNREFUSED;
    if (!error && external && output && p->wire)
        error=md_network_ingress(n,md_network_interface_find(n,output,NULL),p->source,p->destination,p->mark);
    while (!error) {
        struct md_network_route_entry route={0};
        /* A socket's output binding ends at egress, even when its veth peer
         * returns to the same namespace. Ingress performs a fresh lookup. */
        out=md_network_policy_route(n,p->source,p->destination,p->mark,!arrived ? selected : 0,&route,&route_error);
        struct md_network_interface *local=md_network_local_interface(n,p->destination,1);
        if (!out || route.table!=RT_TABLE_LOCAL) local=NULL;
        unsigned scope=arrived ? p->input : selected;
        if (local && md_ip_linklocal(p->destination) && scope && local->info.index!=scope) local=NULL;
        context.space=n;
        if (local || native_local(&context,p->destination)) {
            if (!arrived) {
                if (local && p->destination.family==AF_INET6) path->input_scope=md_network_device_of(local);
                struct md_network_interface *loop=md_network_interface_find(n,1,NULL);
                interface(p,loop,0);
                error=hook(n,NF_INET_POST_ROUTING,p,path);
                if (error) break;
                if (n->fabric->packet_mode) {
                    packet_egress(path,n,loop);
                    break;
                }
                interface(p,loop,1);
            }
            interface(p,NULL,0);
            error=hook(n,NF_INET_LOCAL_IN,p,path);
            path->destination=n->inode; break;
        }
        if (!out || !(out->info.flags&IFF_UP)) { error=route_error ? route_error : -ENETUNREACH; break; }
        struct md_network_transport_policy transport=md_network_route_transport(out,&route);
        if (transport.mtu && (!path->transport.mtu || transport.mtu<path->transport.mtu)) path->transport.mtu=transport.mtu;
        interface(p,out,0);
        physical(p,NULL,1); p->bridged=0;
        struct md_network_namespace *next=NULL;
        struct md_network_interface *input=NULL,*in=NULL,*port=NULL;
        if (out->kind==MD_LINK_BRIDGE) {
            /* The fabric lock pins these links. FORWARD and POSTROUTING
             * cannot change the selected destination through DNAT. */
            input=bridge_peer(n,out,md_ip_unspecified(route.gateway) ? p->destination : route.gateway,&next);
            port=input ? md_network_interface_find(n,input->peer,NULL) : NULL;
            in=md_network_interface_find(n,ingress_port,NULL);
            physical(p,port,1);
            p->bridged=in && port && in->master && in->master==port->master;
        }
        if (arrived) {
            if (md_ip_linklocal(p->source) || md_ip_linklocal(p->destination)) { error=-ENETUNREACH; break; }
            if (!md_network_forwarding(n,p->destination.family,p->input)) { error=-ENETUNREACH; break; }
            error=forward_hop(p->wire);
            if (error) break;
            p->forwarded=!!p->wire;
            error=hook(n,NF_INET_FORWARD,p,path);
        }
        if (!error) error=hook(n,NF_INET_POST_ROUTING,p,path);
        if (error) break;
        if (out->kind==MD_LINK_TUN || out->kind==MD_LINK_TAP || out->kind==MD_LINK_VXLAN
                || (n->fabric->packet_mode && (out->kind==MD_LINK_VETH || out->kind==MD_LINK_BRIDGE))) {
            packet_egress(path,n,out);
            break;
        }
        if (out->kind==MD_LINK_UPLINK) {
            if (n->mode!=MD_NETWORK_ROUTED) error=-ENETUNREACH;
            else if (md_ip_multicast(p->destination)
                    || (p->destination.family==AF_INET && p->destination.v4==INADDR_BROADCAST)) error=-EOPNOTSUPP;
            else if (n->fabric->packet_mode && !arrived) packet_egress(path,n,out);
            break;
        }
        if (out->kind==MD_LINK_VETH) {
            next=md_network_interface_owner(n->fabric,out->peer);
            input=next ? md_network_interface_find(next,out->peer,NULL) : NULL;
            if (input && input->master) input=md_network_interface_find(next,input->master,NULL);
        } else if (out->kind==MD_LINK_BRIDGE) {
            if(!input && n->stack) {
                int packet_port=0;
                for(unsigned k=0;k<n->count;++k)
                    if(n->links[k].master==out->info.index && (n->links[k].kind==MD_LINK_TAP || n->links[k].kind==MD_LINK_VXLAN)
                            && (n->links[k].info.flags&IFF_UP)) packet_port=1;
                if(packet_port) {
                    packet_egress(path,n,out);
                    break;
                }
            }
            if (input && ingress_port) {
                if (!in || !port) { error=-ENETUNREACH; break; }
                if (in->master==port->master && !md_network_bridge_forward(in,port)) { error=-EACCES; break; }
                if (in->master==port->master && (in==port || in->isolated || port->isolated)) path->mediated=1;
                for (unsigned i=in->master==port->master ? path->count : 0;i>0;--i) {
                    struct md_network_flow_step *step=&path->steps[i-1];
                    if (step->space==n->inode && step->hook==NF_INET_FORWARD) {
                        step->bridge_ingress=ingress_port; step->bridge_egress=input->peer; break;
                    }
                }
            }
        }
        if (!next || !input || !(input->info.flags&IFF_UP)) { error=-ENETUNREACH; break; }
        ingress_port=out->kind==MD_LINK_VETH ? out->peer : 0;
        n=next; arrived=1;
        port=md_network_interface_find(n,ingress_port,NULL);
        physical(p,port && port->master ? port : NULL,0); physical(p,NULL,1); p->bridged=0;
        interface(p,input,1); interface(p,md_network_route_find(n,p->destination,NULL),0);
        error=hook(n,NF_INET_PRE_ROUTING,p,path);
        if (!error) error=md_network_ingress(n,input,p->source,p->destination,p->mark);
    }
    /* A native boundary with no packet leg still needs relay policy. */
    if (!path->packet_space && !(external && output)) path->packet_policy=0;
    path->wire_seen=p->wire!=NULL;
    path->translated=*p;
    path->translated.wire=NULL;
    return error;
}
static int routing_admits(struct md_network_namespace *n,const struct md_network_flow_path *path,
        const struct md_filter_packet *p,unsigned hook,struct md_network_device selected) {
    if (hook!=NF_INET_POST_ROUTING && hook!=NF_INET_LOCAL_IN) return 0;
    if (md_ip_multicast(p->destination) || md_network_address_type(n,p->destination)==RTN_BROADCAST
            || (path->native_space==n->inode && md_ip_equal(path->native_address,p->destination))) return 0;
    struct md_network_route_entry route={0}; int error;
    if (hook==NF_INET_LOCAL_IN && path->destination==n->inode) selected=path->input_scope;
    struct md_network_interface *link=md_network_policy_route(n,p->source,p->destination,p->mark,
        selected.index ? selected.index : md_ip_linklocal(p->destination) ? (p->output ? p->output : p->input) : 0,&route,&error);
    if (!link) return error;
    if (!md_network_device_matches(selected,link)) return -ENETUNREACH;
    unsigned output=route.table==RT_TABLE_LOCAL ? 1 : link->info.index;
    return (hook==NF_INET_LOCAL_IN ? route.table!=RT_TABLE_LOCAL : output!=p->output) ? -ENETUNREACH : 0;
}
static struct md_network_device output_binding(const struct md_network_flow_path *path,unsigned index) {
    struct md_network_device none={0};
    if (!path->output_binding.index || path->steps[index].hook!=NF_INET_POST_ROUTING) return none;
    for (unsigned i=0;i<index;++i) if (path->steps[i].hook==NF_INET_POST_ROUTING) return none;
    return path->output_binding;
}
int md_network_flow_routing_admits(struct md_network_namespace *n,const struct md_network_flow_path *path) {
    for (unsigned i=0;i<path->count;++i) {
        const struct md_network_flow_step *s=&path->steps[i];
        if (s->space!=n->inode || s->bridge_ingress || (s->hook!=NF_INET_POST_ROUTING && s->hook!=NF_INET_LOCAL_IN)) continue;
        /* A bound output applies only to the originating egress. Re-entry
         * through a same-namespace veth is ordinary ingress routing. */
        int error=routing_admits(n,path,&s->packet,s->hook,output_binding(path,i));
        if (error) return error;
    }
    return 0;
}
static int check_path(struct md_network_fabric *f,struct md_network_flow_path *path,int reverse,
        struct md_network_namespace *override,struct md_network_filter *filter,int initial,struct md_filter_accounting *accounting,
        struct md_network_tracking *tracking,const struct md_filter_wire *wire) {
    path->rejection[!!reverse]=(struct md_network_rejection){0};
    unsigned mark=reverse ? path->reply_mark : path->original.mark;
    uint64_t mark_space=0;
    uint32_t *ctmark=NULL;
    if (!override && path->generation!=f->policy_generation)
        for (unsigned i=0;i<path->count;++i) {
            int seen=0;
            for (unsigned j=0;j<i;++j) seen|=path->steps[j].space==path->steps[i].space;
            if (seen) continue;
            struct md_network_namespace *n=md_network_space_find(f,path->steps[i].space);
            int error=n ? md_network_flow_routing_admits(n,path) : -ENETUNREACH;
            if (error) return error;
        }
    unsigned forwarded=0;
    for (unsigned k=0;k<path->count;++k) {
        unsigned i=reverse ? path->count-k-1 : k;
        struct md_network_flow_step *s=&path->steps[i];
        struct md_network_namespace *n=md_network_space_find(f,s->space);
        if (!n) { if (override) continue; return -ENETUNREACH; }
        if (s->bridge_ingress) {
            struct md_network_interface *in=md_network_interface_find(n,reverse ? s->bridge_egress : s->bridge_ingress,NULL);
            struct md_network_interface *out=md_network_interface_find(n,reverse ? s->bridge_ingress : s->bridge_egress,NULL);
            if (!in || !md_network_bridge_forward(in,out)) return -EACCES;
        }
        struct md_filter_packet p=s->packet;
        struct route_context context={n,path,&s->after};
        p.route_context=&context; p.route=filter_route; p.source_nat=source_nat; p.log=filter_log;
        struct md_filter_rewrite rewrite=s->after;
        /* NEW data may arrive after a ruleset change. Keep its admitted NAT
         * binding (including no translation), while evaluating current filters. */
        int retained=reverse || !initial || override || path->generation!=f->policy_generation;
        /* A retained translation is not evidence of a reply. Repeated SYNs
         * and one-way datagrams are NEW until the reverse direction runs. */
        p.state=!reverse && (wire ? !path->reply_seen : initial) ? s->packet.state : 2;
        p.accounting=accounting;
        p.wire=wire;
        if (!ctmark || mark_space!=s->space) {
            mark_space=s->space;
            struct md_network_tracking_entry *entry=tracking ? md_network_tracking_find(tracking,mark_space) : NULL;
            ctmark=entry ? &entry->mark : path_mark(path,mark_space);
        }
        if (retained) { p.ctmark=*ctmark; p.status=path->translated.status; }
        p.mark=mark;
        struct md_network_interface *input=md_network_interface_find(n,p.input,NULL);
        struct md_network_interface *output=md_network_interface_find(n,p.output,NULL);
        if (!override && ((p.input && (!input || !(input->info.flags&IFF_UP)))
                || (p.output && (!output || !(output->info.flags&IFF_UP))))) return -ENETUNREACH;
        unsigned hook=s->hook;
        if (reverse) {
            p.source=s->after.destination; p.destination=s->after.source;
            p.source_port=s->after.destination_port; p.destination_port=s->after.source_port;
            rewrite=tuple(&s->packet);
            struct md_ip_address address=rewrite.source; rewrite.source=rewrite.destination; rewrite.destination=address;
            uint16_t port=rewrite.source_port; rewrite.source_port=rewrite.destination_port; rewrite.destination_port=port;
            hook=reverse_hook(hook);
            /* Local delivery traverses POSTROUTING in both directions, not
             * the ingress hook used by a forwarded return path. */
            if (s->hook==NF_INET_POST_ROUTING && i+1<path->count
                    && path->steps[i+1].space==s->space
                    && path->steps[i+1].hook==NF_INET_LOCAL_IN) {
                hook=NF_INET_POST_ROUTING;
                input=NULL;
            } else {
                struct md_network_interface *swap=input; input=output; output=swap;
            }
            if (wire && hook==NF_INET_PRE_ROUTING) output=NULL;
            if (wire && hook==NF_INET_POST_ROUTING && s->hook==NF_INET_PRE_ROUTING)
                input=i+1<path->count && path->steps[i+1].hook==NF_INET_FORWARD
                    ? md_network_interface_find(n,path->steps[i+1].packet.output,NULL) : NULL;
            rewrite.priority=(hook==NF_INET_PRE_ROUTING || hook==NF_INET_LOCAL_OUT)
                ? NF_IP_PRI_NAT_DST : NF_IP_PRI_NAT_SRC;
        }
        interface(&p,input,1); interface(&p,output,0);
        if (!override && hook==NF_INET_FORWARD && !md_network_forwarding(n,p.destination.family,p.input)) return -ENETUNREACH;
        if (wire && hook==NF_INET_FORWARD) {
            int error=forward_hop(wire);
            if (error) return error;
            forwarded=1;
        }
        p.forwarded=forwarded;
        /* A mark can change on a retained socket or in a route chain. Neither
         * grants permission to send to a different link on the old carrier. */
        uint32_t original_mark=reverse ? 0 : s->packet.mark;
        if (p.mark!=original_mark && !s->bridge_ingress
                && routing_admits(n,path,&p,hook,reverse ? (struct md_network_device){0} : output_binding(path,i)))
            return -EBUSY;
        struct md_network_filter *policy=n==override ? filter : n->filter;
        if (policy && policy->chain_count) {
            p.unmediated=override!=NULL;
            physical(&p,md_network_interface_find(n,s->packet.physical[reverse ? 1 : 0],NULL),0);
            physical(&p,md_network_interface_find(n,s->packet.physical[reverse ? 0 : 1],NULL),1);
            p.fib_type=address_type(&context,p.destination);
            p.source_fib_type=address_type(&context,p.source);
            if (retained) {
                rewrite.fib_type=md_ip_equal(p.destination,rewrite.destination) ? p.fib_type
                    : address_type(&context,rewrite.destination);
                rewrite.source_fib_type=md_ip_equal(p.source,rewrite.source) ? p.source_fib_type
                    : address_type(&context,rewrite.source);
            }
            struct md_filter_walk walk={.choices=&path->choices,.offset=s->choice,.replay=1};
            int error=md_filter_evaluate_transition(policy,hook,&p,retained ? &rewrite : NULL,NULL,&walk);
            if (error) { path->rejection[!!reverse]=p.rejection; return error; }
        }
        if (*ctmark!=p.ctmark) {
            *ctmark=p.ctmark;
            if (tracking) ++tracking->revision;
        }
        if (s->space==path->steps[path->count-1].space) path->translated.ctmark=p.ctmark;
        mark=p.mark;
        if (wire && hook==NF_INET_PRE_ROUTING) {
            int error=md_network_ingress(n,input,p.source,p.destination,mark);
            if (error) return error;
        }
    }
    return 0;
}
int md_network_flow_check(struct md_network_fabric *f,struct md_network_flow_path *path,int reverse) {
    return check_path(f,path,reverse,NULL,NULL,0,NULL,NULL,NULL);
}
int md_network_flow_accounting(struct md_network_fabric *f,struct md_network_flow_path *path,int reverse,int initial,
        struct md_filter_accounting *accounting) {
    accounting->count=0;
    return check_path(f,path,reverse,NULL,NULL,initial,accounting,NULL,NULL);
}
int md_network_flow_tracked(struct md_network_fabric *f,struct md_network_flow_path *path,int reverse,int initial,
        struct md_filter_accounting *accounting,struct md_network_tracking *tracking) {
    accounting->count=0;
    return check_path(f,path,reverse,NULL,NULL,initial,accounting,tracking,NULL);
}
int md_network_flow_wire(struct md_network_fabric *f,struct md_network_flow_path *path,unsigned reverse,
        const struct md_filter_wire *wire,struct md_network_tracking *tracking) {
    /* NEW persists through SYN retransmission. Only the first accepted
     * packet establishes a translation; later rules see the retained tuple. */
    int initial=!reverse && !path->wire_seen;
    int error=check_path(f,path,reverse,NULL,NULL,initial,NULL,tracking,wire);
    if (!error) {
        path->wire_seen=1;
        if (reverse) path->reply_seen=1;
    }
    return error;
}
int md_network_flow_admits(struct md_network_namespace *n,struct md_network_filter *filter,const struct md_network_flow_path *path) {
    int affected=0;
    for (unsigned i=0;i<path->count;++i) affected|=path->steps[i].space==n->inode;
    if (!affected) return 0;
    struct md_network_flow_path copy=*path;
    /* Both first payload and established traffic can outlive publication.
     * Probe only the retained tuple, without counting or mutating its marks. */
    int error=check_path(n->fabric,&copy,0,n,filter,1,NULL,NULL,NULL);
    if (!error) error=check_path(n->fabric,&copy,0,n,filter,0,NULL,NULL,NULL);
    if (!error) error=check_path(n->fabric,&copy,1,n,filter,0,NULL,NULL,NULL);
    return error==-EACCES || error==-ECONNREFUSED || copy.rejection[0].type || copy.rejection[1].type ? -EBUSY : error;
}
