#define _GNU_SOURCE
#include "network_raw6.h"
#include "network_raw4.h"
#include "network_internal.h"
#include "network_ioctl.h"
#include "network_route.h"
#include "network_generic.h"
#include "network_nft.h"
#include "network_ipset.h"
#include "network_conntrack.h"
#include "network_control_queue.h"
#include <linux/netfilter/ipset/ip_set.h>
#include "network_endpoint.h"
#include "network_forward.h"
#include "network_packet.h"
#include "network_stack.h"
#include "packet_carrier.h"
#include "network_ethernet.h"
#include "network_ring.h"
#include "guest_identity.h"
#include "fd_selector.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <netinet/in.h>
#include <pthread.h>

int md_network_parameter_scope(struct md_network_namespace *n,enum md_network_parameter kind,
        const char *name,uint64_t *out) {
    if (!md_network_namespace_managed(n)) return -EXDEV;
    *out=0;
    if (!md_network_scoped(kind)) return name && *name ? -EINVAL : 0;
    if (!name || !*name) return -EINVAL;
    if (!strcmp(name,"all")) { *out=MD_NET_SCOPE_ALL; return 0; }
    if (!strcmp(name,"default")) { *out=MD_NET_SCOPE_DEFAULT; return 0; }
    pthread_mutex_lock(&n->fabric->lock);
    struct md_network_interface *link=md_network_interface_find(n,0,name);
    if (link) *out=link->policy_id;
    pthread_mutex_unlock(&n->fabric->lock);
    return *out ? 0 : -ENOENT;
}
static uint32_t *scoped_value(struct md_network_namespace *n,enum md_network_parameter kind,uint64_t scope) {
    if (md_network_scoped_ipv6(kind)) {
        struct md_network_ipv6_policy *policy=NULL;
        if (scope==MD_NET_SCOPE_ALL) policy=&n->all6;
        else if (scope==MD_NET_SCOPE_DEFAULT) policy=&n->defaults6;
        else for (unsigned i=0;i<n->count;++i)
            if (n->links[i].policy_id==scope) { policy=&n->links[i].ipv6; break; }
        if (!policy) return NULL;
        switch (kind) {
        case MD_NET_IPV6_FORWARD: return &policy->forwarding;
        case MD_NET_IPV6_DISABLE: return &policy->disabled;
        case MD_NET_IPV6_DAD: return &policy->accept_dad;
        case MD_NET_IPV6_RA: return &policy->accept_ra;
        case MD_NET_IPV6_AUTOCONF: return &policy->autoconf;
        case MD_NET_IPV6_MTU: return &policy->mtu;
        case MD_NET_IPV6_HOPS: return &policy->hop_limit;
        case MD_NET_IPV6_ADDRGEN: return &policy->addr_gen_mode;
        case MD_NET_IPV6_PRIVACY: return &policy->use_tempaddr;
        default: return NULL;
        }
    }
    struct md_network_ipv4_policy *policy=NULL;
    if (scope==MD_NET_SCOPE_ALL) policy=&n->all;
    else if (scope==MD_NET_SCOPE_DEFAULT) policy=&n->defaults;
    else for (unsigned i=0;i<n->count;++i)
        if (n->links[i].policy_id==scope) { policy=&n->links[i].policy; break; }
    return !policy ? NULL : kind==MD_NET_ROUTE_LOCALNET ? &policy->route_localnet
        : kind==MD_NET_RP_FILTER ? &policy->rp_filter
        : kind==MD_NET_SRC_VALID_MARK ? &policy->src_valid_mark : &policy->arp_notify;
}
int md_network_parameter_read(struct md_network_namespace *n,enum md_network_parameter kind,uint64_t scope,uint32_t out[2]) {
    if (!md_network_namespace_managed(n)) return -EXDEV;
    pthread_mutex_lock(&n->fabric->lock);
    int error=0;
    switch (kind) {
    case MD_NET_UNPRIVILEGED_PORT: out[0]=n->unprivileged_port; out[1]=0; break;
    case MD_NET_PING_GROUPS: memcpy(out,n->ping_groups,sizeof(n->ping_groups)); break;
    case MD_NET_LOCAL_PORTS: memcpy(out,n->local_ports,sizeof(n->local_ports)); break;
    case MD_NET_IPV4_FORWARD: out[0]=n->ipv4_forward; out[1]=0; break;
    case MD_NET_BRIDGE_FILTER: case MD_NET_BRIDGE_FILTER6: out[0]=1; out[1]=0; break;
    case MD_NET_IPV6_BINDONLY: out[0]=n->bindv6only; out[1]=0; break;
    case MD_NET_TCP_KEEPIDLE: case MD_NET_TCP_KEEPINTVL: case MD_NET_TCP_KEEPCNT:
        out[0]=n->tcp_keepalive[kind-MD_NET_TCP_KEEPIDLE]; out[1]=0; break;
    case MD_NET_CT_TCP_ESTABLISHED: case MD_NET_CT_TCP_CLOSE_WAIT:
        out[0]=n->conntrack_tcp_timeout[kind-MD_NET_CT_TCP_ESTABLISHED]; out[1]=0; break;
    case MD_NET_IPV6_FORWARD: case MD_NET_IPV6_DISABLE: case MD_NET_IPV6_DAD: case MD_NET_IPV6_RA:
    case MD_NET_IPV6_AUTOCONF:
    case MD_NET_IPV6_MTU: case MD_NET_IPV6_HOPS: case MD_NET_IPV6_ADDRGEN: case MD_NET_IPV6_PRIVACY:
    case MD_NET_ROUTE_LOCALNET: case MD_NET_RP_FILTER: case MD_NET_SRC_VALID_MARK: case MD_NET_ARP_NOTIFY: {
        uint32_t *value=scoped_value(n,kind,scope);
        if (!value) error=-ENODEV;
        else { out[0]=*value; out[1]=0; }
        break;
    }
    default: error=-EINVAL;
    }
    pthread_mutex_unlock(&n->fabric->lock); return error;
}
int md_network_parameter_write(struct md_network_namespace *n,enum md_network_parameter kind,uint64_t scope,const uint32_t in[2]) {
    if (!md_network_namespace_managed(n)) return -EXDEV;
    pthread_mutex_lock(&n->fabric->lock);
    int error=0;
    switch (kind) {
    case MD_NET_UNPRIVILEGED_PORT:
        if (in[0]>65535 || in[0]>n->local_ports[0]) error=-EINVAL;
        else n->unprivileged_port=in[0];
        break;
    case MD_NET_CT_TCP_ESTABLISHED: case MD_NET_CT_TCP_CLOSE_WAIT:
        if (!in[0] || in[0]>INT32_MAX) error=-EINVAL;
        else {
            n->conntrack_tcp_timeout[kind-MD_NET_CT_TCP_ESTABLISHED]=in[0];
            md_network_forward_tracking_changed(n);
        }
        break;
    case MD_NET_PING_GROUPS:
        if (in[0]==UINT32_MAX || in[1]==UINT32_MAX) error=-EINVAL;
        else if (in[0]>in[1]) { n->ping_groups[0]=1; n->ping_groups[1]=0; }
        else memcpy(n->ping_groups,in,sizeof(n->ping_groups));
        break;
    case MD_NET_LOCAL_PORTS:
        if (!in[0] || in[0]>in[1] || in[1]>65535 || in[0]<n->unprivileged_port) error=-EINVAL;
        else memcpy(n->local_ports,in,sizeof(n->local_ports));
        break;
    case MD_NET_IPV4_FORWARD:
        if (in[0]>1) error=-EINVAL;
        else n->ipv4_forward=in[0];
        break;
    case MD_NET_BRIDGE_FILTER: case MD_NET_BRIDGE_FILTER6:
        /* The logical bridge always traverses IP hooks. Disabling them is
         * not implemented; do not acknowledge an ineffective policy change. */
        if (in[0]>1) error=-EINVAL;
        else if (!in[0]) error=-EOPNOTSUPP;
        break;
    case MD_NET_IPV6_BINDONLY:
        if (in[0]>1) error=-EINVAL;
        else n->bindv6only=in[0];
        break;
    case MD_NET_IPV6_MTU: case MD_NET_IPV6_HOPS: case MD_NET_IPV6_ADDRGEN: case MD_NET_IPV6_PRIVACY: {
        uint32_t *value=scoped_value(n,kind,scope);
        struct md_network_interface *link=NULL;
        for (unsigned i=0;i<n->count;++i) if (n->links[i].policy_id==scope) link=&n->links[i];
        if (!value) error=-ENODEV;
        else if (kind==MD_NET_IPV6_MTU && (in[0]<1280 || in[0]>(link ? link->info.mtu : 65536U))) error=-EINVAL;
        else if (kind==MD_NET_IPV6_HOPS && (in[0]<1 || in[0]>255)) error=-EINVAL;
        else if (kind==MD_NET_IPV6_ADDRGEN && in[0]>3) error=-EINVAL;
        else if (kind==MD_NET_IPV6_ADDRGEN && in[0]>1) error=-EOPNOTSUPP;
        else if (kind==MD_NET_IPV6_PRIVACY && in[0]>INT32_MAX) error=-EINVAL;
        else if (kind==MD_NET_IPV6_PRIVACY && scope!=MD_NET_SCOPE_DEFAULT)
            error=md_network_route_privacy(n,scope,in[0]);
        else {
            uint32_t previous=*value;
            *value=in[0];
            if (kind==MD_NET_IPV6_MTU || kind==MD_NET_IPV6_HOPS)
                error=md_network_endpoint_transport_update(n);
            if (error) *value=previous;
        }
        break;
    }
    case MD_NET_IPV6_FORWARD: case MD_NET_IPV6_DISABLE: case MD_NET_IPV6_DAD: case MD_NET_IPV6_RA:
    case MD_NET_IPV6_AUTOCONF: {
        uint32_t *value=scoped_value(n,kind,scope);
        if (!value) error=-ENODEV;
        else if (in[0]>(kind==MD_NET_IPV6_DAD || kind==MD_NET_IPV6_RA ? 2U : 1U)) error=-EINVAL;
        /* The socket fabric has configured routes, not an ICMPv6 router-
         * advertisement engine. Expose its disabled state without pretending
         * that accepting advertisements or SLAAC has been enabled. */
        else if ((kind==MD_NET_IPV6_RA || kind==MD_NET_IPV6_AUTOCONF) && in[0]) error=-EOPNOTSUPP;
        else if (kind==MD_NET_IPV6_DISABLE && scope!=MD_NET_SCOPE_DEFAULT)
            error=md_network_route_disable_ipv6(n,scope,in[0]);
        else {
            *value=in[0];
            if (scope==MD_NET_SCOPE_ALL && kind==MD_NET_IPV6_FORWARD) {
                n->defaults6.forwarding=in[0];
                for (unsigned i=0;i<n->count;++i) n->links[i].ipv6.forwarding=in[0];
            }
        }
        break;
    }
    case MD_NET_TCP_KEEPIDLE: case MD_NET_TCP_KEEPINTVL: case MD_NET_TCP_KEEPCNT: {
        uint32_t *value=&n->tcp_keepalive[kind-MD_NET_TCP_KEEPIDLE];
        /* Kernel socket overrides have a narrower domain than these sysctls.
         * Reject unsupported defaults before publication, not at socket(). */
        if (in[0]>(kind==MD_NET_TCP_KEEPCNT ? UINT8_MAX : INT32_MAX)) error=-EINVAL;
        else if (!in[0] || in[0]>(kind==MD_NET_TCP_KEEPCNT ? 127U : 32767U)) error=-EOPNOTSUPP;
        /* Updating active sockets needs native OFD custody. Retaining their
         * data FDs would postpone close/EOF; never do that for metadata. */
        else if (*value!=in[0] && !md_network_endpoint_tcp_idle(n)) error=-EBUSY;
        else *value=in[0];
        break;
    }
    case MD_NET_ROUTE_LOCALNET: case MD_NET_RP_FILTER: case MD_NET_SRC_VALID_MARK: case MD_NET_ARP_NOTIFY: {
        uint32_t *value=scoped_value(n,kind,scope);
        if (!value) error=-ENODEV;
        else if (in[0]>(kind==MD_NET_RP_FILTER ? 2U : 1U)) error=-EINVAL;
        else *value=in[0];
        break;
    }
    default: error=-EINVAL;
    }
    if (!error && ((kind>=MD_NET_IPV4_FORWARD && kind<=MD_NET_BRIDGE_FILTER)
            || kind==MD_NET_IPV6_FORWARD || kind==MD_NET_IPV6_DISABLE))
        md_network_forward_changed(n->fabric);
    pthread_mutex_unlock(&n->fabric->lock); return error;
}
struct namespace_socket {
    struct md_fd_object object;
    struct md_network_namespace *space;
};
struct network_socket {
    struct namespace_socket owner;
    int family, type, protocol, timestamp;
    struct md_packet_carrier carrier;
    union {
        struct md_network_ethernet ethernet;
        struct md_network_raw6 raw6;
        struct md_network_raw4 raw4;
        struct {
            int capped_ack,extended_ack,strict_check;
            uint32_t peer_group;
            struct md_network_listener listener;
            struct md_network_control_queue replies;
        };
    };
};
/* Private datagram carriers have no raw IP protocol state. */
static int socket_backend(const struct network_socket *s) {
    if (s->family==AF_NETLINK || s->family==AF_PACKET || s->type==SOCK_RAW) return s->family;
    return AF_UNSPEC;
}
static void namespace_socket_destroy(struct md_fd_object *object) {
    struct namespace_socket *s=(void *)object;
    md_network_namespace_release(s->space); free(s);
}
static void socket_destroy(struct md_fd_object *object) {
    struct network_socket *socket=(void *)object;
    struct md_network_namespace *n=socket->owner.space;
    int backend=socket_backend(socket);
    if (backend!=AF_UNSPEC) {
        pthread_mutex_lock(&n->fabric->lock);
        if (backend==AF_NETLINK) {
            struct md_network_listener **at=&n->listeners;
            while (*at && *at!=&socket->listener) at=&(*at)->next;
            if (*at) *at=(*at)->next;
            md_network_control_clear(&socket->replies);
        } else if (backend==AF_PACKET) md_network_ethernet_detach(&socket->ethernet);
        else if (backend==AF_INET6) md_network_raw6_detach(&socket->raw6);
        else md_network_raw4_detach(&socket->raw4);
        pthread_mutex_unlock(&n->fabric->lock);
    }
    md_packet_carrier_close(&socket->carrier);
    namespace_socket_destroy(object);
}
static unsigned socket_selectors(const struct md_fd_object *o) {
    const struct namespace_socket *s=(const void *)o;
    /* Routed fabrics have native ordinary sockets. A private fabric may
     * change its packet topology; retain the namespace owner's ioctl check. */
    return s->space->fabric->endpoints_enabled ? 0 : 1U<<MD_FD_SELECTOR_IOCTL;
}
static const struct md_fd_object_type socket_type={.destroy=namespace_socket_destroy,.native_link=1,.selector_mask=socket_selectors};
static const struct md_fd_object_type control_type={.destroy=socket_destroy,.native_link=1,
    .selectors=1U<<MD_FD_SELECTOR_PROC};
static int packet_map(struct md_fd_object *object,size_t size,uint64_t offset,struct md_mapping_lease **lease) {
    struct network_socket *s=(void *)object;
    return md_network_ring_map(&s->ethernet,object,size,offset,lease);
}
static struct md_control_file packet_readiness(struct md_fd_object *object) {
    struct network_socket *s=(void *)object;
    return md_network_ring_readiness(&s->ethernet);
}
/* A poll/epoll interest can predate the ring and survive its retirement. */
static const struct md_fd_object_type packet_type={.destroy=socket_destroy,.native_link=1,
    .map_shared=packet_map,.readiness=packet_readiness,
    .selectors=(1U<<MD_FD_SELECTOR_PROC)|(1U<<MD_FD_SELECTOR_POLL)|(1U<<MD_FD_SELECTOR_EPOLL_TARGET)};
struct md_fd_object *md_network_socket_new(struct md_network_namespace *n) {
    if (!md_network_namespace_managed(n)) { errno=EINVAL; return NULL; }
    struct namespace_socket *s=malloc(sizeof(*s)); if (!s) return NULL;
    md_fd_object_init(&s->object,&socket_type); s->space=md_network_namespace_retain(n);
    return &s->object;
}
int md_network_socket_offline(const struct md_fd_object *object) {
    if (!object) return 0;
    if (md_network_socket_control(object)) return 1;
    if (object->type!=&socket_type) return 0;
    const struct namespace_socket *socket=(const void *)object;
    return !md_network_endpoint_enabled(socket->space);
}
int md_network_socket_control(const struct md_fd_object *object) {
    return object && (object->type==&control_type || object->type==&packet_type);
}
struct md_network_namespace *md_network_socket_namespace(const struct md_fd_object *object) {
    if (object && (md_network_socket_control(object) || object->type==&socket_type))
        return ((const struct namespace_socket *)object)->space;
    return md_network_endpoint_namespace(object);
}
int md_network_interface_ioctl(unsigned command) {
    return md_network_arp_ioctl(command) || command==SIOCDEVPRIVATE || command==SIOCGIFCONF || command==SIOCGIFNAME || command==SIOCGIFINDEX || command==SIOCGIFFLAGS || command==SIOCGIFMTU
        || command==SIOCGIFHWADDR || command==SIOCSIFHWADDR || command==SIOCBRADDIF || command==SIOCGIFTXQLEN
        || command==SIOCSIFFLAGS || command==SIOCSIFMTU || md_network_address_ioctl(command) || md_network_family_ioctl(command);
}
int md_network_netlink_destination(const struct md_network_send *destination,uint32_t *groups) {
    *groups=0;
    if (destination && destination->control_size) return -EOPNOTSUPP;
    if (!destination || !destination->size) return 0;
    if (destination->size<sizeof(struct sockaddr_nl) || destination->size>sizeof(destination->value)) return -EINVAL;
    const struct sockaddr_nl *address=(const void *)&destination->value;
    if (address->nl_family!=AF_NETLINK || address->nl_pid) return -EOPNOTSUPP;
    *groups=address->nl_groups; return 0;
}
int md_network_socket_open(struct md_network_namespace *n, const struct md_identity *identity, int family, int type, int protocol,
        struct md_fd_object **out, int *fd) {
    if (!md_network_namespace_managed(n)) return -EINVAL;
    if (type&~(SOCK_CLOEXEC|SOCK_NONBLOCK|15)) return -EINVAL;
    if (family==AF_UNIX && md_network_endpoint_enabled(n)) {
        int native=socket(family,type|SOCK_CLOEXEC,protocol);
        if (native<0) return -errno;
        struct md_fd_object *object=md_network_socket_new(n);
        if (!object) { int error=-errno; close(native); return error; }
        *out=object; *fd=native; return 0;
    }
    int raw6=family==AF_INET6 && (type&15)==SOCK_RAW;
    int raw4=family==AF_INET && (type&15)==SOCK_RAW;
    if ((family==AF_INET || family==AF_INET6) && !raw6 && !raw4 && md_network_endpoint_enabled(n))
        return md_network_endpoint_open(n,identity->uid.fs,family,type,protocol,out,fd);
    int base=type&15;
    if (raw6 || raw4) {
        if (!md_identity_capable_in(identity,n->owner,CAP_NET_RAW)) return -EPERM;
        if (raw4 && (protocol<=0 || protocol>255)) return -EPROTONOSUPPORT;
        if (raw6 && protocol!=IPPROTO_ICMPV6 && protocol!=IPPROTO_UDP) return -EPROTONOSUPPORT;
    } else if (family==AF_NETLINK) {
        if (protocol!=NETLINK_ROUTE && protocol!=NETLINK_GENERIC && protocol!=NETLINK_NETFILTER) return -EPROTONOSUPPORT;
        if (base!=SOCK_RAW && base!=SOCK_DGRAM) return -ESOCKTNOSUPPORT;
    } else if (family==AF_PACKET) {
        if (!md_identity_capable_in(identity,n->owner,CAP_NET_RAW)) return -EPERM;
        if (base!=SOCK_RAW && base!=SOCK_DGRAM) return -ESOCKTNOSUPPORT;
        if (protocol<0 || protocol>UINT16_MAX) return -EINVAL;
    } else if (family==AF_UNIX || family==AF_INET || family==AF_INET6) {
        if (base!=SOCK_DGRAM || protocol) return -EPROTONOSUPPORT;
    } else return -EAFNOSUPPORT;
    struct network_socket *s=calloc(1,sizeof(*s)); if (!s) return -ENOMEM;
    int guest=md_packet_carrier_open(&s->carrier,type,MD_PACKET_FULL);
    if (guest<0) { free(s); return guest; }
    md_fd_object_init(&s->owner.object,family==AF_PACKET ? &packet_type : &control_type);
    s->owner.space=md_network_namespace_retain(n);
    s->family=family; s->type=base; s->protocol=protocol;
    if (family==AF_NETLINK) {
        s->listener.peer=s->carrier.peer; s->listener.protocol=protocol;
        pthread_mutex_lock(&n->fabric->lock);
        s->listener.next=n->listeners; n->listeners=&s->listener;
        pthread_mutex_unlock(&n->fabric->lock);
    }
    if (family==AF_PACKET) {
        pthread_mutex_lock(&n->fabric->lock);
        md_network_ethernet_attach(&s->ethernet,n,&s->carrier,base,protocol);
        pthread_mutex_unlock(&n->fabric->lock);
    }
    if (raw6) {
        pthread_mutex_lock(&n->fabric->lock);
        md_network_raw6_attach(&s->raw6,n,s->carrier.peer,protocol);
        pthread_mutex_unlock(&n->fabric->lock);
    }
    if (raw4) {
        pthread_mutex_lock(&n->fabric->lock);
        md_network_raw4_attach(&s->raw4,n,s->carrier.peer,protocol);
        pthread_mutex_unlock(&n->fabric->lock);
    }
    *out=&s->owner.object; *fd=guest; return 0;
}
static int publish_response(void *context,const void *data,size_t size) {
    struct network_socket *s=context;
    return md_network_control_publish(&s->replies,s->owner.space->fabric,s->carrier.peer,data,size);
}
int md_network_listener_deliver(struct md_network_listener *s,const struct md_network_packet *header,const void *data,size_t size) {
    const struct md_packet_body body={.data=data,.size=size};
    return md_packet_notify(s->peer,header,&body,s->no_enobufs ? NULL : &s->overflow);
}
uint32_t md_network_route_groups(const struct md_network_namespace *n) {
    uint32_t groups=0;
    for (const struct md_network_listener *s=n->listeners;s;s=s->next)
        if (s->protocol==NETLINK_ROUTE) groups|=s->groups.mask;
    return groups;
}
unsigned md_network_broadcast(struct md_network_namespace *n,unsigned group,const void *data,size_t size) {
    struct md_network_packet header;
    unsigned published=0;
    for (struct md_network_listener *s=n->listeners;s;s=s->next) {
        if (s->protocol!=NETLINK_ROUTE || !(s->groups.mask&(1U<<(group-1)))) continue;
        if (!published) header=(struct md_network_packet){.group=group};
        if (md_network_listener_deliver(s,&header,data,size)!=-ECONNREFUSED) ++published;
    }
    return published;
}
static uint32_t supported_groups(const struct network_socket *s) {
    if (s->protocol==NETLINK_NETFILTER) return 0;
    if (s->protocol==NETLINK_GENERIC) return 1U<<(MD_NETWORK_GENERIC_NOTIFY-1);
    /* IPv6 observation groups remain valid when the fabric has no IPv6
     * devices, prefixes or neighbor-discovery state. No mutation is implied. */
    return RTMGRP_LINK|RTMGRP_NOTIFY|RTMGRP_IPV4_IFADDR|RTMGRP_IPV6_IFADDR|RTMGRP_IPV4_ROUTE|RTMGRP_IPV6_ROUTE
        | RTMGRP_NEIGH|RTMGRP_TC|RTMGRP_IPV4_RULE|RTMGRP_IPV6_IFINFO|(1U<<(RTNLGRP_IPV6_RULE-1))
        | (1U<<(RTNLGRP_IPV6_PREFIX-1)) | (1U<<(RTNLGRP_ND_USEROPT-1))
        | (1U<<(RTNLGRP_IPV6_NETCONF-1)) | (1U<<(RTNLGRP_NEXTHOP-1));
}
/* Port identity is protocol/namespace scoped and lives with the socket OFD.
 * Dup, fork and SCM_RIGHTS retain it; final release removes its listener. */
static int port_used(void *context,uint32_t port) {
    struct network_socket *s=context;
    for (struct md_network_listener *p=s->owner.space->listeners;p;p=p->next)
        if (p->protocol==s->protocol && p->port==port) return 1;
    return 0;
}
static int bind_port(struct network_socket *s,uint32_t requested,pid_t pid) {
    return md_netlink_bind_port(&s->listener.port,requested,pid,&s->owner.space->netlink_port_cursor,port_used,s);
}
static int ensure_port(struct network_socket *s,pid_t pid) {
    return s->listener.port ? 0 : bind_port(s,0,pid);
}
static struct md_error_queue *raw_errors(struct network_socket *s,int backend) {
    return backend==AF_INET6 ? &s->raw6.errors : backend==AF_INET ? &s->raw4.errors : NULL;
}
/* The fabric lock guards both SO_ERROR and the equivalent receive-side take. */
static int take_error(struct network_socket *s,int backend) {
    struct md_error_queue *q=raw_errors(s,backend);
    if (q && q->pending) {
        int error=q->pending;
        q->pending=0;
        return error;
    }
    int *pending;
    switch (backend) {
    case AF_NETLINK: pending=&s->listener.overflow; break;
    case AF_PACKET: pending=&s->ethernet.overflow; break;
    case AF_INET6: pending=&s->raw6.overflow; break;
    case AF_INET: pending=&s->raw4.overflow; break;
    default: return 0;
    }
    int error=*pending ? ENOBUFS : 0;
    *pending=0;
    return error;
}
/* Under the fabric lock. A numeric selection can precede the interface;
 * it has no live target until explicitly rebound. */
int md_network_device_set(struct md_network_namespace *n,const struct md_identity *identity,
        struct md_network_device *device,const char *name,int index) {
    if (device->index && (!identity || !md_identity_capable_in(identity,n->owner,CAP_NET_RAW))) return -EPERM;
    if (!name) {
        if (index<0) return -EINVAL;
        *device=md_network_device_by_index(n,(unsigned)index);
        return 0;
    }
    if (strnlen(name,IFNAMSIZ)==IFNAMSIZ) return -EINVAL;
    struct md_network_interface *link=*name ? md_network_interface_find(n,0,name) : NULL;
    if (*name && !link) return -ENODEV;
    *device=md_network_device_of(link);
    return 0;
}
int md_network_device_name(struct md_network_namespace *n,struct md_network_device device,void *data,size_t capacity) {
    if (!device.index) return 0;
    if (capacity<IFNAMSIZ) return -EINVAL;
    struct md_network_interface *link=md_network_interface_find(n,device.index,NULL);
    if (!md_network_device_matches(device,link)) return -ENODEV;
    size_t length=strlen(link->info.name)+1;
    memcpy(data,link->info.name,length);
    return (int)length;
}
static long raw_device_option(struct md_network_namespace *n,const struct md_identity *identity,
        struct md_network_device *device,int set,unsigned option,void *data,size_t capacity,size_t size) {
    if (option==SO_BINDTODEVICE) {
        if (!set) return md_network_device_name(n,*device,data,capacity);
        char name[IFNAMSIZ];
        if (size>=sizeof(name)) size=sizeof(name)-1;
        if (size) memcpy(name,data,size);
        name[size]=0;
        return md_network_device_set(n,identity,device,name,0);
    }
    int index;
    if (set) {
        if (size<sizeof(index)) return -EINVAL;
        memcpy(&index,data,sizeof(index));
        return md_network_device_set(n,identity,device,NULL,index);
    }
    if (capacity<sizeof(index)) return -EINVAL;
    index=(int)device->index;
    memcpy(data,&index,sizeof(index));
    return sizeof(index);
}
long md_network_socket_call(struct md_fd_object *object, const struct md_identity *identity,
        long nr, const unsigned long *a, void *data, size_t capacity, size_t size, pid_t pid,const struct md_network_send *destination,
        const struct md_pid_identity *process,
        const struct md_network_target *resolver) {
    struct md_network_namespace *space=md_network_socket_namespace(object);
    if (!space || (!md_network_socket_control(object) && nr!=SYS_ioctl)) return -EBADF;
    if (nr==SYS_writev) nr=SYS_write;
    struct network_socket *s=md_network_socket_control(object) ? (void *)object : NULL;
    int backend=s ? socket_backend(s) : AF_UNSPEC;
    if (s && md_packet_carrier_option(nr,a,backend==AF_NETLINK)) {
        pthread_mutex_lock(&space->fabric->lock);
        long result=md_packet_carrier_sockopt(&s->carrier,nr,a,data,capacity,size);
        pthread_mutex_unlock(&space->fabric->lock); return result;
    }
    if ((backend==AF_INET || backend==AF_INET6 || backend==AF_PACKET)
            && (nr==SYS_getsockopt || nr==SYS_setsockopt) && a[1]==SOL_SOCKET
            && (a[2]==SO_TIMESTAMP || a[2]==SO_TIMESTAMPNS)) {
        int value,flag=a[2]==SO_TIMESTAMPNS ? MD_NETWORK_PACKET_TIMESTAMPNS : MD_NETWORK_PACKET_TIMESTAMP;
        if ((nr==SYS_setsockopt ? size : capacity)<sizeof(value)) return -EINVAL;
        pthread_mutex_lock(&space->fabric->lock);
        if (nr==SYS_setsockopt) {
            memcpy(&value,data,sizeof(value));
            s->timestamp=value ? flag : 0;
        } else {
            value=s->timestamp==flag;
            memcpy(data,&value,sizeof(value));
        }
        pthread_mutex_unlock(&space->fabric->lock);
        return nr==SYS_setsockopt ? 0 : (long)sizeof(value);
    }
    if (nr==SYS_read || nr==SYS_readv || nr==SYS_recvfrom || nr==SYS_recvmsg) {
        pthread_mutex_lock(&space->fabric->lock);
        if ((nr==SYS_recvmsg && (a[2]&MSG_ERRQUEUE)) || (nr==SYS_recvfrom && (a[3]&MSG_ERRQUEUE))) {
            struct md_error_queue *q=raw_errors(s,backend);
            long result=q ? md_error_receive(q,data,capacity) : -EAGAIN;
            pthread_mutex_unlock(&space->fabric->lock);
            return result;
        }
        int result=-take_error(s,backend);
        if (!result) switch (backend) {
        case AF_INET: result=md_network_raw4_options(&s->raw4); break;
        case AF_INET6: result=md_network_raw6_options(&s->raw6); break;
        case AF_PACKET: result=MD_NETWORK_PACKET_ETHERNET | (s->ethernet.auxiliary ? MD_NETWORK_PACKET_AUXDATA : 0); break;
        case AF_NETLINK:
            /* Refill space freed by preceding reads without waiting for
             * the peer's EPOLLOUT threshold or a reactor scheduling turn. */
            if (s->replies.head) md_network_control_refill(&s->replies);
            result=(int)s->carrier.options;
            break;
        }
        if (result>=0) result|=s->timestamp;
        pthread_mutex_unlock(&space->fabric->lock);
        return result;
    }
    if (nr==SYS_ioctl) {
        if (md_network_family_ioctl(a[1])) {
            unsigned family=s ? (unsigned)s->family : md_network_endpoint_is(object)
                ? md_network_endpoint_family(object) : AF_UNSPEC;
            size_t bytes=family==AF_INET6 ? (md_network_route_ioctl(a[1]) ? sizeof(struct in6_rtmsg) : sizeof(struct in6_ifreq))
                : md_network_route_ioctl(a[1]) ? sizeof(struct md_network_route_ioctl) : sizeof(struct ifreq);
            /* A zero-sized request queries the exact socket ABI before guest
             * copying. Revalidate it after descriptor capture on the real call. */
            if (!size) return (long)bytes;
            if (size!=bytes) return -EINVAL;
            if (family==AF_INET6) return md_network_route_legacy6(space,identity,a[1],data);
            if (a[1]==SIOCDIFADDR) return -ENOTTY;
        }
        if(md_network_arp_ioctl(a[1])) {
            if(size!=sizeof(struct arpreq)) return -EINVAL;
            if(a[1]!=SIOCGARP && !md_identity_capable_in(identity,space->owner,CAP_NET_ADMIN)) return -EPERM;
            pthread_mutex_lock(&space->fabric->lock);
            int result=md_network_stack_arp(space,a[1],data);
            pthread_mutex_unlock(&space->fabric->lock); return result;
        }
        if (a[1]==SIOCDEVPRIVATE) return size==sizeof(struct md_network_bridge_ioctl)
            ? md_network_route_bridge(space,identity,data) : -EINVAL;
        if (a[1]==SIOCGIFCONF) {
            if (size!=sizeof(struct md_network_ifconf) || capacity<size) return -EINVAL;
            struct md_network_ifconf *list=data;
            if (list->capacity < -1 || (list->capacity>=0 && (size_t)list->capacity>capacity-size)) return -EINVAL;
            int length=0;
            pthread_mutex_lock(&space->fabric->lock);
            for (unsigned i=0;i<space->count;++i) {
                const struct md_network_interface *link=&space->links[i];
                for (unsigned j=0;j<link->address_count;++j) {
                    const struct md_ip_address *address=&link->addresses[j].address;
                    if (address->family!=AF_INET) continue;
                    if (list->capacity>=0) {
                        if (list->capacity-length<(int)sizeof(struct ifreq)) continue;
                        struct ifreq *entry=(void *)((char *)list->entries+length);
                        memset(entry,0,sizeof(*entry));
                        memcpy(entry->ifr_name,link->info.name,IFNAMSIZ);
                        struct sockaddr_in *value=(void *)&entry->ifr_addr;
                        value->sin_family=AF_INET; value->sin_addr.s_addr=address->v4;
                    }
                    length+=sizeof(struct ifreq);
                }
            }
            pthread_mutex_unlock(&space->fabric->lock);
            list->length=length; return 0;
        }
        if(md_network_route_ioctl(a[1])) return size==sizeof(struct md_network_route_ioctl)
            ? md_network_route_legacy(space,identity,a[1],data) : -EINVAL;
        if (size!=sizeof(struct ifreq)) return -EINVAL;
        struct ifreq *r=data;
        if (a[1]!=SIOCGIFNAME && !memchr(r->ifr_name,0,IFNAMSIZ)) return -ENODEV;
        if (a[1]==SIOCBRADDIF) return md_network_route_attach_bridge(space,identity,r->ifr_name,(unsigned)r->ifr_ifindex);
        if (a[1]==SIOCSIFFLAGS) return md_network_route_set_flags(space,identity,r->ifr_name,(unsigned short)r->ifr_flags);
        if (a[1]==SIOCSIFMTU) return md_network_route_set_mtu(space,identity,r->ifr_name,(unsigned)r->ifr_mtu);
        if(md_network_address_ioctl(a[1]))
            return md_network_route_address_ioctl(space,identity,a[1],r);
        if (a[1]==SIOCSIFHWADDR) {
            if (r->ifr_hwaddr.sa_family!=ARPHRD_ETHER) return -EINVAL;
            return md_network_route_set_address(space,identity,r->ifr_name,(const unsigned char *)r->ifr_hwaddr.sa_data);
        }
        struct md_network_link info;
        pthread_mutex_lock(&space->fabric->lock);
        struct md_network_interface *link=md_network_interface_find(space,
            a[1]==SIOCGIFNAME ? (unsigned)r->ifr_ifindex : 0,
            a[1]==SIOCGIFNAME ? NULL : r->ifr_name);
        if (link) info=md_network_interface_snapshot(space,link);
        pthread_mutex_unlock(&space->fabric->lock);
        if (!link) return -ENODEV;
        if (a[1]==SIOCGIFNAME) {
            memcpy(r->ifr_name,info.name,IFNAMSIZ); return 0;
        }
        if (a[1]==SIOCGIFINDEX) r->ifr_ifindex=info.index;
        else if (a[1]==SIOCGIFFLAGS) r->ifr_flags=(short)info.flags;
        else if (a[1]==SIOCGIFMTU) r->ifr_mtu=info.mtu;
        else if (a[1]==SIOCGIFTXQLEN) r->ifr_qlen=info.tx_queue_length;
        else if (a[1]==SIOCGIFHWADDR) {
            memset(&r->ifr_hwaddr,0,sizeof(r->ifr_hwaddr));
            r->ifr_hwaddr.sa_family=info.type;
            memcpy(r->ifr_hwaddr.sa_data,info.address,6);
        }
        else return -EOPNOTSUPP;
        return 0;
    }
    if (nr==SYS_getsockopt && a[1]==IPPROTO_IP && a[2]==SO_IP_SET && (s->family==AF_INET || s->family==AF_INET6)) {
        if (!md_identity_capable_in(identity,space->owner,CAP_NET_ADMIN)) return -EPERM;
        pthread_mutex_lock(&space->fabric->lock);
        long result=md_ipset_sockopt(space->filter,data,size);
        pthread_mutex_unlock(&space->fabric->lock); return result;
    }
    int socket_query=nr==SYS_getsockopt && a[1]==SOL_SOCKET && (a[2]==SO_DOMAIN || a[2]==SO_TYPE
        || a[2]==SO_PROTOCOL || a[2]==SO_ERROR || a[2]==SO_PASSCRED);
    if ((backend==AF_INET || backend==AF_INET6) && !socket_query) {
        pthread_mutex_lock(&space->fabric->lock);
        long result;
        if ((nr==SYS_setsockopt || nr==SYS_getsockopt) && a[1]==SOL_SOCKET
                && (a[2]==SO_BINDTODEVICE || a[2]==SO_BINDTOIFINDEX)) {
            struct md_network_device *device=backend==AF_INET ? &s->raw4.device : &s->raw6.device;
            result=raw_device_option(space,identity,device,nr==SYS_setsockopt,a[2],data,capacity,size);
        } else if (backend==AF_INET6) result=md_network_raw6_call(&s->raw6,nr,a,data,capacity,size,destination);
        else result=md_network_raw4_call(&s->raw4,nr,a,data,capacity,size,destination);
        pthread_mutex_unlock(&space->fabric->lock); return result;
    }
    if (s->family==AF_PACKET && !(nr==SYS_getsockopt && a[1]==SOL_SOCKET)) {
        pthread_mutex_lock(&space->fabric->lock);
        long result=md_network_ethernet_call(&s->ethernet,nr,a,data,capacity,size,destination);
        pthread_mutex_unlock(&space->fabric->lock); return result;
    }
    if (nr==SYS_getsockopt) {
        if (capacity<sizeof(int)) return -EINVAL;
        int value;
        if (a[1]==SOL_NETLINK && s->family==AF_NETLINK) {
            pthread_mutex_lock(&space->fabric->lock);
            switch (a[2]) {
            case NETLINK_CAP_ACK: value=s->capped_ack; break;
            case NETLINK_EXT_ACK: value=s->extended_ack; break;
            case NETLINK_GET_STRICT_CHK: value=s->strict_check; break;
            case NETLINK_BROADCAST_ERROR: value=s->listener.broadcast_error; break;
            case NETLINK_NO_ENOBUFS: value=s->listener.no_enobufs; break;
            case NETLINK_LIST_MEMBERSHIPS: {
                unsigned length=s->listener.groups.bytes;
                if (length) memcpy(data,&s->listener.groups.mask,length);
                pthread_mutex_unlock(&space->fabric->lock); return length;
            }
            default: pthread_mutex_unlock(&space->fabric->lock); return -ENOPROTOOPT;
            }
            pthread_mutex_unlock(&space->fabric->lock);
            memcpy(data,&value,sizeof(value)); return sizeof(value);
        }
        if (a[1]!=SOL_SOCKET) return -EOPNOTSUPP;
        switch (a[2]) {
        case SO_DOMAIN: value=s->family; break;
        case SO_TYPE: value=s->type; break;
        case SO_PROTOCOL: value=s->protocol; break;
        case SO_PASSCRED: value=0; break;
        case SO_ERROR:
            pthread_mutex_lock(&space->fabric->lock);
            value=take_error(s,backend);
            pthread_mutex_unlock(&space->fabric->lock); break;
        default: return -EOPNOTSUPP;
        }
        memcpy(data,&value,sizeof(value)); return sizeof(value);
    }
    if (s->family!=AF_NETLINK) return -EOPNOTSUPP;
    if (nr==SYS_setsockopt && a[1]==SOL_NETLINK) {
        if (size<sizeof(int)) return -EINVAL;
        int value; memcpy(&value,data,sizeof(value));
        int result=0;
        pthread_mutex_lock(&space->fabric->lock);
        if (a[2]==NETLINK_ADD_MEMBERSHIP || a[2]==NETLINK_DROP_MEMBERSHIP) {
            if (value<=0 || value>32) result=-EINVAL;
            else if (!(supported_groups(s)&(1U<<(value-1)))) result=-EOPNOTSUPP;
            else md_netlink_groups_update(&s->listener.groups,value,a[2]==NETLINK_ADD_MEMBERSHIP);
        } else if (a[2]==NETLINK_EXT_ACK) s->extended_ack=!!value;
        else if (a[2]==NETLINK_CAP_ACK) s->capped_ack=!!value;
        else if (a[2]==NETLINK_GET_STRICT_CHK) s->strict_check=!!value;
        /* Kernel topology producers and netlink_sendmsg both ignore the
         * multicast return code. This subscriber option cannot roll back a
         * committed link change; receiver overrun is controlled separately. */
        else if (a[2]==NETLINK_BROADCAST_ERROR) s->listener.broadcast_error=!!value;
        else if (a[2]==NETLINK_NO_ENOBUFS) {
            s->listener.no_enobufs=!!value;
        }
        else result=-ENOPROTOOPT;
        pthread_mutex_unlock(&space->fabric->lock);
        return result;
    }
    if (nr==SYS_connect) {
        if (size<sizeof(sa_family_t) || size>sizeof(struct sockaddr_storage)) return -EINVAL;
        const struct sockaddr_nl *address=data;
        if (address->nl_family==AF_UNSPEC) {
            pthread_mutex_lock(&space->fabric->lock);
            s->peer_group=0;
            pthread_mutex_unlock(&space->fabric->lock);
            return 0;
        }
        if (address->nl_family!=AF_NETLINK) return -EAFNOSUPPORT;
        if (size<sizeof(*address)) return -EINVAL;
        /* Only the namespace's kernel catalogue is an addressable peer.
         * Connected multicast retains the kernel's first-group destination. */
        if ((address->nl_pid || address->nl_groups)
                && !md_identity_capable_in(identity,space->owner,CAP_NET_ADMIN)) return -EPERM;
        if (address->nl_pid) return -EOPNOTSUPP;
        unsigned group=address->nl_groups ? (unsigned)__builtin_ctz(address->nl_groups)+1 : 0;
        if (group && !(supported_groups(s)&(1U<<(group-1)))) return -EOPNOTSUPP;
        pthread_mutex_lock(&space->fabric->lock);
        int error=ensure_port(s,pid);
        if (!error) s->peer_group=group;
        pthread_mutex_unlock(&space->fabric->lock); return error;
    }
    if (nr==SYS_bind) {
        if (size<sizeof(struct sockaddr_nl) || size>sizeof(struct sockaddr_storage)) return -EINVAL;
        const struct sockaddr_nl *address=data;
        if (address->nl_family!=AF_NETLINK) return -EAFNOSUPPORT;
        if (address->nl_groups&~supported_groups(s)) return -EOPNOTSUPP;
        pthread_mutex_lock(&space->fabric->lock);
        int error=bind_port(s,address->nl_pid,pid);
        if (!error) md_netlink_groups_bind(&s->listener.groups,address->nl_groups);
        pthread_mutex_unlock(&space->fabric->lock); return error;
    }
    if (nr==SYS_getsockname || nr==SYS_getpeername) {
        if (capacity<sizeof(struct sockaddr_nl)) return -EINVAL;
        pthread_mutex_lock(&space->fabric->lock);
        struct sockaddr_nl address={.nl_family=AF_NETLINK,
            .nl_pid=nr==SYS_getsockname ? s->listener.port : 0,
            .nl_groups=nr==SYS_getsockname ? s->listener.groups.mask
                : s->peer_group ? 1U<<(s->peer_group-1) : 0};
        pthread_mutex_unlock(&space->fabric->lock);
        memcpy(data,&address,sizeof(address)); return sizeof(address);
    }
    if (nr==SYS_sendto || nr==SYS_sendmsg || nr==SYS_write) {
        uint32_t groups=0;
        int address_error=md_network_netlink_destination(destination,&groups);
        if (address_error) return address_error;
        if (size<sizeof(struct nlmsghdr)) return -EINVAL;
        int explicit_destination=destination && destination->size;
        pthread_mutex_lock(&space->fabric->lock);
        int error=ensure_port(s,pid);
        uint32_t port=s->listener.port;
        unsigned peer_group=s->peer_group;
        int capped_ack=s->capped_ack,strict=s->strict_check;
        pthread_mutex_unlock(&space->fabric->lock);
        if (error) return error;
        if (!explicit_destination && peer_group) groups=1U<<(peer_group-1);
        if (groups) {
            if (explicit_destination && !md_identity_capable_in(identity,space->owner,CAP_NET_ADMIN)) return -EPERM;
            unsigned group=(unsigned)__builtin_ctz(groups)+1;
            if (!(supported_groups(s)&(1U<<(group-1)))) return -EOPNOTSUPP;
            struct md_network_packet header={.group=group,.port=port,
                .pid=process ? md_pid_identity_native(process) : pid,
                .uid=identity->uid.real,.gid=identity->gid.real};
            header.pid_count=md_pid_identity_export(process,header.pids);
            /* A multicast destination also addresses the namespace's kernel.
             * User messages keep their source identity and exclude the sender;
             * they must never masquerade as committed topology notifications. */
            pthread_mutex_lock(&space->fabric->lock);
            for (struct md_network_listener *p=space->listeners;p;p=p->next)
                if (p!=&s->listener && p->protocol==s->protocol && (p->groups.mask&(1U<<(group-1))))
                    md_network_listener_deliver(p,&header,data,size);
            pthread_mutex_unlock(&space->fabric->lock);
        }
        if (s->protocol==NETLINK_NETFILTER) {
            void *reply=malloc(MD_NETWORK_CONTROL_MAX);
            if (!reply) return -ENOMEM;
            struct md_network_publication publication={.context=s,.publish=publish_response};
            long result=md_network_nft(space,identity,data,size,port,
                capped_ack,reply,MD_NETWORK_CONTROL_MAX,&publication);
            free(reply); return result<0 ? result : (long)size;
        }
        const struct nlmsghdr *h=data;
        /* Kernel-backed response queue supplies poll/epoll readiness; no
         * request or interface mutation is submitted to Android netlink. */
        long remaining=(long)size;
        if (!NLMSG_OK(h,remaining)) return -EINVAL;
        for (;NLMSG_OK(h,remaining);h=NLMSG_NEXT(h,remaining)) {
            union { struct nlmsghdr align; unsigned char bytes[4096+sizeof(struct nlmsgerr)]; } small;
            int query=s->protocol==NETLINK_ROUTE && md_network_route_query(h->nlmsg_type);
            size_t limit=query ? MD_NETWORK_PACKET_MAX : sizeof(small);
            unsigned char *reply=query ? malloc(limit) : small.bytes; if (!reply) return -ENOMEM;
            struct md_network_publication publication={.context=s,.publish=publish_response};
            long result;
            if (s->protocol==NETLINK_GENERIC) {
                result=md_network_generic(h,h->nlmsg_len,port,capped_ack,reply,limit);
                if (result>0) {
                    pthread_mutex_lock(&space->fabric->lock);
                    result=publish_response(s,reply,(size_t)result);
                    pthread_mutex_unlock(&space->fabric->lock);
                }
            } else result=md_network_route(space,identity,h,h->nlmsg_len,port,
                (capped_ack ? MD_NETWORK_ROUTE_CAPPED_ACK : 0)
                    | (strict ? MD_NETWORK_ROUTE_STRICT : 0),resolver,reply,limit,&publication);
            if (query) free(reply);
            if (result<0) return result;
        }
        return (long)size;
    }
    return -EOPNOTSUPP;
}
