#ifndef MD_NETWORK_INTERNAL_H
#define MD_NETWORK_INTERNAL_H
#include "network_namespace.h"
#include "netlink_socket.h"
#include "network_ip.h"
#include "network_transport.h"
#include "network_vxlan.h"
#include <pthread.h>

struct md_network_ipv4_policy { uint32_t route_localnet, rp_filter, src_valid_mark, arp_notify; };
struct md_network_ipv6_policy {
    uint32_t forwarding, disabled, accept_dad, accept_ra, autoconf, mtu, hop_limit, addr_gen_mode, use_tempaddr;
};
struct md_network_ip_assignment {
    struct md_ip_address address, peer;
    unsigned prefix, scope, flags, route_metric;
    /* Monotonic deadlines in milliseconds; zero denotes infinite lifetime. */
    int64_t preferred_until, valid_until;
    /* Temporary addresses retain their template and original lifetime caps. */
    struct in6_addr temporary_parent;
    int64_t temporary_preferred, temporary_valid, regenerate_at;
};
static inline struct md_ip_address md_network_address_destination(const struct md_network_ip_assignment *a) {
    return md_ip_unspecified(a->peer) ? a->address : a->peer;
}
struct md_network_route_entry {
    struct md_ip_address destination, gateway, source;
    unsigned prefix, interface, metric, protocol, scope, nexthop, table, flags;
    int64_t valid_until;
    unsigned char preference;
    struct md_network_route_metrics metrics;
};
struct md_network_nexthop { uint32_t id, interface, flags, protocol; struct md_ip_address gateway; };
struct md_network_rule {
    struct md_ip_address source, destination;
    uint32_t priority, table, mark, mask, flags;
    unsigned source_prefix, destination_prefix, min_prefix, action, protocol;
};
enum { MD_NETWORK_MAX_ADDRESSES=16, MD_NETWORK_MAX_ROUTES=256, MD_NETWORK_MAX_RULES=128 };
struct md_network_interface {
    struct md_network_tc *tc;
    struct md_network_vxlan_config vxlan;
    struct md_network_link info;
    enum md_network_link_kind kind;
    unsigned master, peer, hairpin, isolated;
    uint32_t bridge_forward_delay;
    unsigned address_count;
    struct md_network_ip_assignment addresses[MD_NETWORK_MAX_ADDRESSES];
    uint64_t policy_id, bridge_lifetime;
    struct md_network_ipv4_policy policy;
    struct md_network_ipv6_policy ipv6;
};
static inline struct md_network_transport_policy md_network_route_transport(
        const struct md_network_interface *link,const struct md_network_route_entry *route) {
    if (!link || !route || route->destination.family!=AF_INET6) return (struct md_network_transport_policy){0};
    unsigned mtu=link->ipv6.mtu;
    if (link->info.mtu<mtu) mtu=link->info.mtu;
    if (route->metrics.mtu && route->metrics.mtu<mtu) mtu=route->metrics.mtu;
    return (struct md_network_transport_policy){.mtu=mtu,.hops=route->metrics.hops ? route->metrics.hops : link->ipv6.hop_limit};
}
struct md_network_fabric {
    atomic_uint references;
    pthread_mutex_t lock;
    unsigned next_index;
    struct md_network_namespace *spaces;
    struct md_network_endpoint *endpoints;
    int endpoints_enabled;
    int packet_mode;
    unsigned pending_streams;
    const char *loopback_parent;
    int loopback_directory; /* Owned directory fd + 1, allocated on first private bind. */
    uint64_t link_generation, policy_generation, endpoint_generation;
    struct md_network_forward *forward;
    int64_t configuration_deadline;
};
struct md_network_namespace {
    struct md_network_multicast *multicast;
    atomic_uint references;
    uint64_t inode, next_policy;
    struct md_user_namespace *owner;
    enum md_network_mode mode;
    unsigned publish_ports; /* Assigned at launch, never inherited by a new network namespace. */
    struct md_network_fabric *fabric;
    struct md_network_namespace *next;
    struct md_network_interface *links;
    unsigned count, capacity;
    unsigned route_count;
    struct md_network_route_entry routes[MD_NETWORK_MAX_ROUTES];
    unsigned rule_count;
    struct md_network_rule rules[MD_NETWORK_MAX_RULES];
    unsigned nexthop_count;
    int64_t configuration_deadline;
    struct md_network_nexthop nexthops[MD_NETWORK_MAX_ROUTES];
    uint32_t unprivileged_port, ping_groups[2], local_ports[2];
    uint32_t next_port, next_ip_id, ipv4_forward, bindv6only;
    uint32_t tcp_keepalive[3];
    uint32_t conntrack_tcp_timeout[2];
    struct md_network_ipv4_policy all, defaults;
    struct md_network_ipv6_policy all6, defaults6;
    struct md_network_listener *listeners;
    uint32_t netlink_port_cursor;
    struct md_network_ethernet *ethernet;
    struct md_network_raw6 *raw6;
    struct md_network_raw4 *raw4;
    struct md_network_filter *filter;
    struct md_network_tun *tunnels;
    struct md_network_stack *stack;
    struct md_network_neighbors *neighbors;
    struct md_network_vxlan_port *vxlan;
    atomic_bool packet_enabled;
};
struct md_network_log_subscription {
    uint16_t group;
    uint8_t mode;
    uint32_t range;
};
/* Weak listeners are removed under the fabric lock before final FD release.
 * Only committed topology changes are broadcast. Delivery never blocks. */
struct md_network_listener {
    struct md_network_listener *next;
    int peer, protocol;
    struct md_netlink_groups groups;
    uint32_t port;
    struct md_network_log_subscription logs[16];
    unsigned log_count;
    int overflow, no_enobufs, broadcast_error;
};
static inline int md_network_forwarding(const struct md_network_namespace *n,unsigned family,unsigned input) {
    if (family!=AF_INET6) return n->ipv4_forward;
    for (unsigned i=0;i<n->count;++i) if (n->links[i].info.index==input)
        return n->links[i].ipv6.forwarding && !n->links[i].ipv6.disabled;
    return n->all6.forwarding;
}
/* Valid only for the current fabric lock turn. */
uint32_t md_network_route_groups(const struct md_network_namespace *);
unsigned md_network_broadcast(struct md_network_namespace *,unsigned,const void *,size_t);
int md_network_listener_deliver(struct md_network_listener *,const struct md_network_packet *,const void *,size_t);
/* Mutators below run under the fabric lock. No guest IO or blocking syscall
 * may span that lock. Namespaces are weakly listed and unlink before release. */
struct md_network_interface *md_network_interface_find(struct md_network_namespace *,unsigned,const char *);
static inline int md_network_device_equal(struct md_network_device a,struct md_network_device b) {
    return a.index==b.index && a.lifetime==b.lifetime;
}
static inline struct md_network_device md_network_device_of(const struct md_network_interface *link) {
    return link ? (struct md_network_device){.index=link->info.index,.lifetime=link->policy_id}
                : (struct md_network_device){0};
}
static inline int md_network_device_matches(struct md_network_device device,const struct md_network_interface *link) {
    return !device.index || md_network_device_equal(device,md_network_device_of(link));
}
static inline struct md_network_device md_network_device_by_index(struct md_network_namespace *n,unsigned index) {
    struct md_network_interface *link=index ? md_network_interface_find(n,index,NULL) : NULL;
    return (struct md_network_device){.index=index,.lifetime=link ? link->policy_id : 0};
}
int md_network_device_set(struct md_network_namespace *,const struct md_identity *,struct md_network_device *,
    const char *name,int index);
int md_network_device_name(struct md_network_namespace *,struct md_network_device,void *,size_t);
/* Caller holds the fabric lock; all link observers share this projection. */
struct md_network_link md_network_interface_snapshot(struct md_network_namespace *,const struct md_network_interface *);
int md_network_interface_reserve(struct md_network_namespace *,unsigned);
int md_network_interface_add(struct md_network_namespace *,enum md_network_link_kind,const char *,unsigned *);
/* Append-only changes can roll back in constant time. For other changes
 * the journal restores the owned entries before rewinding their IDs. */
struct md_network_link_mark {
    unsigned count,next_index;
    uint64_t next_policy;
};
static inline struct md_network_link_mark md_network_link_mark(const struct md_network_namespace *n) {
    return (struct md_network_link_mark){n->count,n->fabric->next_index,n->next_policy};
}
static inline void md_network_link_rewind(struct md_network_namespace *n,struct md_network_link_mark mark) {
    n->count=mark.count;
    n->fabric->next_index=mark.next_index;
    n->next_policy=mark.next_policy;
}
int md_network_interface_remove(struct md_network_namespace *,unsigned);
/* Drop resources only for a committed removal. A veth peer can change
 * carrier across namespaces, so publish link changes across the fabric. */
void md_network_links_prune(struct md_network_namespace *);
void md_network_links_changed(struct md_network_fabric *);
/* Irreversible loss of a device or peer under the fabric lock. The caller
 * refreshes forwarding after the entire batch of retirements. */
void md_network_interface_retire(struct md_network_namespace *,unsigned);
int md_network_interface_move(struct md_network_namespace *,unsigned,struct md_network_namespace *,const char *);
/* NULL ingress denotes locally generated bridge traffic. */
int md_network_bridge_forward(const struct md_network_interface *ingress,const struct md_network_interface *egress);
struct md_network_namespace *md_network_interface_owner(struct md_network_fabric *,unsigned);
struct md_network_interface *md_network_route_lookup(struct md_network_namespace *,struct md_ip_address,unsigned,struct md_network_route_entry *);
struct md_network_interface *md_network_route_table(struct md_network_namespace *,struct md_ip_address,unsigned,uint32_t,
        unsigned min_prefix,struct md_network_route_entry *);
static inline struct md_network_interface *md_network_route_find(struct md_network_namespace *n,
        struct md_ip_address ip,struct md_network_route_entry *route) {
    return md_network_route_lookup(n,ip,0,route);
}
struct md_ip_address md_network_interface_source(const struct md_network_interface *,struct md_ip_address);
struct md_ip_address md_network_route_source(struct md_network_namespace *,const struct md_network_interface *,
    const struct md_network_route_entry *,struct md_ip_address);
int md_network_interface_has(const struct md_network_interface *,struct md_ip_address);
int md_network_interface_broadcast(const struct md_network_interface *,struct md_ip_address);
unsigned md_network_address_type(struct md_network_namespace *,struct md_ip_address);
int md_network_interface_address(struct md_network_interface *,struct md_network_ip_assignment,int,int);
void md_network_interface_up(struct md_network_interface *);
void md_network_interface_ipv6_flush(struct md_network_namespace *,struct md_network_interface *);
int md_network_address_duplicate(struct md_network_namespace *,const struct md_network_interface *,struct md_ip_address);
struct md_network_interface *md_network_neighbor(struct md_network_namespace *,const struct md_network_interface *,struct md_ip_address);
int md_network_ingress(struct md_network_namespace *,const struct md_network_interface *,struct md_ip_address,struct md_ip_address,uint32_t);
#endif
