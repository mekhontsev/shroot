#ifndef MD_NETWORK_PARAMETER_H
#define MD_NETWORK_PARAMETER_H

/* The path adapter and the namespace owner use the same parameter numbers. */
enum md_network_parameter { MD_NET_UNPRIVILEGED_PORT, MD_NET_PING_GROUPS, MD_NET_LOCAL_PORTS,
    MD_NET_IPV4_FORWARD, MD_NET_ROUTE_LOCALNET, MD_NET_RP_FILTER, MD_NET_SRC_VALID_MARK, MD_NET_ARP_NOTIFY,
    MD_NET_BRIDGE_FILTER, MD_NET_TCP_KEEPIDLE, MD_NET_TCP_KEEPINTVL, MD_NET_TCP_KEEPCNT,
    MD_NET_IPV6_FORWARD, MD_NET_IPV6_DISABLE, MD_NET_IPV6_BINDONLY, MD_NET_BRIDGE_FILTER6,
    MD_NET_IPV6_DAD, MD_NET_IPV6_RA, MD_NET_IPV6_AUTOCONF, MD_NET_IPV6_MTU, MD_NET_IPV6_HOPS,
    MD_NET_IPV6_ADDRGEN, MD_NET_IPV6_PRIVACY,
    MD_NET_CT_TCP_ESTABLISHED, MD_NET_CT_TCP_CLOSE_WAIT, MD_NET_PARAMETER_COUNT };

static inline int md_network_scoped_ipv6(enum md_network_parameter kind) {
    return kind==MD_NET_IPV6_FORWARD || kind==MD_NET_IPV6_DISABLE
        || (kind>=MD_NET_IPV6_DAD && kind<=MD_NET_IPV6_PRIVACY);
}
static inline int md_network_scoped(enum md_network_parameter kind) {
    return (kind>=MD_NET_ROUTE_LOCALNET && kind<=MD_NET_ARP_NOTIFY) || md_network_scoped_ipv6(kind);
}
#endif
