#ifndef MD_NETWORK_ETHERNET_H
#define MD_NETWORK_ETHERNET_H
#include "network_namespace.h"
struct md_network_namespace;
struct md_network_interface;
struct md_ethernet_membership;
/* Weak namespace list, protected by the fabric lock. The control socket owns
 * the queue and lifetime; no raw socket is opened on Android. */
struct md_network_ethernet {
    struct md_network_ethernet *next;
    struct md_network_namespace *space;
    struct md_ethernet_membership *memberships;
    struct md_packet_carrier *carrier;
    struct md_network_ring *ring;
    struct tpacket_stats_v3 stats;
    int event, version, reserve;
    int type, ignore_outgoing, overflow, auxiliary;
    struct md_network_device device;
    uint16_t protocol;
};
void md_network_ethernet_attach(struct md_network_ethernet *,struct md_network_namespace *,struct md_packet_carrier *,int,int);
void md_network_observe_ip(struct md_network_namespace *,const struct md_network_interface *,const void *,size_t,int);
void md_network_ethernet_detach(struct md_network_ethernet *);
int md_network_ethernet_transmit(struct md_network_namespace *,struct md_network_interface *,
    const struct md_network_ethernet *,const void *,size_t);
int md_network_ethernet_uplink(struct md_network_namespace *,struct md_network_interface *,const void *,size_t);
int md_network_ethernet_receive(struct md_network_namespace *,struct md_network_interface *,const void *,size_t);
long md_network_ethernet_call(struct md_network_ethernet *,long,const unsigned long *,void *,size_t,size_t,
    const struct md_network_send *);
#endif
