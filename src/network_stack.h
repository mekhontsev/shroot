#ifndef MD_NETWORK_STACK_H
#define MD_NETWORK_STACK_H
#include <stddef.h>
#include "network_ip.h"
struct md_network_namespace;
struct md_network_interface;
struct md_network_fabric;
struct md_network_flow_path;
struct md_stack_channel;
struct arpreq;
struct md_network_rejection;
struct md_filter_packet;
struct md_filter_wire;
struct md_network_nat_ports;
/* Namespace-owned packet stacks are lazy in auto mode. All calls hold
 * the fabric lock. */
/* New devices and incoming moves append links. Stage only the appended
 * suffix, or all packet links on first activation. Keep the fabric lock
 * through finish; synchronize the committed topology via links_changed. */
struct md_network_stack_update {
    struct md_network_stack *stack;
    struct md_stack_interface *previous;
};
int md_network_stack_prepare(struct md_network_namespace *,unsigned first,struct md_network_stack_update *);
void md_network_stack_finish(struct md_network_stack_update *,int commit);
int md_network_stack_start(struct md_network_namespace *);
int md_network_stack_input(struct md_network_namespace *,struct md_network_interface *,const void *,size_t);
int md_network_stack_uplink(struct md_network_namespace *,struct md_network_interface *,const void *,size_t);
int md_network_stack_group(struct md_network_namespace *,unsigned,const struct md_filter_packet *,
    unsigned hops,int loop,const void *,size_t);
int md_network_stack_has_link(struct md_network_namespace *,unsigned);
const struct md_network_flow_path *md_network_stack_publication(struct md_network_namespace *,unsigned,
    const struct md_filter_packet *,unsigned reverse);
int md_network_stack_send_ip(struct md_network_namespace *,unsigned,const void *,size_t);
int md_network_stack_route_ip(struct md_network_namespace *,unsigned,const struct md_filter_packet *);
int md_network_stack_arp(struct md_network_namespace *,unsigned,struct arpreq *);
void md_network_stack_neighbor_forget(struct md_network_namespace *,unsigned,struct md_ip_address);
void md_network_stack_changed(struct md_network_namespace *);
void md_network_stack_retire(struct md_network_namespace *);
/* Packet TCP may retain a tuple after the relay retires, until TIME_WAIT ends. */
void md_network_stack_nat_ports(struct md_network_namespace *,const struct md_filter_packet *,struct md_network_nat_ports *);
/* A native socketpair joins the existing relay to a packet transport. The
 * relay owns the returned FD and channel; neither retains a guest payload FD.
 * The result tracks the remote TCP handshake, not the local one. A terminal
 * error remains available until relay close, even after interface removal. */
int md_network_stack_connect(struct md_network_fabric *,struct md_network_flow_path *,int,
    struct md_stack_channel **);
int md_network_stack_result(struct md_stack_channel *);
/* Borrow the owning relay's policy until channel close. Before handoff,
 * a pending TCP channel borrows its connect path for the SYN exchange.
 * Packet rejection needs the original IP header before lwIP consumes it. */
typedef int (*md_stack_policy)(void *,unsigned,const struct md_filter_wire *,size_t,struct md_network_rejection *);
void md_network_stack_set_policy(struct md_stack_channel *,void *,unsigned,
    md_stack_policy,struct md_network_flow_path *);
/* Graceful relay retirement must leave queued payload and FIN with the packet
 * owner before closing the native carrier. Errors still retire immediately. */
int md_network_stack_write_closed(struct md_stack_channel *);
void md_network_stack_close(struct md_stack_channel *);
#endif
