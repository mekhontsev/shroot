#ifndef MD_NETWORK_FORWARD_H
#define MD_NETWORK_FORWARD_H
#include "network_flow.h"
#include <netinet/in.h>

enum { MD_NETWORK_LISTENER_LIMIT=512, MD_NETWORK_FORWARD_TCP_LIMIT=1024, MD_NETWORK_FORWARD_UDP_LIMIT=8192 };

struct md_network_forward_update;
struct md_network_port_reservation;
struct md_network_event_source;
/* Borrowed descriptors dispatched on the fabric's existing event loop. The
 * callback holds the fabric lock and may remove itself; it must not block.
 * Removal precedes closing the FD or freeing context. Queued stale events use
 * identities, never pointers. An empty registration does not wake periodically. */
int md_network_event_add(struct md_network_fabric *,int,uint32_t,
    void (*)(void *,uint32_t),void *,struct md_network_event_source **);
int md_network_event_update(struct md_network_event_source *,uint32_t);
void md_network_event_remove(struct md_network_event_source *);
void md_network_forward_wake(struct md_network_fabric *);
/* All methods except final fabric shutdown run under the fabric lock. New
 * listeners are prepared before ACK and become visible only with the ruleset. */
struct md_filter_port;
int md_network_forward_prepare(struct md_network_namespace *,struct md_network_filter *,struct md_network_forward_update **,struct md_filter_port *failed);
void md_network_forward_commit(struct md_network_namespace *,struct md_network_forward_update *);
void md_network_forward_abort(struct md_network_forward_update *);
/* Invalidate retained flow decisions and wake the relay. Link publication
 * also refreshes carriers, packet interfaces and the sysfs generation. */
void md_network_forward_changed(struct md_network_fabric *);
int md_network_forward_timer(struct md_network_fabric *);
int md_network_forward_nat_port(struct md_network_namespace *,struct md_filter_packet *,uint16_t,uint16_t);
void md_network_forward_retire(struct md_network_namespace *);
void md_network_forward_shutdown(struct md_network_fabric *);
int md_network_forward_route(struct md_network_namespace *,const void *,int,const struct md_inet_address *,
    const struct md_inet_address *,const void *receiver,struct md_network_flow_path *,struct md_inet_address *);
int md_network_forward_datagram(struct md_network_namespace *,unsigned,const struct md_filter_packet *,unsigned hops,const void *,size_t);
struct md_stack_channel;
/* Returns 1 for an IP hop already forwarded, 0 for a transport endpoint. */
int md_network_forward_ingress(struct md_network_namespace *,unsigned,struct md_filter_packet *,
    struct md_network_flow_path *);
int md_network_forward_upstream(const struct md_network_flow_path *,int *connecting);
/* On success the relay owns both the packet-side FD and channel. An
 * optional connected upstream FD is consumed by setting it to -1. */
int md_network_forward_packet(struct md_network_namespace *,int,
    struct md_network_flow_path *,int,struct md_stack_channel *,int *upstream);
int md_network_forward_group(struct md_network_namespace *,const void *,const struct md_inet_address *,
    struct md_filter_packet *,unsigned,int,struct md_inet_address *);
struct md_network_packet_info;
int md_network_forward_source(struct md_network_namespace *,int,struct md_inet_address *,struct md_network_packet_info *);
int md_network_forward_destination(struct md_network_namespace *,const void *,int,const struct md_inet_address *,
    const struct md_inet_address *,struct md_network_device,struct md_inet_address *);
void md_network_forward_endpoint_closed(struct md_network_namespace *,const void *);
void md_network_forward_endpoint_disconnected(struct md_network_namespace *,const void *,int);
int md_network_forward_endpoint_active(struct md_network_namespace *,const void *);
void md_network_forward_datagram_mark(struct md_network_namespace *,const void *,uint32_t);
int md_network_forward_bind(struct md_network_namespace *,const void *,int,struct md_inet_address *,int,
    struct md_network_port_reservation **);
void md_network_forward_bound(struct md_network_port_reservation *,int);
int md_network_forward_listen(struct md_network_namespace *,const void *,int);
int md_network_forward_reuse(struct md_network_namespace *,const void *);
#endif
