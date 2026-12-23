#ifndef MD_NETWORK_STACK_INTERNAL_H
#define MD_NETWORK_STACK_INTERNAL_H
#include "network_stack.h"
#include "network_forward.h"
#include "lwip_context.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"

struct md_stack_interface {
    struct md_stack_interface *next;
    struct md_network_stack *owner;
    struct md_stack_channel *channels;
    struct netif netif;
    unsigned index;
    uint64_t policy;
    ip4_addr_t gateway4;
    ip6_addr_t gateway6;
    int ethernet, noarp, edge;
    /* Synchronous UDP multicast output, borrowed only through udp_sendto. */
    const struct md_filter_packet *group;
    int group_loop, group_local;
};
struct md_stack_packet;
struct md_stack_listener;
struct md_network_stack {
    struct md_network_namespace *space;
    struct md_lwip_context *context;
    struct md_stack_interface *interfaces;
    struct md_stack_listener *listeners;
    struct md_stack_admission *opening;
    u8_t syn_slot;
    struct md_stack_packet *head, **tail;
    size_t packets, bytes;
    int event, timer;
    int timer_armed;
    uint32_t timer_due;
    uint32_t rejection_epoch;
    unsigned rejection_count;
    struct md_network_event_source *event_source, *timer_source;
};
struct md_stack_interface *md_stack_interface(struct md_network_stack *,unsigned);
struct md_stack_interface *md_stack_edge(struct md_network_stack *,unsigned);
void md_stack_arm(struct md_network_stack *);
int md_stack_error(err_t);
ip_addr_t md_stack_ip(struct md_ip_address);
static inline struct md_ip_address md_stack_address(const ip_addr_t *a) {
    return IP_IS_V6(a) ? md_ip_load(AF_INET6,ip_2_ip6(a)->addr) : md_ip_v4(ip4_addr_get_u32(ip_2_ip4(a)));
}
struct md_stack_transport {
    uint16_t source_port, destination_port, payload;
    uint8_t protocol, tcp_flags;
};
/* Synchronous consumers borrow the packet and release only the optional copy. */
struct md_stack_view { const unsigned char *data; void *copy; };
err_t md_stack_packet_view(const struct pbuf *,unsigned,unsigned,struct md_stack_view *);
void md_stack_channels_retire(struct md_network_stack *);
int md_stack_defer_synack(struct tcp_pcb *);
void md_stack_channels_unlink(struct md_stack_interface *);
int md_stack_channel_input(struct md_stack_interface *,struct pbuf *,const struct md_stack_transport *,const struct md_filter_wire *);
int md_stack_channel_output(struct md_stack_interface *,struct md_filter_packet *,const struct md_filter_wire *);
int md_stack_packet_input(struct pbuf *,struct netif *,unsigned);
int md_stack_packet_output(struct pbuf *,struct netif *);
void md_stack_packet_reject(struct md_stack_interface *,struct pbuf *,unsigned,struct md_network_rejection);
void md_stack_channel_refused(struct md_stack_interface *,const struct md_filter_packet *,uint32_t,int);
#endif
