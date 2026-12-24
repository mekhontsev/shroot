#pragma once
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <linux/errqueue.h>
#include <netinet/in.h>
#include "network_ip.h"

struct md_network_namespace;
struct md_network_interface;
struct md_filter_packet;
struct md_error_node;

/* The fabric lock serializes all access, including option changes and close. */
struct md_error_queue {
    struct md_error_node *head,*tail;
    unsigned bytes;
    int enabled,pending;
};
union md_error_address {
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};
struct md_error_message {
    struct sock_extended_err error;
    union md_error_address offender;
};
struct md_error_record {
    struct md_error_message message;
    union md_error_address destination;
    unsigned size;
};
void md_error_enable(struct md_error_queue *,int);
long md_error_option(struct md_error_queue *,int,int,void *,size_t);
long md_error_receive(struct md_error_queue *,void *,size_t);
int md_error_mtu(struct md_error_queue *,struct md_ip_address,unsigned,unsigned);
/* Returns a negative TCP refusal only when a complete SYN identity is available. */
int md_network_icmp_error(struct md_network_namespace *,const struct md_network_interface *,
    struct md_ip_address,struct md_ip_address,const void *,size_t,struct md_filter_packet *,uint32_t *);
