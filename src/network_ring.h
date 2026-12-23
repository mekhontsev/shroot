#pragma once
#include "network_ethernet.h"
struct md_mapping_lease;
long md_network_ring_option(struct md_network_ethernet *,int set,unsigned,void *,size_t,size_t);
int md_network_ring_map(struct md_network_ethernet *,struct md_fd_object *,size_t,uint64_t,struct md_mapping_lease **);
struct md_control_file md_network_ring_readiness(struct md_network_ethernet *);
void md_network_ring_close(struct md_network_ethernet *);
void md_network_capture(struct md_network_ethernet *,const struct md_network_packet *,const void *,size_t);
