#pragma once
#include <linux/filter.h>
#include <stddef.h>

struct md_socket_filter {
    struct sock_filter *code;
    unsigned count;
    /* AF_PACKET filters before choosing between its queue and shared ring. */
    unsigned at_capture;
};
/* The kernel validates and locks the program. The original instructions
 * operate on the same payload for socket delivery and shared packet rings. */
size_t md_socket_filter_snaplen(const struct md_socket_filter *,const void *,size_t);
int md_socket_filter_attach(struct md_socket_filter *,int,const void *,size_t,unsigned);
int md_socket_filter_detach(struct md_socket_filter *,int);
void md_socket_filter_clear(struct md_socket_filter *);
