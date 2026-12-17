#ifndef MD_NETWORK_CALLS_H
#define MD_NETWORK_CALLS_H
#include <stddef.h>
struct md_msghdr;
long md_network_open(const unsigned long *);
long md_network_call(long, const unsigned long *);
long md_device_event_call(long,const unsigned long *);
long md_network_data_call(long,const unsigned long *,int);
long md_network_send_message(const unsigned long *,const struct md_msghdr *,size_t *requested);
#endif
