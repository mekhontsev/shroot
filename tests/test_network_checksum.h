#pragma once
#include <stddef.h>

/* Independent byte-at-a-time reference. A complete valid datagram folds to 0xffff. */
static inline unsigned check_sum(unsigned sum,const unsigned char *p,size_t size) {
    for (size_t i=0;i<size;++i) sum+=(unsigned)p[i]<<((i&1) ? 0 : 8);
    while (sum>>16) sum=(sum&0xffff)+(sum>>16);
    return sum;
}
