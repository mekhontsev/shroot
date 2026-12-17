#pragma once
#include <stddef.h>
#include <stdint.h>

/* Internet checksum over at most one IP packet and its pseudo-header.
 * The accumulator and complement use host order. Only the last span may
 * have an odd length; its last byte is the high byte of a padded word. */
static inline uint32_t md_checksum_add(uint32_t sum,const void *data,size_t size) {
    const unsigned char *p=data;
    while (size>=2) {
        sum+=((unsigned)p[0]<<8)|p[1];
        p+=2; size-=2;
    }
    return size ? sum+((unsigned)*p<<8) : sum;
}
static inline uint16_t md_checksum_finish(uint32_t sum) {
    while (sum>>16) sum=(sum&0xffff)+(sum>>16);
    return (uint16_t)~sum;
}
