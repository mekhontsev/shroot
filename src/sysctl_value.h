#ifndef MD_SYSCTL_VALUE_H
#define MD_SYSCTL_VALUE_H
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

/* One unsigned decimal or an ordered pair, separated by whitespace. */
enum { MD_SYSCTL_UINT_MAX_BYTES=128 };
int md_sysctl_parse_uints(const void *,size_t,uint32_t *values,unsigned count,uint32_t maximum);
long md_sysctl_read_uints(const uint32_t *values,unsigned count,void *out,size_t size,int64_t offset);
static inline int md_sysctl_parse_uint(const void *data,size_t size,uint32_t *out) {
    return md_sysctl_parse_uints(data,size,out,1,INT_MAX);
}
static inline long md_sysctl_read_uint(uint32_t value,void *out,size_t size,int64_t offset) {
    return md_sysctl_read_uints(&value,1,out,size,offset);
}
#endif
