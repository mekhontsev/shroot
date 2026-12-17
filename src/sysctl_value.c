#include "sysctl_value.h"
#include "path_number.h"
#include <ctype.h>
#include <errno.h>
#include <string.h>

int md_sysctl_parse_uints(const void *data,size_t size,uint32_t *values,unsigned count,uint32_t maximum) {
    if (size>MD_SYSCTL_UINT_MAX_BYTES) return -E2BIG;
    if (!size || !count || count>2) return -EINVAL;
    const unsigned char *p=data,*end=p+size;
    uint32_t parsed[2];
    for (unsigned i=0;i<count;++i) {
        while (p<end && isspace(*p)) ++p;
        if (p==end || !isdigit(*p)) return -EINVAL;
        uint32_t value=0;
        do {
            uint64_t next=(uint64_t)value*10+(*p++-'0');
            if (next>maximum) return -EINVAL;
            value=(uint32_t)next;
        } while (p<end && isdigit(*p));
        parsed[i]=value;
    }
    while (p<end && isspace(*p)) ++p;
    if (p!=end) return -EINVAL;
    memcpy(values,parsed,count*sizeof(*values));
    return 0;
}

long md_sysctl_read_uints(const uint32_t *values,unsigned count,void *out,size_t size,int64_t offset) {
    if (offset<0 || !count || count>2) return -EINVAL;
    if (!size) return 0;
    char text[2*(10+1)];
    unsigned length=md_decimal(text,values[0]);
    if (count==2) {
        text[length++]='\t';
        length+=md_decimal(text+length,values[1]);
    }
    text[length++]='\n';
    if ((uint64_t)offset>=length) return 0;
    size_t n=length-(size_t)offset;
    if (n>size) n=size;
    memcpy(out,text+offset,n);
    return (long)n;
}
