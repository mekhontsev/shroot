#include "raw.h"
#include <errno.h>

/* Versioned syscall structures accept only zero-filled unknown tail fields. */
long md_read_struct(void *out, size_t known, const void *in, size_t supplied) {
    if (supplied>md_page_size) return -E2BIG;
    if (supplied<known) return -EINVAL;
    uintptr_t address=(uintptr_t)in;
    if (address>UINTPTR_MAX-supplied) return -EFAULT;
    long r=md_read_memory(out,in,known);
    if (r<0) return r;
    for (size_t i=known;i<supplied;) {
        unsigned char tail[64];
        size_t n=supplied-i;
        if (n>sizeof(tail)) n=sizeof(tail);
        r=md_read_memory(tail,(const void *)(address+i),n);
        if (r<0) return r;
        for (size_t j=0;j<n;++j) if (tail[j]) return -E2BIG;
        i+=n;
    }
    return 0;
}
