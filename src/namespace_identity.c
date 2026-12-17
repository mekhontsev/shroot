#include "namespace_identity.h"
#include "host_random.h"

int md_namespace_identity_new(uint64_t *out) {
    uint64_t value;
    for (;;) {
        int error=md_random_bytes(&value,sizeof(value));
        if (error) return error;
        value&=UINT64_MAX>>1;
        if (value>1) { *out=value; return 0; }
    }
}
