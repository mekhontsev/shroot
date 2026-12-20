#ifndef MD_RECEIVED_INFO_H
#define MD_RECEIVED_INFO_H
#include "socket_abi.h"

enum { MD_RECEIVED_CREDENTIALS=1, MD_RECEIVED_ENTRIES=MD_FD_RECEIPT_MAX+1 };
/* Indices address the selected custody, not caller FD numbers. Each input
 * right maps to [first[i], first[i+1]) output entries. Credentials index the
 * original sender PIDFD; it is published only for an actual SCM_PIDFD header.
 * A framed message can expand to 253 data rights plus one identity token. */
struct md_received_info { int index; unsigned flags, selectors; struct ucred credentials; };
_Static_assert(MD_RECEIVED_ENTRIES<=UINT8_MAX,"message offsets must include the final entry boundary");
struct md_received_message {
    uint8_t count, truncated, first[MD_FD_RECEIPT_MAX+1];
    struct md_received_info entries[MD_RECEIVED_ENTRIES];
};
/* Copy only initialized ranges. Inputs index the received control words;
 * entries is the independently bounded expansion, sampled before copying. */
static inline void md_received_message_copy(struct md_received_message *out,const struct md_received_message *source,
        unsigned inputs,unsigned entries) {
    out->count=entries;
    out->truncated=source->truncated;
    __builtin_memcpy(out->first,source->first,(inputs+1)*sizeof(*out->first));
    __builtin_memcpy(out->entries,source->entries,entries*sizeof(*out->entries));
}

#endif
