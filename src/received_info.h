#ifndef MD_RECEIVED_INFO_H
#define MD_RECEIVED_INFO_H
#include "socket_abi.h"

enum { MD_RECEIVED_CREDENTIALS=1, MD_RECEIVED_ENTRIES=MD_FD_RECEIPT_MAX+1 };
/* Indices address the selected custody, not caller FD numbers. Each input
 * right maps to [first[i], first[i+1]) output entries. Credentials index the
 * original sender PIDFD; it is published only for an actual SCM_PIDFD header.
 * A framed message can expand to 253 data rights plus one identity token. */
struct md_received_info { int index; unsigned flags, selectors; struct ucred credentials; };
struct md_received_message {
    unsigned count, first[MD_FD_RECEIPT_MAX+1];
    struct md_received_info entries[MD_RECEIVED_ENTRIES];
};

#endif
