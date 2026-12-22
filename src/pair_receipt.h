#ifndef MD_PAIR_RECEIPT_H
#define MD_PAIR_RECEIPT_H
#include "cooperative_native.h"

/* One shared-table turn owns the kernel effect and its delivery. A failed
 * socketpair may write both numbers without installing either slot. */
struct md_pair_receipt {
    struct md_entry_native create;
    int ends[2];
    atomic_uint delivered;
    int capture_cookies;
};
enum { MD_PAIR_NEED_COOKIES=1 };
enum { MD_PAIR_COOKIES, MD_PAIR_CAPTURE };
long md_pair_store(int *output,const int ends[2],atomic_uint *delivered);
extern char md_pair_stored[];
#endif
