#ifndef MD_SVC_PAYLOAD_H
#define MD_SVC_PAYLOAD_H
#include "cooperative_entry.h"
#include "svc_frame.h"
#define MD_SVC_PAYLOAD_SIZE 65536
#define MD_SVC_INLINE_CLIENTS 128
enum { MD_SVC_CLIENT_PROBES=4, MD_SVC_CLIENT_BUCKETS=16, MD_SVC_CLIENT_BLOCK=32 };
struct md_svc_client_slot { uint64_t tid; struct md_entry_client client; };
struct md_svc_client_block {
    uintptr_t next;
    struct md_svc_client_slot slots[MD_SVC_CLIENT_BLOCK];
};
struct md_svc_payload_state {
    const struct md_entry_api *api;
    uint64_t completed,declined,unknown;
    uint64_t admitted,revoked;
    uint64_t retired_clients;
    /* Supervisor-published native identity of the sole mm owner, or zero.
     * Fork/CLONE_VM publication refreshes it before either task resumes. */
    uint64_t sole_owner;
    uint64_t statistics;
    uint64_t native_completed;
    struct md_svc_client_slot clients[MD_SVC_INLINE_CLIENTS];
    uintptr_t client_buckets[MD_SVC_CLIENT_BUCKETS];
};
/* This is the runtime's exclusively claimed stack, not the application's SP
 * or TLS. Nested adapters borrow the client resolved by this exact entry. */
static inline struct md_entry_client *md_svc_frame_client(uintptr_t frames,uintptr_t sp) {
    if (!frames || sp-frames>=MD_SVC_POOL_SIZE) return NULL;
    uintptr_t offset=(sp-frames)&(MD_SVC_SLOT_SIZE-1);
    if (offset<MD_SVC_GUARD_OFFSET+MD_SVC_GUARD_SIZE) return NULL;
    uintptr_t frame=sp-offset;
    return *(struct md_entry_client **)(frame+MD_SVC_CLIENT_OFFSET);
}
/* During lookup retired holes do not terminate a probe. Only after a
 * complete miss may a new owner take the first hole it can actually claim. */
static __attribute__((always_inline)) inline struct md_entry_client *md_svc_client_probe(
        struct md_svc_client_slot *slots,unsigned count,unsigned probes,unsigned hash,
        uint64_t tid,int claim) {
    for (unsigned j=0;j<probes;++j) {
        struct md_svc_client_slot *slot=slots+(hash+j)%count;
        uint64_t owner=__atomic_load_n(&slot->tid,__ATOMIC_ACQUIRE);
        if (owner==tid) return &slot->client;
        if (claim && !owner && __atomic_compare_exchange_n(&slot->tid,&owner,tid,0,
                __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return &slot->client;
    }
    return NULL;
}
static __attribute__((always_inline)) inline struct md_entry_client *md_svc_client_in_block(
        struct md_svc_client_block *block,uint64_t tid,int claim) {
    return md_svc_client_probe(block->slots,MD_SVC_CLIENT_BLOCK,MD_SVC_CLIENT_BLOCK,
        (unsigned)(tid/MD_SVC_CLIENT_BUCKETS),tid,claim);
}
static __attribute__((always_inline)) inline struct md_entry_client *md_svc_client_search(
        struct md_svc_payload_state *s,uint64_t tid,int claim) {
    struct md_entry_client *client=md_svc_client_probe(s->clients,MD_SVC_INLINE_CLIENTS,
        MD_SVC_CLIENT_PROBES,(unsigned)tid,tid,claim);
    if (client) return client;
    struct md_svc_client_block *block=(void *)__atomic_load_n(
        &s->client_buckets[tid%MD_SVC_CLIENT_BUCKETS],__ATOMIC_ACQUIRE);
    for (;block;block=(void *)block->next) {
        client=md_svc_client_in_block(block,tid,claim);
        if (client) return client;
    }
    return NULL;
}
extern unsigned char __start_md_svc_payload[],__stop_md_svc_payload[];
int md_svc_payload_dispatch(uint64_t *registers,struct md_svc_payload_state *,uintptr_t original_pc);
#endif
