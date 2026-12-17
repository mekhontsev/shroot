#ifndef MD_NETLINK_SOCKET_H
#define MD_NETLINK_SOCKET_H
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>

/* Shroot exposes one 32-bit group word. Linux reports no words until the
 * first subscription operation, then retains the word even after a drop. */
struct md_netlink_groups { uint32_t mask; unsigned bytes; };
static inline void md_netlink_groups_bind(struct md_netlink_groups *g,uint32_t mask) {
    g->mask=mask;
    if (mask) g->bytes=sizeof(g->mask);
}
static inline void md_netlink_groups_update(struct md_netlink_groups *g,unsigned group,int add) {
    uint32_t bit=1U<<(group-1);
    if (add) g->mask|=bit; else g->mask&=~bit;
    g->bytes=sizeof(g->mask);
}

/* The socket owner holds the registry lock for selection and publication.
 * Zero means unbound; an explicit rebind must name the already assigned ID. */
static inline int md_netlink_bind_port(uint32_t *port, uint32_t requested, pid_t pid,
        uint32_t *cursor, int (*occupied)(void *, uint32_t), void *registry) {
    if (*port) return *port == requested ? 0 : -EINVAL;
    uint32_t preferred = requested ? requested : (uint32_t)pid;
    if (preferred && !occupied(registry, preferred)) { *port = preferred; return 0; }
    if (requested) return -EADDRINUSE;
    uint32_t first = *cursor ? *cursor : UINT32_MAX, candidate = first;
    do {
        uint32_t next = candidate == 1 ? UINT32_MAX : candidate - 1;
        if (!occupied(registry, candidate)) { *port = candidate; *cursor = next; return 0; }
        candidate = next;
    } while (candidate != first);
    return -EADDRINUSE;
}
#endif
