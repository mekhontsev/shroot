#define _GNU_SOURCE
#include "fd_client.h"
#include <stddef.h>
#ifndef MD_USE_LIBC
static int enabled;
extern struct md_fd_observation md_guest_fd_control(unsigned, uint64_t, long, long);
int md_fd_ordered_flags;
void md_fd_client_enable(int ordered_flags) {
    md_fd_ordered_flags=ordered_flags;
    enabled=1;
}
long md_fd_control(unsigned op, uint64_t id, long first, long second) {
    return enabled ? md_guest_fd_control(op,id,first,second).selectors : 0;
}
long md_fd_pair_begin(struct md_pair_receipt **receipt) {
    struct md_fd_observation reply=enabled ? md_guest_fd_control(MD_FD_PAIR_BEGIN,0,0,0)
        : (struct md_fd_observation){0};
    *receipt=reply.selectors<0 ? NULL : (void *)reply.generation;
    return reply.selectors;
}
struct md_fd_observation md_fd_observe(int fd) {
    return enabled ? md_guest_fd_control(MD_FD_SELECTORS,0,fd,0) : (struct md_fd_observation){0};
}
#endif
