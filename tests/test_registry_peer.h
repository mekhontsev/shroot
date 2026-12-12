#ifndef SHROOT_TEST_REGISTRY_PEER_H
#define SHROOT_TEST_REGISTRY_PEER_H

#include <unistd.h>

/* A nonzero peer outside both identities admitted by the task registry. */
static inline pid_t test_unrelated_peer(pid_t group) {
    pid_t peer=getpid()+1;
    return peer==group ? peer+1 : peer;
}

#endif
