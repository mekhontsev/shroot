#ifndef SHROOT_TEST_LEADER_EXIT_H
#define SHROOT_TEST_LEADER_EXIT_H

#include <assert.h>
#include <fcntl.h>
#include <sched.h>
#include <string.h>
#include <unistd.h>

static void wait_leader_exit(void) {
    /* EVENT_WAIT: the process outlives its leader. The fixture watchdog
     * bounds failure; a thread-exit notification alone can precede Z. */
    char text[4096];
    for (;;) {
        int fd=open("/proc/self/status",O_RDONLY); assert(fd>=0);
        ssize_t n=read(fd,text,sizeof(text)-1); close(fd); assert(n>0); text[n]=0;
        if (strstr(text,"State:\tZ")) return;
        sched_yield();
    }
}

#endif
