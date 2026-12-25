#define _GNU_SOURCE
#include "launch_activity.h"
#include "launch_observer.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

struct md_activity md_activity;

uint64_t md_activity_now(void) {
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC,&ts) ? 0 : (uint64_t)ts.tv_sec*1000000000+ts.tv_nsec;
}
void md_activity_files(uint64_t start,unsigned tid) {
    uint64_t end=md_activity_now();
    if (end>start) atomic_fetch_add_explicit(&md_activity.file_ns,end-start,memory_order_relaxed);
    md_activity_record(ACT_FILES,tid,1);
}
int md_activity_attach(const char *id,int observer) {
    struct sockaddr_un address;
    socklen_t length=md_observer_address(&address,id);
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    if (connect(fd,(struct sockaddr *)&address,length) || !md_observer_peer(fd,observer)) {
        close(fd); return -1;
    }
    atomic_store_explicit(&md_activity.enabled,1,memory_order_relaxed);
    return fd;
}
void md_activity_detach(int *channel) {
    atomic_store_explicit(&md_activity.enabled,0,memory_order_relaxed);
    if (*channel>=0) close(*channel);
    *channel=-1;
}
void md_activity_sample(int *channel,unsigned live,unsigned total,unsigned images) {
    char request, frame[MD_ACTIVITY_LIMIT];
    if (recv(*channel,&request,1,MSG_TRUNC)!=1 || request!='?') {
        md_activity_detach(channel); return;
    }
    uint64_t events[ACT_LANES];
    unsigned tid[ACT_LANES];
    for (unsigned i=0;i<ACT_LANES;++i) {
        events[i]=atomic_load_explicit(&md_activity.events[i],memory_order_relaxed);
        tid[i]=atomic_load_explicit(&md_activity.tid[i],memory_order_relaxed);
    }
    int length=snprintf(frame,sizeof(frame),
        "{\"v\":1,\"us\":%"PRIu64",\"live\":%u,\"tasks\":%u,\"images\":%u,"
        "\"trace\":%"PRIu64",\"notify\":%"PRIu64",\"channel\":%"PRIu64",\"reply\":%"PRIu64","
        "\"files\":%"PRIu64",\"fileUs\":%"PRIu64",\"svc\":%"PRIu64",\"tid\":[%u,%u,%u,%u,%u,%u]}\n",
        md_activity_now()/1000,live,total,images,events[ACT_TRACE],events[ACT_NOTIFY],
        events[ACT_CHANNEL],events[ACT_REPLY],events[ACT_FILES],
        atomic_load_explicit(&md_activity.file_ns,memory_order_relaxed)/1000,events[ACT_PATCH],
        tid[ACT_TRACE],tid[ACT_NOTIFY],tid[ACT_CHANNEL],tid[ACT_REPLY],tid[ACT_FILES],tid[ACT_PATCH]);
    if (length<=0 || (size_t)length>=sizeof(frame) || send(*channel,frame,length,MSG_NOSIGNAL)!=length)
        md_activity_detach(channel);
}
