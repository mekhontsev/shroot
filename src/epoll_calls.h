#ifndef MD_EPOLL_CALLS_H
#define MD_EPOLL_CALLS_H
#include "fd_capture.h"
#include "fd_receipt.h"
#include "task_call_arguments.h"
#include <sys/epoll.h>
#include <time.h>
#include <poll.h>

enum { MD_EPOLL_EVENTS=256, MD_EPOLL_NATIVE=0x50000001,
    MD_EPOLL_LOAN=0x50000003, MD_EPOLL_PARK=0x50000004,
    MD_EPOLL_COPY=0x50000005, MD_EPOLL_FINAL_COPY=0x50000007,
    MD_EPOLL_DONE=0x50000100 }; /* plus the published event count */
struct md_epoll_park { struct pollfd queues[2]; struct timespec timeout; uint64_t mask; };
struct md_epoll_frame {
    struct md_fd_capture_frame capture;
    struct md_task_call_arguments admission;
    struct epoll_event event;
    struct timespec timeout;
    uint64_t mask,saved_mask;
    uintptr_t output;
    int capacity, timed, masked;
    int copy_count, copy_offset, copy_read;
    struct epoll_event events[MD_EPOLL_EVENTS];
    struct epoll_event task_events[MD_EPOLL_EVENTS];
    struct md_epoll_park park;
    /* Only initialized for a borrowed queue on hosts without ADDFD. */
    int inbox;
    uint64_t name;
    _Alignas(struct md_fd_receipt) unsigned char receipt[offsetof(struct md_fd_receipt,control)+MD_CMSG_SPACE(sizeof(int))];
};
#ifndef MD_USE_LIBC
void md_epoll_frame_begin(struct md_epoll_frame *);
long md_epoll_call(long,const unsigned long *);
#endif
#endif
