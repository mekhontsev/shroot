#ifndef MD_TEST_EPOLL_DELIVERY_H
#define MD_TEST_EPOLL_DELIVERY_H

#include "control_epoll.h"

/* Fixture callers consume every returned event immediately. Tests of
 * partial copies and cancellation drive the delivery explicitly. */
static inline int md_test_epoll_collect(struct md_control_epoll *q,struct epoll_event *out,int capacity) {
    struct md_epoll_delivery delivery={0};
    int count=md_control_epoll_collect(q,&delivery,out,capacity);
    md_control_epoll_finish(q,&delivery,count>0 ? count : 0);
    return count;
}
#endif
