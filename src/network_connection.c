#define _GNU_SOURCE
#include "network_connection.h"
#include "control_subscription.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

enum { NATIVE, PENDING, COMPLETE, FAILED };
enum { NATIVE_EVENTS=EPOLLIN|EPOLLOUT|EPOLLPRI|EPOLLRDHUP|EPOLLRDNORM|EPOLLWRNORM };
struct md_network_connection {
    pthread_mutex_t lock;
    int query,state,result,error;
    struct md_control_changes changes;
    struct md_control_observer readiness;
};
void md_network_connection_free(struct md_network_connection *c) {
    if (!c) return;
    if (c->query>=0) close(c->query);
    md_control_observer_close(&c->readiness);
    pthread_mutex_destroy(&c->lock); free(c);
}
struct md_network_connection *md_network_connection_new(int fd) {
    struct md_network_connection *c=calloc(1,sizeof(*c));
    if (!c) return NULL;
    md_control_observer_open(&c->readiness,&c->changes);
    int error=pthread_mutex_init(&c->lock,NULL);
    if (error) { free(c); errno=error; return NULL; }
    c->query=epoll_create1(EPOLL_CLOEXEC);
    if (c->query<0) error=errno;
    struct epoll_event e={.events=NATIVE_EVENTS};
    if (!error && epoll_ctl(c->query,EPOLL_CTL_ADD,fd,&e)) error=errno;
    if (error) { md_network_connection_free(c); errno=error; return NULL; }
    return c;
}
int md_network_connection_begin(struct md_network_connection *c) {
    if (!c) return 0;
    pthread_mutex_lock(&c->lock);
    int error=0;
    if (c->state==PENDING) error=-EALREADY;
    else if (c->state==COMPLETE) error=-EISCONN;
    else {
        int ready=md_control_observer_poll(&c->readiness);
        if (ready<0) error=ready;
        else { c->state=PENDING; c->result=c->error=0; }
    }
    pthread_mutex_unlock(&c->lock); return error;
}
void md_network_connection_complete(struct md_network_connection *c,int result) {
    if (!c) return;
    pthread_mutex_lock(&c->lock);
    if (c->state==PENDING) {
        c->result=result; c->error=result<0 ? -result : 0;
        c->state=result<0 ? FAILED : COMPLETE;
        if (md_control_changes_publish(&c->changes)) abort();
    }
    pthread_mutex_unlock(&c->lock);
}
void md_network_connection_reset(struct md_network_connection *c) {
    if (!c) return;
    pthread_mutex_lock(&c->lock);
    if (c->state!=NATIVE) {
        c->state=NATIVE; c->result=c->error=0;
        if (md_control_changes_publish(&c->changes)) abort();
    }
    pthread_mutex_unlock(&c->lock);
}
int md_network_connection_result(struct md_network_connection *c,int *wait) {
    if (wait) *wait=-1;
    if (!c) return 0;
    pthread_mutex_lock(&c->lock);
    int result=c->state==PENDING ? -EINPROGRESS : c->result;
    if (wait && c->state==PENDING) {
        int fd=md_control_observer_watch(&c->readiness);
        if (fd<0) result=fd; else *wait=fd;
    }
    pthread_mutex_unlock(&c->lock); return result;
}
int md_network_connection_finish(struct md_network_connection *c,struct md_control_observer *wait) {
    if (!c) return 0;
    pthread_mutex_lock(&c->lock);
    int result=c->result;
    /* Each completion or disconnect advances the generation. Only the first
     * transition to a terminal state belongs to this blocking connect. */
    if (wait && wait->changes && wait->generation!=c->changes.generation
            && (c->changes.generation!=wait->generation+1 || c->state==NATIVE || c->state==PENDING)) {
        result=-ECONNABORTED;
    } else if (c->state==PENDING) {
        result=-EINPROGRESS;
        if (wait && !wait->changes) {
            md_control_observer_open(wait,&c->changes);
            int fd=md_control_observer_watch(wait);
            if (fd<0) { md_control_observer_close(wait); result=fd; }
        }
    } else if (c->state==FAILED) c->error=0;
    pthread_mutex_unlock(&c->lock); return result;
}
void md_network_connection_unwatch(struct md_network_connection *c,struct md_control_observer *wait) {
    pthread_mutex_lock(&c->lock);
    md_control_observer_close(wait);
    pthread_mutex_unlock(&c->lock);
}
int md_network_connection_error(struct md_network_connection *c,int *value) {
    if (!c) return 0;
    pthread_mutex_lock(&c->lock);
    int failed=c->state==FAILED;
    if (failed) { *value=c->error; c->error=0; }
    pthread_mutex_unlock(&c->lock); return failed;
}
static long failed_mask(const struct md_network_connection *c) {
    return EPOLLIN|EPOLLOUT|EPOLLRDNORM|EPOLLWRNORM|EPOLLHUP|(c->error ? EPOLLERR : 0);
}
static long poll_value(void *context) {
    struct md_network_connection *c=context;
    pthread_mutex_lock(&c->lock);
    /* Only the level query supplies the native mask, never a wake hint. */
    struct epoll_event e;
    long result=0;
    if (c->state==FAILED) result=failed_mask(c);
    else if (c->state!=PENDING) {
        int count=epoll_wait(c->query,&e,1,0);
        if (count<0) result=-errno;
        else if (count) result=e.events;
    }
    pthread_mutex_unlock(&c->lock); return result;
}
static int poll_wait(void *context,long *mask,int *descriptor) {
    struct md_network_connection *c=context;
    pthread_mutex_lock(&c->lock);
    int result=c->state==NATIVE || c->state==COMPLETE;
    if (!result) {
        *mask=c->state==FAILED ? failed_mask(c) : 0;
        if (descriptor && c->state==PENDING) {
            int fd=md_control_observer_watch(&c->readiness);
            if (fd<0) result=fd; else *descriptor=fd;
        }
    }
    pthread_mutex_unlock(&c->lock); return result;
}
static int subscribe(void *context,int native,uint32_t events,struct md_control_file *out) {
    struct md_network_connection *c=context;
    if (native<0 || !out) return -EINVAL;
    /* Each observer drains its own edges. Ordinary MOD and one-shot rearm
     * change only the outer interest, so watch all supported native events.
     * Exclusive ADD is immutable and must use its exact kernel wake policy. */
    if (!(events&EPOLLEXCLUSIVE)) events=NATIVE_EVENTS;
    pthread_mutex_lock(&c->lock);
    int cold=c->readiness.wake<0;
    int fd=md_control_observer_watch(&c->readiness);
    int error=fd<0 ? fd : md_control_subscription(md_network_connection_readiness(c),native,fd,events,out);
    if (error && cold && fd>=0) {
        md_control_observer_close(&c->readiness);
        md_control_observer_open(&c->readiness,&c->changes);
    }
    pthread_mutex_unlock(&c->lock); return error;
}
static const struct md_control_file_ops operations={.poll=poll_value,.poll_subscribe=subscribe,
    .poll_wait=poll_wait};
struct md_control_file md_network_connection_readiness(struct md_network_connection *c) {
    return c ? (struct md_control_file){&operations,c} : (struct md_control_file){0};
}
