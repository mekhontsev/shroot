#define _GNU_SOURCE
#include "control_event.h"
#include "event_signal.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/eventfd.h>

struct md_control_event {
    atomic_uint references;
    pthread_mutex_t lock;
    struct md_control_changes changes;
};
struct md_control_event *md_control_event_new(void) {
    struct md_control_event *s=calloc(1,sizeof(*s));
    if (!s) return NULL;
    int error=pthread_mutex_init(&s->lock,NULL);
    if (error) { free(s); errno=error; return NULL; }
    atomic_init(&s->references,1);
    return s;
}
struct md_control_event *md_control_event_retain(struct md_control_event *s) {
    if (s) atomic_fetch_add_explicit(&s->references,1,memory_order_relaxed);
    return s;
}
void md_control_event_release(struct md_control_event *s) {
    if (!s || atomic_fetch_sub_explicit(&s->references,1,memory_order_acq_rel)!=1) return;
    pthread_mutex_destroy(&s->lock);
    free(s);
}
int md_control_changes_publish(struct md_control_changes *s) {
    uint64_t previous=s->generation++;
    int error=0;
    for (struct md_control_observer *c=s->first;c;c=c->next) {
        if (c->generation!=previous) continue;
        int r=md_event_signal(c->wake);
        if (r && !error) error=r;
    }
    return error;
}
void md_control_observer_open(struct md_control_observer *c,struct md_control_changes *s) {
    *c=(struct md_control_observer){.changes=s,.generation=s->generation,.wake=-1};
}
static int detach(struct md_control_observer *c) {
    int fd=c->wake;
    if (fd>=0) {
        if (c->previous) c->previous->next=c->next; else c->changes->first=c->next;
        if (c->next) c->next->previous=c->previous;
    }
    *c=(struct md_control_observer){.wake=-1};
    return fd;
}
void md_control_observer_close(struct md_control_observer *c) {
    int fd=detach(c);
    if (fd>=0) close(fd);
}
int md_control_observer_watch(struct md_control_observer *c) {
    if (c->wake>=0) return c->wake;
    struct md_control_changes *s=c->changes;
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    if (fd<0) return -errno;
    if (c->generation!=s->generation) {
        int error=md_event_signal(fd);
        if (error) { close(fd); return error; }
    }
    c->wake=fd; c->next=s->first;
    if (s->first) s->first->previous=c;
    s->first=c;
    return fd;
}
int md_control_observer_poll(struct md_control_observer *c) {
    if (c->generation==c->changes->generation) return 0;
    int error=c->wake<0 ? 0 : md_event_acknowledge(c->wake);
    if (error) return error;
    c->generation=c->changes->generation;
    return 1;
}

int md_control_event_publish(struct md_control_event *s) {
    if (!s) return -EINVAL;
    pthread_mutex_lock(&s->lock);
    int error=md_control_changes_publish(&s->changes);
    pthread_mutex_unlock(&s->lock);
    return error;
}
void md_control_cursor_open(struct md_control_cursor *c,struct md_control_event *s) {
    c->source=md_control_event_retain(s);
    if (!s) {
        c->observer=(struct md_control_observer){.wake=-1};
        return;
    }
    pthread_mutex_lock(&s->lock);
    md_control_observer_open(&c->observer,&s->changes);
    pthread_mutex_unlock(&s->lock);
}
void md_control_cursor_close(struct md_control_cursor *c) {
    struct md_control_event *s=c->source;
    if (!s) return;
    pthread_mutex_lock(&s->lock);
    int fd=detach(&c->observer);
    c->source=NULL;
    pthread_mutex_unlock(&s->lock);
    if (fd>=0) close(fd);
    md_control_event_release(s);
}
int md_control_cursor_watch(struct md_control_cursor *c) {
    struct md_control_event *s=c->source;
    if (!s) return -EINVAL;
    pthread_mutex_lock(&s->lock);
    int fd=md_control_observer_watch(&c->observer);
    pthread_mutex_unlock(&s->lock);
    return fd;
}
int md_control_cursor_poll(struct md_control_cursor *c) {
    struct md_control_event *s=c->source;
    if (!s) return -EINVAL;
    pthread_mutex_lock(&s->lock);
    int changed=md_control_observer_poll(&c->observer);
    pthread_mutex_unlock(&s->lock);
    return changed;
}
