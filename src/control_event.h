#ifndef MD_CONTROL_EVENT_H
#define MD_CONTROL_EVENT_H
#include <stdint.h>

/* Embed a zero-initialized stream when its owner already serializes access.
 * The stream outlives its observers. Only watch() allocates a wakeup FD. */
struct md_control_changes {
    uint64_t generation;
    struct md_control_observer *first;
};
struct md_control_observer {
    struct md_control_changes *changes;
    struct md_control_observer *previous, *next;
    uint64_t generation;
    int wake;
};
int md_control_changes_publish(struct md_control_changes *);
void md_control_observer_open(struct md_control_observer *,struct md_control_changes *);
void md_control_observer_close(struct md_control_observer *);
int md_control_observer_watch(struct md_control_observer *);
int md_control_observer_poll(struct md_control_observer *);

/* Independently retained sources supply their own lock. Each open owns one
 * cursor; dup/fork retain that same cursor through its OFD. */
struct md_control_event;
struct md_control_cursor {
    struct md_control_event *source;
    struct md_control_observer observer;
};
struct md_control_event *md_control_event_new(void);
struct md_control_event *md_control_event_retain(struct md_control_event *);
void md_control_event_release(struct md_control_event *);
/* No allocation, task scan or callback into a consumer. */
int md_control_event_publish(struct md_control_event *);
void md_control_cursor_open(struct md_control_cursor *,struct md_control_event *);
void md_control_cursor_close(struct md_control_cursor *);
/* Borrowed nonblocking eventfd. Readiness is a hint, not the application mask.
 * Register it before checking the cursor to avoid check/subscribe races. */
int md_control_cursor_watch(struct md_control_cursor *);
/* One evaluation consumes all changes seen by this open, even when the caller
 * did not request the changed mask. This matches proc sysctl poll semantics. */
int md_control_cursor_poll(struct md_control_cursor *);
#endif
