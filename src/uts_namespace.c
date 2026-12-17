#include "uts_namespace.h"
#include "namespace_identity.h"
#include "control_event.h"
#include "uts_view.h"
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

struct md_uts_namespace {
    atomic_uint references;
    uint64_t inode;
    struct utsname names;
    struct md_user_namespace *owner;
    struct md_control_event *events[2];
    pthread_mutex_t lock;
    struct md_uts_subscription *subscribers;
};
static struct md_uts_namespace *create(const struct md_uts_namespace *source,struct md_user_namespace *owner) {
    struct md_uts_namespace *n=calloc(1,sizeof(*n));
    if (!n) return NULL;
    if (source) md_uts_namespace_read(source,&n->names);
    else if (uname(&n->names)) { int saved=errno; free(n); errno=saved; return NULL; }
    int error=md_namespace_identity_new(&n->inode);
    if (!error) error=-pthread_mutex_init(&n->lock,NULL);
    if (error) { free(n); errno=-error; return NULL; }
    atomic_init(&n->references,1);
    n->owner=md_user_namespace_retain(owner);
    for (unsigned i=0;i<2;++i) {
        n->events[i]=source ? md_control_event_retain(source->events[i]) : md_control_event_new();
        if (!n->events[i]) { int saved=errno; md_uts_namespace_release(n); errno=saved; return NULL; }
    }
    return n;
}
struct md_uts_namespace *md_uts_namespace_new(void) {
    return create(NULL,NULL);
}
struct md_uts_namespace *md_uts_namespace_retain(struct md_uts_namespace *n) {
    if (n) atomic_fetch_add_explicit(&n->references,1,memory_order_relaxed);
    return n;
}
struct md_uts_namespace *md_uts_namespace_copy(const struct md_uts_namespace *n, struct md_user_namespace *owner) {
    if (!n) { errno=EINVAL; return NULL; }
    return create(n,owner);
}
void md_uts_namespace_release(struct md_uts_namespace *n) {
    if (n && atomic_fetch_sub_explicit(&n->references,1,memory_order_acq_rel)==1) {
        for (unsigned i=0;i<2;++i) md_control_event_release(n->events[i]);
        pthread_mutex_destroy(&n->lock);
        md_user_namespace_release(n->owner); free(n);
    }
}
struct md_control_event *md_uts_namespace_event(const struct md_uts_namespace *n,int domain) {
    return n ? n->events[!!domain] : NULL;
}
const struct md_user_namespace *md_uts_namespace_owner(const struct md_uts_namespace *n) { return n->owner; }
uint64_t md_uts_namespace_inode(const struct md_uts_namespace *n) { return n->inode; }
void md_uts_namespace_read(const struct md_uts_namespace *n, struct utsname *names) {
    pthread_mutex_lock((pthread_mutex_t *)&n->lock);
    *names=n->names;
    pthread_mutex_unlock((pthread_mutex_t *)&n->lock);
}
int md_uts_namespace_set_suffix(struct md_uts_namespace *n,int domain,uint64_t offset,
        const void *name,size_t size) {
    if (!n) return -EINVAL;
    pthread_mutex_lock(&n->lock);
    char *target=domain ? n->names.domainname : n->names.nodename;
    if (offset && offset>strlen(target)) {
        pthread_mutex_unlock(&n->lock); return 0;
    }
    size_t available=sizeof(n->names.nodename)-(size_t)offset;
    if (size>=available) size=available-1;
    if (size) memcpy(target+offset,name,size);
    memset(target+offset+size,0,available-size);
    for (struct md_uts_subscription *s=n->subscribers;s;s=s->next)
        md_uts_view_publish(s->view,&n->names);
    pthread_mutex_unlock(&n->lock);
    int error=md_control_event_publish(n->events[!!domain]);
    return error ? error : 1;
}
int md_uts_namespace_set(struct md_uts_namespace *n,int domain,const void *name,size_t size) {
    if (size>=sizeof(n->names.nodename)) return -EINVAL;
    int result=md_uts_namespace_set_suffix(n,domain,0,name,size);
    return result<0 ? result : 0;
}
void md_uts_namespace_unsubscribe(struct md_uts_subscription *s) {
    struct md_uts_namespace *n=s->owner;
    if (!n) return;
    pthread_mutex_lock(&n->lock);
    struct md_uts_subscription **at=&n->subscribers;
    while (*at && *at!=s) at=&(*at)->next;
    if (*at) *at=s->next;
    atomic_fetch_or_explicit(&s->view->sequence,1,memory_order_release);
    *s=(struct md_uts_subscription){0};
    pthread_mutex_unlock(&n->lock);
    md_uts_namespace_release(n);
}
void md_uts_namespace_subscribe(struct md_uts_namespace *n,struct md_uts_subscription *s,struct md_uts_view *view) {
    if (s->owner==n && s->view==view) return;
    md_uts_namespace_unsubscribe(s);
    if (!n || !view) return;
    pthread_mutex_lock(&n->lock);
    *s=(struct md_uts_subscription){.owner=md_uts_namespace_retain(n),.next=n->subscribers,.view=view};
    n->subscribers=s;
    md_uts_view_publish(view,&n->names);
    pthread_mutex_unlock(&n->lock);
}
