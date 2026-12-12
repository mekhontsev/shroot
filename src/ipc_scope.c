#include "ipc_scope.h"
#include "fd_bundle.h"
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

int md_ipc_scope_pin(struct md_ipc_scope *s) {
    int current=atomic_load_explicit(&s->pin,memory_order_acquire);
    if (current>=0) return current;
    const int rights[]={s->lease,s->root};
    int pin=-1, error=md_fd_bundle_pack(rights,2,&pin);
    if (error) return error;
    if (atomic_compare_exchange_strong_explicit(&s->pin,&current,pin,
            memory_order_acq_rel,memory_order_acquire)) return pin;
    close(pin); return current;
}
void md_ipc_scope_release(struct md_ipc_scope *s) {
    if (!s || atomic_fetch_sub_explicit(&s->refs,1,memory_order_acq_rel)!=1) return;
    int pin=atomic_load_explicit(&s->pin,memory_order_relaxed);
    if (pin>=0) close(pin);
    if (s->lease>=0) close(s->lease);
    if (s->root>=0) close(s->root);
    free(s);
}
void md_ipc_binding_release(struct md_ipc_binding *b) {
    if (!b) return;
    md_ipc_scope_release(b->scope); *b=(struct md_ipc_binding){0};
}
int md_ipc_binding_copy(struct md_ipc_binding *out, const struct md_ipc_binding *source) {
    if (!out || out->scope || !source || !source->scope || source->connection.side>1) return -EINVAL;
    atomic_fetch_add_explicit(&source->scope->refs,1,memory_order_relaxed);
    *out=*source; return 0;
}
int md_ipc_binding_same_scope(const struct md_ipc_binding *a, const struct md_ipc_binding *b) {
    return a && b && a->scope && b->scope && a->scope->device==b->scope->device
        && a->scope->inode==b->scope->inode;
}
