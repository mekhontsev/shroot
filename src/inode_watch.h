#ifndef MD_INODE_WATCH_H
#define MD_INODE_WATCH_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
struct md_inode_store;
struct mdi_node;
struct md_fd_object;
struct stat;
struct md_watch_source;
/* Launch-local global sysctl, sampled by each newly created instance. */
unsigned md_inode_watch_queue_limit(void);
int md_inode_watch_set_queue_limit(unsigned);
/* Namespace-worker owned. Descriptors are borrowed; identity is verified from
 * the retained kernel object, never a guest descriptor number. */
/* Opening may also return an owned descriptor annotation. Lookup borrows
 * the same annotation while the worker holds the received reader. */
int md_inode_watch_open(struct md_inode_store *, int flags, struct md_fd_object **);
static inline int md_inode_watch_create(struct md_inode_store *s, int flags) {
    return md_inode_watch_open(s,flags,NULL);
}
struct md_fd_object *md_inode_watch_object(struct md_inode_store *, int instance);
int md_inode_watch_add(struct md_inode_store *, int instance, int object, unsigned mask);
/* Install the shared native subscription on a retained object descriptor. */
int md_inode_watch_native_pin(int native,int object,unsigned lookup);
int md_inode_watch_add_path(struct md_inode_store *,int instance,int directory,const char *path,unsigned mask);
/* Borrow the mount walk's selection under its read gate. Pump the launch
 * before entering the walk, never across independently locked stores. */
int md_inode_watch_add_node(struct md_inode_store *owner,struct md_inode_store *selected,
        int instance,const struct mdi_node *,unsigned mask);
int md_inode_watch_add_native(struct md_inode_store *,int instance,int parent,const char *name,unsigned mask);
int md_inode_watch_add_from(struct md_inode_store *owner, struct md_inode_store *source,
        int instance, int object, unsigned mask);
int md_inode_watch_add_provider(struct md_inode_store *,int instance,struct md_watch_source *,
        uint64_t object,unsigned mode,unsigned mask);
int md_inode_watch_add_backed_provider(struct md_inode_store *,int instance,struct md_watch_source *,
        uint64_t object,unsigned mode,unsigned mask,int carrier,unsigned provider_events);
int md_inode_watch_remove(struct md_inode_store *, int instance, int wd);
static inline int md_inode_watch_contains(struct md_inode_store *s, int instance) {
    return md_inode_watch_object(s,instance)!=NULL;
}
ssize_t md_inode_watch_bytes(struct md_inode_store *, int instance);
enum md_watch_query { MD_WATCH_INSTANCE, MD_WATCH_BYTES, MD_WATCH_READABLE };
/* Observe a retained FD or its authenticated stat while the caller keeps it
 * open. Return 0 for an unrelated object, 1 for a watch, or a source error. */
int md_inode_watch_query(struct md_inode_store *,int fd,const struct stat *,enum md_watch_query,int64_t *value);
/* Positive bytes own a lease. Zero identifies an unrelated description. */
ssize_t md_inode_watch_reserve(struct md_inode_store *, int instance, void *, size_t);
int md_inode_watch_complete(struct md_inode_store *, int instance, int delivered);
ssize_t md_inode_watch_read(struct md_inode_store *, int instance, void *, size_t,
        int (*deliver)(void *, const void *, size_t), void *);
int md_inode_watch_pollfd(struct md_inode_store *);
int md_inode_watch_pump(struct md_inode_store *);
void md_inode_watch_close(struct md_inode_store *);
#endif
