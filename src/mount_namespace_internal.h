#ifndef MD_MOUNT_NAMESPACE_INTERNAL_H
#define MD_MOUNT_NAMESPACE_INTERNAL_H
#include "mount_namespace.h"
#include "mount_instance.h"
#include <pthread.h>
#include <stdatomic.h>

/* Namespace copies share only the backing pins, never mount instances.
 * The index is weak: the last pin can outlive the last family membership. */
struct md_mount_family {
    pthread_mutex_t lock;
    unsigned count, pins;
    struct md_mount_namespace *first;
    struct md_resource_wakeup *wakeup;
    atomic_int collect;
    struct md_mount_endpoint **index;
};
void md_mount_family_unlock_after_drop(struct md_mount_family *);
/* Only while holding the family lock: a final release may already be
 * waiting to unlink this weak member. */
int md_mount_member_acquire(struct md_mount_namespace *);

struct md_mount_namespace {
    atomic_uint refs;
    atomic_int managed_paths;
    atomic_int detached_mounts;
    uint64_t inode;
    struct md_user_namespace *owner;
    unsigned shm_id;
    struct md_view_mount base;
    struct md_view_mount *root;
    struct md_fs_mounts *tree;
    struct md_mount_identity *native_ids;
    struct md_native_mounts *native_mounts;
    struct md_mount_graph *graph;
    struct md_mount_family *family;
    struct md_mount_namespace *family_next;
    pthread_mutex_t tables_lock;
    struct md_mount_table_file *tables;
    /* Weak membership: each FS context retains the view, not vice versa.
     * Fork publication and root relocation share this short lifecycle lock. */
    pthread_mutex_t domains_lock;
    struct md_guest_domain *domains;
};
#endif
