#ifndef MD_PROC_NAMESPACE_H
#define MD_PROC_NAMESPACE_H
#include "user_namespace.h"
#include "control_file.h"
#include <sys/stat.h>

enum md_namespace_kind { MD_NAMESPACE_USER, MD_NAMESPACE_MOUNT, MD_NAMESPACE_UTS, MD_NAMESPACE_IPC,
    MD_NAMESPACE_PID, MD_NAMESPACE_PID_CHILDREN, MD_NAMESPACE_NETWORK, MD_NAMESPACE_CGROUP };
struct md_task_resources;
struct md_namespace_reference {
    enum md_namespace_kind kind;
    union {
        struct md_user_namespace *user;
        struct md_mount_namespace *mount;
        struct md_uts_namespace *uts;
        struct md_ipc_namespace *ipc;
        struct md_pid_namespace *pid;
        struct md_network_namespace *network;
        struct md_cgroup_namespace *cgroup;
    } value;
};
/* Borrow only during selection. A namespace file or pending join retains the
 * selected resource independently of the task's next membership change. */
int md_namespace_borrow(enum md_namespace_kind, const struct md_task_resources *,
    struct md_user_namespace *, struct md_namespace_reference *);
int md_namespace_native(enum md_namespace_kind,const struct md_task_resources *);
void md_namespace_reference_release(struct md_namespace_reference *);
void md_namespace_reference_stat(const struct md_namespace_reference *, struct stat *);
unsigned long md_namespace_reference_type(const struct md_namespace_reference *);
const struct md_user_namespace *md_namespace_reference_owner(const struct md_namespace_reference *);
/* Captures a related user namespace only when it is inside the caller's view.
 * The initial user namespace has no parent. Output owns its reference. */
int md_namespace_reference_related(const struct md_namespace_reference *,
    const struct md_user_namespace *caller, const struct md_pid_namespace *,
    int parent, struct md_namespace_reference *);
/* Owned, unplaced nsfs provider; at() binds an open to its mount origin. */
struct md_control_file md_namespace_file_new(const struct md_namespace_reference *);
#endif
