#ifndef MD_PROC_PATHS_H
#define MD_PROC_PATHS_H
#include <stddef.h>
#include <stdint.h>
#include "network_parameter.h"

enum md_proc_kind { MD_PROC_NONE, MD_PROC_FD, MD_PROC_FDINFO, MD_PROC_CWD, MD_PROC_ROOT, MD_PROC_EXE,
                    MD_PROC_CMDLINE, MD_PROC_AUXV, MD_PROC_FOREIGN, MD_PROC_MOUNTS, MD_PROC_MOUNTINFO,
                    MD_PROC_UID_MAP, MD_PROC_GID_MAP, MD_PROC_SETGROUPS,
                    MD_PROC_HOSTNAME, MD_PROC_DOMAINNAME, MD_PROC_OSTYPE,
                    MD_PROC_OSRELEASE, MD_PROC_VERSION,
                    MD_PROC_OVERFLOWUID, MD_PROC_OVERFLOWGID, MD_PROC_CAP_LAST,
                    MD_PROC_NR_OPEN, MD_PROC_PID_MAX,
                    MD_PROC_INOTIFY_INSTANCES, MD_PROC_INOTIFY_WATCHES, MD_PROC_INOTIFY_QUEUE,
                    MD_PROC_NS_USER, MD_PROC_NS_MOUNT, MD_PROC_NS_UTS, MD_PROC_NS_IPC,
                    MD_PROC_NS_PID, MD_PROC_NS_PID_CHILDREN, MD_PROC_NS_NETWORK, MD_PROC_NS_CGROUP,
                    MD_PROC_NS_DIRECTORY,
                    MD_PROC_PROCESS_DIRECTORY,
                    MD_PROC_STATUS, MD_PROC_STAT, MD_PROC_LIMITS,
                    MD_PROC_CGROUP,
                    MD_PROC_OOM_SCORE_ADJ, MD_PROC_OOM_ADJ,
                    MD_PROC_IO, MD_PROC_WCHAN, MD_PROC_SYSCALL, MD_PROC_STACK,
                    MD_PROC_NS_UNSUPPORTED,
                    MD_PROC_NET_SYSCTL_FIRST,
                    MD_PROC_NET_SYSCTL_LAST=MD_PROC_NET_SYSCTL_FIRST+MD_NET_PARAMETER_COUNT-1,
                    MD_PROC_MEMORY, MD_PROC_MAX_USER_NAMESPACES,
                    MD_PROC_NET_TCP, MD_PROC_NET_TCP6, MD_PROC_NET_UDP, MD_PROC_NET_UDP6, MD_PROC_NET_IF_INET6,
                    MD_PROC_NET_ROUTE, MD_PROC_NET_ROUTE6,
                    MD_PROC_DEVICES, MD_PROC_FILESYSTEMS, MD_PROC_SWAPS, MD_PROC_KERNEL_CMDLINE,
                    MD_PROC_DISKSTATS, MD_PROC_MODULES, MD_PROC_CGROUPS,
                    MD_PROC_KERNEL_POLICY, MD_PROC_UPTIME, MD_PROC_SYSTEM_STAT };
static inline int md_proc_host_sample(enum md_proc_kind kind) {
    return kind==MD_PROC_UPTIME || kind==MD_PROC_SYSTEM_STAT;
}
/* One root catalogue for lookup, mount population and directory identity. */
enum { MD_PROC_CATALOGUE_COUNT=MD_PROC_CGROUPS-MD_PROC_DEVICES+1 };
extern const char *const md_proc_catalogue_names[MD_PROC_CATALOGUE_COUNT];
static inline int md_proc_catalogue(enum md_proc_kind kind) {
    return kind>=MD_PROC_DEVICES && kind<=MD_PROC_CGROUPS;
}
/* Unmanaged tasks keep native read/metadata admission for these proc nodes. */
static inline int md_proc_native_task(enum md_proc_kind kind) {
    return kind==MD_PROC_PROCESS_DIRECTORY || kind==MD_PROC_STATUS || kind==MD_PROC_STAT
        || kind==MD_PROC_LIMITS || kind==MD_PROC_CGROUP || kind==MD_PROC_OOM_SCORE_ADJ || kind==MD_PROC_OOM_ADJ
        || (kind>=MD_PROC_IO && kind<=MD_PROC_STACK);
}
static inline int md_proc_network_table(enum md_proc_kind kind) {
    return kind>=MD_PROC_NET_TCP && kind<=MD_PROC_NET_ROUTE6;
}
/* The path classifier and the native counter reader use the same names. */
static inline const char *md_proc_network_name(enum md_proc_kind kind) {
    switch (kind) {
    case MD_PROC_NET_TCP: return "tcp";
    case MD_PROC_NET_TCP6: return "tcp6";
    case MD_PROC_NET_UDP: return "udp";
    case MD_PROC_NET_UDP6: return "udp6";
    case MD_PROC_NET_IF_INET6: return "if_inet6";
    case MD_PROC_NET_ROUTE: return "route";
    case MD_PROC_NET_ROUTE6: return "ipv6_route";
    default: return NULL;
    }
}
struct md_proc_net_leaf { const char *name; enum md_network_parameter parameter; };
struct md_proc_net_branch {
    const char *name;
    const struct md_proc_net_leaf *global,*interface;
};
extern const struct md_proc_net_branch md_proc_net_branches[];
static inline int md_proc_network_sysctl(enum md_proc_kind kind) {
    return kind>=MD_PROC_NET_SYSCTL_FIRST && kind<=MD_PROC_NET_SYSCTL_LAST;
}
static inline int md_proc_network_control(enum md_proc_kind kind) {
    return md_proc_network_sysctl(kind) || md_proc_network_table(kind);
}
static inline enum md_network_parameter md_proc_network_parameter(enum md_proc_kind kind) {
    return (enum md_network_parameter)(kind-MD_PROC_NET_SYSCTL_FIRST);
}
static inline int md_proc_network_interface(enum md_proc_kind kind) {
    return md_proc_network_sysctl(kind) && md_network_scoped(md_proc_network_parameter(kind));
}
/* Terminal proc objects, never directories or magic links. A mounted proc
 * walker resolves their entire path; a remaining suffix is always ENOTDIR. */
static inline int md_proc_regular(enum md_proc_kind kind) {
    return (kind>=MD_PROC_UID_MAP && kind<=MD_PROC_INOTIFY_QUEUE)
        || (kind>=MD_PROC_STATUS && kind<=MD_PROC_STACK)
        || md_proc_network_control(kind) || kind==MD_PROC_MAX_USER_NAMESPACES || md_proc_catalogue(kind) || kind==MD_PROC_KERNEL_POLICY
        || kind==MD_PROC_FDINFO || kind==MD_PROC_CMDLINE || kind==MD_PROC_AUXV
        || kind==MD_PROC_MOUNTS || kind==MD_PROC_MOUNTINFO;
}
struct md_proc_path {
    enum md_proc_kind kind;
    size_t anchor_length;
    const char *tail;
    int ordinary_link;
    int process;
    int descriptor;
    unsigned parameter;
    enum md_proc_kind foreign_kind;
    char interface[16];
};
/* Object classification is independent of which task must authorize access. */
static inline enum md_proc_kind md_proc_target_kind(const struct md_proc_path *path) {
    return path->kind==MD_PROC_FOREIGN ? path->foreign_kind : path->kind;
}
static inline int md_proc_path_anchor(enum md_proc_kind kind) {
    return kind==MD_PROC_FD || kind==MD_PROC_CWD || kind==MD_PROC_ROOT;
}
static inline int md_proc_object_link(enum md_proc_kind kind) {
    return md_proc_path_anchor(kind) || kind==MD_PROC_EXE;
}
static inline int md_proc_magic_link(enum md_proc_kind kind) {
    return md_proc_object_link(kind)
        || (kind>=MD_PROC_NS_USER && kind<=MD_PROC_NS_CGROUP) || kind==MD_PROC_NS_UNSUPPORTED;
}
/* These regular inodes belong to procfs even when their data is task-affine. */
static inline int md_proc_task_data_inode(enum md_proc_kind kind) {
    return kind==MD_PROC_MEMORY || kind==MD_PROC_AUXV || kind==MD_PROC_CMDLINE;
}
/* O_PATH|O_NOFOLLOW observes only a public dentry. Reading a magic-link
 * target or its contents still requires the separate process access check. */
static inline int md_proc_public_task_dentry(struct md_proc_path path) {
    enum md_proc_kind kind=md_proc_target_kind(&path);
    return path.process>0 && path.tail && !*path.tail
        && (kind==MD_PROC_PROCESS_DIRECTORY || kind==MD_PROC_EXE
            || kind==MD_PROC_CWD || kind==MD_PROC_ROOT || md_proc_task_data_inode(kind));
}
int md_host_path(const char *);
/* Classifies adapter-owned absolute strings, without resolving guest symlinks. */
struct md_proc_path md_proc_path(const char *);
struct md_proc_path md_proc_path_for(const char *, int tid, int tgid);
/* Pin thread-self to the requesting task before delegating a kernel lookup. */
int md_proc_task_path(const char *, char *, size_t);
/* An image belongs to one address space, not to the syscall transport. */
struct md_process_image {
    const void *arguments;
    size_t argument_bytes;
    size_t environment_bytes;
    unsigned char auxv[4096];
    size_t auxv_bytes;
    char executable_object[33];
    const char *executable_path;
};
void md_proc_image_init(struct md_process_image *, const void *arguments, size_t argument_bytes, size_t environment_bytes,
        const void *auxv, size_t auxv_bytes);
struct md_fs;
long md_proc_executable_open(const struct md_fs *, const char *path, int flags);
long md_proc_image_open(const struct md_fs *, enum md_proc_kind, int flags);
long md_proc_image_capture(int, enum md_proc_kind, int flags);
long md_proc_executable_capture(const struct md_fs *,int process,int flags);
#endif
