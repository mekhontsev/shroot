#ifndef MD_NAMESPACE_INTERNAL_H
#define MD_NAMESPACE_INTERNAL_H
#include "namespace.h"
#include "fs_rpc.h"

/* Keep retained objects separate from the entire range of guest dirfd values. */
struct md_namespace_operand { int descriptor; struct md_fs_task_capture capture; const char *object; };
static inline struct md_namespace_operand md_namespace_descriptor(int fd) {
    return (struct md_namespace_operand){.descriptor=fd};
}
static inline void md_namespace_set_operand(struct md_fs_request *q,unsigned i,struct md_namespace_operand operand) {
    q->directory[i]=operand.descriptor;
    q->capture[i]=operand.capture;
    q->object[i]=operand.object;
}

/* Paths are adapter-owned; other syscall pointers are validated when used. */
/* Use route only when consuming an explicit MD_FS_HOST_PATH or MD_FS_HOST_FD
 * handoff. Other callers receive a terminal errno from request. */
long md_namespace_route(const struct md_fs *, struct md_fs_request *, struct md_fs_response *);
long md_namespace_request(const struct md_fs *, struct md_fs_request *, struct md_fs_response *);
long md_namespace_open_result(struct md_fs_result *, int flags);
long md_namespace_creation_mode(const struct md_fs *, unsigned);
long md_namespace_relative_mount(const struct md_fs *, int, char *);
long md_namespace_native_descriptor(int);
long md_namespace_native_statx(const struct md_fs *, const unsigned long *);
struct md_statx;
long md_namespace_native_statx_result(const struct md_fs *, const unsigned long *, struct md_statx *);
long md_namespace_host_open_resolved(const struct md_fs *,int,const char *,const char *,const struct open_how *,uint64_t);
long md_namespace_memory_open(pid_t,long,const unsigned long *);
long md_namespace_proc_link_metadata(long,const unsigned long *,const char *,uint64_t);
int md_namespace_proc_borrow(const struct md_proc_path *, int *);
long md_namespace_mount(const struct md_fs *, long, const unsigned long *);
long md_namespace_mount_fd(const struct md_fs *, long, const unsigned long *);
long md_namespace_bpf(const struct md_fs *,const unsigned long *);
long md_namespace_landlock(const struct md_fs *,long,const unsigned long *);
long md_namespace_paths_request(const struct md_fs *,struct md_fs_request *);
long md_namespace_paths_resolve(const struct md_fs *,const struct md_fs_request *,struct md_fs_response *);
long md_namespace_xattr(const struct md_fs *, long, struct md_namespace_operand, const char *, const unsigned long *);
long md_namespace_proc_reopen(const struct md_fs *, int, int flags);
long md_namespace_path_call(const struct md_fs *, long, const unsigned long *, struct md_namespace_operand, const char *);
long md_namespace_host_call(const struct md_fs *, const char *, long, const unsigned long *,
                            unsigned, const char *, uint64_t proc_namespace);
#endif
