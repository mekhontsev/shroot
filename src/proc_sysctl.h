#ifndef MD_PROC_SYSCTL_H
#define MD_PROC_SYSCTL_H
#include "proc_file.h"
#include "sysctl_value.h"
#include <sys/utsname.h>

static inline int md_proc_sysctl_inotify(enum md_proc_file_kind kind) {
    return kind>=MD_PROC_FILE_INOTIFY_INSTANCES && kind<=MD_PROC_FILE_INOTIFY_QUEUE;
}
/* Both ends validate the same retained prefix. The original byte count is
 * still needed for the parser's size check and the resulting file offset. */
static inline size_t md_proc_sysctl_input(enum md_proc_file_kind kind,size_t length) {
    size_t limit=md_proc_sysctl_inotify(kind) ? MD_SYSCTL_UINT_MAX_BYTES
        : sizeof(((struct utsname *)0)->nodename)-1;
    return length<limit ? length : limit;
}
const char *md_proc_sysctl_name(enum md_proc_file_kind);
const char *md_proc_sysctl_directory(enum md_proc_file_kind);
int md_proc_sysctl_stat(enum md_proc_file_kind,struct stat *);
struct md_control_file md_proc_sysctl_new(enum md_proc_file_kind,struct md_fs_anchor *,
    const struct md_uts_namespace *);
enum md_proc_file_kind md_proc_sysctl_kind(const struct md_control_file_ops *,void *);
int md_proc_sysctl_access(enum md_proc_file_kind, const struct md_identity *, unsigned mode, int effective);
long md_proc_sysctl_read(const struct md_uts_namespace *, enum md_proc_file_kind,
    void *, size_t, int64_t);
long md_proc_sysctl_write(struct md_uts_namespace *, enum md_proc_file_kind,
    const struct md_identity *, const void *, size_t, int64_t *);
#endif
