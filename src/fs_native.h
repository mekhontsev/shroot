#ifndef MD_FS_NATIVE_H
#define MD_FS_NATIVE_H
#include "fs_engine.h"
struct md_inode_boundary;
struct md_proc_path;
ssize_t md_fs_native_pinned_link(struct md_filesystem *,const struct md_proc_path *,int,void *,size_t);
/* Only after logical resolution and access checks. Task-relative or virtual
 * objects keep MD_FS_HOST_PATH or -EXDEV for their existing owner. */
void md_fs_native_boundary(struct md_filesystem *, const struct md_inode_boundary *,
        const struct md_fs_request *, struct md_fs_result *, const struct md_fs_output *);
void md_fs_native_descriptor(struct md_filesystem *, const struct md_fs_request *, struct md_fs_result *,
        const struct md_fs_output *);
void md_fs_native_reopen(struct md_filesystem *, const struct md_fs_request *, struct md_fs_result *,
        const struct md_fs_output *);
/* Worker-side addressed send: either a logical endpoint name or an owned
 * native pin. A proc magic link is an operand, never the final host path. */
struct md_socket_path_wait;
int md_fs_socket_ready(const struct md_socket_path_wait *);
void md_fs_socket_cancel(struct md_socket_path_wait *);
void md_fs_socket_destination(struct md_fs_context *,const char *,struct md_fs_result *,char *,size_t,
    struct md_socket_path_wait **);
typedef ssize_t (*md_fs_directory_reader)(void *, int, void *, size_t);
void md_fs_directory_seek(const struct md_fs_request *,struct md_fs_result *);
void md_fs_directory_read(const struct md_fs_request *, struct md_fs_result *,
        const struct md_fs_output *, md_fs_directory_reader, void *);
#endif
