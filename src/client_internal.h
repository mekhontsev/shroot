#ifndef SHROOT_CLIENT_INTERNAL_H
#define SHROOT_CLIENT_INTERNAL_H
#include "shroot.h"
#include "host_interpreters.h"

#define SHROOT_IMAGE_WORKER "libshroot_guest_image.so"
#define SHROOT_NATIVE_WORKER "libshroot_guest_native.so"
#define SHROOT_SUPERVISOR "libshroot_guest_supervisor.so"
#define SHROOT_BOOTSTRAP "libshroot_guest_bootstrap.so"
static inline const char *shroot_host_worker(enum md_host_mode mode) {
    return mode==MD_HOST_NONE ? SHROOT_NATIVE_WORKER : SHROOT_SUPERVISOR;
}
struct shroot_host_paths { char *worker, *bootstrap; enum md_host_mode mode; };
int shroot_host_paths(const char *directory,enum md_host_mode,struct shroot_host_paths *);
int shroot_host_exec(const struct shroot_host_paths *,const struct md_interpreters *,
    const char *program,const char *const argv[]);
struct shroot_context { char *directory, *worker; };
int shroot_worker_path(const char *directory, const char *name, char **out);
struct shroot_store { shroot_context *context; char *path; };
struct shroot_library { shroot_context *context; char *path; };
struct shroot_arguments {
    const char **values;
    const char *local[32];
    size_t count, capacity;
    int error, launch;
    const int *owner_fds;
    size_t owner_fd_count;
    char (*owner_names)[12];
};
void shroot_argument(struct shroot_arguments *, const char *);
void shroot_option(struct shroot_arguments *, const char *, const char *);
void shroot_launch_owners(struct shroot_arguments *,const int *,size_t);
int shroot_client_start(shroot_context *, struct shroot_arguments *, const struct shroot_io *, shroot_job **);

#endif
