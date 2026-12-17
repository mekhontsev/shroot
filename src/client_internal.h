#ifndef SHROOT_CLIENT_INTERNAL_H
#define SHROOT_CLIENT_INTERNAL_H
#include "shroot.h"

struct shroot_context { char *worker; };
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
