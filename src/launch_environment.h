#ifndef MD_LAUNCH_ENVIRONMENT_H
#define MD_LAUNCH_ENVIRONMENT_H
#include "arguments.h"
#include <linux/limits.h>

struct md_launch_environment {
    char home[PATH_MAX + 8];
    char user[1040], logname[1040];
    struct md_arguments entries;
};
long md_launch_environment(struct md_launch_environment *, const char *home, const char *user,
    char **inherited, char **overrides, size_t count, const char *path_prefix);
#endif
