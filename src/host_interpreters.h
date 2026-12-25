#ifndef MD_HOST_INTERPRETERS_H
#define MD_HOST_INTERPRETERS_H
#include "launch_options.h"
#include "shroot.h"
#include <linux/limits.h>

/* The strings belong to launch argv. Re-emit the rules, never the caller's
 * environment, when a descendant replaces its image. */
#define MD_INTERPRETER_OPTION "--interpreter"
struct md_interpreters {
    unsigned count;
    struct shroot_interpreter entries[SHROOT_INTERPRETER_LIMIT];
};
static inline const char *md_interpreter_find(const struct md_interpreters *map,const char *name) {
    for (unsigned i=0;i<map->count;++i)
        if (md_launch_equal(name,map->entries[i].requested)) return map->entries[i].loader;
    return NULL;
}
static inline int md_interpreter_path(const char *path) {
    if (!path || *path!='/' || !path[1]) return -EINVAL;
    for (unsigned i=1;i<PATH_MAX;++i) if (!path[i]) return 0;
    return -ENAMETOOLONG;
}
static inline int md_interpreter_add(struct md_interpreters *map,const char *requested,const char *loader) {
    if (map->count==SHROOT_INTERPRETER_LIMIT) return -E2BIG;
    int r=md_interpreter_path(requested);
    if (!r) r=md_interpreter_path(loader);
    if (r) return r;
    if (md_interpreter_find(map,requested)) return -EINVAL;
    map->entries[map->count++]=(struct shroot_interpreter){requested,loader};
    return 0;
}
#endif
