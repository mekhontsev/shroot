#ifndef MD_PRIVATE_STAGE_H
#define MD_PRIVATE_STAGE_H
#include "hex_id.h"
#include <limits.h>
#include <string.h>
#include <sys/stat.h>

/* The caller holds the parent lock across collection, creation and lease
 * acquisition. The returned, locked directory FD takes over from that lock. */
static inline int md_stage_name(const char *name, const char *prefix) {
    size_t n=strlen(prefix);
    return !strncmp(name,prefix,n) && md_hex_id(name+n);
}
int md_stage_owned(int fd, struct stat *st);
int md_stage_collect(int parent, const char *prefix);
int md_stage_create(int parent, const char *prefix, int lease, char name[NAME_MAX+1], struct stat *identity);
#endif
