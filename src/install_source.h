#ifndef MD_INSTALL_SOURCE_H
#define MD_INSTALL_SOURCE_H
#include "shroot.h"
#include <string.h>
#include <strings.h>

static inline int md_rootfs_https(const struct shroot_install_options *o) {
    return o->kind==SHROOT_SOURCE_ROOTFS && o->source && !strncasecmp(o->source,"https://",8);
}

/* Shared by CLI, C client and worker admission; TLS and hashing stay in the worker. */
static inline const char *md_install_options_error(const struct shroot_install_options *o) {
    if (!o || !o->source || !*o->source || !o->name || !*o->name ||
            (unsigned)o->kind>SHROOT_SOURCE_REGISTRY) return "invalid installation source or name";
    int remote=md_rootfs_https(o);
    const char *first=strpbrk(o->source,":/");
    if (first && !strncmp(first,"://",3) && !remote) return "archive URLs require --rootfs and HTTPS";
    if (remote && !o->sha256) return "HTTPS rootfs requires --sha256 with the expected archive digest";
    if (o->sha256 && (o->kind!=SHROOT_SOURCE_ROOTFS || strlen(o->sha256)!=64 ||
            strspn(o->sha256,"0123456789abcdefABCDEF")!=64)) return "--sha256 requires a rootfs and 64 hex digits";
    if (!remote && o->kind!=SHROOT_SOURCE_REGISTRY && (o->ca_file || o->ca_directory))
        return "custom HTTPS trust requires a registry or HTTPS rootfs";
    if (o->replace_resolver && (!o->resolver || !*o->resolver)) return "empty replacement resolver";
    return NULL;
}
#endif
