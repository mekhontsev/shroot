#ifndef MD_INSTALL_SOURCE_H
#define MD_INSTALL_SOURCE_H
#include "shroot.h"
#include <string.h>
#include <strings.h>

static inline const char *md_source_name(enum shroot_source_kind kind) {
    switch (kind) {
    case SHROOT_SOURCE_REGISTRY: return "registry";
    case SHROOT_SOURCE_ROOTFS: return "rootfs";
    case SHROOT_SOURCE_OCI: return "oci";
    case SHROOT_SOURCE_PROOT_DISTRO: return "proot-distro";
    }
    return NULL;
}
static inline int md_source_parse(const char *name, enum shroot_source_kind *kind) {
    for (unsigned i=0; i<=SHROOT_SOURCE_PROOT_DISTRO; ++i)
        if (!strcmp(name,md_source_name(i))) { *kind=i; return 1; }
    return 0;
}
static inline int md_rootfs_archive(enum shroot_source_kind kind) {
    return kind==SHROOT_SOURCE_ROOTFS || kind==SHROOT_SOURCE_PROOT_DISTRO;
}
static inline int md_rootfs_https(const struct shroot_install_options *o) {
    return o->kind==SHROOT_SOURCE_ROOTFS && o->source && !strncasecmp(o->source,"https://",8);
}

/* Shared by CLI, C client and worker admission; TLS and hashing stay in the worker. */
static inline const char *md_install_options_error(const struct shroot_install_options *o) {
    if (!o || !o->source || !*o->source || !o->name || !*o->name ||
            !md_source_name(o->kind)) return "invalid installation source or name";
    int remote=md_rootfs_https(o);
    const char *first=strpbrk(o->source,":/");
    if (first && !strncmp(first,"://",3) && !remote) return "archive URLs require --rootfs and HTTPS";
    if (remote && !o->sha256) return "HTTPS rootfs requires --sha256 with the expected archive digest";
    if (o->sha256 && (!md_rootfs_archive(o->kind) || strlen(o->sha256)!=64 ||
            strspn(o->sha256,"0123456789abcdefABCDEF")!=64)) return "--sha256 requires a rootfs and 64 hex digits";
    if (!remote && o->kind!=SHROOT_SOURCE_REGISTRY && (o->ca_file || o->ca_directory))
        return "custom HTTPS trust requires a registry or HTTPS rootfs";
    if (o->replace_resolver && (!o->resolver || !*o->resolver)) return "empty replacement resolver";
    return NULL;
}
#endif
