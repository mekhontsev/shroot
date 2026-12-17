#ifndef SHROOT_LAUNCH_OPTIONS_H
#define SHROOT_LAUNCH_OPTIONS_H
#include <errno.h>
#include <limits.h>

static inline int md_owner_fd(const char *value) {
    unsigned long fd = 0;
    if (!value || !*value) return -EINVAL;
    for (; *value; ++value) {
        if (*value < '0' || *value > '9' || fd > (INT_MAX - (unsigned)(*value - '0')) / 10U)
            return -EINVAL;
        fd = fd * 10 + (unsigned)(*value - '0');
    }
    return fd < 3 ? -EINVAL : (int)fd;
}

enum { MD_FS_ATTACHMENT_READONLY=1, MD_FS_ATTACHMENT_CREATE=2, MD_FS_ATTACHMENT_STORE=4, MD_FS_ATTACHMENT_FUSE=8 };
/* Order is the public shroot_bind_kind and shroot_socket_kind ABI. Freestanding runners share the
 * same spelling and flags without acquiring a libc dependency. */
struct md_launch_option { const char *option; unsigned flags; };
static const struct md_launch_option md_attachment_options[]={
    {"--bind",0},{"--bind-ro",MD_FS_ATTACHMENT_READONLY},{"--bind-create",MD_FS_ATTACHMENT_CREATE},
    {"--bind-store-ro",MD_FS_ATTACHMENT_STORE|MD_FS_ATTACHMENT_READONLY},
    {"--bind-ro-create",MD_FS_ATTACHMENT_CREATE|MD_FS_ATTACHMENT_READONLY},
    {"--bind-fuse",MD_FS_ATTACHMENT_FUSE|MD_FS_ATTACHMENT_CREATE},
    {"--bind-fuse-ro",MD_FS_ATTACHMENT_FUSE|MD_FS_ATTACHMENT_CREATE|MD_FS_ATTACHMENT_READONLY}};
#define MD_ATTACHMENT_KINDS (sizeof(md_attachment_options)/sizeof(md_attachment_options[0]))
enum { MD_SOCKET_ABSTRACT=1, MD_SOCKET_RESOURCES=2, MD_SOCKET_HOST_PATH=4 };
static const struct md_launch_option md_socket_options[]={
    {"--socket-path",0},{"--socket-abstract",MD_SOCKET_ABSTRACT},
    {"--socket-resource-path",MD_SOCKET_RESOURCES},
    {"--socket-resource-abstract",MD_SOCKET_RESOURCES|MD_SOCKET_ABSTRACT},
    {"--socket-host-path",MD_SOCKET_HOST_PATH}};
#define MD_SOCKET_KINDS (sizeof(md_socket_options)/sizeof(md_socket_options[0]))
static inline int md_launch_option_kind(const struct md_launch_option *options,unsigned count,const char *name) {
    for (unsigned i=0;i<count;++i) {
        const char *a=name,*b=options[i].option;
        while (*a && *a==*b) { ++a; ++b; }
        if (*a==*b) return (int)i;
    }
    return -1;
}
static inline int md_socket_kind(const char *name) {
    return md_launch_option_kind(md_socket_options,MD_SOCKET_KINDS,name);
}
static inline int md_attachment_kind(const char *name) {
    return md_launch_option_kind(md_attachment_options,MD_ATTACHMENT_KINDS,name);
}
static inline const char *md_attachment_option(unsigned flags) {
    for (unsigned i=0;i<MD_ATTACHMENT_KINDS;++i)
        if (md_attachment_options[i].flags==flags) return md_attachment_options[i].option;
    return (const char *)0;
}
#endif
