#ifndef SHROOT_TEST_GRAPHICS_EXTENSION_H
#define SHROOT_TEST_GRAPHICS_EXTENSION_H
#include <string.h>

/* EGL and GLX both return space-delimited extension names. */
static inline int has_extension(const char *extensions, const char *name) {
    size_t n = strlen(name);
    if (!n || strchr(name, ' ')) return 0;
    for (const char *p = extensions; p && (p = strstr(p, name)); p += n)
        if ((p == extensions || p[-1] == ' ') && (!p[n] || p[n] == ' ')) return 1;
    return 0;
}
#endif
