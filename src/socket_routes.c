#include "socket_routes.h"
#include "raw.h"
#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>

int md_socket_route_add(struct md_socket_routes *routes, unsigned kind,
                        const char *source, const char *destination) {
    if (kind>=MD_SOCKET_KINDS) return -EINVAL;
    unsigned flags=md_socket_options[kind].flags;
    size_t n = md_length(source), d = md_length(destination);
    if (!n || n>=sizeof(routes->entries[0].source) || !d || d>=sizeof(routes->entries[0].destination)
            || (!(flags&MD_SOCKET_ABSTRACT) && source[0]!='/')
            || ((flags&MD_SOCKET_HOST_PATH) && destination[0]!='/')) return -EINVAL;
    for (unsigned i=0;i<routes->count;++i) {
        const struct md_socket_route *route=&routes->entries[i];
        if (!((md_socket_options[route->kind].flags^flags)&MD_SOCKET_ABSTRACT)
                && route->source_size==n && md_equal(route->source,source)) return -EEXIST;
    }
    if (routes->count == MD_SOCKET_ROUTES_MAX) return -E2BIG;
    struct md_socket_route *route = &routes->entries[routes->count++];
    memcpy(route->source,source,n+1);
    memcpy(route->destination,destination,d+1);
    route->kind=kind; route->source_size=n; route->destination_size=d;
    return 0;
}

enum md_socket_protocol md_socket_route_apply(const struct md_socket_routes *routes, struct sockaddr_un *address, unsigned *length) {
    if (!routes || !routes->count) return 0;
    size_t prefix = offsetof(struct sockaddr_un, sun_path);
    if (address->sun_family != AF_UNIX || *length <= prefix || *length > sizeof(*address)) return 0;
    int abstract = address->sun_path[0] == 0;
    size_t bytes = *length - prefix - abstract;
    const char *source = address->sun_path + abstract;
    if (!abstract) {
        size_t n = 0;
        while (n < bytes && source[n]) n++;
        bytes = n;
    }
    for (unsigned i = 0; i < routes->count; i++) {
        const struct md_socket_route *route = &routes->entries[i];
        unsigned flags=md_socket_options[route->kind].flags;
        if (route->source_size!=bytes || !!(flags&MD_SOCKET_ABSTRACT)!=abstract) continue;
        size_t equal = 0;
        while (equal < bytes && source[equal] == route->source[equal]) equal++;
        if (equal != bytes) continue;
        size_t n = route->destination_size;
        unsigned lead=!(flags&MD_SOCKET_HOST_PATH);
        memset(address->sun_path,0,sizeof(address->sun_path));
        memcpy(address->sun_path+lead,route->destination,n);
        *length = (unsigned)(prefix + 1 + n);
        return flags&MD_SOCKET_RESOURCES ? MD_SOCKET_RESOURCE_HELLO : MD_SOCKET_DIRECT;
    }
    return 0;
}
