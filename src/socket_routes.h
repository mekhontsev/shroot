#ifndef MD_SOCKET_ROUTES_H
#define MD_SOCKET_ROUTES_H
#include "launch_options.h"
#include <sys/un.h>
#define MD_SOCKET_ROUTES_MAX 8
struct md_socket_route {
    char source[108], destination[108];
    unsigned char kind, source_size, destination_size;
};
struct md_socket_routes { unsigned count; struct md_socket_route entries[MD_SOCKET_ROUTES_MAX]; };
int md_socket_route_add(struct md_socket_routes *, unsigned kind, const char *source, const char *destination);
enum md_socket_protocol { MD_SOCKET_UNROUTED, MD_SOCKET_DIRECT, MD_SOCKET_RESOURCE_HELLO };
enum md_socket_protocol md_socket_route_apply(const struct md_socket_routes *, struct sockaddr_un *, unsigned *length);
static inline const char *md_socket_route_option(const struct md_socket_route *route) {
    return md_socket_options[route->kind].option;
}
#endif
