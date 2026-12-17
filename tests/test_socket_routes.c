#include "socket_routes.h"
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static int add(struct md_socket_routes *routes,const char *name,const char *source,const char *target) {
    return md_socket_route_add(routes,md_socket_kind(name),source,target);
}
int main(void) {
    struct md_socket_routes routes = {0};
    assert(add(&routes, "--socket-path", "/tmp/wayland", "md-wayland") == 0);
    assert(add(&routes, "--socket-abstract", "/tmp/wayland", "md-x11") == 0);
    assert(add(&routes, "--socket-path", "/tmp/wayland", "other") == -EEXIST);
    assert(add(&routes, "--socket-path", "relative", "other") == -EINVAL);
    assert(add(&routes, "--socket-path", "/", "") == -EINVAL);
    assert(add(&routes, "--unknown", "/", "target") == -EINVAL);
    char oversized[109]; memset(oversized, 'x', sizeof(oversized)); oversized[108] = 0;
    assert(add(&routes, "--socket-abstract", oversized, "target") == -EINVAL);
    assert(add(&routes, "--socket-path", "/another", oversized) == -EINVAL);
    for (int abstract = 0; abstract < 2; abstract++) {
        struct sockaddr_un address = {.sun_family = AF_UNIX};
        strcpy(address.sun_path + abstract, "/tmp/wayland");
        unsigned length = offsetof(struct sockaddr_un, sun_path) + abstract + strlen("/tmp/wayland") + !abstract;
        assert(md_socket_route_apply(&routes, &address, &length) == 1);
        const char *expected = abstract ? "md-x11" : "md-wayland";
        assert(!address.sun_path[0] && !strcmp(address.sun_path + 1, expected));
        assert(length == offsetof(struct sockaddr_un, sun_path) + 1 + strlen(expected));
    }
    struct sockaddr_un binary = {.sun_family = AF_UNIX};
    strcpy(binary.sun_path + 1, "/tmp/wayland");
    unsigned length = offsetof(struct sockaddr_un, sun_path) + 1 + strlen("/tmp/wayland") + 1;
    struct sockaddr_un before = binary;
    unsigned original_length = length;
    assert(md_socket_route_apply(&routes, &binary, &length) == 0);
    assert(!memcmp(&before, &binary, sizeof(binary)) && original_length == length);
    for (int abstract=0;abstract<2;++abstract) {
        const char *option=abstract ? "--socket-resource-abstract" : "--socket-resource-path";
        assert(md_socket_kind(option)>=0);
        assert(!add(&routes,option,"/tmp/.X11-unix/X7","md-resources"));
        assert(!strcmp(md_socket_route_option(&routes.entries[routes.count-1]),option));
        struct sockaddr_un address={.sun_family=AF_UNIX};
        strcpy(address.sun_path+abstract,"/tmp/.X11-unix/X7");
        length=offsetof(struct sockaddr_un,sun_path)+abstract+strlen("/tmp/.X11-unix/X7")+!abstract;
        assert(md_socket_route_apply(&routes,&address,&length)==2);
        assert(!strcmp(address.sun_path+1,"md-resources"));
    }
    assert(add(&routes,"--socket-resource-abstract","/tmp/wayland","alias")==-EEXIST);
    char boundary[108]; memset(boundary,'z',107); boundary[107]=0;
    assert(!add(&routes,"--socket-abstract",boundary,boundary));
    struct sockaddr_un full={.sun_family=AF_UNIX};
    memcpy(full.sun_path+1,boundary,107);
    length=sizeof(full);
    assert(md_socket_route_apply(&routes,&full,&length)==1 && length==sizeof(full));
    assert(!full.sun_path[0] && !memcmp(full.sun_path+1,boundary,107));
    const char *path="--socket-host-path";
    oversized[0]=boundary[0]='/';
    assert(!add(&routes,path,boundary,boundary));
    assert(!strcmp(md_socket_route_option(&routes.entries[routes.count-1]),path));
    assert(add(&routes,path,"relative","/host")==-EINVAL);
    assert(add(&routes,path,"/socket","relative")==-EINVAL);
    assert(add(&routes,path,"/socket",oversized)==-EINVAL);
    assert(add(&routes,path,oversized,"/host")==-EINVAL);
    memcpy(full.sun_path,boundary,108);
    length=sizeof(full)-1;
    assert(md_socket_route_apply(&routes,&full,&length)==1 && length==sizeof(full));
    assert(!memcmp(full.sun_path,boundary,108));
    for (int first=0;first<2;first++) for (int resource=0;resource<2;resource++) {
        const char *legacy=resource ? "--socket-resource-path" : "--socket-path";
        struct md_socket_routes conflict={0};
        assert(!add(&conflict,first ? path : legacy,"/same","/s"));
        assert(add(&conflict,first ? legacy : path,"/same","/different")==-EEXIST);
        assert(!add(&conflict,"--socket-abstract","/same","/s"));
    }
    for (unsigned i = routes.count; i < MD_SOCKET_ROUTES_MAX; i++) {
        char name[32]; snprintf(name, sizeof(name), "extra-%u", i);
        assert(add(&routes, "--socket-abstract", name, "target") == 0);
    }
    assert(add(&routes, "--socket-abstract", "overflow", "target") == -E2BIG);
    puts("PASS socket routes: explicit paths, exact binary abstracts, duplicates and bounds");
}
