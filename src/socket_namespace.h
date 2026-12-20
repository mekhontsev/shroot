#ifndef MD_SOCKET_NAMESPACE_H
#define MD_SOCKET_NAMESPACE_H
#include "fs.h"
#include <sys/socket.h>
#include <sys/un.h>
struct md_fs_pin_action;
long md_namespace_socket_bind(const struct md_fs *, int socket, const char *path);
long md_namespace_socket_address(const struct md_fs *,const char *,const struct md_fs_pin_action *,
    struct sockaddr_un *,unsigned *);
long md_namespace_socket_restore(const struct md_fs *, struct sockaddr_storage *, unsigned *, void **lease);
#endif
