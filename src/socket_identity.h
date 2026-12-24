#ifndef MD_SOCKET_IDENTITY_H
#define MD_SOCKET_IDENTITY_H
#include "fs.h"
#include <sys/un.h>
struct ucred;
long md_socket_visible_peer(const struct md_fs *, struct ucred *);
long md_socket_identity_call(const struct md_fs *, unsigned, int, int, long, const struct sockaddr_un *, unsigned);
long md_socket_identity_option(const struct md_fs *, const unsigned long *);
#endif
