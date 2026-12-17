#ifndef MD_IPC_SOCKET_NAME_H
#define MD_IPC_SOCKET_NAME_H
#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>

/* Return the reusable sockaddr length. Linux can report an extra terminator
 * after a full-width pathname, but abstract names include every supplied byte. */
static inline int md_ipc_socket_name(int fd,int peer,struct sockaddr_un *name,socklen_t *length) {
    socklen_t n=sizeof(*name);
    name->sun_path[0]=0;
    if (peer ? getpeername(fd,(void *)name,&n) : getsockname(fd,(void *)name,&n)) return -errno;
    if (n<offsetof(struct sockaddr_un,sun_path) || name->sun_family!=AF_UNIX) return -EINVAL;
    if (n==sizeof(*name)+1 && name->sun_path[0]) n=sizeof(*name);
    if (n>sizeof(*name)) return -EINVAL;
    *length=n; return 0;
}
#endif
