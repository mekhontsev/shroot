#ifndef MD_UNIX_DESTINATION_H
#define MD_UNIX_DESTINATION_H
#include "descriptor_path.h"
#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>

/* Use a self link only for a pin held in the issuing task's FD table. */
static inline unsigned md_unix_pinned_address(struct sockaddr_un *a,int fd) {
    a->sun_family=AF_UNIX;
    return offsetof(struct sockaddr_un,sun_path)+md_descriptor_path(a->sun_path,0,(unsigned)fd)+1;
}
static inline int md_unix_endpoint(struct sockaddr_un *a,unsigned *length,const char *name,size_t size) {
    if (size<2 || size>sizeof(a->sun_path) || name[size-1]) return -EPROTO;
    a->sun_family=AF_UNIX; a->sun_path[0]=0;
    __builtin_memcpy(a->sun_path+1,name,size-1);
    *length=offsetof(struct sockaddr_un,sun_path)+size;
    return 0;
}
#endif
