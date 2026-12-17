#ifndef MD_SOCKET_ANCILLARY_H
#define MD_SOCKET_ANCILLARY_H
#include "fs.h"
struct md_fd_capture_frame;
struct md_msghdr;
struct sockaddr_un;
long md_socket_capture_inputs(long,struct md_fd_capture_frame *,const int *,unsigned);
long md_socket_ancillary_send(const struct md_msghdr *,const unsigned long *,size_t *requested);
long md_socket_ancillary_named(const struct md_msghdr *,const unsigned long *,const struct sockaddr_un *,size_t *requested);
long md_socket_ancillary_receive(const struct md_fs *,const unsigned long *,unsigned long);
long md_socket_ancillary_batch(const struct md_fs *, const unsigned long *,unsigned long);
#endif
