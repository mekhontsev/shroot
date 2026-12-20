#ifndef MD_FILE_WRITE_H
#define MD_FILE_WRITE_H
#include <stddef.h>

/* Private regular files only: a short write may be continued at the current
 * offset. Packet boundaries, guest write(2) and durability have other owners. */
int md_file_write_all(int fd,const void *data,size_t size);
/* Consume the writer once, preserving the first failure. */
int md_file_write_close(int fd,const void *data,size_t size);
#endif
