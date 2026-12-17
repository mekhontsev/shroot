#ifndef MD_DESCRIPTOR_PATH_H
#define MD_DESCRIPTOR_PATH_H
#include <stddef.h>

#define MD_LOCAL_FD_DIRECTORY "/proc/thread-self/fd"
/* Zero selects the calling thread's table, even without CLONE_FILES.
 * A positive task names an explicit owner. Returns length excluding NUL. */
unsigned md_descriptor_directory(char path[64],unsigned task);
unsigned md_descriptor_path(char path[64],unsigned task,unsigned fd);
unsigned md_descriptor_info_path(char path[64],unsigned task,unsigned fd);
/* Append a relative name. An empty name selects the descriptor itself. */
int md_descriptor_at(char *out,size_t size,unsigned task,unsigned fd,const char *name);
#endif
