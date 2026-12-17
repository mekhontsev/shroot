#ifndef MD_READONLY_FILE_H
#define MD_READONLY_FILE_H
#include "control_file.h"
/* Probe a borrowed anonymous backing. The carrier is empty and immutable,
 * never the source. */
struct md_control_file md_readonly_file_new(int fd);
/* Consumes an already admitted immutable image, including on failure. */
struct md_control_file md_readonly_file_take_image(int fd,struct md_fs_anchor *origin);
#endif
