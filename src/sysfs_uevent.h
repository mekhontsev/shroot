#ifndef MD_SYSFS_UEVENT_H
#define MD_SYSFS_UEVENT_H
#include "control_file.h"
struct md_device_events;
struct md_provider_tree;
/* Project a launch-published attribute without opening it. Only a caller
 * requesting an open description supplies the last argument. */
int md_sysfs_uevent(struct md_provider_tree *,struct md_device_events *,int fd,
    const struct stat *,struct stat *projected,unsigned flags,struct md_control_file *);
#endif
