#ifndef MD_RENDER_DEVICE_H
#define MD_RENDER_DEVICE_H
#include "control_file.h"
/* Admission owns a real DMA-heap FD and tests allocation/fence exchange once.
 * Restore is only for an already admitted, transferred device-tree carrier. */
enum md_render_sync { MD_RENDER_SYNC_FILE, MD_RENDER_COMPLETION };
int md_render_device_admit(struct md_control_file *,enum md_render_sync,const char *provider);
int md_render_device_restore(unsigned minor,struct md_control_file *);
int md_render_provider_valid(const char *endpoint);
int md_render_device_has_queue(struct md_control_file);
int md_render_device_is_node(struct md_control_file);
unsigned md_render_device_minor(struct md_control_file);
int md_render_device_sysfs(struct md_control_file,int root);
#endif
