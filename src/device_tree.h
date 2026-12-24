#ifndef MD_DEVICE_TREE_H
#define MD_DEVICE_TREE_H
#include "control_file.h"
struct md_provider_tree;
/* Shared /dev projection. Device producers publish typed nodes; the registry
 * owns their carrier identities and does not implement device protocols. */
int md_device_tree_layout(int upper);
enum { MD_DEVICE_INPUT=1, MD_DEVICE_USB=2 };
struct md_provider_tree *md_device_tree_new(int parent,int managed);
struct md_provider_tree *md_device_attributes_new(int parent,int lower);
int md_device_attributes_match(const struct md_provider_tree *);
/* Complete the launch-private tree before its mount becomes visible. */
int md_device_tree_populate(struct md_provider_tree *,struct md_control_file render);
/* Stateless device templates can be reconstructed. Live input or open-device
 * authorities remain process-local and are never serialized. */
int md_device_tree_matches(const struct md_provider_tree *);
int md_device_tree_portable(const struct md_provider_tree *);
struct md_provider_tree *md_device_tree_import(int upper);
/* Additional live nodes are local to the launching process. */
int md_device_tree_publish(struct md_provider_tree *,const char *,struct md_control_file);
/* Returns 1 removed, 0 absent, or -errno. Existing open descriptions survive. */
int md_device_tree_remove(struct md_provider_tree *,const char *);
struct md_filesystem;
struct md_identity;
int md_fs_devices_prepare(struct md_filesystem *,int managed,const struct md_identity *,struct md_provider_tree **);
#endif
