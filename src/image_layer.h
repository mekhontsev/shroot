#ifndef MD_IMAGE_LAYER_H
#define MD_IMAGE_LAYER_H
#include "inode_store.h"
/* Offline, already digest-checked, uncompressed tar. All names are guest names. */
int md_image_layer(struct md_inode_store *, int, uint64_t *, uint64_t *);
int md_image_layer_shared(struct md_inode_store *, int, int objects, uint64_t *, uint64_t *);
int md_image_rootfs(struct md_inode_store *, int, uint64_t *, uint64_t *);
int md_image_proot_distro(struct md_inode_store *, int, uint64_t *, uint64_t *);
int md_image_backup_tree(struct md_inode_store *, int, uint64_t *, uint64_t *, int);
/* A snapshot preserves file owners even when launched as the current user. */
struct md_image_owner_policy {
    int preserve_ownership;
    int guest_users;
};
int md_image_layers_finish(struct md_inode_store *, struct md_image_owner_policy);
#endif
