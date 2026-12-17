#ifndef MD_FS_MOUNT_PROPAGATION_H
#define MD_FS_MOUNT_PROPAGATION_H
#include "mount_instance.h"
struct md_filesystem;
/* Additions are in increasing slot order, parent before child. Pointers to
 * parents name stable destination slots, never the temporary additions. */
struct md_mount_addition {
    unsigned slot;
    struct md_view_mount mount;
};
/* Success adopts all instances. On failure the caller still owns them. */
int md_view_mount_attach(struct md_filesystem *,struct md_mount_addition *,unsigned number);
/* Existing slots keep their anchors, object IDs and source descriptions. Only
 * placement and prepared relationship references transfer on success. */
/* Placement slots use the common node numbering: base=0, tree entry=i+1. */
int md_view_mount_place(struct md_filesystem *,struct md_view_mount *base,struct md_view_mount *entries,
    unsigned count,const unsigned *slots,unsigned placed,unsigned root);
int md_view_mount_propagate_links(struct md_mount_namespace *,const unsigned *slots,unsigned n,unsigned kind);
#endif
