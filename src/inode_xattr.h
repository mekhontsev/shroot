#ifndef MD_INODE_XATTR_H
#define MD_INODE_XATTR_H
#include <stddef.h>
#include <sys/types.h>
struct md_inode_store;
struct mdi_node;
/* ACL and capability bodies are borrowed for the duration of the callback. */
enum { MDI_FILE_CAPABILITY=4 };
typedef int (*mdi_attribute_sink)(void *, unsigned type, const void *, size_t);
int mdi_xattr_host_private(const char *);
/* Allocate a native name list with host-only attributes removed. */
ssize_t mdi_xattr_native_names(const char *, int follow, char **);
/* These helpers borrow the caller's inode transaction. Control attributes are
 * namespace metadata; a NULL value is a tombstone masking a native attribute. */
int mdi_overlay_attribute(const char *);
int mdi_overlay_private_attribute(const char *);
int mdi_xattr_virtual(const char *);
int mdi_xattr_virtual_set(struct md_inode_store *, const struct mdi_node *, const char *, const void *, size_t);
enum mdi_xattr_copy { MDI_XATTR_REPLACE, MDI_XATTR_NEW, MDI_XATTR_COPY_UP };
int mdi_xattr_virtual_copy(struct md_inode_store *target,const struct mdi_node *,
    struct md_inode_store *source,const struct mdi_node *,enum mdi_xattr_copy);
ssize_t mdi_xattr_get(struct md_inode_store *, const struct mdi_node *, const char *, void *, size_t);
ssize_t mdi_xattr_names(struct md_inode_store *, const struct mdi_node *, void *, size_t, int internal);
#endif
