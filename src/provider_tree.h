#ifndef MD_PROVIDER_TREE_H
#define MD_PROVIDER_TREE_H
#include "control_file.h"
#include "mount_policy.h"
#include <sys/types.h>
struct md_provider_tree;
/* Create an exclusive, empty regular entry in the provider's private tree.
 * Use only where no caller requires a descriptor or guest open/close semantics. */
int md_provider_placeholder(int directory,const char *path,mode_t mode);
struct md_user_namespace;
/* Superblock policy is shared by aliases; mount policy remains independent.
 * Imported policies are read-only observers of the original owner. */
void md_provider_tree_set_owner(struct md_provider_tree *,const struct md_user_namespace *);
struct md_user_namespace *md_provider_tree_owner(const struct md_provider_tree *);
struct md_mount_policy *md_provider_tree_super_policy(struct md_provider_tree *);
unsigned md_provider_tree_super_flags(const struct md_provider_tree *);
/* One admitted lookup. Completion transfers an O_PATH descriptor; destroying
 * a pending lookup cancels it. No borrowed actor or output survives admission. */
struct md_provider_lookup {
    int (*ready)(struct md_provider_lookup *);
    int (*complete)(struct md_provider_lookup *);
    void (*destroy)(struct md_provider_lookup *);
    /* Optional caller-affine input, serviced only by an admitting transport.
     * Metadata describes the same captured FD when external getattr is denied. */
    struct md_fs_task_input *task_input;
    const struct stat *metadata;
};
struct md_provider_tree_ops {
    void *(*retain)(void *);
    void (*release)(void *);
    /* Return 1 with an owned control, 0 for an ordinary node, or -errno. */
    int (*control)(void *,const struct stat *,struct md_control_file *);
    /* Only providers whose private regular carriers change type or inode
     * need to project readdir metadata. This does not open a control. */
    int (*entry)(void *,dev_t,ino_t,struct stat *);
    unsigned long filesystem;
    /* Optional lower-tree projection, including ancestor directories. Upper
     * nodes remain independently visible. Called only for path discovery. */
    int (*lower_visible)(const char *path);
    /* Ordinary nodes only; typed control files retain their own IO policy. */
    int readonly;
    int (*lookup)(void *,int directory,const char *,const struct md_control_actor *,
        struct md_provider_lookup **);
    int (*path)(void *,int fd,char *,size_t);
    int (*readonly_node)(void *,int fd);
};
/* A retained private provider over a read-through host tree. Opaque subtrees
 * and the optional visibility policy hide lower entries. Admitted lookup stays
 * live, including sysfs entries added after launch. No host file is copied.
 * Creation/import takes context ownership only on success, through retain
 * when supplied, otherwise by transfer. Failure leaves it with the caller. */
struct md_provider_tree *md_provider_tree_new(int parent,int lower,const char *const *opaque,
    unsigned opaque_count,const struct md_provider_tree_ops *,void *);
/* Retain a validated transient-root capability and its kernel lease. The
 * caller selects the exact projection; process-local controls are not imported. */
struct md_provider_tree *md_provider_tree_import(int upper,int lower,const struct md_provider_tree_ops *);
struct md_provider_tree *md_provider_tree_import_context(int upper,int lower,const struct md_provider_tree_ops *,void *);
int md_provider_tree_matches(const struct md_provider_tree *,const struct md_provider_tree_ops *);
struct md_provider_tree *md_provider_tree_retain(struct md_provider_tree *);
void md_provider_tree_release(struct md_provider_tree *);
int md_provider_tree_root(struct md_provider_tree *);
/* The tree retains this directory for its entire lifetime. */
int md_provider_tree_root_matches(const struct md_provider_tree *,const struct stat *);
/* Reuse a provider-relative directory resolved in this same operation. It is
 * not a persistent path cache. Host selection skips private attachment points;
 * both selections retain the common traversal and visibility rules. */
int md_provider_tree_step_path(struct md_provider_tree *,const char *directory,const char *,int host);
int md_provider_tree_lookup(struct md_provider_tree *,int directory,const struct stat *,const char *,
    const struct md_control_actor *,struct md_provider_lookup **);
/* Optional metadata must describe this same retained FD. The path and its
 * optional private-layer classification come from a single live lookup. */
int md_provider_tree_resolve(struct md_provider_tree *,int fd,const struct stat *,char *,size_t,int *upper);
static inline int md_provider_tree_path(struct md_provider_tree *tree,int fd,const struct stat *st,char *out,size_t size) {
    return md_provider_tree_resolve(tree,fd,st,out,size,NULL);
}
ssize_t md_provider_tree_getdents(struct md_provider_tree *,int fd,void *,size_t);
enum md_provider_layers { MD_PROVIDER_MERGED, MD_PROVIDER_UPPER, MD_PROVIDER_LOWER };
/* The canonical directory belongs to this fd and this operation, as for step_path. */
ssize_t md_provider_tree_read_directory(struct md_provider_tree *,int fd,const char *directory,
    enum md_provider_layers,void *,size_t);
int md_provider_tree_control(struct md_provider_tree *,int fd,const struct stat *,struct md_control_file *);
/* Resolve a private carrier once. A lower or unrelated object returns 0;
 * an upper object returns 1, optionally with its current relative path. */
int md_provider_tree_upper(struct md_provider_tree *,int fd,const struct stat *,char *,size_t);
int md_provider_tree_private(struct md_provider_tree *,int fd);
int md_provider_tree_readonly(struct md_provider_tree *,int fd);
unsigned long md_provider_tree_filesystem(struct md_provider_tree *);
/* Zero preserves the selected host submount's own filesystem type. */
int md_provider_tree_filesystem_at(struct md_provider_tree *,int fd,unsigned long *);
/* Borrowed owner state, only for the matching typed provider. */
void *md_provider_tree_context(struct md_provider_tree *,const struct md_provider_tree_ops *);
#endif
