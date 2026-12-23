#ifndef MD_INODE_LEAF_H
#define MD_INODE_LEAF_H
#include <limits.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
struct md_inode_store;
struct mdi_node;
struct mdi_location;
struct mdi_path_pin;
struct md_inode_birth;
struct md_open_completion;
int mdi_leaf_id(dev_t volume,ino_t inode,const char *scope,char out[33]);
int mdi_leaf_lookup(struct md_inode_store *,const struct mdi_node *parent,const char *name,struct mdi_node *,struct stat *,struct mdi_path_pin *);
int mdi_leaf_descriptor(struct md_inode_store *,int,const struct stat *,struct mdi_node *);
int mdi_leaf_anchor(struct md_inode_store *,const char *backing,struct mdi_node *);
int mdi_leaf_parent(struct md_inode_store *,const struct mdi_node *,struct mdi_node *);
void mdi_leaf_release_parents(struct md_inode_store *);
/* Anchor first, immediate parent last. Each additional component needs at
 * least a byte for its name and a separator in the bounded native suffix. */
struct mdi_leaf_ancestors { unsigned count; char id[1+NAME_MAX/2][33]; };
int mdi_leaf_ancestors(struct md_inode_store *,const struct mdi_node *,struct mdi_leaf_ancestors *);
int mdi_leaf_anchor_birth(struct md_inode_store *,struct mdi_location *);
int mdi_leaf_anchor_import(struct md_inode_store *,struct mdi_node *,const char *name);
int mdi_contains_node(struct md_inode_store *,const struct mdi_node *,const struct mdi_node *);
int mdi_leaf_create_entry(struct md_inode_store *,const struct mdi_location *,mode_t,mode_t,const char *);
int mdi_leaf_promote(struct md_inode_store *,struct mdi_node *);
int mdi_leaf_import_promote(struct md_inode_store *,struct mdi_node *);
/* Offline imports never rename guest entries. An anchor-relative reference
 * therefore remains a valid logical route after a prefix was catalogued. */
int mdi_leaf_import_resolve(struct md_inode_store *,const char *route,struct mdi_node *,int alias);
int mdi_leaf_metadata(struct md_inode_store *,const struct mdi_node *,uint32_t,uint32_t,mode_t,int chown);
int mdi_leaf_utimens(struct md_inode_store *,const struct mdi_node *,const struct timespec times[2]);
int mdi_leaf_prepare_metadata(struct md_inode_store *,struct mdi_node *);
ssize_t mdi_leaf_attribute(struct md_inode_store *,const struct mdi_node *,unsigned type,void *,size_t);
int mdi_leaf_attribute_set(struct md_inode_store *,const struct mdi_node *,unsigned type,const void *,size_t,mode_t);
int mdi_leaf_import_attributes(struct md_inode_store *,const struct mdi_node *,int fd);
int mdi_leaf_copy_attributes(struct md_inode_store *,const struct mdi_node *,const struct mdi_node *);
int mdi_leaf_list(struct md_inode_store *,const struct mdi_node *,int (*)(const char *,void *),void *);
/* Visit after closing the directory, for callers that mutate or descend. */
int mdi_leaf_snapshot(struct md_inode_store *,const struct mdi_node *,int (*)(const char *,void *),void *);
int mdi_leaf_materialize(struct md_inode_store *);
int mdi_leaf_materialize_directory(struct md_inode_store *,const struct mdi_node *);
int mdi_leaf_materialize_tree(struct md_inode_store *,struct mdi_node *);
void mdi_leaf_admit(struct md_inode_store *);
int mdi_leaf_create(struct md_inode_store *,const struct mdi_location *,int flags,mode_t);
int mdi_leaf_mknod(struct md_inode_store *,const struct mdi_location *,mode_t);
int mdi_leaf_prepare_birth(struct md_inode_store *,const struct mdi_node *,const char *,
        int flags,mode_t,struct md_inode_birth **,struct md_open_completion *);
#endif
