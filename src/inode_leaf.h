#ifndef MD_INODE_LEAF_H
#define MD_INODE_LEAF_H
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
struct md_inode_store;
struct mdi_node;
struct mdi_location;
struct mdi_path_pin;
struct md_inode_birth;
int mdi_leaf_id(dev_t volume,ino_t inode,const char *scope,char out[33]);
int mdi_leaf_lookup(struct md_inode_store *,const struct mdi_node *parent,const char *name,struct mdi_node *,struct stat *,struct mdi_path_pin *);
int mdi_leaf_descriptor(struct md_inode_store *,int,const struct stat *,struct mdi_node *);
int mdi_leaf_promote(struct md_inode_store *,struct mdi_node *);
int mdi_leaf_metadata(struct md_inode_store *,const struct mdi_node *,uint32_t,uint32_t,mode_t,int chown);
int mdi_leaf_utimens(struct md_inode_store *,const struct mdi_node *,const struct timespec times[2]);
ssize_t mdi_leaf_attribute(struct md_inode_store *,const struct mdi_node *,int capability,void *,size_t);
int mdi_leaf_attribute_set(struct md_inode_store *,const struct mdi_node *,int capability,const void *,size_t,mode_t);
int mdi_leaf_import_attributes(struct md_inode_store *,const struct mdi_node *,int fd);
int mdi_leaf_copy_attributes(struct md_inode_store *,const struct mdi_node *,const struct mdi_node *);
int mdi_leaf_list(struct md_inode_store *,const struct mdi_node *,int (*)(const char *,void *),void *);
int mdi_leaf_materialize(struct md_inode_store *);
int mdi_leaf_materialize_directory(struct md_inode_store *,const struct mdi_node *);
int mdi_leaf_materialize_tree(struct md_inode_store *,const struct mdi_node *);
void mdi_leaf_admit(struct md_inode_store *);
int mdi_leaf_create(struct md_inode_store *,const struct mdi_location *,int flags,mode_t);
int mdi_leaf_mknod(struct md_inode_store *,const struct mdi_location *,mode_t);
int mdi_leaf_prepare_birth(struct md_inode_store *,const struct mdi_node *,const char *,
        int flags,mode_t,struct md_inode_birth **,struct mdi_path_pin *);
#endif
