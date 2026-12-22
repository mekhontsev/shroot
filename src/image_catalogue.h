#ifndef MD_IMAGE_CATALOGUE_H
#define MD_IMAGE_CATALOGUE_H
#include "inode_store.h"

/* Launch-scoped immutable image view; the persistent inode store is unchanged. */
struct md_image_catalogue;
struct md_catalogue_source {
    int pin;
    struct stat physical;
};
/* Local plans are an optimisation; a caller plan must decline before any
 * data-open effect. An image open always returns an owned descriptor. */
struct md_catalogue_delivery {
    struct md_open_completion *completion;
    struct md_inode_birth **birth;
    enum { MD_CATALOGUE_DIRECT, MD_CATALOGUE_LOCAL, MD_CATALOGUE_CALLER, MD_CATALOGUE_IMAGE, MD_CATALOGUE_SLOT } plan;
    int controls;
    /* A selected image borrows metadata, never the application's data FD.
     * A controlled result must go to the IO owner, not to the application. */
    const struct md_catalogue_source *source;
    int controlled;
};
int md_image_catalogue_open(struct md_inode_store *, const char *, struct md_image_catalogue **);
void md_image_catalogue_close(struct md_image_catalogue *);
int md_catalogue_open(struct md_image_catalogue *, struct md_inode_store *, int, const char *, int, mode_t, uint64_t,
        struct md_catalogue_delivery *);
int md_catalogue_open_image(struct md_image_catalogue *, struct md_inode_store *, int, const char *, int,
        struct md_image_identity *,struct md_catalogue_delivery *);
int md_catalogue_open_object(struct md_image_catalogue *, struct md_inode_store *, const char *, int,
        struct md_catalogue_delivery *);
int md_catalogue_object_id(struct md_image_catalogue *, struct md_inode_store *, int, char [33]);
/* Borrow the storage descriptor behind a sealed image, otherwise the input.
 * The selected descriptor still needs normal store membership checks. */
int md_catalogue_original_fd(struct md_image_catalogue *,struct md_inode_store *,int);
int md_catalogue_path(struct md_image_catalogue *, struct md_inode_store *, int, char *, size_t);
int md_catalogue_stat(struct md_image_catalogue *, struct md_inode_store *, int, const char *, int, struct stat *);
void md_catalogue_stat_project(struct md_image_catalogue *, struct stat *);
int md_catalogue_fstat(struct md_image_catalogue *, struct md_inode_store *, int, struct stat *,int native_leaf);
int md_catalogue_reopen(struct md_image_catalogue *, struct md_inode_store *, int, int, int mutable,
        struct md_catalogue_delivery *);
#endif
