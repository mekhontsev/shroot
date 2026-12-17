#ifndef MD_IMAGE_OCI_H
#define MD_IMAGE_OCI_H
#include <sqlite3.h>
#include <stdint.h>
#include <stddef.h>
#define MD_IMAGE_MAX_MANIFEST_DEPTH 5
struct md_image_descriptor { char digest[72]; char *media; uint64_t size; };
struct md_image_oci {
    char *manifest, *config;
    struct md_image_descriptor identity;
};
int md_image_oci_read(sqlite3 *, int layout, int blobs, int scratch, const char *reference,
    struct md_image_oci *);
int md_image_manifest_kind(const char *media, int *is_index);
struct md_image_layers {
    sqlite3_stmt *descriptors, *diffs;
    size_t count;
};
int md_image_layers_open(sqlite3 *, const char *manifest, const char *config,
    size_t limit, struct md_image_layers *);
/* One call per layer. diff is borrowed until the next call or close. */
int md_image_layers_next(struct md_image_layers *, struct md_image_descriptor *, const char **diff);
void md_image_layers_close(struct md_image_layers *);
int md_image_schema(sqlite3 *, const char *);
int md_image_index_descriptor(sqlite3 *, const char *, const char *reference, struct md_image_descriptor *);
int md_image_config_descriptor(sqlite3 *, const char *, struct md_image_descriptor *);
int md_image_config_validate(sqlite3 *, const char *);
void md_image_descriptor_free(struct md_image_descriptor *);
void md_image_oci_free(struct md_image_oci *);
/* Returns a verified, uncompressed anonymous tar descriptor. */
int md_image_unpack(int blobs, int scratch, int private_blobs, const struct md_image_descriptor *, const char *diff_id, int *);
#endif
