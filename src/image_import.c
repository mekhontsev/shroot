#define _GNU_SOURCE
#include "image_io.h"
#include "image_backup.h"
#include "image_oci_archive.h"
#include "image_json.h"
#include "image_layer.h"
#include "image_import.h"
#include "image_oci.h"
#include "image_publish.h"
#include "image_pool.h"
#include "inode_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int import_layout(int layout,int blobs,struct md_image_publish *publish,const char *reference,
        int preserve,const char *pool,int writable,int private_blobs) {
    int r=0;
    struct md_inode_store *store = NULL;
    if (!r) r = md_inode_store_open(publish->path, 1, &store);
    sqlite3 *json = NULL;
    if (!r && sqlite3_open(":memory:", &json) != SQLITE_OK) r = -ENOMEM;
    struct md_image_oci oci = {0};
    if (!r) r = md_image_oci_read(json, layout, blobs, private_blobs ? -1 : publish->stage, reference, &oci);
    struct md_image_layers layers = {0};
    if (!r) r = md_image_layers_open(json, oci.manifest, oci.config, SIZE_MAX, &layers);
    struct md_image_owner_policy identity = {.preserve_ownership=preserve, .guest_users=preserve};
    int snapshot=0;
    if (!r) r=md_oci_snapshot_policy(json,oci.manifest,layers.count,&snapshot,&identity.guest_users);
    /* Snapshot metadata describes the published tree, not a reusable lower layer. */
    if (snapshot) { identity.preserve_ownership=1; pool=NULL; }
    uint64_t bytes = 0, entries = 0;
    size_t count = layers.count;
    for (size_t i = 0; !r && i < count; ++i) {
        struct md_image_descriptor d = {0};
        const char *diff = NULL;
        r = md_image_layers_next(&layers, &d, &diff);
        int fd = -1;
        if (!r) r = md_image_unpack(blobs, publish->stage, private_blobs, &d, diff, &fd);
        struct md_image_pool shared = {.root=-1, .objects=-1};
        if (!r && pool) r = md_image_pool_open(pool, diff, fd, &shared);
        if (!r) r = pool ? md_image_layer_shared(store, fd, shared.objects, &bytes, &entries)
            : snapshot ? md_image_backup_tree(store, fd, &bytes, &entries, writable) : md_image_layer(store, fd, &bytes, &entries);
        md_image_pool_close(&shared);
        if (fd >= 0) close(fd);
        md_image_descriptor_free(&d);
    }
    md_image_layers_close(&layers);
    if (!r) r = md_image_layers_finish(store, identity);
    if (!r) r = md_image_save(store->lifetime->root, "image-config.json", oci.config);
    if (!r) r = md_image_save(store->lifetime->root, "image-manifest.json", oci.manifest);
    if (!r && !writable) r = md_inode_store_seal(store);
    if (!r && fsync(store->lifetime->root)) r = -errno;
    md_inode_store_close(store);
    if (json) sqlite3_close(json);
    if (!r) r = md_image_publish_store(publish);
    if (!r) printf("Imported %s layers=%zu entries=%llu bytes=%llu identity=%s\n", oci.identity.digest,
        count, (unsigned long long)entries, (unsigned long long)bytes, identity.guest_users ? "guest" : "current");
    md_image_oci_free(&oci);
    return r;
}
int md_image_import_archive(int fd,struct md_image_publish *publish,const char *reference,int preserve,const char *pool,int writable) {
    int blobs=-1;
    int r=md_oci_archive_open(fd,publish->stage,&blobs);
    if (!r) r=import_layout(publish->stage,blobs,publish,reference,preserve,pool,writable,1);
    if (blobs>=0) close(blobs);
    return r;
}
int md_image_import(const char *source,const char *destination,const char *reference,int preserve,
        const char *pool,const char *blob_path) {
    int input=open(source,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (input<0) return -errno;
    struct stat st;
    int r=fstat(input,&st) ? -errno : 0;
    struct md_image_publish publish={.parent=-1,.stage=-1};
    if (!r) r=md_image_publish_begin(destination,&publish);
    if (!r && S_ISREG(st.st_mode)) {
        int snapshot=-1;
        r=blob_path ? -EINVAL : md_image_snapshot(input,publish.stage,MD_IMAGE_MAX_BYTES,&snapshot,NULL);
        if (!r) r=md_image_import_archive(snapshot,&publish,reference,preserve,pool,0);
        if (snapshot>=0) close(snapshot);
    } else if (!r && S_ISDIR(st.st_mode)) {
        int root=-1, blobs=-1;
        if (!blob_path && (root=openat(input,"blobs",O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC))<0) r=-errno;
        if (!r && (blobs=openat(blob_path ? AT_FDCWD : root,blob_path ? blob_path : "sha256",
                O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC))<0) r=-errno;
        if (!r) r=import_layout(input,blobs,&publish,reference,preserve,pool,0,0);
        if (blobs>=0) close(blobs);
        if (root>=0) close(root);
    } else if (!r) r=-EINVAL;
    md_image_publish_close(&publish); close(input); return r;
}
int md_image_create(const char *source, const char *destination) {
    struct md_inode_store *image = NULL, *instance = NULL;
    int r = md_inode_store_open(source, 0, &image);
    struct md_image_publish publish = {.parent=-1, .stage=-1};
    if (!r) r = md_image_publish_begin(destination, &publish);
    if (!r) r = md_inode_store_open(publish.path, 1, &instance);
    if (!r) r = md_inode_snapshot(image, instance);
    const char *files[] = {"image-config.json", "image-manifest.json"};
    for (unsigned i = 0; !r && i < sizeof(files)/sizeof(*files); ++i) {
        int fd = openat(image->lifetime->root, files[i], O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) { if (i && errno == ENOENT) continue; r = -errno; break; }
        char *json = NULL;
        r = md_image_read(fd, MD_IMAGE_JSON_LIMIT, &json);
        if (!r) r = md_image_save(instance->lifetime->root, files[i], json);
        free(json); close(fd);
    }
    if (!r && fsync(instance->lifetime->root)) r = -errno;
    md_inode_store_close(instance); md_inode_store_close(image);
    if (!r) r = md_image_publish_store(&publish);
    md_image_publish_close(&publish);
    if (!r) printf("Created instance %s\n", destination);
    return r;
}
