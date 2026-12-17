#define _GNU_SOURCE
#include "host_open.h"
#include "image_oci.h"
#include "image_io.h"
#include "image_json.h"
#include "image_tar_reader.h"
#include <archive.h>
#include <archive_entry.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void md_image_descriptor_free(struct md_image_descriptor *d) { free(d->media); memset(d, 0, sizeof(*d)); }
void md_image_oci_free(struct md_image_oci *o) {
    free(o->manifest); free(o->config); md_image_descriptor_free(&o->identity); memset(o, 0, sizeof(*o));
}
static int descriptor_read(sqlite3 *db, const char *json, struct md_image_descriptor *d) {
    memset(d, 0, sizeof(*d));
    sqlite3_stmt *q = NULL;
    int r = md_json_query(db, json,
        "SELECT json_extract(?1,'$.digest'),json_extract(?1,'$.mediaType'),json_extract(?1,'$.size') "
        "WHERE json_type(?1,'$.digest')='text' AND json_type(?1,'$.mediaType')='text' "
        "AND json_type(?1,'$.size')='integer'", &q);
    if (!r && (sqlite3_step(q) != SQLITE_ROW || sqlite3_column_type(q, 2) != SQLITE_INTEGER)) r = -EINVAL;
    if (!r) {
        const char *digest = (const char *)sqlite3_column_text(q, 0);
        const char *media = (const char *)sqlite3_column_text(q, 1);
        uint64_t size = (uint64_t)sqlite3_column_int64(q, 2);
        if (!md_image_digest_valid(digest) || !media || size > MD_IMAGE_MAX_BYTES) r = -EINVAL;
        else if (!(d->media = strdup(media))) r = -ENOMEM;
        else { memcpy(d->digest, digest, sizeof(d->digest)); d->size = size; }
    }
    sqlite3_finalize(q);
    return r;
}
int md_image_manifest_kind(const char *media, int *is_index) {
    *is_index = !strcmp(media, "application/vnd.oci.image.index.v1+json")
        || !strcmp(media, "application/vnd.docker.distribution.manifest.list.v2+json");
    if (!*is_index && strcmp(media, "application/vnd.oci.image.manifest.v1+json")
            && strcmp(media, "application/vnd.docker.distribution.manifest.v2+json")) return -ENOTSUP;
    return 0;
}
void md_image_layers_close(struct md_image_layers *layers) {
    sqlite3_finalize(layers->descriptors);
    sqlite3_finalize(layers->diffs);
    *layers = (struct md_image_layers){0};
}
int md_image_layers_open(sqlite3 *db, const char *manifest, const char *config,
        size_t limit, struct md_image_layers *layers) {
    *layers = (struct md_image_layers){0};
    sqlite3_stmt *q = NULL;
    int r = md_json_query(db, manifest,
        "SELECT json_array_length(?1,'$.layers') WHERE json_type(?1,'$.layers')='array' "
        "AND json_type(?2,'$.rootfs.diff_ids')='array' "
        "AND json_array_length(?1,'$.layers')=json_array_length(?2,'$.rootfs.diff_ids')", &q);
    if (!r && sqlite3_bind_text(q, 2, config, -1, SQLITE_STATIC) != SQLITE_OK) r = -ENOMEM;
    if (!r && (sqlite3_step(q) != SQLITE_ROW || (uint64_t)sqlite3_column_int64(q, 0) > limit)) r = -EINVAL;
    if (!r) layers->count = (size_t)sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    /* Walk paired arrays in order. A join of two json_each cursors rescans
     * the second array, and materializing diff_ids would impose exec limits. */
    if (!r) r = md_json_query(db, manifest,
        "SELECT CASE WHEN type='object' THEN value END FROM json_each(?1,'$.layers')", &layers->descriptors);
    if (!r) r = md_json_query(db, config,
        "SELECT CASE WHEN type='text' THEN value END FROM json_each(?1,'$.rootfs.diff_ids')", &layers->diffs);
    if (r) md_image_layers_close(layers);
    return r;
}
int md_image_layers_next(struct md_image_layers *layers, struct md_image_descriptor *d, const char **diff) {
    if (sqlite3_step(layers->descriptors) != SQLITE_ROW || sqlite3_step(layers->diffs) != SQLITE_ROW)
        return -EINVAL;
    const char *blob = (const char *)sqlite3_column_text(layers->descriptors, 0);
    const char *id = (const char *)sqlite3_column_text(layers->diffs, 0);
    if (!blob || !md_image_digest_valid(id)) return -EINVAL;
    if (diff) *diff = id;
    return descriptor_read(sqlite3_db_handle(layers->descriptors), blob, d);
}
static int blob_json(sqlite3 *db, int blobs, int scratch, const struct md_image_descriptor *d, char **out) {
    if (d->size > MD_IMAGE_JSON_LIMIT) return -EFBIG;
    int fd = -1;
    int r = md_image_blob(blobs, scratch, d->digest, d->size, &fd);
    if (!r) r = md_json_read(db, fd, out);
    if (fd >= 0) close(fd);
    return r;
}
static int expect(sqlite3 *db, const char *json, const char *path, const char *value) {
    char *text = NULL;
    int r = md_json_string(db, json, path, &text);
    if (!r && strcmp(text, value)) r = -ENOTSUP;
    free(text); return r;
}
int md_image_schema(sqlite3 *db, const char *json) {
    sqlite3_stmt *q = NULL;
    int r = md_json_query(db, json, "SELECT json_extract(?1,'$.schemaVersion')", &q);
    if (!r && (sqlite3_step(q) != SQLITE_ROW || sqlite3_column_type(q, 0) != SQLITE_INTEGER
            || sqlite3_column_int64(q, 0) != 2)) r = -EINVAL;
    sqlite3_finalize(q); return r;
}
int md_image_index_descriptor(sqlite3 *db, const char *json, const char *reference,
        struct md_image_descriptor *out) {
    memset(out,0,sizeof(*out));
    int r = md_image_schema(db, json);
    sqlite3_stmt *q = NULL;
    if (!r) r=md_json_query(db,json,"SELECT json_type(?1,'$.manifests')",&q);
    if (!r && (sqlite3_step(q)!=SQLITE_ROW || sqlite3_column_type(q,0)!=SQLITE_TEXT
            || strcmp((const char *)sqlite3_column_text(q,0),"array"))) r=-EINVAL;
    sqlite3_finalize(q); q=NULL;
    /* An index can also contain attestations and other architectures. Missing
     * platform is allowed here; the selected config is always checked below. */
    if (!r) r = md_json_query(db, json,
        "SELECT value FROM json_each(?1,'$.manifests') WHERE type='object' "
        "AND (?2 IS NULL OR json_extract(value,'$.annotations.\"org.opencontainers.image.ref.name\"')=?2) "
        "AND (json_type(value,'$.platform') IS NULL OR "
        "(json_extract(value,'$.platform.os')='linux' AND json_extract(value,'$.platform.architecture')='arm64' "
        "AND coalesce(json_extract(value,'$.platform.variant'),'v8')='v8'))", &q);
    if (!r && reference && sqlite3_bind_text(q, 2, reference, -1, SQLITE_STATIC) != SQLITE_OK) r = -ENOMEM;
    if (!r) {
        int rc = sqlite3_step(q);
        if (rc != SQLITE_ROW) r = rc == SQLITE_DONE ? -ENOENT : -EINVAL;
        else r = descriptor_read(db, (const char *)sqlite3_column_text(q, 0), out);
        if (!r && (rc = sqlite3_step(q)) != SQLITE_DONE) {
            md_image_descriptor_free(out);
            r = rc == SQLITE_ROW ? -ENOTUNIQ : -EINVAL;
        }
    }
    sqlite3_finalize(q);
    return r;
}
static int select_manifest(sqlite3 *db, int blobs, int scratch, const char *json, const char *reference,
        unsigned depth, struct md_image_oci *out) {
    if (depth >= MD_IMAGE_MAX_MANIFEST_DEPTH) return -ELOOP;
    struct md_image_descriptor d = {0};
    int r=md_image_index_descriptor(db,json,reference,&d);
    int index = 0;
    if (!r) r = md_image_manifest_kind(d.media, &index);
    char *document = NULL;
    if (!r) r = blob_json(db, blobs, scratch, &d, &document);
    if (!r && index) r = select_manifest(db, blobs, scratch, document, NULL, depth+1, out);
    if (!r && !index) {
        out->manifest = document; document = NULL;
        out->identity = d; memset(&d, 0, sizeof(d));
    }
    free(document); md_image_descriptor_free(&d); return r;
}
int md_image_oci_read(sqlite3 *db, int layout, int blobs, int scratch, const char *reference,
        struct md_image_oci *out) {
    memset(out, 0, sizeof(*out));
    char *json = NULL;
    int r = md_json_read_at(db, layout, "oci-layout", &json);
    if (!r) r = expect(db, json, "$.imageLayoutVersion", "1.0.0");
    free(json); json = NULL;
    if (!r) r = md_json_read_at(db, layout, "index.json", &json);
    if (!r) r = select_manifest(db, blobs, scratch, json, reference, 0, out);
    free(json);
    struct md_image_descriptor config = {0};
    if (!r) r = md_image_config_descriptor(db,out->manifest,&config);
    if (!r) r = blob_json(db, blobs, scratch, &config, &out->config);
    if (!r) r = md_image_config_validate(db,out->config);
    md_image_descriptor_free(&config);
    if (r) md_image_oci_free(out);
    return r;
}
int md_image_config_descriptor(sqlite3 *db,const char *manifest,struct md_image_descriptor *config) {
    memset(config,0,sizeof(*config));
    int r=md_image_schema(db,manifest);
    sqlite3_stmt *q = NULL;
    if (!r) r = md_json_query(db, manifest,
        "SELECT json_extract(?1,'$.config') WHERE json_type(?1,'$.config')='object'", &q);
    if (!r) {
        if (sqlite3_step(q) != SQLITE_ROW || sqlite3_column_type(q, 0) != SQLITE_TEXT) r = -EINVAL;
        else r = descriptor_read(db, (const char *)sqlite3_column_text(q, 0), config);
    }
    sqlite3_finalize(q);
    if (!r && strcmp(config->media, "application/vnd.oci.image.config.v1+json")
            && strcmp(config->media, "application/vnd.docker.container.image.v1+json")) r = -ENOTSUP;
    if (r) md_image_descriptor_free(config);
    return r;
}
int md_image_config_validate(sqlite3 *db,const char *config) {
    int r=expect(db, config, "$.os", "linux");
    if (!r) r=expect(db, config, "$.architecture", "arm64");
    if (!r) r=expect(db, config, "$.rootfs.type", "layers");
    return r;
}
int md_image_unpack(int blobs, int scratch, int private_blobs, const struct md_image_descriptor *d, const char *diff, int *out) {
    *out = -1;
    int filter;
    if (!strcmp(d->media, "application/vnd.oci.image.layer.v1.tar")) filter = ARCHIVE_FILTER_NONE;
    else if (!strcmp(d->media, "application/vnd.oci.image.layer.v1.tar+gzip")
            || !strcmp(d->media, "application/vnd.docker.image.rootfs.diff.tar.gzip")) filter = ARCHIVE_FILTER_GZIP;
    else if (!strcmp(d->media, "application/vnd.oci.image.layer.v1.tar+zstd")) filter = ARCHIVE_FILTER_ZSTD;
    else return -ENOTSUP;
    int fd = -1, result = -1;
    int r = md_image_blob(blobs, private_blobs ? -1 : scratch, d->digest, d->size, &fd);
    if (!r && filter == ARCHIVE_FILTER_NONE) {
        if (strcmp(d->digest,diff)) r=-EBADMSG;
        else { *out=fd; return 0; }
    }
    struct archive *ar = NULL;
    char hash[65];
    if (!r && filter != ARCHIVE_FILTER_NONE) {
        ar = archive_read_new();
        if (!ar) r = -ENOMEM;
        if (!r && archive_read_support_format_raw(ar) != ARCHIVE_OK) r = -ENOTSUP;
        if (!r && archive_read_support_filter_by_code(ar, filter) != ARCHIVE_OK) r = -ENOTSUP;
        if (!r && lseek(fd, 0, SEEK_SET) < 0) r = -errno;
        if (!r && archive_read_open_fd(ar, fd, 65536) != ARCHIVE_OK) r = -EBADMSG;
        struct archive_entry *entry;
        if (!r && archive_read_next_header(ar, &entry) != ARCHIVE_OK) r = -EBADMSG;
        if (!r && (archive_filter_count(ar) != 2 || archive_filter_code(ar, 0) != filter)) r = -EBADMSG;
        if (!r && (result=(int)md_host_temporary(scratch,".",0600))<0) r=result;
        if (!r) r = md_image_tar_inflate(ar, result, hash);
        if (!r && archive_read_next_header(ar, &entry) != ARCHIVE_EOF) r = -EBADMSG;
        if (ar && archive_read_close(ar) != ARCHIVE_OK && !r) r = -EBADMSG;
        if (ar) archive_read_free(ar);
    }
    if (!r && strcmp(hash, diff + 7)) r = -EBADMSG;
    if (fd >= 0) close(fd);
    if (r && result >= 0) close(result);
    if (!r) *out = result;
    return r;
}
