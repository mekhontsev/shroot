#ifndef MD_STORAGE_PATHS_H
#define MD_STORAGE_PATHS_H
#include <stddef.h>
#include <sqlite3.h>

int md_storage_directory_path(int directory, char *path, size_t size);
int md_storage_relative_path(const char *directory, const char *target, char *path, size_t size);
/* Preserve symlink traversal for lookup. Only recover lexically if the
 * source parent no longer exists. On -ENOENT, missing holds its normalized path. */
struct stat;
int md_storage_source_parent(const char *directory, const char *source, struct stat *st,
                             char *missing, size_t size);
const char *md_storage_source_column(sqlite3_stmt *, int column);
/* Caller owns the metadata transaction and keeps both roots stable.
 * A whole-library move also requires every physical source inside boundary. */
int md_storage_sources_rebase(sqlite3 *, const char *previous, const char *destination, const char *boundary);
#endif
