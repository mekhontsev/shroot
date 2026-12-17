#ifndef MD_STORAGE_PATHS_H
#define MD_STORAGE_PATHS_H
#include <stddef.h>
#include <sqlite3.h>

int md_storage_directory_path(int directory, char *path, size_t size);
int md_storage_relative_path(const char *directory, const char *target, char *path, size_t size);
/* Lexical absolute source identity; works even when a backing is missing. */
int md_storage_source_path(const char *directory, const char *source, char *path, size_t size);
const char *md_storage_source_column(sqlite3_stmt *, int column);
/* Caller owns the metadata transaction and keeps both roots stable.
 * A whole-library move also requires every physical source inside boundary. */
int md_storage_sources_rebase(sqlite3 *, const char *previous, const char *destination, const char *boundary);
#endif
