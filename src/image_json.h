#ifndef MD_IMAGE_JSON_H
#define MD_IMAGE_JSON_H
#include <sqlite3.h>
#include <stddef.h>
#define MD_IMAGE_JSON_LIMIT (8U * 1024 * 1024)
int md_json_read(sqlite3 *, int fd, char **);
int md_json_read_at(sqlite3 *, int directory, const char *name, char **);
int md_json_copy_text(sqlite3_stmt *, int column, char **out);
int md_json_query(sqlite3 *, const char *, const char *, sqlite3_stmt **);
int md_json_string(sqlite3 *, const char *, const char *, char **);
int md_json_array(sqlite3 *, const char *, const char *, char ***, size_t *);
void md_json_array_free(char **, size_t);
#endif
