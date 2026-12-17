#define _GNU_SOURCE
#include "image_launch.h"
#include "image_files.h"
#include "image_presentation.h"
#include "image_json.h"
#include "inode_internal.h"
#include "fs_engine.h"
#include "guest_accounts.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct catalog {
    sqlite3_stmt *entry;
    size_t bytes;
    unsigned count;
};

static int emit(struct md_inode_store *s, struct catalog *catalog, const char *path) {
    char *text = NULL;
    int r = md_image_read_text(s, path, 65536, &text);
    if (r == -ENOENT || r == -EACCES || r == -EFBIG) return 0;
    if (r) return r;
    catalog->bytes += strlen(text);
    if (catalog->bytes > 2 * 1024 * 1024) r = -E2BIG;
    if (!r && !catalog->entry)
        r = mdi_prepare(s, "SELECT json_object('path',?1,'text',?2)", &catalog->entry);
    if (!r) {
        sqlite3_stmt *q = catalog->entry;
        r = mdi_sql_error(sqlite3_bind_text(q, 1, path, -1, SQLITE_STATIC));
        if (!r) r = mdi_sql_error(sqlite3_bind_text(q, 2, text, -1, SQLITE_STATIC));
        if (!r) {
            const char *row = sqlite3_step(q) == SQLITE_ROW ? (const char *)sqlite3_column_text(q, 0) : NULL;
            if (!row || puts(row) == EOF) r = -EIO;
        }
        sqlite3_reset(q);
        sqlite3_clear_bindings(q);
    }
    free(text);
    return r;
}

static int scan(struct md_inode_store *s, const char *path, unsigned depth, struct catalog *catalog) {
    if (depth > 8) return -E2BIG;
    int fd = md_inode_open(s, -1, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd == -ENOENT || fd == -EACCES) return 0;
    if (fd < 0) return fd;
    struct md_image_directory dir = {0};
    int r = 0, length;
    while ((length = md_image_directory_next(s, fd, &dir)) > 0) {
        if (++catalog->count > 4096) { r = -E2BIG; break; }
        int directory = dir.type == DT_DIR;
        if (dir.type == DT_UNKNOWN) {
            struct stat st;
            r = md_inode_stat(s, fd, dir.name, AT_SYMLINK_NOFOLLOW, &st);
            if (r == -ENOENT) { r = 0; continue; }
            if (r) break;
            directory = S_ISDIR(st.st_mode);
        }
        if (!directory && (length <= 8 || strcmp(dir.name + length - 8, ".desktop"))) continue;
        char child[PATH_MAX];
        if (snprintf(child, sizeof(child), "%s/%s", path, dir.name) >= (int)sizeof(child)) {
            r = -ENAMETOOLONG;
            break;
        }
        r = directory ? scan(s, child, depth + 1, catalog) : emit(s, catalog, child);
        if (r) break;
    }
    close(fd);
    return length < 0 ? length : r;
}
int md_image_applications(const char *store, int roots_only) {
    struct md_inode_store *s = NULL;
    int r = md_inode_store_open_inspect(store, &s), guest = 0;
    struct md_filesystem fs = {.store=s};
    struct md_identity identity = {0}; struct md_guest_account account = {0};
    char *json = NULL;
    if (!r) r = md_image_config_read(s, &json);
    if (!r) r = md_image_config_account(&fs, json, NULL, &identity, &account, &guest);
    char **env = NULL; size_t env_count = 0;
    if (!r) r = md_json_array(s->db, json, "$.config.Env", &env, &env_count);
    const char *user_home = md_image_environment_value(env, env_count, "HOME");
    if (!user_home || *user_home != '/') user_home = account.home;
    const char *data_home = md_image_environment_value(env, env_count, "XDG_DATA_HOME");
    char home[PATH_MAX];
    if (!r && snprintf(home, sizeof(home), "%s/.local/share", user_home) >= (int)sizeof(home)) r = -ENAMETOOLONG;
    const char *directories = md_image_environment_value(env, env_count, "XDG_DATA_DIRS");
    char *dirs = strdup(directories && *directories ? directories : "/usr/local/share:/usr/share");
    if (!dirs && !r) r = -ENOMEM;
    const char *roots[33] = {data_home && *data_home == '/' ? data_home : home};
    unsigned root_count = 1;
    char *cursor = dirs, *part;
    while (!r && (part = strsep(&cursor, ":"))) {
        if (*part != '/') continue;
        if (root_count == 33) r = -E2BIG;
        else roots[root_count++] = part;
    }
    if (!r && roots_only) {
        for (unsigned i=0;!r && i<root_count;++i) {
            r = md_image_hex(stdout, (const unsigned char *)roots[i], strlen(roots[i]));
            if (!r && putchar('\n') == EOF) r = -EIO;
        }
    } else if (!r) {
        struct catalog catalog = {0};
        for (unsigned i = 0; i < root_count && !r; ++i) {
            char path[PATH_MAX];
            if (snprintf(path, sizeof(path), "%s/applications", roots[i]) >= (int)sizeof(path)) r = -ENAMETOOLONG;
            else r = scan(s, path, 0, &catalog);
        }
        sqlite3_finalize(catalog.entry);
    }
    md_inode_store_close(s); md_identity_release(&identity); md_json_array_free(env, env_count);
    free(dirs); free(json); return r;
}
