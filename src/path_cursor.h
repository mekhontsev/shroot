#ifndef MD_PATH_CURSOR_H
#define MD_PATH_CURSOR_H
#include <errno.h>
#include <linux/limits.h>
#include <string.h>

enum { MD_PATH_LINK_MAX = 40 };

static inline const char *md_path_skip_slashes(const char *p) {
    while (*p == '/') ++p;
    return p;
}
/* A bare descriptor names the object. A trailing slash requires a directory. */
static inline const char *md_path_relative_tail(const char *suffix) {
    const char *tail=md_path_skip_slashes(suffix);
    return *tail || !*suffix ? tail : ".";
}

/* Classify provider prefixes only. Actual lookup must still check each
 * directory, including "."; never discard a parent step here. */
static inline const char *md_path_skip_dots(const char *p) {
    for (;;) {
        p = md_path_skip_slashes(p);
        if (p[0] != '.' || (p[1] && p[1] != '/')) return p;
        ++p;
    }
}
static inline int md_path_dev_shm(const char *tail) {
    const char *s = md_path_skip_dots(tail);
    return s[0]=='s' && s[1]=='h' && s[2]=='m' && (!s[3] || s[3]=='/');
}

/* Preserve separators in the unconsumed suffix: a trailing slash changes
 * lookup semantics. The walker, not this cursor, interprets "." and "..". */
struct md_path_cursor {
    const char *tail, *end;
};
static inline int md_path_take(struct md_path_cursor *path, char name[NAME_MAX+1]) {
    const char *start = md_path_skip_slashes(path->tail), *end = start;
    while (*end && *end != '/') ++end;
    size_t n = (size_t)(end-start);
    if (n > NAME_MAX) return -ENAMETOOLONG;
    if (name) {
        memcpy(name, start, n);
        name[n] = 0;
    }
    path->tail = end;
    return (int)n;
}

/* Borrow the input until the first link. Keep the suffix against the end
 * of scratch thereafter. One extra readlink byte detects a truncated target;
 * it can overlap the suffix only on error, when the walk is discarded. */
static inline size_t md_path_link_space(struct md_path_cursor *path, char scratch[PATH_MAX]) {
    char *end = scratch+PATH_MAX-1;
    if (path->end != end) {
        size_t n = (size_t)(path->end-path->tail);
        memmove(end-n, path->tail, n+1);
        path->tail = end-n;
        path->end = end;
    }
    return (size_t)(path->tail-scratch)+1;
}
static inline int md_path_link_finish(struct md_path_cursor *path, char scratch[PATH_MAX], long n) {
    if (n < 0) return (int)n;
    if (!n) return -ENOENT;
    if (n > path->tail-scratch) return -ENAMETOOLONG;
    char *start = scratch + ((path->tail-scratch)-n);
    if (start != scratch) memmove(start, scratch, (size_t)n);
    path->tail = start;
    return 0;
}
#endif
