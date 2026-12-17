#ifndef SHROOT_FILE_QUERY_H
#define SHROOT_FILE_QUERY_H
#include "shroot.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

enum { MD_FILE_GROUPS = 64, MD_FILE_BYTES = 128 * 1024, MD_FILE_ARGUMENTS = 4096 };
struct md_file_query {
    enum shroot_file_query kind;
    unsigned limit;
    size_t count;
    struct shroot_file_group groups[MD_FILE_GROUPS];
};

static inline int md_file_query_limits(enum shroot_file_query kind, unsigned limit, size_t count) {
    if ((unsigned)kind > SHROOT_LIST_DIRECTORIES || !limit || limit > MD_FILE_BYTES || !count) return -EINVAL;
    return count > MD_FILE_GROUPS || count * limit > 4 * 1024 * 1024 ? -E2BIG : 0;
}

/* The CLI and standalone worker accept exactly the same group framing. */
static inline int md_file_query_parse(struct md_file_query *q, const char *kind, const char *bound,
        int argc, char **argv) {
    if (!strcmp(kind, "read")) q->kind = SHROOT_READ_FILES;
    else if (!strcmp(kind, "list")) q->kind = SHROOT_LIST_DIRECTORIES;
    else return -EINVAL;
    if (*bound < '0' || *bound > '9' || argc <= 0) return -EINVAL;
    char *end;
    unsigned long limit = strtoul(bound, &end, 10);
    if (*end || limit > MD_FILE_BYTES) return -EINVAL;
    if (argc > MD_FILE_ARGUMENTS) return -E2BIG;
    q->limit = (unsigned)limit;
    q->count = 0;
    for (int start = 0, i = 0; i <= argc; ++i) {
        if (i < argc && argv[i][0] == '/') continue;
        if (i == start || (i < argc && strcmp(argv[i], "--next"))) return -EINVAL;
        if (q->count == MD_FILE_GROUPS) return -E2BIG;
        q->groups[q->count++] = (struct shroot_file_group){(const char *const *)(argv + start), (size_t)(i - start)};
        start = i + 1;
    }
    return md_file_query_limits(q->kind, q->limit, q->count);
}
#endif
