#ifndef SHROOT_TEST_DIRECTORY_ENTRIES_H
#define SHROOT_TEST_DIRECTORY_ENTRIES_H

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Only return NULL for EOF. Calls in a loop body may change errno. */
static inline struct dirent *md_test_directory_next(DIR *dir) {
    errno = 0;
    struct dirent *entry = readdir(dir);
    if (!entry && errno) { perror("readdir"); abort(); }
    return entry;
}

/* Consume a temporary, NULL-terminated list of expected names in any order.
 * Matching removes one name, so a duplicate cannot hide a missing entry. */
static inline int md_test_directory_exact(DIR *dir, const char **pending) {
    for (struct dirent *entry; (entry = md_test_directory_next(dir));) {
        const char **match = pending;
        while (*match && strcmp(*match, entry->d_name)) ++match;
        if (!*match) {
            fprintf(stderr, "unexpected or duplicate directory entry: %s\n", entry->d_name);
            return 0;
        }
        *match = *pending;
        ++pending;
    }
    if (*pending) fprintf(stderr, "missing directory entry: %s\n", *pending);
    return !*pending;
}

#endif
