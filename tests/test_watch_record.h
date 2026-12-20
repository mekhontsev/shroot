#ifndef SHROOT_TEST_WATCH_RECORD_H
#define SHROOT_TEST_WATCH_RECORD_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/types.h>

/* Decode the Linux ABI independently of the queue writer. The name borrows
 * the read buffer; an unnamed event has an empty string, never a pointer
 * into the next header. Invalid records do not advance the cursor. */
struct md_test_watch_event {
    int wd;
    uint32_t mask, cookie;
    const char *name;
};

static inline int md_test_watch_next(const void *data, size_t size, size_t *at,
        struct md_test_watch_event *out) {
    struct inotify_event header;
    if (*at > size || size - *at < sizeof(header)) return 0;
    const char *record = (const char *)data + *at;
    memcpy(&header, record, sizeof(header));
    size_t len = header.len;
    const char *name = "";
    if (len) {
        if (len > size - *at - sizeof(header) || len > NAME_MAX + 1
                || len % sizeof(header)) return 0;
        name = record + sizeof(header);
        const char *end = memchr(name, 0, len);
        if (!end || end == name || memchr(name, '/', end - name)) return 0;
        size_t used = (size_t)(end - name) + 1;
        if (len - used >= sizeof(header)) return 0;
        for (size_t i = used; i < len; ++i) if (name[i]) return 0;
    }
    *out = (struct md_test_watch_event){header.wd, header.mask, header.cookie, name};
    *at += sizeof(header) + len;
    return 1;
}

static inline int md_test_watch_single(const void *data, size_t size,
        struct md_test_watch_event *out) {
    size_t at = 0;
    return md_test_watch_next(data, size, &at, out) && at == size;
}

/* Match the registration, not just a plausible watch number. */
static inline int md_test_watch_named(const void *data, ssize_t size, int wd,
        unsigned mask, const char *name) {
    struct md_test_watch_event e;
    return wd > 0 && size > 0 && md_test_watch_single(data, (size_t)size, &e)
        && e.wd == wd && e.mask == mask && !e.cookie && *e.name && !strcmp(e.name, name);
}

#endif
