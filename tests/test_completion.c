#define _GNU_SOURCE
#include "event_wait.h"
#include "test_watch_record.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

/* The producer writes one decimal shell status and a newline. A prefix is
 * not a receipt, and a valid first line cannot hide any trailing bytes. */
static int exit_status(const char *text, size_t size) {
    if (size > 4) return -EINVAL;
    int code = 0;
    for (size_t i = 0; i < size; ++i) {
        if (text[i] == '\n') return i && i + 1 == size ? code : -EINVAL;
        if (text[i] < '0' || text[i] > '9' || i >= 3) return -EINVAL;
        code = 10 * code + text[i] - '0';
        if (code > 255) return -EINVAL;
    }
    return -EAGAIN;
}

static int inspect(int fd, const char *marker, int contains) {
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) return -EINVAL;
    if (!st.st_size) return -EAGAIN;
    if (st.st_size > (marker ? 1024 * 1024 : 4)) return -EFBIG;
    size_t size = (size_t)st.st_size;
    char status[4];
    char *text = marker ? malloc(size) : status;
    if (!text) return -ENOMEM;
    int result = -EAGAIN;
    for (size_t n = 0; n < size;) {
        ssize_t got = read(fd, text + n, size - n);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) {
            if (got < 0) result = -errno;
            goto done;
        }
        n += (size_t)got;
    }
    if (!marker) return exit_status(text, size);
    for (char *start = text, *end; start < text + size; start = end + 1) {
        end = memchr(start, '\n', text + size - start);
        if (!end) break;
        *end = 0;
        if (contains ? strstr(start, marker) != NULL : !strncmp(start, marker, strlen(marker))) {
            puts(start);
            result = 0;
            break;
        }
    }
done:
    if (marker) free(text);
    return result;
}

static int wait_for_change(int watch, const char *name, long deadline) {
    for (;;) {
        /* EVENT_WAIT: only this receipt or queue overflow needs a fresh read.
         * All batches, including unrelated log writes, share one deadline. */
        if (md_event_wait_fd(watch, POLLIN, deadline)) return -1;
        char events[4096];
        ssize_t n = read(watch, events, sizeof(events));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return -1;
        int changed = 0;
        for (size_t at = 0; at < (size_t)n;) {
            struct md_test_watch_event event;
            if (!md_test_watch_next(events, (size_t)n, &at, &event)) return -1;
            if (event.mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF)) return -1;
            if ((event.mask & IN_Q_OVERFLOW) || !strcmp(event.name, name)) changed = 1;
        }
        if (changed) return 0;
    }
}

/* Host-side fixture receipt: compositor window removal is not process completion. */
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--check")) {
        assert(exit_status("", 0) == -EAGAIN && exit_status("25", 2) == -EAGAIN);
        assert(exit_status("0\n", 2) == 0 && exit_status("255\n", 4) == 255);
        assert(exit_status("256\n", 4) == -EINVAL && exit_status("+0\n", 3) == -EINVAL);
        assert(exit_status("0\n\0\n", 4) == -EINVAL && exit_status("\n", 1) == -EINVAL);
        return 0;
    }
    const char *marker = NULL, *path;
    int contains = argc == 4 && !strcmp(argv[1], "--contains");
    if (argc == 4 && (contains || !strcmp(argv[1], "--marker")) && *argv[2]) {
        marker = argv[2]; path = argv[3];
    } else if (argc == 2) path = argv[1];
    else return 125;
    if (*path != '/') return 125;
    const char *name = strrchr(path, '/') + 1;
    if (!*name) return 125;
    char *directory = strndup(path, (size_t)(name - path));
    if (!directory) return 125;
    int watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (watch < 0) { free(directory); return 125; }
    int wd = inotify_add_watch(watch, directory,
        IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF);
    free(directory);
    long now = md_event_now();
    if (wd < 0 || now < 0) { close(watch); return 125; }
    long deadline = now + (marker ? 45000000000LL : 15000000000LL);
    int result = -EAGAIN;
    do {
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            result = inspect(fd, marker, contains);
            close(fd);
            if (result != -EAGAIN) break;
        } else if (errno != ENOENT) break;
    } while (!wait_for_change(watch, name, deadline));
    close(watch);
    if (result < 0) return 125;
    if (!marker) printf("Process exit=%d\n", result);
    return result;
}
