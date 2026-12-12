#ifndef SHROOT_TEST_FILTER_COUNT_H
#define SHROOT_TEST_FILTER_COUNT_H
#include <assert.h>
#include <sys/prctl.h>
#include <unistd.h>

/* Only the external observer can distinguish an active filter with no
 * kernel counter from a missing filter. Zero is never a valid reply. */
enum { FILTER_COUNT_UNAVAILABLE = -1 };

static inline int filters(void) {
    char comm[16]={0};
    int count = -1;
    assert(!prctl(PR_GET_NAME,comm));
    assert(write(STDIN_FILENO, comm, sizeof(comm)) == sizeof(comm));
    assert(read(STDIN_FILENO, &count, sizeof(count)) == sizeof(count));
    assert(count > 0 || count == FILTER_COUNT_UNAVAILABLE);
    return count;
}
#endif
