#ifndef SHROOT_TEST_FD_SET_H
#define SHROOT_TEST_FD_SET_H

#include "test_fd_count.h"
#include <assert.h>

/* Independent of the engine's candidate selection and proc traversal order.
 * Storage follows the number of open files, not their highest number. */
struct md_test_fd_set { size_t count; int *numbers; };

static inline int md_test_compare_fd(const void *a,const void *b) {
    return *(const int *)a-*(const int *)b;
}
static inline struct md_test_fd_set md_test_fd_snapshot(DIR *dir,int local) {
    struct md_test_fd_set set={0};
    int observer=local ? dirfd(dir) : -1;
    size_t capacity=0;
    for (int fd;(fd=md_test_fd_next(dir))>=0;) {
        if (fd==observer) continue;
        if (set.count==capacity) {
            capacity=capacity ? 2*capacity : 8;
            set.numbers=realloc(set.numbers,capacity*sizeof(int));
            assert(set.numbers);
        }
        set.numbers[set.count++]=fd;
    }
    if (set.count>1) qsort(set.numbers,set.count,sizeof(int),md_test_compare_fd);
    for (size_t i=1;i<set.count;++i) assert(set.numbers[i-1]!=set.numbers[i]);
    return set;
}

/* Only additions are legal. A closed original cannot offset a leaked FD. */
static inline unsigned md_test_fd_additions(struct md_test_fd_set before,
        struct md_test_fd_set after,int *numbers,unsigned capacity) {
    size_t matched=0;
    unsigned count=0;
    for (size_t i=0;i<after.count;++i) {
        if (matched<before.count && after.numbers[i]==before.numbers[matched]) ++matched;
        else {
            assert(count<capacity);
            numbers[count++]=after.numbers[i];
        }
    }
    assert(matched==before.count);
    return count;
}
#endif
