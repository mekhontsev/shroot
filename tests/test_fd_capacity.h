#ifndef MD_TEST_FD_CAPACITY_H
#define MD_TEST_FD_CAPACITY_H

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/resource.h>
#include <unistd.h>

/* Size a capacity fixture independently of the login shell's soft limit.
 * Never change the hard limit or reduce the workload to fit it. */
struct md_test_fd_capacity { struct rlimit saved; int changed, guard; };

static inline struct md_test_fd_capacity md_test_fd_reserve(rlim_t wanted) {
    struct md_test_fd_capacity scope={.guard=-1};
    assert(!getrlimit(RLIMIT_NOFILE,&scope.saved));
    if (wanted>scope.saved.rlim_max) wanted=scope.saved.rlim_max;
    scope.changed=wanted>scope.saved.rlim_cur;
    if (scope.changed) {
        struct rlimit limit=scope.saved;
        limit.rlim_cur=wanted;
        assert(!setrlimit(RLIMIT_NOFILE,&limit));
    }
    return scope;
}

/* In a single-owner fixture these are the lowest free numbers, even with
 * holes. Cap the table there, then close one probe per slot the operation
 * may consume. Not for tests that also need a high SCM_RIGHTS quota. */
static inline struct md_test_fd_capacity md_test_fd_hold(int *held,unsigned count) {
    struct md_test_fd_capacity scope={.guard=-1};
    assert(count && !getrlimit(RLIMIT_NOFILE,&scope.saved));
    held[0]=open("/dev/null",O_RDONLY|O_CLOEXEC);
    assert(held[0]>=0);
    for (unsigned i=1;i<count;++i) {
        held[i]=fcntl(held[0],F_DUPFD_CLOEXEC,0);
        assert(held[i]>held[i-1]);
    }
    struct rlimit limit=scope.saved;
    limit.rlim_cur=(rlim_t)held[count-1]+1;
    scope.changed=limit.rlim_cur!=scope.saved.rlim_cur;
    if (scope.changed) assert(!setrlimit(RLIMIT_NOFILE,&limit));
    return scope;
}

static inline struct md_test_fd_capacity md_test_fd_slots(unsigned count) {
    int probes[count ? count : 1];
    struct md_test_fd_capacity scope=md_test_fd_hold(probes,count ? count : 1);
    if (!count) scope.guard=probes[0];
    while (count) assert(!close(probes[--count]));
    return scope;
}

static inline void md_test_fd_restore(struct md_test_fd_capacity scope) {
    if (scope.changed) assert(!setrlimit(RLIMIT_NOFILE,&scope.saved));
    if (scope.guard>=0) assert(!close(scope.guard));
}

/* CLONE_FILES: adjust only the receiver's quota. Even temporary probe
 * descriptors would change the table observed by its surviving peer.
 * The table must be stable until the receiver starts its operation. */
static inline struct rlimit md_test_fd_receiver_limit(unsigned available) {
    struct rlimit saved;
    assert(!getrlimit(RLIMIT_NOFILE,&saved));
    for (rlim_t fd=0;fd<saved.rlim_cur && fd<=INT_MAX;++fd) {
        if (fcntl((int)fd,F_GETFD)>=0) continue;
        assert(errno==EBADF);
        if (available) { --available; continue; }
        struct rlimit limit=saved;
        limit.rlim_cur=fd;
        assert(!setrlimit(RLIMIT_NOFILE,&limit));
        return saved;
    }
    /* No further hole: the inherited limit may already be exact. */
    assert(!available);
    return saved;
}

/* Unlike md_test_fd_slots(), these fixtures need a fixed SCM_RIGHTS quota
 * or an actual saturated interval. Set the limit before cloning a task
 * which must inherit it; CLONE_FILES alone does not share rlimits. */
enum { MD_TEST_FD_LIMIT=64 };
struct md_test_fd_fill { unsigned count; int held[MD_TEST_FD_LIMIT]; };

static inline struct rlimit md_test_fd_limit(void) {
    struct rlimit saved;
    assert(!getrlimit(RLIMIT_NOFILE,&saved) && saved.rlim_max>=MD_TEST_FD_LIMIT);
    struct rlimit limit=saved;
    limit.rlim_cur=MD_TEST_FD_LIMIT;
    assert(!setrlimit(RLIMIT_NOFILE,&limit));
    return saved;
}

/* A child which exits with its private table may omit the release list.
 * The last allocated number is not necessarily the limit minus one. */
static inline int md_test_fd_fill_bounded(int source,unsigned limit,int *held,unsigned *count) {
    int last=-1,fd;
    while ((fd=fcntl(source,F_DUPFD_CLOEXEC,0))>=0) {
        assert((unsigned)fd<limit);
        if (held) {
            assert(*count<limit);
            held[(*count)++]=fd;
        }
        last=fd;
    }
    assert(errno==EMFILE);
    return last;
}
static inline int md_test_fd_fill(struct md_test_fd_fill *fill,int source) {
    return md_test_fd_fill_bounded(source,MD_TEST_FD_LIMIT,fill ? fill->held : NULL,fill ? &fill->count : NULL);
}

static inline int md_test_fd_vacate(struct md_test_fd_fill *fill) {
    assert(fill->count);
    int fd=fill->held[--fill->count];
    assert(!close(fd));
    return fd;
}

static inline void md_test_fd_drain(struct md_test_fd_fill *fill) {
    while (fill->count) md_test_fd_vacate(fill);
}

static inline int md_test_fd_fill_child(int source,unsigned slots) {
    struct md_test_fd_fill fill={0};
    int last=md_test_fd_fill(&fill,source);
    assert(last>=0 && slots<=fill.count);
    while (slots--) last=md_test_fd_vacate(&fill);
    return last;
}

/* /proc enumeration would itself need a free slot. Only use this for
 * the bounded interval, not for general descriptor balance. */
static inline unsigned md_test_fd_low_count(void) {
    unsigned count=0;
    for (int fd=0;fd<MD_TEST_FD_LIMIT;++fd) {
        if (fcntl(fd,F_GETFD)>=0) ++count;
        else assert(errno==EBADF);
    }
    return count;
}
#endif
