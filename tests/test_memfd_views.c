#define _GNU_SOURCE
#include "kernel_clone.h"
#include "test_child.h"
#include "test_fd_capacity.h"
#include "test_fd_count.h"
#include "test_fd_custody.h"
#include "test_fd_flags.h"
#include "test_fd_rights.h"
#include <linux/filter.h>
#include <linux/memfd.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/stat.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

/* Count all descriptors and check low slot occupancy and flags separately. */
struct balance {
    struct custody_table slots;
    unsigned count;
};

static struct balance snapshot(void) {
    struct balance saved = {.count = md_test_open_fds()};
    custody_snapshot(&saved.slots);
    return saved;
}

static void check_balance(const struct balance *before) {
    assert(before->count == md_test_open_fds());
    struct custody_transport none = {.fd = -1};
    custody_check(&before->slots, &none, 0);
}

static void confine(int trap_clone) {
    unsigned denied = SECCOMP_RET_ERRNO | EPERM;
    struct sock_filter rules[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, trap_clone ? SECCOMP_RET_TRAP : denied),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_seccomp, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prctl, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECCOMP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, denied),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof(rules) / sizeof(*rules), rules};
    assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    assert(!syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program));
    assert(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == -1 && errno == EPERM);
    assert(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == -1 && errno == EPERM);
    if (!trap_clone) {
        assert(syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0) == -1 && errno == EPERM);
        assert(syscall(SYS_clone3, NULL, 0) == -1 && errno == EPERM);
    }
}

static void check_mapping(int fd, int writer, int cow) {
    size_t size = getpagesize();
    void *view = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    assert(view != MAP_FAILED && !memcmp(view, "live", 4));
    if (writer >= 0) {
        assert(pwrite(writer, "next", 4, 0) == 4 && !memcmp(view, "next", 4));
        assert(pwrite(writer, "live", 4, 0) == 4);
    }
    assert(mprotect(view, size, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    assert(!munmap(view, size));
    if (cow) {
        view = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        assert(view != MAP_FAILED);
        memcpy(view, "copy", 4);
        assert(!munmap(view, size));
    }
    char data[4];
    assert(pread(fd, data, sizeof(data), 0) == 4 && !memcmp(data, "live", 4));
}

static void wait_mapper(pid_t pid, int killed) {
    int status;
    /* EVENT_WAIT: the fixture deadline bounds completion or SIGKILL reaping. */
    assert(md_test_wait_child(&pid, &status, 0) > 0);
    if (killed) assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    else assert(WIFEXITED(status) && !WEXITSTATUS(status));
}

struct mapper { int fd, ready; };
static int map_shared_table(void *context) {
    struct mapper *m = context;
    assert(!prctl(PR_SET_DUMPABLE, 0));
    confine(m->ready < 0);
    if (m->ready < 0) {
        for (int i = 0; i < 128; ++i) check_mapping(m->fd, -1, 0);
        return 0;
    }
    size_t size = getpagesize();
    int first = 1;
    for (;;) {
        void *view = mmap(NULL, size, PROT_READ, MAP_SHARED, m->fd, 0);
        assert(view != MAP_FAILED);
        if (first) {
            assert(write(m->ready, "x", 1) == 1);
            first = 0;
        }
        assert(!munmap(view, size));
    }
}

/* CLONE_FILES, not CLONE_VM: each mapper has its own stack copy. */
static pid_t start_mapper(int fd, int ready) {
    static _Alignas(16) char stack[65536];
    struct mapper input = {fd, ready};
    pid_t pid = md_test_clone(map_shared_table, stack + sizeof(stack), CLONE_FILES | SIGCHLD, &input);
    assert(pid > 0);
    return pid;
}

static void cancel_mappers(int fd) {
    struct balance before = snapshot();
    for (int i = 0; i < 12; ++i) {
        int ready[2];
        assert(!pipe2(ready, O_CLOEXEC));
        pid_t child = start_mapper(fd, ready[1]);
        int peer = (int)syscall(SYS_pidfd_open, child, 0);
        assert(peer >= 0);
        /* EVENT_WAIT: our table also owns the writer. Watch the child so
         * early exit fails immediately rather than waiting for pipe EOF. */
        struct pollfd events[] = {{.fd = ready[0], .events = POLLIN}, {.fd = peer, .events = POLLIN}};
        assert(poll(events, 2, -1) == 1 && events[0].revents == POLLIN);
        char byte;
        assert(read(ready[0], &byte, 1) == 1 && byte == 'x');
        assert(!kill(child, SIGKILL));
        wait_mapper(child, 1);
        assert(!close(peer) && !close(ready[0]) && !close(ready[1]));
        check_balance(&before);
    }
}

static void mutable_views(int fd, int shared) {
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        confine(1);
        struct balance before = snapshot();
        for (int i = 0; i < 12; ++i) check_mapping(fd, -1, 1);
        check_balance(&before);
        _exit(0);
    }
    wait_mapper(child, 0);
    if (!shared) return;
    cancel_mappers(fd);
    struct balance before = snapshot();
    pid_t children[4];
    for (int i = 0; i < 4; ++i) children[i] = start_mapper(fd, -1);
    for (int i = 0; i < 4; ++i) wait_mapper(children[i], 0);
    check_balance(&before);
}

static void sealed_transfer(int writer, int fd, int other, int seals) {
    struct stat expected;
    assert(!fstat(fd, &expected) && lseek(fd, 0, SEEK_CUR) == 4);
    int sockets[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets));
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(!close(sockets[0]) && !close(writer) && !close(fd) && !close(other));
        assert(!prctl(PR_SET_DUMPABLE, 0));
        confine(0);
        int received = md_test_receive_fd(sockets[1], 0);
        struct stat actual;
        assert(!fstat(received, &actual) && actual.st_dev == expected.st_dev
               && actual.st_ino == expected.st_ino && lseek(received, 0, SEEK_CUR) == 4);
        assert(fcntl(received, F_GET_SEALS) == seals);
        check_mapping(received, -1, 1);
        struct balance before = snapshot();
        for (int i = 0; i < 24; ++i) {
            check_mapping(received, -1, 1);
            assert(mmap((void *)1, getpagesize(), PROT_READ, MAP_SHARED | MAP_FIXED,
                        received, 0) == MAP_FAILED && errno == EINVAL);
        }
        check_balance(&before);
        assert(!close(received) && !close(sockets[1]));
        _exit(0);
    }
    assert(!close(sockets[1]));
    md_test_send_fd(sockets[0], fd, 0);
    assert(!close(sockets[0]) && !close(writer) && !close(fd) && !close(other));
    wait_mapper(child, 0);
}

static int reopen_readonly(int fd) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    int reopened = open(path, O_RDONLY | O_CLOEXEC);
    if (reopened < 0) perror(path);
    assert(reopened >= 0 && (md_test_status_flags(reopened) & O_ACCMODE) == O_RDONLY);
    struct stat a, b;
    assert(!fstat(fd, &a) && !fstat(reopened, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
    return reopened;
}

static void exercise_views(int writer, int shared) {
    size_t page = getpagesize();
    assert(!ftruncate(writer, page) && write(writer, "live", 4) == 4);
    int fd = reopen_readonly(writer), other = reopen_readonly(fd);
    char data[4];
    assert(lseek(fd, 0, SEEK_CUR) == 0 && read(fd, data, 4) == 4 && !memcmp(data, "live", 4));
    assert(lseek(other, 0, SEEK_CUR) == 0 && lseek(other, 0, SEEK_END) == (off_t)page);
    struct pollfd item = {.fd = fd, .events = POLLIN | POLLOUT};
    assert(poll(&item, 1, 0) == 1 && item.revents == item.events);
    int epoll = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event event = {.events = EPOLLIN};
    assert(epoll >= 0 && epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == -1 && errno == EPERM);
    assert(!close(epoll));
    assert(write(fd, "x", 1) == -1 && errno == EBADF);
    assert(pwrite(fd, "x", 1, 0) == -1 && errno == EBADF);
    assert(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == -1 && errno == EPERM);
    check_mapping(fd, writer, 1);
    mutable_views(fd, shared);
    int seals = fcntl(writer, F_GET_SEALS);
    assert(seals >= 0);
    int added = F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_FUTURE_WRITE;
    assert(!fcntl(writer, F_ADD_SEALS, added));
    assert(fcntl(fd, F_GET_SEALS) == (seals | added));
    struct rlimit saved = md_test_fd_limit();
    struct md_test_fd_fill fill = {0};
    md_test_fd_fill(&fill, writer);
    check_mapping(fd, -1, 0);
    md_test_fd_drain(&fill);
    assert(!setrlimit(RLIMIT_NOFILE, &saved));
    if (shared) cancel_mappers(fd);
    sealed_transfer(writer, fd, other, seals | added);
}

int test_memfd_views(void) {
    for (int protected = 0; protected < 2; ++protected) {
        assert(!prctl(PR_SET_DUMPABLE, !protected));
        for (int noexec = 0; noexec < 2; ++noexec) {
            int flags = MFD_CLOEXEC | MFD_ALLOW_SEALING | (noexec ? MFD_NOEXEC_SEAL : 0);
            int writer = (int)syscall(SYS_memfd_create, "md-readonly-view", flags);
            if (writer == -1 && noexec && errno == EINVAL) continue;
            assert(writer >= 0);
            exercise_views(writer, !protected && !noexec);
        }
    }
    puts("PASS live readonly memfd: seals, independent offsets, shared/COW mappings, fork and SCM_RIGHTS");
    return 0;
}
