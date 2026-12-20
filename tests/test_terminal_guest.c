#define _GNU_SOURCE
#include <asm/termbits.h>
#include <asm/ioctls.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

static void denied(int fd, unsigned command, void *argument, int expected) {
    int result = ioctl(fd, command, argument);
    int error = errno;
    if (result != -1 || error != expected)
        fprintf(stderr, "ioctl fd=%d command=%#x: result=%d errno=%d expected=%d\n",
                fd, command, result, error, expected);
    assert(result == -1 && error == expected);
}

void test_terminal_arguments(int slave) {
    int ordinary = open("/dev/null", O_RDWR | O_CLOEXEC);
    assert(ordinary >= 0);
    /* A bad address, an unmapped group or a nonstandard rate cannot
     * change which operations the selected open description supports. */
    int missing = INT_MAX;
    denied(-1, TIOCSPGRP, (void *)1, EBADF);
    denied(ordinary, TIOCSPGRP, (void *)1, ENOTTY);
    denied(-1, TIOCSPGRP, &missing, EBADF);
    denied(ordinary, TIOCSPGRP, &missing, ENOTTY);
    denied(slave, TIOCSPGRP, &missing, ENOTTY);
    /* On a non-controlling tty Linux can reject the session before
     * copying the group, or the bad pointer before checking the session. */
    assert(ioctl(slave, TIOCSPGRP, (void *)1) == -1 && (errno == ENOTTY || errno == EFAULT));

    struct termios2 rate = {.c_cflag = BOTHER, .c_ospeed = 123457};
    const unsigned commands[] = {TCGETS2, TCSETS2, TCSETSW2, TCSETSF2};
    for (unsigned i = 0; i < sizeof(commands) / sizeof(*commands); ++i) {
        denied(-1, commands[i], (void *)1, EBADF);
        denied(ordinary, commands[i], (void *)1, ENOTTY);
        denied(ordinary, commands[i], &rate, ENOTTY);
        denied(slave, commands[i], (void *)1, EFAULT);
    }
    assert(!close(ordinary));
}

static volatile sig_atomic_t caught;
static void background_write(int number) {
    caught = number;
}

void test_terminal_setters(int terminal) {
    struct termios2 original, actual;
    assert(!ioctl(terminal, TCGETS2, &original));
    struct termios2 rate = original;
    rate.c_cflag = (rate.c_cflag & ~(CBAUD | CIBAUD)) | BOTHER;
    rate.c_ispeed = rate.c_ospeed = 123457;
    int rc = ioctl(terminal, TCSETS2, &rate);
    if (rc) {
        assert(rc == -1 && errno == EOPNOTSUPP);
        assert(!ioctl(terminal, TCGETS2, &actual));
        assert(!memcmp(&actual, &original, sizeof(original)));
    } else {
        assert(!ioctl(terminal, TCGETS2, &actual));
        assert(actual.c_ospeed == rate.c_ospeed && actual.c_ispeed == rate.c_ispeed);
        assert(!ioctl(terminal, TCSETS2, &original));
    }

    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(!setpgid(0, 0));
        struct sigaction action = {.sa_handler = background_write};
        sigemptyset(&action.sa_mask);
        assert(!sigaction(SIGTTOU, &action, NULL));
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGTTOU);
        assert(!sigprocmask(SIG_UNBLOCK, &mask, NULL));
        /* Job control precedes the input copy, even on a legacy tty. */
        const unsigned commands[] = {TIOCSPGRP, TCSETS2, TCSETSW2, TCSETSF2};
        for (unsigned i = 0; i < sizeof(commands) / sizeof(*commands); ++i) {
            caught = 0;
            denied(terminal, commands[i], (void *)1, EINTR);
            assert(caught == SIGTTOU);
        }
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: the devpts deadline bounds the background child's exit. */
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}
