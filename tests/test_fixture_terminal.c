#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    assert(argc == 2);
    int foreground = !strcmp(argv[1], "foreground");
    assert(foreground || !strcmp(argv[1], "isolated"));

    sigset_t resize, pending;
    assert(sigemptyset(&resize) == 0 && sigaddset(&resize, SIGWINCH) == 0);
    assert(sigprocmask(SIG_BLOCK, &resize, NULL) == 0);
    assert(signal(SIGWINCH, SIG_DFL) != SIG_ERR);
    assert(sigpending(&pending) == 0 && sigismember(&pending, SIGWINCH) == 0);

    struct winsize size;
    assert(ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0);
    size.ws_col ^= 1;
    assert(ioctl(STDOUT_FILENO, TIOCSWINSZ, &size) == 0);
    assert(sigpending(&pending) == 0);
    int received = sigismember(&pending, SIGWINCH);
    if (received != foreground) {
        fprintf(stderr, "%s: SIGWINCH pending=%d, expected=%d\n", argv[1], received, foreground);
        return 1;
    }
    return 0;
}
