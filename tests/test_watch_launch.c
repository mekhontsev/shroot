#define _GNU_SOURCE
#include "test_child.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

struct launch { pid_t pid; int output; };
static struct launch children[4];
static unsigned count;
static const char *user = "2000:2000";
static void cleanup(void) {
    for (unsigned i = 0; i < count; ++i)
        if (children[i].pid > 0) kill(children[i].pid, SIGTERM);
    for (unsigned i = 0; i < count; ++i) {
        int status;
        if (children[i].pid > 0) md_test_wait_child(&children[i].pid, &status, 0);
    }
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"launch line=%d %s errno=%d\n",__LINE__,#x,errno); exit(1); } } while (0)
static struct launch *launch(const char *run, const char *store, const char *mode) {
    CHECK(count < sizeof(children) / sizeof(*children));
    int p[2]; CHECK(!pipe2(p, O_CLOEXEC));
    pid_t pid = fork(); CHECK(pid >= 0);
    if (!pid) {
        count = 0;
        close(p[0]);
        if (p[1] == STDOUT_FILENO) CHECK(!fcntl(p[1], F_SETFD, 0));
        else { CHECK(dup2(p[1], STDOUT_FILENO) == STDOUT_FILENO); close(p[1]); }
        if (!strcmp(mode, "gio")) {
            execl(run, run, "--statistics", "--user", user, "--store", store, "--home", "/tmp", "--cwd", "/", "--",
                "/bin/watch-gio", "/tmp/shared", (char *)NULL);
            _exit(127);
        }
        execl(run, run, "--user", user, "--store", store, "--home", "/tmp", "--cwd", "/", "--", "/bin/watch", "shared", mode,
            "/tmp/shared", (char *)NULL);
        _exit(127);
    }
    close(p[1]);
    children[count] = (struct launch){pid, p[0]};
    return &children[count++];
}
static void complete(struct launch *child) {
    int output = child->output;
    char bytes[512]; ssize_t n;
    while ((n = read(output, bytes, sizeof(bytes))) > 0) CHECK(write(STDOUT_FILENO, bytes, (size_t)n) == n);
    CHECK(!n); close(output);
    int status;
    CHECK(md_test_wait_child(&child->pid, &status, 0) > 0);
    CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
}
static void ready(int output) {
    const char *expected = "READY\n";
    for (unsigned i = 0; expected[i]; ++i) {
        struct pollfd p = {output, POLLIN, 0};
        /* EVENT_WAIT: observer publishes successful watch registration; expiry fails. */
        CHECK(poll(&p, 1, 5000) == 1);
        char c; CHECK(read(output, &c, 1) == 1 && c == expected[i]);
    }
}
int main(int argc, char **argv) {
    CHECK(argc >= 3);
    int gio_mode=0;
    for (int i=3;i<argc;++i) {
        if (!strcmp(argv[i],"--user")) { CHECK(i+1<argc); user=argv[++i]; }
        else { CHECK(!strcmp(argv[i],"gio") && !gio_mode); gio_mode=1; }
    }
    CHECK(!atexit(cleanup));
    if (gio_mode) {
        struct launch *gio = launch(argv[1], argv[2], "gio"); ready(gio->output);
        complete(launch(argv[1], argv[2], "writer"));
        complete(gio); return 0;
    }
    complete(launch(argv[1], argv[2], "setup"));
    struct launch *a = launch(argv[1], argv[2], "observer"); ready(a->output);
    struct launch *b = launch(argv[1], argv[2], "observer"); ready(b->output);
    complete(launch(argv[1], argv[2], "writer"));
    complete(a); complete(b);
    puts("PASS two independent watch owners observe a third launch on one store");
    return 0;
}
