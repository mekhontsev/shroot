#define _GNU_SOURCE
#include "test_fd_count.h"
#include "launch_registry.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>

static int visit(const char *id, const struct md_launch_info *info, void *context) {
    assert(strlen(id) == 32 && info->executor_uid == getuid());
    assert(!strcmp(info->program, "/bin/fixture"));
    ++*(int *)context; return 0;
}
static void replaced_registration(const char *store) {
    struct md_launch_registration owner;
    assert(!md_launch_register(&owner,store,"/bin/fixture","/work",1234));
    int dir=dup(owner.directory);
    assert(dir>=0 && !renameat(dir,owner.id,dir,"moved"));
    int replacement=openat(dir,owner.id,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(replacement>=0);
    md_launch_unregister(&owner);
    assert(!unlinkat(dir,owner.id,0));
    assert(!unlinkat(dir,"moved",0));
    close(replacement); close(dir);
}
static void *stale_process_candidate(void *opaque) {
    const char *store=opaque;
    struct md_launch_registration owner;
    assert(!md_launch_register(&owner,store,"/bin/fixture","/work",1234));
    struct md_launch_info info;
    assert(pread(owner.record,&info,sizeof(info),0)==sizeof(info));
    info.pid=(pid_t)syscall(SYS_gettid);
    assert(info.pid!=getpid());
    assert(pwrite(owner.record,&info,sizeof(info),0)==sizeof(info));
    /* A retained discovery record need not still name a process leader. */
    int count=0;
    assert(!md_launch_list(store,visit,&count) && !count);
    assert(md_launch_acquire(&owner,owner.id,&info)==-ESRCH);
    assert(md_launch_stop(store,owner.id)==-ESRCH);
    md_launch_unregister(&owner);
    return NULL;
}
static pid_t launch(const char *store, char id[33]) {
    int ready[2]; assert(!pipe(ready));
    pid_t pid = fork(); assert(pid >= 0);
    if (!pid) {
        md_test_prepare_fd_export();
        close(ready[0]);
        close(STDIN_FILENO);
        close(STDOUT_FILENO);
        struct md_launch_registration owner;
        assert(!md_launch_register(&owner, store, "/bin/fixture", "/work", 1234));
        assert(owner.directory > STDERR_FILENO && owner.record > STDERR_FILENO);
        assert(fcntl(STDIN_FILENO,F_GETFD)<0 && errno==EBADF);
        assert(fcntl(STDOUT_FILENO,F_GETFD)<0 && errno==EBADF);
        assert(write(ready[1], owner.id, 33) == 33);
        // EVENT_WAIT: test termination signal; alarm bounds a broken parent.
        alarm(30); for (;;) pause();
    }
    close(ready[1]);
    // EVENT_WAIT: registry publication; parent alarm fails a broken child.
    assert(read(ready[0], id, 33) == 33); close(ready[0]); return pid;
}
static int crash_launch(const char *store, const char *id) {
    int root = open(store, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    assert(root >= 0);
    struct md_launch_registration owner = {.record = -1,
        .directory = openat(root, "launches", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
    close(root);
    assert(owner.directory >= 0);
    struct md_launch_info info;
    int process = md_launch_acquire(&owner, id, &info);
    close(owner.directory);
    if (process < 0) return process;
    int result = syscall(SYS_pidfd_send_signal, process, SIGKILL, NULL, 0) ? -errno : 0;
    close(process);
    return result;
}
int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "--crash")) {
        int result = crash_launch(argv[2], argv[3]);
        if (result) fprintf(stderr, "crash launch: %s\n", strerror(-result));
        return result ? 1 : 0;
    }
    assert(argc == 1);
    alarm(60);
    char store[] = "./md-launch-XXXXXX";
    assert(mkdtemp(store));
    char a[33], b[33]; pid_t first = launch(store, a), second = launch(store, b);
    int count = 0; assert(!md_launch_list(store, visit, &count) && count == 2);
    assert(!md_launch_stop(store, a));
    int status; assert(waitpid(first, &status, 0) == first && WTERMSIG(status) == SIGTERM);
    count = 0; assert(!md_launch_list(store, visit, &count) && count == 1);
    assert(md_launch_stop(store, a) == -ENOENT);
    assert(!crash_launch(store, b)); assert(waitpid(second, &status, 0) == second && WTERMSIG(status) == SIGKILL);
    count = 0; assert(!md_launch_list(store, visit, &count) && count == 0);
    assert(md_launch_stop(store, "../wrong") == -EINVAL);
    assert(crash_launch(store, b) == -ENOENT);
    assert(crash_launch(store, "../wrong") == -EINVAL);
    pthread_t candidate;
    assert(!pthread_create(&candidate,NULL,stale_process_candidate,store));
    assert(!pthread_join(candidate,NULL));
    replaced_registration(store);
    char records[4096]; snprintf(records, sizeof(records), "%s/launches", store);
    assert(!rmdir(records)); assert(!rmdir(store));
    puts("PASS launch ownership, exact cancellation, independent owner and stale recovery");
}
