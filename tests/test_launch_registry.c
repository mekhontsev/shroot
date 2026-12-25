#define _GNU_SOURCE
#include "test_fd_count.h"
#include "launch_registry.h"
#include "launch_observer.h"
#include "launch_activity.h"
#include "entry_wakeup.h"
#include <poll.h>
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
    assert(!md_launch_register(&owner,store,"/bin/fixture","/work",1234, MD_LAUNCH_BASIC));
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
    assert(!md_launch_register(&owner,store,"/bin/fixture","/work",1234, MD_LAUNCH_BASIC));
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
        assert(!md_launch_register(&owner, store, "/bin/fixture", "/work", 1234, MD_LAUNCH_BASIC));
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
static void readable(int fd) {
    struct pollfd p={fd,POLLIN,0};
    /* EVENT_WAIT: the peer must send its request or close before the deadline. */
    assert(poll(&p,1,5000)==1);
}
static void observation(const char *store) {
    int wake=md_entry_wakeup_open();
    assert(wake>=0);
    struct md_launch_registration owner;
    assert(!md_launch_register(&owner,store,"/bin/fixture","/work",0,MD_LAUNCH_OBSERVABLE));
    for (int i=1;i<=2;++i) {
        assert(!md_activity_enabled());
        md_activity_event(ACT_TRACE,100);
        int feed[2]; assert(!pipe(feed));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            close(feed[0]); close(wake);
            close(owner.record); close(owner.directory);
            _exit(md_launch_observe(store,owner.id,feed[1]) ? 1 : 0);
        }
        close(feed[1]);
        readable(wake);
        int caller,observer=0;
        assert(!md_entry_wakeup_read(wake,&caller,1,&observer) && observer==child);
        int channel=md_activity_attach(owner.id,observer);
        assert(channel>=0 && md_activity_enabled());
        assert(md_launch_observe(store,owner.id,STDOUT_FILENO)==-EBUSY);
        readable(channel);
        md_activity_event(ACT_TRACE,42);
        md_activity_sample(&channel,3,8,2);
        readable(feed[0]);
        char line[MD_ACTIVITY_LIMIT];
        ssize_t n=read(feed[0],line,sizeof(line)-1);
        assert(n>0 && line[n-1]=='\n'); line[n]=0;
        assert(strstr(line,"\"live\":3,\"tasks\":8,\"images\":2"));
        assert(strstr(line,i==1 ? "\"trace\":1," : "\"trace\":2,"));
        assert(strstr(line,"\"tid\":[42,") && !strstr(line,"fixture"));
        close(feed[0]);
        int status;
        assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
        readable(channel);
        md_activity_sample(&channel,3,8,2);
        assert(channel==-1 && !md_activity_enabled());
    }
    close(wake);
    md_launch_unregister(&owner);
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
    assert(md_launch_count(store)==2);
    int count = 0; assert(!md_launch_list(store, visit, &count) && count == 2);
    assert(md_launch_observe(store,a,STDOUT_FILENO)==-EOPNOTSUPP);
    assert(!md_launch_stop(store, a));
    int status; assert(waitpid(first, &status, 0) == first && WTERMSIG(status) == SIGTERM);
    assert(md_launch_count(store)==1);
    count = 0; assert(!md_launch_list(store, visit, &count) && count == 1);
    assert(md_launch_stop(store, a) == -ENOENT);
    assert(!crash_launch(store, b)); assert(waitpid(second, &status, 0) == second && WTERMSIG(status) == SIGKILL);
    assert(!md_launch_count(store));
    count = 0; assert(!md_launch_list(store, visit, &count) && count == 0);
    assert(md_launch_stop(store, "../wrong") == -EINVAL);
    assert(crash_launch(store, b) == -ENOENT);
    assert(crash_launch(store, "../wrong") == -EINVAL);
    pthread_t candidate;
    assert(!pthread_create(&candidate,NULL,stale_process_candidate,store));
    assert(!pthread_join(candidate,NULL));
    replaced_registration(store);
    observation(store);
    char records[4096]; snprintf(records, sizeof(records), "%s/launches", store);
    assert(!rmdir(records)); assert(!rmdir(store));
    puts("PASS launch ownership, exact cancellation, independent owner and stale recovery");
}
