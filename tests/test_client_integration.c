#define _GNU_SOURCE
#include "shroot.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>

static void await_readable(struct pollfd *fd, shroot_job *job, const char *phase) {
    /* EVENT_WAIT: the job exits or the guest writes its startup record.
     * test_client_runtime owns the fixture watchdog, not the operation. */
    int ready;
    do { ready=poll(fd,1,-1); } while (ready<0 && errno==EINTR);
    if (ready!=1 || !(fd->revents&POLLIN)) {
        int error = ready < 0 ? errno : 0;
        struct pollfd completion = {shroot_job_fd(job), POLLIN, 0};
        int startup = fd->fd != completion.fd;
        fprintf(stderr, "%s: pid=%d %s fd=%d poll=%d errno=%d revents=%#x\n",
                phase, (int)shroot_job_pid(job), startup ? "startup pipe" : "pidfd",
                fd->fd, ready, error, (unsigned short)fd->revents);
        /* EVENT_WAIT: the last stdout writer may close just before job exit.
         * Bound diagnostic collection only; the original poll still fails. */
        int exited = startup && ready==1 && (fd->revents&POLLHUP)
            && poll(&completion, 1, 5000)==1 && (completion.revents&POLLIN);
        struct shroot_result result;
        int waited = shroot_job_wait(job, !exited, &result);
        if (waited) fprintf(stderr, "%s: job wait=%d\n", phase, waited);
        else fprintf(stderr, "%s: error=%d exit=%d signal=%d\n",
                     phase, result.error, result.exit_code, result.signal);
    }
    assert(ready==1 && (fd->revents&POLLIN));
}
static struct shroot_result wait_job(shroot_job *job, const char *phase) {
    struct pollfd fd = {shroot_job_fd(job), POLLIN, 0};
    await_readable(&fd, job, phase);
    struct shroot_result result;
    assert(!shroot_job_wait(job, 0, &result));
    assert(!shroot_job_close(job)); return result;
}
static void success(shroot_job *job) {
    struct shroot_result result = wait_job(job, "store operation");
    if (result.error || result.exit_code || result.signal)
        fprintf(stderr, "operation: error=%d exit=%d signal=%d\n", result.error, result.exit_code, result.signal);
    assert(!result.error && !result.exit_code && !result.signal);
}
static void host_archive(shroot_context *context,const char *directory) {
    int root=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(root>=0 && !mkdirat(root,"native",0700) && !mkdirat(root,"native/usr",0700));
    assert(!mkdirat(root,"native/home",0700) && !symlinkat("../usr/tool",root,"native/home/link"));
    int fd=openat(root,"native/usr/tool",O_CREAT|O_EXCL|O_WRONLY,0700);
    assert(fd>=0 && write(fd,"hello",5)==5 && !close(fd));
    char src[PATH_MAX],tar[PATH_MAX],out[PATH_MAX];
    assert(snprintf(src,sizeof(src),"%s/native",directory)<(int)sizeof(src));
    assert(snprintf(tar,sizeof(tar),"%s/native.tar.zst",directory)<(int)sizeof(tar));
    assert(snprintf(out,sizeof(out),"%s/moved",directory)<(int)sizeof(out));
    shroot_job *job=NULL;
    assert(!shroot_host_backup(context,src,tar,NULL,&job));
    success(job);
    assert(!shroot_host_restore(context,tar,out,NULL,&job));
    success(job);
    char text[32]={0};
    assert(readlinkat(root,"moved/home/link",text,sizeof(text))==11 && !strcmp(text,"../usr/tool"));
    fd=openat(root,"moved/home/link",O_RDONLY);
    struct stat st;
    assert(fd>=0 && !fstat(fd,&st) && (st.st_mode&07777)==0700 && st.st_uid==getuid());
    assert(read(fd,text,sizeof(text))==5 && !memcmp(text,"hello",5) && !close(fd));
    assert(!shroot_host_restore(context,tar,out,NULL,&job));
    assert(wait_job(job,"existing home").error==-EEXIST);
    assert(!unlinkat(root,"native.tar.zst",0) && !close(root));
}
static void failed_output(shroot_context *context) {
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    struct shroot_io io = {-1, fd, -1, NULL};
    shroot_job *job = NULL;
    assert(!shroot_storage_format(context, &io, &job));
    close(fd);
    struct shroot_result result = wait_job(job, "read-only output");
    assert(result.error < 0 && result.exit_code == 1 && !result.signal);
}
static void execute(shroot_store *store, const char *argument, int expected) {
    const char *argv[] = {"/bin/client-guest", argument, NULL};
    const char *env[] = {"LIBSHROOT_TEST=retained ' value", NULL};
    struct shroot_launch_options options = {.kind=SHROOT_EXEC, .arguments=argv, .environment=env};
    shroot_job *job = NULL;
    assert(!shroot_launch(store, &options, NULL, &job));
    struct shroot_result result = wait_job(job, argument);
    if (result.error || result.exit_code != expected || result.signal)
        fprintf(stderr, "guest: error=%d exit=%d signal=%d\n", result.error, result.exit_code, result.signal);
    assert(!result.error && result.exit_code == expected && !result.signal);
}
static void large_environment(shroot_store *store) {
    enum { count = 256 };
    char entries[count][32];
    const char *env[count + 4];
    for (unsigned i = 0; i < count; ++i) {
        snprintf(entries[i], sizeof(entries[i]), "SHROOT_VAR_%u=%u", i, i);
        env[i] = entries[i];
    }
    env[count] = "SHROOT_VAR_0=last";
    env[count + 1] = "SHROOT_VAR_255=last";
    env[count + 2] = "PATH=/bin";
    env[count + 3] = NULL;
    const char *argv[] = {"client-guest", "large-env", NULL};
    struct shroot_launch_options options = {.kind=SHROOT_EXEC, .arguments=argv,
        .environment=env, .path_prefix="/first"};
    shroot_job *job = NULL;
    assert(!shroot_launch(store, &options, NULL, &job));
    success(job);
}
static int live_registration(shroot_store *store) {
    int output[2]; assert(!pipe2(output,O_CLOEXEC));
    struct shroot_io io={-1,output[1],-1,NULL};
    shroot_job *query=NULL;
    assert(!shroot_launches(store,&io,&query));
    close(output[1]);
    FILE *stream=fdopen(output[0],"r"); assert(stream);
    char *row=NULL; size_t capacity=0;
    ssize_t size=getline(&row,&capacity,stream);
    int valid=size>0
        && strstr(row,"\"program\":\"/bin/client-guest\"") && strstr(row,"\"cwd\":\"/bin\"")
        && fgetc(stream)==EOF && feof(stream);
    if (!valid) fprintf(stderr,"unexpected launch record: %s\n",size>0 ? row : "(missing)");
    free(row); fclose(stream);
    success(query);
    return valid;
}
static void cancellation(shroot_store *store) {
    int ready[2]; assert(!pipe2(ready, O_CLOEXEC));
    int leases[2][2];
    for (int i = 0; i < 2; ++i) assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, leases[i]));
    int owners[] = {leases[0][1], leases[1][1]};
    char cookies[3][32];
    int observed[] = {leases[0][0], owners[0], owners[1]};
    for (unsigned i=0; i<3; ++i) {
        unsigned long long cookie;
        socklen_t size=sizeof(cookie);
        assert(!getsockopt(observed[i],SOL_SOCKET,SO_COOKIE,&cookie,&size) && size==sizeof(cookie) && cookie);
        snprintf(cookies[i],sizeof(cookies[i]),"%llu",cookie);
    }
    const char *argv[] = {"/bin/client-guest", "hold-owner", cookies[0], cookies[1], cookies[2], NULL};
    /* Abstract names are data even when they spell bootstrap switches. */
    const struct shroot_socket_route routes[]={
        {SHROOT_SOCKET_ABSTRACT,"--cwd","target"},
        {SHROOT_SOCKET_ABSTRACT,"service","--namespace"}
    };
    struct shroot_launch_options options = {.kind=SHROOT_EXEC, .arguments=argv, .owner_fds=owners, .owner_fd_count=2,
        .cwd="/bin", .routes=routes, .route_count=2};
    struct shroot_io io = {leases[0][0], ready[1], 2, NULL};
    shroot_job *job = NULL;
    assert(!shroot_launch(store, &options, &io, &job));
    for (int i = 0; i < 2; ++i) {
        assert(fcntl(owners[i], F_GETFD) == FD_CLOEXEC);
        close(owners[i]);
    }
    close(ready[1]);
    struct pollfd fd = {ready[0], POLLIN, 0};
    await_readable(&fd, job, "hold-owner");
    char data[6];
    assert(read(ready[0], data, sizeof(data)) == sizeof(data) && !memcmp(data, "ready\n", sizeof(data)));
    int registered=live_registration(store);
    for (int i = 0; i < 2; ++i) {
        struct pollfd lease = {leases[i][0], POLLIN, 0};
        assert(poll(&lease, 1, 0) == 0);
    }
    assert(!shroot_job_cancel(job));
    struct shroot_result result = wait_job(job, "hold-owner cancellation");
    if (result.error || (result.exit_code != 128 + SIGTERM && result.signal != SIGTERM))
        fprintf(stderr, "cancellation: error=%d exit=%d signal=%d\n", result.error, result.exit_code, result.signal);
    assert(!result.error && (result.exit_code == 128 + SIGTERM || result.signal == SIGTERM));
    fd.revents = 0;
    /* EVENT_WAIT: no descendant retains the output pipe after tree cleanup. */
    assert(poll(&fd, 1, 5000) == 1 && (fd.revents & POLLHUP));
    assert(read(ready[0], data, sizeof(data)) == 0);
    close(ready[0]);
    for (int i = 0; i < 2; ++i) {
        struct pollfd lease = {leases[i][0], POLLIN, 0};
        assert(poll(&lease, 1, 5000) == 1 && (lease.revents & POLLHUP));
        close(leases[i][0]);
    }
    assert(registered);
    puts("PASS launch registry: route operands cannot override the program or cwd");
    puts("PASS owner FDs: caller flags retained, guest isolation, whole-tree custody and cancellation release");
}
static void catalog_lifetime(shroot_context *context,const char *archive,const char *base) {
    char path[PATH_MAX],backup[PATH_MAX],lock[PATH_MAX];
    assert(snprintf(path,sizeof(path),"%s/library",base)<(int)sizeof(path));
    assert(snprintf(backup,sizeof(backup),"%s/named.tar.zst",base)<(int)sizeof(backup));
    assert(snprintf(lock,sizeof(lock),"%s/library.lock",path)<(int)sizeof(lock));
    shroot_library *lib;
    assert(!shroot_library_open(context,path,&lib));
    shroot_job *job,*other;
    struct shroot_install_options install={.kind=SHROOT_SOURCE_ROOTFS,.source=archive,.name="a"};
    assert(!shroot_environment_install(lib,&install,NULL,&job)); success(job);
    install.name="b";
    assert(!shroot_environment_install(lib,&install,NULL,&job)); success(job);

    /* Hold the same catalog write lock as a download, for the whole test
     * interval rather than relying on scheduling two short-lived launches. */
    int catalog=open(lock,O_RDWR|O_CLOEXEC); assert(catalog>=0);
    struct flock exclusive={.l_type=F_WRLCK,.l_whence=SEEK_SET};
    assert(!fcntl(catalog,F_SETLK,&exclusive));
    const char *argv[]={"/bin/client-guest","exit42",NULL};
    struct shroot_launch_options launch={.arguments=argv,.cwd="/",.kind=SHROOT_RUN};
    assert(!shroot_environment_launch(lib,"a",&launch,NULL,&job));
    launch.kind=SHROOT_EXEC;
    assert(!shroot_environment_launch(lib,"b",&launch,NULL,&other));
    struct shroot_result first=wait_job(job,"named run"), second=wait_job(other,"named exec");
    assert(!first.error && first.exit_code==42 && !second.error && second.exit_code==42);
    launch.kind=SHROOT_LOGIN;
    assert(!shroot_environment_launch(lib,"a",&launch,NULL,&job));
    first=wait_job(job,"named login");
    assert(!first.error && first.exit_code==42);
    assert(!shroot_environment_resolver(lib,"a","nameserver 192.0.2.1\n",1,NULL,&job)); success(job);
    assert(!shroot_environment_backup(lib,"b",backup,NULL,&job)); success(job);
    assert(!shroot_environment_remove(lib,"a",NULL,&job));
    assert(wait_job(job,"catalog mutation").error==-EBUSY);
    close(catalog);

    int pipefd[2]; assert(!pipe2(pipefd,O_CLOEXEC));
    struct shroot_io io={-1,pipefd[1],-1,NULL};
    assert(!shroot_environment_path(lib,"a",&io,&job)); close(pipefd[1]);
    FILE *stream=fdopen(pipefd[0],"r"); assert(stream);
    char selected[PATH_MAX+1];
    assert(fgets(selected,sizeof(selected),stream) && strchr(selected,'\n'));
    *strchr(selected,'\n')=0;
    fclose(stream); success(job);
    shroot_store *previous;
    assert(!shroot_store_open(context,selected,&previous));
    int live=open(selected,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(live>=0 && !flock(live,LOCK_SH|LOCK_NB));
    assert(!shroot_environment_resolver(lib,"a","test",1,NULL,&job));
    assert(wait_job(job,"live resolver").error==-EBUSY);
    char unused[PATH_MAX];
    assert(snprintf(unused,sizeof(unused),"%s/unpublished",base)<(int)sizeof(unused));
    assert(!shroot_environment_backup(lib,"a",unused,NULL,&job));
    assert(wait_job(job,"live backup").error==-EBUSY);
    assert(!shroot_relocate_library(context,path,unused,NULL,&job));
    assert(wait_job(job,"live relocation").error==-EBUSY);
    assert(access(unused,F_OK)<0 && errno==ENOENT);
    assert(!shroot_environment_remove(lib,"a",NULL,&job));
    assert(wait_job(job,"live removal").error==-EBUSY);
    close(live);
    assert(!shroot_environment_remove(lib,"a",NULL,&job)); success(job);
    assert(!shroot_environment_restore(lib,backup,"a",NULL,&job)); success(job);
    /* Admission of a previously resolved path must not find the replacement. */
    assert(!shroot_launch(previous,&launch,NULL,&job));
    assert(wait_job(job,"retired store").error==-ENOENT);
    shroot_store_close(previous);
    assert(!shroot_environment_launch(lib,"a",&launch,NULL,&job));
    assert(wait_job(job,"replacement").exit_code==42);
    shroot_library_close(lib);
    puts("PASS catalog writers coexist with named store operations; store leases and replacement stay independent");
}
typedef int (*host_launcher)(shroot_context *,const char *const *,const struct shroot_io *,shroot_job **);
static void host_launch(shroot_context *context,const char *program,host_launcher launch) {
    int tree=launch!=shroot_native_launch;
    const char *args[]={program,"native-check",program,"--help","","spaces ' ; $(false)",NULL};
    char *env[]={"NATIVE_CHECK=host",NULL};
    int output[2];
    assert(!pipe2(output,O_CLOEXEC));
    struct shroot_io io={-1,output[1],STDERR_FILENO,env};
    shroot_job *job=NULL;
    assert(!launch(context,args,&io,&job));
    pid_t pid=shroot_job_pid(job);
    close(output[1]);
    struct shroot_result result=wait_job(job,tree ? "tree" : "native");
    assert(!result.error && !result.signal && result.exit_code==42);
    char expected[64],actual[64]={0};
    ssize_t bytes=read(output[0],actual,sizeof(actual)-1);
    long process=strtol(actual,NULL,10);
    assert(process>0 && (tree ? process!=pid : process==pid));
    int n=snprintf(expected,sizeof(expected),"%ld %ld\n",process,(long)getuid());
    assert(bytes==n && !memcmp(expected,actual,n));
    close(output[0]);
    assert(fcntl(123,F_GETFD)>=0);
    assert(launch(context,NULL,NULL,&job)==-EINVAL && !job);
    args[0]="/no-such-shroot-test-program";
    io.output=io.error=-1;
    assert(!launch(context,args,&io,&job));
    result=wait_job(job,tree ? "tree missing" : "native missing");
    assert(result.error==(tree ? 0 : -ENOENT) && !result.signal && result.exit_code==127);
}
static void host_only(const char *runtime,const char *directory,const char *program,host_launcher launch) {
    int tree=launch!=shroot_native_launch;
    char target[PATH_MAX],links[2][PATH_MAX];
    const char *names[]={tree ? "libshroot_guest_supervisor.so" : "libshroot_guest_native.so",
        "libshroot_guest_bootstrap.so"};
    shroot_context *context=NULL;
    for (int i=0;i<=tree;++i) {
        assert(snprintf(target,sizeof(target),"%s/%s",runtime,names[i])<(int)sizeof(target));
        assert(snprintf(links[i],sizeof(links[i]),"%s/%s",directory,names[i])<(int)sizeof(links[i]));
        assert(!symlink(target,links[i]));
        if (tree && !i) assert(shroot_context_open(directory,&context)==-ENOENT && !context);
    }
    assert(!shroot_context_open(directory,&context));
    shroot_job *job=NULL;
    assert(shroot_storage_format(context,NULL,&job)==-ENOENT && !job);
    const char *args[]={program,tree ? "fork-exec" : "native-hold",tree ? "native-hold" : NULL,NULL};
    int ready[2];
    assert(!pipe2(ready,O_CLOEXEC));
    struct shroot_io io={-1,ready[1],STDERR_FILENO,NULL};
    assert((tree ? shroot_native_launch : shroot_tree_launch)(context,args,&io,&job)==-ENOENT && !job);
    assert(!launch(context,args,&io,&job));
    close(ready[1]);
    shroot_context_close(context);
    struct pollfd fd={ready[0],POLLIN,0};
    await_readable(&fd,job,tree ? "tree-hold" : "native-hold");
    char mark;
    assert(read(ready[0],&mark,1)==1 && mark=='+');
    assert(!shroot_job_cancel(job));
    struct shroot_result result=wait_job(job,tree ? "tree cancellation" : "native cancellation");
    assert(!result.error && result.signal==(tree ? 0 : SIGTERM) && result.exit_code==(tree ? 128+SIGTERM : -1));
    /* Neither the launcher nor a surviving descendant may retain the pipe. */
    assert(!fcntl(ready[0],F_SETFL,O_NONBLOCK) && read(ready[0],&mark,1)==0);
    close(ready[0]);
    for (int i=0;i<=tree;++i) assert(!unlink(links[i]));
}
int main(int argc, char **argv) {
    assert(argc == 5);
    shroot_context *context = NULL;
    assert(!shroot_context_open(argv[1], &context));
    failed_output(context);
    host_archive(context,argv[3]);
    catalog_lifetime(context,argv[2],argv[3]);
    char image[4096], first[4096], second[4096], restored[4096], backup[4096];
    assert(snprintf(image, sizeof(image), "%s/image ' literal", argv[3]) < (int)sizeof(image));
    assert(snprintf(first, sizeof(first), "%s/first", argv[3]) < (int)sizeof(first));
    assert(snprintf(second, sizeof(second), "%s/second", argv[3]) < (int)sizeof(second));
    assert(snprintf(restored, sizeof(restored), "%s/restored", argv[3]) < (int)sizeof(restored));
    assert(snprintf(backup, sizeof(backup), "%s/backup.tar.zst", argv[3]) < (int)sizeof(backup));
    mode_t old_mask = umask(0077);
    int leaked = open("/dev/null", O_RDONLY); assert(leaked >= 0);
    assert(dup2(leaked, 123) == 123); close(leaked);
    const host_launcher launchers[]={shroot_native_launch,shroot_native_tree_launch,shroot_tree_launch};
    for (unsigned i=0;i<sizeof(launchers)/sizeof(*launchers);++i) {
        host_launch(context,argv[4],launchers[i]);
        host_only(argv[1],argv[3],argv[4],launchers[i]);
    }
    shroot_job *job = NULL, *other = NULL;
    assert(!shroot_import_archive(context, SHROOT_ROOTFS, argv[2], image, NULL, &job)); success(job);
    shroot_store *source = NULL, *a = NULL, *b = NULL, *copy = NULL;
    assert(!shroot_store_open(context, image, &source));
    assert(!shroot_clone(source, first, NULL, &job));
    assert(!shroot_clone(source, second, NULL, &other));
    success(job); success(other);
    assert(!shroot_store_open(context, first, &a));
    assert(!shroot_store_open(context, second, &b));
    execute(a, "umask=0077", 0);
    execute(a, "spaces ' ; $(false)", 0);
    execute(b, "exit42", 42);
    large_environment(a);
    const char *missing[] = {"/no-such-program", NULL};
    struct shroot_launch_options options = {.kind=SHROOT_EXEC, .arguments=missing};
    assert(!shroot_launch(a, &options, NULL, &job));
    struct shroot_result result = wait_job(job, missing[0]);
    /* Absolute commands are admitted by the existing runner; its conventional
     * 127 remains a runtime exit, not a fabricated successful launch. */
    assert(result.error == -ENOENT || (!result.error && result.exit_code == 127));
    cancellation(a);
    assert(!shroot_backup(a, backup, NULL, &job)); success(job);
    assert(!shroot_import_archive(context, SHROOT_BACKUP, backup, restored, NULL, &job)); success(job);
    assert(!shroot_store_open(context, restored, &copy));
    execute(copy, "spaces ' ; $(false)", 0);
    assert(!shroot_inspect(copy, NULL, &job)); success(job);
    assert(!shroot_import_archive(context, SHROOT_ROOTFS, "/nonexistent-shroot-test-archive", restored, NULL, &job));
    assert(wait_job(job, "missing archive").error == -ENOENT);
    assert(!shroot_remove(copy, NULL, &job)); success(job); shroot_store_close(copy);
    assert(!shroot_remove(b, NULL, &job)); success(job); shroot_store_close(b);
    assert(!shroot_remove(a, NULL, &job)); success(job); shroot_store_close(a);
    assert(!shroot_remove(source, NULL, &job)); success(job); shroot_store_close(source);
    assert(fcntl(123, F_GETFD) >= 0); close(123);
    assert(umask(old_mask) == 0077);
    shroot_context_close(context);
    puts("PASS libshroot runtime: import, concurrent clones, exec, cancellation, backup/restore and cleanup");
    return 0;
}
