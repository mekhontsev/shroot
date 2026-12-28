#define _GNU_SOURCE
#include "shroot.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void handler(int signal) { (void)signal; }
static struct shroot_result wait_job(shroot_job *job) {
    struct pollfd fd = {shroot_job_fd(job), POLLIN, 0};
    assert(fd.fd >= 0 && shroot_job_pid(job) > 0);
    assert(shroot_job_close(job) == -EBUSY);
    /* EVENT_WAIT: exact child's exit; a stalled fixture fails after five seconds. */
    assert(poll(&fd, 1, 5000) == 1 && (fd.revents & POLLIN));
    struct shroot_result result, again;
    int waited=shroot_job_wait(job,1,&result);
    /* A kernel ptracer can still own exit reaping after pidfd readiness. */
    if (waited==-EAGAIN) waited=shroot_job_wait(job,0,&result);
    assert(!waited);
    assert(!shroot_job_wait(job, 1, &again));
    assert(result.error == again.error && result.exit_code == again.exit_code && result.signal == again.signal);
    assert(!shroot_job_cancel(job)); assert(!shroot_job_close(job)); return result;
}
static void modes(shroot_context *context) {
    const char *names[] = {"missing", "invalid", "duplicate", "incomplete", "error"};
    for (size_t i = 0; i < sizeof(names)/sizeof(*names); ++i) {
        char mode[64]; snprintf(mode, sizeof(mode), "SHROOT_TEST_MODE=%s", names[i]);
        char *env[] = {mode, NULL};
        struct shroot_io io = {-1, -1, -1, env};
        shroot_job *job = NULL;
        assert(!shroot_storage_format(context, &io, &job));
        struct shroot_result result = wait_job(job);
        assert(result.error == (i == 4 ? -EBUSY : -EPROTO));
    }
}
static FILE *capture_output(void) {
    int fd=memfd_create("client-output",MFD_CLOEXEC); assert(fd>=0);
    FILE *stream=fdopen(fd,"w+"); assert(stream);
    return stream;
}
static void arguments(shroot_context *context, const char *directory) {
    shroot_store *store = NULL;
    assert(!shroot_store_open(context, directory, &store));
    FILE *file = capture_output();
    char *env[] = {"SHROOT_TEST_MODE=args", NULL};
    struct shroot_io io = {-1, fileno(file), -1, env};
    const char *argv[] = {"/bin/program", "spaces ' ; $(false)", "", NULL};
    const char *overrides[] = {"VALUE=quotes ' \" $()", NULL};
    const char *subnets[] = {"192.0.2.0/24", "2001:db8::/64", NULL};
    const char *gateways[] = {"192.0.2.1", "2001:db8::1", NULL};
    const char *mappings[] = {"127.0.0.1:8080:80", NULL};
    const char *ports[] = {"auto", NULL};
    struct shroot_bind binds[] = {
        {SHROOT_BIND, "/host", "/guest"},
        {SHROOT_BIND_READONLY, "/host a", "/guest a"},
        {SHROOT_BIND_CREATE, "/new", "/created"},
        {SHROOT_BIND_STORE_READONLY, "/store", "/mounted"},
        {SHROOT_BIND_READONLY_CREATE, "/host b", "/guest b"},
        {SHROOT_BIND_FUSE, "/peer", "/files"},
        {SHROOT_BIND_FUSE_READONLY, "/provider", "/readonly"}};
    struct shroot_socket_route routes[] = {
        {SHROOT_SOCKET_PATH, "/guest/sock", "/abstract"},
        {SHROOT_SOCKET_ABSTRACT, "/guest/sock", "host"},
        {SHROOT_SOCKET_RESOURCE_PATH, "/resources", "graphics"},
        {SHROOT_SOCKET_RESOURCE_ABSTRACT, "source", "target"},
        {SHROOT_SOCKET_HOST_PATH, "/guest/service", "/host/service"}};
    struct shroot_launch_options options = {.kind=SHROOT_EXEC, .arguments=argv, .environment=overrides,
        .binds=binds, .bind_count=sizeof(binds)/sizeof(*binds),
        .routes=routes, .route_count=sizeof(routes)/sizeof(*routes),
        .network="bridge", .flags=SHROOT_PACKET_NETWORK|SHROOT_USB_PROVIDER|SHROOT_RENDER_PROVIDER|SHROOT_EXIT_WITH_COMMAND,
        .usb_provider="selected device",
        .render_provider="selected queue",
        .ports=mappings, .subnets=subnets, .gateways=gateways};
    shroot_job *job = NULL;
    assert(!shroot_launch(store, &options, &io, &job));
    assert(!wait_job(job).error);
    rewind(file); char output[4096] = {0}; assert(fread(output, 1, sizeof(output)-1, file) > 0);
    assert(strstr(output, "--env\nVALUE=quotes ' \" $()\n"));
    assert(strstr(output, "--bind\n/host\n/guest\n"
                          "--bind-ro\n/host a\n/guest a\n"
                          "--bind-create\n/new\n/created\n"
                          "--bind-store-ro\n/store\n/mounted\n"
                          "--bind-ro-create\n/host b\n/guest b\n"
                          "--bind-fuse\n/peer\n/files\n"
                          "--bind-fuse-ro\n/provider\n/readonly\n"));
    assert(strstr(output, "--socket-path\n/guest/sock\n/abstract\n"
                          "--socket-abstract\n/guest/sock\nhost\n"
                          "--socket-resource-path\n/resources\ngraphics\n"
                          "--socket-resource-abstract\nsource\ntarget\n"
                          "--socket-host-path\n/guest/service\n/host/service\n"));
    assert(strstr(output, "--subnet\n192.0.2.0/24\n--subnet\n2001:db8::/64\n"));
    assert(strstr(output, "--gateway\n192.0.2.1\n--gateway\n2001:db8::1\n"));
    assert(strstr(output, "--network\nbridge\n--network-stack\npacket\n") && strstr(output, "-p\n127.0.0.1:8080:80\n"));
    assert(strstr(output,"--usb-provider\nselected device\n"));
    assert(strstr(output,"--render-provider\nselected queue\n"));
    assert(strstr(output,"--exit-with-command\n--\n"));
    assert(strstr(output, "--\n/bin/program\nspaces ' ; $(false)\n\n"));
    fclose(file);
    options.network="routed"; options.ports=ports; options.subnets=NULL; options.gateways=NULL;
    options.flags=SHROOT_PACKET_NETWORK;
    file=capture_output(); io=(struct shroot_io){-1,fileno(file),-1,env};
    assert(!shroot_launch(store,&options,&io,&job));
    assert(!wait_job(job).error);
    rewind(file); memset(output,0,sizeof(output)); assert(fread(output,1,sizeof(output)-1,file)>0);
    assert(strstr(output,"--network\nrouted\n") && strstr(output,"-p\nauto\n"));
    assert(!strstr(output,"--usb-provider"));
    assert(!strstr(output,"--render-provider"));
    assert(!strstr(output,"--exit-with-command"));
    fclose(file);
    options.flags = SHROOT_USB_PROVIDER;
    options.usb_provider = NULL;
    assert(shroot_launch(store, &options, &io, &job) == -EINVAL && !job);
    options.flags = SHROOT_RENDER_PROVIDER;
    options.render_provider = NULL;
    assert(shroot_launch(store, &options, &io, &job) == -EINVAL && !job);
    options.flags = 1u << 31;
    assert(shroot_launch(store, &options, &io, &job) == -EINVAL && !job);
    options.flags = 0;
    char *launch_env[] = {"SHROOT_TEST_MODE=launch", NULL};
    io = (struct shroot_io){-1, -1, -1, launch_env};
    assert(!shroot_launch(store, &options, &io, &job));
    struct shroot_result result = wait_job(job);
    assert(!result.error && !result.signal && result.exit_code == 42);
    shroot_library *library=NULL;
    assert(!shroot_library_open(context,"/missing/catalog with spaces",&library));
    file=capture_output();
    io=(struct shroot_io){-1,fileno(file),-1,env};
    struct shroot_install_options install={.kind=SHROOT_SOURCE_ROOTFS,.source="/input ' literal",
        .name="named",.resolver="nameserver 192.0.2.1\n"};
    assert(!shroot_environment_install(library,&install,&io,&job));
    assert(!wait_job(job).error);
    rewind(file); memset(output,0,sizeof(output)); assert(fread(output,1,sizeof(output)-1,file)>0);
    assert(strstr(output,"library\n/missing/catalog with spaces\ninstall\nrootfs\n/input ' literal\nnamed\n"));
    assert(strstr(output,"--resolver\nnameserver 192.0.2.1\n"));
    fclose(file);
    install.ca_file="/private/trust file.pem";
    assert(shroot_environment_install(library,&install,&io,&job)==-EINVAL && !job);
    install.kind=SHROOT_SOURCE_REGISTRY;
    install.source="alpine:latest";
    file=capture_output(); io.output=fileno(file);
    install.replace_resolver=1;
    assert(!shroot_environment_install(library,&install,&io,&job));
    assert(!wait_job(job).error);
    rewind(file); memset(output,0,sizeof(output)); assert(fread(output,1,sizeof(output)-1,file)>0);
    assert(strstr(output,"install\nregistry\nalpine:latest\nnamed\n"));
    assert(strstr(output,"--ca-file\n/private/trust file.pem\n"));
    assert(strstr(output,"--replace-resolver\nnameserver 192.0.2.1\n") && !strstr(output,"--resolver\n"));
    fclose(file);
    install.resolver=NULL;
    assert(shroot_environment_install(library,&install,&io,&job)==-EINVAL && !job);
    install.resolver="";
    assert(shroot_environment_install(library,&install,&io,&job)==-EINVAL && !job);
    install=(struct shroot_install_options){.kind=SHROOT_SOURCE_ROOTFS,.name="named",
        .source="https://example.invalid/rootfs.tar.zst",.ca_file="/private/ca.pem"};
    assert(shroot_environment_install(library,&install,&io,&job)==-EINVAL && !job);
    install.sha256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    file=capture_output(); io.output=fileno(file);
    assert(!shroot_environment_install(library,&install,&io,&job));
    assert(!wait_job(job).error);
    rewind(file); memset(output,0,sizeof(output)); assert(fread(output,1,sizeof(output)-1,file)>0);
    assert(strstr(output,"install\nrootfs\nhttps://example.invalid/rootfs.tar.zst\nnamed\n"));
    assert(strstr(output,"--sha256\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"));
    assert(strstr(output,"--ca-file\n/private/ca.pem\n"));
    fclose(file);
    io=(struct shroot_io){-1,-1,-1,launch_env};
    assert(!shroot_environment_launch(library,"named",&options,&io,&job));
    result=wait_job(job);
    assert(!result.error && result.exit_code==42 && !result.signal);
    shroot_library_close(library);
    shroot_store_close(store);
}
struct wait_context { shroot_job *job; struct shroot_result result; int error; };
static void *blocking_wait(void *opaque) {
    struct wait_context *context = opaque;
    context->error = shroot_job_wait(context->job, 0, &context->result);
    return NULL;
}
static void cancellation(shroot_context *context) {
    int ready[2]; assert(!pipe2(ready, O_CLOEXEC));
    char *env[] = {"SHROOT_TEST_MODE=wait", NULL};
    struct shroot_io io = {-1, ready[1], -1, env};
    shroot_job *job = NULL;
    assert(!shroot_storage_format(context, &io, &job));
    close(ready[1]);
    struct pollfd fd = {ready[0], POLLIN, 0};
    /* EVENT_WAIT: worker fixture explicitly announces entry before cancellation. */
    assert(poll(&fd, 1, 5000) == 1);
    char data[6]; assert(read(ready[0], data, 6) == 6 && !memcmp(data,"ready\n",6)); close(ready[0]);
    struct shroot_result result;
    assert(shroot_job_wait(job, 1, &result) == -EAGAIN);
    struct wait_context waiting = {.job=job};
    pthread_t waiter; assert(!pthread_create(&waiter, NULL, blocking_wait, &waiting));
    assert(!shroot_job_cancel(job));
    assert(!pthread_join(waiter, NULL) && !waiting.error);
    result = waiting.result; assert(!shroot_job_close(job));
    assert(!result.error && result.signal == SIGTERM);
}
static void *concurrent(void *value) {
    shroot_context *context = value;
    struct shroot_io io = {-1, -1, -1, NULL};
    for (int i = 0; i < 12; ++i) {
        shroot_job *job = NULL;
        assert(!shroot_storage_format(context, &io, &job));
        struct shroot_result result = wait_job(job);
        if (result.error || result.exit_code || result.signal)
            fprintf(stderr, "concurrent worker: error=%d exit=%d signal=%d\n", result.error, result.exit_code, result.signal);
        assert(!result.error && !result.exit_code && !result.signal);
    }
    return NULL;
}
static void retained_peer(shroot_context *context) {
    const char *modes[]={"SHROOT_TEST_MODE=retained","SHROOT_TEST_MODE=retained-incomplete"};
    for (unsigned i=0;i<2;++i) {
        int pair[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
        char *env[]={(char *)modes[i],NULL};
        struct shroot_io io={-1,pair[1],-1,env};
        shroot_job *job=NULL;
        assert(!shroot_storage_format(context,&io,&job)); close(pair[1]);
        struct pollfd ready={pair[0],POLLIN,0};
        /* EVENT_WAIT: fixture transfers its control peer; timeout fails the test. */
        assert(poll(&ready,1,5000)==1);
        char byte;
        struct iovec data={&byte,1};
        _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))]={0};
        struct msghdr parcel={.msg_iov=&data,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
        assert(recvmsg(pair[0],&parcel,MSG_CMSG_CLOEXEC)==1 && !(parcel.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));
        struct cmsghdr *header=CMSG_FIRSTHDR(&parcel);
        assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_RIGHTS
            && header->cmsg_len==CMSG_LEN(sizeof(int)));
        int retained; memcpy(&retained,CMSG_DATA(header),sizeof(retained)); close(pair[0]);
        struct shroot_result result=wait_job(job);
        assert(result.error==(i ? -EPROTO : 0) && !result.exit_code && !result.signal);
        close(retained);
    }
}
static void early_cancel(shroot_context *context) {
    for (int i = 0; i < 16; ++i) {
        struct shroot_io io = {-1, -1, -1, NULL};
        shroot_job *job = NULL;
        assert(!shroot_storage_format(context, &io, &job));
        assert(!shroot_job_cancel(job));
        struct shroot_result result = wait_job(job);
        if (result.error || (result.signal && result.signal != SIGTERM))
            fprintf(stderr, "early cancel: error=%d exit=%d signal=%d\n", result.error, result.exit_code, result.signal);
        assert(!result.error && (!result.signal || result.signal == SIGTERM));
    }
    struct sigaction ignored = {.sa_handler=SIG_IGN}, previous;
    sigemptyset(&ignored.sa_mask);
    assert(!sigaction(SIGCHLD, &ignored, &previous));
    shroot_job *job = NULL;
    assert(shroot_storage_format(context, NULL, &job) == -ENOTSUP && !job);
    struct sigaction automatic = {.sa_handler=SIG_DFL, .sa_flags=SA_NOCLDWAIT};
    sigemptyset(&automatic.sa_mask);
    assert(!sigaction(SIGCHLD, &automatic, NULL));
    assert(shroot_storage_format(context, NULL, &job) == -ENOTSUP && !job);
    assert(!sigaction(SIGCHLD, &previous, NULL));
}
static void closed_stdio(shroot_context *context) {
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        close(0); close(1); close(2);
        shroot_job *job = NULL;
        assert(shroot_storage_format(context, NULL, &job) == -EBADF && !job);
        struct shroot_io io = {-1, -1, -1, NULL};
        assert(!shroot_storage_format(context, &io, &job));
        struct shroot_result result = wait_job(job);
        _exit(result.error || result.exit_code || result.signal ? 1 : 0);
    }
    int status; assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}
static void closed_borrowed_fd(shroot_context *context) {
    /* A copy of stdin would occupy this very slot before stdout is mapped. */
    int vacant = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 4);
    assert(vacant >= 4 && !close(vacant));
    struct shroot_io io = {STDIN_FILENO, vacant, -1, NULL};
    shroot_job *job = NULL;
    int r = shroot_storage_format(context, &io, &job);
    if (job) wait_job(job);
    assert(r == -EBADF && !job);
}
static void cli_closed_owner(const char *runtime, const char *cli) {
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        close(3);
        assert(!setenv("SHROOT_TEST_MODE", "launch", 1));
        execl(cli, cli, "--runtime", runtime, "exec", "./", "--owner-fd", "3", "--", "test", (char *)NULL);
        _exit(127);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 125);
}
static void cli_failed_output(const char *cli) {
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        int fd = open("/dev/null", O_RDONLY);
        assert(fd >= 0 && dup2(fd, STDOUT_FILENO) == STDOUT_FILENO);
        if (fd != STDOUT_FILENO) close(fd);
        execl(cli, cli, "--version", (char *)NULL);
        _exit(127);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 125);
}
int main(int argc, char **argv) {
    assert(argc == 3);
    shroot_context *context = NULL;
    assert(!shroot_context_open(argv[1], &context));
    const char *native[]={"./missing",NULL};
    shroot_job *job=NULL;
    assert(shroot_native_launch(context,native,NULL,&job)==-ENOENT && !job);
    assert(shroot_tree_launch(context,native,NULL,&job)==-ENOENT && !job);
    assert(shroot_native_tree_launch(context,native,NULL,&job)==-ENOENT && !job);
    assert(shroot_version() && *shroot_version());
    struct sigaction before = {.sa_handler=handler}, after;
    sigemptyset(&before.sa_mask); assert(!sigaction(SIGUSR1, &before, NULL));
    sigset_t original, mask, current;
    sigemptyset(&mask); sigaddset(&mask, SIGUSR2);
    assert(!pthread_sigmask(SIG_BLOCK, &mask, &original));
    mode_t previous = umask(0077);
    char *cwd = getcwd(NULL, 0); assert(cwd);
    assert(!setenv("SHROOT_CLIENT_PARENT", "retained", 1));
    modes(context); arguments(context, argv[1]); cancellation(context); early_cancel(context);
    closed_stdio(context); retained_peer(context);
    closed_borrowed_fd(context); cli_closed_owner(argv[1], argv[2]);
    cli_failed_output(argv[2]);
    pthread_t threads[4];
    for (int i = 0; i < 4; ++i) assert(!pthread_create(&threads[i], NULL, concurrent, context));
    for (int i = 0; i < 4; ++i) assert(!pthread_join(threads[i], NULL));
    assert(!sigaction(SIGUSR1, NULL, &after) && after.sa_handler == handler);
    assert(!pthread_sigmask(SIG_BLOCK, NULL, &current) && sigismember(&current, SIGUSR2));
    assert(!pthread_sigmask(SIG_SETMASK, &original, NULL));
    assert(umask(previous) == 0077);
    char *now = getcwd(NULL, 0); assert(now && !strcmp(cwd, now)); free(now); free(cwd);
    assert(!strcmp(getenv("SHROOT_CLIENT_PARENT"), "retained"));
    shroot_context_close(context);
    puts("PASS libshroot: protocol, literal arguments, cancellation, concurrent callers and host process isolation");
    return 0;
}
