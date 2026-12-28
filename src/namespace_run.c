#define _GNU_SOURCE
#include "raw.h"
#include "path_number.h"
#include "event_wait.h"
#include "process_owner.h"
#include "launch_environment.h"
#include "launch_identity.h"
#include "socket_routes.h"
#include "fs_mounts.h"
#include "host_identity.h"
#include "arguments.h"
#include "network_profile.h"
#include "launch_resources.h"
#include "shm_residency.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/limits.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>

static struct md_socket_routes md_connections;

void md_boot(uintptr_t *stack) {
    size_t argc = *stack;
    char **argv = (char **)(stack + 1), **env = argv + argc + 1;
    if (!md_launch_identity(RAW0(getuid), RAW0(geteuid), RAW0(getgid), RAW0(getegid)))
        md_die("unsupported host identity or capabilities", -EACCES);
    if (argc < 5)
        md_die("usage: guest-run --store HOST_PATH [--cwd GUEST_PATH] -- PROGRAM [ARGS]", -EINVAL);
    const char *store = NULL, *cwd = "/", *home = "/tmp", *admit = NULL, *run_deadline = NULL;
    const char *diagnostics = NULL;
    int statistics = 0, exit_with_command = 0;
    struct md_arguments owners;
    md_arguments_init(&owners);
    const char *user = NULL;
    const char *groups = NULL;
    const char *hostname = NULL;
    struct md_network_profile network = {0};
    const char *gamepad_endpoint = NULL, *usb_provider = NULL, *render_provider = NULL;
    const char *path_prefix = NULL;
    /* Compact --env values into the already consumed option prefix. */
    char **overrides = argv + 1;
    size_t override_count = 0;
    struct md_fs_attachment attachments[MD_FS_MOUNTS_MAX]; unsigned attachment_count = 0;
    size_t program = 1;
    while (program < argc && !md_equal(argv[program], "--")) {
        if (md_equal(argv[program], "--diagnostics") || md_equal(argv[program], "--diagnostics=signals")) {
            diagnostics = argv[program++]; continue;
        }
        if (md_equal(argv[program], MD_EXIT_WITH_COMMAND)) { exit_with_command = 1; program++; continue; }
        if (md_equal(argv[program], "--statistics")) { statistics = 1; program++; continue; }
        if (program + 1 >= argc) md_die("missing launch option value", -EINVAL);
        int bind_kind=md_attachment_kind(argv[program]);
        if (bind_kind>=0) {
            if (program+2 >= argc || attachment_count == MD_FS_MOUNTS_MAX) md_die("invalid directory attachment", -EINVAL);
            attachments[attachment_count++] = (struct md_fs_attachment){.source=argv[program+1],
                .target=argv[program+2], .flags=md_attachment_options[bind_kind].flags};
            program += 3; continue;
        }
        int route_kind=md_socket_kind(argv[program]);
        if (route_kind>=0) {
            if (program + 2 >= argc) md_die("missing socket route", -EINVAL);
            long r = md_socket_route_add(&md_connections, route_kind, argv[program + 1], argv[program + 2]);
            if (r < 0) md_die("invalid socket route", r);
            program += 3;
            continue;
        }
        if (md_equal(argv[program], "--owner-fd")) {
            int error = md_owner_fds_add(&owners, argv[program + 1]);
            if (error) md_die("invalid owner descriptor", error);
        } else if (md_equal(argv[program], "--store") && !store) store = argv[program + 1];
        else if (md_equal(argv[program], "--cwd")) cwd = argv[program + 1];
        else if (md_equal(argv[program], "--home")) home = argv[program + 1];
        else if (md_equal(argv[program], "--gamepad-endpoint") && !gamepad_endpoint) gamepad_endpoint=argv[program+1];
        else if (md_equal(argv[program], "--usb-provider") && !usb_provider && *argv[program+1]) usb_provider=argv[program+1];
        else if (md_equal(argv[program], "--render-provider") && !render_provider && *argv[program+1]) render_provider=argv[program+1];
        else if (md_equal(argv[program], "--path-prefix") && !path_prefix) path_prefix=argv[program+1];
        else if (md_network_profile_option(argv[program])) {
            int error=md_network_profile_add(&network,argv[program],argv[program+1]);
            if (error) md_die("invalid network option",error);
        }
        else if (md_equal(argv[program], "--hostname") && !hostname) {
            hostname=argv[program+1];
            if (!md_hostname_valid(hostname)) md_die("invalid guest hostname",-EINVAL);
        }
        else if (md_equal(argv[program], "--user") && !user) {
            user = argv[program + 1];
            if (!*user || md_length(user) > 1024) md_die("invalid guest user", -EINVAL);
        }
        else if (md_equal(argv[program], "--groups") && !groups) groups = argv[program + 1];
        else if (md_equal(argv[program], "--env")) overrides[override_count++] = argv[program + 1];
        else if (md_equal(argv[program], "--admit-elf") && !admit) admit = argv[program + 1];
        else if (md_equal(argv[program], "--deadline-seconds") && !run_deadline) run_deadline = argv[program + 1];
        else md_die("unknown launch option", -EINVAL);
        program += 2;
    }
    if (++program >= argc || !store || store[0] != '/' || cwd[0] != '/' || home[0] != '/')
        md_die("invalid guest launch plan", -EINVAL);
    if (groups && !user) md_die("guest groups require an explicit guest user", -EINVAL);
    const char *reason;
    int network_error=md_network_profile_check(&network,&reason);
    if (network_error) md_die(reason,network_error);
    const char *runtime_tmp=store;
    for (unsigned i=0;env[i];++i)
        if (md_prefix(env[i],"TMPDIR=/")) { runtime_tmp=env[i]+7; break; }
    struct md_launch_environment guest_environment;
    long environment_result = md_launch_environment(&guest_environment, home, user, env,
        overrides, override_count, path_prefix);
    if (environment_result < 0) md_die("guest environment", environment_result);
    if (admit && admit[0] != '/') md_die("admitted ELF must be absolute", -EINVAL);
    char bootstrap[PATH_MAX], supervisor[PATH_MAX], endpoint[96] = "md-namespace-";
    long executable = RAW4(readlinkat, AT_FDCWD, "/proc/self/exe", bootstrap, sizeof(bootstrap) - 1);
    if (executable < 0) md_die("runner identity", executable);
    if (!executable) md_die("runner identity", -EIO);
    if (executable == sizeof(bootstrap) - 1) md_die("runner identity", -ENAMETOOLONG);
    bootstrap[executable] = 0;
    while (executable && bootstrap[executable - 1] != '/') --executable;
    bootstrap[executable] = 0;
    if (!executable || md_copy(supervisor, sizeof(supervisor), bootstrap) ||
        md_append(supervisor, sizeof(supervisor), "libshroot_guest_supervisor.so") ||
        md_append(bootstrap, sizeof(bootstrap), "libshroot_guest_bootstrap.so"))
        md_die("runtime path", -ENAMETOOLONG);
    long owner = RAW0(getpid);
    md_decimal(endpoint + md_length(endpoint), (unsigned long)owner);
    struct md_process_signals signals;
    long signal_fd=md_process_signals_open(&signals);
    if (signal_fd<0) md_die("supervisor signals", signal_fd);
    /* A segment can outlive the guardian's entire child tree. Keep the
     * launch endpoint outside it, without starting an idle process. */
    int residency[2];
    long channel=RAW4(socketpair,AF_UNIX,SOCK_SEQPACKET,0,residency);
    if (channel<0) md_die("residency channel",channel);
    if (residency[1]<3) {
        long fd=RAW3(fcntl,residency[1],F_DUPFD,3);
        if (fd<0) md_die("residency descriptor",fd);
        RAW1(close,residency[1]); residency[1]=(int)fd;
    }
    long guard = RAW5(clone, SIGCHLD, 0, 0, 0, 0);
    if (guard < 0) md_die("start guest guardian", guard);
    if (!guard) {
        RAW1(close,residency[0]);
        char resident_fd[32]; md_decimal(resident_fd,(unsigned)residency[1]);
        struct md_arguments arguments;
        md_arguments_init(&arguments);
        long error=md_arguments_reserve(&arguments,argc-program+36+exit_with_command+2*!!usb_provider+2*!!render_provider+2*owners.count+3*(md_connections.count+attachment_count)
            +md_network_profile_arguments(&network,NULL));
        if (error<0) md_die("launch arguments",error);
        char **args=arguments.values;
        args[0]=supervisor;
        unsigned n = 1;
        args[n++]="--residency-fd"; args[n++]=resident_fd;
        if (diagnostics) args[n++] = (char *)diagnostics;
        if (exit_with_command) args[n++] = MD_EXIT_WITH_COMMAND;
        if (statistics) args[n++] = "--statistics";
        for (size_t i = 0; i < owners.count; ++i) { args[n++] = "--owner-fd"; args[n++] = owners.values[i]; }
        if (run_deadline) { args[n++] = "--deadline-seconds"; args[n++] = (char *)run_deadline; }
        args[n++]="--runtime-tmp"; args[n++]=(char *)runtime_tmp;
        if (admit) { args[n++] = "--admit-elf"; args[n++] = (char *)admit; }
        if (user) { args[n++] = "--user"; args[n++] = (char *)user; }
        if (groups) { args[n++] = "--groups"; args[n++] = (char *)groups; }
        if (hostname) { args[n++]="--hostname"; args[n++]=(char *)hostname; }
        n+=md_network_profile_arguments(&network,args+n);
        if (gamepad_endpoint) { args[n++]="--gamepad-endpoint"; args[n++]=(char *)gamepad_endpoint; }
        if (usb_provider) { args[n++]="--usb-provider"; args[n++]=(char *)usb_provider; }
        if (render_provider) { args[n++]="--render-provider"; args[n++]=(char *)render_provider; }
        for (unsigned i = 0; i < attachment_count; ++i) {
            args[n++] = (char *)md_attachment_option(attachments[i].flags);
            args[n++] = (char *)attachments[i].source; args[n++] = (char *)attachments[i].target;
        }
        args[n++] = "--store"; args[n++] = (char *)store;
        args[n++] = "--endpoint"; args[n++] = endpoint;
        args[n++] = bootstrap;
        args[n++] = "--cwd"; args[n++] = (char *)cwd;
        for (unsigned i = 0; i < md_connections.count; i++) {
            struct md_socket_route *route = &md_connections.entries[i];
            args[n++] = (char *)md_socket_route_option(route);
            args[n++] = route->source; args[n++] = route->destination;
        }
        args[n++] = "--namespace"; args[n++] = endpoint;
        for (size_t i = program; i <= argc; ++i) args[n + i - program] = argv[i];
        long status = md_process_guard(owner, supervisor, args, guest_environment.entries.values, &signals);
        md_arguments_close(&arguments);
        RAW1(exit_group, status);
    }
    long guard_fd = RAW2(pidfd_open, guard, 0);
    if (guard_fd < 0) { RAW2(kill, guard, SIGTERM); md_die("guardian pidfd", guard_fd); }
    RAW1(close,residency[1]);
    int keep[] = {(int)guard_fd, signals.fd,residency[0]};
    if (md_process_close_fds(keep, 3) < 0) md_process_signal(guard_fd, SIGTERM);
    int result = 125, resident=0;
    for (;;) {
        int status;
        long pid = RAW4(wait4, guard, &status, WNOHANG, 0);
        if (pid == guard) { result = md_process_status(status); break; }
        if (pid < 0 && pid != -EINTR) break;
        int cancel = md_process_cancellation(signals.fd);
        if (cancel < 0 || (cancel && md_process_signal(guard_fd,cancel)<0)) break;
        /* Reap after consuming SIGCHLD so a concurrent exit cannot strand a
         * queued request. Only the resident reads while it is alive. */
        if (resident>0) {
            long done;
            do { done=RAW4(wait4,resident,&status,WNOHANG,0); } while (done==-EINTR);
            if (done) {
                resident=0;
                if (done<0 || (WIFEXITED(status) && WEXITSTATUS(status))
                        || (WIFSIGNALED(status) && WTERMSIG(status)!=SIGKILL)) {
                    RAW1(close,residency[0]); residency[0]=-1;
                }
            }
        }
        struct pollfd events[] = {{signals.fd, POLLIN, 0}, {guard_fd, POLLIN, 0},
            {resident ? -1 : residency[0],POLLIN,0}};
        /* EVENT_WAIT: guardian/holder exit, residency request or cancellation. */
        if (md_event_wait(events, 3, INT64_MAX) < 0) break;
        if (events[2].revents) {
            if (events[2].revents==POLLIN) resident=md_shm_resident_start(residency[0]);
            if (resident<=0) { RAW1(close,residency[0]); residency[0]=-1; }
        }
    }
    RAW1(close, guard_fd);
    RAW1(exit_group, result);
}
