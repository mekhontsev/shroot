#define _GNU_SOURCE
#include "cli_library.h"
#include "client_internal.h"
#include "command_output.h"
#include "file_query.h"
#include "launch_options.h"
#include "launch_usage.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <unistd.h>

/* Grow only repeatable options before the command. Guest argv is borrowed
 * unchanged and can be much larger than the launch configuration. */
struct option_list { void *items; size_t count,capacity; };
static int option_append(struct option_list *list,const void *value,size_t width) {
    if (list->count+1>=list->capacity) {
        size_t capacity=list->capacity ? 2*list->capacity : 8;
        void *items=realloc(list->items,capacity*width);
        if (!items) return -ENOMEM;
        list->items=items; list->capacity=capacity;
    }
    char *item=(char *)list->items+list->count++*width;
    memcpy(item,value,width);
    memset(item+width,0,width);
    return 0;
}
int cli_launch(const struct cli_context *cli, shroot_store *store, shroot_library *library, const char *name,
        enum shroot_launch_kind kind, int argc, char **argv, shroot_job **out) {
    struct shroot_launch_options options = {.kind=kind};
    const char *stack=NULL;
    enum { ENV,DNS,PORTS,SUBNETS,GATEWAYS,BINDS,ROUTES,OWNERS,LISTS };
    struct option_list lists[LISTS]={0};
    int at = 0, r=0;
    while (!r && at < argc && argv[at][0]=='-' && strcmp(argv[at], "--")) {
        const char *name = argv[at++];
        if (!strcmp(name, MD_EXIT_WITH_COMMAND)) { options.flags |= SHROOT_EXIT_WITH_COMMAND; continue; }
        if (!strcmp(name, "--statistics")) { options.flags |= SHROOT_STATISTICS; continue; }
        if (!strcmp(name, "--diagnostics")) { options.flags |= SHROOT_DIAGNOSTICS; continue; }
        if (!strcmp(name, "--diagnostics=signals")) { options.flags |= SHROOT_SIGNAL_DIAGNOSTICS; continue; }
        int bind_kind = md_attachment_kind(name);
        if (bind_kind >= 0) {
            if (at + 1 >= argc) { r = -EINVAL; break; }
            struct shroot_bind bind={bind_kind,argv[at],argv[at+1]};
            r=option_append(&lists[BINDS],&bind,sizeof(bind));
            at += 2; continue;
        }
        int route_kind=md_socket_kind(name);
        if (route_kind>=0) {
            if (at + 1 >= argc) { r = -EINVAL; break; }
            struct shroot_socket_route route={route_kind,argv[at],argv[at+1]};
            r=option_append(&lists[ROUTES],&route,sizeof(route));
            at+=2; continue;
        }
        if (at >= argc) { r = -EINVAL; break; }
        const char *value = argv[at++];
        if (!strcmp(name, "--env")) r=option_append(&lists[ENV],&value,sizeof(value));
        else if (!strcmp(name, "--owner-fd")) {
            int fd=md_owner_fd(value);
            if (fd<0) r=fd;
            else if (fd == cli->signal_fd) r = -EBADF;
            else r=option_append(&lists[OWNERS],&fd,sizeof(fd));
        }
        else if (!strcmp(name, "--dns")) r=option_append(&lists[DNS],&value,sizeof(value));
        else if (!strcmp(name, "-p") || !strcmp(name, "--publish")) r=option_append(&lists[PORTS],&value,sizeof(value));
        else if (!strcmp(name, "--subnet")) r=option_append(&lists[SUBNETS],&value,sizeof(value));
        else if (!strcmp(name, "--gateway")) r=option_append(&lists[GATEWAYS],&value,sizeof(value));
        else {
            struct { const char *name; const char **value; } scalars[] = {
                {"--user", &options.user}, {"--cwd", &options.cwd}, {"--entrypoint", &options.entrypoint},
                {"--hostname", &options.hostname}, {"--gamepad-endpoint", &options.gamepad_endpoint},
                {"--usb-provider", &options.usb_provider},
                {"--render-provider", &options.render_provider},
                {"--path-prefix", &options.path_prefix},
                {"--network-stack", &stack},
                {"--network", &options.network}, {"--ip", &options.ip}, {"--ip6", &options.ip6}
            };
            r = -EINVAL;
            for (size_t i = 0; i < sizeof(scalars)/sizeof(*scalars); ++i) {
                if (strcmp(name, scalars[i].name) || *scalars[i].value) continue;
                *scalars[i].value = value; r = 0; break;
            }
        }
    }
    if (options.usb_provider) options.flags|=SHROOT_USB_PROVIDER;
    if (options.render_provider) options.flags|=SHROOT_RENDER_PROVIDER;
    if (stack && !strcmp(stack,"packet")) options.flags|=SHROOT_PACKET_NETWORK;
    else if (stack && strcmp(stack,"auto")) r=-EINVAL;
    if (at < argc && !strcmp(argv[at], "--")) ++at;
    options.arguments = (const char *const *)(argv + at);
    options.environment=lists[ENV].items; options.dns=lists[DNS].items; options.ports=lists[PORTS].items;
    options.subnets=lists[SUBNETS].items; options.gateways=lists[GATEWAYS].items;
    options.binds=lists[BINDS].items; options.bind_count=lists[BINDS].count;
    options.routes=lists[ROUTES].items; options.route_count=lists[ROUTES].count;
    options.owner_fds=lists[OWNERS].items; options.owner_fd_count=lists[OWNERS].count;
    if (!r) r = library ? shroot_environment_launch(library,name,&options,NULL,out) : shroot_launch(store, &options, NULL, out);
    for (unsigned i=0;i<LISTS;++i) free(lists[i].items);
    return r;
}
static int submit(const struct cli_context *cli, int argc, char **argv, shroot_job **out) {
    shroot_context *context = cli->runtime;
    if (!argc) return -EINVAL;
    const char *name = argv[0];
    if (argc==4 && !strcmp(argv[1],"--host")) {
        if (!strcmp(name,"backup")) return shroot_host_backup(context,argv[2],argv[3],NULL,out);
        if (!strcmp(name,"restore")) return shroot_host_restore(context,argv[2],argv[3],NULL,out);
    }
    if (argc == 1 && !strcmp(name, "format")) return shroot_storage_format(context, NULL, out);
    if (argc == 1 && !strcmp(name, "import-version")) return shroot_import_version(context, NULL, out);
    if (argc == 1 && !strcmp(name, "rootfs-formats")) return shroot_rootfs_formats(context, NULL, out);
    if (argc == 2 && !strcmp(name, "recover-staging")) return shroot_recover_staging(context, argv[1], NULL, out);
    if (argc == 2 && !strcmp(name, "remove-layer")) return shroot_remove_layer(context, argv[1], NULL, out);
    if (argc == 3 && !strcmp(name, "relocate-library")) return shroot_relocate_library(context, argv[1], argv[2], NULL, out);
    if (argc == 3 && (!strcmp(name, "rootfs") || !strcmp(name, "restore")))
        return shroot_import_archive(context, !strcmp(name, "rootfs") ? SHROOT_ROOTFS : SHROOT_BACKUP, argv[1], argv[2], NULL, out);
    if (argc >= 4 && !strcmp(name, "import")) {
        struct shroot_oci_import options = {.layout=argv[1], .destination=argv[2]};
        if (!strcmp(argv[3], "--preserve-ownership")) options.preserve_ownership = 1;
        else if (strcmp(argv[3], "--map-current-user")) return -EINVAL;
        for (int i = 4; i < argc; i += 2) {
            if (i+1 >= argc) return -EINVAL;
            if (!strcmp(argv[i], "--reference") && !options.reference) options.reference = argv[i+1];
            else if (!strcmp(argv[i], "--layers") && !options.layers) options.layers = argv[i+1];
            else if (!strcmp(argv[i], "--blobs") && !options.blobs) options.blobs = argv[i+1];
            else return -EINVAL;
        }
        return shroot_import_oci(context, &options, NULL, out);
    }
    if (argc < 2) return -EINVAL;
    shroot_store *store = NULL;
    int r = shroot_store_open(context, argv[1], &store);
    if (r) return r;
    struct { const char *name; int (*function)(shroot_store *, const struct shroot_io *, shroot_job **); } unary[] = {
        {"inspect", shroot_inspect}, {"prepare", shroot_prepare}, {"maintain", shroot_maintain},
        {"remove", shroot_remove}, {"sources", shroot_sources}, {"relative-sources", shroot_relative_sources},
        {"launches", shroot_launches}, {"applications", shroot_applications}, {"application-roots", shroot_application_roots}, {"os-info", shroot_os_info}
    };
    r = -EINVAL;
    if (argc == 2) for (size_t i = 0; i < sizeof(unary)/sizeof(*unary); ++i)
        if (!strcmp(name, unary[i].name)) { r = unary[i].function(store, NULL, out); break; }
    if (argc == 3 && !strcmp(name, "create")) r = shroot_clone(store, argv[2], NULL, out);
    else if (argc == 3 && !strcmp(name, "backup")) r = shroot_backup(store, argv[2], NULL, out);
    else if (argc == 3 && !strcmp(name, "stop")) r = shroot_stop(store, argv[2], NULL, out);
    else if (argc == 3 && !strcmp(name, "observe")) r = shroot_observe(store, argv[2], NULL, out);
    else if (argc >= 5 && !strcmp(name, "files")) {
        struct md_file_query query;
        r = md_file_query_parse(&query, argv[2], argv[3], argc - 4, argv + 4);
        if (!r) r = shroot_query_files(store, query.kind, query.limit, query.groups, query.count, NULL, out);
    }
    else if (argc == 4 && !strcmp(name, "export-tree")) r = shroot_export_tree(store, argv[2], argv[3], NULL, out);
    else if ((argc == 3 || (argc == 4 && !strcmp(argv[3], "--replace"))) && !strcmp(name, "resolver"))
        r = shroot_resolver(store, argv[2], argc == 4, NULL, out);
    else if (!strcmp(name, "run") || !strcmp(name, "exec") || !strcmp(name, "login"))
        r = cli_launch(cli, store, NULL, NULL, !strcmp(name, "run") ? SHROOT_RUN : !strcmp(name, "exec") ? SHROOT_EXEC : SHROOT_LOGIN, argc-2, argv+2, out);
    shroot_store_close(store); return r;
}
static int runtime_directory(char path[PATH_MAX],const char *helper) {
    ssize_t n = readlink("/proc/self/exe", path, PATH_MAX-1);
    if (n < 0) return -errno;
    if (!n || n == PATH_MAX-1) return -ENAMETOOLONG;
    path[n] = 0;
    char *last = strrchr(path, '/');
    if (!last) return -EINVAL;
    *last = 0;
    char worker[PATH_MAX];
    if (snprintf(worker, sizeof(worker), "%s/%s", path, helper) >= (int)sizeof(worker)) return -ENAMETOOLONG;
    if (!access(worker, X_OK)) return 0;
    if (strlen(path) + sizeof("/../libexec/shroot") > PATH_MAX) return -ENAMETOOLONG;
    strcat(path, "/../libexec/shroot"); return 0;
}
/* Direct execution selects a worker, never a supervisor mode. */
#define DIRECT_OPTION "--host=direct"
static void host_usage(FILE *out,enum md_host_mode mode,const char *prefix) {
    if (mode==MD_HOST_NONE) {
        fprintf(out,"%sexec " DIRECT_OPTION " [--] PROGRAM [ARG...]\n"
                "    Load one ELF without a supervisor or syscall interception. Child launches use the host.\n",prefix);
        return;
    }
    fprintf(out,"%sexec %s [--interpreter NAME LOADER]... [--argv0 NAME] [--] PROGRAM [ARG...]\n    %s\n",
            prefix,md_host_option(mode),mode==MD_HOST_FULL
            ? "Full host supervision, including nested Shroot and the program image in /proc."
            : "Follow program launches with native host file IO.");
}
static int host_command(const char *directory,int argc,char **argv,int at,enum md_host_mode mode) {
    const char *option=argv[at-1];
    int help = argc-at == 1 && !strcmp(argv[at],"--help");
    const char *name=NULL;
    struct md_interpreters map={0};
    while (mode!=MD_HOST_NONE && at<argc) {
        if (argc-at>=2 && !name && !strcmp(argv[at],"--argv0")) {
            name=argv[at+1];
            at+=2;
        } else if (argc-at>=3 && !strcmp(argv[at],MD_INTERPRETER_OPTION)) {
            int error=md_interpreter_add(&map,argv[at+1],argv[at+2]);
            if (error) {
                fprintf(stderr,"shroot: invalid interpreter mapping: %s\n",strerror(-error));
                return 2;
            }
            at+=3;
        } else break;
    }
    int separator = at < argc && !strcmp(argv[at],"--");
    if (separator) ++at;
    if (help || at == argc || !*argv[at] || (!separator && argv[at][0] == '-')) {
        FILE *out=help ? stdout : stderr;
        host_usage(out,mode,"Usage: shroot ");
        fputs("Run a trusted ARM64 executable by path. No store or sandbox.\n",out);
        if (mode!=MD_HOST_NONE)
            fputs("Match an absolute ELF interpreter name exactly and load an absolute replacement path throughout the tree.\n",out);
        return help ? 0 : 2;
    }
    char runtime[PATH_MAX];
    struct shroot_host_paths paths;
    int r=directory ? 0 : runtime_directory(runtime,shroot_host_worker(mode));
    if (!r) r=shroot_host_paths(directory ? directory : runtime,mode,&paths);
    if (!r) {
        const char *program=argv[at];
        if (name) argv[at]=(char *)name;
        r=shroot_host_exec(&paths,&map,program,(const char *const *)(argv+at));
        free(paths.bootstrap);
        free(paths.worker);
    }
    fprintf(stderr,"shroot exec %s: runtime: %s\n",option,strerror(-r));
    return 125;
}
static void launch_usage(void) {
    puts("  run NAME|STORE [OPTIONS] [--] [COMMAND...]\n"
        "  exec NAME|STORE [OPTIONS] [--] COMMAND...\n"
        "  login NAME|STORE [OPTIONS] [--] [SHELL...]");
    host_usage(stdout,MD_HOST_NONE,"  ");
    host_usage(stdout,MD_HOST_NATIVE,"  ");
    host_usage(stdout,MD_HOST_FULL,"  ");
    puts("Options stop at the first command word. Use -- before a word starting with '-'.");
    shroot_launch_usage(stdout);
}
static int probe_runtime(const char *directory) {
    struct shroot_host_paths paths;
    int r=shroot_host_paths(directory,MD_HOST_FULL,&paths);
    if (r) return r;
    execl(paths.worker,paths.worker,paths.bootstrap,"--probe",(char *)NULL);
    r=-errno;
    free(paths.bootstrap);
    free(paths.worker);
    return r;
}
static void usage(void) {
    puts("Usage: shroot [--library DIR] [--runtime DIR] [--parent-pid PID] COMMAND [ARGS]\n"
        "\nEnvironment library:\n"
        "  --print-library | init | list [--launches] | prune | resolve NAME | path NAME | remove NAME\n"
        "  install SOURCE [--rootfs|--oci|--proot-distro] --name NAME [--resolver CONTENTS | --replace-resolver CONTENTS]\n"
        "      [--sha256 HEX] (required for HTTPS rootfs) [--ca-file FILE] [--ca-directory DIRECTORY]\n"
        "  backup NAME ARCHIVE | restore ARCHIVE --name NAME\n"
        "  backup --host DIRECTORY NEW_ARCHIVE | restore --host ARCHIVE NEW_DIRECTORY\n"
        "  resolver NAME CONTENTS [--replace]\n"
        "\nStore and image tools:\n"
        "  rootfs ARCHIVE NEW_IMAGE\n"
        "  import OCI_LAYOUT NEW_IMAGE (--preserve-ownership|--map-current-user)\n"
        "      [--reference TAG] [--layers DIR] [--blobs DIR]\n"
        "  create IMAGE NEW_INSTANCE | restore ARCHIVE NEW_INSTANCE\n"
        "  inspect STORE | os-info STORE | prepare STORE | maintain STORE | remove STORE\n"
        "  backup STORE NEW_ARCHIVE | sources STORE | launches STORE\n"
        "  observe STORE ID | stop STORE ID\n"
        "  resolver STORE CONTENTS [--replace] | relative-sources STORE\n"
        "  applications STORE | application-roots STORE | export-tree STORE GUEST_PATH HOST_DEST\n"
        "  files STORE read|list BYTE_LIMIT PATH... [--next PATH...]\n"
        "  relocate-library OLD_DIR NEW_DIR | recover-staging DIR\n"
        "  remove-layer LAYER (verify no persistent dependents first)\n"
        "  --version | --probe | format | import-version | rootfs-formats\n"
        "\nLaunching: a bare name selects an environment; use ./STORE or /path for a store.");
    launch_usage();
}
static int cli_main(int argc, char **argv) {
    if (argc == 1) { usage(); return 2; }
    char runtime[PATH_MAX]; const char *directory = NULL, *parent = NULL, *library = NULL;
    int at = 1, r = 0;
    while (!r && at < argc) {
        const char **option = !strcmp(argv[at], "--runtime") ? &directory
            : !strcmp(argv[at], "--parent-pid") ? &parent
            : !strcmp(argv[at], "--library") ? &library : NULL;
        if (!option) break;
        if (*option || at + 1 >= argc || !*argv[at+1]) { r = -EINVAL; break; }
        *option = argv[at+1]; at += 2;
    }
    if (!r && argc-at == 1 && !strcmp(argv[at], "--version")) { puts(shroot_version()); return 0; }
    if (!r && argc-at == 1 && !strcmp(argv[at], "--help")) { usage(); return 0; }
    if (!r && argc-at == 2 && !strcmp(argv[at+1], "--help") &&
            (!strcmp(argv[at], "login") || !strcmp(argv[at], "exec") || !strcmp(argv[at], "run"))) {
        launch_usage(); return 0;
    }
    if (!r && parent) {
        char *end;
        errno = 0;
        long pid = strtol(parent, &end, 10);
        if (errno || !*parent || *end || pid <= 1 || pid > INT_MAX) r = -EINVAL;
        else if (prctl(PR_SET_PDEATHSIG, SIGTERM)) r = -errno;
        else if (getppid() != pid) r = -ECHILD;
    }
    if (!r && argc-at == 1 && !strcmp(argv[at], "--print-library")) {
        char path[PATH_MAX];
        if (library || !(r = cli_default_library(path))) { puts(library ? library : path); return 0; }
    }
    if (!r && argc-at >= 2 && !strcmp(argv[at], "exec")) {
        enum md_host_mode mode=md_host_mode(argv[at+1]);
        if (mode || !strcmp(argv[at+1],DIRECT_OPTION)) {
            if (!library) return host_command(directory,argc,argv,at+2,mode);
            r=-EINVAL;
        } else if (!strncmp(argv[at+1],"--host=",7)) {
            fprintf(stderr,"shroot exec: unknown host mode: %s\n",argv[at+1]);
            return 2;
        }
    }
    int probe = argc-at == 1 && !strcmp(argv[at], "--probe");
    if (!r && !directory) {
        r = runtime_directory(runtime,probe ? SHROOT_SUPERVISOR : SHROOT_IMAGE_WORKER);
        directory = runtime;
    }
    if (!r && probe) r = probe_runtime(directory);
    struct cli_context cli = {.signal_fd = -1};
    if (!r) r = shroot_context_open(directory, &cli.runtime);
    sigset_t mask;
    sigemptyset(&mask);
    const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    for (size_t i = 0; i < sizeof(signals)/sizeof(*signals); ++i) sigaddset(&mask, signals[i]);
    if (!r && sigprocmask(SIG_BLOCK, &mask, NULL)) r = -errno;
    if (!r) {
        cli.signal_fd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
        if (cli.signal_fd < 0) r = -errno;
        else if (cli.signal_fd <= STDERR_FILENO) r = -EBADF;
    }
    shroot_job *job = NULL;
    if (!r) r = library || cli_named_command(argc-at, argv+at)
        ? cli_library_submit(&cli, library, argc-at, argv+at, &job)
        : submit(&cli, argc-at, argv+at, &job);
    struct shroot_result result = {0};
    while (!r && job) {
        r = shroot_job_wait(job, 1, &result);
        if (r != -EAGAIN) break;
        struct pollfd fds[] = {{shroot_job_fd(job), POLLIN, 0}, {cli.signal_fd, POLLIN, 0}};
        /* EVENT_WAIT: operation exit or CLI cancellation, without polling. */
        do { r = poll(fds, 2, -1); } while (r < 0 && errno == EINTR);
        if (r < 0) { r = -errno; break; }
        r = 0;
        struct signalfd_siginfo signal;
        while ((fds[1].revents & POLLIN) && read(cli.signal_fd, &signal, sizeof(signal)) == sizeof(signal))
            if (!r) r = shroot_job_signal(job, signal.ssi_signo);
    }
    if (job) {
        if (r) { shroot_job_cancel(job); shroot_job_wait(job, 0, &result); }
        shroot_job_close(job);
    }
    if (cli.signal_fd >= 0) close(cli.signal_fd);
    shroot_context_close(cli.runtime);
    if (r) { fprintf(stderr, "shroot: %s\n", strerror(-r)); return 125; }
    if (result.error) return 1;
    return result.signal ? 128 + result.signal : result.exit_code;
}
int main(int argc, char **argv) {
    int status = cli_main(argc, argv);
    if (status) return status;
    int r = md_command_output();
    if (r) fprintf(stderr, "shroot: stdout: %s\n", strerror(-r));
    return r ? 125 : 0;
}
