#define _GNU_SOURCE
#include "client_internal.h"
#include "client_protocol.h"
#include "launch_options.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
struct shroot_job {
    pid_t pid;
    int process, channel, launch;
    atomic_int finished;
    struct shroot_result result;
};

const char *shroot_version(void) { return SHROOT_VERSION; }
int shroot_worker_path(const char *directory, const char *name, char **out) {
    char *path;
    if (asprintf(&path, "%s/%s", directory, name) < 0) return -ENOMEM;
    struct stat st;
    int r = stat(path, &st) ? -errno : 0;
    if (!r && (!S_ISREG(st.st_mode) || (st.st_mode & (S_ISUID | S_ISGID)))) r = -EACCES;
    if (!r && access(path, X_OK)) r = -errno;
    if (r) free(path);
    else *out = path;
    return r;
}
int shroot_host_paths(const char *directory,enum md_host_mode mode,struct shroot_host_paths *paths) {
    *paths=(struct shroot_host_paths){.mode=mode};
    int r=shroot_worker_path(directory,shroot_host_worker(mode),&paths->worker);
    if (!r && mode) {
        r=shroot_worker_path(directory,SHROOT_BOOTSTRAP,&paths->bootstrap);
        if (r) { free(paths->worker); paths->worker=NULL; }
    }
    return r;
}
int shroot_context_open(const char *directory, shroot_context **out) {
    if (!out) return -EINVAL;
    *out = NULL;
    if (!directory || !*directory) return -EINVAL;
    char *canonical = realpath(directory, NULL);
    if (!canonical) return -errno;
    shroot_context *context = calloc(1, sizeof(*context));
    if (!context) { free(canonical); return -ENOMEM; }
    context->directory = canonical;
    int r = shroot_worker_path(canonical, SHROOT_IMAGE_WORKER, &context->worker);
    if (r == -ENOENT) {
        /* Embedders can ship a complete host launcher without image tools. */
        struct shroot_host_paths paths;
        r=shroot_host_paths(canonical,MD_HOST_NONE,&paths);
        if (r==-ENOENT) r=shroot_host_paths(canonical,MD_HOST_FULL,&paths);
        free(paths.bootstrap);
        free(paths.worker);
    }
    if (r) { shroot_context_close(context); return r; }
    *out = context; return 0;
}
void shroot_context_close(shroot_context *context) {
    if (context) { free(context->directory); free(context->worker); free(context); }
}
int shroot_store_open(shroot_context *context, const char *path, shroot_store **out) {
    if (!out) return -EINVAL;
    *out = NULL;
    if (!context || !path || !*path) return -EINVAL;
    char *canonical = realpath(path, NULL);
    if (!canonical) return -errno;
    struct stat st;
    int r = stat(canonical, &st) ? -errno : !S_ISDIR(st.st_mode) ? -ENOTDIR : 0;
    shroot_store *store = r ? NULL : calloc(1, sizeof(*store));
    if (!r && !store) r = -ENOMEM;
    if (r) { free(canonical); return r; }
    store->context = context; store->path = canonical; *out = store; return 0;
}
void shroot_store_close(shroot_store *store) {
    if (store) { free(store->path); free(store); }
}
int shroot_library_open(shroot_context *context,const char *path,shroot_library **out) {
    if (!out) return -EINVAL;
    *out=NULL;
    if (!context || !path || !*path) return -EINVAL;
    shroot_library *library=calloc(1,sizeof(*library));
    if (!library) return -ENOMEM;
    int r=0;
    if (*path=='/') library->path=strdup(path);
    else {
        char *cwd=getcwd(NULL,0);
        if (!cwd) r=-errno;
        else if (asprintf(&library->path,"%s/%s",cwd,path)<0) r=-ENOMEM;
        free(cwd);
    }
    if (!r && !library->path) r=-ENOMEM;
    if (r) { shroot_library_close(library); return r; }
    library->context=context; *out=library; return 0;
}
void shroot_library_close(shroot_library *library) {
    if (library) { free(library->path); free(library); }
}
/* Worker, protocol and owner count are filled at submission. Build the actual
 * spawn vector once, including the owner's child-side FD numbers. */
enum { WORKER_PREFIX=3 };
void shroot_argument(struct shroot_arguments *args, const char *value) {
    if (args->error) return;
    if (!value) { args->error = -EINVAL; return; }
    if (!args->values) {
        args->values=args->local;
        args->capacity=sizeof(args->local)/sizeof(*args->local);
        args->count=WORKER_PREFIX;
    }
    if (args->count + 1 >= args->capacity) {
        size_t capacity = args->capacity * 2;
        if (capacity <= args->capacity || capacity > SIZE_MAX / sizeof(*args->values)) {
            args->error = -E2BIG; return;
        }
        int local=args->values==args->local;
        const char **values = realloc(local ? NULL : args->values, capacity * sizeof(*values));
        if (!values) { args->error = -ENOMEM; return; }
        if (local) memcpy(values,args->local,args->count*sizeof(*values));
        args->values = values; args->capacity = capacity;
    }
    args->values[args->count++] = value;
    args->values[args->count] = NULL;
}
void shroot_option(struct shroot_arguments *args, const char *name, const char *value) {
    if (value) { shroot_argument(args, name); shroot_argument(args, value); }
}
void shroot_launch_owners(struct shroot_arguments *args,const int *fds,size_t count) {
    args->launch=1;
    if (!count || args->error) return;
    if (count>INT_MAX-SHROOT_CLIENT_OWNERS) { args->error=-E2BIG; return; }
    args->owner_names=malloc(count*sizeof(*args->owner_names));
    if (!args->owner_names) { args->error=-ENOMEM; return; }
    args->owner_fds=fds; args->owner_fd_count=count;
    for (size_t i=0;i<count && !args->error;++i) {
        snprintf(args->owner_names[i],sizeof(*args->owner_names),"%d",SHROOT_CLIENT_OWNERS+(int)i);
        shroot_option(args,"--owner-fd",args->owner_names[i]);
    }
}
struct spawn_fd {
    int source, flags, owned;
};

/* All sources must be checked before opening any temporary descriptor.
 * Otherwise a closed slot can silently become an unrelated source. */
static int borrow_fd(struct spawn_fd *map, int fd) {
    map->source = fd;
    if (fd < 0) return fd == -1 ? 0 : -EINVAL;
    map->flags = fcntl(fd, F_GETFD);
    return map->flags < 0 ? -errno : 0;
}

static int map_fd(posix_spawn_file_actions_t *actions, struct spawn_fd *map, int target, int count) {
    if (map->source == target && !(map->flags & FD_CLOEXEC)) return 0;
    if (map->source < 0) {
        map->source = open("/dev/null", (target ? O_WRONLY : O_RDONLY) | O_CLOEXEC);
        if (map->source < 0) return -errno;
        map->owned = 1;
    }
    /* Actions run in ascending destination order. Higher sources are still
     * intact. Avoid dup2(fd, fd) for CLOEXEC across spawn implementations. */
    if (map->source <= target) {
        int copy = fcntl(map->source, F_DUPFD_CLOEXEC, count);
        if (copy < 0) return -errno;
        if (map->owned) close(map->source);
        map->source = copy;
        map->owned = 1;
    }
    return -posix_spawn_file_actions_adddup2(actions, map->source, target);
}
static int start_worker(const char *worker, struct shroot_arguments *args,
        const struct shroot_io *io, shroot_job **out) {
    int r = !out ? -EINVAL : args->error;
    if (out) *out = NULL;
    if (!r && args->count<=WORKER_PREFIX) r = -EINVAL;
    struct sigaction child_action;
    if (!r && sigaction(SIGCHLD, NULL, &child_action)) r = -errno;
    if (!r && (child_action.sa_handler == SIG_IGN || (child_action.sa_flags & SA_NOCLDWAIT))) r = -ENOTSUP;
    shroot_job *job = r ? NULL : calloc(1, sizeof(*job));
    if (!r && !job) r = -ENOMEM;
    char owner_count[32];
    if (!r) {
        atomic_init(&job->finished, 0);
        job->process = job->channel = -1;
        job->launch = args->launch;
        snprintf(owner_count, sizeof(owner_count), "%zu", args->owner_fd_count);
        args->values[0]=worker;
        args->values[1]=SHROOT_CLIENT_OPTION;
        args->values[2]=owner_count;
    }
    int channel[2] = {-1, -1};
    int count = r ? 0 : SHROOT_CLIENT_OWNERS + (int)args->owner_fd_count;
    struct spawn_fd local[SHROOT_CLIENT_OWNERS] = {0};
    struct spawn_fd *map = count > SHROOT_CLIENT_OWNERS ? calloc(count, sizeof(*map)) : local;
    if (!map) r = -ENOMEM;
    if (!r) r = borrow_fd(&map[0], io ? io->input : STDIN_FILENO);
    if (!r) r = borrow_fd(&map[1], io ? io->output : STDOUT_FILENO);
    if (!r) r = borrow_fd(&map[2], io ? io->error : STDERR_FILENO);
    for (int i = SHROOT_CLIENT_OWNERS; !r && i < count; ++i) {
        int fd = args->owner_fds[i - SHROOT_CLIENT_OWNERS];
        r = fd < 0 ? -EBADF : borrow_fd(&map[i], fd);
    }
    if (!r && socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel)) r = -errno;
    if (!r) map[SHROOT_CLIENT_FD] = (struct spawn_fd){channel[1], FD_CLOEXEC, 1};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    int actions_open = 0, attributes_open = 0;
    if (!r) { r = -posix_spawn_file_actions_init(&actions); actions_open = !r; }
    if (!r) { r = -posix_spawnattr_init(&attributes); attributes_open = !r; }
    for (int i = 0; !r && i < count; ++i) r = map_fd(&actions, &map[i], i, count);
    sigset_t mask, defaults;
    sigemptyset(&mask); sigemptyset(&defaults);
    const int signals[] = {SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGPIPE};
    for (size_t i = 0; i < sizeof(signals) / sizeof(*signals); ++i) sigaddset(&defaults, signals[i]);
    if (!r) r = -posix_spawnattr_setsigmask(&attributes, &mask);
    if (!r) r = -posix_spawnattr_setsigdefault(&attributes, &defaults);
    if (!r) r = -posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    if (!r) r = -posix_spawn(&job->pid, worker, &actions, &attributes,
        (char *const *)args->values, io && io->environment ? io->environment : environ);
    if (actions_open) posix_spawn_file_actions_destroy(&actions);
    if (attributes_open) posix_spawnattr_destroy(&attributes);
    for (int i = 0; map && i < count; ++i) if (map[i].owned) close(map[i].source);
    if (map != local) free(map);
    free(args->owner_names);
    if (args->values!=args->local) free(args->values);
    if (!r) {
        job->process = syscall(SYS_pidfd_open, job->pid, 0);
        if (job->process < 0) r = -errno;
        struct shroot_client_message admission = {SHROOT_CLIENT_MAGIC, SHROOT_CLIENT_ADMIT, 0, 0};
        if (!r) {
            ssize_t sent;
            do { sent = send(channel[0], &admission, sizeof(admission), MSG_NOSIGNAL | MSG_DONTWAIT); } while (sent < 0 && errno == EINTR);
            if (sent != sizeof(admission)) r = sent < 0 ? -errno : -EIO;
        }
        if (r) {
            /* This library exclusively owns reaping this child. A live child
             * cannot recycle its PID before the following waitpid. Admission
             * keeps the worker from changing storage before we own its pidfd. */
            if (job->process >= 0) { syscall(SYS_pidfd_send_signal, job->process, SIGKILL, NULL, 0); close(job->process); }
            else kill(job->pid, SIGKILL);
            while (waitpid(job->pid, NULL, 0) < 0 && errno == EINTR) {}
        }
    }
    if (r) { if (channel[0] >= 0) close(channel[0]); free(job); return r; }
    job->channel = channel[0]; *out = job; return 0;
}
int shroot_client_start(shroot_context *context, struct shroot_arguments *args,
        const struct shroot_io *io, shroot_job **out) {
    if (!context) args->error = -EINVAL;
    else if (!context->worker && !args->error) args->error = -ENOENT;
    return start_worker(context ? context->worker : NULL, args, io, out);
}
static void host_arguments(struct shroot_arguments *args,const struct shroot_host_paths *paths,
        const struct md_interpreters *map,const char *program,const char *const argv[]) {
    if (paths->bootstrap) {
        shroot_argument(args,paths->bootstrap);
        shroot_argument(args,md_host_option(paths->mode));
        for (unsigned i=0;map && i<map->count;++i) {
            shroot_argument(args,MD_INTERPRETER_OPTION);
            shroot_argument(args,map->entries[i].requested);
            shroot_argument(args,map->entries[i].loader);
        }
        if (*program=='-') shroot_argument(args,"--");
        shroot_argument(args,program);
    }
    for (size_t i=0;argv[i] && !args->error;++i) shroot_argument(args,argv[i]);
}
int shroot_host_exec(const struct shroot_host_paths *paths,const struct md_interpreters *map,
        const char *program,const char *const argv[]) {
    struct shroot_arguments args={0};
    /* The single-image loader distinguishes direct argv from job admission. */
    if (!paths->bootstrap) shroot_argument(&args,"--");
    host_arguments(&args,paths,map,program,argv);
    int r=args.error;
    if (!r) {
        /* CLI replacement needs only argv[0], not the job admission prefix. */
        args.values[WORKER_PREFIX-1]=paths->worker;
        execv(paths->worker,(char *const *)(args.values+WORKER_PREFIX-1));
        r=-errno;
    }
    if (args.values!=args.local) free(args.values);
    return r;
}
static int host_launch(shroot_context *context,enum md_host_mode mode,
        const struct shroot_host_options *options,const char *const argv[],
        const struct shroot_io *io, shroot_job **out) {
    if (!out) return -EINVAL;
    *out = NULL;
    if (!context || !argv || !argv[0]) return -EINVAL;
    const char *program=options && options->program ? options->program : argv[0];
    if (!*program) return -EINVAL;
    struct md_interpreters map={0};
    if (options && options->interpreter_count) {
        if (!options->interpreters) return -EINVAL;
        if (options->interpreter_count>SHROOT_INTERPRETER_LIMIT) return -E2BIG;
        for (size_t i=0;i<options->interpreter_count;++i) {
            const struct shroot_interpreter *entry=&options->interpreters[i];
            int r=md_interpreter_add(&map,entry->requested,entry->loader);
            if (r) return r;
        }
    }
    struct shroot_host_paths paths;
    int r=shroot_host_paths(context->directory,mode,&paths);
    if (r) return r;
    struct shroot_arguments args = {.launch=1};
    host_arguments(&args,&paths,&map,program,argv);
    r=start_worker(paths.worker,&args,io,out);
    free(paths.bootstrap);
    free(paths.worker);
    return r;
}
int shroot_native_launch(shroot_context *context,const char *const argv[],
        const struct shroot_io *io,shroot_job **out) {
    return host_launch(context,MD_HOST_NONE,NULL,argv,io,out);
}
int shroot_native_tree_launch(shroot_context *context,const char *const argv[],
        const struct shroot_io *io,shroot_job **out) {
    return host_launch(context,MD_HOST_NATIVE,NULL,argv,io,out);
}
int shroot_tree_launch(shroot_context *context,const char *const argv[],
        const struct shroot_io *io,shroot_job **out) {
    return host_launch(context,MD_HOST_FULL,NULL,argv,io,out);
}
int shroot_host_launch(shroot_context *context,const struct shroot_host_options *options,
        const char *const argv[],const struct shroot_io *io,shroot_job **out) {
    if (!options || (options->profile!=SHROOT_HOST_NATIVE && options->profile!=SHROOT_HOST_FULL)) {
        if (out) *out=NULL;
        return -EINVAL;
    }
    return host_launch(context,options->profile==SHROOT_HOST_FULL ? MD_HOST_FULL : MD_HOST_NATIVE,
        options,argv,io,out);
}
int shroot_job_fd(const shroot_job *job) { return job ? job->process : -EINVAL; }
pid_t shroot_job_pid(const shroot_job *job) { return job ? job->pid : -1; }
int shroot_job_signal(shroot_job *job, int signal) {
    if (!job) return -EINVAL;
    if (signal < 0 || signal >= NSIG) return -EINVAL;
    if (atomic_load_explicit(&job->finished, memory_order_acquire)) return 0;
    return syscall(SYS_pidfd_send_signal, job->process, signal, NULL, 0) && errno != ESRCH ? -errno : 0;
}
int shroot_job_cancel(shroot_job *job) { return shroot_job_signal(job, SIGTERM); }
int shroot_job_wait(shroot_job *job, int nonblocking, struct shroot_result *out) {
    if (!job || !out) return -EINVAL;
    if (!atomic_load_explicit(&job->finished, memory_order_acquire)) {
        int status;
        pid_t pid;
        /* EVENT_WAIT: this owned child exits; nonblocking callers use its pidfd. */
        do { pid = waitpid(job->pid, &status, nonblocking ? WNOHANG : 0); } while (pid < 0 && errno == EINTR);
        if (!pid) return -EAGAIN;
        if (pid < 0) return -errno;
        int began = 0, done = 0, error = 0;
        for (;;) {
            struct shroot_client_message message;
            ssize_t n = recv(job->channel, &message, sizeof(message), MSG_DONTWAIT | MSG_TRUNC);
            if (n < 0 && errno == EINTR) continue;
            if (!n) break;
            if (n < 0) {
                /* The exact worker has exited. A concurrent spawn may still
                 * retain its CLOEXEC peer until exec; EOF is not completion. */
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno != ECONNRESET || !WIFSIGNALED(status)) error = -EPROTO;
                break;
            }
            if (n != sizeof(message) || message.magic != SHROOT_CLIENT_MAGIC || message.reserved
                    || message.error > 0 || message.error < -4095 || done) { error = -EPROTO; break; }
            if (message.phase == SHROOT_CLIENT_BEGIN && !began && !message.error) began = 1;
            else if (message.phase == SHROOT_CLIENT_DONE && began) { done = 1; error = message.error; }
            else { error = -EPROTO; break; }
        }
        job->result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        job->result.signal = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        if (!error && !job->result.signal && (!began || (!done && !job->launch))) error = -EPROTO;
        job->result.error = error;
        close(job->channel); job->channel = -1;
        atomic_store_explicit(&job->finished, 1, memory_order_release);
    }
    *out = job->result; return 0;
}
int shroot_job_close(shroot_job *job) {
    if (!job) return 0;
    if (!atomic_load_explicit(&job->finished, memory_order_acquire)) return -EBUSY;
    close(job->process); free(job); return 0;
}
