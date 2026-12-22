#define _GNU_SOURCE
#include "event_wait.h"
#include "test_fd_accounting.h"
#include "test_directory_record.h"
#include "fs_service.h"
#include "fs_engine.h"
#include "fs_native.h"
#include "fs_mounts.h"
#include "fs_mount_internal.h"
#include "posix_acl.h"
#include "task_resources.h"
#include "fd_exchange.h"
#include "inode_watch.h"
#include "inode_internal.h"
#include "ipc_credentials.h"
#include "filesystem_ioctl.h"
#include "bpf_request.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include "test_watch_record.h"
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #expr, errno); exit(1); \
} } while (0)
static char root[PATH_MAX];
static unsigned serial;
enum fault { NORMAL, SIGNAL, HOLD_AFTER, COUNT_CLOSE, HOLD_DIRECTORY, COUNT_REPLY, REPLACE_TASK, VALUE_METADATA, PEER_METADATA, SLOW_CURSOR_CONFIRMATION, SLOW_RESPONSE, ACCEPT_BACKLOG };
struct service { pid_t pid; int stop, events, control; char endpoint[96], directory[PATH_MAX]; };
struct replacement {
    struct md_filesystem *filesystem;
    struct md_task_resources resources[2];
    struct md_identity identities[2];
    int swapped;
};
struct hooks { enum fault fault; int notify, control, timed_directory; pid_t client; struct replacement *replacement; };
static void byte(int fd) { CHECK(write(fd, "x", 1) == 1); }
static void event(int fd) {
    char value;
    /* EVENT_WAIT: exact peer checkpoint; the outer runner kills a stuck fixture. */
    CHECK(read(fd, &value, 1) == 1 && value == 'x');
}
static void joined(pid_t pid, int expected_signal) {
    int status;
    /* EVENT_WAIT: child exit, bounded by the fixture runner, not a settling delay. */
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(expected_signal ? WIFSIGNALED(status) && WTERMSIG(status) == expected_signal
        : WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static void hold_phase(unsigned ms) {
    int timer=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC); CHECK(timer>=0);
    struct itimerspec at={.it_value={ms/1000,(long)(ms%1000)*1000000}};
    CHECK(!timerfd_settime(timer,0,&at,NULL));
    uint64_t ticks;
    /* EVENT_WAIT: controlled delay inside one protocol phase, not startup. */
    CHECK(read(timer,&ticks,sizeof(ticks))==sizeof(ticks)); close(timer);
}
static _Thread_local unsigned authentication_delay;
static struct { int notify,control; unsigned countdown; } admission_gate;
long __real_md_fs_peer(int,pid_t *);
long __wrap_md_fs_peer(int fd,pid_t *peer) {
    long result=__real_md_fs_peer(fd,peer);
    if (!result && !peer && authentication_delay) hold_phase(authentication_delay);
    if (!result && peer && admission_gate.countdown && !--admission_gate.countdown) {
        byte(admission_gate.notify); event(admission_gate.control);
    }
    return result;
}
static void observe(enum md_fs_checkpoint point, const struct md_fs_packet *packet, void *context) {
    struct hooks *h = context;
    if (h->fault==SLOW_RESPONSE && point==MD_FS_BEFORE_DISPATCH) hold_phase(3000);
    if (h->fault==PEER_METADATA && point==MD_FS_BEFORE_DISPATCH && packet->operation==MD_FS_IPC)
        byte(h->notify);
    if (h->fault==SLOW_CURSOR_CONFIRMATION) {
        if (point==MD_FS_BEFORE_DISPATCH) h->timed_directory=packet->operation==MD_FS_GETDENTS;
        if (h->timed_directory && (point==MD_FS_BEFORE_DISPATCH || point==MD_FS_REPLY_SENT)) {
            /* Two responsive legs, each below the 5 s protocol bound. Their
             * total exceeds it so a confirmation using the request deadline fails. */
            hold_phase(3000);
            if (point==MD_FS_REPLY_SENT) h->timed_directory=0;
        }
    }
    if (point==MD_FS_BEFORE_DISPATCH && h->replacement && !h->replacement->swapped
            && packet->operation==MD_FS_CREATE) {
        struct replacement *r=h->replacement;
        CHECK(!md_task_registry_publish(r->filesystem->tasks,packet->actor,h->client,&r->identities[1],&r->resources[1]));
        r->swapped=1;
    }
    if (point == MD_FS_REPLY_SENT) {
        if (h->fault == COUNT_REPLY) byte(h->notify);
        return;
    }
    if (point == MD_FS_CONNECTION_CLOSED) {
        if (h->fault == COUNT_CLOSE) byte(h->notify);
        return;
    }
    if (point != MD_FS_AFTER_DISPATCH) return;
    if (h->fault == HOLD_DIRECTORY && packet->operation == MD_FS_GETDENTS) { byte(h->notify); event(h->control); }
    if (packet->operation != MD_FS_CREATE) return;
    if (h->fault == SIGNAL) { CHECK(kill(h->client, SIGUSR1) == 0); event(h->control); }
    if (h->fault == HOLD_AFTER) { byte(h->notify); event(h->control); }
}
static void start(struct service *s, enum fault fault, const char *existing, unsigned timeout) {
    snprintf(s->endpoint, sizeof(s->endpoint), "md-fs-lab-%ld-%u", (long)getpid(), serial++);
    if (existing) CHECK(snprintf(s->directory, sizeof(s->directory), "%s", existing) < PATH_MAX);
    else CHECK(snprintf(s->directory, sizeof(s->directory), "%s/store-%u", root, serial) < PATH_MAX);
    struct md_inode_store *store;
    CHECK(md_inode_store_open(s->directory, !existing, &store) == 0); md_inode_store_close(store);
    int listener = md_fs_listener_bind(s->endpoint); CHECK(listener >= 0);
    CHECK(md_fs_listen(s->endpoint) == -EADDRINUSE);
    int stop[2], ready[2], notice[2], control[2];
    CHECK(pipe2(stop, O_CLOEXEC) == 0 && pipe2(ready, O_CLOEXEC) == 0
        && pipe2(notice, O_CLOEXEC) == 0 && pipe2(control, O_CLOEXEC) == 0);
    pid_t parent = getpid(); s->pid = fork(); CHECK(s->pid >= 0);
    if (!s->pid) {
        close(stop[1]); close(ready[0]); close(notice[0]); close(control[1]);
        CHECK(md_inode_store_open(s->directory, 0, &store) == 0);
        struct md_filesystem fs={.store=store};
        struct md_identity value_identity=md_identity_new(0,0);
        if (fault==VALUE_METADATA) store->identity=&value_identity;
        struct replacement replacement={.filesystem=&fs};
        if (fault==REPLACE_TASK || fault==PEER_METADATA) {
            CHECK(!md_fs_mounts_open(&fs,NULL,0));
            fs.tasks=md_task_registry_create(); CHECK(fs.tasks);
            int root_fd=md_inode_open(store,-1,"/",O_PATH|O_DIRECTORY,0); CHECK(root_fd>=0);
            struct md_fs_request chmod={.operation=MD_FS_CHMOD,.directory={root_fd,-1},.mode=0777};
            CHECK(!md_inode_metadata(store,&chmod)); close(root_fd);
            for(unsigned i=0;i<2;++i) {
                replacement.identities[i]=md_identity_new(111*(i+1),111*(i+1));
                replacement.resources[i]=(struct md_task_resources){.fs=md_domain_new(),
                    .mounts=fs.mounts,.files=md_fd_origins_new()};
                CHECK(replacement.resources[i].fs && replacement.resources[i].files);
            }
            if (fault==PEER_METADATA) {
                uint32_t *groups=malloc(MD_IDENTITY_GROUPS_MAX*sizeof(*groups)); CHECK(groups);
                for (unsigned i=0;i<MD_IDENTITY_GROUPS_MAX;++i) groups[i]=i*2+1;
                CHECK(!md_identity_groups(&replacement.identities[0],groups,MD_IDENTITY_GROUPS_MAX));
                free(groups); fs.ipc_store=s->directory;
            }
            CHECK(!md_task_registry_publish(fs.tasks,parent,parent,&replacement.identities[0],&replacement.resources[0]));
        }
        struct hooks hooks = {.fault=fault,.notify=notice[1],.control=control[0],.client=parent,
            .replacement=fault==REPLACE_TASK ? &replacement : NULL};
        struct md_fs_service *service=NULL;
        md_fs_observe(observe, &hooks);
        CHECK(!md_fs_service_open(&fs,listener,stop[0],timeout,NULL,NULL,&service));
        byte(ready[1]); close(ready[1]);
        if (fault==ACCEPT_BACKLOG) {
            admission_gate.notify=notice[1]; admission_gate.control=control[0]; admission_gate.countdown=2;
            event(control[0]);
        }
        CHECK(!md_fs_service_run(service));
        md_fs_service_close(service);
        if (fault==REPLACE_TASK || fault==PEER_METADATA) {
            CHECK(fault!=REPLACE_TASK || replacement.swapped);
            md_ipc_credentials_close(fs.ipc);
            md_task_registry_destroy(fs.tasks); md_fs_mounts_close(&fs);
            for(unsigned i=0;i<2;++i) {
                md_domain_release(replacement.resources[i].fs); md_fd_origins_release(replacement.resources[i].files);
                md_identity_release(&replacement.identities[i]);
            }
        }
        md_inode_store_close(store); close(listener); close(stop[0]); close(notice[1]); close(control[0]);
        md_identity_release(&value_identity);
        _exit(0);
    }
    close(listener); close(stop[0]); close(ready[1]); close(notice[1]); close(control[0]);
    s->stop = stop[1]; s->events = notice[0]; s->control = control[1]; event(ready[0]); close(ready[0]);
}
static void stop(struct service *s, int killed) {
    if (!killed) byte(s->stop);
    joined(s->pid, killed ? SIGKILL : 0);
    close(s->stop); close(s->events); close(s->control);
    struct md_inode_store *store; struct md_inode_audit audit;
    CHECK(md_inode_store_open(s->directory, 0, &store) == 0);
    CHECK(md_inode_audit(store, &audit) == 0); md_inode_store_close(store);
}
static struct md_fs_response checked_call(const char *endpoint,const struct md_fs_request *q,int error) {
    struct md_fs_response out;
    long r = md_fs_call(endpoint, 5000, q, &out);
    if (r || out.delivery!=MD_FS_REPLIED || out.result.error!=error)
        fprintf(stderr,"rpc op=%u path=%s fd=%d capacity=%u offset=%lld transport=%ld remote=%d expected=%d delivery=%d\n",
            q->operation,q->path[0] ? q->path[0] : "",q->directory[0],q->capacity,(long long)q->offset,
            r,out.result.error,error,out.delivery);
    CHECK(r == 0 && out.delivery == MD_FS_REPLIED && out.result.error == error);
    CHECK(out.result.fd < 0 || fcntl(out.result.fd, F_GETFD) == FD_CLOEXEC);
    return out;
}
static struct md_fs_response call(const char *endpoint, uint32_t op, int a, const char *path,
        int b, const char *second, uint32_t flags, uint32_t mode, int error) {
    struct md_fs_request q = {.operation=op, .flags=flags, .mode=mode, .directory={a,b}, .path={path,second}};
    return checked_call(endpoint,&q,error);
}
static void captured_authentication(void) {
    struct service s; start(&s,REPLACE_TASK,NULL,5000);
    for(unsigned i=0;i<2;++i) {
        int fd=call(s.endpoint,MD_FS_CREATE,-1,i ? "/after" : "/before",-1,NULL,0,0644,0).result.fd;
        CHECK(fd>=0);
        struct md_fs_response r=call(s.endpoint,MD_FS_FSTAT,fd,NULL,-1,NULL,0,0,0);
        CHECK(r.result.info.uid==111*(i+1) && r.result.info.gid==111*(i+1)); close(fd);
    }
    struct md_fs_request q={.actor=INT32_MAX,.operation=MD_FS_CREATE,.directory={-1,-1},
        .path={"/unauthenticated",NULL},.mode=0644};
    struct md_fs_response r;
    CHECK(!md_fs_call(s.endpoint,5000,&q,&r) && r.result.error==-ESRCH && r.result.fd<0);
    call(s.endpoint,MD_FS_STAT,-1,"/unauthenticated",-1,NULL,0,0,-ENOENT);
    stop(&s,0);
    puts("PASS RPC uses captured credentials through task replacement; rejected actors cannot mutate the store");
}
static void submitted_request(void) {
    struct service s; start(&s,SLOW_RESPONSE,NULL,5000);
    authentication_delay=3000;
    struct md_fs_response r=call(s.endpoint,MD_FS_STAT,-1,"/",-1,NULL,0,0,0);
    authentication_delay=0;
    CHECK(S_ISDIR(r.result.info.mode));
    stop(&s,0);
    puts("PASS submitted RPC retains its reply budget after a slow authenticated connection");
}
static void semantics(const char *exe) {
    struct service s; start(&s, NORMAL, NULL, 5000);
    const char *e = s.endpoint;
    call(e, MD_FS_MKDIR, -1, "d", -1, NULL, 0, 0700, 0);
    int dir = call(e, MD_FS_OPEN, -1, "d", -1, NULL, O_RDONLY | O_DIRECTORY, 0, 0).result.fd;
    int a = call(e, MD_FS_CREATE, dir, "a", -1, NULL, 0, 0600, 0).result.fd;
    CHECK(a >= 0 && ftruncate(a, 4096) == 0 && pwrite(a, "shared", 6, 0) == 6);
    call(e, MD_FS_LINK, dir, "a", dir, "b", 0, 0, 0);
    int b = call(e, MD_FS_OPEN, dir, "b", -1, NULL, O_RDWR, 0, 0).result.fd;
    struct stat sa, sb; CHECK(fstat(a, &sa) == 0 && fstat(b, &sb) == 0 && sa.st_ino == sb.st_ino);
    struct md_fs_response result = call(e, MD_FS_FSTAT, a, NULL, -1, NULL, 0, 0, 0);
    CHECK(result.result.info.inode == sa.st_ino && result.result.info.links == 2 && result.result.info.uid == getuid());
    char *ma = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, a, 0);
    char *mb = mmap(NULL, 4096, PROT_READ, MAP_SHARED, b, 0);
    CHECK(ma != MAP_FAILED && mb != MAP_FAILED); memcpy(ma, "mapped", 6); CHECK(!memcmp(mb, "mapped", 6));
    CHECK(flock(a, LOCK_EX | LOCK_NB) == 0 && flock(b, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK);
    CHECK(flock(a, LOCK_UN) == 0);
    call(e, MD_FS_SYMLINK, dir, "sym", -1, "b", 0, 0, 0);
    result = call(e, MD_FS_READLINK, dir, "sym", -1, NULL, 0, 0, 0);
    CHECK(result.result.size == 1 && result.data[0] == 'b');
    result = call(e, MD_FS_STAT, dir, "sym", -1, NULL, 0, 0, 0); CHECK(result.result.info.inode == sa.st_ino);
    call(e, MD_FS_OPEN_IMAGE, dir, "sym", -1, NULL, 0, 0, -EACCES);
    CHECK(!fchmod(b, 0700));
    result = call(e, MD_FS_OPEN_IMAGE, dir, "sym", -1, NULL, 0, 0, 0);
    struct md_image_identity image;
    memcpy(&image, result.data, result.result.size);
    CHECK(!strcmp(image.path, "/d/b") && strlen(image.object) == 32);
    CHECK(!fstat(result.result.fd, &sb) && sb.st_ino == sa.st_ino);
    close(result.result.fd);
    call(e, MD_FS_OPEN_IMAGE, dir, "sym", -1, NULL, O_NOFOLLOW, 0, -ELOOP);
    call(e, MD_FS_OPEN_IMAGE, dir, "b", -1, NULL, O_CREAT, 0, -EINVAL);
    call(e, MD_FS_OPEN_IMAGE, dir, "missing", -1, NULL, 0, 0, -ENOENT);
    call(e, MD_FS_OPEN_IMAGE, -1, "/d", -1, NULL, 0, 0, -EACCES);
    call(e, MD_FS_RENAME, -1, "d", -1, "moved", 0, 0, 0);
    result = call(e, MD_FS_PATH, dir, NULL, -1, NULL, 0, 0, 0); CHECK(!strcmp(result.data, "/moved"));
    call(e, MD_FS_UNLINK, dir, "a", -1, NULL, 0, 0, 0);
    call(e, MD_FS_UNLINK, dir, "b", -1, NULL, 0, 0, 0);
    result = call(e, MD_FS_FSTAT, b, NULL, -1, NULL, 0, 0, 0); CHECK(result.result.info.links == 0);
    result = call(e, MD_FS_OBJECT_ID, b, NULL, -1, NULL, 0, 0, 0);
    CHECK(result.result.size == 33);
    char object[33]; memcpy(object, result.data, sizeof(object));
    CHECK(!strcmp(object, image.object));
    struct md_fs_request operand={.operation=MD_FS_FSTAT,.directory={-1,-1},.object={object,NULL}};
    CHECK(!md_fs_call(e,5000,&operand,&result) && !result.result.error && result.result.fd==-1);
    CHECK(result.result.info.inode==sa.st_ino && !result.result.info.links);
    operand.operation=MD_FS_GETDENTS; operand.capacity=512;
    CHECK(!md_fs_call(e,5000,&operand,&result) && result.result.error==-EINVAL);
    operand.operation=MD_FS_FSTAT; operand.capacity=0; operand.directory[0]=b;
    CHECK(md_fs_call(e,5000,&operand,&result)==-EINVAL);
    operand.directory[0]=-1; operand.object[0]="../namespace.db";
    CHECK(md_fs_call(e,5000,&operand,&result)==-EINVAL);
    int reopened = call(e, MD_FS_OPEN_OBJECT, -1, object, -1, NULL, O_RDONLY, 0, 0).result.fd;
    CHECK(fstat(reopened, &sb) == 0 && sa.st_ino == sb.st_ino);
    close(reopened);
    call(e, MD_FS_OPEN_OBJECT, -1, "../namespace.db", -1, NULL, O_RDONLY, 0, -EINVAL);
    call(e, MD_FS_OPEN_OBJECT, -1, object, -1, NULL, O_WRONLY, 0, -EINVAL);
    call(e, MD_FS_OPEN_OBJECT, -1, object, -1, NULL, O_RDONLY | O_DIRECTORY, 0, -ENOTDIR);
    CHECK(!memcmp(mb, "mapped", 6));
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        CHECK(fcntl(b, F_SETFD, 0) == 0);
        char value[32]; snprintf(value, sizeof(value), "%d", b);
        execl(exe, exe, "child", e, value, NULL); _exit(2);
    }
    joined(child, 0);
    int foreign = open("/dev/null", O_RDONLY); CHECK(foreign >= 0);
    struct stat native;
    CHECK(!fstat(foreign,&native));
    result=call(e,MD_FS_FSTAT,foreign,NULL,-1,NULL,0,0,0);
    CHECK(result.result.info.device==(uint64_t)native.st_dev
        && result.result.info.inode==(uint64_t)native.st_ino
        && result.result.info.mode==(uint32_t)native.st_mode
        && result.result.info.rdev==(uint64_t)native.st_rdev);
    /* Native metadata is valid; it does not invent a logical store identity. */
    result=call(e,MD_FS_OBJECT_ID,foreign,NULL,-1,NULL,0,0,-EXDEV);
    CHECK(!result.result.host_fd);
    result=call(e,MD_FS_IOCTL,foreign,NULL,-1,NULL,0,FS_IOC_GETFLAGS,-EXDEV);
    CHECK(result.result.host_fd);
    close(foreign);
    call(e, MD_FS_UNLINK, dir, "sym", -1, NULL, 0, 0, 0);
    call(e, MD_FS_UNLINK, -1, "moved", -1, NULL, AT_REMOVEDIR, 0, 0);
    result = call(e, MD_FS_FSTAT, dir, NULL, -1, NULL, 0, 0, 0); CHECK(!result.result.info.links);
    call(e, MD_FS_PATH, dir, NULL, -1, NULL, 0, 0, -ENOENT);
    munmap(ma, 4096); munmap(mb, 4096); close(a); close(b); close(dir);
    stop(&s, 0);
    puts("PASS filesystem RPC: native FD/mmap/locks, links, symlinks, moved dirfd and fork/exec");
}
static void *worker(void *context) {
    const char *e = context;
    for (unsigned i = 0; i < 32; ++i) {
        struct md_fs_response r = call(e, MD_FS_STAT, -1, "/", -1, NULL, 0, 0, 0);
        CHECK(S_ISDIR(r.result.info.mode));
    }
    return NULL;
}
static void contention(void) {
    struct service s; start(&s, NORMAL, NULL, 5000);
    int ready[2], release[2]; CHECK(pipe2(ready, O_CLOEXEC) == 0 && pipe2(release, O_CLOEXEC) == 0);
    pid_t locker = fork(); CHECK(locker >= 0);
    if (!locker) {
        close(ready[0]); close(release[1]);
        char path[PATH_MAX]; CHECK(snprintf(path, sizeof(path), "%s/namespace.db", s.directory) < PATH_MAX);
        sqlite3 *db; CHECK(sqlite3_open(path, &db) == SQLITE_OK);
        CHECK(sqlite3_exec(db, "BEGIN EXCLUSIVE", NULL, NULL, NULL) == SQLITE_OK);
        byte(ready[1]); event(release[0]);
        CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK);
        CHECK(sqlite3_close(db) == SQLITE_OK); _exit(0);
    }
    close(ready[1]); close(release[0]); event(ready[0]);
    call(s.endpoint, MD_FS_CREATE, -1, "blocked", -1, NULL, 0, 0600, -EAGAIN);
    byte(release[1]); close(ready[0]); close(release[1]); joined(locker, 0);
    call(s.endpoint, MD_FS_STAT, -1, "blocked", -1, NULL, 0, 0, -ENOENT);
    int fd = call(s.endpoint, MD_FS_CREATE, -1, "blocked", -1, NULL, 0, 0600, 0).result.fd;
    close(fd); stop(&s, 0);
    puts("PASS external SQLite contention bypassing store admission remains explicit, without replay");
}
static void concurrent(void) {
    struct service s; start(&s, NORMAL, NULL, 5000);
    pthread_t threads[8];
    /* A filesystem client must also fit a musl-sized worker stack on hosts
     * whose libc normally grants each thread several MiB. */
    pthread_attr_t attr;
    CHECK(!pthread_attr_init(&attr));
    CHECK(!pthread_attr_setstacksize(&attr,128*1024));
    for (unsigned i = 0; i < 8; ++i) CHECK(pthread_create(&threads[i], &attr, worker, s.endpoint) == 0);
    CHECK(!pthread_attr_destroy(&attr));
    /* EVENT_WAIT: worker completion; outer timeout cancels the fixture on a stuck RPC. */
    for (unsigned i = 0; i < 8; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
    stop(&s, 0);
    puts("PASS 256 concurrent calls without shared client socket or database connection");
}
static const char *signal_endpoint;
static int signal_control;
static volatile sig_atomic_t active, nested, nested_error;
static void signal_call(int signo) {
    (void)signo;
    if (!active || write(signal_control, "x", 1) != 1) { nested_error = 1; return; }
    struct md_fs_request request = {.operation=MD_FS_STAT, .directory={-1,-1}, .path={"/",NULL}};
    struct md_fs_response result;
    int saved = errno;
    if (md_fs_call(signal_endpoint, 5000, &request, &result) || result.result.error
            || result.delivery != MD_FS_REPLIED || errno != saved) nested_error = 1;
    ++nested;
}
static void reentrant(void) {
    struct service s; start(&s, SIGNAL, NULL, 5000);
    signal_endpoint = s.endpoint; signal_control = s.control;
    struct sigaction action = {.sa_handler = signal_call}, old;
    sigemptyset(&action.sa_mask); CHECK(sigaction(SIGUSR1, &action, &old) == 0);
    for (unsigned i = 0; i < 8; ++i) {
        char name[32]; snprintf(name, sizeof(name), "signal-%u", i);
        struct md_fs_request q = {.operation=MD_FS_CREATE, .mode=0600, .directory={-1,-1}, .path={name,NULL}};
        struct md_fs_response out;
        active = 1; errno = EDOM;
        long r = md_fs_call(s.endpoint, 5000, &q, &out);
        CHECK(errno == EDOM); active = 0;
        CHECK(r == 0 && !out.result.error && out.result.fd >= 0); close(out.result.fd);
    }
    CHECK(nested == 8 && !nested_error); CHECK(sigaction(SIGUSR1, &old, NULL) == 0);
    stop(&s, 0);
    puts("PASS nested signal-handler RPC during pending outer call; errno unchanged");
}
static int connect_peer(const char *endpoint) {
    struct sockaddr_un address; long n = md_fs_address(endpoint, &address); CHECK(n > 0);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0); CHECK(fd >= 0);
    CHECK(connect(fd, (struct sockaddr *)&address, (socklen_t)n) == 0); return fd;
}
struct watch_delivery { struct service *service; int fd, kill, wd; };
static void check_watch_state(const char *endpoint,int fd,int bytes,int readable) {
    CHECK(call(endpoint,MD_FS_WATCH_BYTES,fd,NULL,-1,NULL,0,0,0).result.position==bytes);
    CHECK(call(endpoint,MD_FS_WATCH_BYTES,fd,NULL,-1,NULL,MD_FS_WATCH_PROBE,0,0).result.position==readable);
}
static int reject_watch_delivery(void *context, const void *data, size_t size) {
    struct watch_delivery *d = context;
    CHECK(size == 32 && md_test_watch_named(data, 32, d->wd, IN_CREATE, "first"));
    if (d->kill) { CHECK(!kill(d->service->pid, SIGKILL)); return 0; }
    struct md_fs_request q = {.operation = MD_FS_WATCH_READ, .directory = {d->fd, -1}, .capacity = 64};
    struct md_fs_response out;
    CHECK(!md_fs_call(d->service->endpoint, 5000, &q, &out) && out.result.error == -EAGAIN);
    struct pollfd ready = {d->fd, POLLIN, 0};
    CHECK(!poll(&ready, 1, 0));
    close(call(d->service->endpoint, MD_FS_CREATE, -1, "second", -1, NULL, 0, 0600, 0).result.fd);
    /* FIONREAD sees both records. A second reader cannot lease either yet. */
    check_watch_state(d->service->endpoint,d->fd,64,0);
    return -EFAULT;
}
static void watch_delivery(void) {
    for (int killed = 0; killed < 2; ++killed) {
        struct service s; start(&s, NORMAL, NULL, 5000);
        int dir = call(s.endpoint, MD_FS_OPEN, -1, "/", -1, NULL, O_RDONLY | O_DIRECTORY, 0, 0).result.fd;
        int fd = call(s.endpoint, MD_FS_WATCH_CREATE, -1, NULL, -1, NULL, IN_NONBLOCK, 0, 0).result.fd;
        int wd = call(s.endpoint, MD_FS_WATCH_ADD, fd, NULL, dir, NULL, IN_CREATE, 0, 0).result.position;
        CHECK(wd > 0);
        check_watch_state(s.endpoint,fd,0,0);
        close(call(s.endpoint, MD_FS_CREATE, -1, "first", -1, NULL, 0, 0600, 0).result.fd);
        check_watch_state(s.endpoint,fd,32,1);
        struct md_fs_request q = {.operation = MD_FS_WATCH_READ, .directory = {fd, -1}, .capacity = 64};
        struct md_fs_response out;
        struct watch_delivery d = {&s, fd, killed, wd};
        long r = md_fs_call_deliver(s.endpoint, 5000, &q, &out, reject_watch_delivery, &d);
        CHECK(killed ? r < 0 && out.delivery == MD_FS_UNCONFIRMED : r == -EFAULT && out.delivery == MD_FS_REPLIED);
        if (!killed) {
            check_watch_state(s.endpoint,fd,64,1);
            CHECK(!md_fs_call(s.endpoint, 5000, &q, &out) && !out.result.error && out.result.size == 64);
            CHECK(md_test_watch_named(out.data, 32, wd, IN_CREATE, "first"));
            CHECK(md_test_watch_named(out.data + 32, 32, wd, IN_CREATE, "second"));
            check_watch_state(s.endpoint,fd,0,0);
            CHECK(!md_fs_call(s.endpoint, 5000, &q, &out) && out.result.error == -EAGAIN);
            close(call(s.endpoint, MD_FS_CREATE, -1, "third", -1, NULL, 0, 0600, 0).result.fd);
            int peer = connect_peer(s.endpoint);
            struct md_fs_packet packet = {.magic = MD_FS_MAGIC, .version = MD_FS_VERSION, .actor = getpid(),
                .operation = MD_FS_WATCH_READ, .descriptors = 1, .length = {1, 1}, .capacity = 64};
            struct md_fs_rights rights = {.count = 1, .fd = {fd}};
            CHECK(md_fs_send(peer, &packet, offsetof(struct md_fs_packet, data) + 2, &rights) > 0);
            struct md_fs_reply reply;
            CHECK(!md_event_wait_fd(peer, POLLIN, INT64_MAX));
            CHECK(md_fs_receive(peer, &reply, sizeof(reply), &rights) > 0 && !rights.count && reply.size == 32);
            /* EVENT_WAIT: withheld acknowledgement expires this peer. Timeout
             * must retire its lease, never replay possibly delivered records. */
            CHECK(!md_event_wait_fd(peer, POLLIN, md_event_now() + 7000000000LL));
            CHECK(!md_fs_receive(peer, &reply, sizeof(reply), &rights)); close(peer);
            CHECK(!md_fs_call(s.endpoint, 5000, &q, &out) && out.result.error == -EAGAIN);
        }
        close(fd); close(dir); stop(&s, killed);
    }
    puts("PASS watch RPC: reserved readiness, concurrent requests, rejected copy, missing ACK and service death");
}
static void task_paths(void) {
    struct service s; start(&s,NORMAL,NULL,5000);
    int saved=open(".",O_PATH|O_CLOEXEC|O_DIRECTORY); CHECK(saved>=0);
    call(s.endpoint,MD_FS_MKDIR,-1,"work",-1,NULL,0,0700,0);
    int dir=call(s.endpoint,MD_FS_OPEN,-1,"work",-1,NULL,O_PATH|O_DIRECTORY,0,0).result.fd;
    int file=call(s.endpoint,MD_FS_CREATE,dir,"data",-1,NULL,0,0600,0).result.fd;
    unsigned before=md_test_open_fds();
    struct stat expected,actual;
    CHECK(!fstat(dir,&expected));
    for (int direct=0;direct<=1;++direct) for (int by_fd=0;by_fd<=1;++by_fd) {
        struct md_fs_request q={.operation=MD_FS_TASK_PATH,.directory={by_fd ? dir : -1,-1},
            .mode=by_fd ? MD_FS_TASK_FCHDIR : MD_FS_TASK_CHDIR,.path={by_fd ? NULL : "work",NULL}};
        struct md_fs_response out;
        if (direct) CHECK(!md_fs_call_deliver(s.endpoint,5000,&q,&out,NULL,NULL));
        else out=checked_call(s.endpoint,&q,0);
        CHECK(out.delivery==MD_FS_REPLIED && !out.result.error && out.result.fd==-1 && !stat(".",&actual));
        CHECK(actual.st_dev==expected.st_dev && actual.st_ino==expected.st_ino && !fchdir(saved));
    }
    struct md_fs_request resize={.operation=MD_FS_TASK_PATH,.directory={dir,-1},
        .mode=MD_FS_TASK_TRUNCATE,.path={"data",NULL},.offset=17};
    CHECK(checked_call(s.endpoint,&resize,0).result.fd==-1);
    CHECK(!fstat(file,&actual) && actual.st_size==17);
    CHECK(md_test_open_fds()==before && !close(file) && !close(dir) && !close(saved));
    stop(&s,0);
    puts("PASS filesystem task paths: chdir and fchdir share directory completion, truncate and exact FD balance");
}
struct exchange_service {
    struct md_filesystem fs;
    struct md_fs_service *service;
    int listener, stop, notice[2], release[2], after_reply;
};
static void exchange_checkpoint(enum md_fs_checkpoint point,
        const struct md_fs_packet *packet, void *context) {
    (void)packet;
    struct exchange_service *s=context;
    if (point==MD_FS_CONNECTION_CLOSED) byte(s->notice[1]);
    else if (point==(s->after_reply ? MD_FS_REPLY_SENT : MD_FS_AFTER_DISPATCH)) {
        byte(s->notice[1]); event(s->release[0]);
    }
}
static void *exchange_serve(void *context) {
    struct exchange_service *s=context;
    CHECK(!md_fs_service_run(s->service));
    return NULL;
}
struct typed_input { struct md_fd_object object; struct md_fs_anchor *origin; };
static struct md_fs_anchor *typed_input_origin(struct md_fd_object *object) {
    return ((struct typed_input *)object)->origin;
}
static void typed_input_destroy(struct md_fd_object *object) { (void)object; }
static void exchange_retirement(void) {
    md_test_prepare_libc_descriptors();
    for (unsigned result=0;result<4;++result) for (unsigned after=0;after<2;++after) {
        unsigned baseline=md_test_open_fds();
        struct exchange_service s={.after_reply=after};
        char directory[PATH_MAX], endpoint[96];
        CHECK(snprintf(directory,sizeof(directory),"%s/exchange-%u",root,serial++)<PATH_MAX);
        snprintf(endpoint,sizeof(endpoint),"md-fs-exchange-%ld-%u",(long)getpid(),serial);
        CHECK(!md_inode_store_open(directory,1,&s.fs.store));
        CHECK(!md_fs_mounts_open(&s.fs,NULL,0));
        struct typed_input typed={0};
        static const struct md_fd_object_type type={.destroy=typed_input_destroy,.origin=typed_input_origin};
        md_fd_object_init(&typed.object,&type);
        if (result==3) {
            struct md_fs_request open={.operation=MD_FS_OPEN,.directory={-1,-1},
                .path={"/",NULL},.flags=O_PATH|O_DIRECTORY|O_CLOEXEC};
            struct md_fs_result opened;
            struct md_fs_output output={.origin=&typed.origin};
            md_fs_execute(&s.fs,&open,&opened,&output);
            CHECK(!opened.error && typed.origin && !close(opened.fd));
        }
        s.fs.tasks=md_task_registry_create(); CHECK(s.fs.tasks);
        s.fs.exchanges=md_fd_exchanges_create(); CHECK(s.fs.exchanges);
        struct md_task_resources resources={.fs=md_domain_new(),.mounts=s.fs.mounts,
            .files=md_fd_origins_new()};
        CHECK(resources.fs && resources.files);
        struct md_identity identity=md_identity_new(getuid(),getgid());
        CHECK(!md_task_registry_publish(s.fs.tasks,getpid(),getpid(),&identity,&resources));
        int watch=-1;
        if (result==2) {
            watch=md_inode_watch_create(s.fs.store,IN_NONBLOCK); CHECK(watch>=0);
            struct md_fs_result captured={.fd=watch};
            struct md_fs_output output={.origin=&typed.origin};
            md_view_capture(&s.fs,s.fs.mounts,NULL,&captured,&output);
            CHECK(!captured.error && typed.origin);
            int dir=md_inode_open(s.fs.store,-1,"/",O_PATH|O_DIRECTORY,0); CHECK(dir>=0);
            CHECK(md_inode_watch_add(s.fs.store,watch,dir,IN_CREATE)>0);
            CHECK(!close(dir));
            int file=md_inode_open(s.fs.store,-1,"event",O_CREAT|O_RDWR,0600); CHECK(file>=0);
            CHECK(!close(file) && md_inode_watch_bytes(s.fs.store,watch)==32);
        }
        if (result==3) { watch=eventfd(0,EFD_CLOEXEC); CHECK(watch>=0); }
        if (result>=2) {
            struct md_fd_origin_update update;
            CHECK(!md_fd_origins_prepare_object(resources.files,&typed.object,FD_CLOEXEC,&update));
            md_fd_origins_finish(&update,watch);
        }
        s.listener=md_fs_listener_bind(endpoint); CHECK(s.listener>=0);
        s.stop=eventfd(0,EFD_CLOEXEC); CHECK(s.stop>=0);
        CHECK(!pipe2(s.notice,O_CLOEXEC) && !pipe2(s.release,O_CLOEXEC));
        md_fs_observe(exchange_checkpoint,&s);
        CHECK(!md_fs_service_open(&s.fs,s.listener,s.stop,60000,NULL,NULL,&s.service));
        pthread_t thread; CHECK(!pthread_create(&thread,NULL,exchange_serve,&s));
        struct md_fd_exchange *exchange=NULL;
        int bases[2]={watch,-1};
        CHECK(!md_fd_exchange_begin(s.fs.exchanges,getpid(),resources.files,bases,NULL,&exchange));
        uint64_t id=md_fd_exchange_id(exchange);
        int client=connect_peer(endpoint);
        struct md_fs_packet q={.magic=MD_FS_MAGIC,.version=MD_FS_VERSION,.actor=getpid(),
            .operation=result==3 ? MD_FS_PATH : result==2 ? MD_FS_WATCH_READ : result ? MD_FS_CREATE : MD_FS_STAT,
            .mode=result==1 ? 0600 : 0,.capacity=result==2 ? 64 : 0,
            .length={result>=2 ? 1 : result ? 5 : 2,1},.exchange=id};
        strcpy(q.data,result>=2 ? "" : result ? "held" : "/");
        struct md_fs_rights rights={0};
        if (watch>=0) { q.descriptors=1; rights.count=1; rights.fd[0]=watch; }
        CHECK(md_fs_send(client,&q,offsetof(struct md_fs_packet,data)+q.length[0]+1,&rights)>0);
        event(s.notice[0]);
        /* Keep the client socket open, as a surviving CLONE_FILES peer does.
         * Receipt/result ownership must end on the exchange event, not EOF. */
        md_fd_exchange_close(s.fs.exchanges,exchange); exchange=NULL;
        CHECK(!md_fd_exchange_acquire(s.fs.exchanges,id,getpid(),resources.files));
        byte(s.release[1]);
        /* EVENT_WAIT: exact server release, with a deadline shorter than its
         * 60-second peer expiry. Expiry is not accepted as cancellation. */
        CHECK(!md_event_wait_fd(s.notice[0],POLLIN,md_event_now()+5000000000LL));
        event(s.notice[0]);
        struct md_fs_reply reply;
        unsigned messages=0, descriptors=0;
        for (;;) {
            long n=md_fs_receive(client,&reply,sizeof(reply),&rights);
            CHECK(n>=0);
            if (n && !messages) CHECK(!reply.error);
            if (n && after && result==1 && messages==1) {
                CHECK(rights.count==1 && fcntl(rights.fd[0],F_GETFD)==FD_CLOEXEC);
                CHECK(pwrite(rights.fd[0],"kept",4,0)==4);
            }
            if (n && after && result==3)
                CHECK(!reply.error && reply.size==2 && !strcmp(reply.data,"/"));
            descriptors+=rights.count; md_fs_close_rights(&rights);
            if (!n) break;
            ++messages;
        }
        CHECK(messages==(after ? result==1 ? 2 : 1 : 0));
        CHECK(descriptors==(after && result==1 ? 2 : 0));
        CHECK(!close(client));
        uint64_t value=1; CHECK(write(s.stop,&value,sizeof(value))==sizeof(value));
        /* EVENT_WAIT: worker exit; the test runner bounds failed shutdown. */
        CHECK(!pthread_join(thread,NULL));
        md_fs_service_close(s.service);
        md_fs_observe(NULL,NULL);
        if (watch>=0) {
            if (result==2) CHECK(md_inode_watch_bytes(s.fs.store,watch)==(after ? 0 : 32));
            CHECK(!close(watch));
        }
        CHECK(!close(s.listener) && !close(s.stop));
        CHECK(!close(s.notice[0]) && !close(s.notice[1])
            && !close(s.release[0]) && !close(s.release[1]));
        md_task_registry_destroy(s.fs.tasks);
        md_fd_exchanges_destroy(s.fs.exchanges);
        md_domain_release(resources.fs); md_fd_origins_release(resources.files);
        md_fd_object_release(&typed.object); md_fs_anchor_release(typed.origin);
        md_identity_release(&identity); md_fs_mounts_close(&s.fs);
        md_inode_store_close(s.fs.store);
        unsigned remaining=md_test_open_fds();
        if (remaining!=baseline) {
            fprintf(stderr,"exchange result=%u after=%u baseline=%u remaining=%u\n",result,after,baseline,remaining);
            md_test_dump_fds();
        }
        CHECK(remaining==baseline);
    }
    puts("PASS exchange retirement before/after reply: service releases without client close or peer timeout; watch ACK ownership and no host FD leaks");
}
static void malformed(void) {
    struct service s; start(&s, COUNT_CLOSE, NULL, 5000);
    call(s.endpoint, MD_FS_STAT, -1, "/", -1, NULL, 0, 0, 0); event(s.events);
    int before = md_test_task_fds(s.pid);
    int source = open("/dev/null", O_RDONLY); CHECK(source >= 0);
    for (unsigned i = 0; i < 144; ++i) {
        struct md_fs_packet q = {.magic = MD_FS_MAGIC, .version = MD_FS_VERSION, .actor = getpid(),
            .operation = MD_FS_MKDIR, .mode = 0700, .length = {5,1}, .data = "oops"};
        size_t n = offsetof(struct md_fs_packet, data) + 6;
        struct md_fs_rights rights = {0};
        switch (i % 9) {
        case 0: q.version = 99; break;
        case 1: q.length[0] = UINT32_MAX; break;
        case 2: q.data[4] = 'z'; break;
        case 3: rights.count = 1; rights.fd[0] = source; break;
        case 4: n = 1; break;
        case 5: n = sizeof(q); q.length[0] = PATH_MAX; q.length[1] = PATH_MAX; break;
        case 6: q.cwd=1; break;
        case 7: q.descriptors=q.cwd=1; break;
        case 8: q.descriptors=q.cwd=1; q.exchange=1; rights.count=1; rights.fd[0]=source; break;
        }
        int socket = connect_peer(s.endpoint);
        CHECK(md_fs_send(socket, &q, n, &rights) == (long)n);
        struct md_fs_reply reply; struct md_fs_rights output;
        CHECK(md_event_wait_fd(socket, POLLIN, INT64_MAX) == 0);
        CHECK(md_fs_receive(socket, &reply, sizeof(reply), &output) >= (long)offsetof(struct md_fs_reply, data));
        CHECK(reply.error == -EPROTO && !output.count); close(socket); event(s.events);
    }
    for (unsigned i = 0; i < 2; ++i) {
        struct { struct md_fs_packet q; char extra[8]; } packet = {
            .q = {.magic = MD_FS_MAGIC, .version = MD_FS_VERSION, .operation = MD_FS_MKDIR,
                .mode = 0700, .length = {5,1}, .data = "oops"}};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(3 * sizeof(int))]; } control = {0};
        struct iovec io = {&packet, i ? offsetof(struct md_fs_packet, data) + 6 : sizeof(packet)};
        struct msghdr message = {.msg_iov = &io, .msg_iovlen = 1,
            .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
        struct cmsghdr *c = (struct cmsghdr *)control.bytes;
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(3 * sizeof(int));
        int sources[3] = {source, source, source}; memcpy(CMSG_DATA(c), sources, sizeof(sources));
        int socket = connect_peer(s.endpoint);
        CHECK(sendmsg(socket, &message, MSG_NOSIGNAL) == (ssize_t)io.iov_len);
        struct md_fs_reply reply; struct md_fs_rights output;
        CHECK(md_event_wait_fd(socket, POLLIN, INT64_MAX) == 0);
        CHECK(md_fs_receive(socket, &reply, sizeof(reply), &output) >= (long)offsetof(struct md_fs_reply, data));
        CHECK(reply.error == -EPROTO && !output.count); close(socket); event(s.events);
    }
    CHECK(md_test_task_fds(s.pid) == before); close(source);
    call(s.endpoint, MD_FS_STAT, -1, "oops", -1, NULL, 0, 0, -ENOENT); event(s.events);
    call(s.endpoint, 999, -1, NULL, -1, NULL, 0, 0, -ENOTSUP); event(s.events);
    stop(&s, 0);
    puts("PASS malformed requests rejected before mutation; transferred FDs do not leak");
}
static void idle(void) {
    struct service s; start(&s, NORMAL, NULL, 200);
    int socket = connect_peer(s.endpoint);
    call(s.endpoint, MD_FS_STAT, -1, "/", -1, NULL, 0, 0, 0);
    CHECK(md_event_wait_fd(socket, POLLIN, md_event_now() + 5000000000LL) == 0);
    char byte; CHECK(read(socket, &byte, 1) == 0); close(socket);
    stop(&s, 0);
    puts("PASS idle peer does not block other requests and is closed at its failure deadline");
}
static void pending_connection(void) {
    struct service s; start(&s,ACCEPT_BACKLOG,NULL,5000);
    int first=connect_peer(s.endpoint),second=connect_peer(s.endpoint);
    struct md_fs_packet p={.magic=MD_FS_MAGIC,.version=MD_FS_VERSION,.actor=getpid(),
        .operation=MD_FS_STAT,.length={2,1},.data="/"};
    const struct md_fs_rights none={0};
    CHECK(md_fs_send(first,&p,offsetof(struct md_fs_packet,data)+3,&none)>0);
    byte(s.control); event(s.events);
    /* The next peer's admission is held until the first client can collect
     * its reply. A listener that drains its backlog first creates a cycle. */
    struct md_fs_request q={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/",NULL}};
    struct md_fs_response out={.delivery=MD_FS_UNCONFIRMED,.result.fd=-1};
    union { struct md_fs_reply_view view; char bytes[sizeof(struct md_fs_reply)]; } reply;
    long result=md_fs_receive_reply(first,5000,&q,&out,&reply.view,0,NULL,NULL);
    byte(s.control); close(second); close(first); stop(&s,0);
    if (result) fprintf(stderr,"queued request waited for unrelated connection admission: %ld\n",result);
    CHECK(!result && out.delivery==MD_FS_REPLIED && !out.result.error && S_ISDIR(out.result.info.mode));
    puts("PASS ready RPC completes before the next pending connection can hold the listener");
}
static void reply_lifetime(void) {
    struct service s; start(&s, COUNT_REPLY, NULL, 5000);
    int socket = connect_peer(s.endpoint);
    struct md_fs_packet q = {.magic = MD_FS_MAGIC, .version = MD_FS_VERSION, .actor = getpid(),
        .operation = MD_FS_CREATE, .mode = 0600, .length = {5,1}, .data = "held"};
    struct md_fs_rights rights = {0};
    CHECK(md_fs_send(socket, &q, offsetof(struct md_fs_packet, data) + 6, &rights) > 0);
    event(s.events);
    /* Another completed request makes the service advance beyond the first send. */
    call(s.endpoint, MD_FS_STAT, -1, "held", -1, NULL, 0, 0, 0); event(s.events);
    struct md_fs_reply reply;
    CHECK(md_fs_receive(socket, &reply, sizeof(reply), &rights) == (long)offsetof(struct md_fs_reply, data));
    CHECK(!reply.error && rights.count == 1);
    CHECK(write(rights.fd[0], "once", 4) == 4);
    md_fs_close_rights(&rights);
    CHECK(md_fs_receive(socket, &reply, sizeof(reply), &rights) == -EAGAIN);
    close(socket);
    struct md_fs_response out = call(s.endpoint, MD_FS_STAT, -1, "held", -1, NULL, 0, 0, 0); event(s.events);
    CHECK(out.result.info.size == 4 && out.result.info.links == 1);
    stop(&s, 0);
    puts("PASS reply survives until client close; another request progresses without replay");
}
static void lost_reply(void) {
    struct service s; start(&s, HOLD_AFTER, NULL, 5000);
    pid_t killer = fork(); CHECK(killer >= 0);
    if (!killer) { event(s.events); CHECK(kill(s.pid, SIGKILL) == 0); _exit(0); }
    struct md_fs_request q = {.operation=MD_FS_CREATE, .mode=0600, .directory={-1,-1}, .path={"committed",NULL}};
    struct md_fs_response out;
    CHECK(md_fs_call(s.endpoint, 5000, &q, &out) < 0 && out.delivery == MD_FS_UNCONFIRMED && out.result.fd == -1);
    joined(killer, 0); stop(&s, 1);
    char saved[PATH_MAX]; strcpy(saved, s.directory);
    start(&s, NORMAL, saved, 5000);
    out = call(s.endpoint, MD_FS_STAT, -1, "committed", -1, NULL, 0, 0, 0);
    CHECK(out.result.info.links == 1 && out.result.info.size == 0);
    stop(&s, 0);
    puts("PASS server death after commit is UNCONFIRMED, no replay; namespace recovered");
}
enum reply_fault { UNEXPECTED_FD, REPLY_TIMEOUT, IMAGE_SHORT, IMAGE_ID, IMAGE_ID_END,
    IMAGE_RELATIVE, IMAGE_END, IMAGE_NUL, IMAGE_NO_FD,
    CHUNK_EOF, CHUNK_SHORT, CHUNK_FD, REPLY_FAULT_COUNT };
static size_t first_peer_chunk(struct md_fs_reply *reply) {
    reply->size=MD_FS_REPLY_CHUNK+32; reply->descriptors=0;
    struct md_ipc_identity id={.pid=getpid(),.group_count=(reply->size-sizeof(id))/sizeof(uint32_t)};
    memcpy(reply->data,&id,sizeof(id));
    return offsetof(struct md_fs_reply,data)+MD_FS_REPLY_CHUNK;
}
static void faulty_reply(enum reply_fault fault) {
    int timeout = fault == REPLY_TIMEOUT;
    char endpoint[96]; snprintf(endpoint, sizeof(endpoint), "md-fs-bad-%ld-%u", (long)getpid(), serial++);
    int listener = md_fs_listen(endpoint); CHECK(listener >= 0);
    int stop[2], received[2]; CHECK(pipe2(stop, O_CLOEXEC) == 0 && pipe2(received, O_CLOEXEC) == 0);
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) {
        close(stop[1]); close(received[0]);
        byte(received[1]);
        CHECK(md_event_wait_fd(listener, POLLIN, INT64_MAX) == 0);
        int socket = accept4(listener, NULL, NULL, SOCK_CLOEXEC); CHECK(socket >= 0);
        CHECK(md_event_wait_fd(socket, POLLIN, INT64_MAX) == 0);
        struct md_fs_packet q; struct md_fs_rights input;
        CHECK(md_fs_receive(socket, &q, sizeof(q), &input) > 0); md_fs_close_rights(&input); byte(received[1]);
        if (fault==REPLY_TIMEOUT) event(stop[0]);
        else {
            int fd = -1;
            if (fault < CHUNK_EOF || fault == CHUNK_FD) {
                fd = open("/dev/null", O_RDONLY); CHECK(fd >= 0);
            }
            struct md_fs_reply r = {.magic = MD_FS_MAGIC, .version = MD_FS_VERSION, .descriptors = 1};
            struct md_fs_rights output = {.count = 1, .fd = {fd}};
            if (fault >= CHUNK_EOF) {
                output.count=0;
                size_t first=first_peer_chunk(&r);
                long sent=md_fs_send(socket,&r,first,&output);
                if (sent!=(long)first) fprintf(stderr,"chunk fault=%u first=%zu sent=%ld\n",fault,first,sent);
                CHECK(sent==(long)first);
                if (fault!=CHUNK_EOF) {
                    size_t bytes=fault==CHUNK_SHORT ? 31 : 32;
                    if (fault==CHUNK_FD) output.count=1;
                    CHECK(md_fs_send(socket,r.data+MD_FS_REPLY_CHUNK,bytes,&output)==(long)bytes);
                }
                if (fd>=0) close(fd);
                close(socket); close(listener); _exit(0);
            }
            if (fault >= IMAGE_SHORT) {
                struct md_image_identity *image = (void *)r.data;
                memset(image->object, 'a', 32);
                strcpy(image->path, "/program");
                r.size = offsetof(struct md_image_identity, path) + strlen(image->path) + 1;
                switch (fault) {
                case IMAGE_SHORT: r.size = 32; break;
                case IMAGE_ID: image->object[0] = 'g'; break;
                case IMAGE_ID_END: image->object[32] = 'a'; break;
                case IMAGE_RELATIVE: image->path[0] = 'a'; break;
                case IMAGE_END: r.data[r.size - 1] = 'a'; break;
                case IMAGE_NUL: image->path[2] = 0; break;
                case IMAGE_NO_FD: output.count = r.descriptors = 0; break;
                default: CHECK(0);
                }
            }
            CHECK(md_fs_send(socket, &r, offsetof(struct md_fs_reply, data) + r.size, &output) > 0); close(fd);
        }
        close(socket); close(listener); _exit(0);
    }
    close(listener); close(stop[0]); close(received[1]);
    struct md_fs_request q = {.operation=MD_FS_STAT, .directory={-1,-1}, .path={"/",NULL}};
    if (fault >= CHUNK_EOF) q=(struct md_fs_request){.operation=MD_FS_IPC_PEER,.mode=1,.directory={stop[1],-1}};
    else if (fault >= IMAGE_SHORT) q.operation = MD_FS_OPEN_IMAGE;
    struct md_fs_response out; unsigned before = md_test_open_fds();
    event(received[0]); /* The timeout measures the transport, not fork startup. */
    CHECK(md_fs_call(endpoint, timeout ? 100 : 5000, &q, &out) == (timeout ? -ETIMEDOUT : -EPROTO));
    CHECK(out.delivery == MD_FS_UNCONFIRMED && out.result.fd == -1 && md_test_open_fds() == before);
    event(received[0]); if (timeout) byte(stop[1]); close(stop[1]); close(received[0]); joined(child, 0);
}
static void reply_framing(void) {
    int pair[2]; unsigned before=md_test_open_fds();
    CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    struct md_fs_reply reply={.magic=MD_FS_MAGIC,.version=MD_FS_VERSION};
    struct md_fs_rights none={0};
    size_t first=first_peer_chunk(&reply);
    CHECK(md_fs_send(pair[1],&reply,first,&none)==(long)first);
    struct md_fs_request q={.operation=MD_FS_IPC_PEER,.mode=1};
    struct md_fs_response out={.delivery=MD_FS_UNCONFIRMED,.result.fd=-1};
    /* Only the continuation is missing: no fork, connect or descriptor
     * admission can spend this 100 ms before the first packet is readable. */
    union { struct md_fs_reply_view view; char bytes[sizeof(struct md_fs_reply)]; } received;
    CHECK(md_fs_receive_reply(pair[0],100,&q,&out,&received.view,0,NULL,NULL)==-ETIMEDOUT);
    CHECK(out.delivery==MD_FS_UNCONFIRMED && out.result.fd==-1);
    CHECK(md_fs_receive(pair[0],&reply,sizeof(reply),&none)==-EAGAIN);
    q.operation=MD_FS_STAT;
    CHECK(md_fs_send(pair[1],&reply,first,&none)==(long)first);
    CHECK(md_fs_receive_reply(pair[0],100,&q,&out,&received.view,0,NULL,NULL)==-EPROTO);
    CHECK(out.delivery==MD_FS_UNCONFIRMED && out.result.fd==-1);
    CHECK(!close(pair[0]) && !close(pair[1]) && md_test_open_fds()==before);
    puts("PASS RPC framing: a missing continuation times out; an oversized metadata frame is rejected immediately");
}
static void directory_cookie_reply(void) {
    int pair[2];
    CHECK(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
    struct md_fs_request q={.operation=MD_FS_GETDENTS,.directory={3,-1},.capacity=PATH_MAX};
    struct md_fs_reply reply={.magic=MD_FS_MAGIC,.version=MD_FS_VERSION};
    /* A new native cookie can precede a previously mapped one after insertion.
     * Fix the wire input so this does not depend on host directory ordering. */
    size_t first=md_directory_record_write(reply.data,q.capacity,"a",1,11,0x60000002,DT_REG);
    CHECK(first);
    size_t second=md_directory_record_write(reply.data+first,q.capacity-first,"b",1,12,0x60000001,DT_REG);
    CHECK(second);
    reply.size=first+second;
    struct md_fs_rights none={0};
    union { struct md_fs_reply_view view; char bytes[offsetof(struct md_fs_reply,data)+PATH_MAX]; } received;
    struct md_fs_response out={.delivery=MD_FS_UNCONFIRMED,.result.fd=-1};
    size_t bytes=offsetof(struct md_fs_reply,data)+reply.size;
    CHECK(md_fs_send(pair[1],&reply,bytes,&none)==(long)bytes);
    CHECK(!md_fs_receive_reply(pair[0],5000,&q,&out,&received.view,0,NULL,NULL));
    CHECK(out.delivery==MD_FS_REPLIED && !out.result.error && out.result.fd==-1);
    CHECK(out.result.size==reply.size && !memcmp(out.data,reply.data,reply.size));

    /* Reject invalid or stalled cursors, and a short dirent in a complete frame. */
    const struct { int64_t next; size_t trim; } faults[]={{0,0},{-1,0},{0x60000002,0},{0x60000001,1}};
    for (size_t i=0;i<sizeof(faults)/sizeof(*faults);i++) {
        CHECK(md_directory_record_write(reply.data+first,q.capacity-first,"b",1,12,faults[i].next,DT_REG)==second);
        reply.size=first+second-faults[i].trim;
        bytes=offsetof(struct md_fs_reply,data)+reply.size;
        out.delivery=MD_FS_UNCONFIRMED;
        CHECK(md_fs_send(pair[1],&reply,bytes,&none)==(long)bytes);
        CHECK(md_fs_receive_reply(pair[0],5000,&q,&out,&received.view,0,NULL,NULL)==-EPROTO);
        CHECK(out.delivery==MD_FS_UNCONFIRMED);
    }
    close(pair[0]); close(pair[1]);
    puts("PASS RPC getdents: descending cookies preserved, truncated record rejected");
}
static void deferred_reply(void) {
    for (unsigned fault=0;fault<4;++fault) {
        char endpoint[96]; snprintf(endpoint,sizeof(endpoint),"md-fs-deferred-rpc-%d-%u",getpid(),fault);
        int listener=md_fs_listen(endpoint); CHECK(listener>=0);
        int ready[2]; CHECK(!pipe2(ready,O_CLOEXEC));
        pid_t child=fork(); CHECK(child>=0);
        if (!child) {
            close(ready[0]);
            int fd=fault==2 ? open("/dev/null",O_RDONLY|O_CLOEXEC) : -1;
            CHECK(fault!=2 || fd>=0);
            byte(ready[1]); close(ready[1]);
            CHECK(!md_event_wait_fd(listener,POLLIN,INT64_MAX));
            int socket=accept4(listener,NULL,NULL,SOCK_CLOEXEC); CHECK(socket>=0);
            struct md_fs_packet q; struct md_fs_rights rights={0};
            /* EVENT_WAIT: connection acceptance does not imply request data;
             * the transport deliberately uses nonblocking receives. */
            CHECK(!md_event_wait_fd(socket,POLLIN,INT64_MAX));
            CHECK(md_fs_receive(socket,&q,sizeof(q),&rights)>0); md_fs_close_rights(&rights);
            struct md_fs_deferred admission={MD_FS_MAGIC,MD_FS_VERSION,MD_OPERATION_PENDING};
            if (fault==2) rights=(struct md_fs_rights){.count=1,.fd={fd}};
            if (fault==3) admission.error=0;
            CHECK(md_fs_send(socket,&admission,sizeof(admission),&rights)==sizeof(admission));
            if (fault==1) CHECK(md_fs_send(socket,&admission,sizeof(admission),&rights)==sizeof(admission));
            if (!fault) {
                int timer=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC); CHECK(timer>=0);
                struct itimerspec at={.it_value={1,500000000}};
                CHECK(!timerfd_settime(timer,0,&at,NULL));
                /* EVENT_WAIT: intentionally delayed provider completion past
                 * the 500 ms transport budget; timer expiration releases it. */
                uint64_t expirations; CHECK(read(timer,&expirations,sizeof(expirations))==sizeof(expirations));
                close(timer);
                struct md_fs_reply reply={.magic=MD_FS_MAGIC,.version=MD_FS_VERSION,.error=-ENOENT};
                CHECK(md_fs_send(socket,&reply,offsetof(struct md_fs_reply,data),&rights)>0);
            }
            if (fd>=0) close(fd);
            close(socket); close(listener); _exit(0);
        }
        close(listener);
        close(ready[1]); event(ready[0]); close(ready[0]);
        struct md_fs_request q={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/",NULL}};
        struct md_fs_response out; unsigned before=md_test_open_fds();
        CHECK(md_fs_call(endpoint,fault ? 5000 : 500,&q,&out)==(fault ? -EPROTO : 0));
        CHECK(out.result.fd<0 && md_test_open_fds()==before);
        CHECK(fault ? out.delivery==MD_FS_UNCONFIRMED : out.delivery==MD_FS_REPLIED && out.result.error==-ENOENT);
        joined(child,0);
    }
    puts("PASS deferred RPC admission: provider wait, duplicate/malformed admission and FD cleanup");
}
static struct md_fs_response directory_call(const char *endpoint, int fd, uint32_t op,
        unsigned capacity, int64_t offset, int whence, int error) {
    struct md_fs_request q = {.operation=op, .directory={fd,-1}, .capacity=capacity,
        .offset=offset, .flags=(uint32_t)whence};
    return checked_call(endpoint,&q,error);
}
static struct md_directory_entry entry(const struct md_fs_response *r, const char *name, int type) {
    struct md_directory_entry d;
    CHECK(r->result.size<=sizeof(r->data));
    const char *actual=md_test_directory_record(r->data,r->result.size,&d);
    CHECK(actual && d.size==r->result.size && d.type==type && !strcmp(actual,name));
    return d;
}
struct reader { const char *endpoint; int fd; uint64_t mask; };
static void *directory_reader(void *context) {
    struct reader *reader = context;
    for (;;) {
        struct md_fs_response r = directory_call(reader->endpoint, reader->fd, MD_FS_GETDENTS, 24, 0, 0, 0);
        if (!r.result.size) break;
        CHECK(r.result.size==24);
        struct md_directory_entry d;
        const char *name=md_test_directory_record(r.data,r.result.size,&d);
        CHECK(name && d.size==r.result.size);
        unsigned index;
        if (!strcmp(name,".")) index=48;
        else if (!strcmp(name,"..")) index=49;
        else { index=md_test_directory_index(name,"n",2); CHECK(index<48); }
        CHECK(!(reader->mask & (1ULL << index))); reader->mask |= 1ULL << index;
    }
    return NULL;
}
static void directories(const char *exe) {
    struct service s; start(&s, NORMAL, NULL, 5000);
    call(s.endpoint, MD_FS_MKDIR, -1, "d", -1, NULL, 0, 0700, 0);
    int fd = call(s.endpoint, MD_FS_OPEN, -1, "d", -1, NULL, O_RDONLY|O_DIRECTORY, 0, 0).result.fd;
    int f = call(s.endpoint, MD_FS_CREATE, fd, "f", -1, NULL, 0, 0600, 0).result.fd;
    struct stat st; CHECK(fstat(f,&st)==0); close(f);
    call(s.endpoint, MD_FS_SYMLINK, fd, "sym", -1, "f", 0, 0, 0);
    call(s.endpoint, MD_FS_MKDIR, fd, "sub", -1, NULL, 0, 0700, 0);
    call(s.endpoint, MD_FS_LINK, fd, "f", fd, "alias", 0, 0, 0);
    directory_call(s.endpoint, fd, MD_FS_GETDENTS, 1, 0, 0, -EINVAL);
    CHECK(directory_call(s.endpoint, fd, MD_FS_SEEKDIR, 0, 0, SEEK_CUR, 0).result.position==0);
    struct md_fs_response r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0);
    CHECK(entry(&r,".",DT_DIR).next==1);
    int duplicate=dup(fd); CHECK(duplicate>=0);
    r=directory_call(s.endpoint,duplicate,MD_FS_GETDENTS,24,0,0,0); CHECK(entry(&r,"..",DT_DIR).next==2);
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(fcntl(fd,F_SETFD,0)==0); char value[32]; snprintf(value,sizeof(value),"%d",fd);
        execl(exe,exe,"directory-child",s.endpoint,value,NULL); _exit(2);
    }
    joined(child,0);
    int64_t cookie=directory_call(s.endpoint,fd,MD_FS_SEEKDIR,0,0,SEEK_CUR,0).result.position; CHECK(cookie>2);
    char saved[PATH_MAX]; strcpy(saved,s.directory); stop(&s,0); start(&s,NORMAL,saved,5000);
    CHECK(directory_call(s.endpoint,duplicate,MD_FS_SEEKDIR,0,0,SEEK_CUR,0).result.position==cookie);
    r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0); entry(&r,"sym",DT_LNK);
    r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0); entry(&r,"sub",DT_DIR);
    r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,32,0,0,0); CHECK(entry(&r,"alias",DT_REG).inode==st.st_ino);
    CHECK(!directory_call(s.endpoint,fd,MD_FS_GETDENTS,PATH_MAX,0,0,0).result.size);
    int independent=call(s.endpoint,MD_FS_OPEN,-1,"d",-1,NULL,O_RDONLY|O_DIRECTORY,0,0).result.fd;
    CHECK(directory_call(s.endpoint,independent,MD_FS_SEEKDIR,0,0,SEEK_CUR,0).result.position==0); close(independent);
    directory_call(s.endpoint,fd,MD_FS_SEEKDIR,0,-1,SEEK_SET,-EINVAL);
    directory_call(s.endpoint,fd,MD_FS_SEEKDIR,0,0,SEEK_END,-EINVAL);
    directory_call(s.endpoint,fd,MD_FS_GETDENTS,PATH_MAX+1,0,0,-EINVAL);
    int path=call(s.endpoint,MD_FS_OPEN,-1,"d",-1,NULL,O_PATH|O_DIRECTORY,0,0).result.fd;
    directory_call(s.endpoint,path,MD_FS_GETDENTS,24,0,0,-EBADF); close(path);
    call(s.endpoint,MD_FS_RENAME,-1,"d",-1,"moved",0,0,0);
    directory_call(s.endpoint,fd,MD_FS_SEEKDIR,0,cookie,SEEK_SET,0);
    call(s.endpoint,MD_FS_UNLINK,fd,"sym",-1,NULL,0,0,0);
    r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0); entry(&r,"sub",DT_DIR);
    close(duplicate); close(fd); stop(&s,0);
    puts("PASS directory RPC: paging, shared dup/fork/exec cursor, service restart and cookies");
}

static void shared_directory_readers(void) {
    struct service s; start(&s,NORMAL,NULL,5000);
    call(s.endpoint,MD_FS_MKDIR,-1,"d",-1,NULL,0,0700,0);
    int fd=call(s.endpoint,MD_FS_OPEN,-1,"d",-1,NULL,O_RDONLY|O_DIRECTORY,0,0).result.fd;
    for(unsigned i=0;i<48;++i) {
        char name[16]; snprintf(name,sizeof(name),"n%02u",i);
        close(call(s.endpoint,MD_FS_CREATE,fd,name,-1,NULL,0,0600,0).result.fd);
    }
    puts("Checking eight concurrent RPC readers of one directory cursor");
    struct reader readers[8]; pthread_t threads[8]; uint64_t mask=0;
    for(unsigned i=0;i<8;++i) {
        readers[i]=(struct reader){.endpoint=s.endpoint,.fd=fd};
        CHECK(pthread_create(&threads[i],NULL,directory_reader,&readers[i])==0);
    }
    puts("All eight RPC readers created; waiting for EOF on the shared cursor");
    /* EVENT_WAIT: concurrent readers finish at EOF; fixture deadline detects a stuck service. */
    for(unsigned i=0;i<8;++i) {
        CHECK(pthread_join(threads[i],NULL)==0 && !(mask&readers[i].mask)); mask|=readers[i].mask;
    }
    CHECK(mask==(1ULL<<50)-1);
    int64_t cookie=directory_call(s.endpoint,fd,MD_FS_SEEKDIR,0,0,SEEK_CUR,0).result.position;
    for(unsigned i=0;i<48;++i) {
        char name[16]; snprintf(name,sizeof(name),"n%02u",i);
        call(s.endpoint,MD_FS_UNLINK,fd,name,-1,NULL,0,0,0);
    }
    close(call(s.endpoint,MD_FS_CREATE,fd,"new",-1,NULL,0,0600,0).result.fd);
    struct md_fs_response r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0);
    CHECK(entry(&r,"new",DT_REG).next>cookie);
    call(s.endpoint,MD_FS_UNLINK,fd,"new",-1,NULL,0,0,0);
    call(s.endpoint,MD_FS_UNLINK,-1,"d",-1,NULL,AT_REMOVEDIR,0,0);
    directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,-ENOENT); close(fd); stop(&s,0);
    puts("PASS eight RPC readers: one shared cursor, all entries delivered exactly once");
}
static void cursor_confirmation(void) {
    struct service s; start(&s,SLOW_CURSOR_CONFIRMATION,NULL,5000);
    int fd=call(s.endpoint,MD_FS_OPEN,-1,"/",-1,NULL,O_RDONLY|O_DIRECTORY,0,0).result.fd;
    struct md_fs_response r=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0);
    CHECK(entry(&r,".",DT_DIR).next==1 && lseek(fd,0,SEEK_CUR)==1);
    close(fd); stop(&s,0);
    puts("PASS confirmed directory delivery: both legs bounded and cursor advances once");
}
static void lost_directory_reply(void) {
    struct service s; start(&s,NORMAL,NULL,5000);
    int fd=call(s.endpoint,MD_FS_OPEN,-1,"/",-1,NULL,O_RDONLY|O_DIRECTORY,0,0).result.fd;
    char saved[PATH_MAX]; strcpy(saved,s.directory); stop(&s,0); start(&s,HOLD_DIRECTORY,saved,5000);
    pid_t killer=fork(); CHECK(killer>=0);
    if(!killer) { event(s.events); CHECK(kill(s.pid,SIGKILL)==0); _exit(0); }
    struct md_fs_request q={.operation=MD_FS_GETDENTS,.directory={fd,-1},.capacity=24};
    struct md_fs_response out;
    CHECK(md_fs_call(s.endpoint,5000,&q,&out)<0 && out.delivery==MD_FS_UNCONFIRMED);
    joined(killer,0); stop(&s,1); start(&s,NORMAL,saved,5000);
    CHECK(directory_call(s.endpoint,fd,MD_FS_SEEKDIR,0,0,SEEK_CUR,0).result.position==0);
    out=directory_call(s.endpoint,fd,MD_FS_GETDENTS,24,0,0,0); entry(&out,".",DT_DIR);
    close(fd); stop(&s,0);
    puts("PASS lost getdents reply before offer: cursor unchanged, UNCONFIRMED and no automatic replay");
}
static void descriptor_stress(unsigned count) {
    struct service s; start(&s, NORMAL, NULL, 5000);
    int fd = call(s.endpoint, MD_FS_CREATE, -1, "payload", -1, NULL, 0, 0600, 0).result.fd;
    CHECK(write(fd, "test", 4) == 4);
    for (unsigned i = 0; i < count; i++) {
        struct md_fs_response out = call(s.endpoint, MD_FS_FSTAT, fd, NULL, -1, NULL, 0, 0, 0);
        CHECK(out.result.info.size == 4 && S_ISREG(out.result.info.mode));
        if ((i+1)%1000==0) printf("descriptor RPC: %u/%u complete\n",i+1,count);
    }
    close(fd); stop(&s, 0);
    printf("PASS %u descriptor RPC exchanges without response loss\n", count);
}
struct publication { int fd, calls, error; };
static int engine_publish(void *context, const void *data, size_t size) {
    struct publication *p = context;
    CHECK(lseek(p->fd, 0, SEEK_CUR) == 0 && size > PATH_MAX);
    struct md_directory_entry d;
    const char *name=md_test_directory_record(data,size,&d);
    CHECK(name && !strcmp(name,"."));
    p->calls++;
    return p->error;
}
static ssize_t skip_directory_entries(void *context,int fd,void *data,size_t size) {
    (void)data; (void)size;
    CHECK(lseek(fd,2,SEEK_SET)==2);
    return *(int *)context;
}
static int publish_skipped(void *context,const void *data,size_t size) {
    struct publication *p=context;
    CHECK(data && !size && lseek(p->fd,0,SEEK_CUR)==0);
    ++p->calls;
    return p->error;
}
static void provider_directory_cursor(void) {
    int fd=open(".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); CHECK(fd>=0);
    char data[24];
    int64_t next=-1;
    struct md_fs_output output={.data=data,.capacity=sizeof(data),.directory_position=&next};
    struct md_fs_request q={.operation=MD_FS_GETDENTS,.directory={fd,-1},.capacity=sizeof(data)};
    struct md_fs_result r={0};
    int result=-ECANCELED;
    md_fs_directory_read(&q,&r,&output,skip_directory_entries,&result);
    CHECK(r.error==-ECANCELED && !r.size && next==-1 && lseek(fd,0,SEEK_CUR)==0);
    result=0;
    md_fs_directory_read(&q,&r,&output,skip_directory_entries,&result);
    CHECK(!r.error && !r.size && next==2 && lseek(fd,0,SEEK_CUR)==0);
    output.directory_position=NULL;
    struct publication p={.fd=fd,.error=-EFAULT};
    output.deliver=publish_skipped; output.context=&p;
    md_fs_directory_read(&q,&r,&output,skip_directory_entries,&result);
    CHECK(r.error==-EFAULT && !r.size && p.calls==1 && lseek(fd,0,SEEK_CUR)==0);
    p.error=0;
    md_fs_directory_read(&q,&r,&output,skip_directory_entries,&result);
    CHECK(!r.error && !r.size && p.calls==2 && lseek(fd,0,SEEK_CUR)==2);
    CHECK(!lseek(fd,0,SEEK_SET));
    output.deliver=NULL;
    md_fs_directory_read(&q,&r,&output,skip_directory_entries,&result);
    CHECK(!r.error && !r.size && lseek(fd,0,SEEK_CUR)==2);
    close(fd);
    puts("PASS directory cursor: reader rollback, filtered EOF, deferred and synchronous publication");
}
static void engine_buffers(void) {
    char path[PATH_MAX]; CHECK(snprintf(path, sizeof(path), "%s/engine", root) < PATH_MAX);
    struct md_inode_store *s;
    CHECK(!md_inode_store_open(path, 1, &s));
    int file = md_inode_create(s, MD_INODE_ROOT, "source", 0600); CHECK(file >= 0);
    char name[96];
    for (unsigned i = 0; i < 512; i++) {
        snprintf(name, sizeof(name), "%090u", i);
        CHECK(!md_inode_link(s, MD_INODE_ROOT, "source", MD_INODE_ROOT, name, 0));
    }
    int fd = md_inode_open(s, MD_INODE_ROOT, "/", O_RDONLY | O_DIRECTORY, 0); CHECK(fd >= 0);
    unsigned char data[64 * 1024 + 16]; memset(data, 0x5a, sizeof(data));
    struct publication p = {.fd = fd, .error = -ECANCELED};
    struct md_fs_output output = {.data = data, .capacity = sizeof(data) - 16,
        .deliver = engine_publish, .context = &p};
    struct md_fs_request q = {.operation = MD_FS_GETDENTS, .directory = {fd, -1}, .capacity = UINT32_MAX};
    struct md_fs_result r;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, NULL);
    CHECK(r.error == -EFAULT && !r.size && lseek(fd, 0, SEEK_CUR) == 0);
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output);
    CHECK(r.error == -ECANCELED && !r.size && lseek(fd, 0, SEEK_CUR) == 0 && p.calls == 1);
    p.error = 0;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output);
    CHECK(!r.error && r.size > PATH_MAX && r.size <= output.capacity && p.calls == 2);
    for (size_t i = output.capacity; i < sizeof(data); i++) CHECK(data[i] == 0x5a);
    struct stat source;
    CHECK(!md_inode_fstat(s,file,&source) && md_test_directory_aliases(data,r.size,"source",source.st_ino));
    output.deliver = NULL;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(!r.error && !r.size);
    CHECK(md_inode_seekdir(s, fd, 0, SEEK_SET) == 0);
    output.capacity = 24; memset(data, 0x5a, sizeof(data));
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(!r.error && r.size == 24);
    for (size_t i = 24; i < sizeof(data); i++) CHECK(data[i] == 0x5a);
    q = (struct md_fs_request){.operation = MD_FS_FSTAT, .directory = {file, -1}};
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, NULL); CHECK(!r.error && r.info.links == 513);
    q.operation = MD_FS_OBJECT_ID; output.capacity = 32;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(r.error == -ERANGE && !r.size);
    output.capacity = 33;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(!r.error && r.size == 33 && !data[32]);
    q = (struct md_fs_request){.operation = MD_FS_OPEN_IMAGE, .directory = {-1, -1}, .path = {"source", NULL}};
    output.capacity = sizeof(struct md_image_identity) - 1;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(r.error == -ERANGE && r.fd < 0 && !r.size);
    output.capacity = sizeof(struct md_image_identity); memset(data, 0x5a, sizeof(data));
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output);
    CHECK(r.error == -EACCES && r.fd < 0);
    CHECK(!fchmod(file, 0700));
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output);
    CHECK(!r.error && r.fd >= 0 && r.size == 41);
    CHECK(!strcmp(((struct md_image_identity *)data)->path, "/source"));
    for (size_t i = output.capacity; i < sizeof(data); i++) CHECK(data[i] == 0x5a);
    close(r.fd);
    int socket_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); CHECK(socket_fd >= 0);
    q = (struct md_fs_request){.operation = MD_FS_SOCKET_BIND, .directory = {-1, socket_fd},
        .path = {"socket", NULL}, .mode = 0600};
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, NULL); CHECK(!r.error);
    q.operation = MD_FS_SOCKET_ADDRESS;
    output.data = NULL; output.capacity = sizeof(data);
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(r.error == -EFAULT && !r.size);
    output.data = data;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(!r.error && r.size > 33);
    char address[108]; CHECK(r.size < sizeof(address)); memcpy(address, data, r.size);
    q = (struct md_fs_request){.operation = MD_FS_SOCKET_NAME, .path = {address, NULL}};
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, NULL); CHECK(r.error == -EFAULT && !r.size);
    output.capacity = 6;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(r.error == -ERANGE && !r.size);
    output.capacity = 7;
    md_fs_execute(&(struct md_filesystem){.store=s}, &q, &r, &output); CHECK(!r.error && r.size == 7 && !strcmp((char *)data, "socket"));
    close(socket_fd);
    close(file); close(fd); md_inode_store_close(s);
    puts("PASS transport-independent engine: large/bounded output, exact records, publication and metadata-only calls");
}
struct value_output { const void *expected; size_t size; int calls, error; };
static int value_copy(void *context, const void *data, size_t size) {
    struct value_output *out=context;
    CHECK(size==out->size && !memcmp(data,out->expected,size));
    ++out->calls; return out->error;
}
struct held_ipc_gate { int gate, dispatched; };
static void *release_ipc_gate(void *arg) {
    struct held_ipc_gate *held=arg;
    event(held->dispatched);
    /* Keep an admitted first use blocked past the client's 5 s handshake.
     * Only this owner controls the lock; the operation itself must not be replayed. */
    hold_phase(5200);
    CHECK(!flock(held->gate,LOCK_UN)); return NULL;
}
static void peer_transport(int hold_cold_gate) {
    struct service s; start(&s,PEER_METADATA,NULL,5000);
    int pair[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    struct held_ipc_gate held={.gate=-1,.dispatched=s.events}; pthread_t holder;
    if (hold_cold_gate) {
        int rootfd=open(s.directory,O_DIRECTORY|O_CLOEXEC); CHECK(rootfd>=0);
        CHECK(!mkdirat(rootfd,"ipc",0700) || errno==EEXIST);
        held.gate=openat(rootfd,"ipc/gate",O_CREAT|O_RDWR|O_CLOEXEC,0600); close(rootfd);
        CHECK(held.gate>=0 && !flock(held.gate,LOCK_EX));
        CHECK(!pthread_create(&holder,NULL,release_ipc_gate,&held));
    }
    struct md_fs_request registration={.operation=MD_FS_IPC,.flags=MD_IPC_PAIR,.directory={pair[0],pair[1]}};
    struct md_fs_response registered;
    long status=md_fs_call(s.endpoint,5000,&registration,&registered);
    if (hold_cold_gate) { CHECK(!pthread_join(holder,NULL)); close(held.gate); }
    struct md_fs_request q={.operation=MD_FS_IPC_PEER,.directory={pair[0],-1}};
    struct md_fs_response out;
    CHECK(!md_fs_call(s.endpoint,5000,&q,&out) && !out.result.error && out.result.fd==-1);
    struct md_ipc_identity *expected=malloc(MD_IPC_IDENTITY_MAX); CHECK(expected);
    *expected=(struct md_ipc_identity){.pid=getpid(),.uid=111,.gid=111,.group_count=MD_IDENTITY_GROUPS_MAX};
    CHECK(out.result.size==sizeof(*expected) && !memcmp(out.data,expected,sizeof(*expected)));
    if (status) fprintf(stderr,"registered pair is visible, but registration returned %ld (delivery=%d)\n",
        status,registered.delivery);
    CHECK(!status && registered.delivery==MD_FS_REPLIED && !registered.result.error);
    uint32_t *groups=(void *)(expected+1);
    for (unsigned i=0;i<MD_IDENTITY_GROUPS_MAX;++i) groups[i]=2*i+1;
    struct value_output result={.expected=expected,.size=MD_IPC_IDENTITY_MAX};
    q.mode=1;
    long sent=md_fs_call_deliver(s.endpoint,5000,&q,&out,value_copy,&result);
    if (sent || out.result.error) fprintf(stderr,"peer transport=%ld remote=%d delivery=%d size=%zu\n",
        sent,out.result.error,out.delivery,out.result.size);
    CHECK(!sent);
    CHECK(!out.result.error && out.result.fd==-1 && result.calls==1);
    result.error=-EFAULT;
    CHECK(md_fs_call_deliver(s.endpoint,5000,&q,&out,value_copy,&result)==-EFAULT && result.calls==2);
    CHECK(md_fs_call(s.endpoint,5000,&q,&out)==-EOVERFLOW);
    close(pair[0]); close(pair[1]); free(expected); stop(&s,0);
    puts("PASS peer identity RPC: full 65536-group snapshot, bounded delivery and no result descriptor");
}
static void value_transport(void) {
    struct service s; start(&s,VALUE_METADATA,NULL,5000);
    call(s.endpoint,MD_FS_MKDIR,-1,"/acl",-1,NULL,0,0700,0);
    struct md_acl *acl=malloc(MD_ACL_MAX); CHECK(acl);
    unsigned count=(MD_ACL_MAX-4)/sizeof(struct md_acl_entry);
    acl->version=2; acl->entries[0]=(struct md_acl_entry){MD_ACL_USER_OBJ,7,UINT32_MAX};
    for (unsigned i=1;i<count-3;++i) acl->entries[i]=(struct md_acl_entry){MD_ACL_USER,4,i-1};
    acl->entries[count-3]=(struct md_acl_entry){MD_ACL_GROUP_OBJ,4,UINT32_MAX};
    acl->entries[count-2]=(struct md_acl_entry){MD_ACL_MASK,4,UINT32_MAX};
    acl->entries[count-1]=(struct md_acl_entry){MD_ACL_OTHER,0,UINT32_MAX};
    struct md_fs_request q={.operation=MD_FS_XATTR,.directory={-1,-1},.mode=MD_FS_XATTR_SET,
        .path={"/acl",MD_ACL_DEFAULT_NAME},.value=acl,.value_size=MD_ACL_MAX,.capacity=MD_ACL_MAX};
    struct md_fs_response out;
    long sent=md_fs_call(s.endpoint,5000,&q,&out);
    if (sent || out.result.error) fprintf(stderr,"value transport=%ld operation=%d delivery=%d\n",sent,out.result.error,out.delivery);
    CHECK(!sent && !out.result.error && out.result.fd==-1);
    q.mode=MD_FS_XATTR_GET; q.value=NULL; q.value_size=q.capacity=0;
    CHECK(!md_fs_call(s.endpoint,5000,&q,&out) && !out.result.error && out.result.position==MD_ACL_MAX && !out.result.size);
    q.capacity=MD_ACL_MAX-1;
    CHECK(!md_fs_call(s.endpoint,5000,&q,&out) && out.result.error==-ERANGE && !out.result.size);
    q.capacity=MD_ACL_MAX;
    struct value_output copied={.expected=acl,.size=MD_ACL_MAX};
    CHECK(!md_fs_call_deliver(s.endpoint,5000,&q,&out,value_copy,&copied) && !out.result.error && copied.calls==1);
    CHECK(md_fs_call(s.endpoint,5000,&q,&out)==-EOVERFLOW && out.result.fd==-1);
    copied.error=-EFAULT;
    CHECK(md_fs_call_deliver(s.endpoint,5000,&q,&out,value_copy,&copied)==-EFAULT && copied.calls==2);
    copied.error=0;
    CHECK(!md_fs_call_deliver(s.endpoint,5000,&q,&out,value_copy,&copied) && copied.calls==3);
    free(acl); stop(&s,0);
    puts("PASS RPC values: maximum ACL, exact lengths, size query, rejected output and no payload descriptors");
}
static void request_contract(void) {
    CHECK(!md_fs_operation_name(0) && !md_fs_operation_name(MD_FS_LAST+1));
    for (unsigned i=MD_FS_CREATE;i<=MD_FS_LAST;++i) {
        const char *name=md_fs_operation_name(i); CHECK(name && *name);
        for (unsigned j=MD_FS_CREATE;j<i;++j) CHECK(strcmp(name,md_fs_operation_name(j)));
    }
    const struct md_fs_request requests[]={
        {.operation=MD_FS_XATTR_OBJECT,.directory={3,-1},.mode=MD_FS_XATTR_LIST},
        {.operation=MD_FS_GETACL,.directory={3,-1},.mode=MD_ACL_ACCESS},
        {.operation=MD_FS_SETACL,.directory={3,-1},.mode=MD_ACL_DEFAULT},
        {.operation=MD_FS_REMOVEACL,.directory={3,-1},.mode=MD_ACL_ACCESS},
        {.operation=MD_FS_XATTR_OBJECT,.directory={3,-1},.mode=MD_FS_XATTR_GET,.path={NULL,"user.test"}},
        {.operation=MD_FS_MOUNT_TABLE,.directory={-1,-1}},
        {.operation=MD_FS_NATIVE_MOUNT,.directory={-1,-1},.offset=1},
    };
    for (unsigned i=0;i<sizeof(requests)/sizeof(*requests);++i) {
        struct md_fs_request q=requests[i];
        CHECK(!md_fs_request_validate(&q));
        q.resolve=1;
        CHECK(md_fs_request_validate(&q)==-EINVAL);
    }
    struct stat observation={0};
    struct md_fs_request watch={.operation=MD_FS_WATCH_CONTAINS,.directory={-1,-1},.watch_stat=&observation};
    CHECK(!md_fs_request_validate(&watch));
    watch.operation=MD_FS_WATCH_BYTES; CHECK(!md_fs_request_validate(&watch));
    watch.operation=MD_FS_WATCH_READ; CHECK(md_fs_request_validate(&watch)==-EINVAL);
    watch.operation=MD_FS_WATCH_CONTAINS; watch.directory[0]=3; CHECK(md_fs_request_validate(&watch)==-EINVAL);
    watch.directory[0]=-1; watch.watch_stat=NULL; CHECK(md_fs_request_validate(&watch)==-EINVAL);
    struct md_fs_request table={.operation=MD_FS_MOUNT_TABLE,.directory={-1,-1},.mode=1,
        .capture={{"/proc/123/mountinfo",O_CLOEXEC}}};
    CHECK(!md_fs_request_validate(&table));
    table.mode=0; CHECK(md_fs_request_validate(&table)==-EINVAL);
    table.capture[0].path="/proc/123/mounts"; CHECK(!md_fs_request_validate(&table));
    table.capture[0].path="/proc/123/mem"; CHECK(md_fs_request_validate(&table)==-EINVAL);
    table.capture[0]=(struct md_fs_task_capture){0};
    table.directory[0]=3; CHECK(!md_fs_request_validate(&table));
    table.directory[1]=4; CHECK(md_fs_request_validate(&table)==-EINVAL);
    table.directory[1]=-1; table.directory[0]=AT_FDCWD;
    CHECK(md_fs_request_validate(&table)==-EINVAL);
    struct md_fs_request open={.operation=MD_FS_OPEN,.directory={-1,-1},
        .path={"/",NULL},.flags=O_PATH,.resolve=1};
    CHECK(!md_fs_request_validate(&open));
    open.flags=O_CREAT|O_RDWR; open.mode=0644; open.attributes.creation_mask=MD_FS_CAPTURE_UMASK;
    CHECK(!md_fs_request_validate(&open));
    open.flags|=O_PATH; CHECK(md_fs_request_validate(&open)==-EINVAL);
    open.flags=O_TMPFILE|O_RDWR; CHECK(!md_fs_request_validate(&open));
    open.flags|=O_PATH; CHECK(md_fs_request_validate(&open)==-EINVAL);
    open.flags=O_RDONLY; CHECK(md_fs_request_validate(&open)==-EINVAL);
    open.operation=MD_FS_MKDIR; open.resolve=0; CHECK(!md_fs_request_validate(&open));
    open.attributes.creation_mask=01000; CHECK(md_fs_request_validate(&open)==-EINVAL);
    open.attributes.creation_mask=MD_FS_CAPTURE_UMASK;
    open.operation=MD_FS_CREATE; CHECK(md_fs_request_validate(&open)==-EINVAL);
    struct md_fs_request unlink={.operation=MD_FS_UNLINK,.directory={-1,-1},.path={"/missing",NULL},.flags=1};
    CHECK(md_fs_request_validate(&unlink)==-EINVAL);
    struct md_fs_request value={.operation=MD_FS_XATTR,.directory={-1,-1},.path={"/x","user.test"},
        .mode=MD_FS_XATTR_SET,.capacity=1,.value_size=1,.value="x"};
    CHECK(!md_fs_request_validate(&value));
    value.value_size=2; CHECK(md_fs_request_validate(&value)==-EINVAL);
    value.value_size=1; value.value=NULL; CHECK(md_fs_request_validate(&value)==-EINVAL);
    value.value="x"; value.mode=MD_FS_XATTR_GET; CHECK(md_fs_request_validate(&value)==-EINVAL);
    value.value_size=0; value.operation=MD_FS_FXATTR;
    CHECK(md_fs_request_validate(&value)==-EINVAL);
    value.directory[0]=3; value.path[0]=NULL; CHECK(!md_fs_request_validate(&value));
    value.directory[0]=AT_FDCWD; CHECK(md_fs_request_validate(&value)==-EBADF);
    CHECK(md_fs_operation_data_inputs(value.operation)==1);
    struct sockaddr_un channel={.sun_family=AF_UNIX,.sun_path="\0x\0y"};
    struct md_fs_request grant={.operation=MD_FS_SHM_CHANNEL,.directory={3,-1},
        .value=&channel,.value_size=sizeof(channel)};
    CHECK(!md_fs_request_validate(&grant));
    grant.value_size++; CHECK(md_fs_request_validate(&grant)==-EINVAL);
    grant.value_size=offsetof(struct sockaddr_un,sun_path)+1;
    CHECK(md_fs_request_validate(&grant)==-EINVAL);
    grant.value_size++; CHECK(!md_fs_request_validate(&grant));
    channel.sun_path[0]='/'; CHECK(md_fs_request_validate(&grant)==-EINVAL);
    channel.sun_path[0]=0; grant.directory[0]=-1; CHECK(md_fs_request_validate(&grant)==-EINVAL);
    grant.directory[0]=3; grant.operation=MD_FS_IPC_PEER;
    CHECK(md_fs_request_validate(&grant)==-EINVAL);
    grant.operation=MD_FS_GETACL; grant.mode=MD_ACL_ACCESS;
    CHECK(md_fs_request_validate(&grant)==-EINVAL);
    struct md_fs_request fdinfo={.operation=MD_FS_FDINFO,.directory={-1,3},
        .capture={{"/proc/123/fdinfo/3",O_CLOEXEC}}};
    CHECK(md_fs_operation_data_inputs(fdinfo.operation)==2);
    CHECK(!md_fs_request_validate(&fdinfo));
    fdinfo.directory[1]=-1;
    fdinfo.capture[1]=(struct md_fs_task_capture){"/proc/123/fd/3",O_PATH|O_CLOEXEC};
    CHECK(!md_fs_request_validate(&fdinfo));
    fdinfo.capture[1].path="/proc/123/fd/3/child";
    CHECK(md_fs_request_validate(&fdinfo)==-EINVAL);
    fdinfo.capture[1]=(struct md_fs_task_capture){0}; fdinfo.directory[1]=3;
    fdinfo.capture[0].path="/proc/123/fd/3";
    CHECK(md_fs_request_validate(&fdinfo)==-EINVAL);
    struct md_fs_request peer={.operation=MD_FS_IOCTL,.directory={3,-1},
        .mode=TIOCGPTPEER,.flags=O_RDWR|O_NOCTTY|O_CLOEXEC};
    CHECK(md_fs_operation_data_inputs(peer.operation)==1 && md_fs_operation_has_origin(peer.operation));
    CHECK(!md_fs_request_validate(&peer));
    peer.mode=FS_IOC_GETFLAGS; CHECK(md_fs_request_validate(&peer)==-EINVAL);
    peer.flags=0; CHECK(!md_fs_request_validate(&peer));
    struct md_fs_request probe={.operation=MD_FS_WATCH_BYTES,.directory={3,-1},.flags=MD_FS_WATCH_PROBE};
    CHECK(!md_fs_request_validate(&probe));
    probe.flags|=2; CHECK(md_fs_request_validate(&probe)==-EINVAL);
    probe.flags=MD_FS_WATCH_PROBE;
    probe.operation=MD_FS_WATCH_READ; CHECK(md_fs_request_validate(&probe)==-EINVAL);
    probe.operation=MD_FS_WATCH_CONTAINS; CHECK(md_fs_request_validate(&probe)==-EINVAL);
    puts("PASS common request contract: resolution fields belong only to open");
}
static void result_contract(void) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    char *guard=mmap(NULL,page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(guard!=MAP_FAILED);
    struct md_fs_request q={.operation=MD_FS_STAT};
    struct md_fs_result r={.fd=-1};
    CHECK(md_fs_result_valid(&q,&r,guard,0,0));
    struct md_fs_request meta={.operation=MD_FS_CHMOD,.directory={3,-1}};
    struct md_fs_result native={.fd=-1,.host_fd=1,.error=-EXDEV};
    CHECK(md_fs_result_valid(&meta,&native,guard,0,0));
    struct md_fs_request probe={.operation=MD_FS_WATCH_BYTES,.directory={3,-1},.flags=MD_FS_WATCH_PROBE};
    struct md_fs_result state={.fd=-1,.position=1};
    CHECK(md_fs_result_valid(&probe,&native,guard,0,0));
    CHECK(md_fs_result_valid(&probe,&state,guard,0,0));
    state.position=32;
    CHECK(!md_fs_result_valid(&probe,&state,guard,0,0));
    probe.flags=0;
    CHECK(md_fs_result_valid(&probe,&state,guard,0,0));
    probe.operation=MD_FS_WATCH_CONTAINS;
    CHECK(!md_fs_result_valid(&probe,&state,guard,0,0));
    CHECK(!md_fs_result_valid(&probe,&native,guard,0,0));
    probe.operation=MD_FS_WATCH_READ;
    CHECK(md_fs_result_valid(&probe,&native,guard,0,0));
    CHECK(!md_fs_result_valid(&probe,&state,guard,0,0));
    probe.directory[0]=-1;
    CHECK(!md_fs_result_valid(&probe,&native,guard,0,0));
    struct md_fs_result redirect={.fd=-1,.host_path=1,.size=3};
    CHECK(!md_fs_result_valid(&meta,&redirect,"/x",3,0));
    struct md_fs_request link={.operation=MD_FS_READLINK,.directory={3,-1},.path={"",NULL}};
    const char target[]="/proc/123/exe";
    struct md_fs_result magic={.fd=-1,.host_path=1,.size=sizeof(target),.proc_namespace=42};
    CHECK(md_fs_result_valid(&link,&magic,target,sizeof(target),0));
    CHECK(!md_fs_result_valid(&meta,&magic,target,sizeof(target),0));
    CHECK(!md_fs_result_valid(&link,&magic,"/proc/123/net",sizeof(target),0));
    CHECK(!md_fs_result_valid(&link,&magic,"/tmp/1234/exe",sizeof(target),0));
    link.directory[0]=-1;
    CHECK(!md_fs_result_valid(&link,&magic,target,sizeof(target),0));
    link.directory[0]=3; magic.proc_namespace=0;
    CHECK(!md_fs_result_valid(&link,&magic,target,sizeof(target),0));
    meta.path[0]="";
    CHECK(!md_fs_result_valid(&meta,&redirect,"/x",3,0));
    CHECK(md_fs_result_valid(&meta,&native,guard,0,0));
    meta.directory[0]=-1;
    CHECK(!md_fs_result_valid(&meta,&native,guard,0,0));
    meta.capture[0]=(struct md_fs_task_capture){"/proc/123/fd/3",O_PATH};
    CHECK(md_fs_result_valid(&meta,&native,guard,0,0));
    meta.capture[0]=(struct md_fs_task_capture){0}; meta.directory[0]=3;
    CHECK(!md_fs_result_valid(&q,&native,guard,0,0));
    meta.path[0]="child";
    CHECK(!md_fs_result_valid(&meta,&native,guard,0,0));
    native.host_fd=0;
    CHECK(md_fs_result_valid(&meta,&native,guard,0,0));
    meta.path[0]=NULL; native.host_fd=1; native.error=-EIO;
    CHECK(!md_fs_result_valid(&meta,&native,guard,0,0));
    struct md_fs_request address={.operation=MD_FS_SOCKET_ADDRESS,.flags=MD_FS_SOCKET_PIN};
    CHECK(md_fs_result_valid(&address,&r,guard,0,1));
    CHECK(!md_fs_result_valid(&address,&r,guard,0,0));
    CHECK(!md_fs_result_valid(&address,&r,guard,0,2));
    struct md_fs_result endpoint={.fd=-1,.size=4};
    CHECK(md_fs_result_valid(&address,&endpoint,"abc",4,0));
    CHECK(!md_fs_result_valid(&address,&endpoint,"abc",4,1));
    endpoint.host_path=1;
    address.path[0]="/socket";
    CHECK(md_fs_result_valid(&address,&endpoint,"/ab",4,0));
    CHECK(!md_fs_result_valid(&address,&endpoint,"/ab",4,1));
    endpoint=(struct md_fs_result){.fd=-1,.error=-EACCES};
    CHECK(md_fs_result_valid(&address,&endpoint,guard,0,0));
    CHECK(!md_fs_result_valid(&address,&endpoint,guard,0,1));
    address.flags=0;
    CHECK(!md_fs_result_valid(&address,&r,guard,0,1));
    r.size=1;
    CHECK(!md_fs_result_valid(&q,&r,guard,0,0));
    r=(struct md_fs_result){.fd=-1,.error=-EACCES};
    CHECK(md_fs_result_valid(&q,&r,guard,0,0));
    r.host_path=1;
    CHECK(!md_fs_result_valid(&q,&r,guard,0,0));
    r=(struct md_fs_result){.fd=-1,.error=-4096};
    CHECK(!md_fs_result_valid(&q,&r,guard,0,0));
    r=(struct md_fs_result){.fd=-1,.position=1};
    CHECK(!md_fs_result_valid(&q,&r,guard,0,0));
    r=(struct md_fs_result){.fd=-1}; q.operation=MD_FS_OPEN; q.flags=O_PATH;
    CHECK(md_fs_result_valid(&q,&r,guard,0,1));
    CHECK(!md_fs_result_valid(&q,&r,guard,0,0));
    r.open_completion.kind=MD_OPEN_FIFO;
    CHECK(!md_fs_result_valid(&q,&r,guard,0,1));
    q.flags=O_RDONLY;
    CHECK(md_fs_result_valid(&q,&r,guard,0,1));
    r.open_completion.kind=MD_OPEN_PIPE;
    CHECK(!md_fs_result_valid(&q,&r,guard,0,1));
    CHECK(md_fs_result_valid(&q,&r,guard,0,2));
    r.open_completion.kind=(enum md_open_kind)-1;
    CHECK(!md_fs_result_valid(&q,&r,guard,0,2));
    q=(struct md_fs_request){.operation=MD_FS_IOCTL,.mode=TIOCGPTPEER,.flags=O_RDWR};
    r=(struct md_fs_result){.fd=-1};
    CHECK(md_fs_result_valid(&q,&r,guard,0,1));
    CHECK(!md_fs_result_valid(&q,&r,guard,0,0));
    r.open_completion.kind=MD_OPEN_CALLER;
    CHECK(md_fs_result_valid(&q,&r,guard,0,1));
    q.mode=FS_IOC_GETFLAGS; CHECK(!md_fs_result_valid(&q,&r,guard,0,1));
    r.open_completion.kind=MD_OPEN_READY; CHECK(md_fs_result_valid(&q,&r,guard,0,0));
    CHECK(!md_fs_result_valid(&q,&r,guard,0,1));
    q.operation=MD_FS_PATH;
    r=(struct md_fs_result){.fd=-1,.size=3};
    CHECK(md_fs_result_valid(&q,&r,"/x",3,0));
    CHECK(!md_fs_result_valid(&q,&r,"/x!",3,0));
    CHECK(!md_fs_result_valid(&q,&r,"/\0!",3,0));
    q.operation=MD_FS_READLINK;
    CHECK(md_fs_result_valid(&q,&r,"/x!",3,0));
    r.host_path=1;
    q.path[0]="link";
    CHECK(md_fs_result_valid(&q,&r,"/x",3,0));
    CHECK(!md_fs_result_valid(&q,&r,"xx",3,0));
    r.host_path=2;
    CHECK(!md_fs_result_valid(&q,&r,"/x",3,0));
    q.operation=MD_FS_RENAME;
    CHECK(!md_fs_result_valid(&q,&r,"/x",3,0));
    q.path[1]="target";
    CHECK(md_fs_result_valid(&q,&r,"/x",3,0));
    q.operation=MD_FS_LINK;
    CHECK(md_fs_result_valid(&q,&r,"/x",3,0));
    q.operation=MD_FS_SYMLINK;
    CHECK(!md_fs_result_valid(&q,&r,"/x",3,0));
    q.operation=MD_FS_XATTR;
    CHECK(!md_fs_result_valid(&q,&r,"/x",3,0));
    q.operation=MD_FS_MOUNT;
    const unsigned pairs[]={MD_FS_MOUNT_BIND,MD_FS_MOUNT_MOVE,MD_FS_MOUNT_MOVE_FD,MD_FS_MOUNT_PIVOT};
    for (unsigned i=0;i<sizeof(pairs)/sizeof(*pairs);++i) {
        q.mode=pairs[i];
        CHECK(md_fs_result_valid(&q,&r,"/x",3,0));
    }
    q.mode=MD_FS_MOUNT_FUSE;
    CHECK(!md_fs_result_valid(&q,&r,"/x",3,0));
    q.operation=MD_FS_LINK; q.mode=0;
    r.error=-EACCES;
    CHECK(!md_fs_result_valid(&q,&r,"/x",3,0));
    q=(struct md_fs_request){.operation=MD_FS_OBJECT_ID}; r=(struct md_fs_result){.fd=-1,.size=32};
    CHECK(!md_fs_result_valid(&q,&r,guard,32,0));
    char object[]="0123456789abcdef0123456789abcdef";
    r.size=sizeof(object);
    CHECK(md_fs_result_valid(&q,&r,object,sizeof(object),0));
    object[31]='F';
    CHECK(!md_fs_result_valid(&q,&r,object,sizeof(object),0));
    q.operation=MD_FS_GETCAP;
    unsigned char capability[24]={0,0,0,2}; r.size=20;
    CHECK(md_fs_result_valid(&q,&r,(const char *)capability,sizeof(capability),0));
    r.size=24;
    CHECK(!md_fs_result_valid(&q,&r,(const char *)capability,sizeof(capability),0));
    q=(struct md_fs_request){.operation=MD_FS_IPC_PEER};
    struct md_ipc_identity peer={.pid=getpid(),.uid=123,.gid=456,.group_count=MD_IDENTITY_GROUPS_MAX};
    r=(struct md_fs_result){.fd=-1,.size=sizeof(peer)};
    CHECK(md_fs_result_valid(&q,&r,(const char *)&peer,sizeof(peer),0));
    CHECK(!md_fs_result_valid(&q,&r,(const char *)&peer,sizeof(peer),1));
    q.mode=1; CHECK(!md_fs_result_valid(&q,&r,(const char *)&peer,sizeof(peer),0));
    peer.group_count=0; CHECK(md_fs_result_valid(&q,&r,(const char *)&peer,sizeof(peer),0));
    peer.group_count=MD_IDENTITY_GROUPS_MAX+1;
    CHECK(!md_fs_result_valid(&q,&r,(const char *)&peer,sizeof(peer),0));
    r.size=1; CHECK(!md_fs_result_valid(&q,&r,guard,1,0));
    struct { struct md_bpf_info info; unsigned char code[16]; } bpf={
        .info={.kind=MD_BPF_INFO_PROGRAM,.value.program={.xlated_prog_len=16}}};
    q=(struct md_fs_request){.operation=MD_FS_BPF,.mode=BPF_OBJ_GET_INFO_BY_FD,.capacity=sizeof(bpf.info)+7};
    r=(struct md_fs_result){.fd=-1,.size=q.capacity};
    CHECK(md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    --r.size; CHECK(!md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    q.capacity=sizeof(bpf)+16; r.size=sizeof(bpf);
    CHECK(md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    bpf.info.value.program.nr_map_ids=MD_BPF_MAPS_PER_PROGRAM+1;
    CHECK(!md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    bpf.info.value.program.nr_map_ids=0;
    bpf.info.value.program.xlated_prog_len=MD_BPF_INSTRUCTIONS_MAX*sizeof(struct bpf_insn)+1;
    CHECK(!md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    bpf.info.kind=MD_BPF_INFO_MAP;
    CHECK(!md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    r.size=sizeof(bpf.info);
    CHECK(md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    bpf.info.kind=0; CHECK(!md_fs_result_valid(&q,&r,(const char *)&bpf,sizeof(bpf),0));
    r.size=sizeof(bpf.info)-1; CHECK(!md_fs_result_valid(&q,&r,guard,r.size,0));
    CHECK(!munmap(guard,page));
    puts("PASS common reply contract: mapped/wire payload bounds, paths, metadata, capabilities and descriptor counts");
}
struct loop_probe {
    int paused, shared, wake, notification;
    unsigned preparations, ready, notices, retries;
    char order[8];
    unsigned count;
};
static int loop_paused(void *context) { return ((struct loop_probe *)context)->paused; }
static int loop_prepare(void *context) {
    struct loop_probe *p=context; ++p->preparations; return p->shared;
}
static int loop_notification_fd(void *context) { return ((struct loop_probe *)context)->notification; }
static void loop_ready(void *context,struct md_filesystem *fs) {
    struct loop_probe *p=context; uint64_t value;
    CHECK(fs->store && read(p->wake,&value,sizeof(value))==sizeof(value));
    ++p->ready; CHECK(p->count<sizeof(p->order)); p->order[p->count++]='w';
}
static int loop_notification(void *context,struct md_filesystem *fs,short events) {
    struct loop_probe *p=context;
    CHECK(fs->store && !p->paused);
    if (events) {
        uint64_t value; CHECK(read(p->notification,&value,sizeof(value))==sizeof(value));
        ++p->notices; CHECK(p->count<sizeof(p->order)); p->order[p->count++]='n';
    } else ++p->retries;
    return 0;
}
static void loop_signal(int fd) { uint64_t value=1; CHECK(write(fd,&value,sizeof(value))==sizeof(value)); }
static void peer_deadline(struct md_filesystem *fs,int listener,const char *endpoint) {
    int stop=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); CHECK(stop>=0);
    struct md_fs_service *service=NULL;
    CHECK(!md_fs_service_open(fs,listener,stop,60000,NULL,NULL,&service));
    struct md_fs_service_poll wait;
    int peer=connect_peer(endpoint);
    CHECK(!md_fs_service_prepare(service,&wait) && wait.deadline==INT64_MAX);
    unsigned idle=wait.count;
    CHECK(md_event_poll(wait.fds,wait.count)>0 && !md_fs_service_dispatch(service));
    CHECK(!md_fs_service_prepare(service,&wait) && wait.count==idle+1);
    int64_t deadline=wait.deadline;
    CHECK(deadline>0 && deadline<INT64_MAX);
    CHECK(!md_fs_service_prepare(service,&wait) && wait.deadline==deadline);
    close(peer);
    CHECK(md_event_poll(wait.fds,wait.count)>0 && !md_fs_service_dispatch(service));
    CHECK(!md_fs_service_prepare(service,&wait) && wait.deadline==INT64_MAX && wait.count==idle);
    int held[32];
    for (unsigned i=0;i<sizeof(held)/sizeof(*held);++i) {
        held[i]=connect_peer(endpoint);
        CHECK(md_event_poll(wait.fds,wait.count)>0 && !md_fs_service_dispatch(service));
        CHECK(!md_fs_service_prepare(service,&wait) && wait.count==idle+i+1);
    }
    peer=connect_peer(endpoint);
    struct md_fs_packet p={.magic=MD_FS_MAGIC,.version=MD_FS_VERSION,.actor=getpid(),
        .operation=MD_FS_STAT,.length={2,1},.data="/"};
    struct md_fs_rights rights={0};
    CHECK(md_fs_send(peer,&p,offsetof(struct md_fs_packet,data)+3,&rights)>0);
    CHECK(md_event_poll(wait.fds,wait.count)==0); /* Full slots leave the listener queued. */
    close(held[0]);
    for (unsigned turn=0;turn<3;++turn) {
        /* Slot release, backlog admission and the already submitted request. */
        CHECK(!md_fs_service_prepare(service,&wait));
        CHECK(md_event_poll(wait.fds,wait.count)>0 && !md_fs_service_dispatch(service));
    }
    struct md_fs_reply reply;
    CHECK(md_fs_receive(peer,&reply,sizeof(reply),&rights)==(long)offsetof(struct md_fs_reply,data));
    CHECK(!reply.error && !rights.count && S_ISDIR(reply.info.mode));
    /* A hole at the front must not hide a live peer at the end. */
    for (unsigned i=1;i+1<sizeof(held)/sizeof(*held);++i) close(held[i]);
    close(peer);
    CHECK(!md_fs_service_prepare(service,&wait));
    CHECK(md_event_poll(wait.fds,wait.count)>0 && !md_fs_service_dispatch(service));
    CHECK(!md_fs_service_prepare(service,&wait) && wait.deadline<INT64_MAX);
    close(held[sizeof(held)/sizeof(*held)-1]);
    CHECK(md_event_poll(wait.fds,wait.count)>0 && !md_fs_service_dispatch(service));
    CHECK(!md_fs_service_prepare(service,&wait) && wait.deadline==INT64_MAX && wait.count==idle);
    md_fs_service_close(service); close(stop);
}
static void service_entry(const char *program,const char *path) {
    char warmup[PATH_MAX];
    CHECK(snprintf(warmup,sizeof(warmup),"%s-prepare",path)<PATH_MAX);
    /* Keep one-time descriptor-channel admission outside the FD balance. */
    struct md_inode_store *store=NULL;
    CHECK(!md_inode_store_open(warmup,1,&store));
    md_inode_store_close(store);
    unsigned before=md_test_open_fds();
    store=NULL;
    CHECK(!md_inode_store_open(path,1,&store));
    md_inode_store_close(store);
    char endpoint[96],missing[PATH_MAX];
    snprintf(endpoint,sizeof(endpoint),"md-service-entry-%d",getpid());
    CHECK(snprintf(missing,sizeof(missing),"%s/missing",path)<PATH_MAX);
    enum { CLOSED_STOP, CLOSED_READY, WRONG_STOP, WRONG_READY, SIGNED_FD, LOST_READER, MISSING_STORE, RUN };
    for (int mode=CLOSED_STOP;mode<=RUN;++mode) {
        int ready[2],stop[2];
        CHECK(!pipe2(ready,O_CLOEXEC) && !pipe2(stop,O_CLOEXEC));
        if (mode==LOST_READER) close(ready[0]);
        pid_t pid=fork(); CHECK(pid>=0);
        if (!pid) {
            int output=mode==WRONG_READY ? ready[0] : ready[1];
            int input=mode==WRONG_STOP ? stop[1] : stop[0];
            char out[32],in[32];
            snprintf(out,sizeof(out),"%s%d",mode==SIGNED_FD ? "+" : "",output);
            snprintf(in,sizeof(in),"%d",input);
            if (mode!=CLOSED_READY) CHECK(!fcntl(output,F_SETFD,0));
            if (mode!=CLOSED_STOP) CHECK(!fcntl(input,F_SETFD,0));
            execl(program,program,mode==MISSING_STORE ? missing : path,endpoint,out,in,(char *)NULL);
            _exit(127);
        }
        close(ready[1]); close(stop[0]);
        ssize_t report=0;
        if (mode!=LOST_READER) {
            int result=1;
            /* EVENT_WAIT: readiness or EOF, bounded by the component runner. */
            report=read(ready[0],&result,sizeof(result));
            close(ready[0]);
            if (mode==RUN) {
                CHECK(report==sizeof(result) && !result);
                call(endpoint,MD_FS_STAT,-1,"/",-1,NULL,0,0,0);
            } else if (mode==MISSING_STORE) {
                CHECK(report==sizeof(result) && result==-ENOENT);
            } else if (report) {
                fprintf(stderr,"unexpected service report mode=%d bytes=%zd status=%d\n",mode,report,result);
                kill(pid,SIGKILL);
            }
        }
        close(stop[1]);
        int status,expected=mode==RUN ? 0 : (mode==LOST_READER || mode==MISSING_STORE) ? 1 : 2;
        /* EVENT_WAIT: exact child completion after invalid launch or stop EOF. */
        CHECK(waitpid(pid,&status,0)==pid);
        if (expected==2) CHECK(!report);
        if (!WIFEXITED(status) || WEXITSTATUS(status)!=expected)
            fprintf(stderr,"service mode=%d status=%#x expected=%d\n",mode,status,expected);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status)==expected);
    }
    CHECK(md_test_open_fds()==before);
    puts("PASS standalone service: inherited channels, readiness, failed delivery and stop EOF");
}
static void service_lifecycle(void) {
    unsigned before=md_test_open_fds();
    char directory[PATH_MAX],endpoint[96];
    CHECK(snprintf(directory,sizeof(directory),"%s/loop",root)<PATH_MAX);
    snprintf(endpoint,sizeof(endpoint),"md-fs-loop-%d",getpid());
    struct md_inode_store *store=NULL;
    CHECK(!md_inode_store_open(directory,1,&store));
    int listener=md_fs_listener_bind(endpoint),stop=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    struct loop_probe probe={.wake=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC),
        .notification=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC)};
    CHECK(listener>=0 && stop>=0 && probe.wake>=0 && probe.notification>=0);
    struct md_resource_wakeup *wakeup=NULL;
    CHECK(!md_resource_wakeup_create(probe.wake,&wakeup));
    struct md_fs_statistics previous={0},statistics={0};
    struct md_filesystem fs={.store=store,.statistics=&previous,.wakeup=wakeup};
    struct md_fs_work_source work={.fd=probe.wake,.context=&probe,.ready=loop_ready,
        .notification_fd=loop_notification_fd,.notification=loop_notification,
        .prepare_wait=loop_prepare,.paused=loop_paused};
    struct md_fs_service *service=NULL;
    CHECK(md_fs_service_open(&fs,listener,stop,100,&statistics,&work,&service)==-EINVAL);
    CHECK(!service && !fs.cursors && fs.wakeup==wakeup && fs.statistics==&previous);
    int listening=-1; socklen_t length=sizeof(listening);
    CHECK(!getsockopt(listener,SOL_SOCKET,SO_ACCEPTCONN,&listening,&length) && !listening);
    work.wakeup=wakeup;
    for (unsigned missing=0;missing<4;++missing) {
        struct md_fs_work_source invalid=work;
        if (missing==0) invalid.ready=NULL;
        if (missing==1) invalid.fd=-1;
        if (missing==2) invalid.notification=NULL;
        if (missing==3) invalid.notification_fd=NULL;
        CHECK(md_fs_service_open(&fs,listener,stop,100,&statistics,&invalid,&service)==-EINVAL);
        CHECK(!service && !fs.cursors && fs.wakeup==wakeup && fs.statistics==&previous);
        CHECK(!getsockopt(listener,SOL_SOCKET,SO_ACCEPTCONN,&listening,&length) && !listening);
    }
    CHECK(md_fs_service_open(&fs,stop,stop,100,&statistics,&work,&service)==-ENOTSOCK);
    CHECK(!service && !fs.cursors && fs.wakeup==wakeup && fs.statistics==&previous);
    CHECK(!md_fs_service_open(&fs,listener,stop,100,&statistics,&work,&service));
    CHECK(!getsockopt(listener,SOL_SOCKET,SO_ACCEPTCONN,&listening,&length) && listening);
    CHECK(fs.cursors && fs.statistics==&statistics && fs.wakeup==wakeup);
    struct md_fs_service_poll wait;
    CHECK(!md_fs_service_prepare(service,&wait) && wait.count>2 && wait.deadline==INT64_MAX);
    CHECK(probe.preparations==1 && !probe.ready && !probe.notices && !probe.retries);
    int notification=probe.notification;
    probe.notification=-1;
    probe.shared=1;
    CHECK(!md_fs_service_prepare(service,&wait) && wait.deadline==INT64_MAX);
    CHECK(!poll(wait.fds,wait.count,0) && !md_fs_service_dispatch(service));
    CHECK(!probe.notices && !probe.retries);
    probe.notification=notification;
    CHECK(!md_fs_service_prepare(service,&wait));
    CHECK(!wait.deadline);
    CHECK(poll(wait.fds,wait.count,0)>=0 && !md_fs_service_dispatch(service));
    CHECK(probe.retries==1 && !probe.ready && !probe.notices);
    probe.shared=0; loop_signal(probe.wake); loop_signal(probe.notification);
    CHECK(!md_fs_service_prepare(service,&wait));
    CHECK(poll(wait.fds,wait.count,0)>=2 && !md_fs_service_dispatch(service));
    CHECK(probe.ready==1 && probe.notices==1 && probe.retries==2);
    CHECK(probe.count==2 && !memcmp(probe.order,"wn",2));
    probe.paused=1; loop_signal(probe.notification);
    CHECK(!md_fs_service_prepare(service,&wait) && wait.count==2 && wait.deadline==INT64_MAX);
    CHECK(poll(wait.fds,wait.count,0)==0 && !md_fs_service_dispatch(service));
    CHECK(probe.ready==1 && probe.notices==1 && probe.retries==2);
    loop_signal(probe.wake);
    CHECK(!md_fs_service_prepare(service,&wait));
    CHECK(poll(wait.fds,wait.count,0)==1 && !md_fs_service_dispatch(service));
    CHECK(probe.ready==2 && probe.notices==1 && probe.retries==2);
    probe.paused=0;
    CHECK(!md_fs_service_prepare(service,&wait));
    CHECK(poll(wait.fds,wait.count,0)>=1 && !md_fs_service_dispatch(service));
    CHECK(probe.notices==2 && probe.count==4 && !memcmp(probe.order,"wnwn",4));
    for (probe.paused=0;probe.paused<=1;++probe.paused) {
        loop_signal(stop); loop_signal(probe.wake); loop_signal(probe.notification);
        CHECK(!md_fs_service_prepare(service,&wait));
        CHECK(poll(wait.fds,wait.count,0)>=2 && md_fs_service_dispatch(service)==1);
        CHECK(probe.ready==2 && probe.notices==2);
    }
    md_fs_service_close(service);
    CHECK(!fs.cursors && fs.wakeup==wakeup && fs.statistics==&previous);
    CHECK(fcntl(listener,F_GETFD)>=0 && fcntl(stop,F_GETFD)>=0);
    CHECK(!md_fs_service_open(&fs,listener,stop,100,NULL,NULL,&service));
    CHECK(!md_fs_service_prepare(service,&wait));
    CHECK(poll(wait.fds,wait.count,0)>=1 && md_fs_service_dispatch(service)==1);
    md_fs_service_close(service); md_fs_service_close(NULL);
    peer_deadline(&fs,listener,endpoint);
    CHECK(!fs.cursors && fs.wakeup==wakeup && fs.statistics==&previous);
    md_resource_wakeup_release(wakeup);
    close(listener); close(stop); close(probe.wake); close(probe.notification);
    md_inode_store_close(store);
    CHECK(md_test_open_fds()==before);
    puts("PASS filesystem loop lifecycle: readiness order, shared work, pause, stop priority and borrowed resources");
}
static void transport_contract(void) {
    directory_cookie_reply();
    deferred_reply();
    for (enum reply_fault fault = UNEXPECTED_FD; fault < REPLY_FAULT_COUNT; fault++) {
        printf("Checking RPC reply fault %u/%u\n", fault+1, REPLY_FAULT_COUNT);
        faulty_reply(fault);
    }
    struct md_fs_request q = {.operation=MD_FS_STAT, .directory={-1,-1}, .path={"/",NULL}};
    struct md_fs_response result;
    CHECK(md_fs_call("md-fs-lab-not-listening", 100, &q, &result) == -ECONNREFUSED
        && result.delivery == MD_FS_NOT_SENT);
    puts("PASS transport failure/timeout classification and malformed-reply FD cleanup");
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc==4 && !strcmp(argv[1],"--service-entry")) {
        md_test_prepare_fd_transfer();
        service_entry(argv[2],argv[3]); return 0;
    }
    if (argc==2 && !strcmp(argv[1],"--directory-cursor")) {
        provider_directory_cursor(); return 0;
    }
    if (argc==3 && (!strcmp(argv[1],"--shared-readers") || !strcmp(argv[1],"--cursor-confirmation")
            || !strcmp(argv[1],"--peer-metadata") || !strcmp(argv[1],"--cold-peer")
            || !strcmp(argv[1],"--submission") || !strcmp(argv[1],"--accept-backlog") || !strcmp(argv[1],"--listener"))) {
        CHECK(argv[2][0]=='/' && strlen(argv[2])<sizeof(root)); strcpy(root,argv[2]);
        CHECK(!mkdir(root,0700)); md_test_prepare_fd_transfer();
        if (!strcmp(argv[1],"--shared-readers")) shared_directory_readers();
        else if (!strcmp(argv[1],"--submission")) submitted_request();
        else if (!strcmp(argv[1],"--accept-backlog")) pending_connection();
        else if (!strcmp(argv[1],"--listener")) service_lifecycle();
        else if (!strcmp(argv[1],"--peer-metadata") || !strcmp(argv[1],"--cold-peer"))
            peer_transport(!strcmp(argv[1],"--cold-peer"));
        else cursor_confirmation();
        return 0;
    }
    if (argc==2 && (!strcmp(argv[1],"--reply-framing") || !strcmp(argv[1],"--transport"))) {
        md_test_prepare_fd_transfer();
        reply_framing();
        if (!strcmp(argv[1],"--transport")) transport_contract();
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "stress")) {
        CHECK(argv[2][0] == '/' && strlen(argv[2]) < sizeof(root)); strcpy(root, argv[2]);
        CHECK(mkdir(root, 0700) == 0);
        descriptor_stress(100000); return 0;
    }
    if (argc==4 && !strcmp(argv[1],"directory-child")) {
        struct md_fs_response r=directory_call(argv[2],atoi(argv[3]),MD_FS_GETDENTS,24,0,0,0);
        entry(&r,"f",DT_REG); return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "child")) {
        int fd = atoi(argv[3]);
        struct md_fs_response r = call(argv[2], MD_FS_FSTAT, fd, NULL, -1, NULL, 0, 0, 0);
        CHECK(!r.result.info.links && r.result.info.size == 4096); char text[6];
        CHECK(pread(fd, text, sizeof(text), 0) == 6 && !memcmp(text, "mapped", 6)); close(fd); return 0;
    }
    CHECK(argc == 2 && argv[1][0] == '/' && strlen(argv[1]) < sizeof(root)); strcpy(root, argv[1]);
    CHECK(mkdir(root, 0700) == 0);
    md_test_prepare_fd_transfer();
    task_paths();
    service_lifecycle();
    request_contract(); result_contract(); engine_buffers(); value_transport(); peer_transport(1); submitted_request();
    captured_authentication(); exchange_retirement(); transport_contract(); pending_connection();
    semantics(argv[0]); directories(argv[0]); shared_directory_readers(); lost_directory_reply(); concurrent(); contention(); reentrant(); malformed(); idle(); lost_reply();
    reply_lifetime(); watch_delivery(); descriptor_stress(1000);
    puts("PASS filesystem service fixture (explicit RPC, not guest syscall integration)");
    return 0;
}
