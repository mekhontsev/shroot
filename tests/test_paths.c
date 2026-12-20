#define _GNU_SOURCE
#include "fs.h"
#include "file_open.h"
#include "host_open.h"
#include "kernel_clone.h"
#include "proc_paths.h"
#include "raw.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void expect(struct md_fs *g, const char *path, int follow, const char *suffix) {
    char actual[PATH_MAX], wanted[PATH_MAX];
    assert(!md_fs_resolve(g, AT_FDCWD, path, follow, actual));
    snprintf(wanted, sizeof(wanted), "%s%s", g->root, suffix);
    assert(!strcmp(actual, wanted));
}

static void link_boundaries(struct md_fs *g) {
    char path[PATH_MAX+1], actual[PATH_MAX];
    memset(path, '/', sizeof(path));
    path[PATH_MAX] = 0;
    assert(md_fs_resolve(g, AT_FDCWD, path, MD_PATH_FOLLOW, actual) == -ENAMETOOLONG);
    path[PATH_MAX-1] = 0;
    expect(g, path, MD_PATH_FOLLOW, "/");
    assert(!symlink("/etc/sub", "s"));
    /* A target plus the still-unresolved suffix must fit, including the NUL. */
    memcpy(path, "/s", 2);
    size_t end = PATH_MAX-1 - (strlen("/etc/sub")-2);
    path[end] = 0;
    expect(g, path, MD_PATH_FOLLOW, "/etc/sub");
    path[end] = '/'; path[end+1] = 0;
    assert(md_fs_resolve(g, AT_FDCWD, path, MD_PATH_FOLLOW, actual) == -ENAMETOOLONG);
    assert(!symlink("s", "chain"));
    expect(g, "/chain///../value", MD_PATH_FOLLOW, "/etc/value");
    expect(g, "/chain///..///", MD_PATH_ENTRY, "/etc/sub/..///");
    assert(!symlink(".", "dot"));
    strcpy(path, "/");
    for (unsigned i=0; i<40; ++i) strcat(path, "dot/");
    expect(g, path, MD_PATH_FOLLOW, "/");
    strcat(path, "dot");
    assert(md_fs_resolve(g, AT_FDCWD, path, MD_PATH_FOLLOW, actual) == -ELOOP);
    expect(g, path, MD_PATH_NOFOLLOW, "/dot");
    memset(path+1, 'a', NAME_MAX+1);
    path[NAME_MAX+2] = 0;
    assert(md_fs_resolve(g, AT_FDCWD, path, MD_PATH_NOFOLLOW, actual) == -ENAMETOOLONG);
}

struct local_table {
    struct md_fs *fs;
    int slot, replacement, reopened;
    char path[PATH_MAX];
};
static int local_lookup(void *arg) {
    struct local_table *c=arg;
    assert(RAW3(dup3,c->replacement,c->slot,O_CLOEXEC)==c->slot);
    assert(!md_fs_resolve(c->fs,c->slot,"value",MD_PATH_FOLLOW,c->path));
    assert(!md_host_chmod_fd(c->slot,0750));
    int copy=md_open_pinned(c->slot,O_RDONLY|O_DIRECTORY);
    struct stat expected,actual;
    assert(copy>=0 && !RAW2(fstat,c->slot,&expected) && !RAW2(fstat,copy,&actual));
    c->reopened=expected.st_ino==actual.st_ino && expected.st_dev==actual.st_dev;
    return 0;
}
static void private_slot(struct md_fs *fs,int directory) {
    struct local_table c={.fs=fs,.slot=directory,.replacement=openat(directory,"sub",O_PATH|O_DIRECTORY)};
    assert(c.replacement>=0 && !fchmod(directory,0700));
    md_test_private_files(local_lookup,&c);
    struct stat leader,thread;
    assert(!fstat(directory,&leader) && !fstat(c.replacement,&thread));
    if ((leader.st_mode&0777)!=0700 || (thread.st_mode&0777)!=0750 || !c.reopened)
        fprintf(stderr,"private fd: leader=%o thread=%o reopened=%d path=%s\n",
            leader.st_mode&0777,thread.st_mode&0777,c.reopened,c.path);
    assert(c.reopened);
    assert((leader.st_mode&0777)==0700 && (thread.st_mode&0777)==0750);
    char guest[PATH_MAX];
    assert(!md_fs_guest(fs,c.path,guest) && !strcmp(guest,"/etc/sub/value"));
    close(c.replacement);
}
static void descriptor_names(void) {
    const char expected[]="/proc/42/fd/900/file";
    char buffer[sizeof(expected)];
    assert(!md_descriptor_at(buffer,sizeof(buffer),42,900,"file") && !strcmp(buffer,expected));
    assert(md_descriptor_at(buffer,sizeof(buffer)-1,42,900,"file")==-ENAMETOOLONG);
    assert(!md_descriptor_at(buffer,sizeof(buffer),42,900,"") && !strcmp(buffer,"/proc/42/fd/900"));
    assert(md_descriptor_at(buffer,1,42,900,"")==-ENAMETOOLONG);
    char large[64];
    assert(!md_descriptor_at(large,sizeof(large),0,INT_MAX,"item"));
    assert(!strcmp(large,"/proc/thread-self/fd/2147483647/item"));
}
static void network_paths(void) {
    const char *tables[]={"tcp","tcp6","udp","udp6","if_inet6","route","ipv6_route"};
    _Static_assert(sizeof(tables)/sizeof(*tables)==MD_PROC_NET_ROUTE6-MD_PROC_NET_TCP+1,"network tables");
    for (unsigned i=0;i<sizeof(tables)/sizeof(*tables);++i) {
        char path[64];
        snprintf(path,sizeof(path),"/proc/net/%s",tables[i]);
        assert(md_proc_path(path).kind==MD_PROC_NET_TCP+i);
        snprintf(path,sizeof(path),"/proc/self/net//./%s/tail",tables[i]);
        struct md_proc_path p=md_proc_path_for(path,42,42);
        assert(p.kind==MD_PROC_NET_TCP+i && p.tail && !strcmp(p.tail,"/tail"));
    }
    unsigned seen[MD_NET_PARAMETER_COUNT]={0};
    for (const struct md_proc_net_branch *b=md_proc_net_branches;b->name;++b)
        for (int scoped=0;scoped<=1;++scoped) {
            const struct md_proc_net_leaf *leaf=scoped ? b->interface : b->global;
            for (;leaf && leaf->name;++leaf) {
                char path[128];
                int n=snprintf(path,sizeof(path),"/proc/sys/net/%s/%s%s/tail",b->name,
                    scoped ? "conf//lo/./" : "",leaf->name);
                assert(n>0 && (size_t)n<sizeof(path));
                struct md_proc_path p=md_proc_path(path);
                assert(md_proc_network_sysctl(p.kind) && md_proc_network_parameter(p.kind)==leaf->parameter);
                assert(md_proc_network_interface(p.kind)==scoped && !strcmp(p.interface,scoped ? "lo" : ""));
                assert(p.tail==path+p.anchor_length && !strcmp(p.tail,"/tail"));
                assert(leaf->parameter<MD_NET_PARAMETER_COUNT && !seen[leaf->parameter]++);
            }
        }
    for (unsigned i=0;i<MD_NET_PARAMETER_COUNT;++i) assert(seen[i]);
    assert(md_proc_path("/proc/sys/net/ipv6/conf/abcdefghijklmnop/mtu").kind==MD_PROC_NONE);
    assert(md_proc_path("/proc/sys/net/ipv4/conf/lo/ip_forward").kind==MD_PROC_NONE);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    struct md_fs g = {0};
    assert(realpath(argv[1], g.root));
    assert(!chdir(g.root));
    assert(md_host_path("/dev/null") && md_host_path("//./dev/./null"));
    assert(md_host_path("/dev/shmallow") && !md_host_path("/dev/shm"));
    assert(!md_host_path("//dev/./shm/file") && md_host_path("/proc/self"));
    assert(!md_host_path("/process") && !md_host_path("relative"));
    assert(md_proc_path("/proc/self/fd/0").kind == MD_PROC_FD);
    struct md_proc_path leader=md_proc_path_for("/proc/self/fd/9",43,42);
    struct md_proc_path thread=md_proc_path_for("/proc/thread-self/fd/9",43,42);
    assert(leader.kind==MD_PROC_FOREIGN && leader.process==42 && leader.descriptor==9);
    assert(thread.kind==MD_PROC_FD && thread.process==43 && thread.descriptor==9);
    assert(md_proc_target_kind(&leader)==thread.kind && md_proc_path_anchor(thread.kind));
    assert(md_proc_path("/proc/cmdline").kind == MD_PROC_KERNEL_CMDLINE);
    assert(md_proc_path("//proc/./cmdline").kind == MD_PROC_KERNEL_CMDLINE);
    assert(md_proc_path("/proc/self/cmdline").kind == MD_PROC_CMDLINE);
    assert(md_proc_path("/proc/cmdline-other").kind == MD_PROC_NONE);
    assert(md_proc_path("/proc/cgroups").kind==MD_PROC_CGROUPS);
    assert(md_proc_path("/proc/self/cgroup").kind==MD_PROC_CGROUP);
    assert(md_proc_path("/proc/self/cgroups").kind==MD_PROC_NONE);
    assert(md_proc_path("/proc/cgroup").kind==MD_PROC_NONE);
    struct md_proc_path policy=md_proc_path("/proc/sys/kernel/keys/root_maxbytes");
    struct md_proc_path other=md_proc_path("/proc/sys/kernel//./keys/./root_maxbytes/tail");
    assert(policy.kind==MD_PROC_KERNEL_POLICY && other.kind==policy.kind);
    assert(other.parameter==policy.parameter && !strcmp(other.tail,"/tail"));
    assert(md_proc_path("/proc/sys/kernel/keys/root_maxbytesx").kind==MD_PROC_NONE);
    assert(md_proc_regular(MD_PROC_KERNEL_CMDLINE));
    assert(md_proc_path("/proc/mounts").ordinary_link);
    assert(md_proc_path("/proc/net").ordinary_link);
    assert(!md_proc_path("/proc/self/mounts").ordinary_link);
    assert(!md_proc_path("/proc/net/route").ordinary_link);
    network_paths();
    descriptor_names();
    assert(md_proc_path("/proc/self/fd/00").kind == MD_PROC_NONE);
    assert(md_proc_path("/proc/thread-self/fd/012").kind == MD_PROC_NONE);
    assert(md_proc_path("/dev/fd/01").kind == MD_PROC_NONE);
    assert(md_proc_path("/proc/01/cwd").kind == MD_PROC_NONE);
    assert(md_proc_path("/proc/0/cwd").kind == MD_PROC_NONE);
    assert(md_proc_path("/proc/self/task/0/status").kind == MD_PROC_NONE);
    assert(md_proc_path("/proc/self/fd/2147483648").kind == MD_PROC_NONE);
    assert(md_proc_path_for("/proc/thread-self/task/42/fd/0",42,42).kind == MD_PROC_NONE);
    assert(md_proc_path_for("/proc/thread-self/task/43/fd/0",43,42).kind == MD_PROC_NONE);
    char thread_path[128], wanted_thread_path[128];
    assert(!md_proc_task_path("/proc/thread-self/fd/0",thread_path,sizeof(thread_path)));
    snprintf(wanted_thread_path,sizeof(wanted_thread_path),"/proc/%d/task/%d/fd/0",getpid(),gettid());
    assert(!strcmp(thread_path,wanted_thread_path));
    assert(!mkdir("dev", 0700) && !mkdir("dev/shm", 0700));
    expect(&g, "/dev/shm/value", 1, "/dev/shm/value");
    assert(!mkdir("etc", 0700));
    assert(!mkdir("etc/sub", 0700));
    int fd = open("etc/value", O_CREAT | O_WRONLY, 0600);
    assert(fd >= 0);
    close(fd);
    assert(!symlink("/etc/value", "absolute"));
    assert(!symlink("etc/sub", "relative"));
    assert(!symlink("loop", "loop"));
    link_boundaries(&g);
    expect(&g, "/absolute", 1, "/etc/value");
    expect(&g, "/absolute", 0, "/absolute");
    expect(&g, "/relative/../value", 1, "/etc/value");
    expect(&g, "/../../etc/value", 1, "/etc/value");
    expect(&g, "/etc/new", 1, "/etc/new");
    expect(&g, "/etc/new/", 0, "/etc/new/");
    expect(&g, "/etc/sub/", MD_PATH_ENTRY, "/etc/sub/");
    expect(&g, "/etc/sub/.", MD_PATH_ENTRY, "/etc/sub/.");
    expect(&g, "/relative/", MD_PATH_ENTRY, "/relative/");
    expect(&g, "/relative/../sub/", MD_PATH_ENTRY, "/etc/sub/");
    expect(&g, "etc/./sub/../value", 1, "/etc/value");
    char actual[PATH_MAX];
    assert(md_fs_resolve(&g, AT_FDCWD, "/loop", 1, actual) == -ELOOP);
    assert(md_fs_resolve(&g, AT_FDCWD, "", 1, actual) == -ENOENT);
    assert(md_fs_resolve(&g, AT_FDCWD, "/missing/../etc", 1, actual) == -ENOENT);
    assert(md_fs_resolve(&g, AT_FDCWD, "/etc/value/..", 1, actual) == -ENOTDIR);
    assert(md_fs_resolve(&g, AT_FDCWD, "/etc/value/", 0, actual) == -ENOTDIR);
    fd = open("etc", O_RDONLY | O_DIRECTORY);
    assert(fd >= 0);
    assert(!md_fs_resolve(&g, fd, "value", 1, actual));
    assert(strstr(actual, "/etc/value"));
    size_t size=strlen(g.root)+sizeof("/etc");
    assert(!md_host_fd_name(fd,actual,size) && strlen(actual)==size-1);
    assert(!strcmp(actual+strlen(g.root),"/etc"));
    assert(md_host_fd_name(fd,actual,size-1)==-ENAMETOOLONG);
    private_slot(&g,fd);
    close(fd);
    fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    assert(fd >= 0);
    assert(md_fs_resolve(&g, fd, "value", 1, actual) == -EXDEV);
    close(fd);
    assert(md_fs_guest(&g, "/outside", actual) == -EXDEV);
    char sibling[PATH_MAX];
    assert(snprintf(sibling, sizeof(sibling), "%s-other/file", g.root) < (int)sizeof(sibling));
    assert(md_fs_guest(&g, sibling, actual) == -EXDEV);
    puts("PASS path resolution: symlinks, dirfd, dotdot, missing paths, outside descriptors");
    return 0;
}
