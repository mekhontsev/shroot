#define _GNU_SOURCE
#include "provider_tree.h"
#include "private_tree.h"
#include "directory_record.h"
#include "test_fd_capacity.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "procfs_view.h"
#include "network_namespace.h"
#include "device_tree.h"
#include "fuse_device.h"
#include "kmsg_device.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/magic.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static _Thread_local unsigned long reads;
static _Thread_local int mknod_error;
static _Thread_local unsigned mknods;
int __real_mknodat(int,const char *,mode_t,dev_t);
int __wrap_mknodat(int dir,const char *path,mode_t mode,dev_t dev) {
    ++mknods;
    if (mknod_error) { errno=mknod_error; return -1; }
    return __real_mknodat(dir,path,mode,dev);
}
struct dirent *__real_readdir(DIR *);
struct dirent *__wrap_readdir(DIR *dir) {
    ++reads; return __real_readdir(dir);
}
static int visible(const char *path) { return !strstr(path,"hidden"); }
static const struct md_provider_tree_ops ops={.lower_visible=visible,.filesystem=TMPFS_MAGIC};
static void touch(int parent,const char *name) {
    int fd=openat(parent,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(fd>=0 && !close(fd));
}
static unsigned scan_projection(struct md_provider_tree *tree,int fd,size_t capacity,int host) {
    char data[4096]; unsigned count=0,seen[1024]={0};
    assert(capacity<=sizeof(data));
    for (;;) {
        ssize_t n=host ? md_provider_tree_read_directory(tree,fd,"/",MD_PROVIDER_LOWER,data,capacity)
            : md_provider_tree_getdents(tree,fd,data,capacity); assert(n>=0);
        if (!n) break;
        for (size_t at=0;at<(size_t)n;) {
            struct md_directory_entry entry;
            assert(md_directory_record_read(data+at,(size_t)n-at,&entry));
            const char *name=data+at+offsetof(struct md_directory_entry,name);
            assert(strcmp(name,".shroot-transient") && !strstr(name,"hidden"));
            assert(!host || strcmp(name,"private-only"));
            unsigned index;
            if (sscanf(name,"item-%u",&index)==1) {
                assert(index<1024 && !seen[index]++); ++count;
            }
            at+=entry.size;
        }
    }
    return count;
}
static unsigned scan(struct md_provider_tree *tree,int fd,size_t capacity) {
    return scan_projection(tree,fd,capacity,0);
}
static void check_eof(struct md_provider_tree *tree,int fd,int host) {
    unsigned long before=reads;
    char data[96];
    for (int i=0;i<3;++i) {
        ssize_t n=host ? md_provider_tree_read_directory(tree,fd,"/",MD_PROVIDER_LOWER,data,sizeof(data))
            : md_provider_tree_getdents(tree,fd,data,sizeof(data));
        assert(!n);
    }
    assert(reads-before==3);
}
static void interleaved_reads(struct md_provider_tree *tree,int fd) {
    int peer=openat(fd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(peer>=0 && !lseek(fd,0,SEEK_SET));
    char data[192];
    unsigned long before=reads;
    ssize_t a,b;
    do {
        a=md_provider_tree_getdents(tree,fd,data,96);
        b=md_provider_tree_getdents(tree,peer,data,sizeof(data));
        assert(a>=0 && b>=0);
        if (!b) break;
    } while (a);
    while ((a=md_provider_tree_getdents(tree,fd,data,96))>0) {}
    assert(!a && !b && lseek(fd,0,SEEK_CUR)==lseek(peer,0,SEEK_CUR));
    printf("PROVIDER_DIRECTORY interleaved=2 reads=%lu\n",reads-before);
    fflush(stdout);
    assert(reads-before<4096);
    /* A busy projection must not evict a different directory's position. */
    assert(!lseek(peer,0,SEEK_SET) && !lseek(fd,0,SEEK_SET));
    for (int i=0;i<24;++i) assert(md_provider_tree_read_directory(tree,peer,"/",MD_PROVIDER_LOWER,data,96)>0);
    for (int i=0;i<48;++i) assert(md_provider_tree_getdents(tree,fd,data,96)>0);
    before=reads;
    assert(md_provider_tree_read_directory(tree,peer,"/",MD_PROVIDER_LOWER,data,96)>0 && reads-before<=6);
    assert(!close(peer));
}
static void descriptor_budget(struct md_provider_tree *tree,int fd) {
    /* Each active layer needs one independent cursor, not another dup for DIR. */
    struct rlimit saved;
    assert(!getrlimit(RLIMIT_NOFILE,&saved));
    char page[128];
    struct rlimit limit=saved;
    limit.rlim_cur=0;
    assert(!setrlimit(RLIMIT_NOFILE,&limit));
    assert(md_provider_tree_getdents(tree,fd,page,sizeof(page))==-EMFILE);
    assert(!lseek(fd,0,SEEK_CUR));
    assert(!setrlimit(RLIMIT_NOFILE,&saved));
    int probes[2];
    struct md_test_fd_capacity capacity=md_test_fd_hold(probes,2);
    assert(!close(probes[0]));
    assert(md_provider_tree_getdents(tree,fd,page,sizeof(page))==-EMFILE);
    assert(!lseek(fd,0,SEEK_CUR));
    assert(md_provider_tree_read_directory(tree,fd,"/",MD_PROVIDER_LOWER,page,sizeof(page))>0);
    assert(!lseek(fd,0,SEEK_SET));
    assert(!close(probes[1]));
    assert(md_provider_tree_getdents(tree,fd,page,sizeof(page))>0);
    md_test_fd_restore(capacity);
    assert(!lseek(fd,0,SEEK_SET));
}
static void typed_directory(int parent) {
    /* A partial set of controls is not a transferable device tree. */
    struct md_provider_tree *partial=md_device_tree_new(parent,0); assert(partial);
    struct md_control_file kmsg;
    assert(!md_kmsg_device_node(&kmsg) && !md_device_tree_publish(partial,"kmsg",kmsg));
    md_control_file_release(kmsg);
    assert(!md_device_tree_portable(partial));
    md_provider_tree_release(partial);
    struct md_provider_tree *tree=md_device_tree_new(parent,0); assert(tree);
    struct md_control_file fuse;
    struct stat expected;
    assert(!md_fuse_device_node(&fuse) && !fuse.ops->stat(fuse.context,&expected));
    assert(!md_device_tree_populate(tree,(struct md_control_file){0}));
    assert(md_device_tree_portable(tree));
    md_control_file_release(fuse);
    struct md_provider_tree *imported=md_device_tree_import(md_provider_tree_root(tree));
    assert(imported && md_device_tree_portable(imported));
    md_provider_tree_release(tree); tree=imported;
    int fd=openat(md_provider_tree_root(tree),".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd>=0);
    struct md_test_fd_capacity capacity=md_test_fd_slots(1);
    char page[4096];
    ssize_t n=md_provider_tree_read_directory(tree,fd,"/",MD_PROVIDER_UPPER,page,sizeof(page));
    md_test_fd_restore(capacity);
    assert(n>0);
    unsigned seen=0;
    for (size_t at=0;at<(size_t)n;) {
        struct md_directory_entry entry;
        assert(md_directory_record_read(page+at,(size_t)n-at,&entry));
        if (!strcmp(page+at+offsetof(struct md_directory_entry,name),"fuse")) {
            assert(entry.type==DT_CHR && entry.inode==expected.st_ino);
            ++seen;
        }
        at+=entry.size;
    }
    assert(seen==1 && !close(fd));
    assert(md_device_tree_remove(tree,"fuse")==1 && !md_device_tree_portable(tree));
    md_provider_tree_release(tree);
}
static void *independent_scan(void *data) {
    struct md_provider_tree *tree=data;
    int fd=openat(md_provider_tree_root(tree),".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(fd>=0);
    assert(scan(tree,fd,96)==1024 && !close(fd)); return NULL;
}
static void placeholder(int upper) {
    const mode_t types[]={S_IFREG,S_IFDIR,S_IFLNK};
    for (unsigned i=0;i<3;++i) {
        struct stat st,after;
        assert(!md_private_carrier(upper,"carrier",types[i],"no-target",&st));
        assert((st.st_mode&S_IFMT)==types[i]);
        for (unsigned j=0;j<3;++j) {
            assert(md_private_carrier(upper,"carrier",types[j],"no-target",&after)==-EEXIST);
            assert(!fstatat(upper,"carrier",&after,AT_SYMLINK_NOFOLLOW));
            assert(st.st_ino==after.st_ino && st.st_dev==after.st_dev && st.st_mode==after.st_mode);
        }
        assert(!unlinkat(upper,"carrier",types[i]==S_IFDIR ? AT_REMOVEDIR : 0));
    }
    assert(md_provider_placeholder(upper,"empty",S_IFDIR|0700)==-EINVAL);
    assert(!md_provider_placeholder(upper,"empty",0000));
    struct stat empty;
    assert(!fstatat(upper,"empty",&empty,AT_SYMLINK_NOFOLLOW) && S_ISREG(empty.st_mode)
        && !(empty.st_mode&07777) && !empty.st_size);
    assert(md_provider_placeholder(upper,"empty",0600)==-EEXIST);
    assert(!symlinkat("untouched",upper,"alias"));
    assert(md_provider_placeholder(upper,"alias",0600)==-EEXIST);
    assert(fstatat(upper,"untouched",&empty,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);
    assert(!unlinkat(upper,"alias",0) && !unlinkat(upper,"empty",0));
}
static void retained_proc_directories(int parent) {
    int lower=open("/proc",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(lower>=0);
    struct md_view_mount mount={.backing=MD_MOUNT_PROC,
        .provider=md_procfs_tree_new(parent,lower,&(struct md_procfs_policy){0})};
    assert(mount.provider && !close(lower));
    struct md_inode_store store={0};
    struct md_filesystem fs={.store=&store};
    int gate[2]; assert(!pipe(gate));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(gate[1]); char byte;
        /* EVENT_WAIT: parent closes the pipe after reading the live directories. */
        _exit(read(gate[0],&byte,1)==0 ? 0 : 1);
    }
    close(gate[0]);
    int fds[4]; struct md_fs_anchor pins[4]={0}; char data[4096],paths[4][80];
    for (unsigned i=0;i<4;++i) {
        char *path=paths[i];
        const char *leaf=i&1 ? "fdinfo" : "fd";
        if (i<2) snprintf(path,sizeof(paths[i]),"/proc/%d/%s",pid,leaf);
        else snprintf(path,sizeof(paths[i]),"/proc/%d/task/%d/%s",pid,pid,leaf);
        fds[i]=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(fds[i]>=0);
        struct stat st;
        assert(!fstat(fds[i],&st));
        pins[i]=(struct md_fs_anchor){.fd=open(path,O_PATH|O_CLOEXEC|O_DIRECTORY),.kind=S_IFDIR,
            .mount=&mount,.device=st.st_dev,.inode=st.st_ino};
        assert(pins[i].fd>=0 && !md_fs_anchor_check_fd(&pins[i],fds[i]));
        assert(md_procfs_getdents(&fs,&mount,fds[i],data,sizeof(data))>0);
    }
    close(gate[1]); int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    for (unsigned i=0;i<4;++i) {
        assert(!md_fs_anchor_check_fd(&pins[i],fds[i]));
        assert(md_fs_anchor_check_fd(&pins[i^1],fds[i])==-ESTALE);
        char link[64];
        snprintf(link,sizeof(link),"/proc/self/fd/%d",fds[i]);
        ssize_t n=readlink(link,data,sizeof(data)-1);
        assert(n>0 && (size_t)n<sizeof(data));
        data[n]=0;
        size_t length=strlen(paths[i]);
        assert(!strncmp(data,paths[i],length) && (!data[length] || !strcmp(data+length," (deleted)")));
        assert(!lseek(fds[i],0,SEEK_SET));
        assert(md_procfs_getdents(&fs,&mount,fds[i],data,sizeof(data))==-ENOENT);
    }
    for (unsigned i=0;i<4;++i) assert(!close(fds[i]) && !close(pins[i].fd));
    md_provider_tree_release(mount.provider);
}
static int proc_child(struct md_filesystem *fs,struct md_view_mount *mount,int parent,const char *name) {
    struct stat st,metadata;
    assert(!fstat(parent,&st));
    return md_procfs_step(fs,NULL,mount,parent,&st,name,"",1,0,&metadata,NULL);
}
static void network_directories(int parent,int lower) {
    struct md_view_mount mount={.backing=MD_MOUNT_PROC,
        .provider=md_procfs_tree_new(parent,lower,&(struct md_procfs_policy){0})};
    assert(mount.provider);
    int root=md_provider_tree_root(mount.provider);
    assert(!mkdirat(root,"sys",0755) && !mkdirat(root,"sys/net",0755));
    int fd=openat(root,"sys/net",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    struct md_inode_store store={0};
    struct md_task_snapshot task={.network=md_network_namespace_new(NULL,MD_NETWORK_PRIVATE)};
    struct md_filesystem fs={.store=&store,.actor=&task};
    assert(fd>=0 && task.network);
    char data[4096];
    for (unsigned i=0;i<2;++i) {
        const char *family=i ? "ipv6" : "ipv4";
        const char *setting=i ? "forwarding" : "route_localnet";
        int ip=proc_child(&fs,&mount,fd,family); assert(ip>=0);
        int conf=proc_child(&fs,&mount,ip,"conf"); assert(conf>=0);
        assert(proc_child(&fs,&mount,conf,"absent")==-ENOENT);
        int loop=proc_child(&fs,&mount,conf,"lo"); assert(loop>=0);
        int control=proc_child(&fs,&mount,loop,setting);
        assert(control>=0 && !close(control));
        int dir=openat(loop,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(dir>=0);
        mknod_error=EIO;
        assert(md_procfs_getdents(&fs,&mount,dir,data,sizeof(data))==-EIO);
        assert(!lseek(dir,0,SEEK_CUR));
        mknod_error=0;
        assert(md_procfs_getdents(&fs,&mount,dir,data,sizeof(data))>0);
        assert(!lseek(dir,0,SEEK_SET));
        mknods=0;
        mknod_error=EIO;
        assert(md_procfs_getdents(&fs,&mount,dir,data,sizeof(data))>0);
        int again=proc_child(&fs,&mount,fd,family);
        assert(again>=0 && !close(again));
        again=proc_child(&fs,&mount,conf,"lo");
        assert(again>=0 && !close(again));
        assert(!mknods);
        mknod_error=0;
        assert(!close(dir) && !close(loop) && !close(conf) && !close(ip));
    }
    assert(md_procfs_getdents(&fs,&mount,fd,data,sizeof(data))>0);
    assert(!lseek(fd,0,SEEK_SET));
    mknods=0;
    assert(md_procfs_getdents(&fs,&mount,fd,data,sizeof(data))>0 && !mknods);
    struct md_network_namespace *private=task.network;
    task.network=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    assert(task.network);
    int conf=openat(root,"sys/net/ipv4/conf",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(conf>=0 && md_procfs_getdents(&fs,&mount,conf,data,sizeof(data))>0);
    int eth=proc_child(&fs,&mount,conf,"eth0"); assert(eth>=0 && !close(eth));
    md_network_namespace_release(task.network);
    task.network=private;
    assert(!lseek(conf,0,SEEK_SET));
    ssize_t n=md_procfs_getdents(&fs,&mount,conf,data,sizeof(data));
    assert(n>0 && !memmem(data,(size_t)n,"eth0",5));
    assert(proc_child(&fs,&mount,conf,"eth0")==-ENOENT && !close(conf));
    fs.actor=NULL;
    assert(proc_child(&fs,&mount,fd,"ipv4")==-ENOENT);
    md_network_namespace_release(task.network);
    assert(!close(fd));
    md_provider_tree_release(mount.provider);
}
void md_test_provider_directory(const char *path) {
    assert(!mkdir(path,0700));
    int parent=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(parent>=0);
    typed_directory(parent);
    retained_proc_directories(parent);
    assert(!mkdirat(parent,"lower",0700));
    int lower=openat(parent,"lower",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(lower>=0);
    network_directories(parent,lower);
    struct md_provider_tree *tree=md_provider_tree_new(parent,lower,NULL,0,&ops,NULL); assert(tree);
    int upper=md_provider_tree_root(tree);
    placeholder(upper);
    mknod_error=EOPNOTSUPP; placeholder(upper);
    mknod_error=EIO; assert(md_provider_placeholder(upper,"empty",0600)==-EIO);
    mknod_error=0;
    unsigned long type;
    assert(!md_provider_tree_filesystem_at(tree,upper,&type) && type==TMPFS_MAGIC);
    assert(!md_provider_tree_filesystem_at(tree,lower,&type) && type==TMPFS_MAGIC);
    int proc=open("/proc/self/status",O_RDONLY|O_CLOEXEC); assert(proc>=0);
    assert(!md_provider_tree_filesystem_at(tree,proc,&type) && !type);
    close(proc);
    for (unsigned i=0;i<1024;++i) {
        char name[32]; snprintf(name,sizeof(name),"item-%04u",i); touch(lower,name);
        if (!(i%8)) touch(upper,name);
    }
    touch(lower,"hidden");
    int fd=openat(upper,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(fd>=0);
    char directory[PATH_MAX];
    assert(!md_provider_tree_path(tree,fd,NULL,directory,sizeof(directory)));
    descriptor_budget(tree,fd);
    touch(upper,"private-only");
    assert(md_provider_tree_step_path(tree,directory,"private-only",1)==-ENOENT);
    assert(md_provider_tree_step_path(tree,directory,"hidden",1)==-ENOENT);
    int selected=md_provider_tree_step_path(tree,directory,"item-0000",1); assert(selected>=0);
    struct stat native,actual_node;
    assert(!fstatat(lower,"item-0000",&native,0) && !fstat(selected,&actual_node));
    assert(native.st_dev==actual_node.st_dev && native.st_ino==actual_node.st_ino && !close(selected));
    assert(scan_projection(tree,fd,96,1)==1024);
    check_eof(tree,fd,1);
    assert(!lseek(fd,0,SEEK_SET));
    assert(!unlinkat(upper,"private-only",0));
    for (unsigned capacity=96;capacity<=4096;capacity=4096) {
        assert(!lseek(fd,0,SEEK_SET)); reads=0;
        struct timespec start,end; assert(!clock_gettime(CLOCK_MONOTONIC,&start));
        assert(scan(tree,fd,capacity)==1024);
        assert(!clock_gettime(CLOCK_MONOTONIC,&end));
        printf("PROVIDER_DIRECTORY capacity=%u entries=1024 reads=%lu elapsedNs=%lld\n",capacity,reads,
            (long long)(end.tv_sec-start.tv_sec)*1000000000+end.tv_nsec-start.tv_nsec);
        assert(reads<4096);
        check_eof(tree,fd,0);
        if (capacity==4096) break;
    }
    off_t end=lseek(fd,0,SEEK_CUR);
    assert(end>0);
    char tail[96];
    touch(lower,"after-scan");
    assert(md_provider_tree_getdents(tree,fd,tail,sizeof(tail))>0);
    assert(lseek(fd,0,SEEK_CUR)==end+1);
    assert(lseek(fd,end+100,SEEK_SET)==end+100);
    assert(!md_provider_tree_getdents(tree,fd,tail,sizeof(tail)) && lseek(fd,0,SEEK_CUR)==end+100);
    assert(!unlinkat(lower,"after-scan",0));
    interleaved_reads(tree,fd);
    /* Every published cookie is sufficient without a warm enumerator, including
     * shared dup positions and rollback after a rejected output publication. */
    assert(!lseek(fd,0,SEEK_SET));
    char first[96],expected[96],actual[96];
    assert(md_provider_tree_getdents(tree,fd,first,sizeof(first))>0);
    off_t cookie=lseek(fd,0,SEEK_CUR); assert(cookie>0);
    ssize_t n=md_provider_tree_getdents(tree,fd,expected,sizeof(expected)); assert(n>0);
    int copy=dup(fd); assert(copy>=0 && lseek(copy,cookie,SEEK_SET)==cookie);
    assert(md_provider_tree_getdents(tree,copy,actual,sizeof(actual))==n && !memcmp(actual,expected,(size_t)n));
    struct md_provider_tree *cold=md_provider_tree_import(upper,lower,&ops); assert(cold);
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    assert(md_provider_tree_getdents(cold,fd,actual,sizeof(actual))==n && !memcmp(actual,expected,(size_t)n));
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    assert(md_provider_tree_getdents(tree,fd,actual,1)==-EINVAL && lseek(fd,0,SEEK_CUR)==cookie);
    /* Changing the upper layer invalidates both shadowing and ordinal hints. */
    touch(upper,"added");
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    n=md_provider_tree_getdents(tree,fd,expected,sizeof(expected)); assert(n>0);
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    assert(md_provider_tree_getdents(cold,fd,actual,sizeof(actual))==n && !memcmp(actual,expected,(size_t)n));
    assert(!unlinkat(upper,"added",0));
    /* Each emitted entry, not just the end of a buffer, is a seekable cookie. */
    assert(!lseek(fd,0,SEEK_SET));
    assert(md_provider_tree_getdents(tree,fd,first,sizeof(first))>0);
    struct md_directory_entry entry;
    assert(md_directory_record_read(first,sizeof(first),&entry));
    cookie=entry.next;
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    n=md_provider_tree_getdents(tree,fd,expected,sizeof(expected)); assert(n>0);
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    assert(md_provider_tree_getdents(cold,fd,actual,sizeof(actual))==n && !memcmp(actual,expected,(size_t)n));
    pthread_t threads[2];
    for (unsigned i=0;i<2;++i) assert(!pthread_create(&threads[i],NULL,independent_scan,tree));
    for (unsigned i=0;i<2;++i) assert(!pthread_join(threads[i],NULL));
    /* Eviction cannot alter a retained shared description's ordinal. */
    for (unsigned i=0;i<24;++i) {
        char name[32]; snprintf(name,sizeof(name),"other-%u",i); assert(!mkdirat(upper,name,0700));
    }
    assert(!lseek(fd,0,SEEK_SET) && md_provider_tree_getdents(tree,fd,first,sizeof(first))>0);
    cookie=lseek(fd,0,SEEK_CUR); assert(cookie>0);
    for (unsigned i=0;i<24;++i) {
        char name[32]; snprintf(name,sizeof(name),"other-%u",i);
        int other=openat(upper,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(other>=0);
        assert(md_provider_tree_getdents(tree,other,actual,24)==24 && !close(other));
    }
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    n=md_provider_tree_getdents(tree,fd,expected,sizeof(expected)); assert(n>0);
    assert(lseek(fd,cookie,SEEK_SET)==cookie);
    assert(md_provider_tree_getdents(cold,fd,actual,sizeof(actual))==n && !memcmp(actual,expected,(size_t)n));
    md_provider_tree_release(cold);
    assert(!close(copy) && !close(fd));
    if (geteuid()) {
        /* Retaining a directory must not depend on being able to reopen its
         * pathname. Its shared cursor still publishes logical cookies. */
        fd=openat(lower,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(fd>=0);
        assert(!fchmod(lower,0));
        assert(openat(lower,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC)<0 && errno==EACCES);
        reads=0;
        assert(scan(tree,fd,96)==1024 && reads<4096);
        assert(!lseek(fd,0,SEEK_SET));
        assert(md_provider_tree_getdents(tree,fd,first,sizeof(first))>0);
        cookie=lseek(fd,0,SEEK_CUR); assert(cookie>0);
        assert(md_provider_tree_getdents(tree,fd,actual,1)==-EINVAL && lseek(fd,0,SEEK_CUR)==cookie);
        n=md_provider_tree_getdents(tree,fd,expected,sizeof(expected)); assert(n>0);
        cold=md_provider_tree_import(upper,lower,&ops); assert(cold);
        assert(lseek(fd,cookie,SEEK_SET)==cookie);
        assert(md_provider_tree_getdents(cold,fd,actual,sizeof(actual))==n && !memcmp(actual,expected,(size_t)n));
        md_provider_tree_release(cold);
        assert(!fchmod(lower,0700) && !close(fd));
    }
    for (unsigned i=0;i<1024;++i) {
        char name[32]; snprintf(name,sizeof(name),"item-%04u",i); assert(!unlinkat(lower,name,0));
    }
    assert(!unlinkat(lower,"hidden",0) && !close(lower));
    md_provider_tree_release(tree);
    assert(!unlinkat(parent,"lower",AT_REMOVEDIR) && !close(parent) && !rmdir(path));
    puts("PASS provider directory: linear paging, shadowing, visibility, dup, rollback, mutation, eviction, concurrent and cold cookies");
}
