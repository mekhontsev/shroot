#define _GNU_SOURCE
#include "socket_abi.h"
#include "test_directory_entries.h"
#include <assert.h>
#include "test_netlink_reply.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <linux/if.h>
#include <linux/sockios.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <linux/errqueue.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <unistd.h>

static void directory_handles(void) {
    int fd=open("/proc/self/ns/",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(fd>=0);
    struct stat st; assert(!fstat(fd,&st) && S_ISDIR(st.st_mode));
    struct statfs fs; assert(!fstatfs(fd,&fs) && fs.f_type==PROC_SUPER_MAGIC);
    char bytes[256];
    assert(read(fd,bytes,sizeof(bytes))<0 && errno==EISDIR);
    assert(syscall(SYS_getdents64,fd,bytes,1)<0 && errno==EINVAL);
    assert(!lseek(fd,0,SEEK_CUR));
    assert(syscall(SYS_getdents64,fd,bytes,24)==24);
    int copy=dup(fd); off_t cursor=copy<0 ? -1 : lseek(copy,0,SEEK_CUR);
    if (copy<0 || cursor!=1) fprintf(stderr,"namespace directory dup=%d cursor=%lld errno=%d\n",copy,(long long)cursor,errno);
    assert(copy>=0 && cursor==1);
    void *bad=mmap(NULL,4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); assert(bad!=MAP_FAILED);
    assert(syscall(SYS_getdents64,copy,bad,24)<0 && errno==EFAULT);
    assert(lseek(fd,0,SEEK_CUR)==1); munmap(bad,4096);
    assert(!lseek(copy,0,SEEK_SET)); close(copy);
    DIR *dir=fdopendir(fd); assert(dir);
    unsigned seen=0, count=0; ino_t inodes[10];
    for (struct dirent *e;(e=md_test_directory_next(dir));) {
        assert(count<10);
        for (unsigned i=0;i<count;++i) assert(inodes[i]!=e->d_ino);
        inodes[count]=e->d_ino;
        ++count;
        if (!strcmp(e->d_name,".") || !strcmp(e->d_name,"..")) { assert(e->d_type==DT_DIR); continue; }
        const char *names[]={"user","mnt","uts","ipc","pid","pid_for_children","net","cgroup"};
        unsigned bit=0;
        for (unsigned i=0;i<8;++i) if (!strcmp(e->d_name,names[i])) bit=1U<<i;
        assert(bit && !(seen&bit) && e->d_type==DT_LNK); seen|=bit;
        int ns=openat(fd,e->d_name,O_RDONLY|O_CLOEXEC); assert(ns>=0);
        assert(ioctl(ns,NS_GET_NSTYPE)>0); close(ns);
    }
    assert(count==10 && seen==255);
    rewinddir(dir); assert(md_test_directory_next(dir) && !closedir(dir));
    int saved=open(".",O_RDONLY|O_DIRECTORY); assert(saved>=0);
    assert(!chdir("/proc/self/ns"));
    fd=open("user",O_RDONLY|O_CLOEXEC); assert(fd>=0 && ioctl(fd,NS_GET_NSTYPE)==CLONE_NEWUSER); close(fd);
    assert(!fchdir(saved)); close(saved);
    int ready[2], finish[2]; assert(!pipe(ready) && !pipe(finish));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[0]); close(finish[1]);
        assert(write(ready[1],"x",1)==1 && read(finish[0],bytes,1)==1); _exit(0);
    }
    close(ready[1]); close(finish[0]); assert(read(ready[0],bytes,1)==1); close(ready[0]);
    char path[64]; snprintf(path,sizeof(path),"/proc/%d/ns",child);
    fd=open(path,O_RDONLY|O_DIRECTORY); assert(fd>=0);
    assert(write(finish[1],"x",1)==1); close(finish[1]);
    int status;
    /* EVENT_WAIT: owner exit before reading its retained directory; alarm bounds failure. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(syscall(SYS_getdents64,fd,bytes,sizeof(bytes))<0 && errno==ENOENT); close(fd);
}
static void process_directory(void) {
    int fd=open("/proc/self/",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(fd>=0);
    char bytes[4096];
    assert(syscall(SYS_getdents64,fd,bytes,1)<0 && errno==EINVAL);
    assert(!lseek(fd,0,SEEK_CUR));
    assert(syscall(SYS_getdents64,fd,bytes,24)==24);
    off_t position=lseek(fd,0,SEEK_CUR); assert(position>0);
    int copy=dup(fd); assert(copy>=0 && lseek(copy,0,SEEK_CUR)==position);
    void *bad=mmap(NULL,4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); assert(bad!=MAP_FAILED);
    assert(syscall(SYS_getdents64,copy,bad,sizeof(bytes))<0 && errno==EFAULT);
    assert(lseek(fd,0,SEEK_CUR)==position); munmap(bad,4096);
    assert(!lseek(copy,0,SEEK_SET)); close(copy);
    DIR *dir=fdopendir(fd); assert(dir);
    unsigned seen=0; int native=0;
    const char *names[]={"uid_map","gid_map","setgroups","cgroup"};
    for (struct dirent *e;(e=md_test_directory_next(dir));) {
        native+=!strcmp(e->d_name,"status");
        for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) if (!strcmp(e->d_name,names[i])) {
            assert(!(seen&(1U<<i)) && e->d_type==DT_REG); seen|=1U<<i;
            struct stat st,opened;
            assert(!fstatat(fd,e->d_name,&st,0));
            int file=openat(fd,e->d_name,O_RDONLY|O_CLOEXEC); assert(file>=0);
            assert(!fstat(file,&opened));
            if (st.st_ino!=e->d_ino || st.st_ino!=opened.st_ino)
                fprintf(stderr,"%s: directory=%llu path=%llu fd=%llu\n",e->d_name,
                    (unsigned long long)e->d_ino,(unsigned long long)st.st_ino,(unsigned long long)opened.st_ino);
            assert(st.st_ino==e->d_ino && st.st_ino==opened.st_ino && opened.st_dev==st.st_dev);
            assert(st.st_blksize==1024 && opened.st_blksize==st.st_blksize);
            assert(read(file,bytes,sizeof(bytes))>0); close(file);
        }
    }
    assert(seen==15 && native==1);
    rewinddir(dir);
    assert(syscall(SYS_getdents64,fd,bytes,(1UL<<32)|1)<0 && errno==EINVAL);
    assert(!lseek(fd,0,SEEK_CUR) && md_test_directory_next(dir));
    int saved=open(".",O_RDONLY|O_DIRECTORY); assert(saved>=0);
    assert(!fchdir(fd));
    int file=open("uid_map",O_RDONLY); assert(file>=0); close(file);
    assert(!fchdir(saved) && !close(saved) && !closedir(dir));
    puts("PASS proc process directory: native entries, map discovery, identity, relative opens and fault-safe shared cursor");
}
static void controller_catalogue(void) {
    struct stat controllers; assert(!stat("/proc/cgroups",&controllers));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        struct stat child_controllers; assert(!stat("/proc/cgroups",&child_controllers));
        assert(controllers.st_ino==child_controllers.st_ino && controllers.st_dev==child_controllers.st_dev);
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: compare the catalogue in both readers, bounded by the fixture alarm. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    DIR *dir=opendir("/proc"); assert(dir);
    unsigned seen=0;
    for (struct dirent *e;(e=md_test_directory_next(dir));) if (!strcmp(e->d_name,"cgroups")) {
        assert(e->d_ino==controllers.st_ino && e->d_type==DT_REG && !seen);
        int fd=openat(dirfd(dir),e->d_name,O_RDONLY|O_CLOEXEC); assert(fd>=0);
        struct stat st; assert(!fstat(fd,&st));
        assert(st.st_ino==controllers.st_ino && st.st_dev==controllers.st_dev);
        assert(st.st_blksize==1024 && st.st_blksize==controllers.st_blksize);
        struct statfs fs; assert(!fstatfs(fd,&fs) && fs.f_type==PROC_SUPER_MAGIC);
        assert(fs.f_bsize==(unsigned)getpagesize());
        char text[256];
        ssize_t n=read(fd,text,sizeof(text)-1); assert(n>0); text[n]=0;
        assert(strstr(text,"#subsys_name\t") && strstr(text,"\npids\t"));
        close(fd); ++seen;
    }
    assert(seen==1 && !closedir(dir));
}
static void retained_proc(void) {
    int parent=open("/proc/self/stat",O_RDONLY|O_CLOEXEC); assert(parent>=0);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        int proc=open("/proc",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(proc>=0);
        int dev=open("/dev",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(dev>=0);
        assert(!unshare(CLONE_NEWNS));
        int overflow=open("/proc/sys/kernel/overflowuid",O_RDONLY); assert(overflow>=0);
        close(overflow);
        assert(!chroot("/"));
        overflow=open("/proc/sys/kernel/overflowuid",O_RDONLY); assert(overflow>=0); close(overflow);
        int ns=openat(proc,"self/ns",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(ns>=0);
        int user=openat(ns,"user",O_RDONLY|O_CLOEXEC); assert(user>=0);
        assert(ioctl(user,NS_GET_NSTYPE)==CLONE_NEWUSER); close(user); close(ns);
        int map=openat(proc,"thread-self/uid_map",O_RDONLY|O_CLOEXEC); assert(map>=0);
        char bytes[128]; assert(read(map,bytes,sizeof(bytes))>0); close(map);
        struct stat st;
        assert(!fstatat(proc,"thread-self/ns",&st,0) && S_ISDIR(st.st_mode));
        int null=openat(dev,"null",O_RDWR|O_CLOEXEC); assert(null>=0);
        assert(write(null,"x",1)==1 && !read(null,bytes,1)); close(null);
        close(dev);
        close(proc);
        assert(!setgid(1000) && !setuid(1000));
        assert(fcntl(parent,F_SETFL,O_NOATIME)<0 && errno==EPERM);
        assert(syscall(SYS_fcntl,parent,(1UL<<32)|F_SETFL,O_NOATIME)<0 && errno==EPERM);
        int flags=fcntl(parent,F_GETFL); assert(flags>=0 && !(flags&O_NOATIME));
        close(parent); _exit(0);
    }
    assert(!close(parent));
    int status;
    /* EVENT_WAIT: retained-proc child exits; fixture alarm bounds a stuck lookup. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS retained proc dirfd: scoped root, namespace directory, UID map and metadata");
}
static int proc_root_child(void *path) {
    assert(!chroot(path) && !chdir("/"));
    return 0;
}
static void retained_proc_chroot(void) {
    for (unsigned mode=0;mode<16;++mode) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!unshare(CLONE_NEWNS));
            const char *path=mode&1 ? "/tmp/chroot-proc" : "/proc";
            if (mode&1) {
                assert(!mkdir(path,0755) || errno==EEXIST);
                assert(!mount("proc",path,"proc",0,NULL));
            }
            if (mode&8) assert(!setgid(1000) && !setuid(1000));
            assert(!prctl(PR_SET_DUMPABLE,1));
            assert(!unshare(CLONE_NEWUSER));
            int proc=open(path,O_PATH|O_DIRECTORY|O_CLOEXEC);
            if (proc<0) fprintf(stderr,"proc chroot open mode=%u path=%s errno=%d\n",mode,path,errno);
            assert(proc>=0);
            char root[128]; snprintf(root,sizeof(root),"%s/self/%s",path,mode&2 ? "fd" : "fdinfo");
            if (mode&4) {
                void *stack=malloc(65536); assert(stack);
                pid_t helper=clone(proc_root_child,(char *)stack+65536,
                    CLONE_VM|CLONE_FS|CLONE_VFORK|SIGCHLD,(void *)root);
                assert(helper>0);
                int status;
                /* EVENT_WAIT: shared-root helper exit; fixture alarm bounds failure. */
                assert(waitpid(helper,&status,0)==helper && WIFEXITED(status) && !WEXITSTATUS(status));
                free(stack);
            } else proc_root_child((void *)root);
            int ns=openat(proc,"self/ns",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(ns>=0); close(ns);
            assert(!prctl(PR_SET_DUMPABLE,0));
            assert(open("/proc",O_PATH|O_DIRECTORY)<0 && errno==ENOENT);
            const char *paths[]={"self","self/fd/","thread-self/fdinfo"};
            for (unsigned i=0;i<sizeof(paths)/sizeof(*paths);++i) {
                int fd=openat(proc,paths[i],O_RDONLY|O_DIRECTORY|O_CLOEXEC);
                if (fd<0) fprintf(stderr,"proc chroot mode=%u path=%s errno=%d\n",mode,paths[i],errno);
                assert(fd>=0);
                struct stat st; assert(!fstat(fd,&st) && S_ISDIR(st.st_mode));
                char bytes[4096]; assert(syscall(SYS_getdents64,fd,bytes,sizeof(bytes))>0);
                close(fd);
            }
            ns=openat(proc,"self/ns",O_RDONLY|O_DIRECTORY);
            /* Dumpability uses the mm's owning user namespace, not the
             * caller's new namespace or the Android executor's credentials. */
            if (mode&8) assert(ns<0 && errno==EACCES);
            else { assert(ns>=0); close(ns); }
            int fd=openat(proc,"self/status",O_RDONLY|O_CLOEXEC); assert(fd>=0);
            char bytes[128]; assert(read(fd,bytes,sizeof(bytes))>0); close(fd);
            close(proc); _exit(0);
        }
        int status;
        /* EVENT_WAIT: isolated root case exits; fixture alarm bounds failure. */
        assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    assert(!rmdir("/tmp/chroot-proc"));
    puts("PASS retained proc chroot: implicit/mounted proc, fd/fdinfo roots, CLONE_FS helper and protected task");
}
static void unsupported_namespaces(void) {
    assert(access("/proc/thread-self/ns/time",F_OK)<0 && errno==ENOENT);
    assert(unshare(CLONE_NEWTIME)<0 && errno==EOPNOTSUPP);
    int fd=open("/proc/thread-self/ns/mnt",O_RDONLY|O_CLOEXEC); assert(fd>=0);
    char target[128],source[128];
    snprintf(target,sizeof(target),"/tmp/namespace-bind-%d",getpid());
    int file=open(target,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(file>=0); close(file);
    assert(mount("/proc/thread-self/ns/mnt",target,NULL,MS_BIND,NULL)<0 && errno==EINVAL);
    snprintf(source,sizeof(source),"/proc/self/fd/%d",fd);
    assert(mount(source,target,NULL,MS_BIND,NULL)<0 && errno==EINVAL);
    assert(mount("/proc/self/uid_map",target,NULL,MS_BIND,NULL)<0 && errno==EOPNOTSUPP);
    for (unsigned i=0;i<2;++i) {
        int control=open("/proc/self/uid_map",i ? O_PATH : O_RDONLY); assert(control>=0);
        snprintf(source,sizeof(source),"/proc/self/fd/%d",control);
        assert(mount(source,target,NULL,MS_BIND,NULL)<0 && errno==EOPNOTSUPP); close(control);
    }
    assert(!unlink(target));
    close(fd);
    puts("PASS unsupported namespaces: absent capability, mount cycle and non-mountable control rejection");
}
static void namespace_fd_path(pid_t process,int fd,const char *expected) {
    char path[128],link[256];
    snprintf(path,sizeof(path),"/proc/%d/fd/%d",process,fd);
    ssize_t length=readlink(path,link,sizeof(link));
    if (length!=(ssize_t)strlen(expected) || (length>=0 && memcmp(link,expected,(size_t)length)))
        fprintf(stderr,"namespace FD path %s: result=%zd errno=%d got=%.*s expected=%s\n",
            path,length,errno,length>0 ? (int)length : 0,link,expected);
    assert(length==(ssize_t)strlen(expected) && !memcmp(link,expected,(size_t)length));
}
static void namespace_mounts(void) {
    assert(!unshare(CLONE_NEWNS));
    char target[128],alias[128],source[128];
    snprintf(target,sizeof(target),"/tmp/ns-mounted-%d",getpid());
    snprintf(alias,sizeof(alias),"/tmp/ns-alias-%d",getpid());
    int fd=open(target,O_CREAT|O_EXCL|O_RDWR,0600); assert(fd>=0); close(fd);
    fd=open(alias,O_CREAT|O_EXCL|O_RDWR,0600); assert(fd>=0); close(fd);
    struct stat before,after;
    assert(!stat("/proc/self/ns/net",&before));
    assert(!mount("/proc/thread-self/ns/net",target,NULL,MS_BIND|MS_REC|MS_SHARED,NULL));
    assert(!stat(target,&after) && S_ISREG(after.st_mode)
        && before.st_ino==after.st_ino && before.st_dev==after.st_dev);
    struct statfs fs; assert(!statfs(target,&fs) && fs.f_type==NSFS_MAGIC);
    fd=open(target,O_RDONLY|O_CLOEXEC); assert(fd>=0);
    namespace_fd_path(getpid(),fd,target);
    assert(ioctl(fd,NS_GET_NSTYPE)==CLONE_NEWNET);
    int owner=ioctl(fd,NS_GET_USERNS); assert(owner>=0); close(owner);
    assert(!fstat(fd,&after) && before.st_ino==after.st_ino);
    assert(!fstatfs(fd,&fs) && fs.f_type==NSFS_MAGIC);
    char bytes[128];
    assert(read(fd,bytes,sizeof(bytes))<0 && errno==EINVAL);
    assert(lseek(fd,0,SEEK_SET)<0 && errno==ESPIPE);
    assert(open(target,O_WRONLY)<0 && errno==EACCES);
    assert(chmod(target,0600)<0 && errno==EOPNOTSUPP);
    assert(open(target,O_DIRECTORY|O_RDONLY)<0 && errno==ENOTDIR);
    int path=open(target,O_PATH|O_CLOEXEC); assert(path>=0);
    namespace_fd_path(getpid(),path,target);
    snprintf(source,sizeof(source),"/proc/self/fd/%d",path);
    assert(!mount(source,alias,NULL,MS_BIND,NULL));
    int copy=open(source,O_RDONLY|O_CLOEXEC); assert(copy>=0);
    namespace_fd_path(getpid(),copy,target);
    pid_t reader=fork(); assert(reader>=0);
    if (!reader) {
        namespace_fd_path(getppid(),fd,target);
        namespace_fd_path(getppid(),path,target);
        _exit(0);
    }
    int reader_status;
    /* EVENT_WAIT: foreign namespace-FD readlink completes; fixture alarm bounds failure. */
    assert(waitpid(reader,&reader_status,0)==reader && WIFEXITED(reader_status) && !WEXITSTATUS(reader_status));
    assert(ioctl(copy,NS_GET_NSTYPE)==CLONE_NEWNET);
    assert(!unshare(CLONE_NEWNET));
    assert(!stat("/proc/self/ns/net",&after) && before.st_ino!=after.st_ino);
    assert(!setns(copy,CLONE_NEWNET)); close(copy); close(path);
    assert(!stat("/proc/self/ns/net",&after) && before.st_ino==after.st_ino);
    assert(setns(fd,CLONE_NEWUTS)<0 && errno==EINVAL);
    assert(umount(target)<0 && errno==EBUSY);
    assert(!umount2(target,MNT_DETACH));
    assert(ioctl(fd,NS_GET_NSTYPE)==CLONE_NEWNET);
    assert(!setns(fd,CLONE_NEWNET)); close(fd);
    assert(!stat(alias,&after) && before.st_ino==after.st_ino);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!unshare(CLONE_NEWNS));
        int retained=open(alias,O_RDONLY); assert(retained>=0);
        assert(ioctl(retained,NS_GET_NSTYPE)==CLONE_NEWNET); close(retained);
        assert(!umount(alias)); _exit(0);
    }
    int status;
    /* EVENT_WAIT: copied namespace exits; fixture alarm bounds failure. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!stat(alias,&after) && before.st_ino==after.st_ino);
    assert(!mount(alias,target,NULL,MS_MOVE,NULL));
    assert(!stat(target,&after) && before.st_ino==after.st_ino);
    assert(!mount(target,alias,NULL,MS_MOVE,NULL));
    assert(!mount(alias,target,NULL,MS_BIND,NULL));
    assert(!umount(alias));
    assert(!stat(target,&after) && before.st_ino==after.st_ino);
    assert(!umount(target));
    for (unsigned i=0;i<96;++i) {
        assert(!mount("/proc/self/ns/net",target,NULL,MS_BIND,NULL));
        fd=open(target,O_RDONLY); assert(fd>=0);
        assert(!umount2(target,MNT_DETACH)); close(fd);
    }
    assert(!unlink(target) && !unlink(alias));
    puts("PASS namespace mounts: typed path/FD binds, nsfs identity, setns, copy, lazy retirement and cycle rejection");
}
static void namespace_mount_lifetime(int chrooted) {
    char directory[128],network[160],mountpoint[160],source[128],copy[128];
    snprintf(directory,sizeof(directory),"/tmp/ns-lifetime-%d",getpid());
    snprintf(network,sizeof(network),"%s/net",directory);
    snprintf(mountpoint,sizeof(mountpoint),"%s/mnt",directory);
    snprintf(copy,sizeof(copy),"/tmp/ns-copy-%d",getpid());
    assert(!mkdir(directory,0755) && !mkdir(copy,0755));
    int fd=open(network,O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0); close(fd);
    fd=open(mountpoint,O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0); close(fd);
    struct stat empty; assert(!stat(mountpoint,&empty));
    int original=open("/proc/self/ns/mnt",O_RDONLY|O_CLOEXEC); assert(original>=0);
    int saved_root=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(saved_root>=0);
    int ready[2],finish[2]; assert(!pipe(ready) && !pipe(finish));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[0]); close(finish[1]);
        assert(!unshare(CLONE_NEWNS|CLONE_NEWNET));
        assert(write(ready[1],"x",1)==1);
        char byte;
        /* EVENT_WAIT: parent captures both namespaces; fixture alarm bounds failure. */
        assert(read(finish[0],&byte,1)==1); _exit(0);
    }
    close(ready[1]); close(finish[0]);
    char byte; assert(read(ready[0],&byte,1)==1); close(ready[0]);
    snprintf(source,sizeof(source),"/proc/%d/ns/mnt",child);
    struct stat mount_id,network_id,st;
    assert(!stat(source,&mount_id));
    assert(!mount(source,mountpoint,NULL,MS_BIND,NULL));
    snprintf(source,sizeof(source),"/proc/%d/ns/net",child);
    assert(!stat(source,&network_id));
    assert(!mount(source,network,NULL,MS_BIND,NULL));
    assert(write(finish[1],"x",1)==1); close(finish[1]);
    int status;
    /* EVENT_WAIT: namespace owner exits; mounts must retain authority afterwards. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    fd=open(mountpoint,O_RDONLY); assert(fd>=0 && ioctl(fd,NS_GET_NSTYPE)==CLONE_NEWNS);
    assert(!setns(fd,CLONE_NEWNS));
    assert(!stat("/proc/self/ns/mnt",&st) && st.st_ino==mount_id.st_ino);
    assert(!setns(original,CLONE_NEWNS)); close(original); close(fd);
    /* Mount-namespace entry selects its root; restore this fixture's private
     * chroot before resolving the test paths again. */
    assert(!fchdir(saved_root) && !chroot(".") && !chdir("/")); close(saved_root);
    assert(!mount(directory,copy,NULL,MS_BIND|MS_REC,NULL));
    char copied_net[160],copied_mnt[160];
    snprintf(copied_net,sizeof(copied_net),"%s/net",copy);
    snprintf(copied_mnt,sizeof(copied_mnt),"%s/mnt",copy);
    assert(!stat(copied_net,&st) && st.st_ino==network_id.st_ino);
    assert(!stat(copied_mnt,&st) && st.st_ino==mount_id.st_ino);
    /* Imported fixture root is mode 0700 under the real shell UID. Allow the
     * deliberately unmapped user namespace to traverse it for this check. */
    assert(!chmod("/",0755));
    child=fork(); assert(child>=0);
    if (!child) {
        if (chrooted) {
            assert(unshare(CLONE_NEWUSER|CLONE_NEWNS)<0 && errno==EPERM);
            assert(!unshare(CLONE_NEWNS));
        } else assert(!unshare(CLONE_NEWUSER|CLONE_NEWNS));
        assert(!stat(mountpoint,&st) && st.st_ino==empty.st_ino);
        assert(!stat(copied_mnt,&st) && st.st_ino==empty.st_ino);
        fd=open(copied_net,O_RDONLY); assert(fd>=0);
        assert(ioctl(fd,NS_GET_NSTYPE)==CLONE_NEWNET);
        if (chrooted) assert(!setns(fd,CLONE_NEWNET));
        else assert(setns(fd,CLONE_NEWNET)<0 && errno==EPERM);
        close(fd); _exit(0);
    }
    /* EVENT_WAIT: copied namespace/authority check exits; alarm bounds failure. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!umount(copied_net) && !umount(copied_mnt) && !umount(copy));
    assert(!umount(network) && !umount(mountpoint));
    assert(!unlink(network) && !unlink(mountpoint));
    assert(!rmdir(directory) && !rmdir(copy));
    puts("PASS namespace mount lifetime: exited owner, recursive bind, acyclic copy and user authority");
}
int test_namespace_mounts_pid_guest(void) {
    alarm(60);
    assert(!unshare(CLONE_NEWPID));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(getpid()==1 && !unshare(CLONE_NEWNS));
        assert(!mkdir("/tmp/ns-root",0755));
        assert(!mkdir("/tmp/ns-root/proc",0755) && !mkdir("/tmp/ns-root/tmp",0777));
        assert(!chroot("/tmp/ns-root") && !chdir("/"));
        assert(!mount("proc","/proc","proc",0,NULL));
        namespace_mounts(); namespace_mount_lifetime(1); _exit(0);
    }
    int status;
    /* EVENT_WAIT: PID namespace init completes its mounted-proc workflows. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS PID-scoped namespace mounts: mounted proc, self/thread aliases and foreign owners");
    return 0;
}
static void loopback_query(int fd,unsigned flags,int index,const char *name,int expected) {
    union { struct nlmsghdr align; char bytes[128]; } request={0},answer={0};
    struct nlmsghdr *h=(void *)request.bytes;
    *h=(struct nlmsghdr){.nlmsg_len=NLMSG_LENGTH(sizeof(struct ifinfomsg)),
        .nlmsg_type=RTM_GETLINK,.nlmsg_flags=NLM_F_REQUEST|flags,.nlmsg_seq=19};
    ((struct ifinfomsg *)NLMSG_DATA(h))->ifi_index=index;
    if (name) {
        struct rtattr *a=(void *)(request.bytes+h->nlmsg_len);
        a->rta_type=IFLA_IFNAME; a->rta_len=RTA_LENGTH(strlen(name)+1);
        memcpy(RTA_DATA(a),name,strlen(name)+1); h->nlmsg_len+=RTA_ALIGN(a->rta_len);
        a=(void *)(request.bytes+h->nlmsg_len);
        a->rta_type=IFLA_EXT_MASK; a->rta_len=RTA_LENGTH(sizeof(uint32_t));
        uint32_t mask=RTEXT_FILTER_VF; memcpy(RTA_DATA(a),&mask,sizeof(mask));
        h->nlmsg_len+=RTA_ALIGN(a->rta_len);
    }
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    assert(sendto(fd,request.bytes,h->nlmsg_len,0,(void *)&kernel,sizeof(kernel))==h->nlmsg_len);
    long remaining=test_netlink_receive_packet(fd,&answer,sizeof(answer));
    int links=0,done=0,acks=0;
    for (struct nlmsghdr *a=(void *)answer.bytes;NLMSG_OK(a,remaining);a=NLMSG_NEXT(a,remaining)) {
        assert(a->nlmsg_seq==19);
        if (a->nlmsg_type==NLMSG_ERROR) {
            assert(test_netlink_ack(a,remaining)->error==expected); ++acks;
        } else if (a->nlmsg_type==NLMSG_DONE) { assert(!expected); test_netlink_dump_done(a,remaining); ++done; }
        else {
            assert(!expected && a->nlmsg_type==RTM_NEWLINK);
            assert(a->nlmsg_len>=NLMSG_LENGTH(sizeof(struct ifinfomsg)));
            struct ifinfomsg *m=NLMSG_DATA(a); assert(m->ifi_index==1); ++links;
            int bytes=(int)a->nlmsg_len-(int)NLMSG_LENGTH(sizeof(*m)),named=0;
            for (struct rtattr *r=IFLA_RTA(m);RTA_OK(r,bytes);r=RTA_NEXT(r,bytes))
                if (r->rta_type==IFLA_IFNAME) {
                    assert(RTA_PAYLOAD(r)==3 && !memcmp(RTA_DATA(r),"lo",3)); ++named;
                }
            assert(!bytes && named==1);
            int control=socket(AF_UNIX,SOCK_DGRAM,0); assert(control>=0);
            struct ifreq interface={0}; memcpy(interface.ifr_name,"lo",3);
            assert(!ioctl(control,SIOCGIFFLAGS,&interface)); close(control);
            assert((m->ifi_flags&0xffff)==(unsigned short)interface.ifr_flags);
        }
    }
    assert(!remaining);
    assert(expected ? (acks==1 && !links && !done)
        : (links==1 && done==((flags&NLM_F_DUMP)==NLM_F_DUMP)
            && acks==(!(flags&NLM_F_DUMP) && !!(flags&NLM_F_ACK))));
}
static void generic_network(void) {
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_GENERIC); assert(fd>=0);
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    assert(!bind(fd,(void *)&kernel,sizeof(kernel)));
    int protocol=-1; socklen_t size=sizeof(protocol);
    assert(!getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&size) && protocol==NETLINK_GENERIC);
    assert(!connect(fd,(void *)&kernel,sizeof(kernel)));
    struct sockaddr_nl remote; size=sizeof(remote);
    assert(!getpeername(fd,(void *)&remote,&size) && size==sizeof(remote)
        && remote.nl_family==AF_NETLINK && !remote.nl_pid && !remote.nl_groups);
    struct sockaddr_nl unsupported={.nl_family=AF_NETLINK,.nl_pid=123};
    assert(connect(fd,(void *)&unsupported,sizeof(unsupported))<0 && errno==EOPNOTSUPP);
    unsupported.nl_family=AF_UNSPEC;
    assert(!connect(fd,(void *)&unsupported,sizeof(sa_family_t)));
    for (unsigned attempt=0;attempt<5;++attempt) {
        union { struct nlmsghdr align; unsigned char bytes[512]; } request={0},response;
        struct nlmsghdr *h=&request.align;
        *h=(struct nlmsghdr){.nlmsg_len=NLMSG_LENGTH(GENL_HDRLEN),.nlmsg_type=GENL_ID_CTRL,
            .nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK,.nlmsg_seq=44};
        struct genlmsghdr *g=NLMSG_DATA(h); g->cmd=CTRL_CMD_GETFAMILY; g->version=2;
        if (attempt==0) h->nlmsg_flags|=NLM_F_DUMP;
        else if (attempt==4) g->cmd=CTRL_CMD_NEWFAMILY;
        else {
            struct rtattr *a=(void *)(request.bytes+h->nlmsg_len);
            if (attempt==2) {
                uint16_t id=GENL_ID_CTRL;
                a->rta_type=CTRL_ATTR_FAMILY_ID; a->rta_len=RTA_LENGTH(sizeof(id));
                memcpy(RTA_DATA(a),&id,sizeof(id));
            } else {
                const char *name=attempt==1 ? "nlctrl" : "nl80211";
                a->rta_type=CTRL_ATTR_FAMILY_NAME; a->rta_len=RTA_LENGTH(strlen(name)+1);
                memcpy(RTA_DATA(a),name,strlen(name)+1);
            }
            h->nlmsg_len+=RTA_ALIGN(a->rta_len);
        }
        assert(sendto(fd,h,h->nlmsg_len,0,(void *)&kernel,sizeof(kernel))==h->nlmsg_len);
        long remaining=test_netlink_receive_packet(fd,&response,sizeof(response));
        int found=0,acks=0,done=0;
        for (struct nlmsghdr *r=&response.align;NLMSG_OK(r,remaining);r=NLMSG_NEXT(r,remaining)) {
            assert(r->nlmsg_seq==44);
            if (r->nlmsg_type==NLMSG_ERROR) {
                int error=test_netlink_ack(r,remaining)->error;
                assert(error==(attempt==3 ? -ENOENT : attempt==4 ? -EOPNOTSUPP : 0)); ++acks;
            } else if (r->nlmsg_type==NLMSG_DONE) { assert(attempt==0); test_netlink_dump_done(r,remaining); ++done; }
            else {
                assert(attempt<3 && r->nlmsg_type==GENL_ID_CTRL);
                assert(r->nlmsg_len>=NLMSG_LENGTH(GENL_HDRLEN));
                g=NLMSG_DATA(r); assert(g->cmd==CTRL_CMD_NEWFAMILY && g->version==2);
                int bytes=(int)r->nlmsg_len-(int)NLMSG_LENGTH(GENL_HDRLEN),named=0;
                for (struct rtattr *a=(void *)((char *)g+GENL_HDRLEN);RTA_OK(a,bytes);a=RTA_NEXT(a,bytes))
                    if (a->rta_type==CTRL_ATTR_FAMILY_NAME) {
                        assert(RTA_PAYLOAD(a)==7 && !memcmp(RTA_DATA(a),"nlctrl",7)); ++named;
                    }
                assert(!bytes && named==1); ++found;
            }
        }
        assert(!remaining && found==(attempt<3) && acks==(attempt!=0) && done==(attempt==0));
    }
    int group=16;
    assert(!setsockopt(fd,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&group,sizeof(group)));
    group=RTNLGRP_LINK;
    assert(setsockopt(fd,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&group,sizeof(group))<0 && errno==EOPNOTSUPP);
    close(fd);
}
static void routing_policy(int fd) {
    const unsigned queries[]={RTM_GETRULE,RTM_GETNEIGH,RTM_GETQDISC,RTM_GETTCLASS,RTM_GETTFILTER};
    const unsigned groups[]={RTNLGRP_IPV4_RULE,RTNLGRP_IPV6_RULE,RTNLGRP_NEIGH,RTNLGRP_TC};
    const unsigned families[]={AF_INET,AF_INET6,AF_UNSPEC};
    for (unsigned i=0;i<sizeof(groups)/sizeof(*groups);++i) {
        assert(!setsockopt(fd,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&groups[i],sizeof(groups[i])));
        assert(!setsockopt(fd,SOL_NETLINK,NETLINK_DROP_MEMBERSHIP,&groups[i],sizeof(groups[i])));
    }
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    for (unsigned i=0;i<sizeof(queries)/sizeof(*queries);++i)
        for (unsigned family=0;family<sizeof(families)/sizeof(*families);++family) {
            if (i>=2 && families[family]!=AF_UNSPEC) continue;
            struct { struct nlmsghdr header; union { struct fib_rule_hdr rule;
                struct ndmsg neighbor; struct tcmsg tc; } body; } query={
                .header={.nlmsg_len=NLMSG_LENGTH(i==0 ? sizeof(struct fib_rule_hdr)
                    : i==1 ? sizeof(struct ndmsg) : sizeof(struct tcmsg)),.nlmsg_type=queries[i],
                    .nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP,.nlmsg_seq=67}};
            if (!i) query.body.rule.family=families[family];
            else if (i==1) query.body.neighbor.ndm_family=families[family];
            else query.body.tc.tcm_family=AF_UNSPEC;
            assert(sendto(fd,&query,query.header.nlmsg_len,0,(void *)&kernel,sizeof(kernel))==query.header.nlmsg_len);
            union { struct nlmsghdr align; unsigned char bytes[1024]; } answer;
            long remaining=test_netlink_receive_packet(fd,&answer,sizeof(answer));
            unsigned rules=0,done=0,counts[2]={0};
            for (struct nlmsghdr *h=&answer.align;NLMSG_OK(h,remaining);h=NLMSG_NEXT(h,remaining)) {
                assert(h->nlmsg_seq==67);
                if (!test_netlink_dump_item(h,remaining,RTM_NEWRULE,sizeof(struct fib_rule_hdr))) {
                    ++done; continue;
                }
                assert(!i);
                const struct fib_rule_hdr *rule=NLMSG_DATA(h);
                assert(rule->family==AF_INET || rule->family==AF_INET6);
                assert(!families[family] || rule->family==families[family]);
                unsigned slot=rule->family==AF_INET6, index=counts[slot]++;
                assert(index<(slot ? 2U : 3U));
                const unsigned tables[]={RT_TABLE_LOCAL,RT_TABLE_MAIN,RT_TABLE_DEFAULT};
                const unsigned priorities[]={0,32766,32767};
                assert(rule->table==tables[index] && rule->action==FR_ACT_TO_TBL);
                unsigned priority=0;
                int size=(int)h->nlmsg_len-(int)NLMSG_LENGTH(sizeof(*rule));
                for (struct rtattr *a=(void *)((char *)rule+NLMSG_ALIGN(sizeof(*rule)));RTA_OK(a,size);a=RTA_NEXT(a,size))
                    if (a->rta_type==FRA_PRIORITY) {
                        assert(RTA_PAYLOAD(a)==sizeof(priority)); memcpy(&priority,RTA_DATA(a),sizeof(priority));
                    }
                assert(!size && priority==priorities[index]); ++rules;
            }
            unsigned expected=i ? 0 : families[family]==AF_INET ? 3 : families[family]==AF_INET6 ? 2 : 5;
            assert(!remaining && done==1 && rules==expected);
        }
    struct { struct nlmsghdr header; struct fib_rule_hdr body; struct rtattr attribute; unsigned priority; } change={
        .header={.nlmsg_len=sizeof(change),.nlmsg_type=RTM_NEWRULE,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK},
        .body={.family=AF_INET,.table=RT_TABLE_MAIN,.action=FR_ACT_TO_TBL},
        .attribute={.rta_len=RTA_LENGTH(sizeof(unsigned)),.rta_type=FRA_PRIORITY},.priority=1234};
    union { struct nlmsghdr align; char bytes[256]; } answer;
    for (unsigned step=0;step<3;++step) {
        change.header.nlmsg_type=step==1 ? RTM_DELRULE : RTM_NEWRULE;
        if (step==2) change.body.action=FR_ACT_GOTO;
        assert(sendto(fd,&change,sizeof(change),0,(void *)&kernel,sizeof(kernel))==sizeof(change));
        ssize_t length=recv(fd,answer.bytes,sizeof(answer.bytes),0);
        assert(test_netlink_ack(&answer.align,length)->error==(step==2 ? -EOPNOTSUPP : 0));
    }
}
static volatile sig_atomic_t netlink_interrupted;
static void netlink_option_buffers(int fd) {
    uint32_t data=UINT32_MAX;
    socklen_t len=1;
    assert(!getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&data,&len) && len==1
        && (data&255)==AF_NETLINK && (data>>8)==0xffffff);
    len=0;
    assert(!getsockopt(fd,SOL_SOCKET,SO_DOMAIN,NULL,&len) && !len);
    len=(socklen_t)-1;
    assert(getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&data,&len)<0 && errno==EINVAL);
    len=1;
    assert(!getsockopt(fd,SOL_NETLINK,NETLINK_LIST_MEMBERSHIPS,&data,&len) && !len);
    int group=1;
    assert(!setsockopt(fd,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&group,sizeof(group)));
    data=UINT32_MAX; len=1;
    assert(!getsockopt(fd,SOL_NETLINK,NETLINK_LIST_MEMBERSHIPS,&data,&len) && len==4 && data==UINT32_MAX);
    len=sizeof(data);
    assert(!getsockopt(fd,SOL_NETLINK,NETLINK_LIST_MEMBERSHIPS,&data,&len) && len==4 && data==1);
    assert(!setsockopt(fd,SOL_NETLINK,NETLINK_DROP_MEMBERSHIP,&group,sizeof(group)));
    assert(!getsockopt(fd,SOL_NETLINK,NETLINK_LIST_MEMBERSHIPS,&data,&len) && len==4 && !data);
}
static void interrupt_netlink(int number) { netlink_interrupted=number; }
static void netlink_vector_boundary(int route,int monitor) {
    /* A multicast datagram can exceed the size of one reply packet.
     * The first fragment crosses 64 KiB and the last 1023 are distinct. */
    enum { COUNT=1024, SIZE=68*1024 };
    unsigned char *sent=calloc(1,SIZE),*received=malloc(SIZE);
    assert(sent && received);
    struct sockaddr_nl destination={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK};
    struct nlmsghdr *request=(void *)sent;
    *request=(struct nlmsghdr){.nlmsg_len=SIZE,.nlmsg_type=RTM_GETRULE,
        .nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP,.nlmsg_seq=543};
    size_t start=NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
    struct rtattr *pad=(void *)(sent+start);
    *pad=(struct rtattr){.rta_type=FRA_PAD,.rta_len=SIZE/2-start};
    pad=(void *)(sent+SIZE/2);
    *pad=(struct rtattr){.rta_type=FRA_PAD,.rta_len=SIZE/2};
    for (size_t i=65536;i<SIZE;++i) sent[i]=(unsigned char)i;
    assert(sendto(route,sent,SIZE,0,(void *)&destination,sizeof(destination))==SIZE);
    assert(test_netlink_receive_dump(route,request->nlmsg_seq,RTM_NEWRULE,sizeof(struct fib_rule_hdr)));
    struct iovec many[COUNT];
    many[0]=(struct iovec){received,SIZE-COUNT+1};
    for (unsigned i=1;i<COUNT;++i) many[i]=(struct iovec){received+SIZE-COUNT+i,1};
    struct msghdr message={.msg_iov=many,.msg_iovlen=COUNT};
    ssize_t n=recvmsg(monitor,&message,MSG_PEEK);
    if (n!=SIZE || (message.msg_flags&MSG_TRUNC))
        fprintf(stderr,"multicast received=%zd expected=%d flags=%x errno=%d\n",n,SIZE,message.msg_flags,errno);
    assert(n==SIZE && !(message.msg_flags&MSG_TRUNC) && !memcmp(sent,received,SIZE));
    struct sockaddr_nl source={0};
    message=(struct msghdr){.msg_name=&source,.msg_namelen=(socklen_t)-1};
    assert(recvmsg(monitor,&message,MSG_DONTWAIT)<0 && errno==EINVAL);
    message.msg_name=NULL;
    assert(recvmsg(monitor,&message,MSG_PEEK|MSG_TRUNC)==SIZE && message.msg_namelen==(socklen_t)-1);
    socklen_t capacity=(socklen_t)-1;
    received[0]=255;
    assert(recvfrom(monitor,received,1,MSG_DONTWAIT,(void *)&source,&capacity)<0 && errno==EINVAL);
    assert(received[0]==sent[0] && capacity==(socklen_t)-1);
    assert(recv(monitor,received,1,0)<0 && errno==EAGAIN);
    free(sent); free(received);
}
static void netlink_receive_wait(int fd) {
    struct sigaction action={.sa_handler=interrupt_netlink},old;
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGALRM,&action,&old));
    struct timeval limit={.tv_sec=2};
    assert(!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof(limit)));
    struct itimerval timer={.it_value.tv_usec=50000,.it_interval.tv_usec=50000},previous;
    assert(!setitimer(ITIMER_REAL,&timer,&previous));
    char byte;
    /* EVENT_WAIT: a signal must interrupt this empty queue before SO_RCVTIMEO. */
    int result=recv(fd,&byte,1,0),error=errno;
    assert(!setitimer(ITIMER_REAL,&previous,NULL));
    assert(!sigaction(SIGALRM,&old,NULL));
    if (result!=-1 || error!=EINTR || netlink_interrupted!=SIGALRM)
        fprintf(stderr,"netlink wait: result=%d errno=%d signal=%d\n",result,error,netlink_interrupted);
    assert(result==-1 && error==EINTR && netlink_interrupted==SIGALRM);
}
static void raw_device_binding(int family) {
    int fd=socket(family,SOCK_RAW|SOCK_CLOEXEC,IPPROTO_UDP); assert(fd>=0);
    int copy=dup(fd); assert(copy>=0);
    assert(!setsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,"lo",2));
    char name[IFNAMSIZ];
    socklen_t size=3;
    assert(getsockopt(copy,SOL_SOCKET,SO_BINDTODEVICE,name,&size)<0 && errno==EINVAL && size==3);
    size=sizeof(name);
    assert(!getsockopt(copy,SOL_SOCKET,SO_BINDTODEVICE,name,&size) && size==3 && !strcmp(name,"lo"));
    int index=0;
    size=sizeof(index);
    assert(!getsockopt(fd,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size) && size==sizeof(index) && index==1);
    index=0;
    assert(!setsockopt(copy,SOL_SOCKET,SO_BINDTOIFINDEX,&index,sizeof(index)));
    size=0;
    assert(!getsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,name,&size) && !size);
    close(copy); close(fd);
}
static void raw_error_queue(void) {
    int fd=socket(AF_INET6,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,IPPROTO_ICMPV6);
    assert(fd>=0);
    int copy=dup(fd),one=1,zero=0;
    assert(copy>=0 && !setsockopt(copy,IPPROTO_IPV6,IPV6_RECVERR,&one,sizeof(one)));
    struct sockaddr_in6 loop={.sin6_family=AF_INET6,.sin6_addr=IN6ADDR_LOOPBACK_INIT};
    struct {
        struct icmp6_hdr error;
        struct ip6_hdr ip;
        struct icmp6_hdr request;
    } packet={.error={.icmp6_type=ICMP6_DST_UNREACH,.icmp6_code=ICMP6_DST_UNREACH_NOPORT},
        .ip={.ip6_flow=htonl(6U<<28),.ip6_plen=htons(8),.ip6_nxt=IPPROTO_ICMPV6,
             .ip6_src=loop.sin6_addr,.ip6_dst=loop.sin6_addr},
        .request={.icmp6_type=ICMP6_ECHO_REQUEST,.icmp6_id=htons(123)}};
    unsigned char body[sizeof(packet)];
    struct iovec vec[2]={{body,3},{body+3,sizeof(body)-3}};
    struct sockaddr_in6 peer={0};
    union { struct cmsghdr align; unsigned char bytes[128]; } control;
    struct msghdr msg={.msg_name=&peer,.msg_namelen=sizeof(peer),.msg_iov=vec,.msg_iovlen=2,
        .msg_control=&control,.msg_controllen=sizeof(control)};
    for (int pass=0;pass<3;++pass) {
        assert(sendto(fd,&packet,sizeof(packet),0,(void *)&loop,sizeof(loop))==sizeof(packet));
        if (pass==0) {
            int error=0;
            socklen_t len=sizeof(error);
            assert(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) && error==ECONNREFUSED);
            assert(recvmsg(copy,&msg,MSG_ERRQUEUE)==sizeof(packet.request));
            assert(!memcmp(body,&packet.request,sizeof(packet.request)) && msg.msg_flags==MSG_ERRQUEUE);
            assert(msg.msg_namelen==sizeof(peer) && IN6_IS_ADDR_LOOPBACK(&peer.sin6_addr));
            struct cmsghdr *h=CMSG_FIRSTHDR(&msg);
            assert(h && h->cmsg_level==IPPROTO_IPV6 && h->cmsg_type==IPV6_RECVERR);
            assert(h->cmsg_len==CMSG_LEN(sizeof(struct sock_extended_err)+sizeof(peer)));
            struct sock_extended_err *ee=(void *)CMSG_DATA(h);
            assert(ee->ee_errno==ECONNREFUSED && ee->ee_origin==SO_EE_ORIGIN_ICMP6);
            assert(ee->ee_type==ICMP6_DST_UNREACH && ee->ee_code==ICMP6_DST_UNREACH_NOPORT);
            const struct sockaddr_in6 *offender=(void *)(ee+1);
            assert(offender->sin6_family==AF_INET6 && IN6_IS_ADDR_LOOPBACK(&offender->sin6_addr));
        } else if (pass==1) {
            msg.msg_controllen=0;
            msg.msg_iovlen=1;
            assert(recvmsg(fd,&msg,MSG_ERRQUEUE)==3);
            assert(msg.msg_flags==(MSG_ERRQUEUE|MSG_TRUNC|MSG_CTRUNC));
        } else assert(!setsockopt(fd,IPPROTO_IPV6,IPV6_RECVERR,&zero,sizeof(zero)));
        assert(recvmsg(fd,&msg,MSG_ERRQUEUE)<0 && errno==EAGAIN);
        assert(recv(copy,body,sizeof(body),0)==sizeof(packet) && body[0]==ICMP6_DST_UNREACH);
    }
    close(copy); close(fd);
}
static void network_argument_widths(int route) {
    const unsigned long high=1UL<<32;
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    int enabled=1,domain=-1,available=-1;
    socklen_t size=sizeof(domain);
    long pass=syscall(SYS_setsockopt,high|pair[0],high|SOL_SOCKET,high|SO_PASSCRED,
        &enabled,high|sizeof(enabled));
    int monitor=syscall(SYS_socket,high|AF_NETLINK,high|SOCK_DGRAM|SOCK_CLOEXEC,high|NETLINK_KOBJECT_UEVENT);
    long get=syscall(SYS_getsockopt,high|route,high|SOL_SOCKET,high|SO_DOMAIN,&domain,&size);
    long set=syscall(SYS_setsockopt,route,high|SOL_NETLINK,high|NETLINK_PKTINFO,&enabled,high|sizeof(enabled));
    long query=syscall(SYS_ioctl,route,high|FIONREAD,&available);
    if (pass || monitor<0 || get || set || query)
        fprintf(stderr,"network widths: passcred=%ld monitor=%d get=%ld set=%ld ioctl=%ld\n",
            pass,monitor,get,set,query);
    assert(!pass);
    struct sockaddr_un unnamed={.sun_family=AF_UNIX};
    assert(syscall(SYS_sendto,pair[0],"x",1,0,&unnamed,high)==1);
    char byte;
    assert(recv(pair[1],&byte,1,MSG_DONTWAIT)==1 && byte=='x');
    assert(monitor>=0 && fcntl(monitor,F_GETFD)==FD_CLOEXEC);
    assert(!get && domain==AF_NETLINK && size==sizeof(domain));
    assert(!query && !available && !set);
    int info=0; size=sizeof(info);
    assert(!getsockopt(route,SOL_NETLINK,NETLINK_PKTINFO,&info,&size) && info==1);
    info=0;
    assert(!setsockopt(route,SOL_NETLINK,NETLINK_PKTINFO,&info,sizeof(info)));
    int protocol=0; size=sizeof(protocol);
    assert(!getsockopt(monitor,SOL_SOCKET,SO_PROTOCOL,&protocol,&size) && protocol==NETLINK_KOBJECT_UEVENT);
    /* A rejected length must not trigger a guest memory access. */
    const void *fault=(const void *)1;
    assert(syscall(SYS_bind,monitor,fault,sizeof(struct sockaddr_storage)+1)<0 && errno==EINVAL);
    assert(syscall(SYS_connect,route,fault,UINT32_MAX)<0 && errno==EINVAL);
    assert(syscall(SYS_setsockopt,route,SOL_NETLINK,NETLINK_PKTINFO,fault,UINT32_MAX)<0 && errno==EINVAL);
    struct sockaddr_nl address={.nl_family=AF_NETLINK};
    assert(!syscall(SYS_bind,monitor,&address,high|sizeof(address)));
    assert(!close(monitor) && !close(pair[0]) && !close(pair[1]));
}
static void check_unix_name(int fd,int peer,const struct sockaddr_un *expected,socklen_t size) {
    struct sockaddr_un actual;
    socklen_t bytes=sizeof(actual);
    int error=peer ? getpeername(fd,(void *)&actual,&bytes) : getsockname(fd,(void *)&actual,&bytes);
    assert(!error && bytes==size && !memcmp(&actual,expected,size));
}
int test_netlink_filter_guest(void);
static void offline_network(void) {
    int host=open("/proc/self/ns/net",O_RDONLY|O_CLOEXEC); assert(host>=0);
    struct stat before,after; assert(!fstat(host,&before));
    int inherited[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM,0,inherited));
    assert(!unshare(CLONE_NEWNET));
    generic_network();
    assert(!test_netlink_filter_guest());
    raw_device_binding(AF_INET);
    raw_device_binding(AF_INET6);
    assert(!stat("/proc/self/ns/net",&after) && before.st_ino!=after.st_ino);
    assert(socket(AF_INET,SOCK_STREAM,0)<0 && errno==EPROTONOSUPPORT);
    int route=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE); assert(route>=0);
    network_argument_widths(route);
    netlink_option_buffers(route);
    socklen_t short_option=1;
    int option=-1;
    assert(getsockopt(route,SOL_NETLINK,NETLINK_PKTINFO,&option,&short_option)<0
        && errno==EINVAL && short_option==1 && option==-1);
    int uevent=socket(AF_NETLINK,SOCK_DGRAM|SOCK_CLOEXEC,NETLINK_KOBJECT_UEVENT); assert(uevent>=0);
    netlink_option_buffers(uevent);
    struct sockaddr_nl source;
    struct msghdr invalid={.msg_name=&source,.msg_namelen=(socklen_t)-1};
    assert(recvmsg(uevent,&invalid,MSG_DONTWAIT)<0 && errno==EINVAL);
    close(uevent);
    netlink_receive_wait(route);
    struct timeval timeout={.tv_sec=60}, actual={0};
    assert(!setsockopt(route,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
    socklen_t length=sizeof(actual);
    int route_copy=dup(route); assert(route_copy>=0);
    const int netlink_options[]={NETLINK_BROADCAST_ERROR,NETLINK_NO_ENOBUFS};
    for (unsigned i=0;i<sizeof(netlink_options)/sizeof(netlink_options[0]);++i) {
        int value=0; socklen_t size=sizeof(value);
        assert(!getsockopt(route,SOL_NETLINK,netlink_options[i],&value,&size) && !value);
        value=7;
        assert(!setsockopt(route,SOL_NETLINK,netlink_options[i],&value,sizeof(value)));
        assert(!getsockopt(route_copy,SOL_NETLINK,netlink_options[i],&value,&size) && value==1);
        value=0;
        assert(!setsockopt(route_copy,SOL_NETLINK,netlink_options[i],&value,sizeof(value)));
        assert(!getsockopt(route,SOL_NETLINK,netlink_options[i],&value,&size) && !value);
    }
    assert(!getsockopt(route_copy,SOL_SOCKET,SO_SNDTIMEO,&actual,&length));
    assert(length==sizeof(actual) && actual.tv_sec==60 && !actual.tv_usec);
    timeout.tv_sec=0; timeout.tv_usec=20000;
    assert(!setsockopt(route_copy,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
    char packet[32];
    /* EVENT_WAIT: empty queue receive; the kernel timeout must return EAGAIN. */
    assert(recv(route,packet,sizeof(packet),0)<0 && errno==EAGAIN);
    timeout.tv_usec=1000000;
    assert(setsockopt(route,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))<0 && errno==EDOM);
    assert(setsockopt(route,SOL_SOCKET,SO_SNDTIMEO,&timeout,1)<0 && errno==EINVAL);
    assert(setsockopt(route,SOL_SOCKET,SO_SNDTIMEO,(void *)1,sizeof(timeout))<0 && errno==EFAULT);
    int bytes=65536;
    assert(!setsockopt(route,SOL_SOCKET,SO_RCVBUF,&bytes,sizeof(bytes)));
    length=sizeof(bytes); bytes=0;
    assert(!getsockopt(route_copy,SOL_SOCKET,SO_RCVBUF,&bytes,&length) && bytes>=65536);
    assert(setsockopt(route,SOL_SOCKET,SO_BINDTODEVICE,"wlan0",6)<0 && errno==EOPNOTSUPP);
    union { struct sockaddr_nl nl; struct sockaddr_storage storage; } padded={.nl.nl_family=AF_NETLINK};
    assert(!bind(route,(void *)&padded,sizeof(padded)));
    assert(bind(route_copy,(void *)&padded,sizeof(padded))<0 && errno==EINVAL);
    struct sockaddr_nl assigned;
    length=sizeof(assigned);
    assert(!getsockname(route,(void *)&assigned,&length) && length==sizeof(assigned) && assigned.nl_pid);
    assert(!bind(route_copy,(void *)&assigned,sizeof(assigned)));
    loopback_query(route,NLM_F_ACK,0,"lo",0);
    loopback_query(route,0,1,NULL,0);
    loopback_query(route,NLM_F_DUMP,0,NULL,0);
    loopback_query(route,0,0,"wlan0",-ENODEV);
    loopback_query(route,0,2,NULL,-ENODEV);
    routing_policy(route);
    int strict=1;
    assert(!setsockopt(route,SOL_NETLINK,NETLINK_GET_STRICT_CHK,&strict,sizeof(strict)));
    length=sizeof(strict); strict=0;
    assert(!getsockopt(route_copy,SOL_NETLINK,NETLINK_GET_STRICT_CHK,&strict,&length) && strict==1);
    loopback_query(route,NLM_F_DUMP,0,NULL,0);
    loopback_query(route,NLM_F_DUMP,1,NULL,-EINVAL);
    strict=0;
    assert(!setsockopt(route_copy,SOL_NETLINK,NETLINK_GET_STRICT_CHK,&strict,sizeof(strict)));
    int monitor=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE); assert(monitor>=0);
    int enabled_info=1,group=RTNLGRP_LINK,observed=0;
    assert(!setsockopt(monitor,SOL_NETLINK,NETLINK_PKTINFO,&enabled_info,sizeof(enabled_info)));
    assert(!setsockopt(monitor,SOL_NETLINK,NETLINK_ADD_MEMBERSHIP,&group,sizeof(group)));
    length=sizeof(observed);
    assert(!getsockopt(monitor,SOL_NETLINK,NETLINK_LIST_MEMBERSHIPS,&observed,&length));
    assert(observed==RTMGRP_LINK && length==sizeof(observed));
    struct { struct nlmsghdr header; struct ifinfomsg link; } up={
        .header={.nlmsg_len=sizeof(up),.nlmsg_type=RTM_NEWLINK,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK},
        .link={.ifi_index=1,.ifi_flags=IFF_UP,.ifi_change=IFF_UP}};
    const unsigned long high=1UL<<32;
    assert(syscall(SYS_sendto,route,&up,sizeof(up),high,&padded,high|sizeof(padded))==sizeof(up));
    struct { struct nlmsghdr header; struct nlmsgerr result; } ack;
    assert(recv(route,&ack,sizeof(ack),0)==sizeof(ack) && !ack.result.error);
    struct iovec empty[2]={0};
    assert(syscall(SYS_writev,route,NULL,1025UL)==-1 && errno==EINVAL);
    assert(syscall(SYS_writev,route,empty,UINT64_C(0x100000002))==0);
    struct md_msghdr oversized={.msg_iov=empty,.msg_iovlen=UINT64_C(0x100000002)};
    assert(syscall(SYS_sendmsg,route,&oversized,0)==-1 && errno==EMSGSIZE);
    assert(!read(monitor,packet,0));
    assert(!syscall(SYS_readv,monitor,NULL,0));
    assert(!readv(monitor,empty,2));
    assert(!syscall(SYS_readv,monitor,empty,UINT64_C(0x100000002)));
    assert(syscall(SYS_readv,monitor,NULL,1025)<0 && errno==EINVAL);
    assert(recv(monitor,packet,1,MSG_PEEK)==1);
    const size_t capacities[]={CMSG_SPACE(sizeof(struct nl_pktinfo)),CMSG_SPACE(sizeof(struct nl_pktinfo)),0,8,16,19,CMSG_SPACE(sizeof(struct nl_pktinfo))};
    for (unsigned attempt=0;attempt<sizeof(capacities)/sizeof(capacities[0]);++attempt) {
        char bytes[2048];
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct nl_pktinfo))]; } ancillary;
        struct sockaddr_nl source={0};
        struct iovec vector={bytes,attempt ? sizeof(bytes) : 1},many[1024];
        for (unsigned i=0;i<1024;++i) many[i]=(struct iovec){bytes+i,1};
        struct msghdr message={.msg_name=&source,.msg_namelen=sizeof(source),.msg_iov=&vector,.msg_iovlen=1,
            .msg_control=ancillary.bytes,.msg_controllen=capacities[attempt]};
        if (attempt==1) { message.msg_iov=many; message.msg_iovlen=1024; }
        int available=0; assert(!ioctl(monitor,FIONREAD,&available));
        ssize_t n=recvmsg(monitor,&message,MSG_PEEK|(attempt ? 0 : MSG_TRUNC));
        assert(n>(ssize_t)sizeof(struct nlmsghdr));
        assert(n==available);
        assert(source.nl_family==AF_NETLINK && !source.nl_pid && source.nl_groups==RTMGRP_LINK);
        size_t capacity=capacities[attempt];
        assert(message.msg_namelen==sizeof(source));
        assert(message.msg_controllen==(capacity<sizeof(struct cmsghdr) ? 0 : capacity));
        assert(!!(message.msg_flags&MSG_TRUNC)==!attempt);
        assert(!!(message.msg_flags&MSG_CTRUNC)==(capacity<CMSG_LEN(sizeof(struct nl_pktinfo))));
        struct cmsghdr *c=CMSG_FIRSTHDR(&message);
        if (capacity>=sizeof(struct cmsghdr)) {
            assert(c && c->cmsg_level==SOL_NETLINK && c->cmsg_type==NETLINK_PKTINFO);
            size_t expected=CMSG_LEN(sizeof(struct nl_pktinfo));
            assert(c->cmsg_len==(capacity<expected ? capacity : expected));
            if (capacity>=expected) assert(((struct nl_pktinfo *)CMSG_DATA(c))->group==RTNLGRP_LINK);
        } else assert(!c);
        if (attempt) {
            const struct nlmsghdr *h=(void *)bytes;
            assert(NLMSG_OK(h,n) && h->nlmsg_len>=NLMSG_LENGTH(sizeof(struct ifinfomsg)));
            assert(h->nlmsg_type==RTM_NEWLINK && !h->nlmsg_pid && !h->nlmsg_seq);
            assert(((const struct ifinfomsg *)NLMSG_DATA(h))->ifi_flags&IFF_UP);
        }
    }
    assert(!recv(monitor,packet,0,0));
    assert(recv(monitor,packet,sizeof(packet),0)<0 && errno==EAGAIN);
    netlink_vector_boundary(route,monitor);
    assert(!setsockopt(monitor,SOL_NETLINK,NETLINK_DROP_MEMBERSHIP,&group,sizeof(group)));
    length=sizeof(observed);
    assert(!getsockopt(monitor,SOL_NETLINK,NETLINK_LIST_MEMBERSHIPS,&observed,&length) && !observed);
    assert(bind(monitor,(void *)&assigned,sizeof(assigned))<0 && errno==EADDRINUSE);
    struct sockaddr_nl automatic={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK};
    assert(!bind(monitor,(void *)&automatic,sizeof(automatic)));
    length=sizeof(automatic);
    assert(!getsockname(monitor,(void *)&automatic,&length) && automatic.nl_pid
        && automatic.nl_pid!=assigned.nl_pid && automatic.nl_groups==RTMGRP_LINK);
    close(monitor);
    int pass=1;
    assert(!setsockopt(route,SOL_SOCKET,SO_PASSCRED,&pass,sizeof(pass)));
    length=sizeof(pass); pass=0;
    assert(!getsockopt(route,SOL_SOCKET,SO_PASSCRED,&pass,&length) && pass==1);
    assert(sendto(route,&up,sizeof(up),0,(void *)&padded,sizeof(padded))==sizeof(up));
    union { struct cmsghdr alignment; char bytes[CMSG_SPACE(sizeof(struct ucred))]; } credentials;
    struct iovec payload={&ack,sizeof(ack)};
    struct msghdr message={.msg_iov=&payload,.msg_iovlen=1,.msg_control=&credentials,.msg_controllen=sizeof(credentials)};
    assert(recvmsg(route,&message,0)==sizeof(ack) && !ack.result.error && !(message.msg_flags&MSG_CTRUNC));
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_CREDENTIALS
        && header->cmsg_len==CMSG_LEN(sizeof(struct ucred)));
    struct ucred *cred=(void *)CMSG_DATA(header);
    assert(!cred->pid && !cred->uid && !cred->gid);
    loopback_query(route,0,1,NULL,0);
    close(route_copy); close(route);
    raw_error_queue();
    int control=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0); assert(control>=0);
    struct ifreq interface={0}; memcpy(interface.ifr_name,"lo",3);
    assert(!ioctl(control,SIOCGIFINDEX,&interface) && interface.ifr_ifindex==1);
    interface.ifr_ifindex=0;
    assert(!syscall(SYS_ioctl,control,(1UL<<32)|SIOCGIFINDEX,&interface) && interface.ifr_ifindex==1);
    memcpy(interface.ifr_name,"wlan0",6);
    assert(ioctl(control,SIOCGIFINDEX,&interface)<0 && errno==ENODEV); close(control);
    int local[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,local));
    assert(write(inherited[0],"a",1)==1);
    char byte; assert(read(inherited[1],&byte,1)==1 && byte=='a');
    assert(write(local[0],"b",1)==1 && read(local[1],&byte,1)==1 && byte=='b');
    int copy=dup(local[0]); assert(copy>=0);
    /* A second socket in the same namespace must still see the binding
     * when the calling task moves elsewhere. */
    int independent=socket(AF_UNIX,SOCK_STREAM,0); assert(independent>=0);
    const unsigned long driver_command=_IOR('z',19,unsigned);
    unsigned value=0;
    for (unsigned i=0;i<2;++i)
        assert(ioctl(local[i],driver_command,&value)<0 && errno==ENOTTY);
    assert(!setns(host,CLONE_NEWNET));
    assert(!stat("/proc/self/ns/net",&after) && before.st_ino==after.st_ino);
    struct sockaddr_un address={.sun_family=AF_UNIX};
    assert(!bind(copy,(void *)&address,sizeof(sa_family_t)));
    socklen_t address_size=sizeof(address);
    assert(!getsockname(copy,(void *)&address,&address_size));
    assert(address_size>offsetof(struct sockaddr_un,sun_path)+1 && address_size<=sizeof(address)
        && address.sun_family==AF_UNIX && !address.sun_path[0]);
    check_unix_name(local[0],0,&address,address_size);
    check_unix_name(local[1],1,&address,address_size);
    assert(ioctl(copy,driver_command,&value)<0 && errno==ENOTTY);
    int enabled=1;
    assert(!ioctl(copy,FIONBIO,&enabled));
    int current_flags=fcntl(local[0],F_GETFL);
    assert(current_flags>=0 && (current_flags&O_NONBLOCK));
    int queued=-1;
    assert(!ioctl(copy,TIOCOUTQ,&queued) && queued==0);
    assert(!setsockopt(copy,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!unshare(CLONE_NEWUSER|CLONE_NEWNET));
        assert(setns(host,CLONE_NEWNET)<0 && errno==EPERM);
        assert(bind(copy,(void *)&address,address_size)<0 && errno==EINVAL);
        check_unix_name(copy,0,&address,address_size);
        assert(bind(independent,(void *)&address,address_size)<0 && errno==EADDRINUSE);
        close(independent);
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: namespace child exits; fixture alarm bounds a stuck syscall. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(independent); close(copy); close(host);
    for (unsigned i=0;i<2;++i) { close(local[i]); close(inherited[i]); }
    puts("PASS offline network: retained identity, loopback lookup, inherited IO, anonymous IPC and namespace authority");
}
static void namespace_argument_widths(void) {
    const unsigned long high=1UL<<32;
    int user=open("/proc/self/ns/user",O_RDONLY|O_CLOEXEC); assert(user>=0);
    int uts=open("/proc/self/ns/uts",O_RDONLY|O_CLOEXEC); assert(uts>=0);
    int process=syscall(SYS_pidfd_open,getpid(),0); assert(process>=0);
    uid_t owner=1234;
    long type=syscall(SYS_ioctl,high|user,high|NS_GET_NSTYPE,0);
    long result=syscall(SYS_ioctl,high|user,high|NS_GET_OWNER_UID,&owner);
    long related=syscall(SYS_ioctl,high|uts,high|NS_GET_USERNS,0);
    long from_pid=syscall(SYS_ioctl,high|process,high|0xff09,0);
    if (type!=CLONE_NEWUSER || result || owner || related<0 || from_pid<0)
        fprintf(stderr,"namespace widths: type=%ld owner=%ld/%u related=%ld pidfd=%ld\n",
            type,result,(unsigned)owner,related,from_pid);
    assert(type==CLONE_NEWUSER && !result && !owner);
    struct stat expected; assert(!fstat(user,&expected));
    const long handles[]={related,from_pid};
    for (unsigned i=0;i<2;++i) {
        int fd=(int)handles[i];
        struct stat st;
        assert(fd>=0 && fcntl(fd,F_GETFD)==FD_CLOEXEC && !fstat(fd,&st));
        assert(st.st_dev==expected.st_dev && st.st_ino==expected.st_ino);
        assert(!close(fd));
    }
    assert(syscall(SYS_ioctl,user,high|NS_GET_OWNER_UID,NULL)<0 && errno==EFAULT);
    assert(syscall(SYS_ioctl,process,high|0xff09,high)<0 && errno==EINVAL);
    assert(!close(process) && !close(uts) && !close(user));
}
static void pidfd_namespaces(void) {
    pid_t outer=fork(); assert(outer>=0);
    if (!outer) {
        assert(!unshare(CLONE_NEWPID));
        pid_t inner=fork(); assert(inner>=0);
        if (!inner) {
            assert(getpid()==1);
            int process=syscall(SYS_pidfd_open,getpid(),0); assert(process>=0);
            const char *names[]={"cgroup","ipc","mnt","net","pid","pid_for_children",NULL,NULL,"user","uts"};
            for (unsigned i=0;i<10;++i) {
                int ns=ioctl(process,0xff01+i,0);
                if (!names[i]) { assert(ns<0 && errno==EOPNOTSUPP); continue; }
                if (ns<0) fprintf(stderr,"pidfd namespace %s: %s\n",names[i],strerror(errno));
                assert(ns>=0 && fcntl(ns,F_GETFD)==FD_CLOEXEC);
                char path[64]; snprintf(path,sizeof(path),"/proc/self/ns/%s",names[i]);
                struct stat expected,actual;
                assert(!stat(path,&expected) && !fstat(ns,&actual));
                assert(expected.st_dev==actual.st_dev && expected.st_ino==actual.st_ino);
                assert(ioctl(ns,NS_GET_NSTYPE)>0);
                struct statfs fs; assert(!fstatfs(ns,&fs) && fs.f_type==NSFS_MAGIC);
                close(ns);
            }
            assert(ioctl(process,0xff09,1)<0 && errno==EINVAL);
            close(process);
            assert(ioctl(process,0xff09,0)<0 && errno==EBADF);
            _exit(0);
        }
        int status;
        /* EVENT_WAIT: namespace init termination, bounded by the fixture alarm. */
        assert(waitpid(inner,&status,0)==inner && WIFEXITED(status) && !WEXITSTATUS(status));
        _exit(0);
    }
    int status;
    assert(waitpid(outer,&status,0)==outer && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS pidfd namespaces: same identities as proc, CLOEXEC, type, arguments and closed handles");
}
int test_namespace_handles_guest(void) {
    alarm(60);
    assert(!chmod("/",0755) && !chmod("/tmp",01777));
    controller_catalogue();
    process_directory();
    retained_proc();
    namespace_argument_widths();
    pidfd_namespaces();
    directory_handles();
    retained_proc_chroot();
    unsupported_namespaces();
    namespace_mounts();
    namespace_mount_lifetime(0);
    offline_network();
    const char *names[]={"user","mnt","uts","ipc"};
    int types[]={CLONE_NEWUSER,CLONE_NEWNS,CLONE_NEWUTS,CLONE_NEWIPC};
    int fds[4]; struct stat before[4];
    for (unsigned i=0;i<4;++i) {
        char path[128], label[128], expected[128];
        snprintf(path,sizeof(path),"/proc/self/ns/%s",names[i]);
        assert(!stat(path,before+i) && S_ISREG(before[i].st_mode));
        fds[i]=open(path,O_RDONLY|O_CLOEXEC); assert(fds[i]>=0);
        struct stat value; struct statfs fs;
        assert(!fstat(fds[i],&value) && value.st_ino==before[i].st_ino && value.st_dev==before[i].st_dev);
        assert(value.st_blksize==getpagesize());
        assert(!fstatfs(fds[i],&fs) && fs.f_type==NSFS_MAGIC);
        assert(!statfs(path,&fs) && fs.f_type==NSFS_MAGIC);
        assert(!lstat(path,&value) && S_ISLNK(value.st_mode));
        assert(value.st_blksize==1024);
        ssize_t n=readlink(path,label,sizeof(label)-1); assert(n>0); label[n]=0;
        snprintf(expected,sizeof(expected),"%s:[%llu]",names[i],(unsigned long long)before[i].st_ino);
        assert(!strcmp(label,expected));
        assert(open(path,O_WRONLY)<0 && errno==EACCES);
        assert(open(path,O_RDONLY|O_NOFOLLOW)<0 && errno==ELOOP);
        int linkfd=open(path,O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(linkfd>=0);
        assert(!fstat(linkfd,&value) && S_ISLNK(value.st_mode));
        n=readlinkat(linkfd,"",label,sizeof(label)-1); assert(n>0); label[n]=0;
        assert(!strcmp(label,expected));
        assert(readlinkat(linkfd,"",label,1)==1 && label[0]==expected[0]);
        assert(syscall(SYS_readlinkat,linkfd,"",label,0)<0 && errno==EINVAL);
        int linkcopy=dup(linkfd); assert(linkcopy>=0); close(linkfd);
        n=readlinkat(linkcopy,"",label,sizeof(label)-1); assert(n>0); label[n]=0;
        assert(!strcmp(label,expected)); close(linkcopy);
        assert(readlinkat(fds[i],"",label,sizeof(label))<0 && errno==EINVAL);
        int type=ioctl(fds[i],NS_GET_NSTYPE);
        if (type!=types[i]) fprintf(stderr,"namespace %s ioctl type=%d errno=%d expected=%d\n",names[i],type,errno,types[i]);
        assert(type==types[i]);
        assert(read(fds[i],label,sizeof(label))<0 && errno==EINVAL);
        assert(lseek(fds[i],0,SEEK_SET)<0 && errno==ESPIPE);
        snprintf(path,sizeof(path),"/proc/self/fd/%d",fds[i]);
        n=readlink(path,label,sizeof(label)-1); assert(n>0); label[n]=0;
        assert(!strcmp(label,expected));
        int copy=open(path,O_RDONLY|O_CLOEXEC); assert(copy>=0);
        assert(ioctl(copy,NS_GET_NSTYPE)==types[i]); close(copy);
    }
    uid_t owner=1234;
    assert(!ioctl(fds[0],NS_GET_OWNER_UID,&owner) && !owner);
    assert(ioctl(fds[1],NS_GET_OWNER_UID,&owner)<0 && errno==EINVAL);
    assert(ioctl(fds[0],NS_GET_PARENT)<0 && errno==EPERM);
    for (unsigned i=1;i<4;++i) {
        int related=ioctl(fds[i],NS_GET_USERNS); assert(related>=0);
        struct stat st; assert(!fstat(related,&st));
        assert(st.st_ino==before[0].st_ino && st.st_dev==before[0].st_dev);
        assert(ioctl(related,NS_GET_NSTYPE)==CLONE_NEWUSER);
        assert(fcntl(related,F_GETFD)==FD_CLOEXEC); close(related);
        assert(ioctl(fds[i],NS_GET_PARENT)<0 && errno==EINVAL);
    }
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWUTS|CLONE_NEWIPC));
        int self=open("/proc/self/ns/user",O_RDONLY); assert(self>=0);
        assert(ioctl(self,NS_GET_PARENT)<0 && errno==EPERM); close(self);
        assert(ioctl(fds[1],NS_GET_USERNS)<0 && errno==EPERM);
        int uts=open("/proc/self/ns/uts",O_RDONLY); assert(uts>=0);
        int owner=ioctl(uts,NS_GET_USERNS); assert(owner>=0);
        struct stat user, related;
        assert(!stat("/proc/self/ns/user",&user) && !fstat(owner,&related));
        assert(user.st_dev==related.st_dev && user.st_ino==related.st_ino);
        close(owner); close(uts);
        for (unsigned i=0;i<4;++i) {
            char path[128]; snprintf(path,sizeof(path),"/proc/self/ns/%s",names[i]);
            struct stat current, retained;
            assert(!stat(path,&current) && current.st_ino!=before[i].st_ino);
            assert(!fstat(fds[i],&retained) && retained.st_ino==before[i].st_ino);
            close(fds[i]);
        }
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: exact child exit, bounded by the fixture alarm. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    for (unsigned i=0;i<4;++i) {
        struct stat value; assert(!fstat(fds[i],&value) && value.st_ino==before[i].st_ino);
        close(fds[i]);
    }
    assert(!access("/proc/self/ns/net",F_OK));
    assert(!access("/proc/self/ns/pid",F_OK));
    puts("PASS guest namespace handles: stable identities, retained resources, metadata, links, ioctls and independent unshare");
    return 0;
}
