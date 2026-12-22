#define _GNU_SOURCE
#include "test_mount_api.h"
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/seccomp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>

static void check_ioctls(int fd,int error) {
    const unsigned long commands[]={
        FS_IOC_GETFLAGS,FS_IOC_SETFLAGS,FS_IOC_GETVERSION,FS_IOC_SETVERSION,
        FS_IOC_FSGETXATTR,FS_IOC_FSSETXATTR
    };
    struct fsxattr value={0};
    for (size_t i=0;i<sizeof(commands)/sizeof(*commands);i++)
        assert(syscall(SYS_ioctl,fd,commands[i],&value)==-1 && errno==error);
}

static void filesystem_ioctls(int native) {
    int regular=open("ioctl-file",O_CREAT|O_EXCL|O_RDWR,0600);
    int directory=open(".",O_RDONLY|O_DIRECTORY);
    assert(regular>=0 && directory>=0);
    check_ioctls(regular,ENOTTY);
    check_ioctls(directory,ENOTTY);
    int copy=dup(regular); assert(copy>=0);
    check_ioctls(copy,ENOTTY);
    assert(!close(copy));
    int invalid=open("ioctl-file",O_PATH); assert(invalid>=0);
    check_ioctls(invalid,EBADF);
    assert(!close(invalid));
    check_ioctls(invalid,EBADF);
    copy=transfer_fd(regular,0);
    check_ioctls(copy,ENOTTY);
    assert(!close(copy));
    create("ioctl-alias","");
    assert(!mount("ioctl-file","ioctl-alias",NULL,MS_BIND,NULL));
    int alias=open("ioctl-alias",O_RDONLY); assert(alias>=0);
    check_ioctls(alias,ENOTTY);
    assert(!close(alias) && !umount2("ioctl-alias",MNT_DETACH) && !unlink("ioctl-alias"));
    int tree=detached_tmpfs(0);
    int temporary=openat(tree,".",O_RDONLY|O_DIRECTORY); assert(temporary>=0);
    check_ioctls(temporary,ENOTTY);
    assert(!close(temporary) && !close(tree));

    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        struct sock_filter allow=BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
        struct sock_fprog program={.len=1,.filter=&allow};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
        check_ioctls(regular,ENOTTY);
        check_ioctls(directory,ENOTTY);
        _exit(0);
    }
    wait_success(pid);
    assert(!close(directory) && !close(regular) && !unlink("ioctl-file"));

    long flags=0;
    int fd=openat(native,"mount-api",O_RDONLY); assert(fd>=0);
    assert(syscall(SYS_ioctl,fd,FS_IOC_SETFLAGS,&flags)==-1 && errno==EROFS);
    assert(!close(fd));
    int pair[2],bytes=0;
    assert(!pipe(pair) && write(pair[1],"abc",3)==3);
    assert(!ioctl(pair[0],FIONREAD,&bytes) && bytes==3);
    assert(!close(pair[0]) && !close(pair[1]));
    puts("PASS filesystem ioctl provider ownership, transfer, sandbox and native IO");
}

static void denied(int dir,const char *name) {
    assert(openat(dir,name,O_RDONLY)==-1 && errno==ELOOP);
}

static void inspect_link(int dir,const char *name,const char *expected) {
    struct stat st;
    char link[PATH_MAX];
    assert(!fstatat(dir,name,&st,AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode));
    ssize_t n=readlinkat(dir,name,link,sizeof(link));
    assert(n>0 && n<(ssize_t)sizeof(link));
    if (expected) assert(n==(ssize_t)strlen(expected) && !memcmp(link,expected,n));
}

static void detached_links(void) {
    const unsigned nosym=MOUNT_ATTR_NOSYMFOLLOW;
    int tree=detached_tmpfs(nosym);
    int data=openat(tree,"value",O_CREAT|O_RDWR,0600);
    assert(data>=0 && write(data,"value",5)==5 && !close(data));
    assert(!symlinkat("value",tree,"link"));
    denied(tree,"link");
    inspect_link(tree,"link","value");
    int link=openat(tree,"link",O_PATH|O_NOFOLLOW);
    struct stat st;
    assert(link>=0 && !fstat(link,&st) && S_ISLNK(st.st_mode) && !close(link));
    assert(!mkdir("nosym",0700) && !mkdir("sym",0700));
    attach(tree,"nosym");
    assert(!mount("nosym","sym",NULL,MS_BIND,NULL));
    change_attributes("sym",0,nosym);
    check_value("sym/link","value");
    denied(AT_FDCWD,"nosym/link");
    assert(stat("nosym/link",&st)==-1 && errno==ELOOP);
    inspect_link(AT_FDCWD,"nosym/link","value");
    assert(!mkdir("nosym/dir",0700) && !symlink("dir","nosym/dirlink"));
    assert(open("nosym/dirlink/new",O_CREAT|O_WRONLY,0600)==-1 && errno==ELOOP);
    assert(stat("nosym/dirlink/",&st)==-1 && errno==ELOOP);
    assert(view_flags("nosym")&MD_ST_NOSYMFOLLOW);
    assert(!(view_flags("sym")&MD_ST_NOSYMFOLLOW));
    struct mount_row root=mount_row("/"),tmp=mount_row("nosym");
    assert(has_option(tmp.options,"nosymfollow"));
    assert(strcmp(root.type,"guestfs") && !strncmp(root.source,"guest:",6));
    assert(!strcmp(tmp.type,"tmpfs") && strcmp(tmp.source,root.source));
    free(root.line); free(tmp.line);

    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        private_user_mounts();
        denied(AT_FDCWD,"nosym/link");
        /* Unlike readonly/noexec, nosymfollow is not locked on namespace copy. */
        change_attributes("nosym",0,nosym);
        check_value("nosym/link","value");
        _exit(0);
    }
    wait_success(pid);
    denied(AT_FDCWD,"nosym/link");
    assert(!mount(NULL,"nosym",NULL,MS_BIND|MS_REMOUNT,NULL));
    int reopened=openat(tree,"link",O_RDONLY); assert(reopened>=0 && !close(reopened));
    assert(!mount(NULL,"nosym",NULL,MS_BIND|MS_REMOUNT|MS_NOSYMFOLLOW,NULL));
    denied(tree,"link");
    assert(!umount2("nosym",MNT_DETACH));
    denied(tree,"link");
    assert(!close(tree) && !umount2("sym",MNT_DETACH));
    assert(!rmdir("nosym") && !rmdir("sym"));
}

static void native_link(int native) {
    int file=openat(native,"mount-api",O_RDONLY);
    int link=openat(native,"linked",O_RDONLY);
    struct stat a,b;
    assert(file>=0 && link>=0 && !fstat(file,&a) && !fstat(link,&b));
    assert(a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_size>0);
    char left[4096],right[4096];
    off_t total=0;
    for (;;) {
        ssize_t n=read(file,left,sizeof(left));
        assert(n>=0 && read(link,right,sizeof(right))==n && !memcmp(left,right,(size_t)n));
        if (!n) break;
        total+=n;
    }
    assert(total==a.st_size && !close(file) && !close(link));
}

static void proc_links(int native) {
    assert(!mkdir("nosym-proc",0700) && !mount("none","nosym-proc","proc",MS_NOSYMFOLLOW,NULL));
    struct stat st;
    assert(stat("nosym-proc/self",&st)==-1 && errno==ELOOP);
    assert(stat("nosym-proc/thread-self/status",&st)==-1 && errno==ELOOP);
    char pid[32],path[64];
    snprintf(pid,sizeof(pid),"%d",getpid());
    inspect_link(AT_FDCWD,"nosym-proc/self",pid);
    snprintf(path,sizeof(path),"nosym-proc/%s",pid);
    int task=open(path,O_PATH|O_DIRECTORY); assert(task>=0);
    int fd=openat(task,"status",O_RDONLY);
    char byte;
    assert(fd>=0 && read(fd,&byte,1)==1 && !close(fd));
    fd=openat(native,"mount-api",O_RDONLY); assert(fd>=0);
    snprintf(path,sizeof(path),"fd/%d",fd);
    const char *names[]={"exe","root","cwd","ns/mnt",path};
    for (size_t i=0;i<sizeof(names)/sizeof(*names);i++) {
        denied(task,names[i]);
        inspect_link(task,names[i],NULL);
    }
    assert(!close(fd) && !close(task) && !umount2("nosym-proc",MNT_DETACH) && !rmdir("nosym-proc"));
}

static uint64_t fd_mount(int fd) {
    char path[64];
    snprintf(path,sizeof(path),"/proc/self/fdinfo/%d",fd);
    FILE *stream=fopen(path,"re"); assert(stream);
    char *line=NULL;
    size_t capacity=0;
    uint64_t mount=0,ino=0;
    int found_mount=0,found_ino=0;
    while (getline(&line,&capacity,stream)>=0) {
        found_mount+=sscanf(line,"mnt_id: %" SCNu64,&mount)==1;
        found_ino+=sscanf(line,"ino: %" SCNu64,&ino)==1;
    }
    free(line);
    assert(found_mount==1 && found_ino==1 && !ferror(stream) && feof(stream) && !fclose(stream));
    struct stat st;
    assert(!fstat(fd,&st) && st.st_ino==ino);
    return mount;
}

static void sysctl_mounts(void) {
    const char *source="/proc/sys/kernel/domainname";
    int parent=open("/proc/sys/kernel",O_PATH),control=open(source,O_PATH);
    assert(parent>=0 && control>=0 && fd_mount(parent)==fd_mount(control));
    assert(!close(parent) && !close(control));
    create("sysctl","");
    assert(!mount(source,"sysctl",NULL,MS_BIND,NULL));
    char *previous=read_text(source);
    check_value("sysctl",previous);
    struct stat a,b;
    assert(!stat("sysctl",&a) && !stat(source,&b) && a.st_ino==b.st_ino);
    control=open("sysctl",O_PATH); assert(control>=0);
    uint64_t id=fd_mount(control);
    assert(id==check_mount_root(AT_FDCWD,"sysctl",1) && id==check_mount_root(control,"",1));
    assert(!close(control));
    change_attributes("sysctl",MOUNT_ATTR_RDONLY,0);
    write_denied("sysctl");
    assert(!umount2("sysctl",MNT_DETACH) && !unlink("sysctl"));
    puts("PASS typed sysctl bind mount and readonly policy");

    const char *domain="proc/sys/kernel/domainname";
    assert(!unshare(CLONE_NEWUTS) && !mkdir("proc",0700) && !mount("proc","proc","proc",0,NULL));
    control=syscall(SYS_open_tree,AT_FDCWD,domain,OPEN_TREE_CLOEXEC|AT_SYMLINK_NOFOLLOW);
    assert(control>=0);
    id=check_mount_root(AT_FDCWD,domain,0);
    assert(id==check_mount_root(control,"",0));
    int copy=dup(control);
    assert(copy>=0 && id==check_mount_root(copy,"",0) && !close(copy));
    copy=transfer_fd(control,0);
    assert(id==check_mount_root(copy,"",0) && !close(copy) && !close(control));
    check_value(domain,previous);
    write_file(domain,"md-proc-view\n");
    check_value(domain,"md-proc-view\n");
    check_value(source,"md-proc-view\n");
    write_file(domain,previous);
    free(previous);
    change_attributes("proc",MOUNT_ATTR_RDONLY,0);
    write_denied(domain);
    assert(!umount2("proc",MNT_DETACH) && !rmdir("proc"));
    puts("PASS mounted proc sysctl write and readonly policy");
}

void test_mount_providers(const char *native) {
    int context=syscall(SYS_fsopen,"cgroup2",FSOPEN_CLOEXEC);
    assert(context>=0 && !unshare(CLONE_NEWCGROUP));
    assert(syscall(SYS_fsconfig,context,FSCONFIG_CMD_CREATE,NULL,NULL,0)==-1 && errno==EPERM);
    assert(!close(context));
    puts("PASS cgroup fscontext retains namespace authority");

    int dir=open(native,O_PATH|O_DIRECTORY); assert(dir>=0);
    filesystem_ioctls(dir);
    detached_links();
    native_link(dir);
    change_attributes(native,MOUNT_ATTR_NOSYMFOLLOW,0);
    denied(dir,"linked");
    inspect_link(dir,"linked","mount-api");
    change_attributes(native,0,MOUNT_ATTR_NOSYMFOLLOW);
    native_link(dir);
    proc_links(dir);
    assert(!close(dir));
    puts("PASS nosymfollow: detached/native/proc, alias, remount, retained FD and namespace locks");
    sysctl_mounts();
}
