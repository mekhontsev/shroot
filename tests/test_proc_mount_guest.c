#define _GNU_SOURCE
#include "test_directory_entries.h"
#include <assert.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#define PROC_SCOPE (RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV)

static void check_file(int root,const char *path,const char *native_cgroup) {
    struct stat expected,found;
    assert(!fstatat(root,path,&expected,0));
    for (int scoped=0;scoped<2;++scoped) {
        int fd;
        if (scoped) {
            struct open_how how={.flags=O_RDONLY|O_CLOEXEC,.resolve=PROC_SCOPE};
            fd=syscall(SYS_openat2,root,path,&how,sizeof(how));
        } else fd=openat(root,path,O_RDONLY|O_CLOEXEC);
        assert(fd>=0 && !fstat(fd,&found));
        assert(found.st_dev==expected.st_dev && found.st_ino==expected.st_ino);
        char data[65536];
        ssize_t size=read(fd,data,sizeof(data)-1);
        assert(size>0 && !close(fd));
        if (strstr(path,"/cgroup")) {
            data[size]=0;
            size_t length=strlen(native_cgroup);
            while (size && (data[size-1]=='\n' || data[size-1]=='\r')) data[--size]=0;
            while (length && (native_cgroup[length-1]=='\n' || native_cgroup[length-1]=='\r')) --length;
            assert((size_t)size==length && !memcmp(data,native_cgroup,length));
        }
    }
}

static void external_task(int root,int native_pid,const char *native_cgroup) {
    const char *names[]={"status","stat","limits","cgroup"};
    for (size_t i=0;i<sizeof(names)/sizeof(*names);++i) {
        char path[80];
        assert(snprintf(path,sizeof(path),"%d/%s",native_pid,names[i])<(int)sizeof(path));
        check_file(root,path,native_cgroup);
    }
}

static void scoped_open(int root,const char *path,unsigned resolve,int expected) {
    struct open_how how={.flags=O_RDONLY|O_CLOEXEC,.resolve=resolve};
    int fd=syscall(SYS_openat2,root,path,&how,sizeof(how));
    if (expected) { assert(fd==-1 && errno==expected); return; }
    assert(fd>=0);
    char data[4096];
    assert(read(fd,data,sizeof(data))>=0 && !close(fd));
}

static void scoped_controls(int root,int native_pid,const char *native_cgroup) {
    external_task(root,native_pid,native_cgroup);
    const char *controls[]={"setgroups","uid_map","gid_map","status","stat",
        "limits","cgroup","mounts","mountinfo","cmdline","auxv"};
    for (size_t i=0;i<sizeof(controls)/sizeof(*controls);++i) {
        char path[80];
        assert(snprintf(path,sizeof(path),"self/%s",controls[i])<(int)sizeof(path));
        scoped_open(root,path,PROC_SCOPE,0);
        scoped_open(root,path,RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV,0);
        scoped_open(root,path,PROC_SCOPE|RESOLVE_NO_SYMLINKS,ELOOP);
        char parent[96];
        assert(snprintf(parent,sizeof(parent),"%s/..",path)<(int)sizeof(parent));
        scoped_open(root,parent,PROC_SCOPE,ENOTDIR);
    }
    scoped_open(root,"../self/setgroups",PROC_SCOPE,EXDEV);
    const char *links[]={"exe","root","cwd","ns/mnt","fd/0"};
    for (size_t i=0;i<sizeof(links)/sizeof(*links);++i) {
        char path[80];
        assert(snprintf(path,sizeof(path),"self/%s",links[i])<(int)sizeof(path));
        scoped_open(root,path,PROC_SCOPE,ELOOP);
    }
}

static void denied_control(int root,const char *name,mode_t type) {
    struct stat st;
    assert(!fstatat(root,name,&st,0) && (st.st_mode&(S_IFMT|07777))==type);
    int fd=openat(root,name,O_PATH|O_CLOEXEC); assert(fd>=0);
    struct stat pinned;
    assert(!fstat(fd,&pinned) && pinned.st_ino==st.st_ino && pinned.st_dev==st.st_dev && !close(fd));
    assert(openat(root,name,O_RDONLY)==-1 && errno==EACCES);
    if (type==S_IFREG) assert(openat(root,name,O_WRONLY)==-1 && errno==EACCES);
}

static void blocked_entries(const char *target) {
    struct { const char *name; mode_t type; int found; } controls[]={
        {"sysrq-trigger",S_IFREG,0},{"kcore",S_IFREG,0},{"kmsg",S_IFREG,0},
        {"keys",S_IFREG,0},{"kallsyms",S_IFREG,0},{"timer_list",S_IFREG,0},
        {"timer_stats",S_IFREG,0},{"latency_stats",S_IFREG,0},{"sched_debug",S_IFREG,0},
        {"interrupts",S_IFREG,0},{"asound",S_IFDIR,0},{"acpi",S_IFDIR,0},{"scsi",S_IFDIR,0}
    };
    size_t count=sizeof(controls)/sizeof(*controls);
    DIR *dir=opendir(target); assert(dir);
    for (struct dirent *entry;(entry=md_test_directory_next(dir));)
        for (size_t i=0;i<count;++i)
            if (!strcmp(entry->d_name,controls[i].name)) ++controls[i].found;
    for (size_t i=0;i<count;++i) {
        assert(controls[i].found==1);
        denied_control(dirfd(dir),controls[i].name,controls[i].type);
    }
    assert(!closedir(dir));
}

int test_proc_mount_guest(const char *target,int native_pid,const char *native_cgroup) {
    assert(native_pid>0);
    int root=open("/proc",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(root>=0);
    external_task(root,native_pid,native_cgroup);
    assert(!close(root));

    int ctx=syscall(SYS_fsopen,"proc",FSOPEN_CLOEXEC); assert(ctx>=0);
    assert(!syscall(SYS_fsconfig,ctx,FSCONFIG_CMD_CREATE,NULL,NULL,0));
    int tree=syscall(SYS_fsmount,ctx,FSMOUNT_CLOEXEC,0);
    assert(tree>=0 && !close(ctx));
    scoped_controls(tree,native_pid,native_cgroup);
    assert(!close(tree));
    puts("PASS detached proc scoped controls and traversal restrictions");

    assert(!mkdir(target,0700));
    assert(!mount("proc",target,"proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
    root=open(target,O_PATH|O_DIRECTORY|O_CLOEXEC); assert(root>=0);
    scoped_controls(root,native_pid,native_cgroup);
    assert(!close(root));
    blocked_entries(target);
    puts("PASS mounted proc retains inaccessible kernel-control mount targets");
    const char *names[]={"irq","bus","fs","version"};
    for (size_t i=0;i<sizeof(names)/sizeof(*names);++i) {
        char *path; assert(asprintf(&path,"%s/%s",target,names[i])>0);
        struct stat before,pinned; assert(!stat(path,&before));
        int fd=open(path,O_PATH|O_CLOEXEC);
        assert(fd>=0 && !fstat(fd,&pinned) && pinned.st_ino==before.st_ino && !close(fd));
        assert(!mount(path,path,NULL,MS_BIND|MS_REC,NULL));
        assert(!mount(NULL,path,NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
        struct statvfs fs; assert(!statvfs(path,&fs) && (fs.f_flag&ST_RDONLY));
        free(path);
    }
    char *version; assert(asprintf(&version,"%s/version",target)>0);
    struct utsname kernel; assert(!uname(&kernel));
    int version_fd=open(version,O_RDONLY|O_CLOEXEC); assert(version_fd>=0);
    char content[4096];
    ssize_t length=read(version_fd,content,sizeof(content)-1);
    assert(length>0 && !close(version_fd));
    content[length]=0; assert(strstr(content,kernel.release));
    int fd=open(version,O_WRONLY);
    assert(fd==-1 && errno==EROFS);
    free(version);
    assert(!umount2(target,MNT_DETACH) && !rmdir(target));
    puts("PASS proc bind/remount, readonly metadata and denied data open");
    return 0;
}
