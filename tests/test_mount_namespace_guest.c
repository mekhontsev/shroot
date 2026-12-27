#define _GNU_SOURCE
#include <assert.h>
#include <asm/ioctls.h>
#include <asm/termbits.h>
#include <errno.h>
#include <fcntl.h>
#include "test_fd_flags.h"
#include <inttypes.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <poll.h>
#include "../src/statx_abi.h"
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t id(int fd, const char *path) {
    struct md_statx st={0};
    assert(!syscall(SYS_statx,fd,path,*path ? 0 : AT_EMPTY_PATH,STATX_MNT_ID,&st));
    assert(st.stx_mask&STATX_MNT_ID); assert(st.stx_mnt_id);
    return st.stx_mnt_id;
}
static void fdinfo_path_matches(int fd,const char *name) {
    struct md_statx st={0};
    assert(!syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_MNT_ID|STATX_INO,&st));
    char line[256];
    FILE *info=fopen(name,"re"); assert(info);
    uint64_t mount=0,inode=0;
    unsigned mounts=0,inodes=0;
    while (fgets(line,sizeof(line),info)) {
        if (!strncmp(line,"mnt_id:",7)) { ++mounts; assert(sscanf(line+7,"%" SCNu64,&mount)==1); }
        if (!strncmp(line,"ino:",4)) { ++inodes; assert(sscanf(line+4,"%" SCNu64,&inode)==1); }
    }
    assert(!ferror(info)); fclose(info);
    if (mounts!=1 || inodes!=1 || mount!=st.stx_mnt_id || inode!=st.stx_ino)
        fprintf(stderr,"%s: mnt_id=%" PRIu64 " (%u), ino=%" PRIu64 " (%u); expected %" PRIu64 ":%" PRIu64 "\n",
            name,mount,mounts,inode,inodes,(uint64_t)st.stx_mnt_id,(uint64_t)st.stx_ino);
    assert(mounts==1 && inodes==1);
    assert((st.stx_mask&STATX_INO) && (!mount || (st.stx_mask&STATX_MNT_ID)));
    assert(mount==st.stx_mnt_id && inode==st.stx_ino);
}
static void fdinfo_matches(int fd) {
    char path[64]; snprintf(path,sizeof(path),"/proc/self/fdinfo/%d",fd);
    fdinfo_path_matches(fd,path);
}
static void reused_fdinfo(int bound) {
    /* A different bind of the same inode has identical native fdinfo IDs. */
    int alias=dup(bound); assert(alias>=0);
    char name[64],byte;
    snprintf(name,sizeof(name),"/proc/self/fdinfo/%d",alias);
    int held=open(name,O_RDONLY|O_CLOEXEC); assert(held>=0 && pread(held,&byte,1,0)==1);
    int from=open("/tmp/source/value",O_RDONLY), to=open("/tmp/source",O_PATH|O_DIRECTORY);
    assert(from>=0 && to>=0);
    assert(id(from,"")!=id(bound,"") && dup2(from,alias)==alias);
    assert(pread(held,&byte,1,0)<0 && errno==ESTALE);
    fdinfo_matches(alias);
    close(held); close(alias);
    struct stat a,b;
    assert(!fstat(from,&a) && !fstat(to,&b) && a.st_ino!=b.st_ino && id(from,"")==id(to,""));
    snprintf(name,sizeof(name),"/proc/self/fdinfo/%d",from);
    held=open(name,O_RDONLY|O_CLOEXEC); assert(held>=0 && pread(held,&byte,1,0)==1);
    assert(dup3(to,from,O_CLOEXEC)==from);
    assert(pread(held,&byte,1,0)<0 && errno==ESTALE);
    fdinfo_matches(from);
    FILE *info=fopen(name,"re"); assert(info);
    char line[256]; unsigned flags=0,count=0;
    while (fgets(line,sizeof(line),info)) if (!strncmp(line,"flags:",6)) {
        assert(sscanf(line+6,"%o",&flags)==1); ++count;
    }
    assert(!ferror(info) && count==1 && (flags&(O_PATH|O_CLOEXEC))==(O_PATH|O_CLOEXEC));
    fclose(info);
    assert(!close(from) && pread(held,&byte,1,0)<0 && errno==ENOENT);
    close(held); close(to);
}
static void anonymous_fdinfo(void) {
    int fd=eventfd(7,EFD_CLOEXEC); assert(fd>=0);
    fdinfo_matches(fd);
    char name[64],line[256];
    snprintf(name,sizeof(name),"/proc/self/fdinfo/%d",fd);
    FILE *info=fopen(name,"re"); assert(info);
    int inode_seen=0,count_seen=0;
    while (fgets(line,sizeof(line),info)) {
        if (!strncmp(line,"ino:",4)) inode_seen=1;
        if (!strncmp(line,"eventfd-count:",14)) {
            uint64_t count;
            assert(inode_seen && sscanf(line+14,"%" SCNx64,&count)==1 && count==7);
            ++count_seen;
        }
    }
    assert(!ferror(info) && count_seen==1);
    fclose(info); close(fd);
}
static void foreign_fdinfo(int bound,const char *path_original,int flags) {
    int original=open(path_original,flags|O_CLOEXEC),command[2],done[2];
    assert(original>=0 && !pipe(command) && !pipe(done));
    pid_t child=fork(); assert(child>=0);
    char byte='x';
    if (!child) {
        close(command[1]); close(done[0]);
        /* EVENT_WAIT: parent orders slot replacement and close; the mount
         * fixture deadline bounds the handshake. */
        if (read(command[0],&byte,1)!=1) _exit(1);
        assert(dup2(original,bound)==bound && write(done[1],&byte,1)==1);
        if (read(command[0],&byte,1)!=1) _exit(1);
        assert(!close(bound) && write(done[1],&byte,1)==1);
        _exit(read(command[0],&byte,1)==0 ? 0 : 1);
    }
    close(command[0]); close(done[1]);
    char path[96]; snprintf(path,sizeof(path),"/proc/%d/fdinfo/%d",child,bound);
    fdinfo_path_matches(bound,path);
    int held=open(path,O_RDONLY|O_CLOEXEC); assert(held>=0);
    char buf[256];
    assert(pread(held,buf,1,0)==1);
    assert(write(command[1],&byte,1)==1 && read(done[0],&byte,1)==1);
    /* Same native inode and mount, different guest bind. A held view must
     * not report the old mount; a fresh open selects the replacement. */
    assert(read(held,buf,sizeof(buf))<0 && errno==ESTALE);
    assert(pread(held,buf,1,1)<0 && errno==ESTALE);
    fdinfo_path_matches(original,path);
    assert(write(command[1],&byte,1)==1 && read(done[0],&byte,1)==1);
    assert(read(held,buf,sizeof(buf))<0 && errno==ENOENT);
    close(command[1]); close(done[0]); close(held); close(original);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS foreign fdinfo: bound carrier, bind alias replacement and closed slot");
}
struct context { uint64_t original; int dir; int split; };
static void not_a_link(const char *path) {
    char text[PATH_MAX];
    assert(readlink(path,text,sizeof(text))<0 && errno==EINVAL);
    int fd=open(path,O_PATH|O_NOFOLLOW); assert(fd>=0);
    assert(readlinkat(fd,"",text,sizeof(text))<0 && errno==ENOENT);
    close(fd);
}
static int copied(void *argument) {
    struct context *c=argument;
    if (c->split) assert(!unshare(CLONE_NEWNS));
    assert(id(AT_FDCWD,"/")!=c->original);
    assert(id(c->dir,"")==c->original);
    assert(id(c->dir,".")==c->original);
    assert(id(AT_FDCWD,".")==id(AT_FDCWD,"/"));
    char cwd[64]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/tmp"));
    uint64_t before=id(AT_FDCWD,"/");
    assert(unshare(CLONE_NEWNS|CLONE_NEWTIME)<0 && errno==ENOTSUP);
    assert(id(AT_FDCWD,"/")==before);
    assert(!chdir("/"));
    return 0;
}
static void entry_aliases(int dir,const char *proc) {
    char from[160],to[160];
    snprintf(from,sizeof(from),"%s/fd/%d/entry-a",proc,dir);
    snprintf(to,sizeof(to),"%s/fd/%d/entry-b",proc,dir);
    int fd=openat(dir,"entry-a",O_CREAT|O_EXCL|O_RDWR,0600); assert(fd>=0); close(fd);
    assert(!rename(from,to));
    assert(!renameat(AT_FDCWD,to,dir,"entry-a"));
    assert(!renameat(dir,"entry-a",AT_FDCWD,to));
    assert(!link(to,from));
    struct stat a,b;
    int inspected=stat(from,&a);
    if (inspected) fprintf(stderr,"stat %s: %s\n",from,strerror(errno));
    assert(!inspected && !stat(to,&b));
    assert(a.st_ino==b.st_ino && a.st_dev==b.st_dev && a.st_nlink==2);
    assert(syscall(SYS_renameat2,AT_FDCWD,from,AT_FDCWD,to,RENAME_NOREPLACE)<0 && errno==EEXIST);
    assert(!unlink(from) && !unlink(to));
    assert(!symlinkat("value",dir,"entry-a"));
    assert(!rename(from,to));
    assert(!lstat(to,&b) && S_ISLNK(b.st_mode));
    assert(!link(to,from));
    assert(!lstat(from,&a) && S_ISLNK(a.st_mode) && a.st_ino==b.st_ino);
    assert(!unlink(from));
    assert(!linkat(AT_FDCWD,to,AT_FDCWD,from,AT_SYMLINK_FOLLOW));
    assert(!lstat(from,&a) && S_ISREG(a.st_mode));
    assert(!unlink(from) && !unlink(to));
    assert(rename(from,to)<0 && errno==ENOENT);
}
static void binding(void) {
    assert(!mkdir("/tmp/source",0755)); assert(!mkdir("/tmp/target",0755));
    int value=open("/tmp/source/value",O_CREAT|O_WRONLY,0644); assert(value>=0);
    assert(write(value,"data",4)==4); close(value);
    assert(mount("/tmp/source","/tmp/target",NULL,MS_BIND|(1U<<31),NULL)<0 && errno==EINVAL);
    assert(!mount("/tmp/source","/tmp/target",NULL,MS_BIND|MS_SHARED|MS_PRIVATE|MS_RDONLY|MS_MOVE,NULL));
    value=open("/tmp/target/value",O_RDWR); assert(value>=0); close(value);
    FILE *mounts=fopen("/proc/self/mountinfo","re");
    if (!mounts) fprintf(stderr,"bind: open /proc/self/mountinfo errno=%d\n",errno);
    assert(mounts);
    char mountline[2048]; int found=0;
    while (fgets(mountline,sizeof(mountline),mounts)) if (strstr(mountline," /tmp/target ")) {
        assert(!strstr(mountline," shared:") && !strstr(mountline," master:")); ++found;
    }
    assert(!ferror(mounts) && found==1); fclose(mounts);
    not_a_link("/tmp/target");
    not_a_link("/tmp/target/.");
    not_a_link("/tmp/target/value");
    uint64_t first=id(AT_FDCWD,"/tmp/source"), second=id(AT_FDCWD,"/tmp/target");
    assert(first!=second);
    value=open("/tmp/target/value",O_RDONLY); assert(value>=0);
    foreign_fdinfo(value,"/tmp/source/value",O_RDONLY);
    reused_fdinfo(value);
    anonymous_fdinfo();
    char text[8]={0}; assert(read(value,text,sizeof(text))==4 && !strcmp(text,"data")); close(value);
    int dir=open("/tmp/target",O_PATH|O_DIRECTORY); assert(dir>=0);
    assert(id(dir,"")==second);
    foreign_fdinfo(dir,"/tmp/source",O_PATH|O_DIRECTORY);
    fdinfo_matches(dir);
    entry_aliases(dir,"/proc/self");
    entry_aliases(dir,"/proc/thread-self");
    assert(!symlink("/proc","/tmp/entry-proc"));
    entry_aliases(dir,"/tmp/entry-proc/self");
    assert(!unlink("/tmp/entry-proc"));
    char alias[128]; snprintf(alias,sizeof(alias),"/proc/self/fd/%d/value",dir);
    assert(rename(alias,"/tmp/source/other")<0 && errno==EXDEV);
    assert(!mount(NULL,"/tmp/target",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    char other[128]; snprintf(other,sizeof(other),"/proc/self/fd/%d/other",dir);
    assert(rename(alias,other)<0 && errno==EROFS);
    assert(link(alias,other)<0 && errno==EROFS);
    value=openat(dir,"value",O_RDWR); assert(value<0 && errno==EROFS);
    value=open("/tmp/source/value",O_RDWR); assert(value>=0); close(value);
    assert(umount2("/tmp/target",0)<0 && errno==EBUSY);
    assert(!umount2("/tmp/target",MNT_DETACH));
    assert(id(AT_FDCWD,"/tmp/target")==first);
    assert(id(dir,"")==second);
    fdinfo_matches(dir);
    value=openat(dir,"value",O_RDONLY); assert(value>=0); close(value);
    value=open("/tmp/target/value",O_RDONLY); assert(value<0 && errno==ENOENT);
    close(dir);
    puts("PASS guest bind: distinct mount IDs, alias data, readonly policy, busy/detached lifetime");
}
static void open_tree_flags(const char *path) {
    const int status=O_PATH|O_DIRECTORY|O_NOFOLLOW;
    int source=open(path,status|O_CLOEXEC);
    assert(source>=0 && fcntl(source,F_GETFL)==status && fcntl(source,F_GETFD)==FD_CLOEXEC);
    struct stat original,opened;
    assert(!fstat(source,&original));
    uint64_t mount_id=id(source,"");
    for (int cloned=0;cloned<2;++cloned) for (int cloexec=0;cloexec<2;++cloexec) {
        unsigned flags=AT_EMPTY_PATH|(cloned ? OPEN_TREE_CLONE : 0)|(cloexec ? OPEN_TREE_CLOEXEC : 0);
        int tree=syscall(SYS_open_tree,source,"",flags);
        assert(tree>=0 && fcntl(tree,F_GETFL)==O_PATH);
        assert(fcntl(tree,F_GETFD)==(cloexec ? FD_CLOEXEC : 0));
        assert(!fstat(tree,&opened) && opened.st_dev==original.st_dev && opened.st_ino==original.st_ino);
        assert((id(tree,"")!=mount_id)==cloned);
        assert(!close(tree));
        assert(fcntl(source,F_GETFL)==status && fcntl(source,F_GETFD)==FD_CLOEXEC);
    }
    assert(!close(source));
    /* AT_SYMLINK_NOFOLLOW controls lookup, not the returned file status. */
    int tree=syscall(SYS_open_tree,AT_FDCWD,path,AT_SYMLINK_NOFOLLOW);
    assert(tree>=0 && fcntl(tree,F_GETFL)==O_PATH && fcntl(tree,F_GETFD)==0);
    assert(!close(tree));
    const char *link="/tmp/tree-link";
    assert(!symlink(path,link));
    struct stat symlink_inode;
    assert(!lstat(link,&symlink_inode) && S_ISLNK(symlink_inode.st_mode));
    for (int clone=0;clone<2;++clone) for (int nofollow=0;nofollow<2;++nofollow) {
        unsigned flags=(clone ? OPEN_TREE_CLONE : 0)|(nofollow ? AT_SYMLINK_NOFOLLOW : 0);
        tree=syscall(SYS_open_tree,AT_FDCWD,link,flags);
        assert(tree>=0 && fcntl(tree,F_GETFL)==O_PATH && !fstat(tree,&opened));
        const struct stat *expected=nofollow ? &symlink_inode : &original;
        assert(opened.st_dev==expected->st_dev && opened.st_ino==expected->st_ino);
        assert(!close(tree));
    }
    int exact=open(link,O_PATH|O_NOFOLLOW);
    assert(exact>=0 && fcntl(exact,F_GETFL)==(O_PATH|O_NOFOLLOW));
    assert(!close(exact) && !unlink(link));
    tree=syscall(SYS_open_tree,AT_FDCWD,"/proc/self/status",AT_SYMLINK_NOFOLLOW);
    if (tree<0) perror("open_tree /proc/self/status");
    assert(tree>=0);
    assert(fcntl(tree,F_GETFL)==O_PATH);
    assert(!fstat(tree,&opened) && S_ISREG(opened.st_mode));
    assert(!close(tree));
}
static void descriptor_bind(void) {
    assert(!mkdir("/tmp/fd-target",0755));
    int source=open("/tmp/source",O_PATH|O_DIRECTORY), target=open("/tmp/fd-target",O_PATH|O_DIRECTORY);
    assert(source>=0 && target>=0);
    char from[96], to[96];
    snprintf(from,sizeof(from),"/proc/self/fd/%d",source);
    snprintf(to,sizeof(to),"/proc/self/fd/%d",target);
    assert(!mount(from,to,NULL,MS_BIND,NULL));
    assert(id(AT_FDCWD,"/tmp/fd-target")!=id(source,""));
    assert(!mount(NULL,"/tmp/fd-target",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    int readonly=open("/tmp/fd-target",O_PATH|O_DIRECTORY); assert(readonly>=0);
    assert(!umount2("/tmp/fd-target",MNT_DETACH));
    snprintf(from,sizeof(from),"/proc/thread-self/fd/%d",readonly);
    assert(!mount(from,to,NULL,MS_BIND,NULL));
    assert(open("/tmp/fd-target/value",O_RDWR)<0 && errno==EROFS);
    assert(!umount2("/tmp/fd-target",MNT_DETACH));
    close(readonly); close(source); close(target);
    source=open("/tmp/source/value",O_PATH);
    target=open("/tmp/fd-file",O_CREAT|O_RDWR,0644); assert(source>=0 && target>=0);
    snprintf(from,sizeof(from),"/tmp/proc-copy/self/fd/%d",source);
    snprintf(to,sizeof(to),"/tmp/proc-copy/thread-self/fd/%d",target);
    assert(!mkdir("/tmp/proc-copy",0755));
    assert(!mount("/proc","/tmp/proc-copy",NULL,MS_BIND,NULL));
    int directory=open("/tmp/source",O_PATH|O_DIRECTORY); assert(directory>=0);
    entry_aliases(directory,"/tmp/proc-copy/self"); close(directory);
    assert(!mount(from,to,NULL,MS_BIND,NULL));
    int value=open("/tmp/fd-file",O_RDONLY); assert(value>=0);
    char data[4]; assert(read(value,data,4)==4 && !memcmp(data,"data",4)); close(value);
    assert(!umount2("/tmp/fd-file",MNT_DETACH));
    assert(!umount2("/tmp/proc-copy",MNT_DETACH));
    close(source); close(target);
    assert(!rmdir("/tmp/proc-copy"));
    assert(!mkdir("/tmp/new-rec",0700));
    uint64_t prior=id(AT_FDCWD,"/tmp/new-rec");
    assert(!mount("tmpfs","/tmp/new-rec","tmpfs",MS_REC,NULL));
    assert(id(AT_FDCWD,"/tmp/new-rec")!=prior);
    assert(!umount2("/tmp/new-rec",0) && !rmdir("/tmp/new-rec"));
    assert(mount("","/tmp/fd-target",NULL,MS_BIND,NULL)<0 && errno==ENOENT);
    assert(mount("/tmp/source","",NULL,MS_BIND,NULL)<0 && errno==ENOENT);
    puts("PASS mount proc descriptors: exact directory/file inputs, mounted proc aliases and detached readonly provenance");
}
static void root_busy(void) {
    assert(!mkdir("/tmp/root-use",0755));
    assert(!mkdir("/tmp/root-replacement",0755));
    assert(!mount("/tmp/root-use","/tmp/root-use",NULL,MS_BIND,NULL));
    uint64_t mounted=id(AT_FDCWD,"/tmp/root-use");
    int commands[2], replies[2]; assert(!pipe(commands) && !pipe(replies));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(commands[1]); close(replies[0]);
        /* No cwd or descriptor inside the mount: only this FS root pins it. */
        assert(!chroot("/tmp/root-use"));
        assert(write(replies[1],"r",1)==1);
        char byte; assert(read(commands[0],&byte,1)==1);
        assert(id(AT_FDCWD,"/")==mounted); _exit(0);
    }
    close(commands[0]); close(replies[1]);
    /* EVENT_WAIT: child publishes its root before unmount; the executable's
     * alarm fails missing acknowledgement or child completion. */
    char byte; assert(read(replies[0],&byte,1)==1);
    assert(umount2("/tmp/root-use",0)<0 && errno==EBUSY);
    assert(!umount2("/tmp/root-use",MNT_DETACH));
    assert(!mount("/tmp/root-replacement","/tmp/root-use",NULL,MS_BIND,NULL));
    assert(id(AT_FDCWD,"/tmp/root-use")!=mounted);
    assert(write(commands[1],"q",1)==1);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(commands[1]); close(replies[0]);
    assert(!umount2("/tmp/root-use",0));
    puts("PASS mount root lifetime: busy unmount, lazy detach and replacement preserve another FS root");
}
static void churn(void) {
    assert(!mkdir("/tmp/churn",0755));
    uint64_t previous=0;
    for (unsigned i=0;i<64;++i) {
        assert(!mount("/tmp/source","/tmp/churn",NULL,MS_BIND,NULL));
        uint64_t current=id(AT_FDCWD,"/tmp/churn"); assert(current!=previous); previous=current;
        int held=open("/tmp/churn",O_PATH|O_DIRECTORY); assert(held>=0);
        assert(!umount2("/tmp/churn",MNT_DETACH));
        assert(id(held,"")==current);
        int fd=openat(held,"value",O_RDONLY); assert(fd>=0); close(fd); close(held);
    }
    puts("PASS guest mount retirement: 64 reused slots, distinct mount IDs and retained detached dirfds");
}
static void stacks(void) {
    assert(!mkdir("/tmp/outer",0755)); assert(!mkdir("/tmp/other",0755));
    assert(!mkdir("/tmp/other/deep",0755)); assert(!mkdir("/tmp/stack",0755));
    assert(!mount("/tmp/outer","/tmp/stack",NULL,MS_BIND,NULL));
    int lower=open("/tmp/stack",O_PATH|O_DIRECTORY); assert(lower>=0);
    uint64_t lower_id=id(lower,"");
    assert(!mount("/tmp/other/deep","/tmp/stack",NULL,MS_BIND,NULL));
    assert(id(AT_FDCWD,"/tmp/stack")!=lower_id);
    struct stat parent, expected;
    assert(!stat("/tmp/stack/..",&parent) && !stat("/tmp",&expected));
    assert(parent.st_dev==expected.st_dev && parent.st_ino==expected.st_ino);
    assert(!chdir("/tmp/stack"));
    char cwd[128]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/tmp/stack"));
    assert(!chdir("..")); assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/tmp"));
    assert(!symlink("/tmp/stack","/tmp/stack-link"));
    assert(id(AT_FDCWD,"/tmp/stack-link")==id(AT_FDCWD,"/tmp/stack"));
    assert(!umount2("/tmp/stack",MNT_DETACH));
    assert(id(AT_FDCWD,"/tmp/stack")==lower_id);
    assert(!umount2("/tmp/stack",MNT_DETACH));
    assert(!fchdir(lower));
    assert(getcwd(cwd,sizeof(cwd))==NULL && errno==ENOENT);
    assert(id(AT_FDCWD,"..")==lower_id);
    assert(!chdir("/tmp")); close(lower);
    puts("PASS guest mount stacks: covered parent traversal, absolute links, detach and retained cwd");
}
static void files(void) {
    assert(!link("/tmp/source/value","/tmp/source/value-alias"));
    int fd=open("/tmp/file-target",O_CREAT|O_WRONLY,0644); assert(fd>=0); close(fd);
    assert(!mount("/tmp/source/value","/tmp/file-target",NULL,MS_BIND,NULL));
    not_a_link("/tmp/file-target");
    uint64_t mounted=id(AT_FDCWD,"/tmp/file-target");
    assert(mounted!=id(AT_FDCWD,"/tmp/source/value"));
    fd=open("/tmp/file-target",O_RDWR); assert(fd>=0);
    char proc[80],path[PATH_MAX];
    snprintf(proc,sizeof(proc),"/proc/self/fd/%d",fd);
    ssize_t length=readlink(proc,path,sizeof(path)-1); assert(length>=0); path[length]=0;
    assert(!strcmp(path,"/tmp/file-target"));
    char text[8]={0}; assert(read(fd,text,sizeof(text))==4 && !strcmp(text,"data"));
    assert(write(fd,"!",1)==1); close(fd);
    struct stat st; assert(!stat("/tmp/source/value",&st) && st.st_size==5);
    assert(!chmod("/tmp/file-target",0600));
    assert(!stat("/tmp/file-target",&st) && (st.st_mode&0777)==0600);
    assert(open("/tmp/file-target",O_CREAT|O_EXCL|O_WRONLY,0600)<0 && errno==EEXIST);
    assert(open("/tmp/file-target/",O_RDONLY)<0 && errno==ENOTDIR);
    assert(open("/tmp/file-target",O_PATH|O_DIRECTORY)<0 && errno==ENOTDIR);
    assert(!mount(NULL,"/tmp/file-target",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    assert(open("/tmp/file-target",O_WRONLY)<0 && errno==EROFS);
    fd=open("/tmp/file-target",O_PATH); assert(fd>=0);
    assert(!umount2("/tmp/file-target",MNT_DETACH));
    assert(id(fd,"")==mounted); close(fd);
    assert(!stat("/tmp/file-target",&st) && !st.st_size);
    puts("PASS guest file bind: selected-object open, data, metadata, readonly and exact old FD");
}
static void recursive(void) {
    assert(!mkdir("/tmp/tree",0755)); assert(!mkdir("/tmp/tree/sub",0755));
    assert(!mkdir("/tmp/recursive",0755)); assert(!mkdir("/tmp/nonrecursive",0755));
    assert(!mount("/tmp/source","/tmp/tree/sub",NULL,MS_BIND,NULL));
    assert(!mount("/tmp/tree","/tmp/nonrecursive",NULL,MS_BIND,NULL));
    assert(open("/tmp/nonrecursive/sub/value",O_RDONLY)<0 && errno==ENOENT);
    assert(!mount("/tmp/tree","/tmp/recursive",NULL,MS_BIND|MS_REC,NULL));
    int fd=open("/tmp/recursive/sub/value",O_RDONLY); assert(fd>=0); close(fd);
    assert(id(AT_FDCWD,"/tmp/recursive/sub")!=id(AT_FDCWD,"/tmp/tree/sub"));
    assert(!mount(NULL,"/tmp/recursive/sub",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    assert(open("/tmp/recursive/sub/value",O_RDWR)<0 && errno==EROFS);
    fd=open("/tmp/tree/sub/value",O_RDWR); assert(fd>=0); close(fd);
    assert(umount2("/tmp/recursive",0)<0 && errno==EBUSY);
    assert(!umount2("/tmp/recursive",MNT_DETACH));
    assert(open("/tmp/recursive/sub/value",O_RDONLY)<0 && errno==ENOENT);
    assert(!umount2("/tmp/nonrecursive",0));
    assert(!umount2("/tmp/tree/sub",0));
    puts("PASS recursive bind: copied subtree, independent IDs/policy and subtree detachment");
}
static void moving(void) {
    assert(!mkdir("/tmp/move-target",0755)); assert(!mkdir("/tmp/move-parent",0755));
    assert(!mkdir("/tmp/move-parent/slot",0755)); assert(!mkdir("/tmp/move-copy",0755));
    assert(!mount("/tmp/source","/tmp/move-target",NULL,MS_BIND,NULL));
    assert(!mount("/tmp/move-parent","/tmp/move-parent",NULL,MS_BIND,NULL));
    int held=open("/tmp/move-target",O_PATH|O_DIRECTORY); assert(held>=0);
    uint64_t old=id(held,"");
    assert(!chdir("/tmp/move-target"));
    assert(!mount("/tmp/move-target","/tmp/move-parent/slot",NULL,MS_MOVE,NULL));
    assert(id(held,"")==old && id(AT_FDCWD,"/tmp/move-parent/slot")==old);
    assert(open("/tmp/move-target/value",O_RDONLY)<0 && errno==ENOENT);
    int fd=openat(held,"value",O_RDONLY); assert(fd>=0); close(fd);
    char cwd[128]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/tmp/move-parent/slot"));
    assert(id(held,"..")==id(AT_FDCWD,"/tmp/move-parent"));
    assert(mount("/tmp/move-parent","/tmp/move-parent/slot",NULL,MS_MOVE,NULL)<0 && errno==EINVAL);
    assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/tmp/move-parent/slot"));
    /* The moved child predates its parent in stable storage. Recursive bind
     * must traverse topology, not assume allocation order is parent-first. */
    assert(!mount("/tmp/move-parent","/tmp/move-copy",NULL,MS_BIND|MS_REC,NULL));
    fd=open("/tmp/move-copy/slot/value",O_RDONLY); assert(fd>=0); close(fd);
    assert(id(AT_FDCWD,"/tmp/move-copy/slot")!=old);
    assert(!chdir("/tmp")); close(held);
    assert(!umount2("/tmp/move-copy",MNT_DETACH));
    assert(!umount2("/tmp/move-parent",MNT_DETACH));
    puts("PASS mount move: stable IDs/FDs, cwd/parent relocation, cycle rollback and recursive copy");
}
static int pivoting(void *argument) {
    int initial=argument!=NULL;
    if (!initial) {
        assert(!mkdir("/tmp/pivot",0755)); assert(!mkdir("/tmp/pivot/new",0755));
        assert(!mkdir("/tmp/pivot/new/old",0755)); assert(!mkdir("/tmp/pivot/stay",0755));
        assert(!mount("/tmp/pivot","/tmp/pivot",NULL,MS_BIND,NULL));
        assert(!chroot("/tmp/pivot"));
    } else {
        assert(!mkdir("/base-new",0755) && !mkdir("/base-new/old",0755));
        assert(!mkdir("/base-stay",0755));
    }
    assert(!chdir("/"));
    const char *next_path=initial ? "/base-new" : "/new";
    const char *put_path=initial ? "/base-new/old" : "/new/old";
    const char *stay=initial ? "/base-stay" : "/stay";
    assert(!mount(next_path,next_path,NULL,MS_BIND,NULL));
    int held=open("/",O_PATH|O_DIRECTORY); assert(held>=0);
    uint64_t previous=id(held,""), next=id(AT_FDCWD,next_path);
    assert(previous!=next);
    assert(syscall(SYS_pivot_root,next_path,stay)<0 && errno==EBUSY);
    assert(id(AT_FDCWD,"/")==previous);
    int commands[2], replies[2]; assert(!pipe(commands) && !pipe(replies));
    pid_t peer=fork(); assert(peer>=0);
    if (!peer) {
        assert(!chdir(stay));
        assert(write(replies[1],"r",1)==1);
        char byte; assert(read(commands[0],&byte,1)==1);
        assert(id(AT_FDCWD,"/")==next);
        char cwd[128]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,initial ? "/old/base-stay" : "/old/stay"));
        assert(!chdir("/") && id(AT_FDCWD,".")==next);
        assert(write(replies[1],"r",1)==1); _exit(0);
    }
    /* EVENT_WAIT: peer has captured its own cwd before the atomic root change;
     * the executable's alarm bounds a missing pipe acknowledgement. */
    char byte; assert(read(replies[0],&byte,1)==1);
    assert(!syscall(SYS_pivot_root,next_path,put_path));
    assert(id(AT_FDCWD,"/")==next && id(AT_FDCWD,".")==next);
    assert(id(held,"")==previous && id(AT_FDCWD,"/old")==previous);
    not_a_link("/");
    not_a_link("/old");
    char cwd[128]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/"));
    assert(id(AT_FDCWD,"/..")==next);
    if (initial) assert(umount2("/",MNT_DETACH)<0 && errno==EBUSY);
    assert(write(commands[1],"p",1)==1 && read(replies[0],&byte,1)==1);
    int status; assert(waitpid(peer,&status,0)==peer && WIFEXITED(status) && !WEXITSTATUS(status));
    close(commands[0]); close(commands[1]); close(replies[0]); close(replies[1]);
    if (initial) {
        assert(!mkdir("/clone",0755));
        assert(!mount("/","/clone",NULL,MS_BIND|MS_REC,NULL));
        int child=open("/clone/old/base-stay",O_PATH|O_DIRECTORY); assert(child>=0); close(child);
        assert(id(AT_FDCWD,"/clone/old")!=previous);
        assert(!umount2("/clone",MNT_DETACH));
        assert(!mkdir("/old/base-return",0755));
        assert(!syscall(SYS_pivot_root,"/old","/old/base-return"));
        assert(id(AT_FDCWD,"/")==previous && id(AT_FDCWD,".")==previous);
        assert(id(AT_FDCWD,"/base-return")==next && id(held,"")==previous);
        assert(!syscall(SYS_pivot_root,"/base-return","/base-return/old"));
        assert(id(AT_FDCWD,"/")==next && id(AT_FDCWD,"/old")==previous);
    }
    assert(!umount2("/old",MNT_DETACH));
    assert(id(held,"")==previous);
    int retained=openat(held,stay+1,O_PATH|O_DIRECTORY); assert(retained>=0); close(retained);
    close(held);
    uint64_t before_copy=id(AT_FDCWD,"/");
    assert(!unshare(CLONE_NEWNS));
    assert(id(AT_FDCWD,"/")!=before_copy && id(AT_FDCWD,".")==id(AT_FDCWD,"/"));
    assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/"));
    puts(initial ? "PASS initial pivot root: peer roots, cwd, retained base, recursive copy, reverse pivot, detach and namespace copy"
        : "PASS pivot root: peer roots, selective cwd relocation, old dirfd and detached old root");
    return 0;
}
static int stacked_pivot(void *argument) {
    (void)argument;
    assert(!mkdir("/tmp/pivot-stack",0755));
    assert(!mount("/","/tmp/pivot-stack",NULL,MS_BIND|MS_REC,NULL));
    int previous=open("/",O_PATH|O_DIRECTORY); assert(previous>=0);
    uint64_t old=id(previous,""), next=id(AT_FDCWD,"/tmp/pivot-stack");
    assert(old!=next);
    assert(!chdir("/tmp/pivot-stack"));
    assert(!syscall(SYS_pivot_root,".","."));
    assert(!umount2(".",MNT_DETACH));
    assert(!chdir("/") && id(AT_FDCWD,"/")==next);
    assert(id(previous,"")==old);
    close(previous);
    puts("PASS stacked pivot_root: detach covered old root through cwd, retain old FD identity");
    return 0;
}
static int retained_providers(void *argument) {
    (void)argument;
    assert(!mkdir("/tmp/provider-root",0755));
    assert(!mount("/","/tmp/provider-root",NULL,MS_BIND,NULL));
    assert(!chdir("/tmp/provider-root") && !chroot(".") && !chdir("/"));
    assert(!mount("tmpfs","/tmp","tmpfs",0,NULL));
    assert(!mkdir("/tmp/next",0755));
    assert(!mount("tmpfs","/tmp/next","tmpfs",0,NULL));
    assert(!mkdir("/tmp/next/old",0755));
    assert(!syscall(SYS_pivot_root,"/tmp/next","/tmp/next/old"));
    assert(!chdir("/"));
    for (unsigned copy=0;copy<2;++copy) {
        if (copy) assert(!unshare(CLONE_NEWNS));
        int fd=open("/old/proc/self/status",O_RDONLY); assert(fd>=0);
        char data[128]; assert(read(fd,data,sizeof(data))>0); close(fd);
        fd=open("/old/dev/null",O_WRONLY); assert(fd>=0);
        assert(write(fd,"x",1)==1); close(fd);
    }
    puts("PASS pivoted root providers: non-base root, native proc/dev and namespace-copy retention");
    return 0;
}
static void table_target(const char *target,int expected) {
    const char *tables[]={"/proc/self/mountinfo","/proc/thread-self/mountinfo",
        "/proc/self/mounts","/proc/thread-self/mounts","/proc/mounts"};
    char match[128]; snprintf(match,sizeof(match)," %s ",target);
    for (unsigned i=0;i<sizeof(tables)/sizeof(tables[0]);++i) {
        FILE *table=fopen(tables[i],"re");
        if (!table) fprintf(stderr,"mount table %s after exit=%d: %s\n",tables[i],!expected,strerror(errno));
        assert(table);
        char line[4096]; unsigned lines=0,found=0;
        while (fgets(line,sizeof(line),table)) { ++lines; if (strstr(line,match)) ++found; }
        assert(!ferror(table) && lines && found==(unsigned)expected); fclose(table);
    }
}
static int retired_proc_target(void *argument) {
    (void)argument;
    assert(getpid()==1);
    assert(!mount("proc","/proc","proc",0,NULL));
    assert(!mkdir("/tmp/retired-proc",0700));
    int value=open("/tmp/retired-proc/value",O_CREAT|O_WRONLY,0600); assert(value>=0);
    assert(write(value,"data",4)==4); close(value);
    int alive[2]; assert(!pipe(alive));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(alive[1]); char byte;
        /* EVENT_WAIT: parent releases the proc target owner after mounting;
         * the executable's deadline bounds the isolated process tree. */
        assert(read(alive[0],&byte,1)==0); _exit(0);
    }
    close(alive[0]);
    char target[96]; snprintf(target,sizeof(target),"/proc/%d/fd",child);
    assert(!mount("/tmp/retired-proc",target,NULL,MS_BIND,NULL));
    int held=open(target,O_PATH|O_DIRECTORY); assert(held>=0);
    uint64_t mounted=id(held,"");
    table_target(target,1);
    close(alive[1]);
    /* EVENT_WAIT: exact task exit retires its proc dentry before enumeration. */
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    table_target(target,0);
    assert(id(held,"")==mounted);
    value=openat(held,"value",O_RDONLY); assert(value>=0);
    char text[4]; assert(read(value,text,sizeof(text))==4 && !memcmp(text,"data",4));
    close(value); close(held);
    assert(!unlink("/tmp/retired-proc/value") && !rmdir("/tmp/retired-proc"));
    puts("PASS mount tables: retired proc targets do not hide live mounts or revoke held descriptors");
    return 0;
}
static void check_table_descriptor(int fd,const char *table,long long position) {
    struct stat st;
    int rc=fstat(fd,&st);
    if (rc) fprintf(stderr,"%s slot=%d pos=%lld: fstat errno=%d\n",table,fd,position,errno);
    assert(!rc && S_ISREG(st.st_mode) && !isatty(fd));
    struct termios2 term;
    int group;
    assert(ioctl(fd,TCGETS2,&term)==-1 && errno==ENOTTY);
    assert(ioctl(fd,TIOCGPGRP,&group)==-1 && errno==ENOTTY);
    assert(ioctl(fd,TIOCGPTPEER,O_RDONLY|O_NOCTTY)==-1 && errno==ENOTTY);
    char name[64],text[512];
    snprintf(name,sizeof(name),"/proc/self/fd/%d",fd);
    ssize_t n=readlink(name,text,sizeof(text)-1);
    assert(n>0);
    text[n]=0;
    /* Reopening a logical proc descriptor must select its inode, not
     * the socket/PTY that drives readiness. A pin owns no read cursor. */
    int path=open(name,O_PATH|O_CLOEXEC);
    assert(path>=0);
    struct stat held;
    assert(!fstat(path,&held) && held.st_dev==st.st_dev && held.st_ino==st.st_ino);
    assert((md_test_status_flags(path)&O_PATH) && fcntl(path,F_GETFD)==FD_CLOEXEC);
    char via[64],byte;
    snprintf(via,sizeof(via),"/proc/self/fd/%d",path);
    assert(read(path,&byte,1)==-1 && errno==EBADF);
    int opened=open(via,O_RDONLY|O_CLOEXEC);
    assert(opened>=0 && !close(path));
    assert(!fstat(opened,&held) && held.st_dev==st.st_dev && held.st_ino==st.st_ino);
    assert(lseek(opened,0,SEEK_CUR)==0 && read(opened,&byte,1)==1);
    assert(!close(opened));
    snprintf(name,sizeof(name),"/proc/%d/%s",getpid(),table);
    assert(!strcmp(text,name));
    struct stat target={0};
    rc=stat(name,&target);
    if (rc || target.st_dev!=st.st_dev || target.st_ino!=st.st_ino)
        fprintf(stderr,"%s slot=%d pos=%lld: fstat %ju:%ju stat %ju:%ju errno=%d\n",
            name,fd,position,(uintmax_t)st.st_dev,(uintmax_t)st.st_ino,
            (uintmax_t)target.st_dev,(uintmax_t)target.st_ino,rc ? errno : 0);
    assert(!rc && target.st_dev==st.st_dev && target.st_ino==st.st_ino);
    int pin=open(name,O_PATH|O_CLOEXEC);
    struct stat pinned;
    assert(pin>=0 && !fstat(pin,&pinned));
    if (pinned.st_dev!=st.st_dev || pinned.st_ino!=st.st_ino)
        fprintf(stderr,"%s: open %ju:%ju O_PATH %ju:%ju\n",name,(uintmax_t)st.st_dev,
            (uintmax_t)st.st_ino,(uintmax_t)pinned.st_dev,(uintmax_t)pinned.st_ino);
    assert(pinned.st_dev==st.st_dev && pinned.st_ino==st.st_ino);
    assert(fcntl(pin,F_GETFD)==FD_CLOEXEC && (md_test_status_flags(pin)&O_PATH));
    char link[64];
    snprintf(link,sizeof(link),"/proc/self/fd/%d",pin);
    n=readlink(link,text,sizeof(text));
    assert(n==(ssize_t)strlen(name) && !memcmp(text,name,(size_t)n));
    assert(read(pin,text,1)==-1 && errno==EBADF);
    assert(!close(pin));
    assert(lseek(fd,0,SEEK_END)==-1 && errno==EINVAL);
    assert(lseek(fd,0,SEEK_CUR)==position);
    snprintf(name,sizeof(name),"/proc/self/fdinfo/%d",fd);
    int info=open(name,O_RDONLY);
    if (info<0) fprintf(stderr,"%s slot=%d pos=%lld: open %s errno=%d\n",table,fd,position,name,errno);
    assert(info>=0);
    n=read(info,text,sizeof(text)-1);
    int error=n<0 ? errno : 0;
    text[n>0 ? n : 0]=0;
    long long pos;
    unsigned long flags;
    int fields=sscanf(text,"pos: %lld\nflags: %lo",&pos,&flags);
    const char *ino=strstr(text,"\nino:");
    if (n<=0 || fields!=2 || !ino) {
        struct stat meta={0};
        int stat_error=fstat(info,&meta) ? errno : 0;
        fprintf(stderr,"%s slot=%d pos=%lld mode=%#o ino=%ju: read %s fd=%d n=%zd errno=%d "
                "fstat_errno=%d mode=%#o ino=%ju size=%jd text='%s'\n",
                table,fd,position,(unsigned)st.st_mode,(uintmax_t)st.st_ino,name,info,n,error,
                stat_error,(unsigned)meta.st_mode,(uintmax_t)meta.st_ino,(intmax_t)meta.st_size,text);
    }
    assert(n>0);
    close(info);
    int status=fcntl(fd,F_GETFL),descriptor=fcntl(fd,F_GETFD);
    assert(status>=0 && descriptor>=0 && (status&O_ACCMODE)==O_RDONLY);
    assert(fields==2);
    assert(pos==position && flags==((unsigned long)status|(descriptor&FD_CLOEXEC ? O_CLOEXEC : 0)));
    assert(ino && strtoull(ino+5,NULL,10)==st.st_ino);
    assert(!strstr(text,"tty-index:") && !strstr(text,"scm_fds:"));
}
void test_mount_fdinfo_guest(void) {
    for (unsigned i=0;i<2;++i) {
        const char *name=i ? "mounts" : "mountinfo";
        char path[64];
        snprintf(path,sizeof(path),"/proc/self/%s",name);
        int fd=open(path,O_RDONLY|O_CLOEXEC);
        assert(fd>=0);
        check_table_descriptor(fd,name,0);
        char info_path[64],byte;
        snprintf(info_path,sizeof(info_path),"/proc/self/fdinfo/%d",fd);
        int held=open(info_path,O_RDONLY|O_CLOEXEC);
        assert(held>=0 && pread(held,&byte,1,0)==1);
        int replacement=open(path,O_RDONLY|O_CLOEXEC);
        assert(replacement>=0 && dup2(replacement,fd)==fd);
        assert(pread(held,&byte,1,0)==-1 && errno==ESTALE);
        assert(!close(replacement) && !close(held));
        assert(!close(fd));
    }
    puts("PASS mount table fdinfo");
}

void test_mount_monitor_guest(void) {
    const char target[]="/tmp/mount-monitor";
    assert(!mkdir(target,0700));
    open_tree_flags(target);
    int table=open("/proc/self/mountinfo",O_RDONLY|O_CLOEXEC);
    if (table<0) fprintf(stderr,"mount monitor: open /proc/self/mountinfo errno=%d\n",errno);
    int alias=open("/proc/self/mounts",O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (alias<0) fprintf(stderr,"mount monitor: open /proc/self/mounts errno=%d\n",errno);
    int inner=epoll_create1(EPOLL_CLOEXEC),outer=epoll_create1(EPOLL_CLOEXEC);
    int priority=epoll_create1(EPOLL_CLOEXEC);
    assert(table>=0 && alias>=0 && inner>=0 && outer>=0 && priority>=0);
    check_table_descriptor(table,"mountinfo",0);
    check_table_descriptor(alias,"mounts",0);
    assert(md_test_status_flags(alias)&O_NONBLOCK);
    assert(open("/proc/self/mounts",O_RDONLY|O_DIRECT)<0 && errno==EINVAL);
    int copy=dup(table);
    assert(copy>=0 && !fcntl(copy,F_GETFD));
    char first,again;
    assert(read(copy,&first,1)==1 && pread(table,&again,1,0)==1 && first==again);
    check_table_descriptor(copy,"mountinfo",1);
    check_table_descriptor(table,"mountinfo",1);
    /* A second open of the same proc inode has a different cursor. A
     * retained fdinfo must not silently switch to that description. */
    char name[64];
    snprintf(name,sizeof(name),"/proc/self/fdinfo/%d",copy);
    int held=open(name,O_RDONLY|O_CLOEXEC);
    assert(held>=0 && pread(held,&again,1,0)==1);
    int fresh=open("/proc/self/mountinfo",O_RDONLY|O_CLOEXEC);
    assert(fresh>=0 && dup2(fresh,copy)==copy && !close(fresh));
    assert(pread(held,&again,1,0)==-1 && errno==ESTALE);
    assert(!close(held));
    check_table_descriptor(copy,"mountinfo",0);
    close(copy);
    /* A mount monitor drains the initial readable edge, then registers its
     * epoll descriptor in the service manager's own event loop. */
    struct epoll_event event={.events=EPOLLIN|EPOLLET,.data.fd=table},out;
    int r=epoll_ctl(inner,EPOLL_CTL_ADD,table,&event);
    if (r) perror("epoll_ctl mountinfo");
    assert(!r);
    assert(epoll_wait(inner,&out,1,0)==1 && out.data.fd==table && (out.events&EPOLLIN));
    assert(!epoll_wait(inner,&out,1,0));
    event=(struct epoll_event){.events=EPOLLIN,.data.fd=inner};
    assert(!epoll_ctl(outer,EPOLL_CTL_ADD,inner,&event));
    event=(struct epoll_event){.events=EPOLLPRI,.data.fd=alias};
    assert(!epoll_ctl(priority,EPOLL_CTL_ADD,alias,&event));
    struct pollfd change={.fd=table,.events=POLLPRI};
    for (int i=0;i<4;++i) {
        assert(!epoll_wait(outer,&out,1,0));
        if (i!=1) assert(!epoll_wait(priority,&out,1,0) && !poll(&change,1,0));
        if (!(i&1)) assert(!mount("tmpfs",target,"tmpfs",0,NULL));
        else assert(!umount(target));
        /* EVENT_WAIT: a committed mount change wakes the outer loop. */
        assert(epoll_wait(outer,&out,1,2000)==1 && out.data.fd==inner && (out.events&EPOLLIN));
        assert(epoll_wait(inner,&out,1,0)==1 && out.data.fd==table && (out.events&EPOLLIN));
        assert(!epoll_wait(inner,&out,1,0));
        assert(poll(&change,1,0)==1 && (change.revents&POLLPRI));
        assert(epoll_wait(priority,&out,1,0)==1 && out.data.fd==alias && (out.events&EPOLLPRI));
        /* A second change must deliver a new edge even if PRI is still set. */
        if (!i) {
            /* A fresh open observes the new table, not the pending change
             * or the acknowledgement cursor of the original monitor. */
            snprintf(name,sizeof(name),"/proc/self/fd/%d",table);
            int reopened=open(name,O_RDONLY|O_CLOEXEC);
            assert(reopened>=0);
            struct pollfd independent={.fd=reopened,.events=POLLPRI};
            assert(!poll(&independent,1,0));
            assert(read(reopened,&again,1)==1 && !close(reopened));
            assert(poll(&change,1,0)==1 && (change.revents&POLLPRI));
            continue;
        }
        char buffer[32];
        assert(pread(table,buffer,sizeof(buffer),0)>0 && !poll(&change,1,0));
        assert(epoll_wait(priority,&out,1,0)==1 && (out.events&EPOLLPRI));
        assert(pread(alias,buffer,sizeof(buffer),0)>0);
    }
    assert(!poll(&change,1,0) && !epoll_wait(priority,&out,1,0));
    close(priority); close(outer); close(inner); close(alias); close(table);
    assert(!rmdir(target));
    puts("PASS mount monitor: nested edge, priority and repeated mount changes");
}
void test_mount_namespace_guest(void) {
    assert(!chdir("/tmp"));
    uint64_t root=id(AT_FDCWD,"/");
    assert(!mount(NULL,"/",NULL,MS_SLAVE|MS_REC|MS_SILENT,NULL));
    assert(!mount(NULL,"/",NULL,MS_PRIVATE,NULL));
    assert(id(AT_FDCWD,"/")==root);
    assert(mount(NULL,"/",NULL,MS_PRIVATE|MS_SLAVE,NULL)<0 && errno==EINVAL);
    assert(!mount(NULL,"/",NULL,MS_SHARED,NULL));
    assert(!mount(NULL,"/",NULL,MS_UNBINDABLE,NULL));
    assert(!mount(NULL,"/",NULL,MS_PRIVATE,NULL));
    assert(mount(NULL,"/tmp",NULL,MS_SLAVE,NULL)<0 && errno==EINVAL);
    assert(!mkdir("/tmp/proc-copy",0755));
    assert(!mount("/proc","/tmp/proc-copy",NULL,MS_BIND|MS_REC|MS_MGC_VAL|MS_SILENT,NULL));
    int native=open("/tmp/proc-copy/version",O_RDONLY); assert(native>=0);
    char version[128]; assert(read(native,version,sizeof(version))>0); close(native);
    assert(!umount2("/tmp/proc-copy",MNT_DETACH));
    assert(open("/tmp/proc-copy/version",O_RDONLY)<0 && errno==ENOENT);
    assert(!rmdir("/tmp/proc-copy"));
    struct context c={.original=id(AT_FDCWD,"/"),.dir=open(".",O_PATH|O_DIRECTORY)};
    assert(c.dir>=0);
    void *stack=malloc(1024*1024); assert(stack);
    for (unsigned i=0;i<3;++i) {
        c.split=i!=0;
        int flags=SIGCHLD | (i==0 ? CLONE_NEWNS : i==1 ? CLONE_FS : 0);
        pid_t child=clone(copied,(char *)stack+1024*1024,flags,&c); assert(child>0);
        /* EVENT_WAIT: exact child completion before checking parent isolation;
         * the executable's alarm fails a missing completion. */
        int status; assert(waitpid(child,&status,0)==child);
        assert(WIFEXITED(status) && !WEXITSTATUS(status));
        assert(id(AT_FDCWD,"/")==c.original);
        char cwd[64]; assert(getcwd(cwd,sizeof(cwd)) && !strcmp(cwd,"/tmp"));
    }
    assert(clone(copied,(char *)stack+1024*1024,SIGCHLD|CLONE_FS|CLONE_NEWNS,&c)<0 && errno==EINVAL);
    root_busy();
    binding();
    open_tree_flags("/tmp/source");
    descriptor_bind();
    churn();
    stacks();
    files();
    recursive();
    moving();
    for (uintptr_t initial=0;initial<2;++initial) {
        pid_t pivot=clone(pivoting,(char *)stack+1024*1024,SIGCHLD|CLONE_NEWNS,(void *)initial);
        assert(pivot>0);
        int status; assert(waitpid(pivot,&status,0)==pivot && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    assert(id(AT_FDCWD,"/")==c.original);
    pid_t stacked=clone(stacked_pivot,(char *)stack+1024*1024,SIGCHLD|CLONE_NEWNS,NULL);
    assert(stacked>0);
    int stacked_status;
    /* EVENT_WAIT: exact stacked pivot child, bounded by the guest deadline. */
    assert(waitpid(stacked,&stacked_status,0)==stacked && WIFEXITED(stacked_status)
        && !WEXITSTATUS(stacked_status));
    pid_t providers=clone(retained_providers,(char *)stack+1024*1024,SIGCHLD|CLONE_NEWNS,NULL);
    assert(providers>0);
    /* EVENT_WAIT: isolated pivot/copy child exits; the guest deadline fails a hang. */
    int provider_status;
    assert(waitpid(providers,&provider_status,0)==providers && WIFEXITED(provider_status)
        && !WEXITSTATUS(provider_status));
    pid_t retired=clone(retired_proc_target,(char *)stack+1024*1024,SIGCHLD|CLONE_NEWNS|CLONE_NEWPID,NULL);
    assert(retired>0);
    /* EVENT_WAIT: isolated proc lifetime case; the guest deadline fails a hang. */
    int retired_status;
    assert(waitpid(retired,&retired_status,0)==retired && WIFEXITED(retired_status)
        && !WEXITSTATUS(retired_status));
    assert(!setresuid(1000,1000,1000));
    assert(unshare(CLONE_NEWNS)<0 && errno==EPERM);
    close(c.dir); free(stack);
    puts("PASS guest mount namespaces: clone, unshare, implicit FS split, retained dirfd, cwd, rollback and authority");
}
