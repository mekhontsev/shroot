#define _GNU_SOURCE
#include "test_directory_entries.h"
#include <assert.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static int mount_queue(const char *target) {
    return mount("mqueue",target,"mqueue",MS_NOEXEC|MS_NODEV|MS_NOSUID,NULL);
}
static struct stat metadata(const char *path) {
    struct stat st; assert(!stat(path,&st)); return st;
}
static int same(struct stat left,struct stat right) {
    return left.st_dev==right.st_dev && left.st_ino==right.st_ino;
}
static unsigned entries(int fd) {
    DIR *dir=fdopendir(fd); assert(dir);
    unsigned count=0;
    for (struct dirent *e;(e=md_test_directory_next(dir));)
        if (strcmp(e->d_name,".") && strcmp(e->d_name,"..")) ++count;
    assert(!closedir(dir)); return count;
}
static void check_mountinfo(const char *root) {
    char *field;
    int n=asprintf(&field," %s/a ",root); assert(n>0);
    FILE *f=fopen("/proc/self/mountinfo","r"); assert(f);
    char *line=NULL; size_t capacity=0; int found=0;
    while (getline(&line,&capacity,f)>=0) {
        int off=0;
        if (sscanf(line,"%*u %*u %*s %*s%n",&off)==EOF || !off) continue;
        if (!strncmp(line+off,field,(size_t)n) && strstr(line+off+n," - mqueue ")) ++found;
    }
    assert(!ferror(f) && !fclose(f) && found==1); free(line); free(field);
}
static int detached(int ctx) {
    assert(ctx>=0 && !syscall(SYS_fsconfig,ctx,FSCONFIG_CMD_CREATE,NULL,NULL,0));
    int tree=syscall(SYS_fsmount,ctx,FSMOUNT_CLOEXEC,0);
    assert(tree>=0 && !close(ctx)); return tree;
}
static void write_control(int directory,const char *path,const char *value) {
    int fd=openat(directory,path,O_WRONLY|O_CLOEXEC);
    if (fd<0) perror(path);
    assert(fd>=0);
    ssize_t n=write(fd,value,strlen(value));
    if (n!=(ssize_t)strlen(value)) fprintf(stderr,"write %s: %zd (%s)\n",path,n,strerror(errno));
    assert(n==(ssize_t)strlen(value) && !close(fd));
}
static void child_authority(void) {
    assert(!unshare(CLONE_NEWNS));
    assert((metadata("c").st_mode&07777)==01777 && !chmod("c",01700));
    /* No UID is mapped immediately after unshare. Do not rely on search
     * permission through the image root in order to populate the maps. */
    int proc=open("/proc/self",O_DIRECTORY|O_CLOEXEC); assert(proc>=0);
    assert(!unshare(CLONE_NEWUSER|CLONE_NEWNS));
    write_control(proc,"uid_map","0 0 1\n");
    write_control(proc,"setgroups","deny\n");
    write_control(proc,"gid_map","0 0 1\n");
    assert(!close(proc));
    assert(syscall(SYS_fsopen,"mqueue",FSOPEN_CLOEXEC)==-1 && errno==EPERM);
    assert(mount_queue("a")==-1 && errno==EPERM);
    assert(!unshare(CLONE_NEWIPC) && !mount_queue("a"));
    assert((metadata("a").st_mode&07777)==01777 && !umount2("a",MNT_DETACH));
}
int test_mqueue_guest(const char *base) {
    assert(!unshare(CLONE_NEWNS|CLONE_NEWIPC));
    char *root;
    assert(asprintf(&root,"%s/md-mqueue-XXXXXX",base)>0);
    assert(mkdtemp(root) && !chdir(root));
    const char *names[]={"a","b","c","alias"};
    for (unsigned i=0;i<4;++i) assert(!mkdir(names[i],0700));
    int first=open("/proc/self/ns/ipc",O_RDONLY|O_CLOEXEC); assert(first>=0);
    assert(!mount_queue("a") && !mount_queue("b"));
    struct stat st=metadata("a");
    assert(same(st,metadata("b")) && (st.st_mode&07777)==01777 && st.st_uid==0 && st.st_size==40);
    struct statfs fs;
    assert(!statfs("a",&fs) && fs.f_type==0x19800202);
    assert(!entries(open("a",O_DIRECTORY|O_RDONLY)));
    check_mountinfo(root);
    assert(!chmod("a",01700) && (metadata("b").st_mode&07777)==01700);
    assert(!chown("b",123,456));
    st=metadata("a"); assert(st.st_uid==123 && st.st_gid==456 && !chown("b",0,0));
    assert(open("a/not-a-queue",O_WRONLY|O_CREAT|O_TRUNC,0600)==-1 && errno==EOPNOTSUPP);
    assert(mkdir("a/dir",0700)==-1 && errno==EOPNOTSUPP);
    assert(symlink("/tmp","a/link")==-1 && errno==EOPNOTSUPP);
    assert(setxattr("a","user.test","no",2,0)==-1 && errno==EOPNOTSUPP);
    assert(!entries(open("a",O_DIRECTORY|O_RDONLY)));
    const int calls[]={SYS_mq_open,SYS_mq_unlink,SYS_mq_timedsend,SYS_mq_timedreceive,SYS_mq_notify,SYS_mq_getsetattr};
    for (size_t i=0;i<sizeof(calls)/sizeof(*calls);++i)
        assert(syscall(calls[i],0UL,0UL,0UL,0UL,0UL)==-1 && errno==ENOSYS);
    assert(!mount("a","alias",NULL,MS_BIND,NULL));
    assert(!mount(NULL,"alias",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    assert(chmod("alias",0777)==-1 && errno==EROFS);
    assert(open("alias/file",O_CREAT|O_WRONLY,0600)==-1 && errno==EROFS);
    assert((metadata("a").st_mode&07777)==01700 && !umount2("alias",MNT_DETACH));

    int retained=open("a",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(retained>=0);
    int ctx=syscall(SYS_fsopen,"mqueue",FSOPEN_CLOEXEC); assert(ctx>=0);
    assert(!unshare(CLONE_NEWIPC));
    int second=open("/proc/self/ns/ipc",O_RDONLY|O_CLOEXEC); assert(second>=0);
    int tree=detached(ctx);
    assert(!syscall(SYS_move_mount,tree,"",AT_FDCWD,"c",MOVE_MOUNT_F_EMPTY_PATH) && !close(tree));
    assert(same(metadata("c"),st) && !umount2("c",MNT_DETACH));
    assert(!mount_queue("c") && !same(metadata("c"),st) && (metadata("c").st_mode&07777)==01777);
    assert(!setns(first,CLONE_NEWIPC) && !close(first));
    assert(!mount("b","alias",NULL,MS_BIND|MS_REC,NULL) && same(metadata("alias"),st));
    assert(!umount2("a",MNT_DETACH) && !umount2("b",MNT_DETACH));
    assert(!fstat(retained,&st) && same(metadata("alias"),st));
    assert(!umount2("alias",MNT_DETACH) && !setns(second,CLONE_NEWIPC) && !close(second));
    assert(!entries(dup(retained)) && !fstat(retained,&st) && (st.st_mode&07777)==01700);
    char path[64]; snprintf(path,sizeof(path),"/proc/self/fd/%d",retained);
    int reopened=open(path,O_PATH|O_CLOEXEC); struct stat check;
    assert(reopened>=0 && !fstat(reopened,&check) && same(st,check) && !close(reopened) && !close(retained));

    pid_t child=fork(); assert(child>=0);
    if (!child) { child_authority(); _exit(0); }
    int status;
    /* EVENT_WAIT: child completes the private mount/user namespace transitions. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert((metadata("c").st_mode&07777)==01700 && !umount2("c",MNT_DETACH));
    unsigned before=entries(open("/proc/self/fd",O_RDONLY|O_DIRECTORY));
    for (unsigned i=0;i<40;++i) {
        assert(!unshare(CLONE_NEWIPC));
        assert(!close(detached(syscall(SYS_fsopen,"mqueue",FSOPEN_CLOEXEC))));
    }
    assert(entries(open("/proc/self/fd",O_RDONLY|O_DIRECTORY))==before);
    for (unsigned i=0;i<4;++i) assert(!rmdir(names[i]));
    assert(!chdir("/") && !rmdir(root));
    free(root);
    puts("PASS guest mqueue: metadata, readonly bind, absent IO, IPC ownership, detached mounts and FD lifetime");
    return 0;
}
