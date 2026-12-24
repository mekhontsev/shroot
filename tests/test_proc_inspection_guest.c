#define _GNU_SOURCE
#include "test_fd_count.h"
#include <assert.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void path_join(char *path,const char *directory,const char *file) {
    int n=snprintf(path,PATH_MAX,"%s/%s",directory,file);
    assert(n>0 && n<PATH_MAX);
}

static void check_link(int base,const char *link,const char *expected) {
    char name[PATH_MAX];
    ssize_t size=readlinkat(base,link,name,sizeof(name)-1);
    if (size<0) perror(*link ? link : "pinned proc link");
    assert(size>=0 && (size_t)size<sizeof(name)-1);
    name[size]=0;
    if (strcmp(name,expected)) fprintf(stderr,"%s: got %s, expected %s\n",link,name,expected);
    assert(!strcmp(name,expected));
}

static void directory_names(const char *directory,int flags) {
    char path[PATH_MAX],moved[PATH_MAX],deleted[PATH_MAX],slot[64];
    path_join(path,directory,"dir");
    path_join(moved,directory,"moved");
    assert(snprintf(deleted,sizeof(deleted),"%s (deleted)",moved)<PATH_MAX);
    assert(!mkdir(path,0700));
    int fd=open(path,flags|O_DIRECTORY|O_CLOEXEC);
    assert(fd>=0);
    snprintf(slot,sizeof(slot),"/proc/self/fd/%d",fd);
    assert(!rename(path,moved));
    check_link(AT_FDCWD,slot,moved);
    int cwd=open(".",O_PATH|O_DIRECTORY|O_CLOEXEC);
    assert(cwd>=0 && !fchdir(fd));
    assert(!rmdir(moved));
    char text[PATH_MAX];
    assert(syscall(SYS_getcwd,text,sizeof(text))==-1 && errno==ENOENT);
    assert(!fchdir(cwd) && !close(cwd));
    check_link(AT_FDCWD,slot,deleted);
    assert(!mkdir(moved,0700));
    check_link(AT_FDCWD,slot,deleted);
    struct stat old,current;
    assert(!fstat(fd,&old) && !old.st_nlink && !stat(moved,&current) && old.st_ino!=current.st_ino);
    assert(mkdirat(fd,"lost",0700)==-1 && errno==ENOENT);
    assert(!close(fd) && !rmdir(moved));
}

static void fifo_names(const char *directory,int flags) {
    char fifo[PATH_MAX],other[PATH_MAX],deleted[PATH_MAX],slot[64],alias[64];
    path_join(fifo,directory,"fifo");
    path_join(other,directory,"other");
    assert(snprintf(deleted,sizeof(deleted),"%s (deleted)",other)<PATH_MAX);
    assert(!mkfifo(fifo,0600));
    int fd=open(fifo,flags|O_CLOEXEC);
    assert(fd>=0);
    snprintf(slot,sizeof(slot),"/proc/self/fd/%d",fd);
    check_link(AT_FDCWD,slot,fifo);
    char first[2]={0};
    assert(readlink(slot,first,1)==1 && first[0]=='/' && !first[1]);
    int pin=open(slot,O_PATH|O_CLOEXEC|O_NOFOLLOW),copy=dup(fd);
    assert(pin>=0 && copy>=0);
    snprintf(alias,sizeof(alias),"/proc/thread-self/fd/%d",copy);
    check_link(pin,"",fifo);
    assert(!rename(fifo,other));
    check_link(AT_FDCWD,slot,other);
    check_link(AT_FDCWD,alias,other);
    assert(!unlink(other) && !mkfifo(other,0600));
    check_link(pin,"",deleted);
    int replacement=open(other,O_RDWR|O_CLOEXEC);
    assert(replacement>=0 && dup2(replacement,fd)==fd && !close(replacement));
    check_link(pin,"",other);
    check_link(AT_FDCWD,alias,deleted);
    int pair[2];
    assert(!pipe(pair) && dup2(pair[0],fd)==fd);
    char text[64];
    ssize_t n=readlinkat(pin,"",text,sizeof(text));
    assert(n>6 && !memcmp(text,"pipe:[",6));
    assert(!close(pair[0]) && !close(pair[1]));
    assert(!close(pin) && !close(copy) && !close(fd));
    assert(!unlink(other));
}

enum { PIPE_FD, NULL_FD, FILE_FD, FIFO_FD, SOCKET_FD, DESCRIPTORS };
enum activity { IDLE, BUSY, OPEN_FIFO };
struct observation {
    int fd[DESCRIPTORS];
    char name[DESCRIPTORS][PATH_MAX];
    unsigned long long started;
    char membership[16384];
};

static void read_text(int fd,char *out,size_t capacity) {
    assert(fd>=0);
    size_t used=0;
    for (;;) {
        assert(used<capacity);
        ssize_t n=read(fd,out+used,capacity-used);
        assert(n>=0);
        if (!n) break;
        used+=n;
    }
    assert(used && !memchr(out,0,used));
    out[used]=0;
    assert(!close(fd));
}

static unsigned long long start_time(int fd) {
    char text[4096];
    read_text(fd,text,sizeof(text));
    /* comm can include whitespace and ')'. State starts field 3. */
    char *end=strrchr(text,')');
    assert(end && end[1]==' ' && end[2]!='Z' && end[2]!='X');
    char *cursor=end+2;
    for (int field=3;field<22;++field) {
        char *space=strchr(cursor,' ');
        assert(space && space>cursor);
        cursor=space+1;
    }
    errno=0;
    unsigned long long result=strtoull(cursor,&end,10);
    assert(!errno && end>cursor && *end==' ');
    return result;
}

static void list_fds(const char *path,const struct observation *obs) {
    DIR *dir=opendir(path);
    assert(dir);
    unsigned found=0;
    for (int fd;(fd=md_test_fd_next(dir))>=0;)
        for (int i=0;i<DESCRIPTORS;++i) if (fd==obs->fd[i]) {
            assert(!(found&(1U<<i)));
            found|=1U<<i;
        }
    assert(!closedir(dir) && found==(1U<<DESCRIPTORS)-1);
}

static void list_process(int fd) {
    DIR *dir=fdopendir(fd);
    assert(dir);
    const char *names[]={"status","stat","cgroup","uid_map"};
    unsigned found=0;
    for (struct dirent *entry;(entry=md_test_directory_next(dir));)
        for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i)
            if (!strcmp(entry->d_name,names[i])) found|=1U<<i;
    assert(!closedir(dir) && found==(1U<<(sizeof(names)/sizeof(*names)))-1);
}

static void check_fds(const char *base,const struct observation *obs) {
    for (int i=0;i<DESCRIPTORS;++i) {
        char link[96];
        snprintf(link,sizeof(link),"%s/fd/%d",base,obs->fd[i]);
        check_link(AT_FDCWD,link,obs->name[i]);
    }
}

static void observe_child(int ready,int release,const char *gate,int dumpable,enum activity activity,
        struct observation *obs) {
    assert(dup2(release,STDIN_FILENO)==STDIN_FILENO);
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    obs->fd[PIPE_FD]=STDIN_FILENO;
    obs->fd[NULL_FD]=open("/dev/null",O_RDWR);
    obs->fd[FILE_FD]=open(obs->name[FILE_FD],O_CREAT|O_RDWR|O_EXCL,0600);
    obs->fd[FIFO_FD]=open(obs->name[FIFO_FD],O_RDWR);
    obs->fd[SOCKET_FD]=pair[0];
    for (int i=0;i<DESCRIPTORS;++i) assert(obs->fd[i]>=0);
    /* Only anonymous identities come from the child's proc view. Named
     * descriptors must agree with the paths we opened, not with one another. */
    const int anonymous[]={PIPE_FD,SOCKET_FD};
    for (unsigned j=0;j<sizeof(anonymous)/sizeof(*anonymous);++j) {
        int i=anonymous[j];
        char link[64];
        snprintf(link,sizeof(link),"/proc/self/fd/%d",obs->fd[i]);
        ssize_t n=readlink(link,obs->name[i],PATH_MAX);
        assert(n>0 && n<PATH_MAX);
        obs->name[i][n]=0;
        assert(i==PIPE_FD ? !strncmp(obs->name[i],"pipe:[",6) : !strncmp(obs->name[i],"socket:[",8));
    }
    check_fds("/proc/self",obs);
    obs->started=start_time(open("/proc/self/stat",O_RDONLY));
    read_text(open("/proc/self/cgroup",O_RDONLY),obs->membership,sizeof(obs->membership));
    assert(!prctl(PR_SET_DUMPABLE,dumpable,0,0,0));
    list_fds("/proc/self/fd",obs);
    if (activity==BUSY) assert(!fcntl(release,F_SETFL,O_NONBLOCK));
    assert(write(ready,"R",1)==1);
    char byte;
    if (activity==OPEN_FIFO) {
        int fd=open(gate,O_RDONLY);
        assert(fd>=0 && read(fd,&byte,1)==1 && byte=='F' && !close(fd));
    }
    for (;;) {
        ssize_t n=read(release,&byte,1);
        if (n==1) break;
        if (!n) _exit(1);
        assert(n<0 && activity==BUSY && errno==EAGAIN);
        struct stat st;
        assert(!stat(obs->name[FILE_FD],&st) && S_ISREG(st.st_mode));
        int fd=open(obs->name[FILE_FD],O_RDONLY);
        assert(fd>=0 && !close(fd));
        char status[16384];
        read_text(open("/proc/self/status",O_RDONLY),status,sizeof(status));
        assert(strstr(status,"\nPid:"));
    }
    assert(byte=='Q' && prctl(PR_GET_DUMPABLE,0,0,0,0)==dumpable);
    check_fds("/proc/self",obs);
    for (int i=NULL_FD;i<DESCRIPTORS;++i) assert(!close(obs->fd[i]));
    assert(!close(pair[1]));
    _exit(0);
}

static void inspect(pid_t child,const struct observation *obs,enum activity activity) {
    char base[64],path[PATH_MAX],text[16384];
    snprintf(base,sizeof(base),"/proc/%d",child);
    list_process(open(base,O_RDONLY|O_DIRECTORY));
    path_join(path,base,"fd");
    list_fds(path,obs);
    const char *files[]={"cgroup","uid_map","gid_map","setgroups"};
    for (unsigned i=0;i<sizeof(files)/sizeof(*files);++i) {
        path_join(path,base,files[i]);
        read_text(open(path,O_RDONLY),text,sizeof(text));
        if (!i) assert(!strcmp(text,obs->membership));
    }
    path_join(path,base,"stat");
    int pin=open(path,O_PATH|O_CLOEXEC);
    assert(pin>=0);
    char link[64];
    snprintf(link,sizeof(link),"/proc/self/fd/%d",pin);
    assert(start_time(open(link,O_RDONLY))==obs->started && !close(pin));
    int root=open("/proc",O_PATH|O_DIRECTORY);
    assert(root>=0);
    struct open_how how={.flags=O_RDONLY|O_CLOEXEC,
        .resolve=RESOLVE_NO_XDEV|RESOLVE_NO_MAGICLINKS|RESOLVE_BENEATH};
    assert(start_time(syscall(SYS_openat2,root,path+sizeof("/proc"),&how,sizeof(how)))==obs->started);
    assert(!close(root));
    struct stat st;
    assert(!lstat(base,&st) && S_ISDIR(st.st_mode));
    path_join(path,base,"fd");
    assert(!lstat(path,&st) && S_ISDIR(st.st_mode));
    path_join(path,base,"fd/0");
    assert(!lstat(path,&st) && S_ISLNK(st.st_mode));
    path_join(path,base,"status");
    assert(!lstat(path,&st) && S_ISREG(st.st_mode));
    for (int i=0;i<(activity==IDLE ? 1 : 16);++i) check_fds(base,obs);
    read_text(open(path,O_RDONLY),text,sizeof(text));
    snprintf(link,sizeof(link),"\nPid:\t%d\n",child);
    assert(strstr(text,link) && strstr(text,"\nUid:\t0\t0\t0\t0\n"));
    path_join(path,base,"stat");
    assert(start_time(open(path,O_RDONLY))==obs->started);
    for (int pass=0;pass<2;++pass) {
        int flags=(pass ? O_RDONLY : O_PATH)|O_DIRECTORY;
        int dir=open(base,flags);
        assert(dir>=0 && !fstat(dir,&st) && S_ISDIR(st.st_mode));
        int same=openat(dir,".",flags);
        struct stat other;
        assert(same>=0 && !fstat(same,&other) && st.st_dev==other.st_dev && st.st_ino==other.st_ino);
        if (pass) list_process(same);
        else assert(!close(same));
        assert(start_time(openat(dir,"stat",O_RDONLY))==obs->started);
        assert(!close(dir));
    }
}

static void reap(pid_t pid) {
    int status;
    assert(waitpid(pid,&status,0)==pid && status==0);
}

static void inspection(const char *directory,int dumpable,enum activity activity) {
    struct observation *obs=mmap(NULL,sizeof(*obs),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(obs!=MAP_FAILED);
    strcpy(obs->name[NULL_FD],"/dev/null");
    path_join(obs->name[FILE_FD],directory,"file");
    path_join(obs->name[FIFO_FD],directory,"fifo");
    assert(!mkfifo(obs->name[FIFO_FD],0600));
    char gate[PATH_MAX];
    path_join(gate,directory,"release");
    if (activity==OPEN_FIFO) assert(!mkfifo(gate,0600));
    int ready[2],release[2];
    assert(!pipe(ready) && !pipe(release));
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        assert(!close(ready[0]) && !close(release[1]));
        observe_child(ready[1],release[0],gate,dumpable,activity,obs);
    }
    assert(!close(ready[1]) && !close(release[0]));
    char byte;
    assert(read(ready[0],&byte,1)==1 && byte=='R' && !close(ready[0]));
    inspect(pid,obs,activity);
    if (activity==OPEN_FIFO) {
        int fd=open(gate,O_WRONLY);
        assert(fd>=0 && write(fd,"F",1)==1 && !close(fd));
        assert(!unlink(gate));
    }
    assert(write(release[1],"Q",1)==1 && !close(release[1]));
    reap(pid);
    assert(!unlink(obs->name[FILE_FD]) && !unlink(obs->name[FIFO_FD]));
    assert(!munmap(obs,sizeof(*obs)));
}

static void version_ownership(void) {
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        assert(!setgroups(0,NULL) && !setgid(65534) && !setuid(65534));
        int fd=open("/proc/version",O_RDONLY);
        if (fd<0) perror("nonowner /proc/version");
        assert(fd>=0 && !close(fd));
        fd=open("/proc/version",O_PATH|O_NOATIME);
        assert(fd>=0 && !close(fd));
        errno=0;
        assert(open("/proc/version",O_RDONLY|O_NOATIME)==-1 && errno==EPERM);
        _exit(0);
    }
    reap(pid);
}

int test_proc_inspection_guest(const char *scratch,int names_only) {
    char directory[PATH_MAX];
    path_join(directory,scratch,"proc-inspection-XXXXXX");
    assert(mkdtemp(directory));
    unsigned before=md_test_open_fds();
    directory_names(directory,O_PATH);
    directory_names(directory,O_RDONLY);
    fifo_names(directory,O_RDWR);
    fifo_names(directory,O_RDONLY|O_NONBLOCK);
    if (!names_only) {
        for (int dumpable=1;dumpable>=0;--dumpable)
            for (enum activity activity=IDLE;activity<=OPEN_FIFO;++activity)
                inspection(directory,dumpable,activity);
        version_ownership();
    }
    assert(md_test_open_fds()==before);
    assert(!rmdir(directory));
    puts(names_only ? "PASS named FIFO proc descriptor links"
        : "PASS guest proc inspection: named FIFO links, foreign FD inventory, active and protected processes, O_NOATIME");
    return 0;
}
