#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define MODERN "/proc/self/oom_score_adj"
#define LEGACY "/proc/self/oom_adj"

static int oom_read(const char *path) {
    char text[32];
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    assert(fd>=0);
    ssize_t n=read(fd,text,sizeof(text)-1);
    assert(n>0 && text[n-1]=='\n' && !close(fd));
    text[n]=0;
    char *end;
    long value=strtol(text,&end,10);
    assert(end>text && end==text+n-1 && value>=-1000 && value<=1000);
    return (int)value;
}

static void write_policy(const char *path,const char *text,int expected) {
    int fd=open(path,O_WRONLY|O_CLOEXEC);
    assert(fd>=0);
    size_t size=strlen(text);
    ssize_t result=write(fd,text,size);
    int error=result<0 ? errno : 0;
    if (error!=expected)
        fprintf(stderr,"%s: write '%s' returned %zd, errno=%d expected=%d\n",path,text,result,error,expected);
    assert(error==expected);
    if (!expected) assert(result==(ssize_t)size && !lseek(fd,0,SEEK_CUR));
    assert(!close(fd));
}

static void oom_write(const char *text) { write_policy(MODERN,text,0); }

static int oom_shared_child(void *unused) {
    (void)unused;
    assert(oom_read(MODERN)==-900); oom_write("-700"); assert(oom_read(MODERN)==-700);
    return 0;
}
static int oom_sharing(void) {
    void *memory=mmap(NULL,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(memory!=MAP_FAILED);
    for (unsigned borrow=0;borrow<2;++borrow) {
        oom_write("-900");
        pid_t child=clone(oom_shared_child,(char *)memory+65536,CLONE_VM|SIGCHLD|(borrow ? CLONE_VFORK : 0),NULL);
        assert(child>0);
        int status; assert(waitpid(child,&status,0)==child && !status);
        assert(oom_read(MODERN)==(borrow ? -900 : -700));
    }
    assert(!munmap(memory,65536));
    puts("PASS OOM shared-mm propagation and private vfork policy");
    return 0;
}

static void *change_thread(void *unused) {
    (void)unused;
    oom_write("-700");
    assert(oom_read(MODERN)==-700);
    return NULL;
}

static void unprivileged(void) {
    assert(!setgid(1234) && !setuid(1234));
    /* A credential drop first makes proc entries root-owned. Check DAC
     * separately so an open failure cannot satisfy a policy-write test. */
    assert(prctl(PR_GET_DUMPABLE)==0);
    struct stat st;
    assert(!stat(MODERN,&st) && st.st_uid==0);
    assert(open(MODERN,O_WRONLY|O_CLOEXEC)==-1 && errno==EACCES);
    assert(!prctl(PR_SET_DUMPABLE,1) && !stat(MODERN,&st) && st.st_uid==getuid());
    write_policy(MODERN,"-1000",EACCES);
    oom_write("250");
    oom_write("-900");
    assert(oom_read(MODERN)==-900);
    oom_write("250");
    write_policy(LEGACY,"0",EACCES);
    char parent[64];
    snprintf(parent,sizeof(parent),"/proc/%d/oom_score_adj",getppid());
    assert(open(parent,O_WRONLY|O_CLOEXEC)==-1 && errno==EACCES);
}

static void private_proc(void) {
    assert(getpid()==1 && !unshare(CLONE_NEWNS));
    assert(!mount("proc","/proc","proc",0,NULL));
    oom_write("-999");
    assert(oom_read(MODERN)==-999);
    assert(!mount(NULL,"/proc",NULL,MS_REMOUNT|MS_RDONLY,NULL));
    assert(open(MODERN,O_WRONLY|O_CLOEXEC)==-1 && errno==EROFS);
    assert(oom_read(MODERN)==-999);
}

static void check_child(pid_t child) {
    int status;
    assert(child>0 && waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
}

int test_process_oom(const char *program,const char *mode) {
    if (!strcmp(mode,"sharing")) return oom_sharing();
    if (!strcmp(mode,"exec")) {
        assert(oom_read(MODERN)==-600);
        return 0;
    }
    assert(!strcmp(mode,"policy"));
    oom_write("-900");
    assert(oom_read(MODERN)==-900 && oom_read(LEGACY)==-15);
    const char *invalid[]={"-1001","1001","bad",""};
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);++i) write_policy(MODERN,invalid[i],EINVAL);
    write_policy(MODERN,"99999999999999999999999999999999",ERANGE);
    write_policy(LEGACY,"16",EINVAL);
    assert(oom_read(MODERN)==-900);
    int fd=open(MODERN,O_RDONLY|O_CLOEXEC);
    char data[81];
    assert(fd>=0 && read(fd,data,2)==2 && !memcmp(data,"-9",2));
    int alias=dup(fd);
    assert(alias>=0 && read(alias,data,16)==3 && !memcmp(data,"00\n",3));
    assert(!close(alias) && pread(fd,data,16,0)==5 && !memcmp(data,"-900\n",5));
    assert(write(fd,"0",1)==-1 && errno==EBADF && !close(fd));
    puts("PASS OOM range, legacy conversion, read positions and access modes");

    pthread_t thread;
    assert(!pthread_create(&thread,NULL,change_thread,NULL) && !pthread_join(thread,NULL));
    assert(oom_read(MODERN)==-700);
    oom_write("-900");
    pid_t child=fork();
    if (!child) {
        oom_write("-600");
        execl(program,program,"oom-exec",(char *)NULL);
        _exit(120);
    }
    check_child(child);
    assert(oom_read(MODERN)==-900);
    child=fork();
    if (!child) { unprivileged(); _exit(0); }
    check_child(child);
    assert(oom_read(MODERN)==-900);
    puts("PASS OOM thread sharing, fork isolation, exec and credential enforcement");

    write_policy(LEGACY,"-17",0);
    assert(oom_read(MODERN)==-1000 && oom_read(LEGACY)==-17);
    write_policy(LEGACY,"15",0);
    assert(oom_read(MODERN)==1000 && oom_read(LEGACY)==15);
    oom_write("-900");
    fd=open(MODERN,O_RDWR|O_CLOEXEC);
    struct iovec vec[]={{"-850",4},{"bad",3}};
    assert(fd>=0 && writev(fd,vec,2)==4 && oom_read(MODERN)==-850);
    assert(pwrite(fd,"-900",4,42)==4 && oom_read(MODERN)==-900);
    memset(data,' ',sizeof(data));
    data[0]='0';
    assert(write(fd,data,sizeof(data))==31 && oom_read(MODERN)==0 && !close(fd));
    puts("PASS OOM positional writes, writev and bounded proc input");

    assert(!unshare(CLONE_NEWPID));
    child=fork();
    if (!child) { private_proc(); _exit(0); }
    check_child(child);
    assert(oom_read(MODERN)==0);
    puts("PASS OOM private proc mount and read-only policy");
    return 0;
}
