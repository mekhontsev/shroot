#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include "../src/statx_abi.h"
#include <linux/openat2.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__) && !defined(SYS_fchmodat2)
#define SYS_fchmodat2 452
#endif

extern char **environ;
static int exec_shared_child(void *context) {
    execve("/proc/self/exe",context,environ);
    _exit(99);
}
static void exec_access(void) {
    for (int dumpable=0;dumpable<2;++dumpable) {
        int ready[2],finish[2]; assert(!pipe(ready) && !pipe(finish));
        char output[32],input[32];
        snprintf(output,sizeof(output),"%d",ready[1]);
        snprintf(input,sizeof(input),"%d",finish[0]);
        char *args[]={"test","proc-exec","access-child",output,input,NULL};
        size_t size=65536;
        void *stack=malloc(size); assert(stack);
        assert(!prctl(PR_SET_DUMPABLE,dumpable));
        pid_t child=clone(exec_shared_child,(char *)stack+size,CLONE_VM|CLONE_VFORK|SIGCHLD,args);
        assert(child>0);
        close(ready[1]); close(finish[0]);
        char byte;
        /* EVENT_WAIT: the exec child acknowledges its new mm, then changes
         * its own access state; neither operation may alter the parent's mm. */
        for (unsigned step=0;step<2;++step) {
            assert(read(ready[0],&byte,1)==1);
            assert(prctl(PR_GET_DUMPABLE)==dumpable);
            assert(write(finish[1],"!",1)==1);
        }
        int status; assert(waitpid(child,&status,0)==child && !status);
        close(ready[0]); close(finish[1]); free(stack);
    }
    assert(!prctl(PR_SET_DUMPABLE,1));
    puts("PASS vfork exec: independent mm access state and unchanged parent");
}
static void image_links(const char *proc,pid_t process,int extended) {
    char directory[256]; snprintf(directory,sizeof(directory),"%s/%d",proc,process);
    int base=open(directory,O_PATH|O_DIRECTORY|O_CLOEXEC); assert(base>=0);
    const char *links[]={"exe","cwd","root"};
    for (unsigned i=0;i<sizeof(links)/sizeof(*links);++i) {
        char path[256],alias[256],text[4096],copy[4096];
        snprintf(path,sizeof(path),"%s/%d/%s",proc,process,links[i]);
        int pin=open(path,O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(pin>=0);
        struct stat source,retained; assert(!fstat(pin,&source) && S_ISLNK(source.st_mode));
        ssize_t size=readlinkat(pin,"",text,sizeof(text));
        if (size<=0) fprintf(stderr,"pinned readlink %s: %zd (errno=%d)\n",path,size,size<0 ? errno : 0);
        assert(size>0);
        for (unsigned variant=0;variant<(extended ? 4U : 2U);++variant) {
            unsigned relative=variant&1;
            snprintf(alias,sizeof(alias),"%s/self/fd/%d/%s",proc,base,links[i]);
            int at=relative ? base : AT_FDCWD;
            const char *name=relative ? links[i] : alias;
            struct open_how how={.flags=O_PATH|O_NOFOLLOW|O_CLOEXEC,
                .resolve=relative ? RESOLVE_NO_SYMLINKS : 0};
            int leaf=variant<2 ? openat(at,name,(int)how.flags)
                : syscall(SYS_openat2,at,name,&how,sizeof(how));
            int error=leaf<0 ? errno : fstat(leaf,&retained) ? errno : 0;
            if (error || !S_ISLNK(retained.st_mode) || retained.st_dev!=source.st_dev || retained.st_ino!=source.st_ino)
                fprintf(stderr,"proc link %s variant=%u error=%d mode=%o identity=%llu:%llu expected=%llu:%llu\n",
                    path,variant,error,error ? 0 : retained.st_mode,
                    error ? 0 : (unsigned long long)retained.st_dev,error ? 0 : (unsigned long long)retained.st_ino,
                    (unsigned long long)source.st_dev,(unsigned long long)source.st_ino);
            assert(!error && S_ISLNK(retained.st_mode)
                && retained.st_dev==source.st_dev && retained.st_ino==source.st_ino);
            assert(fcntl(leaf,F_GETFL)==(O_PATH|O_NOFOLLOW) && fcntl(leaf,F_GETFD)==FD_CLOEXEC);
            assert(readlinkat(leaf,"",copy,sizeof(copy))==size && !memcmp(copy,text,(size_t)size));
            close(leaf);
            errno=0;
            assert(openat(at,name,O_RDONLY|O_NOFOLLOW)==-1 && errno==ELOOP);
            errno=0;
            assert(openat(at,name,O_WRONLY|O_CREAT|O_EXCL,0600)==-1 && errno==EEXIST);
        }
        for (unsigned foreign=0;foreign<2;++foreign) {
            if (foreign) snprintf(alias,sizeof(alias),"%s/%d/fd/%d",proc,getpid(),pin);
            else snprintf(alias,sizeof(alias),"%s/thread-self/fd/%d",proc,pin);
            int reopened=open(alias,O_PATH|O_CLOEXEC);
            assert(reopened>=0 && !fstat(reopened,&retained) && S_ISLNK(retained.st_mode)
                && retained.st_dev==source.st_dev && retained.st_ino==source.st_ino);
            assert(fcntl(reopened,F_GETFL)==O_PATH && fcntl(reopened,F_GETFD)==FD_CLOEXEC);
            assert(readlinkat(reopened,"",copy,sizeof(copy))==size && !memcmp(copy,text,(size_t)size));
            errno=0; assert(open(alias,O_RDONLY)==-1 && errno==ELOOP);
            assert(!close(reopened));
        }
        assert(!close(pin));
    }
    close(base);
}
static void image_metadata(const char *proc) {
    image_links(proc,getpid(),1);
    const char *suffixes[]={"","/","/comm"};
    for (unsigned i=0;i<sizeof(suffixes)/sizeof(*suffixes);++i) {
        char path[256];
        snprintf(path,sizeof(path),"%s/%d%s",proc,getpid(),suffixes[i]);
        struct open_how how={.flags=O_PATH|O_CLOEXEC,.resolve=RESOLVE_NO_SYMLINKS};
        int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof(how));
        int status=fd<0 ? -errno : fcntl(fd,F_GETFL);
        if (status!=O_PATH) fprintf(stderr,"proc path %s status=%#x expected O_PATH\n",path,status);
        assert(status==O_PATH && fcntl(fd,F_GETFD)==FD_CLOEXEC);
        assert(!close(fd));
    }
    const char *regular[]={"cmdline","auxv","mountinfo","comm"};
    for (unsigned i=0;i<sizeof(regular)/sizeof(*regular);++i) {
        char path[256],bytes[64];
        snprintf(path,sizeof(path),"%s/self/%s",proc,regular[i]);
        assert(readlink(path,bytes,sizeof(bytes))==-1 && errno==EINVAL);
    }
    puts("PASS proc symlink descriptors: O_PATH reopen retains link identity, flags and target text");
    pid_t parent=getpid(), child=fork(); assert(child>=0);
    if (!child) {
        image_links(proc,parent,1);
        const char *names[]={"cmdline","auxv"};
        for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
            char path[256],bytes[64];
            snprintf(path,sizeof(path),"%s/%d/%s",proc,parent,names[i]);
            struct stat st,link,opened;
            assert(!stat(path,&st) && S_ISREG(st.st_mode));
            assert(!lstat(path,&link) && link.st_ino==st.st_ino);
            struct md_statx sx;
            assert(!syscall(SYS_statx,AT_FDCWD,path,0,STATX_BASIC_STATS,&sx));
            assert(sx.stx_ino==st.st_ino && sx.stx_mode==st.st_mode);
            assert(!faccessat(AT_FDCWD,path,F_OK,0));
            assert(!faccessat(AT_FDCWD,path,R_OK,0));
            int fd=open(path,O_PATH|O_CLOEXEC); assert(fd>=0);
            assert(!fstat(fd,&opened) && opened.st_ino==st.st_ino);
            errno=0; assert(read(fd,bytes,sizeof(bytes))==-1 && errno==EBADF); close(fd);
            struct open_how how={.flags=O_PATH|O_CLOEXEC,.resolve=RESOLVE_NO_SYMLINKS};
            fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof(how)); assert(fd>=0);
            assert(fcntl(fd,F_GETFL)==O_PATH && fcntl(fd,F_GETFD)==FD_CLOEXEC);
            assert(!fstat(fd,&opened) && opened.st_ino==st.st_ino); close(fd);
            how.flags=O_RDONLY|O_CLOEXEC;
            fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof(how)); assert(fd>=0);
            int status=fcntl(fd,F_GETFL);
            assert(status>=0 && !(status&(O_ACCMODE|O_NOFOLLOW|O_DIRECTORY|O_PATH)));
            assert(read(fd,bytes,sizeof(bytes))>0); close(fd);
            errno=0;
            ssize_t n=readlink(path,bytes,sizeof(bytes));
            int link_error=errno;
            if (n!=-1 || link_error!=EINVAL)
                fprintf(stderr,"proc regular-file readlink %s returned %zd errno=%d\n",path,n,link_error);
            assert(n==-1 && link_error==EINVAL);
            strncat(path,"/child",sizeof(path)-strlen(path)-1);
            errno=0; assert(stat(path,&st)==-1 && errno==ENOTDIR);
        }
        _exit(0);
    }
    /* EVENT_WAIT: child checks a live foreign process in this proc mount. */
    int status=0; assert(waitpid(child,&status,0)==child && !status);
    puts("PASS foreign process image metadata and native access checks");
}
static volatile sig_atomic_t wait_signals;
static void wait_signal(int signal) { assert(signal==SIGUSR2); ++wait_signals; }
static void signal_wait_metadata(const char *proc) {
    for (unsigned mode=0;mode<4;++mode) {
        int ready[2]; assert(!pipe(ready));
        pid_t parent=getpid(),child=fork(); assert(child>=0);
        if (!child) {
            close(ready[0]);
            sigset_t set,before,after; sigemptyset(&set); sigaddset(&set,SIGUSR1);
            assert(!sigprocmask(SIG_BLOCK,&set,NULL));
            struct sigaction action={.sa_handler=wait_signal,.sa_flags=SA_RESTART};
            sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR2,&action,NULL));
            assert(!sigprocmask(SIG_SETMASK,NULL,&before));
            assert(write(ready[1],"!",1)==1);
            siginfo_t info;
            struct timespec bound={mode==3 ? 0 : 20,mode==3 ? 250000000 : 0};
            errno=0;
            int result=mode ? sigtimedwait(&set,&info,&bound) : sigwaitinfo(&set,&info);
            if (mode==2) assert(result==-1 && errno==EINTR && wait_signals==1);
            else if (mode==3) assert(result==-1 && errno==EAGAIN && !wait_signals);
            else assert(result==SIGUSR1 && info.si_pid==parent && info.si_code==SI_USER);
            assert(!sigprocmask(SIG_SETMASK,NULL,&after));
            for (int signal=1;signal<NSIG;++signal)
                assert(sigismember(&before,signal)==sigismember(&after,signal));
            assert(write(ready[1],"!",1)==1); close(ready[1]);
            _exit(0);
        }
        close(ready[1]);
        char byte; assert(read(ready[0],&byte,1)==1);
        if (mode==3) assert(!fcntl(ready[0],F_SETFL,O_NONBLOCK));
        /* EVENT_WAIT: the child cannot finish until all metadata requests
         * complete and the parent sends the exact signal it is awaiting. */
        for (unsigned round=0;mode==3 || round<64;++round) {
            if (mode==3) {
                ssize_t count=read(ready[0],&byte,1);
                if (count==1) break;
                assert(count==-1 && errno==EAGAIN);
            }
            char path[256]; struct stat st;
            snprintf(path,sizeof(path),"%s/%d/ctty",proc,child);
            errno=0; assert(lstat(path,&st)==-1 && errno==ENOENT);
            snprintf(path,sizeof(path),"%s/%d/cmdline",proc,child);
            int found=lstat(path,&st);
            assert((!found && S_ISREG(st.st_mode)) || (mode==3 && errno==ENOENT));
        }
        if (mode!=3) {
            assert(!kill(child,mode==2 ? SIGUSR2 : SIGUSR1));
            assert(read(ready[0],&byte,1)==1);
        }
        close(ready[0]);
        int status; assert(waitpid(child,&status,0)==child && !status);
    }
    puts("PASS foreign proc metadata: signal consumption, EINTR, timeout and unchanged masks");
}
static void execute(const char *path,int base,int protected) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
        char *args[]={(char *)path,"proc-exec","target",NULL};
        errno=0;
        assert(syscall(SYS_execveat,base,path,args,environ,AT_SYMLINK_NOFOLLOW)==-1 && errno==ELOOP);
        syscall(SYS_execveat,base,path,args,environ,0);
        fprintf(stderr,"foreign executable %s: %s\n",path,strerror(errno));
        _exit(99);
    }
    int status=0;
    /* EVENT_WAIT: exact exec child exit; alarm bounds a missing completion. */
    assert(waitpid(child,&status,0)==child);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==37);
}
static void proc_link_mode(const char *proc,const char *directory,int expected) {
    char file[256],alias[256];
    snprintf(file,sizeof(file),"%s/proc-mode",directory);
    int fd=open(file,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    assert(fd>=0 && !fchmod(fd,0600));
    for (unsigned i=0;i<2;++i) {
        if (i) snprintf(alias,sizeof(alias),"%s/%d/fd/%d",proc,getpid(),fd);
        else snprintf(alias,sizeof(alias),"%s/self/fd/%d",proc,fd);
        errno=0;
        long result=syscall(SYS_fchmodat2,AT_FDCWD,alias,0640,AT_SYMLINK_NOFOLLOW);
        int error=errno;
        struct stat st; assert(!fstat(fd,&st));
        if (result!=-1 || error!=expected || (st.st_mode&0777)!=0600)
            fprintf(stderr,"proc link chmod %s result=%ld error=%d target=%o\n",alias,result,error,st.st_mode);
        assert(result==-1 && error==expected && (st.st_mode&0777)==0600);
        int pin=open(alias,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        assert(pin>=0 && !fstat(pin,&st) && S_ISLNK(st.st_mode));
        errno=0;
        result=syscall(SYS_fchmodat2,pin,"",0640,AT_EMPTY_PATH);
        error=errno;
        if (result!=-1 || error!=expected)
            fprintf(stderr,"proc link FD chmod %s result=%ld error=%d\n",alias,result,error);
        assert(result==-1 && error==expected && !fstat(fd,&st) && (st.st_mode&0777)==0600);
        assert(!close(pin));
    }
    assert(!close(fd) && !unlink(file));
}
static void exercise(const char *proc,const char *directory,int native) {
    int root=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(root>=0);
    for (unsigned scope=0;scope<2;++scope) {
        const char *relative=scope ? proc+1 : proc;
        struct open_how how={.flags=O_PATH|O_DIRECTORY|O_CLOEXEC,
            .resolve=(scope ? RESOLVE_BENEATH : RESOLVE_IN_ROOT)|RESOLVE_NO_MAGICLINKS};
        int fd=syscall(SYS_openat2,root,relative,&how,sizeof(how));
        if (fd<0) perror("scoped proc root");
        assert(fd>=0);
        struct stat st,expected;
        assert(!fstat(fd,&st) && !stat(proc,&expected));
        assert(st.st_dev==expected.st_dev && st.st_ino==expected.st_ino);
        close(fd);
        how.resolve|=RESOLVE_NO_XDEV;
        errno=0;
        assert(syscall(SYS_openat2,root,relative,&how,sizeof(how))==-1 && errno==EXDEV);
    }
    close(root);
    puts("PASS scoped proc root opens retain mount-crossing policy");
    if (!native) proc_link_mode(proc,directory,EOPNOTSUPP);
    image_metadata(proc);
    signal_wait_metadata(proc);
    char path[256],alias[256];
    const char *nonlinks[]={"", "/sys", "/uptime", "/stat", "/filesystems", "/sys/kernel/hostname"};
    for (unsigned i=0;i<sizeof(nonlinks)/sizeof(nonlinks[0]);++i) {
        snprintf(path,sizeof(path),"%s%s",proc,nonlinks[i]);
        struct stat st; int inspected=lstat(path,&st);
        if (inspected && native && (errno==EACCES || errno==EPERM)) {
            printf("UNAVAILABLE native proc metadata: path=%s errno=%d\n",path,errno);
            continue;
        }
        if (inspected) perror(path);
        assert(!inspected && !S_ISLNK(st.st_mode));
        errno=0;
        assert(readlink(path,alias,sizeof(alias))==-1 && errno==EINVAL);
        int fd=open(path,O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(fd>=0);
        errno=0;
        ssize_t length=readlinkat(fd,"",alias,sizeof(alias));
        if (length!=-1 || errno!=ENOENT)
            fprintf(stderr,"empty readlink %s: result=%zd errno=%d\n",path,length,errno);
        assert(length==-1 && errno==ENOENT);
        errno=0; assert(syscall(SYS_readlinkat,fd,"",alias,0)==-1 && errno==EINVAL);
        errno=0; assert(syscall(SYS_readlinkat,fd,"",alias,0x80000000UL)==-1 && errno==EINVAL);
        close(fd);
    }
    snprintf(path,sizeof(path),"%s/uptime",proc);
    int uptime=open(path,O_RDONLY|O_CLOEXEC); assert(uptime>=0);
    pid_t reader=fork(); assert(reader>=0);
    if (!reader) {
        snprintf(alias,sizeof(alias),"%s/%d/fd/%d",proc,getppid(),uptime);
        char name[256]; ssize_t size=readlink(alias,name,sizeof(name)-1);
        assert(size>0); name[size]=0;
        assert(!strcmp(name,path));
        struct stat original,named;
        assert(!fstat(uptime,&original) && !stat(alias,&named));
        assert(original.st_dev==named.st_dev && original.st_ino==named.st_ino);
        _exit(0);
    }
    int reader_status;
    assert(waitpid(reader,&reader_status,0)==reader);
    assert(WIFEXITED(reader_status) && !WEXITSTATUS(reader_status));
    char sample[128]={0}; struct timespec before,after;
    assert(!clock_gettime(CLOCK_BOOTTIME,&before));
    assert(read(uptime,sample,sizeof(sample)-1)>0);
    assert(!clock_gettime(CLOCK_BOOTTIME,&after));
    double elapsed,idle;
    assert(sscanf(sample,"%lf %lf",&elapsed,&idle)==2
        && elapsed>=before.tv_sec-1 && elapsed<=after.tv_sec+1 && idle>=0);
    assert(!lseek(uptime,0,SEEK_SET));
    memset(sample,0,sizeof(sample)); assert(read(uptime,sample,sizeof(sample)-1)>0);
    double refreshed;
    assert(sscanf(sample,"%lf %lf",&refreshed,&idle)==2 && refreshed>=elapsed);
    close(uptime);
    snprintf(path,sizeof(path),"%s/stat",proc);
    FILE *statistics=fopen(path,"r");
    if (!statistics && native && (errno==EACCES || errno==EPERM))
        puts("UNAVAILABLE native proc boot epoch");
    else {
        assert(statistics);
        for (unsigned pass=0;pass<2;++pass) {
            assert(fgets(sample,sizeof(sample),statistics));
            unsigned long long user,nice,system,idle;
            assert(sscanf(sample,"cpu %llu %llu %llu %llu",&user,&nice,&system,&idle)==4
                && user+nice+system+idle>0);
            long long epoch=-1;
            while (fgets(sample,sizeof(sample),statistics))
                if (sscanf(sample,"btime %lld",&epoch)==1) break;
            struct timespec wall,boot;
            assert(!clock_gettime(CLOCK_REALTIME,&wall));
            assert(!clock_gettime(CLOCK_BOOTTIME,&boot));
            assert(epoch>0 && llabs(epoch-((long long)wall.tv_sec-boot.tv_sec))<=2);
            rewind(statistics);
        }
        fclose(statistics);
    }
    snprintf(path,sizeof(path),"%s/no-such-proc-entry",proc);
    errno=0;
    assert(readlink(path,alias,sizeof(alias))==-1 && errno==ENOENT);
    puts("PASS proc readlink: existing non-links, empty-path descriptors and missing paths");
    snprintf(path,sizeof(path),"%s/%d/exe",proc,getpid());
    execute(path,AT_FDCWD,0);
    execute(path,AT_FDCWD,1);
    snprintf(alias,sizeof(alias),"%s/proc-image-alias",directory);
    assert(!symlink(path,alias));
    execute(alias,AT_FDCWD,0);
    assert(!unlink(alias));
    snprintf(path,sizeof(path),"%s/%d",proc,getpid());
    int base=open(path,O_PATH|O_DIRECTORY|O_CLOEXEC); assert(base>=0);
    execute("exe",base,0); close(base);
    puts("PASS foreign executable selection");
}
static void copy_image(int fd) {
    int source=open("/proc/self/exe",O_RDONLY|O_CLOEXEC); assert(source>=0);
    char bytes[16384]; ssize_t n;
    while ((n=read(source,bytes,sizeof(bytes)))>0) assert(write(fd,bytes,(size_t)n)==n);
    assert(n==0); close(source);
}
static void nested_image(const char *directory) {
    char dir[256],path[320];
    snprintf(dir,sizeof(dir),"%s/build",directory);
    assert(!mkdir(dir,0700));
    int base=open(dir,O_DIRECTORY|O_RDONLY|O_CLOEXEC); assert(base>=0);
    assert(!mkdirat(base,"private",0700));
    int fd=openat(base,"private/probe",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0700);
    assert(fd>=0); copy_image(fd);
    struct stat before,after;
    assert(!fstat(fd,&before) && !close(fd));
    snprintf(path,sizeof(path),"%s/private/probe",dir);
    /* Nothing has published the new directories yet. The first pathname
     * exec must retain both its guest path and the old dirfd's lookup. */
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        char *args[]={path,"proc-exec","nested-child",NULL};
        execve(path,args,environ);
        perror("first nested exec"); _exit(99);
    }
    int status;
    /* EVENT_WAIT: the fixture alarm bounds a missing child completion. */
    assert(waitpid(child,&status,0)==child && !status);
    assert(!fstatat(base,"private/probe",&after,0));
    assert(before.st_dev==after.st_dev && before.st_ino==after.st_ino);
    assert(!unlinkat(base,"private/probe",0) && !unlinkat(base,"private",AT_REMOVEDIR));
    close(base); assert(!rmdir(dir));
    puts("PASS first nested exec: proc image and retained directory identity");
}
int test_proc_exec_guest(int argc, char **argv) {
    if (argc==3 && !strcmp(argv[2],"target")) return 37;
    if (argc==3 && !strcmp(argv[2],"nested-child")) {
        char image[320];
        ssize_t n=readlink("/proc/self/exe",image,sizeof(image));
        assert(n==(ssize_t)strlen(argv[0]) && !memcmp(image,argv[0],(size_t)n));
        return 0;
    }
    if (argc==5 && !strcmp(argv[2],"access-child")) {
        assert(prctl(PR_GET_DUMPABLE)==1);
        int output=atoi(argv[3]),input=atoi(argv[4]);
        for (unsigned step=0;step<2;++step) {
            if (step) assert(!prctl(PR_SET_DUMPABLE,0));
            assert(write(output,"!",1)==1);
            char byte; assert(read(input,&byte,1)==1);
        }
        return 0;
    }
    setbuf(stdout,NULL); alarm(40);
    assert(argc==4);
    if (!strcmp(argv[2],"nested")) { nested_image(argv[3]); return 0; }
    if (!strcmp(argv[2],"links")) {
        image_links("/proc",getpid(),0);
        pid_t parent=getpid(),child=fork(); assert(child>=0);
        if (!child) { image_links("/proc",parent,0); _exit(0); }
        int status; assert(waitpid(child,&status,0)==child && !status);
        puts("PASS proc link aliases: local and foreign, descriptor-relative and intermediate magic links");
        return 0;
    }
    exec_access();
    if (!strcmp(argv[2],"memfd")) {
        int fd=memfd_create("proc-exec",MFD_CLOEXEC|MFD_ALLOW_SEALING); assert(fd>=0);
        copy_image(fd);
        struct stat st; assert(!fstat(fd,&st) && (st.st_mode&0111));
        assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
        char *args[]={"anonymous","proc-exec","direct",argv[3],NULL};
        syscall(SYS_execveat,fd,"",args,environ,AT_EMPTY_PATH);
        perror("memfd image"); return 99;
    }
    if (!strcmp(argv[2],"pid")) {
        assert(!unshare(CLONE_NEWNS|CLONE_NEWPID));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(getpid()==1);
            char proc[256]; snprintf(proc,sizeof(proc),"%s/proc-exec",argv[3]);
            assert(!mkdir(proc,0700));
            assert(!mount("proc",proc,"proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
            exercise(proc,argv[3],0);
            assert(!mount(NULL,proc,NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
            proc_link_mode(proc,argv[3],EROFS);
            assert(!umount(proc) && !rmdir(proc)); _exit(0);
        }
        int status=0; assert(waitpid(child,&status,0)==child && !status);
        return 0;
    }
    exercise("/proc",argv[3],!strcmp(argv[2],"native"));
    return 0;
}
