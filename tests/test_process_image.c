#define _GNU_SOURCE
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "native_probe.h"
#include "test_fd_flags.h"

struct image_open_how { uint64_t flags, mode, resolve; };
enum { NO_XDEV = 1, NO_MAGICLINKS = 2, NO_SYMLINKS = 4, BENEATH = 8, IN_ROOT = 16, CACHED = 32 };
static int extended(int fd, const char *path, uint64_t flags, uint64_t resolve) {
    struct image_open_how how = {flags, 0, resolve};
    return (int)syscall(SYS_openat2, fd, path, &how, sizeof(how));
}
static void image(int base, const char *name, int argc, char **argv) {
    char buffer[8192];
    int fd = openat(base, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "open image %s base=%d: %s\n", name, base, strerror(errno)); }
    assert(fd >= 0);
    ssize_t n = read(fd, buffer, sizeof(buffer)); assert(n > 0);
    size_t offset = 0;
    for (int i = 0; i < argc; ++i) {
        size_t bytes = strlen(argv[i]) + 1;
        assert(offset + bytes <= (size_t)n && !memcmp(buffer + offset, argv[i], bytes));
        offset += bytes;
    }
    assert(offset == (size_t)n && read(fd, buffer, 1) == 0);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    close(fd);
}
static volatile sig_atomic_t snapshot_signals;
static void snapshot_signal(int signal) { assert(signal==SIGUSR1); ++snapshot_signals; }
static void image_signals(const char *path,int argc,char **argv) {
    int done[2]; assert(!pipe(done));
    struct sigaction old,action={.sa_handler=snapshot_signal,.sa_flags=SA_RESTART};
    sigemptyset(&action.sa_mask); assert(!sigaction(SIGUSR1,&action,&old));
    snapshot_signals=0;
    pid_t parent=getpid(),sender=fork(); assert(sender>=0);
    if (!sender) {
        close(done[1]);
        struct pollfd input={.fd=done[0],.events=POLLIN};
        /* PROTOCOL_BACKOFF: bounded signal rate during live proc opens, not a
         * readiness delay. Parent EOF ends the sender even on test failure. */
        while (!poll(&input,1,1)) if (kill(parent,SIGUSR1)) _exit(1);
        _exit(0);
    }
    close(done[0]);
    for (unsigned i=0;i<64 || !snapshot_signals;++i) image(AT_FDCWD,path,argc,argv);
    close(done[1]);
    int status; pid_t waited;
    do { waited=waitpid(sender,&status,0); } while (waited<0 && errno==EINTR);
    assert(waited==sender && status==0 && snapshot_signals);
    assert(!sigaction(SIGUSR1,&old,NULL));
    puts("PASS foreign process snapshot: signal restart preserves exact cmdline bytes");
}
static void protected_image(int argc,char **argv,int other_user,int inspect_allowed) {
    int ready[2],finish[2]; assert(!pipe(ready) && !pipe(finish));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[0]); close(finish[1]);
        assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
        char executable[4096];
        assert(readlink("/proc/self/exe",executable,sizeof(executable))>0);
        int fd=open("/proc/self/exe",O_RDONLY|O_CLOEXEC); assert(fd>=0);
        unsigned char elf[4];
        assert(read(fd,elf,sizeof(elf))==sizeof(elf) && !memcmp(elf,"\177ELF",sizeof(elf)));
        assert(!close(fd));
        argv[0][0]='X';
        assert(write(ready[1],"!",1)==1);
        char byte; assert(read(finish[0],&byte,1)==1);
        _exit(0);
    }
    close(ready[1]); close(finish[0]);
    char byte; assert(read(ready[0],&byte,1)==1);
    if (other_user) assert(!seteuid(1000));
    char path[128]; snprintf(path,sizeof(path),"/proc/%d/cmdline",child);
    char first=argv[0][0]; argv[0][0]='X';
    image(AT_FDCWD,path,argc,argv);
    image_signals(path,argc,argv); argv[0][0]=first;
    snprintf(path,sizeof(path),"/proc/%d/auxv",child);
    int fd=open(path,O_RDONLY);
    if (inspect_allowed) {
        Elf64_auxv_t aux;
        assert(fd>=0 && fcntl(fd,F_GETFD)==0 && read(fd,&aux,sizeof(aux))==sizeof(aux));
        /* The child forked without exec. An independent open must start at
         * the first entry and expose the same ELF program headers. */
        FILE *stream=fopen(path,"re"); assert(stream);
        assert(fileno(stream)!=fd && fcntl(fileno(stream),F_GETFD)==FD_CLOEXEC);
        Elf64_auxv_t entry;
        assert(fread(&entry,sizeof(entry),1,stream)==1 && !memcmp(&entry,&aux,sizeof(aux)));
        while (entry.a_type!=AT_PHDR) {
            assert(entry.a_type!=AT_NULL && fread(&entry,sizeof(entry),1,stream)==1);
        }
        assert(entry.a_un.a_val && entry.a_un.a_val==getauxval(AT_PHDR));
        assert(!fclose(stream) && !close(fd));
    } else assert(fd==-1 && errno==EACCES);
    snprintf(path,sizeof(path),"/proc/%d/exe",child);
    fd=open(path,O_RDONLY);
    if (inspect_allowed) {
        char elf[4];
        assert(fd>=0 && read(fd,elf,sizeof(elf))==sizeof(elf) && !memcmp(elf,"\177ELF",sizeof(elf)));
        struct stat expected,opened,observed;
        assert(!stat("/proc/self/exe",&expected) && !fstat(fd,&opened) && !stat(path,&observed));
        assert(expected.st_dev==opened.st_dev && expected.st_ino==opened.st_ino);
        assert(expected.st_dev==observed.st_dev && expected.st_ino==observed.st_ino);
        close(fd);
    } else {
        assert(fd==-1 && errno==EACCES);
        struct stat st;
        assert(stat(path,&st)==-1 && errno==EACCES);
    }
    char executable[4096],self[4096];
    ssize_t size=readlink(path,executable,sizeof(executable));
    if (inspect_allowed) {
        assert(size>0 && readlink("/proc/self/exe",self,sizeof(self))==size);
        assert(!memcmp(executable,self,(size_t)size));
    }
    else assert(size==-1 && errno==EACCES);
    if (other_user) assert(!seteuid(0));
    assert(write(finish[1],"!",1)==1);
    int status; assert(waitpid(child,&status,0)==child && status==0);
    close(ready[0]); close(finish[1]);
    puts(inspect_allowed ? "PASS protected process image: privileged inspection retains auxv/exe access"
        : "PASS protected process image: self exe and live cmdline readable; foreign auxv/exe stay denied");
}
static void foreign_executable(void) {
    const char *path="/bin/process-image";
    struct stat expected,opened;
    assert(!stat(path,&expected) && !stat("/proc/self/exe",&opened));
    assert(expected.st_dev!=opened.st_dev || expected.st_ino!=opened.st_ino);
    int ready[2],done[2]; assert(!pipe(ready) && !pipe(done));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[0]); close(done[1]);
        char output[16],input[16];
        snprintf(output,sizeof(output),"%d",ready[1]);
        snprintf(input,sizeof(input),"%d",done[0]);
        execl(path,path,"wait-image",output,input,NULL);
        _exit(1);
    }
    close(ready[1]); close(done[0]);
    char name[64],byte;
    assert(read(ready[0],&byte,1)==1);
    snprintf(name,sizeof(name),"/proc/%d/exe",child);
    int fd=open(name,O_RDONLY|O_CLOEXEC);
    assert(fd>=0 && !stat(name,&opened));
    assert(expected.st_dev==opened.st_dev && expected.st_ino==opened.st_ino);
    assert(write(done[1],"!",1)==1);
    int status; assert(waitpid(child,&status,0)==child && !status);
    close(ready[0]); close(done[1]);
    assert(!fstat(fd,&opened) && !close(fd));
    assert(expected.st_dev==opened.st_dev && expected.st_ino==opened.st_ino);
}
static void anonymous_executable(void) {
    int from=open("/proc/self/exe",O_RDONLY|O_CLOEXEC);
    int fd=memfd_create("image-test",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    assert(from>=0 && fd>=0);
    char bytes[16384]; ssize_t n;
    while ((n=read(from,bytes,sizeof(bytes)))>0) assert(write(fd,bytes,n)==n);
    assert(n==0 && !close(from));
    assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
    char *args[]={"process-image","anonymous",NULL};
    syscall(SYS_execveat,fd,"",args,environ,AT_EMPTY_PATH);
    perror("anonymous image"); assert(0);
}
static void retained_executable(void) {
    const char *path="/tmp/fixture-image";
    struct stat expected,observed;
    assert(!stat(path,&expected) && !stat("/proc/self/exe",&observed));
    assert(observed.st_dev==expected.st_dev && observed.st_ino==expected.st_ino);
    assert(!syscall(SYS_renameat2,AT_FDCWD,path,AT_FDCWD,"/tmp/moved-image",1 /* RENAME_NOREPLACE */));
    int replaced=open(path,O_WRONLY|O_CREAT|O_EXCL,0700);
    assert(replaced>=0 && !fchmod(replaced,0600) && !close(replaced));
    int proc=open("/proc/self",O_PATH|O_CLOEXEC|O_DIRECTORY);
    assert(proc>=0);
    for (int removed=0;removed<2;++removed) {
        if (removed) assert(!unlink("/tmp/moved-image"));
        mode_t mode=removed ? 0700 : 0711;
        assert(!fchmodat(AT_FDCWD,"/proc/self/exe",mode,0));
        assert(!stat(path,&observed) && (observed.st_mode&0777)==0600);
        assert(open("/proc/self/exe",O_WRONLY|O_TRUNC)==-1 && errno==ETXTBSY);
        assert(truncate("/proc/self/exe",0)==-1 && errno==ETXTBSY);
        int image=open("/proc/self/exe",O_RDONLY|O_CLOEXEC);
        assert(image>=0 && fcntl(image,F_GETFD)==FD_CLOEXEC && !fstat(image,&observed));
        assert((observed.st_mode&0777)==mode);
        assert(observed.st_dev==expected.st_dev && observed.st_ino==expected.st_ino);
        int again=openat(proc,"exe",O_RDONLY);
        assert(again>=0 && !fcntl(again,F_GETFD));
        char magic[SELFMAG];
        assert(read(image,magic,SELFMAG)==SELFMAG && !memcmp(magic,ELFMAG,SELFMAG));
        assert(read(again,magic,SELFMAG)==SELFMAG && !memcmp(magic,ELFMAG,SELFMAG));
        assert(!close(again));
        int pin=openat(proc,"exe",O_PATH|O_CLOEXEC);
        assert(pin>=0 && (md_test_status_flags(pin)&O_PATH) && !fstat(pin,&observed));
        assert(observed.st_dev==expected.st_dev && observed.st_ino==expected.st_ino && !close(pin));
        assert(!close(image) && !stat("/proc/self/exe",&observed));
        assert(observed.st_dev==expected.st_dev && observed.st_ino==expected.st_ino);
        char target[4096];
        const char *name=removed ? "/tmp/moved-image (deleted)" : "/tmp/moved-image";
        assert(readlink("/proc/self/exe",target,sizeof(target))==(ssize_t)strlen(name));
        assert(!memcmp(target,name,strlen(name)));
        struct rlimit saved;
        assert(!getrlimit(RLIMIT_NOFILE,&saved));
        struct rlimit full=saved; full.rlim_cur=0;
        assert(!setrlimit(RLIMIT_NOFILE,&full));
        assert(openat(proc,"exe",O_RDONLY)==-1 && errno==EMFILE);
        assert(!fstatat(proc,"exe",&observed,0));
        assert(observed.st_dev==expected.st_dev && observed.st_ino==expected.st_ino);
        assert(readlinkat(proc,"exe",target,sizeof(target))==(ssize_t)strlen(name));
        assert(!memcmp(target,name,strlen(name)));
        assert(!setrlimit(RLIMIT_NOFILE,&saved));
    }
    assert(!close(proc));
    foreign_executable();
    assert(!unlink(path));
    anonymous_executable();
}
static void title_snapshot(const char *path,const char *expected,size_t size) {
    int fd=open(path,O_RDONLY|O_CLOEXEC); assert(fd>=0);
    size_t offset=0;
    char bytes[127];
    while (offset<size) {
        ssize_t n=read(fd,bytes,sizeof(bytes));
        assert(n>0 && (size_t)n<=size-offset && !memcmp(bytes,expected+offset,(size_t)n));
        offset+=(size_t)n;
    }
    assert(read(fd,bytes,1)==0);
    assert(pread(fd,bytes,1,(off_t)size)==0);
    if (size>1) assert(pread(fd,bytes,1,1)==1 && bytes[0]==expected[1]);
    close(fd);
}
static void zombie_image(void) {
    for (int protected=0;protected<2;++protected) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            if (protected) assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
            _exit(0);
        }
        siginfo_t exited={0};
        /* EVENT_WAIT: child exit without reaping keeps its native proc inode. */
        assert(!waitid(P_PID,child,&exited,WEXITED|WNOWAIT) && exited.si_pid==child);
        char path[128]; snprintf(path,sizeof(path),"/proc/%d",child);
        int directory=open(path,O_PATH|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
        int retained=-1;
        for (int resolve=0;resolve<2;++resolve) for (int cloexec=0;cloexec<2;++cloexec) {
            int flags=O_RDONLY|(cloexec ? O_CLOEXEC : 0);
            int fd=resolve ? extended(directory,"cmdline",flags,BENEATH|NO_SYMLINKS)
                : openat(directory,"cmdline",flags);
            assert(fd>=0 && fcntl(fd,F_GETFD)==(cloexec ? FD_CLOEXEC : 0));
            char byte; assert(!read(fd,&byte,1) && !pread(fd,&byte,1,0));
            assert(!lseek(fd,0,SEEK_SET));
            if (retained>=0) close(retained);
            retained=fd;
        }
        int status; assert(waitpid(child,&status,0)==child && !status);
        /* Readable Shroot views are per-open snapshots; unlike native proc
         * descriptors, they do not acquire ESRCH when the PID is reaped. */
        assert(!close(retained) && !close(directory));
    }
    puts("PASS zombie process image: native EOF, openat/openat2, CLOEXEC and descriptor cleanup");
}
static void process_title(int argc,char **argv) {
    extern char **environ;
    char *start=argv[0], *end=argv[argc-1]+strlen(argv[argc-1])+1;
    assert(environ[0]==end);
    size_t arguments=(size_t)(end-start);
    for (unsigned i=0;environ[i];++i) end=environ[i]+strlen(environ[i])+1;
    size_t total=(size_t)(end-start), page=(size_t)sysconf(_SC_PAGESIZE);
    assert(total>page && total>arguments+64);
    char *backup=malloc(total); assert(backup); memcpy(backup,start,total);
    for (unsigned mode=0;mode<4;++mode) {
        memset(start,'T',total);
        size_t size;
        if (mode==0) { size=arguments+64; start[size-1]=0; if (size>page) size=page; }
        else if (mode==1) { memcpy(start,"new title",10); size=10; }
        else if (mode==2) size=page;
        else { start[arguments-1]=0; start[1]=0; size=arguments; }
        title_snapshot("/proc/self/cmdline",start,size);
        int ready[2],finish[2]; assert(!pipe(ready) && !pipe(finish));
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            close(ready[0]); close(finish[1]);
            assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
            title_snapshot("/proc/self/cmdline",start,size);
            assert(write(ready[1],"!",1)==1);
            char byte; assert(read(finish[0],&byte,1)==1);
            _exit(0);
        }
        close(ready[1]); close(finish[0]);
        char byte; assert(read(ready[0],&byte,1)==1);
        char path[64]; snprintf(path,sizeof(path),"/proc/%d/cmdline",child);
        title_snapshot(path,start,size);
        assert(write(finish[1],"!",1)==1);
        int status; assert(waitpid(child,&status,0)==child && !status);
        close(ready[0]); close(finish[1]);
    }
    memcpy(start,backup,total); free(backup);
    puts("PASS process title: extended argv/environment, first NUL, page bound and protected foreign views");
}
int main(int argc, char **argv) {
    md_test_native_probe(argc,argv);
    if (argc==4 && !strcmp(argv[1],"wait-image")) {
        char byte;
        assert(write(atoi(argv[2]),"!",1)==1 && read(atoi(argv[3]),&byte,1)==1);
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"reexec-retained")) {
        execl("/proc/self/exe","process-image","retained",NULL);
        assert(0);
    }
    if (argc==2 && !strcmp(argv[1],"retained")) { retained_executable(); return 0; }
    if (argc==2 && (!strcmp(argv[1],"anonymous") || !strcmp(argv[1],"anonymous-again"))) {
        char target[256];
        ssize_t n=readlink("/proc/self/exe",target,sizeof(target)-1);
        assert(n>0); target[n]=0;
        assert(strstr(target,"memfd:image-test"));
        int image=open("/proc/self/exe",O_RDONLY|O_CLOEXEC);
        if (image<0) perror("open anonymous executable");
        assert(image>=0);
        int seals=fcntl(image,F_GET_SEALS);
        assert(seals>=0 && (seals&F_SEAL_WRITE));
        int second=open("/proc/self/exe",O_RDONLY);
        assert(second>=0 && !fcntl(second,F_GETFD) && fcntl(image,F_GETFD)==FD_CLOEXEC);
        char magic[SELFMAG];
        assert(read(image,magic,sizeof(magic))==SELFMAG && !memcmp(magic,ELFMAG,SELFMAG));
        assert(read(second,magic,sizeof(magic))==SELFMAG && !memcmp(magic,ELFMAG,SELFMAG));
        assert(!close(second) && !close(image));
        if (!strcmp(argv[1],"anonymous")) {
            execl("/proc/self/exe","process-image","anonymous-again",NULL);
            perror("anonymous reexec"); assert(0);
        }
        puts("PASS executable identity: reexec, replacement, unlink, foreign exit and anonymous image");
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"zombie")) { zombie_image(); return 0; }
    if (argc==2 && !strcmp(argv[1],"title")) { process_title(argc,argv); return 0; }
    if (argc==2 && (!strcmp(argv[1],"protected") || !strcmp(argv[1],"protected-other-user")
            || !strcmp(argv[1],"protected-root"))) {
        protected_image(argc,argv,!strcmp(argv[1],"protected-other-user"),!strcmp(argv[1],"protected-root")); return 0;
    }
    image(AT_FDCWD, "/proc/self/cmdline", argc, argv);
    char *original[16]; assert(argc > 0 && argc < 16);
    memcpy(original, argv, (size_t)argc * sizeof(*argv));
    argv[0] = (char *)1;
    image(AT_FDCWD, "/proc/self/cmdline", argc, original);
    argv[0] = original[0];
    char first = argv[0][0]; argv[0][0] = 'X';
    image(AT_FDCWD, "/proc/self/cmdline", argc, original);
    argv[0][0] = first;
    image(AT_FDCWD, "/proc/thread-self/cmdline", argc, argv);
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", getpid());
    image(AT_FDCWD, path, argc, argv);
    int proc = open("/proc/self", O_PATH | O_DIRECTORY); assert(proc >= 0);
    image(proc, "cmdline", argc, argv);
    int fd = openat(proc, "auxv", O_RDONLY); assert(fd >= 0);
    Elf64_auxv_t aux[128];
    ssize_t n = read(fd, aux, sizeof(aux));
    assert(n > 0 && n % sizeof(*aux) == 0 && !read(fd, aux, 1));
    int headers = 0, entry = 0;
    for (size_t i = 0; i < (size_t)n / sizeof(*aux); ++i) {
        assert((aux[i].a_type == AT_NULL) == (i + 1 == (size_t)n / sizeof(*aux)));
        unsigned long type = aux[i].a_type;
        if (type == AT_HWCAP || type == AT_HWCAP2) {
            /* The loader may mask CPU features it cannot use. The raw
             * entry fixture compares every bit before libc edits auxv. */
            errno = 0;
            unsigned long available = getauxval(type);
            assert(!errno && !(available & ~aux[i].a_un.a_val));
        } else assert(aux[i].a_un.a_val == getauxval(type));
        headers |= aux[i].a_type == AT_PHDR; entry |= aux[i].a_type == AT_ENTRY;
    }
    assert(headers && entry); close(fd);
    fd = extended(proc, "cmdline", O_RDONLY, NO_MAGICLINKS | BENEATH);
    assert(fd >= 0); close(fd);
    fd = extended(proc, "cmdline", O_RDONLY, NO_XDEV | NO_SYMLINKS | BENEATH);
    assert(fd >= 0); close(fd); close(proc);
    int root = open("/etc", O_PATH | O_DIRECTORY); assert(root >= 0);
    fd = extended(root, "os-release", O_RDONLY, BENEATH | NO_MAGICLINKS);
    /* Distribution os-release may be an absolute symlink: use passwd instead. */
    if (fd >= 0) close(fd); else assert(errno == EXDEV);
    fd = extended(root, "passwd", O_RDONLY | O_CLOEXEC, BENEATH | NO_XDEV | NO_SYMLINKS);
    assert(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC); close(fd);
    assert(extended(root, "../bin/sh", O_RDONLY, BENEATH) == -1 && errno == EXDEV);
    assert(extended(root, "/passwd", O_RDONLY, BENEATH) == -1 && errno == EXDEV);
    fd = extended(root, "/passwd", O_RDONLY, IN_ROOT); assert(fd >= 0); close(fd);
    assert(extended(root, "passwd", O_RDONLY, CACHED) == -1 && errno == EAGAIN);
    assert(extended(root, "passwd", O_RDONLY, BENEATH | IN_ROOT) == -1 && errno == EINVAL);
    struct { struct image_open_how how; unsigned char tail[73]; } larger = {{O_RDONLY, 0, BENEATH}, {0}};
    fd = syscall(SYS_openat2, root, "passwd", &larger, sizeof(larger));
    assert(fd >= 0); close(fd);
    larger.tail[72] = 1;
    assert(syscall(SYS_openat2, root, "passwd", &larger, sizeof(larger)) == -1 && errno == E2BIG);
    assert(syscall(SYS_openat2, root, "passwd", &larger, sizeof(larger.how) - 1) == -1 && errno == EINVAL);
    assert(syscall(SYS_openat2, root, "passwd", &larger, getauxval(AT_PAGESZ) + 1) == -1 && errno == E2BIG);
    close(root);
    puts("PASS process image: guest argv/auxv aliases and native seek; openat2 scoped resolution");
    /* Capability ABI v3, also buildable with a libc-only fixture sysroot. */
    struct { uint32_t version; int32_t pid; } header={0x20080522,0};
    struct { uint32_t effective,permitted,inheritable; } capabilities[2]={{0}};
    assert(!syscall(SYS_capget,&header,capabilities));
    protected_image(argc,argv,0,!!(capabilities[0].effective&(1U<<19)));
    return 0;
}
