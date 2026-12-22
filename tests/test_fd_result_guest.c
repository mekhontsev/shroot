#define _GNU_SOURCE
#include "test_fd_count.h"
#include "kernel_clone.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include "test_watch_record.h"
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"result-custody line=%d %s errno=%d\n",__LINE__,#x,errno); exit(1); } } while (0)
static char directory[PATH_MAX];
static pthread_barrier_t start;
static void descriptor_balance(unsigned expected) {
    unsigned actual=md_test_open_fds();
    if (actual!=expected) {
        fprintf(stderr,"result-custody descriptors expected=%u actual=%u\n",expected,actual);
        md_test_dump_fds();
    }
    CHECK(actual==expected);
}
struct pair_creator { int sockets,create,ends[2]; };
static int stopped_pair_creator(void *context) {
    struct pair_creator *p=context;
    if (p->create) {
        int sockets=p->sockets;
        if (p->create==3) {
            size_t page=(size_t)sysconf(_SC_PAGESIZE);
            char *area=mmap(NULL,2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            if (area==MAP_FAILED || mprotect(area,page,PROT_WRITE)) return 1;
            int *partial=(int *)(area+page)-1;
            long r=sockets ? syscall(SYS_socketpair,AF_UNIX,SOCK_STREAM,0,partial)
                : syscall(SYS_pipe2,partial,0);
            if (r!=-1 || errno!=EFAULT || munmap(area,2*page)) return 1;
            syscall(SYS_kill,syscall(SYS_getpid),SIGSTOP);
            return 2;
        }
        /* The caller need only grant write access. Its peer has a separate
         * address space and can inspect the same output after creator exit. */
        if (p->create==2 && mprotect(p,sizeof(*p),PROT_WRITE)) return 1;
        if ((sockets ? syscall(SYS_socketpair,AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,p->ends)
                     : syscall(SYS_pipe2,p->ends,O_CLOEXEC))<0) {
            fprintf(stderr,"shared pair creation sockets=%d errno=%d\n",sockets,errno);
            return 1;
        }
    }
    syscall(SYS_kill,syscall(SYS_getpid),SIGSTOP);
    return 2;
}
static void check_pair_creator_exit(int sockets) {
    struct pair_creator *p=mmap(NULL,sizeof(*p),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    size_t size=65536;
    void *stack=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(p!=MAP_FAILED && stack!=MAP_FAILED);
    int guard[2]; CHECK(!pipe2(guard,O_CLOEXEC));
    unsigned baseline=md_test_open_fds();
    for (int create=0;create<=3;++create) {
        *p=(struct pair_creator){.sockets=sockets,.create=create,.ends={-1,-1}};
        pid_t child=md_test_clone(stopped_pair_creator,(char *)stack+size,CLONE_FILES|SIGCHLD,p);
        CHECK(child>0);
        /* EVENT_WAIT: the exact creator stops before creation or after return.
         * Its address space dies; its file table survives in this process. */
        int status;
        CHECK(waitpid(child,&status,WUNTRACED)==child && WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
        if (create==3) descriptor_balance(baseline);
        CHECK(!kill(child,SIGKILL));
        CHECK(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        char byte;
        if (create==1 || create==2) {
            CHECK(p->ends[0]!=p->ends[1] && fcntl(p->ends[0],F_GETFD)==FD_CLOEXEC && fcntl(p->ends[1],F_GETFD)==FD_CLOEXEC);
            if (sockets) {
                for (int i=0;i<2;++i) {
                    struct ucred peer;
                    socklen_t len=sizeof(peer);
                    CHECK(!getsockopt(p->ends[i],SOL_SOCKET,SO_PEERCRED,&peer,&len));
                    CHECK(len==sizeof(peer) && peer.pid==child && peer.uid==geteuid() && peer.gid==getegid());
                }
            } else {
                struct stat a,b;
                CHECK(!fstat(p->ends[0],&a) && !fstat(p->ends[1],&b));
                CHECK(S_ISFIFO(a.st_mode) && S_ISFIFO(b.st_mode) && a.st_dev==b.st_dev && a.st_ino==b.st_ino);
                CHECK(a.st_uid==geteuid() && b.st_uid==a.st_uid && a.st_gid==getegid() && b.st_gid==a.st_gid);
            }
            CHECK(write(p->ends[1],"p",1)==1 && read(p->ends[0],&byte,1)==1 && byte=='p');
            CHECK(!close(p->ends[0]) && !close(p->ends[1]));
        } else CHECK(p->ends[0]==-1 && p->ends[1]==-1);
        CHECK(write(guard[1],"g",1)==1 && read(guard[0],&byte,1)==1 && byte=='g');
        descriptor_balance(baseline);
    }
    CHECK(!close(guard[0]) && !close(guard[1]));
    CHECK(!munmap(stack,size) && !munmap(p,sizeof(*p)));
}
int test_pair_output(void) {
    /* Registration must not occupy an extra slot before either end is used. */
    unsigned cold=md_test_open_fds();
    int fresh[2];
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,fresh));
    descriptor_balance(cold+2);
    CHECK(!close(fresh[0]) && !close(fresh[1]));
    descriptor_balance(cold);
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    char *area=mmap(NULL,2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(area!=MAP_FAILED);
    /* A peer-credential query can establish the table's reusable export
     * channel. Initialize it without creating either kind of tested pair. */
    int channel=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct ucred unused; socklen_t capacity=sizeof(unused);
    CHECK(channel>=0 && !getsockopt(channel,SOL_SOCKET,SO_PEERCRED,&unused,&capacity) && !close(channel));
    unsigned baseline=md_test_open_fds();
    for (int sockets=0;sockets<=1;sockets++) {
        /* The kernel only writes this result. A second page can reject the
         * last integer; no descriptor may survive that partial write. */
        for (int fault=1;fault>=0;--fault) {
            CHECK(!mprotect(area,page,PROT_WRITE));
            int *pair=(int *)(area+page)-(fault ? 1 : 2);
            long r=sockets ? syscall(SYS_socketpair,AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair)
                : syscall(SYS_pipe2,pair,O_CLOEXEC);
            if (fault) CHECK(r==-1 && errno==EFAULT);
            else {
                CHECK(!r);
                CHECK(!mprotect(area,page,PROT_READ));
                CHECK(pair[0]!=pair[1]);
                CHECK(fcntl(pair[0],F_GETFD)==FD_CLOEXEC && fcntl(pair[1],F_GETFD)==FD_CLOEXEC);
                if (sockets) {
                    struct ucred peer;
                    socklen_t size=sizeof(peer);
                    CHECK(!getsockopt(pair[0],SOL_SOCKET,SO_PEERCRED,&peer,&size));
                    CHECK(size==sizeof(peer) && peer.uid==geteuid() && peer.gid==getegid() && peer.pid==getpid());
                } else {
                    struct stat st;
                    CHECK(!fstat(pair[0],&st) && S_ISFIFO(st.st_mode) && st.st_uid==geteuid());
                }
                char byte;
                CHECK(write(pair[1],"x",1)==1 && read(pair[0],&byte,1)==1 && byte=='x');
                CHECK(!close(pair[0]) && !close(pair[1]));
            }
            descriptor_balance(baseline);
        }
        check_pair_creator_exit(sockets);
    }
    CHECK(!munmap(area,2*page));
    puts("PASS pair output: write-only buffers, partial faults, credentials, surviving CLONE_FILES peer and descriptor balance");
    return 0;
}
static void cycle(unsigned owner,unsigned round) {
    char path[512],renamed[512],data[64],readback[64]={0};
    CHECK(snprintf(path,sizeof(path),"%s/%u-file",directory,owner)<(int)sizeof(path));
    CHECK(snprintf(renamed,sizeof(renamed),"%s/%u-renamed",directory,owner)<(int)sizeof(renamed));
    int n=snprintf(data,sizeof(data),"owner=%u round=%u",owner,round);
    int flags=round&1 ? O_CLOEXEC : 0;
    int fd=open(path,O_CREAT|O_EXCL|O_RDWR|flags,0600); CHECK(fd>=0);
    CHECK(fcntl(fd,F_GETFD)==(flags ? FD_CLOEXEC : 0));
    CHECK(write(fd,data,(size_t)n)==n);
    int copy=dup(fd); CHECK(copy>=0 && fcntl(copy,F_GETFD)==0);
    CHECK(lseek(copy,0,SEEK_SET)==0 && read(fd,readback,sizeof(readback))==n);
    CHECK(!memcmp(data,readback,(size_t)n));
    errno=0; CHECK(open(path,O_CREAT|O_EXCL|O_RDWR,0600)==-1 && errno==EEXIST);
    CHECK(!rename(path,renamed) && !unlink(renamed));
    struct stat s; CHECK(!fstat(copy,&s) && s.st_nlink==0);
    CHECK(!close(copy) && !close(fd));
    errno=0; CHECK(open(path,O_RDONLY)==-1 && errno==ENOENT);
}
static void *thread(void *context) {
    unsigned owner=(unsigned)(uintptr_t)context;
    int r=pthread_barrier_wait(&start); CHECK(!r || r==PTHREAD_BARRIER_SERIAL_THREAD);
    for (unsigned i=0;i<128;++i) cycle(owner,i);
    return NULL;
}
static void *thread_initialize(void *context) { return context; }
struct parallel_read { const char *path; unsigned completed; };
static void *read_parallel(void *context) {
    struct parallel_read *work=context;
    char buffer[4096];
    int r=pthread_barrier_wait(&start); CHECK(!r || r==PTHREAD_BARRIER_SERIAL_THREAD);
    for (unsigned i=0;i<4000;++i) {
        int fd=open(work->path,O_RDONLY|O_CLOEXEC); CHECK(fd>=0);
        CHECK(fcntl(fd,F_GETFD)==FD_CLOEXEC);
        int flags=fcntl(fd,F_GETFL); CHECK(flags>=0);
        CHECK(!fcntl(fd,F_SETFL,flags|O_NONBLOCK));
        ssize_t size=read(fd,buffer,sizeof(buffer));
        CHECK(size==13 && !memcmp(buffer,"parallel-read",13));
        CHECK(!read(fd,buffer,sizeof(buffer)));
        CHECK(!close(fd));
        ++work->completed;
    }
    return NULL;
}
int test_parallel_read_guest(const char *base) {
    char path[PATH_MAX];
    CHECK(snprintf(path,sizeof(path),"%s/parallel-read-%ld",base,(long)getpid())<(int)sizeof(path));
    int fd=open(path,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600); CHECK(fd>=0);
    CHECK(write(fd,"parallel-read",13)==13 && !close(fd));
    pthread_t initialized;
    CHECK(!pthread_create(&initialized,NULL,thread_initialize,NULL));
    CHECK(!pthread_join(initialized,NULL));
    unsigned before=md_test_open_fds();
    enum { COUNT=32 };
    pthread_t threads[COUNT]; struct parallel_read work[COUNT];
    CHECK(!pthread_barrier_init(&start,NULL,COUNT));
    for (unsigned i=0;i<COUNT;++i) {
        work[i]=(struct parallel_read){.path=path};
        CHECK(!pthread_create(&threads[i],NULL,read_parallel,&work[i]));
    }
    unsigned completed=0;
    for (unsigned i=0;i<COUNT;++i) {
        CHECK(!pthread_join(threads[i],NULL));
        CHECK(work[i].completed==4000); completed+=work[i].completed;
    }
    CHECK(!pthread_barrier_destroy(&start)); descriptor_balance(before); CHECK(!unlink(path));
    printf("PASS parallel read: threads=%u completed=%u, nonblocking regular IO, exact bytes/EOF and no FD growth\n",COUNT,completed);
    return 0;
}
struct read_capture { int watch, stream, wd; };
static void *read_captured(void *context) {
    struct read_capture *work=context;
    union { struct inotify_event event; char bytes[256]; } buffer;
    int available=0;
    CHECK(!ioctl(work->watch,FIONREAD,&available) && available>0);
    struct iovec vector={buffer.bytes,sizeof(buffer.bytes)};
    CHECK(readv(work->watch,&vector,1)==available);
    CHECK(md_test_watch_named(buffer.bytes,available,work->wd,IN_CREATE,"event"));
    errno=0; CHECK(read(work->watch,buffer.bytes,sizeof(buffer.bytes))==-1 && errno==EAGAIN);
    CHECK(read(work->stream,buffer.bytes,1)==1 && buffer.bytes[0]=='a');
    vector=(struct iovec){buffer.bytes,2};
    CHECK(readv(work->stream,&vector,1)==2 && !memcmp(buffer.bytes,"bc",2));
    CHECK(!read(work->stream,buffer.bytes,sizeof(buffer.bytes)));
    CHECK(!close(work->stream));
    errno=0; CHECK(read(work->stream,buffer.bytes,sizeof(buffer.bytes))==-1 && errno==EBADF);
    return NULL;
}
static void read_capture_cycle(const char *base) {
    pthread_t thread;
    char path[PATH_MAX],event[PATH_MAX];
    CHECK(snprintf(path,sizeof(path),"%s/read-capture-%ld",base,(long)getpid())<(int)sizeof(path));
    CHECK(snprintf(event,sizeof(event),"%s/event",path)<(int)sizeof(event));
    CHECK(!mkdir(path,0700));
    int watch=inotify_init1(IN_CLOEXEC|IN_NONBLOCK); CHECK(watch>=0);
    int wd=inotify_add_watch(watch,path,IN_CREATE); CHECK(wd>0);
    int file=open(event,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600); CHECK(file>=0 && !close(file));
    int pair[2]; CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    /* Reusing a watch-selected slot must preserve native IO ownership. The
     * non-leader also reads a live watch, exercising both capture outcomes. */
    int stream=dup(watch); CHECK(stream>=0 && !close(stream));
    CHECK(dup3(pair[0],stream,O_CLOEXEC)==stream && !close(pair[0]));
    CHECK(write(pair[1],"abc",3)==3 && !close(pair[1]));
    struct read_capture work={watch,stream,wd};
    CHECK(!pthread_create(&thread,NULL,read_captured,&work));
    CHECK(!pthread_join(thread,NULL));
    CHECK(!close(watch) && !unlink(event) && !rmdir(path));
}
int test_read_capture_guest(const char *base) {
    /* Initialize Bionic threading and the optional table-owned export channel
     * before checking that repeated fallback IO does not grow the FD table. */
    read_capture_cycle(base);
    unsigned before=md_test_open_fds();
    for (unsigned i=0;i<8;++i) { read_capture_cycle(base); descriptor_balance(before); }
    puts("PASS read capture: non-leader watch, reused native stream, read/readv/ioctl, EOF and EBADF");
    return 0;
}
static void reap(pid_t pid,int killed) {
    int status; CHECK(waitpid(pid,&status,0)==pid);
    CHECK(killed ? WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL : WIFEXITED(status) && WEXITSTATUS(status)==0);
}
static void cleanup(void) {
    DIR *d=opendir(directory); CHECK(d);
    for (struct dirent *e;(e=md_test_directory_next(d));) {
        if (!strcmp(e->d_name,".") || !strcmp(e->d_name,"..")) continue;
        CHECK(!unlinkat(dirfd(d),e->d_name,0));
    }
    CHECK(!closedir(d));
}
int test_fd_result_guest(const char *base,int mode) {
    CHECK(!(mode&~3));
    /* Bionic can open its process-wide trace marker on the first pthread.
     * Initialize threading before measuring IO-owned descriptor lifetime. */
    pthread_t initialized;
    CHECK(!pthread_create(&initialized,NULL,thread_initialize,NULL));
    CHECK(!pthread_join(initialized,NULL));
    CHECK(snprintf(directory,sizeof(directory),"%s/result-custody-%ld",base,(long)getpid())<(int)sizeof(directory));
    CHECK(!mkdir(directory,0700));
    if (mode&1) CHECK(!prctl(PR_SET_DUMPABLE,0));
    if (mode&2) {
        struct sock_filter rule=BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
        struct sock_fprog filter={.len=1,.filter=&rule};
        CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        CHECK(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
    }
    cycle(0,0);
    unsigned before=md_test_open_fds();
    CHECK(!pthread_barrier_init(&start,NULL,4));
    pthread_t threads[4];
    for (uintptr_t i=0;i<4;++i) CHECK(!pthread_create(&threads[i],NULL,thread,(void *)i));
    for (unsigned i=0;i<4;++i) CHECK(!pthread_join(threads[i],NULL));
    CHECK(!pthread_barrier_destroy(&start));
    descriptor_balance(before);
    puts("PASS shared FD table: concurrent opens, CLOEXEC, duplicate OFD, unlink, exact errors"); fflush(stdout);
    for (unsigned round=0;round<32;++round) {
        int ready[2]; CHECK(!pipe2(ready,O_CLOEXEC));
        pid_t child=fork(); CHECK(child>=0);
        if (!child) {
            CHECK(!close(ready[0]));
            cycle(0,round);
            CHECK(write(ready[1],"x",1)==1 && !close(ready[1]));
            for (unsigned i=0;i<10000;++i) cycle(0,i);
            _exit(0);
        }
        CHECK(!close(ready[1]));
        /* EVENT_WAIT: child confirms its first completed open; the runner bounds
         * failure and reaps the whole tree. No scheduling delay is assumed. */
        char byte; CHECK(read(ready[0],&byte,1)==1 && !close(ready[0]));
        for (unsigned i=0;i<round%16;++i) sched_yield();
        CHECK(!kill(child,SIGKILL)); reap(child,1); cleanup();
    }
    descriptor_balance(before);
    CHECK(!rmdir(directory));
    puts("PASS cancellation stress: 32 killed children, no guest FD growth");
    return 0;
}
