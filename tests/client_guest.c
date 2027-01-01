#define _GNU_SOURCE
#include "test_directory_entries.h"
#include "test_fd_count.h"
#include "test_tmpfile.h"
#include <assert.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <linux/netlink.h>
#include <linux/capability.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linux ignores these arguments, but seccomp sees them. Only tag test calls;
 * the launcher's own credential and process queries must keep working. */
#define POLICY_UID_TAG 0x51a77001UL
static const int policy_ids[]={SYS_getuid,SYS_geteuid,SYS_getgid,SYS_getegid,SYS_getpid,SYS_gettid};

static int check_view(const char *path,int count) {
    int mode=prctl(PR_GET_SECCOMP,0,0,0,0), published=-1, filters=-1;
    FILE *status=fopen(path,"r");
    if (!status) { perror("policy status"); return 1; }
    char line[256];
    int private_fields=0;
    while (fgets(line,sizeof(line),status)) {
        if (!strncmp(line,"ShrootBackingFilters:",21) || !strncmp(line,"ShrootHostSeccomp:",18)) private_fields++;
        (void)sscanf(line,"Seccomp: %d",&published);
        (void)sscanf(line,"Seccomp_filters: %d",&filters);
    }
    int error=ferror(status);
    if (fclose(status) || error || private_fields || mode!=published || filters!=count
            || mode!=(count ? SECCOMP_MODE_FILTER : 0)) {
        fprintf(stderr,"policy view %s: prctl=%d status=%d filters=%d expected=%d\n",path,mode,published,filters,count);
        return 1;
    }
    return 0;
}
/* stdin is the intentionally inherited peer; neither supervisor-owned socket
 * may appear at any number, including a duplicate outside the original slots. */
static int owner_sockets_absent(char **cookies) {
    unsigned long long control=strtoull(cookies[0],NULL,10),
        first=strtoull(cookies[1],NULL,10), second=strtoull(cookies[2],NULL,10);
    DIR *dir=opendir("/proc/self/fd");
    if (!dir) return 0;
    int valid=1, seen=0;
    while (valid) {
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { valid=!errno; break; }
        if (entry->d_name[0]=='.') continue;
        int fd=md_test_fd_number(entry->d_name);
        if (fd<0) { valid=0; break; }
        unsigned long long cookie=0;
        socklen_t size=sizeof(cookie);
        if (getsockopt(fd,SOL_SOCKET,SO_COOKIE,&cookie,&size)) {
            valid=errno==ENOTSOCK;
            continue;
        }
        valid=size==sizeof(cookie) && cookie && cookie!=first && cookie!=second;
        if (fd==STDIN_FILENO && cookie==control) seen=1;
    }
    return !closedir(dir) && valid && seen;
}

static int hold_tree(char **cookies) {
    if (cookies && !owner_sockets_absent(cookies)) return 41;
    int started[2];
    if (pipe2(started,O_CLOEXEC)) return 10;
    pid_t child=fork();
    if (child<0) return 10;
    if (!child) {
        if (close(started[0])) return 11;
        if (cookies && !owner_sockets_absent(cookies)) return 41;
        if (write(started[1],"+",1)!=1 || close(started[1])) return 11;
    } else {
        if (close(started[1])) return 11;
        /* EVENT_WAIT: only announce a live tree once the child ran its checks.
         * Early child exit gives EOF; the harness bounds startup. */
        char mark;
        if (read(started[0],&mark,1)!=1 || mark!='+' || close(started[0])) return 11;
        if (write(STDOUT_FILENO,"ready\n",6)!=6) return 11;
    }
    for (;;) pause();
}

enum test_policy { PERMIT, DENY_PRIORITY, DENY_PRIORITY_AND_TAGGED_IDS };

static int check_policy(enum test_policy policy,int count) {
    int denied=policy!=PERMIT,deny_ids=policy==DENY_PRIORITY_AND_TAGGED_IDS;
    if (check_view("/proc/self/status",count) || check_view("/proc/thread-self/status",count)) return 1;
    errno=0;
    long priority=syscall(SYS_getpriority,PRIO_PROCESS,0);
    int priority_errno=priority==-1 ? errno : 0,tagged_uid_errno=-1;
    if (denied ? priority!=-1 || errno!=EACCES : priority<0) {
        fprintf(stderr,"getpriority: result=%ld errno=%d denied=%d\n",priority,errno,denied); return 1;
    }
    long uid=syscall(SYS_getuid,0L,0L,0L,0L,0L,0L);
    if (uid<0) { perror("getuid control"); return 1; }
    for (unsigned i=0;i<34;++i) {
        unsigned long tag=i==32 ? POLICY_UID_TAG : 0;
        errno=0;
        long result=syscall(SYS_getuid,tag,0L,0L,0L,0L,0L);
        if (tag) tagged_uid_errno=result==-1 ? errno : 0;
        int expect_denial=tag && deny_ids;
        if (expect_denial ? result!=-1 || errno!=EACCES : result!=uid) {
            fprintf(stderr,"getuid: iteration=%u result=%ld errno=%d denied=%d\n",
                    i,result,errno,expect_denial); return 1;
        }
    }
    for (size_t i=1;i<sizeof(policy_ids)/sizeof(*policy_ids);++i) {
        int nr=policy_ids[i];
        errno=0;
        long normal=syscall(nr,0L,0L,0L,0L,0L,0L);
        int normal_errno=normal==-1 ? errno : 0;
        errno=0;
        long tagged=syscall(nr,POLICY_UID_TAG,0L,0L,0L,0L,0L);
        if (normal<0 || (deny_ids ? tagged!=-1 || errno!=EACCES : tagged!=normal)) {
            fprintf(stderr,"identity %d: normal=%ld errno=%d tagged=%ld errno=%d denied=%d\n",
                nr,normal,normal_errno,tagged,tagged==-1 ? errno : 0,deny_ids);
            return 1;
        }
    }
    printf("SHROOT_TEST_POLICY {\"guestFilters\":%d,\"getpriorityErrno\":%d,\"taggedGetuidErrno\":%d}\n",
        count,priority_errno,tagged_uid_errno);
    fflush(stdout);
    return 0;
}

static void *replace_native(void *program) {
    execl("/no-such-shroot-test-program","missing",NULL);
    if (errno!=ENOENT) _exit(17);
    execl(program,"followed","native-policy",NULL);
    _exit(18);
}

static int install_test_policy(enum test_policy policy) {
    enum { count=sizeof(policy_ids)/sizeof(*policy_ids), tag=2+count+1, verdict=tag+2 };
    struct sock_filter code[verdict+2]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpriority,verdict-2,
            policy==DENY_PRIORITY_AND_TAGGED_IDS ? 0 : tag-3),
        [tag-1]=BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        [tag]=BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,POLICY_UID_TAG,0,1),
        BPF_STMT(BPF_RET|BPF_K,policy!=PERMIT ? (SECCOMP_RET_ERRNO|EACCES) : SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    for (unsigned i=0;i<count;++i)
        code[2+i]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,policy_ids[i],tag-(3+i),0);
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    if (prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)<0) { perror("install test policy"); return 1; }
    return 0;
}

static int open_descriptor_batch(int proc_files,int mixed) {
    int fds[256];
    for (unsigned i=0;i<sizeof(fds)/sizeof(*fds);++i) {
        fds[i]=mixed && i%8>=6 ? open("/bin/client-guest",O_RDONLY|O_CLOEXEC)
            : proc_files ? open("/proc/self/status",O_RDONLY|O_CLOEXEC)
            : socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
        if (fds[i]<0) {
            fprintf(stderr,"guest %s budget index=%u: %s\n",proc_files ? "proc" : "netlink",i,strerror(errno));
            return 22;
        }
    }
    for (unsigned i=0;i<sizeof(fds)/sizeof(*fds);++i) if (close(fds[i])) return 23;
    return 0;
}

static int exec_filter_pressure(char **command) {
    /* Reserve the same filter-path capacity for each launch. None of these
     * ancestors denies a syscall or modifies the limits of the guest. */
    struct sock_filter code[4096];
    if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) { perror("budget no_new_privs"); return 1; }
    for (unsigned left=16000;left;) {
        unsigned n=left<4096 ? left : 4096;
        for (unsigned i=0;i<n-1;++i) code[i]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_IMM,i);
        code[n-1]=(struct sock_filter)BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
        struct sock_fprog p={.len=(unsigned short)n,.filter=code};
        if (syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&p)) { perror("budget filter"); return 1; }
        left-=n;
    }
    execv(command[0],command); perror("budget exec"); return 1;
}

static int private_loopback(void) {
    /* A real managed endpoint must work after bootstrap, but none has no
     * uplink. UDP connect selects a route without sending a packet. */
    struct sockaddr_in peer={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t length=sizeof(peer);
    int receiver=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (receiver<0 || bind(receiver,(void *)&peer,sizeof(peer))
            || getsockname(receiver,(void *)&peer,&length)) { perror("private receiver"); return 1; }
    if (length!=sizeof(peer) || !peer.sin_port || peer.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)) return 1;
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0 || connect(fd,(void *)&peer,sizeof(peer))) { perror("private loopback"); return 1; }
    if (close(fd) || close(receiver)) return 1;
    fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0) { perror("off-link socket"); return 1; }
    peer.sin_addr.s_addr=htonl(0xc0000201); /* 192.0.2.1, TEST-NET-1 */
    int result=connect(fd,(void *)&peer,sizeof(peer)),error=errno;
    if (close(fd)) return 1;
    if (result!=-1 || error!=ENETUNREACH) {
        fprintf(stderr,"private off-link connect: result=%d errno=%d\n",result,error);
        return 1;
    }
    puts("PASS private loopback: no off-link route");
    return 0;
}

static const struct sockaddr_un bus={.sun_family=AF_UNIX,.sun_path="/tmp/private-network-bus"};
static const struct sockaddr_un local_bus={.sun_family=AF_UNIX,.sun_path="/tmp/private-network-local-bus"};
static int offline_exec(const char *program) {
    /* A system service inherits the filesystem, not the bus's netns. */
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK,0);
    assert(listener>=0 && !bind(listener,(const void *)&bus,sizeof(bus)) && !listen(listener,1));
    char number[32];
    snprintf(number,sizeof(number),"%d",listener);
    assert(!unshare(CLONE_NEWNET));
    execl(program,program,"offline-socket",number,(char *)NULL);
    perror("private exec"); return 1;
}
static int offline_socket(int listener) {
    const int types[]={SOCK_STREAM,SOCK_DGRAM,SOCK_SEQPACKET};
    for (unsigned i=0;i<sizeof(types)/sizeof(*types);i++) for (int p=0;p<=1;p++) {
        int fd=socket(AF_UNIX,types[i]|SOCK_NONBLOCK|SOCK_CLOEXEC,p ? PF_UNIX : 0);
        if (fd<0) { fprintf(stderr,"private AF_UNIX type=%d protocol=%d: %s\n",types[i],p,strerror(errno)); return 1; }
        /* Exec used a private receiver. A guest must get a fresh socket,
         * never that already bound or connected service descriptor. */
        assert(fcntl(fd,F_GETFD)==FD_CLOEXEC && (fcntl(fd,F_GETFL)&O_NONBLOCK));
        struct sockaddr_un name;
        socklen_t size=sizeof(name);
        assert(!getsockname(fd,(void *)&name,&size) && size==offsetof(struct sockaddr_un,sun_path));
        size=sizeof(name);
        assert(getpeername(fd,(void *)&name,&size)<0 && errno==ENOTCONN);
        assert(!close(fd));
    }
    assert(socket(AF_UNIX,SOCK_STREAM,42)<0 && errno==EPROTONOSUPPORT);
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0),enabled=1;
    assert(client>=0 && !setsockopt(client,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));
    assert(!connect(client,(const void *)&bus,sizeof(bus)));
    int peer=accept4(listener,NULL,NULL,SOCK_CLOEXEC);
    char byte;
    assert(peer>=0 && send(peer,"x",1,0)==1);
    int queued=-1;
    assert(!ioctl(client,FIONREAD,&queued) && queued==1);
    assert(recv(client,&byte,1,MSG_DONTWAIT)==1 && byte=='x');
    assert(!ioctl(client,FIONREAD,&queued) && !queued);
    assert(!close(peer) && !close(client) && !close(listener) && !unlink(bus.sun_path));
    int local=socket(AF_UNIX,SOCK_SEQPACKET,PF_UNIX);
    int next=socket(AF_UNIX,SOCK_SEQPACKET,0);
    assert(local>=0 && next>=0 && !bind(local,(const void *)&local_bus,sizeof(local_bus)) && !listen(local,1));
    assert(!connect(next,(const void *)&local_bus,sizeof(local_bus)));
    peer=accept4(local,NULL,NULL,SOCK_CLOEXEC);
    assert(peer>=0 && send(next,"y",1,0)==1 && recv(peer,&byte,1,0)==1 && byte=='y');
    assert(!close(peer) && !close(next) && !close(local) && !unlink(local_bus.sun_path));
    int receiver=socket(AF_UNIX,SOCK_DGRAM,0),sender=socket(AF_UNIX,SOCK_DGRAM,PF_UNIX);
    assert(receiver>=0 && sender>=0 && !bind(receiver,(const void *)&bus,sizeof(bus)));
    assert(sendto(sender,"z",1,0,(const void *)&bus,sizeof(bus))==1);
    struct iovec payload={&byte,1};
    struct msghdr message={.msg_iov=&payload,.msg_iovlen=1};
    assert(recvmsg(receiver,&message,MSG_DONTWAIT)==1 && byte=='z');
    assert(!close(receiver) && !close(sender) && !unlink(bus.sun_path));
    puts("PASS offline exec: fresh Unix sockets, local services and cross-namespace pathname IPC");
    return 0;
}
static int inherited_umask(const char *value) {
    char *end;
    unsigned long expected = strtoul(value, &end, 8);
    if (!*value || *end || expected > 0777) return 1;
    /* Check creation before the first guest umask() can hide a bad launch. */
    int fd = open("/tmp/mask-file", O_CREAT | O_EXCL | O_WRONLY, 0666);
    struct stat file, dir;
    if (fd < 0 || fstat(fd, &file) || close(fd) || mkdir("/tmp/mask-dir", 0777)
            || stat("/tmp/mask-dir", &dir) || unlink("/tmp/mask-file") || rmdir("/tmp/mask-dir")) {
        perror("guest umask fixture");
        return 1;
    }
    mode_t mask = umask(0022);
    if (mask != expected || (file.st_mode & 0777) != (0666 & ~expected)
            || (dir.st_mode & 0777) != (0777 & ~expected)) {
        fprintf(stderr, "expected umask %04lo, got %04o; file %04o, directory %04o\n",
                expected, mask, file.st_mode & 0777, dir.st_mode & 0777);
        return 1;
    }
    printf("PASS guest umask %04o: file %04o, directory %04o\n",
           mask, file.st_mode & 0777, dir.st_mode & 0777);
    return 0;
}

static int check_read_only_token(int directory) {
    int fd=openat(directory,"token",O_RDWR);
    if (fd<0 && errno==EROFS) return 0;
    if (fd<0) perror("read-only open");
    else {
        close(fd);
        fputs("read-only mount admitted a writer\n",stderr);
    }
    return 1;
}

/* Namespace support and access to nsfs differ between kernels. Compare to
 * a native sibling, including errors rather than assuming an accessible FD. */
int md_test_client_tree(int argc,char **argv);

int main(int argc, char **argv) {
    if (argc>=2 && !strcmp(argv[1],"--help")) {
        return argc==7 && !strcmp(argv[2],"--host=full") && !strcmp(argv[3],"--user")
            && !strcmp(argv[4],"--") && !*argv[5] && !strcmp(argv[6],"two words") ? 42 : 1;
    }
    if (argc>=2 && !strncmp(argv[1],"tree-",5)) return md_test_client_tree(argc,argv);
    if (argc==2 && !strcmp(argv[1],"native-follow")) {
        if (prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER || install_test_policy(DENY_PRIORITY)) return 15;
        for (int peer=0;peer<=1;++peer) {
            pid_t child=fork();
            if (child<0) return 16;
            if (!child) {
                if (!peer) replace_native(argv[0]);
                pthread_t worker;
                if (pthread_create(&worker,NULL,replace_native,argv[0])) _exit(22);
                /* EVENT_WAIT: successful nonleader exec replaces the entire group. */
                pthread_join(worker,NULL);
                _exit(23);
            }
            int status;
            if (waitpid(child,&status,0)!=child || !WIFEXITED(status)) return 19;
            if (WEXITSTATUS(status)!=42) return WEXITSTATUS(status);
        }
        return 42;
    }
    if (argc==2 && !strcmp(argv[1],"native-policy")) {
        if (strcmp(argv[0],"followed") || prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER) return 20;
        if (syscall(SYS_getpriority,PRIO_PROCESS,0)!=-1 || errno!=EACCES) return 21;
        return 42;
    }
    if (argc==2 && !strcmp(argv[1],"native-hold")) {
        if (write(STDOUT_FILENO,"+",1)!=1) return 14;
        /* EVENT_WAIT: the client cancels this program after seeing readiness. */
        for (;;) pause();
    }
    if (argc>=2 && !strcmp(argv[1],"native-check")) {
        if (argc!=6 || strcmp(argv[0],argv[2]) || strcmp(argv[3],"--help") ||
                *argv[4] || strcmp(argv[5],"spaces ' ; $(false)")) return 10;
        if (!getenv("NATIVE_CHECK") || strcmp(getenv("NATIVE_CHECK"),"host")) return 11;
        if (fcntl(123,F_GETFD)!=-1 || errno!=EBADF) return 12;
        if (fcntl(3,F_GETFD)!=-1 || errno!=EBADF) return 13;
        printf("%ld %ld\n",(long)getpid(),(long)getuid());
        return 42;
    }
    if (argc == 2 && !strncmp(argv[1], "umask=", 6)) return inherited_umask(argv[1] + 6);
    if (argc==2 && !strcmp(argv[1],"private-loopback")) return private_loopback();
    if (argc==2 && !strcmp(argv[1],"offline-exec")) return offline_exec(argv[0]);
    if (argc==3 && !strcmp(argv[1],"offline-socket")) return offline_socket(atoi(argv[2]));
    if (argc>=3 && !strcmp(argv[1],"exec-filter-pressure")) return exec_filter_pressure(argv+2);
    if (argc==2 && (!strcmp(argv[1],"descriptor-batches") || !strcmp(argv[1],"mixed-descriptors"))) {
        int mixed=!strcmp(argv[1],"mixed-descriptors");
        int rc=open_descriptor_batch(0,mixed);
        return rc ? rc : open_descriptor_batch(1,mixed);
    }
    if (argc==2 && (!strcmp(argv[1],"identity-warmup") || !strcmp(argv[1],"identity-reads"))) {
        unsigned reads=!strcmp(argv[1],"identity-reads") ? 1024 : 0;
        long uid=syscall(SYS_getuid);
        if (uid<0) return 1;
        for (unsigned i=0;i<32+reads;++i) if (syscall(SYS_getuid)!=uid) return 1;
        printf("SHROOT_TEST_READS {\"nr\":%d,\"count\":%u}\n",SYS_getuid,reads);
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"install-guest-policy")) {
        if (check_policy(PERMIT,0)) return 1;
        if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)<0) { perror("set no_new_privs"); return 1; }
        if (install_test_policy(DENY_PRIORITY_AND_TAGGED_IDS) || check_policy(DENY_PRIORITY_AND_TAGGED_IDS,1)) return 1;
        pid_t child=fork();
        if (!child) {
            if (!check_policy(DENY_PRIORITY_AND_TAGGED_IDS,1)) execl(argv[0],argv[0],"inherited-guest-policy",(char *)NULL);
            _exit(1);
        }
        int status;
        if (child<0 || waitpid(child,&status,0)!=child || status) return 1;
        if (install_test_policy(DENY_PRIORITY_AND_TAGGED_IDS) || check_policy(DENY_PRIORITY_AND_TAGGED_IDS,2)) return 1;
        puts(argv[1]); return 0;
    }
    if (argc==2 && !strcmp(argv[1],"inherited-guest-policy")) return check_policy(DENY_PRIORITY_AND_TAGGED_IDS,1);
    if (argc==2 && !strcmp(argv[1],"exec-request-lazy")) {
        if (setenv("SHROOT_MACHINE_ENTRY","1",1)<0) { perror("setenv"); return 1; }
        execl(argv[0],argv[0],"priority-baseline",(char *)NULL);
        perror("exec entry control"); return 1;
    }
    if (argc>=3 && (!strcmp(argv[1],"exec-nnp") || !strcmp(argv[1],"exec-deny-priority")
            || !strcmp(argv[1],"exec-allow-priority"))) {
        if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)<0) { perror("set no_new_privs"); return 1; }
        if (strcmp(argv[1],"exec-nnp") && install_test_policy(
                !strcmp(argv[1],"exec-deny-priority") ? DENY_PRIORITY : PERMIT)) return 1;
        execv(argv[2],argv+2); perror("exec policy test"); return 1;
    }
    if (argc==2 && (!strcmp(argv[1],"priority-baseline") || !strcmp(argv[1],"priority-allowed")
            || !strcmp(argv[1],"priority-denied"))) {
        if (strcmp(argv[1],"priority-baseline") && prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) {
            fputs("no_new_privs was not inherited\n",stderr); return 1;
        }
        enum test_policy policy=!strcmp(argv[1],"priority-denied") ? DENY_PRIORITY : PERMIT;
        if (check_policy(policy,0)) return 1;
        if (policy==DENY_PRIORITY) {
            struct sock_filter allow=BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
            struct sock_fprog suffix={1,&allow};
            if (prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&suffix)<0) { perror("extend test policy"); return 1; }
            if (check_policy(policy,1)) return 1;
            int fd=open(argv[0],O_RDONLY|O_CLOEXEC);
            char header[4];
            if (fd<0) { perror("open executable under stacked policy"); return 1; }
            if (read(fd,header,sizeof(header))!=sizeof(header) || memcmp(header,"\177ELF",4) || close(fd)) {
                fputs("no executable descriptor under stacked policy\n",stderr); return 1;
            }
            int ep=epoll_create1(EPOLL_CLOEXEC), ready=eventfd(1,EFD_CLOEXEC);
            struct epoll_event watch={.events=EPOLLIN,.data.u64=42}, event={0};
            if (ep<0 || ready<0 || epoll_ctl(ep,EPOLL_CTL_ADD,ready,&watch)<0
                    || epoll_pwait(ep,&event,1,0,NULL)!=1 || !(event.events&EPOLLIN)
                    || event.data.u64!=42 || close(ready) || close(ep)) {
                fputs("epoll readiness lost under stacked policy\n",stderr); return 1;
            }
        }
        puts(argv[1]); return 0;
    }
    if (argc==2 && !strcmp(argv[1],"external-folders")) {
        const char *rw="/mnt/android/Work",*ro="/mnt/android/Read only";
        int wd=open(rw,O_RDONLY|O_DIRECTORY);
        DIR *names=opendir(ro);
        if (wd<0 || !names) { perror("open mount roots"); return 1; }
        if (!md_test_directory_exact(names,(const char *[]){"token",NULL})) return 1;
        int rd=dirfd(names);
        int a=openat(wd,"token",O_RDWR),b=openat(rd,"token",O_RDONLY);
        char data[9];
        if (a<0 || b<0 || pwrite(a,"new-value",9,0)!=9
                || pread(a,data,9,0)!=9 || memcmp(data,"new-value",9)
                || pread(b,data,9,0)!=9 || memcmp(data,"read-only",9)) {
            fprintf(stderr,"unexpected external folder IO, errno=%d\n",errno); return 1;
        }
        if (check_read_only_token(rd)) return 1;
        if (!mount(NULL,ro,NULL,MS_REMOUNT|MS_BIND|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL) || errno!=EPERM) {
            perror("unlock read-only mount"); return 1;
        }
        if (check_read_only_token(rd)) return 1;
        if (close(a) || close(b) || closedir(names) || close(wd) || umount(ro)) { perror("unmount"); return 1; }
        if (!access("/mnt/android/Read only/token",F_OK) || errno!=ENOENT || access("/mnt/android/Work/token",F_OK)) return 1;
        puts("PASS external FUSE: independent mounts, data, locked ro and ordinary umount"); return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "reserve-large-range")) {
        size_t length = ((size_t)256 << 30) + sysconf(_SC_PAGESIZE);
        void *area = mmap(NULL, length, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (area == MAP_FAILED) {
            if (errno == ENOMEM) return 77;
            perror("reserve large address range");
            return 1;
        }
        return munmap(area, length) ? 1 : 0;
    }
    if (argc == 3 && !strcmp(argv[1], "fork-exec")) {
        pid_t child = fork();
        if (child < 0) return 12;
        if (!child) {
            char *next[] = {argv[0], argv[2], NULL};
            execv(next[0], next);
            _exit(13);
        }
        int status;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 14;
        return WEXITSTATUS(status);
    }
    if (argc==2 && !strcmp(argv[1],"-l")) {
        const char *home=getenv("HOME"), *shell=getenv("SHELL"), *user=getenv("USER"), *logname=getenv("LOGNAME");
        if (!home || strcmp(home,"/tmp") || !shell || strcmp(shell,"/bin/client-guest")
                || !user || strcmp(user,"override") || !logname || strcmp(logname,"alice")) return 70;
        char cwd[32];
        if (!getcwd(cwd,sizeof(cwd)) || strcmp(cwd,home) || getuid()!=1000) return 71;
        gid_t groups[2];
        int n=getgroups(2,groups);
        const char *selection=getenv("TEST_SELECTION");
        if (!selection) return 74;
        if (!strcmp(selection,"alice")) {
            if (getgid()!=100 || n!=2 || groups[0]!=200 || groups[1]!=210) return 72;
        } else if (strcmp(selection,"alice:17") || getgid()!=17 || n) return 73;
        puts("PASS login: account shell, home, explicit overrides and guest groups");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "large-env")) {
        const char *path = getenv("PATH");
        if (!path || strcmp(path, "/first:/bin")) return 1;
        unsigned count = 0;
        for (char **e = environ; *e; ++e) if (!strncmp(*e, "SHROOT_VAR_", 11)) ++count;
        if (count != 256) return 2;
        for (unsigned i = 0; i < count; ++i) {
            char key[24], value[16];
            snprintf(key, sizeof(key), "SHROOT_VAR_%u", i);
            snprintf(value, sizeof(value), "%u", i);
            const char *actual = getenv(key);
            if (!actual || strcmp(actual, i && i != count - 1 ? value : "last")) return 3;
        }
        puts("PASS guest: large environment, last override wins, prefixed PATH");
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "path")) {
        const char *path = getenv("PATH");
        return !path || strcmp(path, argv[2]) ? 40 : 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "resolver")) {
        FILE *file=fopen("/etc/resolv.conf","r");
        if (!file) { perror("guest resolver"); return 1; }
        char line[128];
        for (int i=2;i<argc;++i) {
            if (!fgets(line,sizeof(line),file) || strncmp(line,"nameserver ",11)
                    || strncmp(line+11,argv[i],strlen(argv[i])) || strcmp(line+11+strlen(argv[i]),"\n")) {
                fprintf(stderr,"unexpected nameserver at line %d\n",i-1);
                fclose(file); return 1;
            }
        }
        int extra=fgetc(file)!=EOF || ferror(file);
        return fclose(file) || extra;
    }
    if (argc == 3 && !strcmp(argv[1], "readonly-bind")) {
        char path[256], data[16] = {0};
        if (snprintf(path, sizeof(path), "%s/token", argv[2]) >= (int)sizeof(path)) return 30;
        int fd = open(path, O_RDONLY);
        if (fd < 0 || read(fd, data, sizeof(data)) != 9 || memcmp(data, "read-only", 9)) return 31;
        close(fd);
        fd = open(path, O_WRONLY);
        if (fd >= 0 || errno != EROFS) return 32;
        fd = open(argv[2], O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
        if (fd >= 0 || errno != EROFS) { perror("guest readonly tmpfile"); return 33; }
        puts("PASS guest: created readonly attachment, contents and write denial");
        return 0;
    }
    if ((argc == 3 || argc == 5) && !strcmp(argv[1], "native-tmpfile")) {
        mode_t mask = umask(0077);
        int errors[2] = {0};
        for (unsigned exclusive = 0; exclusive < 2; ++exclusive) {
            int fd = open(argv[2], O_TMPFILE | O_RDWR | O_CLOEXEC | (exclusive ? O_EXCL : 0), 0666);
            errors[exclusive] = fd < 0 ? errno : 0;
            if (argc == 5 && errors[exclusive] != atoi(argv[3 + exclusive])) {
                fprintf(stderr, "temporary file exclusive=%u expected errno=%s actual=%d\n",
                        exclusive, argv[3 + exclusive], errors[exclusive]);
                if (fd >= 0) close(fd);
                return 34;
            }
            /* Bind attachments retain their source filesystem capabilities.
             * Record unsupported O_TMPFILE, not unrelated IO/permission errors. */
            if (fd < 0 && md_test_tmpfile_unsupported(errors[exclusive])) continue;
            struct stat st;
            if (fd < 0 || fstat(fd, &st)) { perror("guest native tmpfile"); return 34; }
            if (!S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0600 || st.st_nlink
                    || fcntl(fd, F_GETFD) != FD_CLOEXEC) return 35;
            char value = 0;
            if (write(fd, "x", 1) != 1 || pread(fd, &value, 1, 0) != 1 || value != 'x'
                    || close(fd)) return 36;
        }
        umask(mask);
        printf("[%d,%d]\n", errors[0], errors[1]);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "publish-tmpfile")) {
        int dir=open(argv[2],O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        int fd=openat(dir,".",O_TMPFILE|O_RDWR|O_CLOEXEC,0600);
        struct stat before,after;
        if (fd<0 || fstat(fd,&before) || before.st_nlink || write(fd,"A",1)!=1) {
            perror("prepare tmpfile"); return 37;
        }
        pid_t child=fork();
        if (!child) {
            char proc[64];
            snprintf(proc,sizeof(proc),"/proc/self/fd/%d",fd);
            if (!linkat(AT_FDCWD,proc,AT_FDCWD,"/native-alias/escaped",AT_SYMLINK_FOLLOW)
                    || errno!=EXDEV) { perror("publish across attachments"); _exit(38); }
            if (!linkat(AT_FDCWD,proc,dir,"nofollow",0)) _exit(38);
            if (!linkat(AT_FDCWD,proc,dir,"token",AT_SYMLINK_FOLLOW) || errno!=EEXIST) {
                perror("publish to occupied name"); _exit(38);
            }
            if (linkat(AT_FDCWD,proc,dir,"published",AT_SYMLINK_FOLLOW)) {
                perror("publish tmpfile"); _exit(39);
            }
            _exit(0);
        }
        int status;
        if (child<0 || waitpid(child,&status,0)!=child || status) return 38;
        if (fstat(fd,&after) || after.st_nlink!=1 || write(fd,"B",1)!=1 ||
                fstatat(dir,"published",&after,AT_SYMLINK_NOFOLLOW) ||
                after.st_ino!=before.st_ino || after.st_dev!=before.st_dev) return 39;
        int exclusive=openat(dir,".",O_TMPFILE|O_EXCL|O_RDWR,0600);
        if (exclusive<0) return 39;
        char proc[64]; snprintf(proc,sizeof(proc),"/proc/self/fd/%d",exclusive);
        if (!linkat(AT_FDCWD,proc,dir,"exclusive",AT_SYMLINK_FOLLOW) || close(exclusive)) return 39;
        int direct=openat(dir,".",O_TMPFILE|O_RDWR,0600);
        struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3};
        struct __user_cap_data_struct caps[2];
        if (direct<0 || syscall(SYS_capget,&header,caps)) return 39;
        int rc=linkat(direct,"",dir,"direct",AT_EMPTY_PATH);
        if (caps[0].effective&(1U<<CAP_DAC_READ_SEARCH)) {
            if (rc || unlinkat(dir,"direct",0)) { perror("privileged empty-path link"); return 39; }
        } else if (!rc || errno!=ENOENT) { perror("unprivileged empty-path link"); return 39; }
        if (fstat(direct,&after) || after.st_nlink || close(direct)) return 39;
        return close(fd) || close(dir);
    }
    if (argc == 2 && !strcmp(argv[1], "limits")) {
        struct rlimit limit;
        if (getrlimit(RLIMIT_NOFILE, &limit) || limit.rlim_cur != 128 || limit.rlim_max != 4096) return 20;
        limit.rlim_cur = limit.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &limit)) return 21;
        int rc=open_descriptor_batch(0,0);
        if (rc) return rc;
        puts("PASS guest limits: inherited soft/hard, raised soft, independent service budget");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "hold")) return hold_tree(NULL);
    if (argc == 5 && !strcmp(argv[1], "hold-owner")) return hold_tree(argv+2);
    if (argc == 2 && !strcmp(argv[1], "exit42")) return 42;
    if (argc != 2 || strcmp(argv[1], "spaces ' ; $(false)")) return 1;
    const char *value = getenv("LIBSHROOT_TEST");
    if (!value || strcmp(value, "retained ' value")) return 2;
    struct stat a, b;
    if (stat("/payload", &a) || stat("/hardlink", &b) || a.st_ino != b.st_ino || a.st_nlink != 2) return 3;
    int fd = open("/link", O_RDONLY);
    char data[64] = {0};
    if (fd < 0 || read(fd, data, sizeof(data)-1) != 17 || strcmp(data, "libshroot payload")) return 4;
    close(fd);
    if (fcntl(123, F_GETFD) >= 0 || errno != EBADF) return 5;
    puts("PASS guest: arguments, environment, metadata and descriptor isolation");
    return 0;
}
