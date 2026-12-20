#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "launch_identity.h"
#include "host_policy.h"
#include "test_filter_count.h"
#include "test_prlimit_filter.h"

enum { NO_ADDFD=-1, NO_PRIVATE_CLONE=-2, NO_SERVICE_LIMIT=-3 };
static int execute(const char *supervisor, const char *bootstrap, int denied, int error) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        if (denied==NO_SERVICE_LIMIT) {
            struct rlimit limit;
            assert(!getrlimit(RLIMIT_NOFILE,&limit));
            if (limit.rlim_cur==limit.rlim_max) {
                --limit.rlim_cur;
                assert(!setrlimit(RLIMIT_NOFILE,&limit));
            }
            md_test_deny_limit_write(error);
        } else if (denied) {
            unsigned nr=denied==NO_ADDFD ? SYS_ioctl : denied==NO_PRIVATE_CLONE ? SYS_clone : (unsigned)denied;
            struct sock_filter rules[] = {
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 5),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECCOMP_IOCTL_NOTIF_ADDFD, 2, denied==NO_ADDFD ? 3 : 0),
                BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
                BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, denied==NO_PRIVATE_CLONE ? 1 : 0),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (unsigned)error),
                BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            };
            struct sock_fprog program = {sizeof(rules) / sizeof(*rules), rules};
            assert(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
            assert(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0);
        }
        if (bootstrap) execl(supervisor, supervisor, "--diagnostics", "--deadline-seconds", "10", bootstrap, "--probe", NULL);
        else execlp("sh", "sh", "-c", "echo 'independent shell works'", NULL);
        /* 126 is an expected admission failure, never an exec failure here. */
        perror(bootstrap ? supervisor : "sh");
        _exit(127);
    }
    int status;
    /* EVENT_WAIT: bounded externally by the fixture timeout; failure never becomes readiness. */
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    /* As a subreaper we would own any unreaped bootstrap, even a zombie. */
    assert(waitpid(-1,NULL,__WALL|WNOHANG)==-1 && errno==ECHILD);
    return WEXITSTATUS(status);
}

static int filter_status(const char *path, const char *expected) {
    char line[256], name[32]={0};
    int mode=-1, count=FILTER_COUNT_UNAVAILABLE;
    FILE *f=fopen(path,"r"); assert(f);
    while (fgets(line,sizeof(line),f)) {
        (void)sscanf(line,"Name: %31s",name);
        (void)sscanf(line,"Seccomp: %d",&mode);
        if (!strncmp(line,"Seccomp_filters:",16)) {
            assert(sscanf(line,"Seccomp_filters: %d",&count)==1 && count>=0);
            break;
        }
    }
    assert(!ferror(f) && !fclose(f));
    assert(mode>=0);
    if (expected) {
        if (strcmp(name,expected))
            fprintf(stderr,"filter observer: %s is %s, expected %s\n",path,name,expected);
        assert(!strcmp(name,expected) && mode==SECCOMP_MODE_FILTER && count!=0);
    }
    return count;
}

static int observe_filters(char **command) {
    int counted=filter_status("/proc/self/status",NULL)!=FILTER_COUNT_UNAVAILABLE;
    if (!counted)
        fprintf(stderr,"UNAVAILABLE host Seccomp_filters; checking Seccomp mode on every observation\n");
    int pair[2], enabled=1;
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
    assert(!setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(pair[0]);
        assert(dup2(pair[1],STDIN_FILENO)==STDIN_FILENO);
        close(pair[1]);
        execvp(command[0],command);
        _exit(126);
    }
    close(pair[1]);
    for (;;) {
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))]; } control;
        char comm[16]={0};
        struct iovec io={comm,sizeof(comm)};
        struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
        ssize_t n=recvmsg(pair[0],&msg,0);
        if (n<0 && errno==EINTR) continue;
        if (!n) break;
        assert(n==sizeof(comm) && !comm[15] && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)));
        struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
        assert(c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_CREDENTIALS && c->cmsg_len==CMSG_LEN(sizeof(struct ucred)));
        struct ucred cred; memcpy(&cred,CMSG_DATA(c),sizeof(cred));
        char path[64];
        snprintf(path,sizeof(path),"/proc/%d/status",cred.pid);
        int count=filter_status(path,comm);
        assert((count!=FILTER_COUNT_UNAVAILABLE)==counted);
        assert(send(pair[0],&count,sizeof(count),MSG_NOSIGNAL)==sizeof(count));
    }
    close(pair[0]);
    int status;
    assert(waitpid(child,&status,0)==child);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128+WTERMSIG(status);
}

int main(int argc, char **argv) {
    if (argc>=3 && !strcmp(argv[1],"--observe-filters")) return observe_filters(argv+2);
    assert(argc == 3 && md_launch_identity(getuid(), geteuid(), getgid(), getegid()));
    assert(!prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0));
    /* Each control supplies its own denial, independent of workload ceilings. */
    assert(!unsetenv("SHROOT_TEST_KERNEL_PROFILE") && !unsetenv("SHROOT_TEST_CAPTURE_FALLBACK"));
    /* The supervisor must release the child waiting for attach even when
     * service setup fails before the first task is registered. */
    assert(execute(argv[1],argv[2],NO_SERVICE_LIMIT,EACCES)==125);
    puts("PASS supervisor startup: rejected service limit and reaped bootstrap");
    const int missing[] = {SYS_pidfd_open, SYS_faccessat2, SYS_pidfd_getfd, SYS_seccomp,SYS_close_range,NO_ADDFD,NO_PRIVATE_CLONE};
    for (unsigned i = 0; i < sizeof(missing)/sizeof(*missing); ++i) {
        int optional=missing[i]==SYS_faccessat2 || missing[i]==SYS_pidfd_getfd
            || missing[i]==SYS_close_range || missing[i]==NO_ADDFD;
        int expected=optional ? 0 : 126;
        int result=execute(argv[1], argv[2], missing[i], ENOSYS);
        if (result!=expected) fprintf(stderr,"Capability denial nr=%d returned %d, expected %d\n",missing[i],result,expected);
        assert(result==expected);
        assert(execute(NULL, NULL, missing[i], ENOSYS) == 0);
    }
    if (!md_app_uid_active) assert(execute(argv[1],argv[2],SYS_faccessat2,EACCES)==126);
    /* Bootstrap HUP and SIGCHLD are independent events: closing the listener
     * must leave a valid wait set while child exit is still in flight. */
    for (unsigned i=0;i<32;i++)
        assert(execute(argv[1],argv[2],SYS_close_range,EACCES)==126);
    const int publication_errors[]={EINVAL,ENOTTY,EACCES,EPERM};
    for (unsigned i=0;i<sizeof(publication_errors)/sizeof(*publication_errors);++i) {
        int error=publication_errors[i];
        assert(execute(argv[1],argv[2],NO_ADDFD,error)==(error==EINVAL || error==ENOTTY ? 0 : 126));
        assert(execute(NULL,NULL,NO_ADDFD,publication_errors[i])==0);
    }
    assert(execute(argv[1], argv[2], SYS_ptrace, ENOSYS) == 125);
    assert(execute(NULL, NULL, SYS_ptrace, ENOSYS) == 0);
    assert(execute(argv[1], argv[2], 0, 0) == 0);
    if (md_app_uid_active) {
        /* Native faccessat is also used by Android's shell, unlike the
         * optional faccessat2 entry. Its absence must reject guest admission. */
        assert(execute(argv[1],argv[2],SYS_faccessat,ENOSYS)==126);
    }
    puts("PASS capability isolation: optional fallbacks, denied guest operations and independent shell");
    return 0;
}
