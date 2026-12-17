#define _GNU_SOURCE
#include "kernel_profile.h"
#include "linux_abi.h"
#include "notification_addfd.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/close_range.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

struct condition { unsigned argument; uint32_t mask, value; };
struct restriction {
    const char *name;
    unsigned number, error, count;
    struct condition conditions[2];
};
#define EQ(arg,value) {arg,UINT32_MAX,value}
#define BITS(arg,mask,value) {arg,mask,value}
/* Numeric UAPI values deliberately do not depend on the build host's headers.
 * ioctl matching uses type/number where the ABI's payload size may vary. */
static const struct restriction common[]={
    {"dupfd-query",SYS_fcntl,EINVAL,1,{EQ(1,1027)}},
    {"pidfd-thread",SYS_pidfd_open,EINVAL,1,{BITS(1,MD_PIDFD_THREAD,MD_PIDFD_THREAD)}},
    {"notification-sync-wake",SYS_ioctl,EINVAL,1,{EQ(1,_IOW('!',4,uint64_t))}},
    {"dmabuf-export-sync-file",SYS_ioctl,ENOTTY,1,{BITS(1,0xffff,('b'<<8)|2)}},
    {"dmabuf-import-sync-file",SYS_ioctl,ENOTTY,1,{BITS(1,0xffff,('b'<<8)|3)}},
    {"pidfd-ioctl",SYS_ioctl,ENOTTY,1,{BITS(1,0xff00,0xff00)}},
    {"procmap-query",SYS_ioctl,ENOTTY,1,{BITS(1,0xffff,('f'<<8)|17)}},
    {"memfd-exec",SYS_memfd_create,EINVAL,1,{BITS(1,0x10,0x10)}},
    {"memfd-noexec-seal",SYS_memfd_create,EINVAL,1,{BITS(1,0x08,0x08)}},
    {"execve-check",SYS_execveat,EINVAL,1,{BITS(4,0x10000,0x10000)}},
    {"peer-pidfd",SYS_getsockopt,ENOPROTOOPT,2,{EQ(1,SOL_SOCKET),EQ(2,77)}},
    {"pass-pidfd-get",SYS_getsockopt,ENOPROTOOPT,2,{EQ(1,SOL_SOCKET),EQ(2,76)}},
    {"pass-pidfd-set",SYS_setsockopt,ENOPROTOOPT,2,{EQ(1,SOL_SOCKET),EQ(2,76)}},
    {"notification-killable-wait",SYS_seccomp,EINVAL,2,
        {EQ(0,SECCOMP_SET_MODE_FILTER),BITS(1,0x20,0x20)}},
    {"notification-restart",SYS_seccomp,EINVAL,2,
        {EQ(0,SECCOMP_SET_MODE_FILTER),BITS(1,0x40,0x40)}},
};
static const struct restriction linux_5_10[]={
    {"close-range-cloexec",SYS_close_range,EINVAL,1,{BITS(2,CLOSE_RANGE_CLOEXEC,CLOSE_RANGE_CLOEXEC)}},
};
static const struct restriction linux_5_4[]={
    /* The original listener accepted ID_VALID only with the read direction.
     * Later stable releases also accept the corrected write direction. */
    {"notification-id-write",SYS_ioctl,EINVAL,1,{EQ(1,_IOW(SECCOMP_IOC_MAGIC,2,__u64))}},
    /* The listener rejects the entire command, not just ADDFD_FLAG_SEND.
     * NOTIF_SEND (including CONTINUE) is a different ioctl. */
    {"notification-addfd",SYS_ioctl,EINVAL,1,{EQ(1,SECCOMP_IOCTL_NOTIF_ADDFD)}},
};
#undef EQ
#undef BITS

#define COUNT(array) (sizeof(array)/sizeof(*(array)))
struct ceiling {
    int flag;
    const char *name;
    unsigned first_missing;
    const struct restriction *extra;
    size_t extra_count;
};
/* ARM64: process_mrelease (448), process_madvise (440) and clone3 (435). */
static const struct ceiling ceilings[]={
    {MD_TEST_PROFILE_5_15,"linux-5.15",449,NULL,0},
    {MD_TEST_PROFILE_5_10,"linux-5.10",441,linux_5_10,COUNT(linux_5_10)},
    {MD_TEST_PROFILE_5_4,"linux-5.4",436,linux_5_4,COUNT(linux_5_4)},
};
static const struct restriction *restriction(const struct ceiling *limit,unsigned i) {
    return i<COUNT(common) ? &common[i] : &limit->extra[i-COUNT(common)];
}

static unsigned result_errno(unsigned error,unsigned index,int probe) {
    /* Probe-only errno values cannot be mistaken for an already unsupported
     * host operation. The selector program itself is identical. */
    return probe ? 3000+index : error;
}
static int verify_selectors(const struct ceiling *limit) {
    for (unsigned i=0;i<COUNT(common)+limit->extra_count;++i) {
        const struct restriction *r=restriction(limit,i);
        unsigned long args[6]={0};
        for (unsigned j=0;j<r->count;++j) args[r->conditions[j].argument]=r->conditions[j].value;
        errno=0;
        long result=syscall(SYS_getppid,args[0],args[1],args[2],args[3],args[4],r->number);
        if (result!=-1 || errno!=(int)result_errno(r->error,i+1,1)) {
            fprintf(stderr,"kernel profile: %s returned %ld errno=%d\n",r->name,result,errno);
            return -EPROTO;
        }
    }
    /* Check both sides of each ceiling, including close_range, openat2,
     * pidfd_getfd and faccessat2, without invoking those syscalls. */
    for (unsigned nr=435;nr<=452;++nr) {
        long result=syscall(SYS_getppid,0,0,0,0,0,nr);
        if (nr<limit->first_missing) {
            if (result<0) return -EPROTO;
        } else if (result!=-1 || errno!=(int)result_errno(ENOSYS,0,1)) return -EPROTO;
    }
    const unsigned commands[]={SECCOMP_IOCTL_NOTIF_RECV,SECCOMP_IOCTL_NOTIF_SEND,_IOR(SECCOMP_IOC_MAGIC,2,__u64)};
    for (unsigned i=0;i<COUNT(commands);++i)
        if (syscall(SYS_getppid,0,commands[i],0,0,0,SYS_ioctl)<0) return -EPROTO;
    if (limit->flag!=MD_TEST_PROFILE_5_4
            && (syscall(SYS_getppid,0,SECCOMP_IOCTL_NOTIF_ADDFD,0,0,0,SYS_ioctl)<0
                || syscall(SYS_getppid,0,_IOW(SECCOMP_IOC_MAGIC,2,__u64),0,0,0,SYS_ioctl)<0)) return -EPROTO;
    if (limit->flag==MD_TEST_PROFILE_5_10) {
        if (syscall(SYS_getppid,0,0,CLOSE_RANGE_UNSHARE,0,0,SYS_close_range)<0) return -EPROTO;
        if (syscall(SYS_getppid,0,0,CLOSE_RANGE_UNSHARE|CLOSE_RANGE_CLOEXEC,0,0,SYS_close_range)!=-1
                || errno!=(int)result_errno(EINVAL,1+COUNT(common),1)) return -EPROTO;
    }
    return 0;
}

static int verify_baseline(void) {
    int fd=(int)syscall(SYS_pidfd_open,getpid(),0);
    if (fd<0) return -errno;
    close(fd);
    fd=memfd_create("kernel-profile",MFD_CLOEXEC);
    if (fd<0) return -errno;
    close(fd);
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair)) return -errno;
    int type=0, bytes=-1; socklen_t size=sizeof(type);
    int error=getsockopt(pair[0],SOL_SOCKET,SO_TYPE,&type,&size) || type!=SOCK_STREAM
        || ioctl(pair[0],FIONREAD,&bytes) || bytes ? -EPROTO : 0;
    close(pair[0]); close(pair[1]);
    return error;
}

static int install(const struct ceiling *limit,int probe) {
    struct sock_filter rules[256]; unsigned n=0;
    /* Exercise identical selectors through getppid's unused arguments. Native
     * probes of newer syscalls may be killed by inherited Android seccomp,
     * whose denial outranks this test profile's ERRNO. The sixth argument is
     * the probe syscall number; no restriction below uses that argument. */
    unsigned number_offset=probe ? offsetof(struct seccomp_data,args)+5*sizeof(uint64_t)
        : offsetof(struct seccomp_data,nr);
#define ADD(code) rules[n++]=(struct sock_filter)code
    ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)));
    ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_AARCH64,1,0));
    ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS));
    if (probe) {
        ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)));
        ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,1,0));
        ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW));
    }
    ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,number_offset));
    ADD(BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,limit->first_missing,0,1));
    ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|result_errno(ENOSYS,0,probe)));
    for (unsigned i=0;i<COUNT(common)+limit->extra_count;++i) {
        const struct restriction *r=restriction(limit,i);
        if (n+3+3*r->count>=sizeof(rules)/sizeof(*rules)) return -E2BIG;
        ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,number_offset));
        unsigned start=n;
        ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,r->number,0,0));
        unsigned jumps[2];
        for (unsigned j=0;j<r->count;++j) {
            const struct condition *c=&r->conditions[j];
            if (c->argument>=5) return -EINVAL;
            ADD(BPF_STMT(BPF_LD|BPF_W|BPF_ABS,
                offsetof(struct seccomp_data,args)+c->argument*sizeof(uint64_t)));
            ADD(BPF_STMT(BPF_ALU|BPF_AND|BPF_K,c->mask));
            jumps[j]=n;
            ADD(BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,c->value,0,0));
        }
        ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|result_errno(r->error,i+1,probe)));
        rules[start].jf=(unsigned char)(n-start-1);
        for (unsigned j=0;j<r->count;++j) rules[jumps[j]].jf=(unsigned char)(n-jumps[j]-1);
    }
    ADD(BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW));
#undef ADD
    struct sock_fprog program={.len=(unsigned short)n,.filter=rules};
    unsigned flags=probe && limit->flag!=MD_TEST_PROFILE_5_15 ? SECCOMP_FILTER_FLAG_NEW_LISTENER : 0;
    if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) return -errno;
    int result=(int)syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,flags,&program);
    if (result<0) return -errno;
#ifdef MD_KERNEL_TESTING
    if (!probe && limit->flag==MD_TEST_PROFILE_5_10) md_test_addfd_unsupported=SECCOMP_ADDFD_FLAG_SEND;
#endif
    return result;
}

unsigned md_test_addfd_unsupported;

/* The probe filter never queues notifications. A valid source and an absent
 * ID distinguish lookup from an unknown command/flag without installing an FD.
 * Check before masking too: a real policy denial must fail profile admission. */
static int verify_addfd(int listener,const struct ceiling *limit) {
    const unsigned flags[]={0,SECCOMP_ADDFD_FLAG_SEND};
    int expected[COUNT(flags)];
    for (unsigned i=0;i<COUNT(flags);++i) {
        struct seccomp_notif_addfd add={.srcfd=(unsigned)listener,.flags=flags[i]};
        int rc=md_notification_addfd(listener,&add);
        if (rc!=-EINVAL && rc!=-ENOENT) return rc<0 ? rc : -EPROTO;
        expected[i]=limit->flag==MD_TEST_PROFILE_5_4 ? -EINVAL : rc;
#ifdef MD_KERNEL_TESTING
        if (limit->flag==MD_TEST_PROFILE_5_10 && flags[i]) expected[i]=-EINVAL;
#endif
    }
    int error=install(limit,0);
    if (error) return error;
    for (unsigned i=0;i<COUNT(flags);++i) {
        struct seccomp_notif_addfd add={.srcfd=(unsigned)listener,.flags=flags[i]};
        if (md_notification_addfd(listener,&add)!=expected[i]) return -EPROTO;
    }
    return 0;
}

static int probe_ceiling(const struct ceiling *limit) {
    int listener=install(limit,1);
    if (listener<0) return listener;
    int error=verify_selectors(limit);
    if (limit->flag!=MD_TEST_PROFILE_5_15) {
        if (!error) error=verify_addfd(listener,limit);
        close(listener);
    }
    return error ? error : verify_baseline();
}

static int capture_restriction(void) {
    /* Preserve the unselected slot's actual result, including on kernels
     * without pidfd_getfd. A policy denial is not proof of absence. */
    if (syscall(SYS_pidfd_getfd,-1,1,0)!=-1) return -EPROTO;
    int unaffected=errno;
    if (unaffected!=EBADF && unaffected!=ENOSYS) return -unaffected;
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_pidfd_getfd,0,4),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,STDIN_FILENO,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MD_TEST_CAPTURE_FD,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)
            || syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program)) return -errno;
    if (syscall(SYS_pidfd_getfd,-1,0,0)!=-1 || errno!=EPERM
            || syscall(SYS_pidfd_getfd,-1,MD_TEST_CAPTURE_FD,0)!=-1 || errno!=EPERM
            || syscall(SYS_pidfd_getfd,-1,1,0)!=-1 || errno!=unaffected) return -EPROTO;
    fprintf(stderr,"SHROOT_CAPTURE_PROFILE host-only pidfd-getfd=denied descriptors=0,%d\n",MD_TEST_CAPTURE_FD);
    return 0;
}

static int install_ceiling(const struct ceiling *limit) {
    pid_t child=fork();
    if (!child) {
        int error=probe_ceiling(limit);
        _exit(error<=0 && error>=-255 ? -error : EPROTO);
    }
    if (child<0) return -errno;
    /* EVENT_WAIT: the selector probe must complete before profile admission;
     * the fixture's command deadline bounds a nonterminating child. */
    int status,waited;
    do { waited=waitpid(child,&status,0); } while (waited<0 && errno==EINTR);
    if (waited!=child || !WIFEXITED(status)) return -EPROTO;
    if (WEXITSTATUS(status)) return -WEXITSTATUS(status);
    int error=install(limit,0);
    return error ? error : verify_baseline();
}

int md_test_kernel_profile_install(int profile) {
    int flag=profile&~MD_TEST_PROFILE_CAPTURE;
    const struct ceiling *limit=NULL;
    for (unsigned i=0;i<COUNT(ceilings);++i)
        if (flag==ceilings[i].flag) limit=&ceilings[i];
    if (flag && !limit) return -EINVAL;
    if (limit) {
        int error=install_ceiling(limit);
        if (error) return error;
    }
    /* For equal-priority ERRNO filters the newest result wins. Keep the
     * explicit capture denial even when other pidfd_getfd calls get ENOSYS. */
    if (profile&MD_TEST_PROFILE_CAPTURE) {
        int error=capture_restriction();
        if (error) return error;
    }
    if (limit) {
        struct utsname host;
        if (uname(&host)) return -errno;
        fprintf(stderr,"SHROOT_KERNEL_PROFILE {\"profile\":\"%s\",\"scope\":\"host\","
            "\"verified\":true,\"rules\":%zu,\"addfdFlagMask\":%u,\"kernel\":\"%s\"}\n",
            limit->name,1+COUNT(common)+limit->extra_count,md_test_addfd_unsupported,host.release);
    }
    return 0;
}

int md_test_kernel_profile_prepare(int argc,char **argv,int default_profile) {
    const char *value=getenv("SHROOT_TEST_KERNEL_PROFILE");
    const char *capture=getenv("SHROOT_TEST_CAPTURE_FALLBACK");
    int profile=capture ? 0 : default_profile;
    if (value) {
        profile=!strcmp(value,"native") ? 0 : -EINVAL;
        for (unsigned i=0;i<COUNT(ceilings);++i)
            if (!strcmp(value,ceilings[i].name)) { profile=ceilings[i].flag; break; }
        if (profile<0) {
            fputs("Unknown test kernel profile\n",stderr); exit(125);
        }
    }
    if (capture && strcmp(capture,"1")) {
        fputs("Unknown test capture profile\n",stderr); exit(125);
    }
    if (capture) profile|=MD_TEST_PROFILE_CAPTURE;
    unsetenv("SHROOT_TEST_KERNEL_PROFILE");
    unsetenv("SHROOT_TEST_CAPTURE_FALLBACK");
    if (argc==2 && !strcmp(argv[1],"--test-kernel-profile")) {
        int error=profile ? md_test_kernel_profile_install(profile) : -EINVAL;
        if (error) fprintf(stderr,"kernel profile: %s\n",strerror(-error));
        exit(error ? 125 : 0);
    }
    return profile;
}
