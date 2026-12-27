#define _GNU_SOURCE
#include <arpa/inet.h>
#include <asm/hwcap.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define RUNTIME(name) "/runtime/libshroot_guest_" name ".so"

static void mount_store_disk(unsigned modules) {
    for (unsigned i=0;i<modules;++i) {
        char path[64]; snprintf(path,sizeof(path),"/modules/%u.ko",i);
        int fd=open(path,O_RDONLY|O_CLOEXEC); assert(fd>=0);
        if (syscall(SYS_finit_module,fd,"",0) && errno!=EEXIST) { perror(path); exit(2); }
        close(fd);
    }
    if (mount("/dev/vda","/tmp","ext4",MS_NODEV|MS_NOSUID,NULL)) { perror("mount store disk"); exit(2); }
    assert(!chmod("/tmp",01777));
}
static void enable_ipv6_peer(unsigned index) {
    /* No other node shares lo. Make the ULA usable immediately, without
     * racing duplicate-address detection at fixture startup. */
    struct {
        struct nlmsghdr header;
        struct ifaddrmsg address;
        struct rtattr attribute;
        struct in6_addr ip;
    } request={
        .header={.nlmsg_len=sizeof(request),.nlmsg_type=RTM_NEWADDR,
            .nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL,.nlmsg_seq=1},
        .address={.ifa_family=AF_INET6,.ifa_prefixlen=64,.ifa_flags=IFA_F_NODAD,.ifa_index=index},
        .attribute={.rta_len=RTA_LENGTH(sizeof(request.ip)),.rta_type=IFA_ADDRESS}
    };
    assert(inet_pton(AF_INET6,"fd42::2",&request.ip)==1);
    int route=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    assert(route>=0);
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    assert(sendto(route,&request,sizeof(request),0,(void *)&kernel,sizeof(kernel))==(ssize_t)sizeof(request));
    struct { struct nlmsghdr header; struct nlmsgerr ack; } reply;
    /* EVENT_WAIT: kernel address acknowledgement; the VM watchdog bounds startup. */
    assert(recv(route,&reply,sizeof(reply),0)==(ssize_t)sizeof(reply));
    assert(reply.header.nlmsg_type==NLMSG_ERROR && reply.header.nlmsg_seq==request.header.nlmsg_seq && !reply.ack.error);
    close(route);

    struct sockaddr_in6 peer={.sin6_family=AF_INET6,.sin6_addr=request.ip};
    int fd=socket(AF_INET6,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && !bind(fd,(void *)&peer,sizeof(peer)));
    close(fd);
}
static void enable_loopback(int local_peer) {
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    if (fd<0 && errno==EAFNOSUPPORT && !local_peer) return;
    assert(fd>=0);
    struct ifreq link={.ifr_name="lo"};
    assert(!ioctl(fd,SIOCGIFFLAGS,&link));
    link.ifr_flags|=IFF_UP;
    assert(!ioctl(fd,SIOCSIFFLAGS,&link));
    if (local_peer) {
        /* A connected TEST-NET route lets native peers select a local source
           without adding a NIC or an uplink to the isolated VM. */
        struct ifreq alias={.ifr_name="lo:peer"};
        struct sockaddr_in address={.sin_family=AF_INET};
        assert(inet_pton(AF_INET,"192.0.2.2",&address.sin_addr)==1);
        memcpy(&alias.ifr_addr,&address,sizeof(address));
        assert(!ioctl(fd,SIOCSIFADDR,&alias));
        address.sin_addr.s_addr=htonl(0xffffff00u);
        memcpy(&alias.ifr_netmask,&address,sizeof(address));
        assert(!ioctl(fd,SIOCSIFNETMASK,&alias));
        assert(!ioctl(fd,SIOCGIFINDEX,&link));
        enable_ipv6_peer(link.ifr_ifindex);
    }
    close(fd);
}
static void report_store_xattr(void) {
    char name[]="/tmp/store-xattr-XXXXXX";
    int fd=mkstemp(name); assert(fd>=0);
    assert(!unlink(name));
    int error=fsetxattr(fd,"user.probe","1",1,0) ? errno : 0;
    printf("VM store uid=%u user-xattr-errno=%d\n",(unsigned)getuid(),error);
    close(fd);
}
static void report_store_space(const char *phase) {
    struct statvfs space;
    if (!statvfs("/tmp",&space))
        printf("VM store %s available: %llu KiB, %llu inodes\n",phase,
                (unsigned long long)space.f_bavail*space.f_frsize/1024,
                (unsigned long long)space.f_favail);
}
static void prepare(char *const argv[]) {
    pid_t importer=fork(); assert(importer>=0);
    if (!importer) {
        execv(argv[0],argv);
        perror(argv[0]); _exit(90);
    }
    int status=-1; pid_t reaped;
    /* EVENT_WAIT: complete import before launch; the VM watchdog bounds both. */
    do { reaped=waitpid(importer,&status,0); } while (reaped<0 && errno==EINTR);
    if (reaped!=importer || !WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr,"VM preparation failed: %s %s (wait %d, status %d)\n",argv[0],argv[1],(int)reaped,status);
        _exit(91);
    }
}
static void import_store(const char *store) {
    /* Keep the fixture's directory search permissions across guest UID changes. */
    prepare((char *[]){RUNTIME("service"),"--import","/work",(char *)store,"--preserve-ownership",NULL});
}
static void run_argv(void) {
    FILE *f=fopen("/runtime.argv","rb"); assert(f);
    char **args=NULL;
    size_t count=0;
    for (;;) {
        char *word=NULL; size_t capacity=0;
        ssize_t size=getdelim(&word,&capacity,0,f);
        if (size<0) { free(word); break; }
        assert(size && !word[size-1]);
        args=realloc(args,(count+2)*sizeof(*args)); assert(args);
        args[count++]=word;
    }
    assert(feof(f) && !ferror(f) && !fclose(f) && count);
    args[count]=NULL;
    execv(args[0],args);
}

static void report_threads(int proc,pid_t pid) {
    char path[48];
    snprintf(path,sizeof(path),"%d/task",pid);
    int fd=openat(proc,path,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    if (fd<0) return;
    DIR *tasks=fdopendir(fd);
    if (!tasks) { close(fd); return; }
    struct dirent *entry;
    while ((entry=readdir(tasks))) {
        pid_t tid=atoi(entry->d_name);
        if (!tid) continue;
        fprintf(stderr,"VM stall pid=%d tid=%d",pid,tid);
        const char *fields[]={"comm","wchan","syscall"};
        for (unsigned i=0;i<sizeof(fields)/sizeof(*fields);++i) {
            snprintf(path,sizeof(path),"%d/%s",tid,fields[i]);
            int file=openat(fd,path,O_RDONLY|O_CLOEXEC);
            if (file<0) continue;
            char value[256];
            ssize_t size=read(file,value,sizeof(value)-1);
            close(file);
            if (size<=0) continue;
            value[size]=0;
            value[strcspn(value,"\n")]=0;
            fprintf(stderr," %s=%s",fields[i],value);
        }
        fputc('\n',stderr);
    }
    closedir(tasks);
}

/* This init has exactly one userspace workload. Its descendants can create
 * sessions and even nested runtimes. Sample their clocks outside all of them;
 * neither console silence nor unrelated kernel work indicates progress. */
struct activity { unsigned long long pids, cpu_ns; };
static struct activity sample_activity(int diagnose) {
    struct activity a={0};
    DIR *proc=opendir("/proc"); assert(proc);
    for (;;) {
        errno=0;
        struct dirent *entry=readdir(proc);
        if (!entry) { assert(!errno); break; }
        pid_t pid=atoi(entry->d_name);
        if (pid<=1) continue;
        /* A workload launched by init can still have pgrp 0. Kernel
         * threads, unlike userspace tasks, have no executable. */
        char path[32], first;
        snprintf(path,sizeof(path),"%d/exe",pid);
        if (readlinkat(dirfd(proc),path,&first,1)<0) {
            assert(errno==ENOENT || errno==ESRCH);
            continue;
        }
        if (diagnose) report_threads(dirfd(proc),pid);
        clockid_t clock;
        struct timespec cpu;
        int error=clock_getcpuclockid(pid,&clock);
        if (!error && clock_gettime(clock,&cpu)) error=errno;
        if (error) { assert(error==ESRCH || error==EINVAL); continue; }
        a.pids+=pid;
        a.cpu_ns+=cpu.tv_sec*1000000000ULL+cpu.tv_nsec;
    }
    closedir(proc);
    return a;
}
static int wait_until_exit_or_stall(pid_t child,long seconds) {
    struct pollfd p={.fd=(int)syscall(SYS_pidfd_open,child,0),.events=POLLIN};
    assert(p.fd>=0 && seconds>0);
    struct activity previous=sample_activity(0);
    for (;;) {
        /* EVENT_WAIT: child exit or a full interval to compare tree activity. */
        int r=ppoll(&p,1,&(struct timespec){.tv_sec=seconds},NULL);
        if (r<0 && errno==EINTR) continue;
        assert(r>=0);
        if (r) { close(p.fd); return 1; }
        struct activity now=sample_activity(0);
        if (now.pids==previous.pids && now.cpu_ns==previous.cpu_ns) {
            close(p.fd);
            fprintf(stderr,"VM fixture stalled: no process-tree activity for %ld s\n",seconds);
            sample_activity(1);
            return 0;
        }
        previous=now;
    }
}

/* Minimal init for the isolated QEMU test environment. */
int main(void) {
    if (getpid() != 1 || getuid() != 0) return 2;
    assert(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL));
    assert(!mkdir("/dev/pts",0755) || errno==EEXIST);
    assert(!mount("devpts","/dev/pts","devpts",MS_NOSUID|MS_NOEXEC,"mode=0600,ptmxmode=0666"));
    int console = open("/dev/console", O_RDWR); assert(console >= 0);
    for (int i = 0; i < 3; ++i) assert(dup2(console, i) == i);
    if (console > 2) close(console);
    setvbuf(stdout, NULL, _IONBF, 0);
    unsigned long hwcap=getauxval(AT_HWCAP);
    printf("VM host pageSize=%ld hwcap=%#lx atomics=%d\n",
        sysconf(_SC_PAGESIZE),hwcap,!!(hwcap&HWCAP_ATOMICS));
    assert(!mount("proc", "/proc", "proc", 0, NULL));
    assert(!mount("sysfs","/sys","sysfs",MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
    int fd = open("/proc/cmdline", O_RDONLY); assert(fd >= 0);
    char command[1024]; ssize_t n = read(fd, command, sizeof(command)-1); assert(n > 0);
    command[n] = 0; close(fd);
    assert(strstr(command, "shroot.kernel_fixture=1"));
    const char *epoch=strstr(command," shroot.epoch=");
    if (epoch) {
        char *end;
        time_t seconds=strtoll(epoch+sizeof(" shroot.epoch=")-1,&end,10);
        assert(seconds>0 && (!*end || *end==' ' || *end=='\n'));
        assert(!clock_settime(CLOCK_REALTIME,&(struct timespec){.tv_sec=seconds}));
    }
    enable_loopback(strstr(command," shroot.local_peer=1")!=NULL);
    const char *disk=strstr(command," shroot.store_disk=");
    if (disk) mount_store_disk((unsigned)strtoul(disk+sizeof(" shroot.store_disk=")-1,NULL,10));
    assert(!chown("/work", 1000, 1000));
    const char *idle=strstr(command," shroot.idle_timeout=");
    long interval=idle ? strtol(idle+sizeof(" shroot.idle_timeout=")-1,NULL,10) : 0;
    if (idle) {
        assert(interval>0);
        printf("VM process-tree watchdog: idle interval %ld s\n",interval);
    }
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        const char *nofile=strstr(command," shroot.nofile=");
        if (nofile) {
            char *end;
            unsigned long n=strtoul(nofile+sizeof(" shroot.nofile=")-1,&end,10);
            assert(n && (*end==' ' || *end=='\n' || !*end));
            if (setrlimit(RLIMIT_NOFILE,&(struct rlimit){n,n})) { perror("VM nofile"); _exit(92); }
            printf("VM fixture nofile=%lu\n",n);
        }
        assert(!setgroups(0, NULL)); assert(!setresgid(1000, 1000, 1000));
        assert(!setresuid(1000, 1000, 1000));
        if (strstr(command, "shroot.runtime_probe=1"))
            execl(RUNTIME("supervisor"),"supervisor","--diagnostics",RUNTIME("bootstrap"),"--probe",NULL);
        else {
            if (strstr(command,"shroot.runtime_guest=store")) import_store("/tmp/store");
            if (strstr(command,"shroot.runtime_guest=rootfs")) {
                report_store_xattr();
                assert(!mkdir("/tmp/library",0700));
                prepare((char *[]){RUNTIME("image"),"rootfs","/rootfs.tar","/tmp/library/image",NULL});
                prepare((char *[]){RUNTIME("image"),"create","/tmp/library/image","/tmp/library/store",NULL});
            }
            if (strstr(command,"shroot.nested=1")) import_store("/tmp/outer");
            if (disk) report_store_space("before fixture");
            run_argv();
        }
        perror("fixture exec"); _exit(90);
    }
    int status = -1;
    /* EVENT_WAIT: exact contract child exit; host VM deadline bounds a hang. */
    pid_t result=-1;
    if (!idle || wait_until_exit_or_stall(child,interval))
        do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    int ok = result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (disk || !ok) report_store_space("after fixture");
    printf("%s kernel contract in VM status=%d\n", ok ? "PASS" : "FAIL", status);
    sync(); reboot(RB_POWER_OFF);
    return 1;
}
