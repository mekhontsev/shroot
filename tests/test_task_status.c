#define _GNU_SOURCE
#include "task_status.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int source,interrupt_open,reads,status_error,stat_error,stat_opens;
static long fragment;
long __real_md_raw(long,long,long,long,long,long,long);
long __wrap_md_raw(long nr,long a,long b,long c,long d,long e,long f) {
    if (nr==SYS_openat) {
        assert(!strncmp((const char *)b,"/proc/42/",9));
        if (interrupt_open) { interrupt_open=0; return -EINTR; }
        if (!strcmp((const char *)b+9,"status") && status_error) return -status_error;
        if (!strcmp((const char *)b+9,"stat")) {
            ++stat_opens;
            if (stat_error) return -stat_error;
        }
        int fd=fcntl(source,F_DUPFD_CLOEXEC,3);
        assert(fd>=0);
        return fd;
    }
    if (nr==SYS_pread64) {
        ++reads;
        if (fragment && c>fragment) c=fragment;
    }
    return __real_md_raw(nr,a,b,c,d,e,f);
}
static void snapshot(const char *text) {
    assert(!ftruncate(source,0));
    assert(pwrite(source,text,strlen(text),0)==(ssize_t)strlen(text));
    reads=0;
}
int main(void) {
    source=memfd_create("task-status",MFD_CLOEXEC); assert(source>=0);
    snapshot("Name:\tPPid:\t9\nPPid:\t123\nFDSize:\t1073741824\n");
    interrupt_open=1;
    assert(md_task_fd_capacity(42)==1073741824);
    assert(reads==1 && md_task_parent(42)==123);
    assert(!md_task_fd_headroom(42,1073741824));
    assert(md_task_fd_headroom(42,1073741825));
    assert(!md_task_fd_headroom(42,64));
    snapshot("FDSize:\t2147483648\n");
    assert(md_task_fd_capacity(42)==-EIO);
    assert(!md_task_fd_headroom(42,RLIM_INFINITY));
    snapshot("FDSize:\t0\n");
    assert(!md_task_fd_headroom(42,64));
    snapshot("FDSize:\t123");
    assert(md_task_fd_capacity(42)==-EIO);
    char status[9300]="Groups:\t";
    for (unsigned i=8;i<9208;i+=2) { status[i]='1'; status[i+1]=' '; }
    strcpy(status+9208,"\nCoreDumping:\t1\nSigIgn:\t000000000000000a\nSigCgt:\t8000000000000020\n");
    snapshot(status);
    for (fragment=0;fragment<=31;fragment+=31) {
        uint64_t caught=0,ignored=0;
        assert(md_task_core_dumping(42)==1);
        assert(!md_task_signal_dispositions(42,&caught,&ignored));
        assert(caught==UINT64_C(0x8000000000000020) && ignored==10);
    }
    fragment=7;
    snapshot("SigCgt:\t1\nSigIgn:\twrong\n");
    uint64_t caught=5,ignored=6;
    assert(md_task_signal_dispositions(42,&caught,&ignored)==-EIO && caught==5 && ignored==6);
    const uint64_t low=UINT64_C(1)<<30,high=UINT64_C(1)<<63;
    snapshot("Name:\tState: S\nState:\tt (tracing stop)\nSigPnd:\t0\n");
    assert(!md_task_sleep_unless_pending(42,low));
    snapshot("State:\tRunning\n");
    assert(md_task_sleep_unless_pending(42,low)==-EIO);
    snapshot("State:\t\n");
    assert(md_task_sleep_unless_pending(42,low)==-EIO);
    snapshot("State:\tS (sleeping)\nSigPnd:\tbad-mask\n");
    assert(md_task_sleep_unless_pending(42,low)==-EIO);
    snapshot("State:\tS (sleeping)\nShdPnd:\t0\n");
    assert(md_task_sleep_unless_pending(42,high)==-ENOTSUP);
    snapshot("State:\tD (disk sleep)\nSigPnd:\t8000000040000000\n");
    assert(!md_task_sleep_unless_pending(42,low) && !md_task_sleep_unless_pending(42,high));
    assert(md_task_sleep_unless_pending(42,1)==1);
    snapshot("State:\tS (sleeping)\nSigPnd:\t0\nShdPnd:\t1\n");
    assert(md_task_sleep_unless_pending(42,1)==1 && !stat_opens);
    char stat[256]="42 (name) with\nparens) S";
    for (unsigned field=4;field<31;++field) strcat(stat," 0");
    strcat(stat," 1073741824 0\n");
    snapshot(stat);
    status_error=EACCES;
    assert(!md_task_fd_headroom(42,RLIM_INFINITY));
    assert(!md_task_sleep_unless_pending(42,low));
    assert(md_task_sleep_unless_pending(42,1)==1 && stat_opens==2);
    assert(md_task_sleep_unless_pending(42,high)==-EACCES && stat_opens==2);
    stat_error=EPERM;
    assert(md_task_sleep_unless_pending(42,low)==-EPERM);
    stat_error=0;
    snapshot("42 (name) S 0 0\n");
    assert(md_task_sleep_unless_pending(42,low)==-EIO);
    status_error=0;
    snapshot("Umask:\t0027\n");
    assert(md_task_umask_fd(source)==0027);
    snapshot("Max open files            512                  unlimited            files\n");
    struct rlimit limit;
    assert(!md_task_limit_fd(source,RLIMIT_NOFILE,&limit));
    assert(limit.rlim_cur==512 && limit.rlim_max==RLIM_INFINITY);
    snapshot("42 (name) with\nparens) S 1 32 0\n");
    int sig=4; pid_t group=3;
    assert(md_task_child_class(42,&group,&sig)==-EIO && group==3 && sig==4);
    assert(!lseek(source,0,SEEK_CUR));
    assert(!close(source));
    puts("PASS task snapshots: bounded records, short reads, interrupted opens and atomic results");
}
