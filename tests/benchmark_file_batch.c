#define _GNU_SOURCE
#include "fs_operation.h"
#include "inode_internal.h"
#include "service_memory.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

/* Component workload, not guest interception: independent store per run,
 * ordinary root/user leaves, unchanged publication barriers and live IO. */
static unsigned long gets,syncs;
ssize_t __real_fgetxattr(int,const char *,void *,size_t);
ssize_t __wrap_fgetxattr(int fd,const char *name,void *value,size_t size) {
    ++gets; return __real_fgetxattr(fd,name,value,size);
}
ssize_t __real_getxattr(const char *,const char *,void *,size_t);
ssize_t __wrap_getxattr(const char *path,const char *name,void *value,size_t size) {
    ++gets; return __real_getxattr(path,name,value,size);
}
int __real_fsync(int);
int __wrap_fsync(int fd) { ++syncs; return __real_fsync(fd); }
static double now(clockid_t clock) {
    struct timespec time; assert(!clock_gettime(clock,&time));
    return time.tv_sec+time.tv_nsec/1e9;
}
/* ru_maxrss may include the launcher before exec. Sample this image only,
 * outside the timed interval. Leave unavailable fields unknown. */
struct memory { long current,peak; };
static struct memory memory_usage(void) {
    struct memory usage={-1,-1};
    FILE *status=fopen("/proc/self/status","r");
    if (status) {
        char line[256];
        while (fgets(line,sizeof(line),status)) {
            if (sscanf(line,"VmHWM: %ld",&usage.peak)==1) continue;
            if (sscanf(line,"VmRSS: %ld",&usage.current)==1) break;
        }
        fclose(status);
    }
    return usage;
}
struct frequency { int cpu; unsigned khz; };
static struct frequency frequency(void) {
    struct frequency sample={.cpu=sched_getcpu()};
    char path[128];
    snprintf(path,sizeof(path),"/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq",sample.cpu);
    FILE *file=fopen(path,"r");
    if (file) { if (fscanf(file,"%u",&sample.khz)!=1) sample.khz=0; fclose(file); }
    return sample;
}
int main(int argc,char **argv) {
    assert(argc==4 || argc==5);
    unsigned count=(unsigned)strtoul(argv[3],NULL,10);
    assert(count && count<=8192);
    int native=!strcmp(argv[2],"native");
    assert(native || !strcmp(argv[2],"root") || !strcmp(argv[2],"user"));
    if (!native) md_service_memory();
    int measured=argc==5 && !strcmp(argv[4],"--statistics");
    assert(argc==4 || measured);
    assert(!mkdir(argv[1],0700));
    int directory=open(argv[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
    struct md_inode_store *store=NULL;
    struct md_identity identity=md_identity_new(!strcmp(argv[2],"user") ? 1000 : 0,
        !strcmp(argv[2],"user") ? 1000 : 0);
    if (!native) {
        char path[4096]; assert(snprintf(path,sizeof(path),"%s/store",argv[1])<(int)sizeof(path));
        assert(!md_inode_store_open(path,1,&store));
        int root=md_inode_open(store,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(root>=0);
        assert(!md_inode_import_metadata(store,root,identity.uid.fs,identity.gid.fs,0700)); close(root);
        store->identity=&identity;
    }
    const char *dirs[]={"home","home/user","home/user/library","home/user/library/staging","home/user/library/installed"};
    for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);++i)
        assert(!(native ? mkdirat(directory,dirs[i],0700) : md_inode_mkdir(store,-1,dirs[i],0700)));
    enum { CREATE, OPEN_STAT, RENAME, UNLINK, MKDIR, TIMES, SYMLINK, CREATE_ZERO };
    const char *phases[]={"create","open-stat-close","rename","unlink","mkdir","dir-times","symlink","create-zero"};
    for (unsigned phase=0;phase<sizeof(phases)/sizeof(*phases);++phase) {
        struct md_inode_statistics statistics={0};
        if (store && measured) md_inode_measure(store,&statistics);
        gets=syncs=0;
        struct frequency first=frequency();
        struct rusage before,after;
        assert(!getrusage(RUSAGE_SELF,&before));
        double wall=now(CLOCK_MONOTONIC),cpu=now(CLOCK_PROCESS_CPUTIME_ID);
        for (unsigned i=0;i<count;++i) {
            char source[128],target[144];
            snprintf(source,sizeof(source),"home/user/library/staging/file-%u",i);
            snprintf(target,sizeof(target),"home/user/library/installed/file-%u",i);
            if (phase==CREATE || phase==OPEN_STAT || phase==CREATE_ZERO) {
                int flags=phase==OPEN_STAT ? O_RDONLY : O_CREAT|O_EXCL|O_RDWR;
                int mode=phase==CREATE_ZERO ? 0 : 0644;
                const char *path=phase==CREATE_ZERO ? target : source;
                int fd=native ? openat(directory,path,flags|O_CLOEXEC,mode)
                    : md_inode_open(store,-1,path,flags,mode);
                assert(fd>=0);
                if (phase!=OPEN_STAT) assert(write(fd,"data",4)==4);
                else {
                    char bytes[4]; struct stat st;
                    assert(!(native ? fstat(fd,&st) : md_inode_fstat(store,fd,&st)));
                    assert(st.st_size==4 && st.st_uid==(native ? getuid() : identity.uid.fs));
                    assert(read(fd,bytes,sizeof(bytes))==4 && !memcmp(bytes,"data",4));
                }
                assert(!close(fd));
            } else if (phase==RENAME) assert(!(native ? renameat(directory,source,directory,target)
                : md_inode_rename(store,-1,source,-1,target,0)));
            else if (phase==UNLINK) assert(!(native ? unlinkat(directory,target,0) : md_inode_unlink(store,-1,target,0)));
            else if (phase==MKDIR) assert(!(native ? mkdirat(directory,source,0755) : md_inode_mkdir(store,-1,source,0755)));
            else if (phase==TIMES) {
                const struct timespec times[]={{123,45},{456,78}};
                struct md_fs_request q={.operation=MD_FS_UTIMENS,.directory={-1,-1},.path={source},
                    .attributes={.seconds={123,456},.nanos={45,78}}};
                assert(!(native ? utimensat(directory,source,times,0) : md_inode_metadata(store,&q)));
            } else {
                assert(phase==SYMLINK);
                snprintf(target,sizeof(target),"%s/link",source);
                assert(!(native ? symlinkat("value",directory,target) : md_inode_symlink(store,"value",-1,target)));
            }
        }
        cpu=now(CLOCK_PROCESS_CPUTIME_ID)-cpu; wall=now(CLOCK_MONOTONIC)-wall;
        assert(!getrusage(RUSAGE_SELF,&after));
        struct frequency last=frequency();
        struct memory rss=memory_usage();
        printf("FILE_BATCH mode=%s phase=%s count=%u wall_ms=%.3f cpu_ms=%.3f xattr_calls=%lu fsync_calls=%lu prefix_hits=%llu sql_steps=%llu "
            "writes=%llu commits=%llu step_ms=%.3f commit_ms=%.3f checkpoint_ms=%.3f "
            "minflt=%ld majflt=%ld rss_kb=%ld peak_rss_kb=%ld cpu_start=%d khz_start=%u cpu_end=%d khz_end=%u\n",
            argv[2],phases[phase],count,wall*1000,cpu*1000,gets,syncs,
            (unsigned long long)statistics.path_prefix_hits,(unsigned long long)statistics.step.calls,
            (unsigned long long)statistics.write_admissions,(unsigned long long)statistics.commit.calls,
            statistics.step.nanoseconds/1e6,statistics.commit.nanoseconds/1e6,statistics.checkpoint.nanoseconds/1e6,
            after.ru_minflt-before.ru_minflt,after.ru_majflt-before.ru_majflt,rss.current,rss.peak,
            first.cpu,first.khz,last.cpu,last.khz);
        if (store) md_inode_measure(store,NULL);
    }
    if (store) { store->identity=NULL; md_inode_store_close(store); }
    md_identity_release(&identity); close(directory);
}
