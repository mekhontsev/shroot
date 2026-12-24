#define _GNU_SOURCE
#include "task_status.h"
#include "guest_identity.h"
#include "raw.h"
#include "path_number.h"
#include <errno.h>
#include <fcntl.h>

static long task_open(int tid,const char *suffix) {
    if (tid<=0) return -EINVAL;
    char path[64]="/proc/";
    md_decimal(path+sizeof("/proc/")-1,(unsigned)tid);
    if (md_append(path,sizeof(path),suffix)) return -ENAMETOOLONG;
    long fd;
    do { fd=RAW4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC,0); } while (fd==-EINTR);
    return fd;
}
long md_task_status_open(int tid) { return task_open(tid,"/status"); }
long md_task_maps_open(int tid) { return task_open(tid,"/maps"); }

static long read_at(int fd,char *out,size_t size,size_t offset) {
    long n;
    do { n=RAW4(pread64,fd,out,size,offset); } while (n==-EINTR);
    return n;
}

/* Only small scalar records are consumed. Skip long unrelated lines (notably
 * Groups) without limiting the snapshot or mistaking a suffix for a key. */
struct lines { size_t start,end,offset; char data[1024]; };
static int next_line(int fd,struct lines *lines,const char **out) {
    int skip=0;
    size_t at=lines->start;
    for (;;) {
        while (at<lines->end && lines->data[at]!='\n') ++at;
        if (at<lines->end) {
            *out=lines->data+lines->start;
            lines->data[at]=0;
            lines->start=++at;
            if (!skip) return 1;
            skip=0;
            continue;
        }
        size_t left=lines->end-lines->start;
        if (left==sizeof(lines->data)) skip=1;
        if (skip) left=0;
        if (left && lines->start) memmove(lines->data,lines->data+lines->start,left);
        long n=read_at(fd,lines->data+left,sizeof(lines->data)-left,lines->offset);
        if (n<0) return (int)n;
        if (!n) return left || skip ? -EIO : 0;
        lines->offset+=(size_t)n;
        at=left; lines->start=0; lines->end=left+(size_t)n;
    }
}
static const char *spaces(const char *p) {
    while (*p==' ' || *p=='\t') ++p;
    return p;
}
static long unsigned_field(const char **cursor,unsigned base) {
    const char *p=*cursor;
    unsigned value=0;
    for (;*p>='0' && *p<='9';++p) {
        unsigned digit=(unsigned)(*p-'0');
        if (digit>=base || value>(INT32_MAX-digit)/base) return -EIO;
        value=base*value+digit;
    }
    if (p==*cursor) return -EIO;
    *cursor=p;
    return (long)value;
}
static const char *const limits[]={
    [RLIMIT_CPU]="Max cpu time", [RLIMIT_FSIZE]="Max file size",
    [RLIMIT_DATA]="Max data size", [RLIMIT_STACK]="Max stack size",
    [RLIMIT_CORE]="Max core file size", [RLIMIT_RSS]="Max resident set",
    [RLIMIT_NPROC]="Max processes", [RLIMIT_NOFILE]="Max open files",
    [RLIMIT_MEMLOCK]="Max locked memory", [RLIMIT_AS]="Max address space",
    [RLIMIT_LOCKS]="Max file locks", [RLIMIT_SIGPENDING]="Max pending signals",
    [RLIMIT_MSGQUEUE]="Max msgqueue size", [RLIMIT_NICE]="Max nice priority",
    [RLIMIT_RTPRIO]="Max realtime priority", [RLIMIT_RTTIME]="Max realtime timeout"
};
static int limit_value(const char **cursor,rlim_t *out) {
    const char *p=spaces(*cursor);
    uint64_t value=0; unsigned digits=0;
    if (md_prefix(p,"unlimited")) { value=RLIM_INFINITY; p+=9; digits=1; }
    else while (*p>='0' && *p<='9') {
        unsigned digit=(unsigned)(*p++-'0');
        if (value>(UINT64_MAX-digit)/10) return -EIO;
        value=value*10+digit; ++digits;
    }
    if (!digits || (*p!=' ' && *p!='\t' && *p!='\n' && *p)) return -EIO;
    *out=value; *cursor=p; return 0;
}
long md_task_limit(int tid,unsigned resource,struct rlimit *value) {
    if (tid<=0 || !value || resource>=sizeof(limits)/sizeof(*limits) || !limits[resource]) return -EINVAL;
    long result=RAW4(prlimit64,tid,resource,0,value);
    if (result!=-EACCES && result!=-EPERM) return result;
    long fd=task_open(tid,"/limits");
    /* hidepid can conceal a live protected task. Keep the native permission
     * result; only prlimit's own ESRCH proves that its target is gone. */
    if (fd<0) return fd==-ENOENT ? result : fd;
    result=md_task_limit_fd((int)fd,resource,value);
    RAW1(close,fd);
    return result;
}
long md_task_limit_fd(int fd,unsigned resource,struct rlimit *value) {
    if (fd<0 || !value || resource>=sizeof(limits)/sizeof(*limits) || !limits[resource]) return -EINVAL;
    struct lines lines={0};
    const char *p;
    int r;
    while ((r=next_line(fd,&lines,&p))>0) {
        if (!md_prefix(p,limits[resource])) continue;
        p+=md_length(limits[resource]);
        if (*p!=' ' && *p!='\t') return -EIO;
        struct rlimit parsed;
        int error=limit_value(&p,&parsed.rlim_cur);
        if (!error) error=limit_value(&p,&parsed.rlim_max);
        if (!error) *value=parsed;
        return error;
    }
    return r<0 ? r : -ENOTSUP;
}
static long status_scalar(int fd,const char *field,unsigned base) {
    struct lines lines={0};
    const char *p;
    int r;
    while ((r=next_line(fd,&lines,&p))>0) {
        if (!md_prefix(p,field)) continue;
        const char *digits=spaces(p+md_length(field));
        p=digits;
        long value=unsigned_field(&p,base);
        return *p || (base==8 && p-digits>4) ? -EIO : value;
    }
    return r<0 ? r : -ENOTSUP;
}
long md_task_umask_fd(int fd) {
    long mask=status_scalar(fd,"Umask:",8);
    /* exit_fs() can remove Umask before the pinned task disappears. */
    if (mask==-ENOTSUP) return -ESRCH;
    return mask>0777 ? -EIO : mask;
}
long md_task_umask(int tid) {
    long fd=md_task_status_open(tid);
    if (fd<0) return fd;
    long result=md_task_umask_fd((int)fd);
    RAW1(close,fd);
    return result;
}
static long status_value(int tid,const char *field) {
    long fd=md_task_status_open(tid);
    if (fd<0) return fd;
    long result=status_scalar((int)fd,field,10);
    RAW1(close,fd);
    return result;
}
long md_task_parent(int tid) { return status_value(tid,"PPid:"); }
long md_task_fd_capacity(int tid) {
    long slots=status_value(tid,"FDSize:");
    return slots ? slots : -ESRCH;
}
long md_task_core_dumping(int tid) {
    long value=status_value(tid,"CoreDumping:");
    return value>1 ? -EIO : value;
}
enum { TASK_STAT_SIZE=2048 };
static int task_stat(pid_t tid,char text[TASK_STAT_SIZE],const char **fields) {
    long fd=task_open(tid,"/stat");
    if (fd<0) return (int)fd;
    /* comm can contain spaces, newlines and parentheses. The final ')' precedes
     * field 3; pgrp and exit_signal are stable proc-stat fields 5 and 38. */
    size_t size=0;
    long n=0;
    while (size<TASK_STAT_SIZE-1 && (n=read_at((int)fd,text+size,TASK_STAT_SIZE-1-size,size))>0)
        size+=(size_t)n;
    RAW1(close,fd);
    if (n<0) return (int)n;
    text[size]=0;
    while (size && text[size-1]!=')') --size;
    if (!size || text[size]!=' ') return -EIO;
    *fields=text+size+1;
    return 0;
}
static const char *next_field(const char *p) {
    while (*p && *p!=' ' && *p!='\n') ++p;
    return spaces(p);
}
int md_task_child_class(pid_t tid,pid_t *group,int *exit_signal) {
    char text[TASK_STAT_SIZE]; const char *p;
    int error=task_stat(tid,text,&p);
    if (error) return error;
    pid_t pgid=0;
    for (unsigned field=3;field<=38;++field) {
        while (*p==' ') ++p;
        if (!*p || *p=='\n') return -EIO;
        if (field==5 || field==38) {
            long value=unsigned_field(&p,10);
            if (value<0 || (*p!=' ' && *p!='\n' && *p)) return -EIO;
            if (field==5) pgid=(pid_t)value;
            else { *group=pgid; *exit_signal=(int)value; }
        } else p=next_field(p);
    }
    return 0;
}
static int hex_mask(const char *p,uint64_t *out) {
    uint64_t value=0; unsigned digits=0;
    for (p=spaces(p);*p;++p) {
        unsigned digit=*p>='0' && *p<='9' ? (unsigned)(*p-'0')
            : *p>='a' && *p<='f' ? (unsigned)(*p-'a'+10) : 16;
        if (digit>=16 || ++digits>16) return -EIO;
        value=(value<<4)|digit;
    }
    if (!digits) return -EIO;
    *out=value;
    return 0;
}
static int sleep_snapshot(int fd,uint64_t mask) {
    struct lines lines={0};
    const char *p;
    int r,sleeping=0;
    while ((r=next_line(fd,&lines,&p))>0) {
        if (md_prefix(p,"State:")) {
            p=spaces(p+6);
            if (!*p || (p[1] && p[1]!=' ' && p[1]!='\t')) return -EIO;
            if (*p!='S' && *p!='D') return 0;
            sleeping=1;
        } else if (sleeping && md_prefix(p,"SigPnd:")) {
            uint64_t pending;
            int error=hex_mask(p+7,&pending);
            return error ? error : !(pending&mask);
        }
    }
    return r<0 ? r : -ENOTSUP;
}
int md_task_sleep_unless_pending(int tid,uint64_t mask) {
    long fd=md_task_status_open(tid);
    int result=(int)fd;
    if (fd>=0) {
        result=sleep_snapshot((int)fd,mask);
        RAW1(close,fd);
    }
    /* stat field 31 reports only signals 1..31. Never use a truncated
     * observation to claim that a real-time signal is absent. */
    if (mask>INT32_MAX || (result!=-EPERM && result!=-EACCES && result!=-ENOENT && result!=-ENOTSUP))
        return result;
    char text[TASK_STAT_SIZE]; const char *p;
    int error=task_stat(tid,text,&p);
    if (error) return error;
    if (!*p || p[1]!=' ') return -EIO;
    if (*p!='S' && *p!='D') return 0;
    for (unsigned field=3;field<31;++field) p=next_field(p);
    long pending=unsigned_field(&p,10);
    if (pending<0 || *p!=' ') return -EIO;
    return !((uint64_t)pending&mask);
}
static int status_masks(int fd,const char *const names[],unsigned count,uint64_t *masks) {
    struct lines lines={0};
    unsigned found=0;
    const char *p;
    int r;
    while ((r=next_line(fd,&lines,&p))>0) {
        unsigned index=0;
        while (index<count && !md_prefix(p,names[index])) ++index;
        if (index==count) continue;
        int error=hex_mask(p+md_length(names[index]),&masks[index]);
        if (error) return error;
        found|=1U<<index;
        if (found==(1U<<count)-1) return 0;
    }
    return r<0 ? r : -ENOTSUP;
}
long md_task_signal_dispositions(int tid,uint64_t *caught,uint64_t *ignored) {
    long fd=md_task_status_open(tid);
    if (fd<0) return fd;
    static const char *const names[]={"SigCgt:","SigIgn:"};
    uint64_t masks[2];
    int result=status_masks((int)fd,names,2,masks);
    if (!result) { *caught=masks[0]; *ignored=masks[1]; }
    RAW1(close,fd);
    return result;
}
long md_task_capabilities(int tid,struct md_capabilities *out) {
    long fd=md_task_status_open(tid);
    if (fd<0) return fd;
    static const char *const names[]={"CapPrm:","CapEff:","CapInh:","CapBnd:","CapAmb:"};
    uint64_t masks[5];
    int result=status_masks((int)fd,names,5,masks);
    RAW1(close,fd);
    if (!result) *out=(struct md_capabilities){.permitted=masks[0],.effective=masks[1],
        .inheritable=masks[2],.bounding=masks[3],.ambient=masks[4]};
    return result;
}
