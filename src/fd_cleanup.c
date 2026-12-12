#define _GNU_SOURCE
#include "fd_cleanup.h"
#include "directory_record.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <time.h>

static long close_ranges(unsigned first,const int *keep,unsigned count) {
    for (;;) {
        unsigned next=UINT_MAX;
        for (unsigned i=0;i<count;++i)
            if (keep[i]>=0 && (unsigned)keep[i]>=first && (unsigned)keep[i]<next) next=(unsigned)keep[i];
        if (next>first || next==UINT_MAX) {
            long r=RAW3(close_range,first,next==UINT_MAX ? next : next-1,0);
            if (r<0) return r;
        }
        if (next==UINT_MAX) return 0;
        first=next+1;
    }
}

static int retained(int fd,const int *keep,unsigned count) {
    for (unsigned i=0;i<count;++i) if (keep[i]==fd) return 1;
    return 0;
}

static long close_proc(int directory,unsigned first,const int *keep,unsigned count) {
    char bytes[4096];
    long r,released;
    for (;;) {
        r=RAW3(getdents64,directory,bytes,sizeof(bytes));
        if (r==-EINTR) continue;
        if (r<=0) break;
        for (long at=0;at<r;) {
            struct md_directory_entry entry;
            if (!md_directory_record_read(bytes+at,(size_t)(r-at),&entry)) { r=-EIO; goto done; }
            const char *name=bytes+at+offsetof(struct md_directory_entry,name);
            at+=entry.size;
            if (name[0]=='.' && (!name[1] || (name[1]=='.' && !name[2]))) continue;
            unsigned number=0;
            for (;*name;++name) {
                if (*name<'0' || *name>'9' || number>((unsigned)INT_MAX-(*name-'0'))/10) {
                    r=-EIO; goto done;
                }
                number=number*10+(*name-'0');
            }
            if (number<first || number==(unsigned)directory) continue;
            if (!retained((int)number,keep,count)) {
                long error=RAW1(close,number);
                if (error<0) { r=error; goto done; }
            }
        }
    }
done:
    released=RAW1(close,directory);
    return r<0 ? r : released;
}

static long table_bound(void) {
    unsigned long local[4096/sizeof(unsigned long)+1]={0};
    unsigned slots=MD_FD_BOUND_FIRST;
    for (;;) {
        size_t word=md_fd_bound_word(slots),bytes=(word+1)*sizeof(*local);
        unsigned long *set=local;
        if (bytes>sizeof(local)) {
            long memory=RAW6(mmap,0,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            if (memory<0) return memory;
            set=(unsigned long *)memory;
        }
        long result;
        do {
            struct timespec timeout={0};
            set[word]=MD_FD_BOUND_BIT;
            result=RAW6(pselect6,slots+1,0,0,set,&timeout,0);
        } while (result==-EINTR);
        unsigned long marker=set[word];
        if (set!=local) {
            long released=RAW2(munmap,set,bytes);
            if (!result && released<0) return released;
        }
        if (result) return result<0 ? result : -EIO;
        int bound=md_fd_bound_result(&slots,marker);
        if (bound) return bound;
    }
}

long md_close_fd_mask(unsigned first,unsigned long mask,enum md_fd_cleanup_step step) {
    if (step==MD_FD_MASK_BOUND) return table_bound();
    for (;mask;mask&=mask-1) {
        unsigned fd=first+(unsigned)__builtin_ctzl(mask);
        if (step==MD_FD_MASK_PROBE) {
            long flags=RAW2(fcntl,fd,F_GETFD);
            if (flags==-EBADF) continue;
            if (flags<0) return flags;
        }
        long error=RAW1(close,fd);
        if (error<0) return error;
    }
    return 0;
}

static long close_slots(unsigned first,const int *keep,unsigned count) {
    long bound=table_bound();
    if (bound<0) return bound;
    for (unsigned fd=first;fd<(unsigned)bound;++fd) {
        if (retained((int)fd,keep,count)) continue;
        long error=md_close_fd_mask(fd,1,MD_FD_MASK_PROBE);
        if (error<0) return error;
    }
    return 0;
}

long md_close_fds_except(unsigned first,const int *keep,unsigned count,enum md_fd_cleanup_start start) {
    if (start==MD_FD_CLEANUP_RANGES) {
        long r=close_ranges(first,keep,count);
        if (r!=-ENOSYS) return r;
    }
    long dir=RAW4(openat,AT_FDCWD,"/proc/thread-self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if (dir>=0) return close_proc((int)dir,first,keep,count);
    if (dir!=-EMFILE && dir!=-ENFILE) return dir;
    if (start==MD_FD_CLEANUP_PROC) {
        long r=close_ranges(first,keep,count);
        if (r!=-ENOSYS) return r;
    }
    return close_slots(first,keep,count);
}
