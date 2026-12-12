#define _GNU_SOURCE
#include "fd_cleanup.h"
#include "directory_record.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>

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
            unsigned i=0;
            while (i<count && keep[i]!=(int)number) ++i;
            if (i==count) {
                long error=RAW1(close,number);
                if (error<0) { r=error; goto done; }
            }
        }
    }
done:
    released=RAW1(close,directory);
    return r<0 ? r : released;
}

long md_close_fds_except(unsigned first,const int *keep,unsigned count,enum md_fd_cleanup_start start) {
    if (start==MD_FD_CLEANUP_RANGES) {
        long r=close_ranges(first,keep,count);
        if (r!=-ENOSYS) return r;
    }
    long dir=RAW4(openat,AT_FDCWD,"/proc/self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if (dir<0) {
        if (start==MD_FD_CLEANUP_PROC && (dir==-EMFILE || dir==-ENFILE)) return close_ranges(first,keep,count);
        return dir;
    }
    return close_proc((int)dir,first,keep,count);
}
