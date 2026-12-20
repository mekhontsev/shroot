#define _GNU_SOURCE
#include "host_open.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

int md_host_fd_name(int fd,char *out,size_t size) {
    char link[64]; md_descriptor_path(link,0,(unsigned)fd);
    long n=RAW4(readlinkat,AT_FDCWD,link,out,size);
    if (n<0) return (int)n;
    if ((size_t)n>=size) return -ENAMETOOLONG;
    out[n]=0;
    return 0;
}

int md_host_anonymous_file(int fd,const struct stat *observed) {
    struct stat st;
    if (!observed) {
        if (RAW2(fstat,fd,&st)) return 0;
        observed=&st;
    }
    return S_ISREG(observed->st_mode) && !observed->st_nlink && RAW3(fcntl,fd,F_GET_SEALS,0)>=0;
}

long md_host_chmod_fd(int fd,unsigned mode) {
    if (fd==AT_FDCWD) return RAW3(fchmodat,fd,".",mode);
    struct stat st;
    long result=RAW2(fstat,fd,&st);
    if (result<0) return result;
    if (S_ISLNK(st.st_mode)) return -EOPNOTSUPP;
    char path[64]; md_descriptor_path(path,0,(unsigned)fd);
    return RAW3(fchmodat,AT_FDCWD,path,mode);
}

long md_host_rename(int source,const char *name,int target,const char *next,unsigned flags) {
    return RAW5(renameat2,source,name,target,next,flags);
}

long md_host_temporary(int base,const char *path,unsigned mode) {
    long fd=RAW4(openat,base,path,O_TMPFILE|O_RDWR|O_CLOEXEC,mode);
    if (fd!=-EOPNOTSUPP && fd!=-EINVAL && fd!=-EISDIR) return fd;
    long directory=RAW4(openat,base,path,O_PATH|O_DIRECTORY|O_CLOEXEC,0);
    if (directory<0) return directory;
    enum { PREFIX=sizeof(".shroot-tmp-")-1 };
    char name[PREFIX+32+1]=".shroot-tmp-";
    for (;;) {
        unsigned char random[16];
        size_t used=0;
        while (used<sizeof(random)) {
            long n=RAW3(getrandom,random+used,sizeof(random)-used,0);
            if (n==-EINTR) continue;
            if (n<=0) { fd=n ? n : -EIO; goto done; }
            used+=(size_t)n;
        }
        for (unsigned i=0;i<sizeof(random);++i) {
            name[PREFIX+2*i]="0123456789abcdef"[random[i]>>4];
            name[PREFIX+1+2*i]="0123456789abcdef"[random[i]&15];
        }
        fd=RAW4(openat,directory,name,O_CREAT|O_EXCL|O_NOFOLLOW|O_RDWR|O_CLOEXEC,mode);
        if (fd==-EEXIST) continue;
        if (fd>=0) {
            long error=RAW3(unlinkat,directory,name,0);
            if (error) { RAW1(close,fd); fd=error; }
        }
        break;
    }
done:
    RAW1(close,directory);
    return fd;
}
