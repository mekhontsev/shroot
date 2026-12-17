#define _GNU_SOURCE
#include "host_open.h"
#include "open_request.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <sys/stat.h>

static long directory_pin(int base,const char *name) {
    long fd=RAW4(openat,base,name,O_PATH|O_CLOEXEC|O_NOFOLLOW|O_DIRECTORY,0);
    if (fd==-ENOTDIR) {
        /* Only refine a failure. Never use a second name lookup to grant an open. */
        struct stat st;
        if (!RAW4(newfstatat,base,name,&st,AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode)) return -ELOOP;
    }
    return fd;
}
enum open_use { RETURN_FD, CHECK_ONLY };
static long no_link_leaf(int base,const char *name,int slash,const struct open_how *how,enum open_use use) {
    unsigned flags=how->flags;
    if ((name[0]=='.' && (!name[1] || (name[1]=='.' && !name[2])))
            || (!slash && ((flags&O_NOFOLLOW) || (flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL))))
        return RAW4(openat,base,name,flags,how->mode);
    if ((flags&O_CREAT) && slash) return -EISDIR;
    int directory=slash || (flags&O_DIRECTORY);
    /* Create at the original name atomically. For a transient data open,
     * NOFOLLOW is also enough: no status flags escape to the caller. */
    if ((flags&O_CREAT) || (use==CHECK_ONLY && !directory && !(flags&O_PATH)))
        return RAW4(openat,base,name,flags|O_NOFOLLOW,how->mode);
    /* A trailing slash requires a directory even for O_PATH|O_NOFOLLOW.
     * The walk's flags must not become status flags of the returned OFD. */
    long pin=directory ? directory_pin(base,name)
        : RAW4(openat,base,name,O_PATH|O_NOFOLLOW|O_CLOEXEC,0);
    if (pin<0) return pin;
    long result=0;
    if (!directory) {
        struct stat st;
        result=RAW2(fstat,pin,&st);
        if (!result && S_ISLNK(st.st_mode)) result=-ELOOP;
    }
    if (!result && use==CHECK_ONLY && (flags&O_PATH)) return pin;
    if (!result) {
        char path[64];
        unsigned end=md_descriptor_path(path,0,(unsigned)pin);
        if (slash) { path[end]='/'; path[end+1]=0; }
        result=RAW4(openat,AT_FDCWD,path,flags,how->mode);
    }
    RAW1(close,pin);
    return result;
}
static long no_symlinks(int base,const char *path,const struct open_how *how,enum open_use use) {
    int directory=-1;
    long result;
    if (*path=='/') {
        while (*path=='/') ++path;
        if (!*path) return RAW4(openat,AT_FDCWD,"/",how->flags,how->mode);
        result=RAW4(openat,AT_FDCWD,"/",O_PATH|O_DIRECTORY|O_CLOEXEC,0);
        if (result<0) return result;
        directory=(int)result; base=directory;
    }
    for (;;) {
        const char *end=path;
        while (*end && *end!='/') ++end;
        size_t length=(size_t)(end-path);
        if (length>NAME_MAX) { result=-ENAMETOOLONG; break; }
        char name[NAME_MAX+1]; memcpy(name,path,length); name[length]=0;
        int slash=*end=='/';
        while (*end=='/') ++end;
        if (!*end) {
            result=no_link_leaf(base,name,slash,how,use);
            break;
        }
        result=directory_pin(base,name);
        if (result<0) break;
        if (directory>=0) RAW1(close,directory);
        base=directory=(int)result; path=end;
    }
    if (directory>=0) RAW1(close,directory);
    return result;
}
static long resolved(int base,const char *path,const struct open_how *how,enum open_use use) {
    long result=RAW4(openat2,base,path,how,sizeof(*how));
    if (result!=-ENOSYS) return result;
    result=md_open_how_validate(how);
    if (result) return result;
    if (!*path) return -ENOENT;
    if (how->resolve&RESOLVE_CACHED) return -EAGAIN;
    if (!how->resolve) return RAW4(openat,base,path,how->flags,how->mode);
    /* A scoped lookup of the directory itself has no links, mount crossings
     * or rename race. Keep it atomic even when openat2 is denied by the host.
     * Nontrivial scoped walks still require native containment enforcement. */
    if (how->resolve&(RESOLVE_BENEATH|RESOLVE_IN_ROOT|RESOLVE_NO_XDEV)) {
        if (*path=='/' && (how->resolve&RESOLVE_BENEATH)) return -EXDEV;
        const char *p=path;
        if (*p!='/' || (how->resolve&RESOLVE_IN_ROOT)) {
            while (*p) {
                while (*p=='/') ++p;
                if (*p=='.' && (!p[1] || p[1]=='/')) ++p;
                else break;
            }
            if (!*p) return RAW4(openat,base,".",how->flags,how->mode);
            if ((how->resolve&RESOLVE_BENEATH) && p[0]=='.' && p[1]=='.'
                    && (!p[2] || p[2]=='/')) {
                long anchor=RAW4(openat,base,".",O_PATH|O_DIRECTORY|O_CLOEXEC,0);
                if (anchor<0) return anchor;
                RAW1(close,anchor); return -EXDEV;
            }
            const char *leaf_end=p;
            while (*leaf_end && *leaf_end!='/') ++leaf_end;
            if (!(how->resolve&RESOLVE_NO_XDEV) && !md_open_creates(how->flags) && !(how->flags&O_TRUNC)
                    && !*leaf_end && !(leaf_end-p==2 && p[0]=='.' && p[1]=='.')) {
                /* One non-followed name under the supplied directory needs no
                 * path walk. Never add O_NOFOLLOW to a successful open: it
                 * would change the status flags observable through F_GETFL. */
                if (how->flags&O_NOFOLLOW) return RAW4(openat,base,p,how->flags,how->mode);
                struct stat st;
                long found=RAW4(newfstatat,base,p,&st,AT_SYMLINK_NOFOLLOW);
                if (found==-ENOENT) return found;
                /* Existence does not authorize an unscoped second open. */
            }
        }
    }
    if (!(how->resolve&RESOLVE_NO_SYMLINKS)
            || (how->resolve&~(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS))) return -EOPNOTSUPP;
    return no_symlinks(base,path,how,use);
}
long md_host_open_resolved(int base,const char *path,const struct open_how *how) {
    return resolved(base,path,how,RETURN_FD);
}
int md_host_check_resolved(int base,const char *path,const struct open_how *how) {
    struct open_how check=*how;
    check.flags|=O_CLOEXEC;
    long fd=resolved(base,path,&check,CHECK_ONLY);
    if (fd<0) return (int)fd;
    RAW1(close,fd);
    return 0;
}
