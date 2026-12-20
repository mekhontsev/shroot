#define _GNU_SOURCE
#include "host_open.h"
#include "raw.h"
#include "test_fd_count.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include "test_fd_flags.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

static int unavailable;
static int native_oracle;
static unsigned path_opens,path_stats;
static int reopen_error;
static int race_directory=-1,race_fd=-1,raced;
static int temporary_error,entropy_error,entropy_calls,collision;
static int chmod_error;
static char temporary_name[45];
long __real_md_raw(long,long,long,long,long,long,long);
long __wrap_md_raw(long nr,long a,long b,long c,long d,long e,long f) {
    if (nr==SYS_openat) {
        ++path_opens;
        if (reopen_error && !strncmp((const char *)b,MD_LOCAL_FD_DIRECTORY "/",sizeof(MD_LOCAL_FD_DIRECTORY)))
            return -reopen_error;
    }
    if (nr==SYS_fstat || nr==SYS_newfstatat) ++path_stats;
    if (chmod_error && nr==SYS_fchmodat) return -chmod_error;
    if (temporary_error && nr==SYS_openat && (c&O_TMPFILE)==O_TMPFILE) return -temporary_error;
    if (temporary_error && nr==SYS_getrandom) {
        ++entropy_calls;
        if (entropy_error) return -entropy_error;
        if (entropy_calls==1) return -EINTR;
        if (b>3) b=3;
    }
    if (temporary_error && nr==SYS_openat && (c&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) {
        const char *name=(const char *)b;
        assert(strlen(name)==44 && !memcmp(name,".shroot-tmp-",12));
        assert(strspn(name+12,"0123456789abcdef")==32);
        assert(!temporary_name[0] || strcmp(name,temporary_name));
        memcpy(temporary_name,name,sizeof(temporary_name));
        if (collision) { collision=0; return -EEXIST; }
    }
    long result=unavailable && nr==SYS_openat2 ? -ENOSYS : __real_md_raw(nr,a,b,c,d,e,f);
    if (race_directory>=0 && nr==SYS_openat && a==race_directory && !strcmp((const char *)b,"race"))
        race_fd=result;
    if (race_directory>=0 && nr==SYS_fstat && a==race_fd && !result && !raced) {
        assert(!__real_md_raw(SYS_unlinkat,race_directory,(long)"race",0,0,0,0));
        assert(!__real_md_raw(SYS_symlinkat,(long)"dir/file",race_directory,(long)"race",0,0,0));
        raced=1;
    }
    return result;
}
static void temporary(int directory) {
    const int errors[]={0,EOPNOTSUPP,EINVAL,EISDIR};
    for (unsigned i=0;i<sizeof(errors)/sizeof(*errors);++i) {
        temporary_error=errors[i]; entropy_calls=0; collision=!!i;
        long fd=md_host_temporary(directory,".",0600); assert(fd>=0);
        struct stat st; assert(!fstat(fd,&st) && S_ISREG(st.st_mode) && !st.st_nlink);
        assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
        assert(write(fd,"data",4)==4);
        char path[64],data[4]; snprintf(path,sizeof(path),"/proc/self/fd/%ld",fd);
        int reader=open(path,O_RDONLY|O_CLOEXEC);
        assert(reader>=0 && read(reader,data,sizeof(data))==4 && !memcmp(data,"data",4));
        close(reader); close(fd);
        if (i) assert(entropy_calls>2 && !collision);
    }
    temporary_error=EACCES; entropy_calls=0;
    assert(md_host_temporary(directory,".",0600)==-EACCES && !entropy_calls);
    temporary_error=EOPNOTSUPP; entropy_error=EIO;
    assert(md_host_temporary(directory,".",0600)==-EIO);
    entropy_error=temporary_error=0;
}
static void compare(int directory,const char *path,unsigned flags) {
    struct open_how how={.flags=flags|O_CLOEXEC,.resolve=RESOLVE_NO_SYMLINKS};
    unavailable=0;
    long native;
    if (native_oracle) {
        native=md_host_open_resolved(directory,path,&how);
        assert(native!=-ENOSYS);
    } else if (!strcmp(path,"linkdir/file") || !strcmp(path,"linkdir/")
            || ((!strcmp(path,"linkfile") || !strcmp(path,"linkdir")) && !(flags&O_NOFOLLOW))) {
        native=-ELOOP;
    } else {
        /* Remaining paths are known non-links or explicitly request NOFOLLOW.
         * Preserve the caller's flags in the independent openat control. */
        native=openat(directory,path,flags|O_CLOEXEC);
        if (native<0) native=-errno;
    }
    unavailable=1;
    long fallback=md_host_open_resolved(directory,path,&how);
    if ((native<0 || fallback<0) && native!=fallback)
        fprintf(stderr,"host open path=%s flags=%#x native=%ld fallback=%ld\n",path,flags,native,fallback);
    assert(native>=0 ? fallback>=0 : native==fallback);
    assert(md_host_check_resolved(directory,path,&how)==(fallback<0 ? fallback : 0));
    if (native>=0) {
        struct stat a,b; assert(!fstat(native,&a) && !fstat(fallback,&b));
        assert(a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode);
        int expected=fcntl(native,F_GETFL),actual=fcntl(fallback,F_GETFL);
        if (expected!=actual)
            fprintf(stderr,"host open path=%s flags=%#x expected status=%#x got=%#x\n",path,flags,expected,actual);
        assert(expected>=0 && expected==actual);
        assert(fcntl(fallback,F_GETFD)==FD_CLOEXEC);
        close(native); close(fallback);
    }
}
static void walk_cost(int directory) {
    unsigned before=md_test_open_fds();
    struct open_how how={.flags=O_PATH|O_NOFOLLOW|O_CLOEXEC,.resolve=RESOLVE_NO_SYMLINKS};
    path_opens=path_stats=0;
    long fd=md_host_open_resolved(directory,"dir/../dir/file",&how);
    assert(fd>=0 && !close(fd));
    assert(path_opens==4 && !path_stats);
    how.flags=O_RDONLY;
    reopen_error=EACCES;
    assert(md_host_open_resolved(directory,"dir/file",&how)==-EACCES);
    path_opens=path_stats=0;
    assert(!md_host_check_resolved(directory,"dir/file",&how));
    assert(path_opens==2 && !path_stats);
    how.flags=O_PATH;
    path_opens=path_stats=0;
    assert(!md_host_check_resolved(directory,"dir/file",&how));
    assert(path_opens==2 && path_stats==1);
    assert(md_host_check_resolved(directory,"linkfile",&how)==-ELOOP);
    reopen_error=0;
    assert(md_test_open_fds()==before);
}
static void create_leaf(int directory) {
    struct open_how how={.flags=O_WRONLY|O_CREAT|O_EXCL,.mode=0600,.resolve=RESOLVE_NO_SYMLINKS};
    unsigned before=md_test_open_fds();
    unavailable=1;
    path_opens=path_stats=0;
    int fd=md_host_open_resolved(directory,"new",&how);
    assert(fd>=0 && path_opens==1 && !path_stats);
    int descriptor=fcntl(fd,F_GETFD),status=md_test_status_flags(fd);
    if (descriptor || (status&O_NOFOLLOW))
        fprintf(stderr,"exclusive create: descriptor=%d status=%#x\n",descriptor,status);
    assert(!descriptor && !(status&O_NOFOLLOW));
    assert(write(fd,"abc",3)==3 && !close(fd));
    assert(md_host_open_resolved(directory,"new",&how)==-EEXIST);
    assert(md_host_open_resolved(directory,"linkfile",&how)==-EEXIST);
    how.flags=O_WRONLY|O_CREAT|O_TRUNC;
    assert(md_host_open_resolved(directory,"linkfile",&how)==-ELOOP);
    assert(md_host_open_resolved(directory,"new/",&how)==-EISDIR);
    path_opens=path_stats=0;
    fd=md_host_open_resolved(directory,"new",&how);
    assert(fd>=0 && path_opens==1 && !path_stats);
    struct stat st;
    assert(!fstat(fd,&st) && !st.st_size && !close(fd));
    assert(!unlinkat(directory,"new",0));
    assert(md_test_open_fds()==before);
}
static void retained_mode(int directory) {
    int fd=openat(directory,"dir/file",O_PATH|O_CLOEXEC); assert(fd>=0);
    assert(!md_host_chmod_fd(fd,0640));
    struct stat st; assert(!fstat(fd,&st) && (st.st_mode&0777)==0640);
    chmod_error=EACCES;
    assert(md_host_chmod_fd(fd,0600)==-EACCES);
    chmod_error=0;
    assert(!fstat(fd,&st) && (st.st_mode&0777)==0640);
    close(fd);
    fd=openat(directory,"linkfile",O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(fd>=0);
    assert(md_host_chmod_fd(fd,0600)==-EOPNOTSUPP);
    assert(!fstatat(directory,"dir/file",&st,0) && (st.st_mode&0777)==0640);
    close(fd);
    assert(md_host_chmod_fd(-1,0600)==-EBADF);
}
int main(void) {
    pid_t probe=fork(); assert(probe>=0);
    if (!probe) {
        long result=__real_md_raw(SYS_openat2,AT_FDCWD,0,0,0,0,0);
        _exit(result==-ENOSYS ? 2 : result==-EINVAL ? 0 : 3);
    }
    int status; assert(waitpid(probe,&status,0)==probe);
    assert((WIFEXITED(status) && (WEXITSTATUS(status)==0 || WEXITSTATUS(status)==2))
        || (WIFSIGNALED(status) && WTERMSIG(status)==SIGSYS));
    native_oracle=WIFEXITED(status) && WEXITSTATUS(status)==0;
    char root[]="host-open-XXXXXX"; assert(mkdtemp(root));
    int directory=open(root,O_PATH|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
    temporary(directory);
    assert(!mkdirat(directory,"dir",0700));
    int file=openat(directory,"dir/file",O_CREAT|O_WRONLY|O_CLOEXEC,0600); assert(file>=0); close(file);
    assert(!symlinkat("dir",directory,"linkdir") && !symlinkat("dir/file",directory,"linkfile"));
    retained_mode(directory);
    const char *paths[]={"", ".", "./", "/", "///", "dir", "dir/", "dir//file", "dir/../dir/file",
        "missing/file", "dir/file/child", "linkdir/file", "linkfile", "linkdir/", "linkdir"};
    const unsigned flags[]={O_RDONLY,O_RDONLY|O_NOFOLLOW,O_DIRECTORY,O_DIRECTORY|O_NOFOLLOW,O_PATH,O_PATH|O_NOFOLLOW,
        O_PATH|O_DIRECTORY,O_PATH|O_DIRECTORY|O_NOFOLLOW,O_NONBLOCK};
    for (unsigned i=0;i<sizeof(paths)/sizeof(*paths);++i)
        for (unsigned j=0;j<sizeof(flags)/sizeof(*flags);++j) compare(directory,paths[i],flags[j]);
    char memory[64]; snprintf(memory,sizeof(memory),"/proc/%d/mem",getpid());
    compare(AT_FDCWD,memory,O_RDONLY|O_DIRECTORY);
    compare(-1,"dir/file",O_RDONLY);
    walk_cost(directory);
    create_leaf(directory);
    struct open_how unsupported={.flags=O_RDONLY,.resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS};
    assert(md_host_open_resolved(directory,"dir/file",&unsupported)==-EOPNOTSUPP);
    struct open_how leaf={.flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW,.resolve=RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS};
    long named=md_host_open_resolved(directory,"./dir",&leaf);
    assert(named>=0 && (md_test_status_flags(named)&O_NOFOLLOW)); close(named);
    leaf.flags=O_RDONLY|O_NOFOLLOW;
    assert(md_host_open_resolved(directory,"linkfile",&leaf)==-ELOOP);
    leaf.flags=O_RDONLY;
    assert(md_host_open_resolved(directory,"missing",&leaf)==-ENOENT);
    assert(md_host_open_resolved(directory,"linkfile",&leaf)==-EOPNOTSUPP);
    leaf.resolve|=RESOLVE_NO_XDEV; leaf.flags|=O_NOFOLLOW;
    assert(md_host_open_resolved(directory,"dir",&leaf)==-EOPNOTSUPP);
    const unsigned scopes[]={RESOLVE_BENEATH,RESOLVE_IN_ROOT,RESOLVE_NO_XDEV,
        RESOLVE_BENEATH|RESOLVE_NO_XDEV|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    const char *self[]={".","./","././"};
    for (unsigned i=0;i<sizeof(scopes)/sizeof(*scopes);++i) {
        struct open_how scoped={.flags=O_PATH|O_CLOEXEC,.resolve=scopes[i]};
        for (unsigned j=0;j<sizeof(self)/sizeof(*self);++j) {
            long opened=md_host_open_resolved(directory,self[j],&scoped); assert(opened>=0);
            struct stat a,b; assert(!fstat(directory,&a) && !fstat(opened,&b));
            assert(a.st_dev==b.st_dev && a.st_ino==b.st_ino); close(opened);
        }
        assert(md_host_open_resolved(-1,".",&scoped)==-EBADF);
        if (scopes[i]&RESOLVE_BENEATH) {
            assert(md_host_open_resolved(directory,"/",&scoped)==-EXDEV);
            assert(md_host_open_resolved(directory,"./../dir",&scoped)==-EXDEV);
            assert(md_host_open_resolved(-1,"../dir",&scoped)==-EBADF);
        }
        if (scopes[i]&RESOLVE_IN_ROOT) {
            long opened=md_host_open_resolved(directory,"/./",&scoped); assert(opened>=0); close(opened);
        }
    }
    file=openat(directory,"race",O_CREAT|O_WRONLY|O_CLOEXEC,0600); assert(file>=0); close(file);
    race_directory=directory;
    struct open_how no_links={.flags=O_PATH|O_CLOEXEC,.resolve=RESOLVE_NO_SYMLINKS};
    file=md_host_open_resolved(directory,"race",&no_links);
    assert(file>=0 && raced);
    struct stat retained,current;
    assert(!fstat(file,&retained) && S_ISREG(retained.st_mode));
    assert(fcntl(file,F_GETFL)==O_PATH);
    assert(!fstatat(directory,"race",&current,AT_SYMLINK_NOFOLLOW) && S_ISLNK(current.st_mode));
    close(file); race_directory=-1;
    assert(md_host_open_resolved(directory,"race",&no_links)==-ELOOP);
    assert(!unlinkat(directory,"race",0));
    assert(!unlinkat(directory,"linkdir",0) && !unlinkat(directory,"linkfile",0));
    assert(!unlinkat(directory,"dir/file",0) && !unlinkat(directory,"dir",AT_REMOVEDIR));
    close(directory); assert(!rmdir(root));
    printf("PASS host open resolution: oracle=%s, retained final FD under replacement, no symlink relaxation and explicit unsupported scopes\n",
        native_oracle ? "openat2" : "openat+known-symlinks");
}
