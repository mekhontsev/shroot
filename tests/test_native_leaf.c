#define _GNU_SOURCE
#include "test_format.h"
#include "inode_internal.h"
#include "inode_native.h"
#include "inode_publication.h"
#include "private_stage.h"
#include "inode_xattr.h"
#include "inode_leaf.h"
#include "inode_watch.h"
#include "host_open.h"
#include "watch_source.h"
#include "inode_overlay.h"
#include "inode_view.h"
#include "landlock_policy.h"
#include "fs_operation.h"
#include "test_fd_count.h"
#include "test_directory_record.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include "test_fd_capacity.h"
#include "test_fd_flags.h"
#include <inttypes.h>
#include <dirent.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include "test_watch_record.h"
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static int gets,metadata_gets,sets,syncs,changes,kill_after,fail_at;
static int mknod_error;
static int delayed_epoll=-1;
static int epoll_error;
int __real_epoll_wait(int,struct epoll_event *,int,int);
int __wrap_epoll_wait(int fd,struct epoll_event *events,int capacity,int timeout) {
    if (fd==delayed_epoll && !timeout) {
        delayed_epoll=-1;
        if (epoll_error) { errno=epoll_error; epoll_error=0; return -1; }
        return 0;
    }
    return __real_epoll_wait(fd,events,capacity,timeout);
}
int __real_mknodat(int,const char *,mode_t,dev_t);
int __wrap_mknodat(int directory,const char *name,mode_t mode,dev_t device) {
    if (mknod_error) { errno=mknod_error; return -1; }
    return __real_mknodat(directory,name,mode,device);
}
static unsigned leaf_stats;
static int observed_directory=-1;
static unsigned directory_stats;
int __real_fstat(int,struct stat *);
int __wrap_fstat(int fd,struct stat *st) {
    if (fd==observed_directory) ++directory_stats;
    return __real_fstat(fd,st);
}
static const char *observed_backing;
static const char *missing_backing;
static int swap_observed;
static unsigned backing_stats;
static int replacement_directory=-1;
static int stale_directory=-1;
int __real_fstatat(int,const char *,struct stat *,int);
int __wrap_fstatat(int fd,const char *path,struct stat *st,int flags) {
    if (missing_backing && !strcmp(path,missing_backing)) {
        missing_backing=NULL;
        errno=ENOENT;
        return -1;
    }
    if (fd==stale_directory && fd>=0) {
        stale_directory=-1;
        errno=ESTALE;
        return -1;
    }
    const char *name=strrchr(path,'/');
    if (!strcmp(name ? name+1 : path,"stat-observed")) ++leaf_stats;
    if (observed_backing && !strcmp(path,observed_backing)) ++backing_stats;
    int result=__real_fstatat(fd,path,st,flags);
    if (!result && swap_observed && observed_backing && !strcmp(path,observed_backing)) {
        swap_observed=0;
        assert(!renameat(fd,path,fd,"held-source"));
        assert(!renameat(fd,"replacement",fd,path));
    }
    if (!result && replacement_directory>=0 && !strcmp(name ? name+1 : path,"stat-race")) {
        assert(!renameat(replacement_directory,"race-replacement",replacement_directory,"stat-race"));
        replacement_directory=-1;
    }
    return result;
}
static void after_change(void) {
    if (++changes==kill_after) { kill(getpid(),SIGKILL); _exit(99); }
}
static int fail(void) {
    if (fail_at && changes+1==fail_at) { errno=EIO; return 1; }
    return 0;
}
ssize_t __real_fgetxattr(int,const char *,void *,size_t);
ssize_t __wrap_fgetxattr(int fd,const char *name,void *value,size_t size) {
    ++gets;
    /* Count FD requests, not the libc or runtime fallback for O_PATH. */
    if (!strcmp(name,MDI_NATIVE_METADATA)) ++metadata_gets;
    return __real_fgetxattr(fd,name,value,size);
}
ssize_t __real_getxattr(const char *,const char *,void *,size_t);
ssize_t __wrap_getxattr(const char *path,const char *name,void *value,size_t size) {
    ++gets;
    return __real_getxattr(path,name,value,size);
}
int __real_fsetxattr(int,const char *,const void *,size_t,int);
static int deny_metadata;
int __wrap_fsetxattr(int fd,const char *name,const void *value,size_t size,int flags) {
    ++sets; if (fail()) return -1;
    if (deny_metadata && !strcmp(name,MDI_NATIVE_METADATA)) { errno=EOPNOTSUPP; return -1; }
    int r=__real_fsetxattr(fd,name,value,size,flags);
    if (!r) after_change();
    return r;
}
int __real_fchmod(int,mode_t);
int __wrap_fchmod(int fd,mode_t mode) {
    if (fail()) return -1;
    int r=__real_fchmod(fd,mode);
    if (!r) after_change();
    return r;
}
int __real_fsync(int);
static int swap_before_sync=-1;
static int swap_after_sync=-1;
static void (*inspect_sync)(int);
static char swapped_name[sizeof(MDI_STAGE_PREFIX)+32];
static void replace_stage(int objects,int fd,int keep) {
    char path[PATH_MAX];
    assert(!md_host_fd_name(fd,path,sizeof(path)));
    const char *name=strrchr(path,'/');
    assert(name && (md_hex_id(name+1) || md_stage_name(name+1,MDI_STAGE_PREFIX)));
    strcpy(swapped_name,name+1);
    struct stat pinned,named;
    assert(!fstat(fd,&pinned) && !fstatat(objects,swapped_name,&named,AT_SYMLINK_NOFOLLOW));
    assert(md_fd_identity_same(md_fd_identity(&pinned),md_fd_identity(&named)));
    if (keep) assert(!renameat(objects,swapped_name,objects,"retained"));
    assert(!renameat(objects,"replacement",objects,swapped_name));
}
int __wrap_fsync(int fd) {
    if (inspect_sync) inspect_sync(fd);
    if (swap_before_sync>=0) {
        int dir=swap_before_sync;
        swap_before_sync=-1;
        assert(!renameat(dir,"replacement",dir,"staged"));
        errno=EIO;
        return -1;
    }
    ++syncs; if (fail()) return -1;
    int r=__real_fsync(fd);
    if (!r && swap_after_sync>=0) {
        replace_stage(swap_after_sync,fd,0);
        swap_after_sync=-1;
    }
    if (!r) after_change();
    return r;
}
static void reset(void) { gets=metadata_gets=sets=syncs=changes=kill_after=fail_at=0; }
static void metadata(int fd,uint32_t uid,uint32_t gid,mode_t mode,nlink_t links) {
    struct stat st;
    assert(!mdi_native_stat(0,fd,&st));
    assert(st.st_uid==uid && st.st_gid==gid && (st.st_mode&07777)==mode && st.st_nlink==links);
}
static void identities(void) {
    uint64_t bits=UINT64_C(0x123456789abcdef0);
    for (unsigned i=0;i<4096;++i) {
        bits^=bits<<13; bits^=bits>>7; bits^=bits<<17;
        struct stat st={.st_dev=(dev_t)bits,.st_ino=(ino_t)~bits};
        char expected[33],actual[33];
        test_format(expected,sizeof(expected),"%016" PRIx64 "%016" PRIx64,(uint64_t)st.st_dev,(uint64_t)st.st_ino);
        assert(!mdi_leaf_id(st.st_dev,st.st_ino,MDI_ROOT,actual) && !strcmp(actual,expected));
    }
    struct stat st={.st_dev=UINT64_C(0x0123456789abcdef),.st_ino=UINT64_C(0xfedcba9876543210)};
    char id[33];
    assert(!mdi_leaf_id(st.st_dev,st.st_ino,"ffffffffffffffffffffffffffffffff",id));
    assert(!strcmp(id,"fedcba98765432100123456789abcdef"));
    assert(mdi_leaf_id(st.st_dev,st.st_ino,"g0000000000000000000000000000000",id)==-EIO);
    assert(mdi_leaf_id(st.st_dev,st.st_ino,"",id)==-EIO);
    puts("PASS native identity encoding: stable format-17 IDs and scoped projection");
}
static void ordinary(int directory) {
    reset();
    for (unsigned i=0;i<1024;++i) {
        int fd=mdi_native_create(0,directory,"ordinary",O_RDWR,0,0,0644); assert(fd>=0);
        assert(write(fd,"body",4)==4);
        metadata(fd,0,0,0644,1);
        assert(!mdi_native_metadata(0,fd,0,0,0755,true)); metadata(fd,0,0,0755,1);
        assert(!mdi_native_metadata(0,fd,0,0,0644,true));
        assert(!syscall(SYS_renameat2,directory,"ordinary",directory,"renamed",RENAME_NOREPLACE));
        assert(!unlinkat(directory,"renamed",0));
        metadata(fd,0,0,0644,0); close(fd);
    }
    assert(!gets && !sets && !syncs);
    struct stat st;
    const mode_t modes[]={0000,0400,01000,02644,04755};
    for (unsigned i=0;i<sizeof(modes)/sizeof(*modes);++i)
        assert(mdi_native_create(0,directory,"ordinary",O_RDWR,0,0,modes[i])==-EOPNOTSUPP);
    assert(mdi_native_create(0,directory,"ordinary",O_RDWR,42,0,0644)==-EOPNOTSUPP);
    assert(mdi_native_create(0,directory,"ordinary",O_RDWR,0,42,0644)==-EOPNOTSUPP);
    assert(fstatat(directory,"ordinary",&st,0)==-1 && errno==ENOENT);
    assert(mdi_native_create(0,directory,"../escape",O_RDWR,0,0,0644)==-EINVAL);
    const char *invalid[]={"not-an-id","0123456789abcdef0123456789abcdef/..",
        "0123456789abcdef0123456789abcdef/a//b","0123456789abcdef0123456789abcdef/a/./b",
        "0123456789abcdef0123456789abcdef/a/../b","0123456789abcdef0123456789abcdef/a/"};
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);++i)
        assert(mdi_native_create_in(0,directory,invalid[i],"name",O_RDWR,0,0,0644)==-EINVAL);
    char boundary[NAME_MAX+35]="0123456789abcdef0123456789abcdef/a/";
    memset(boundary+35,'x',sizeof(boundary)-36);
    boundary[NAME_MAX+34]=0;
    assert(!mdi_native_backing_valid(boundary));
    boundary[NAME_MAX+33]=0;
    assert(mdi_native_backing_valid(boundary));
    assert(mdi_native_create(0,directory,"ordinary",O_PATH,0,0,0644)==-EINVAL);
    puts("PASS 1024 native create/stat/chmod/rename/unlink cycles: zero metadata xattr calls and zero sync barriers");
}
static void dump_events(const void *data,ssize_t size) {
    for (size_t pos=0;size>0 && pos<(size_t)size;) {
        struct md_test_watch_event e;
        if (!md_test_watch_next(data,(size_t)size,&pos,&e)) {
            fprintf(stderr,"  invalid watch record at %zu/%zd\n",pos,size);
            break;
        }
        fprintf(stderr,"  wd=%d mask=%x name=%s\n",e.wd,e.mask,e.name);
    }
}
static void expect_create(const void *data,ssize_t size,int wd,const char *name) {
    int matched=md_test_watch_named(data,size,wd,IN_CREATE,name);
    if (!matched) {
        fprintf(stderr,"expected CREATE wd=%d name=%s, got %zd bytes\n",wd,name,size);
        dump_events(data,size);
    }
    assert(matched);
}
static void pinned_birth(int directory) {
    assert(mdi_native_pin_create(0,directory,"../escape",0,0,0600)==-EINVAL);
    assert(mdi_native_pin_create(0,directory,"pinned",42,0,0600)==-EOPNOTSUPP);
    const int denied[]={EPERM,EACCES,ENOSYS,EOPNOTSUPP,EIO};
    struct stat st;
    for (unsigned i=0;i<sizeof(denied)/sizeof(*denied);++i) {
        mknod_error=denied[i];
        assert(mdi_native_pin_create(0,directory,"pinned",0,0,0644)==(denied[i]==EIO ? -EIO : -EOPNOTSUPP));
        assert(fstatat(directory,"pinned",&st,0)<0 && errno==ENOENT);
    }
    mknod_error=0;
    int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC); assert(watch>=0);
    char proc[64]; test_format(proc,sizeof(proc),"/proc/self/fd/%d",directory);
    int wd=inotify_add_watch(watch,proc,IN_CREATE|IN_OPEN|IN_CLOSE); assert(wd>0);
    char event[1024];
    ssize_t size=read(watch,event,sizeof(event));
    if (size>0) dump_events(event,size);
    assert(size==-1 && errno==EAGAIN);
    int created=mdi_native_mknod_in(0,directory,NULL,"pinned",0,0,0644);
    if (created==-EOPNOTSUPP) {
        close(watch);
        puts("SKIP native pin creation: host mknodat regular-file policy; preparation fallback retained"); return;
    }
    assert(!created);
    size=read(watch,event,sizeof(event));
    expect_create(event,size,wd,"pinned");
    assert(mdi_native_pin_create(0,directory,"pinned",0,0,0600)==-EEXIST);
    assert(read(watch,event,sizeof(event))<0 && errno==EAGAIN);
    close(watch); assert(!unlinkat(directory,"pinned",0));
    int fd=mdi_native_pin_create(0,directory,"pinned",0,0,0644);
    assert(fd>=0 && (md_test_status_flags(fd)&O_PATH) && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    metadata(fd,0,0,0644,1);
    close(fd); assert(!unlinkat(directory,"pinned",0));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        md_test_fd_limit();
        int last=md_test_fd_fill_child(directory,0);
        assert(mdi_native_pin_create(0,directory,"pinned",0,0,0644)==-EMFILE);
        assert(fstatat(directory,"pinned",&st,0)<0 && errno==ENOENT);
        assert(!close(last));
        fd=mdi_native_pin_create(0,directory,"pinned",0,0,0644);
        assert(fd==last && (md_test_status_flags(fd)&O_PATH));
        assert(!close(fd) && !unlinkat(directory,"pinned",0)); _exit(0);
    }
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS native pin creation: no data open, single-slot capacity, EMFILE cleanup and pre-effect fallback");
}
static void detached(int directory) {
    int fd=mdi_native_create(0,directory,"detached",O_RDWR,0,0,0644); assert(fd>=0);
    assert(!ftruncate(fd,4096));
    char *mapping=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0); assert(mapping!=MAP_FAILED);
    int path=openat(directory,"detached",O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(path>=0);
    assert(!renameat(directory,"detached",directory,"moved"));
    assert(!unlinkat(directory,"moved",0));
    int replacement=mdi_native_create(0,directory,"detached",O_RDWR,0,0,0644); assert(replacement>=0);
    reset();
    assert(!mdi_native_metadata(0,path,42,43,0000,true));
    metadata(fd,42,43,0000,0); metadata(path,42,43,0000,0); metadata(replacement,0,0,0644,1);
    int barriers=syncs; assert(barriers>0);
    assert(!mdi_native_metadata(0,fd,44,45,06755,true));
    assert(syncs==barriers);
    metadata(path,44,45,06755,0);
    struct stat physical; assert(!fstat(fd,&physical) && !(physical.st_mode&06000));
    assert(pwrite(fd,"mapped",6,0)==6 && !memcmp(mapping,"mapped",6));
    reset(); assert(!mdi_native_metadata(0,fd,44,45,06755,true) && !sets && !syncs);
    assert(!mdi_native_metadata(0,path,0,0,0644,true));
    reset(); metadata(path,0,0,0644,0); assert(!gets && !sets && !syncs);
    assert(!mdi_native_metadata(0,path,46,47,0000,true)); metadata(fd,46,47,0000,0);
    munmap(mapping,4096); close(fd); close(path); close(replacement);
    assert(!unlinkat(directory,"detached",0));
    puts("PASS O_PATH and open-unlinked metadata retain inode/mmap/replacement isolation and can return to implicit metadata");
}
static void interrupted(int directory,int point,int error) {
    char name[64]; test_format(name,sizeof(name),"interrupt-%d-%d",point,error);
    int fd=mdi_native_create(0,directory,name,O_RDWR,0,0,0644); assert(fd>=0);
    reset();
    if (error) {
        fail_at=point; assert(mdi_native_metadata(0,fd,42,43,0000,true)==-EIO); fail_at=0;
    } else {
        pid_t child=fork(); assert(child>=0);
        if (!child) { kill_after=point; (void)mdi_native_metadata(0,fd,42,43,0000,true); _exit(97); }
        int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    }
    close(fd); fd=openat(directory,name,O_RDWR|O_CLOEXEC); assert(fd>=0);
    int committed=!error && point==4;
    metadata(fd,committed ? 42 : 0,committed ? 43 : 0,committed ? 0000 : 0644,1);
    reset(); assert(!mdi_native_metadata(0,fd,42,43,0000,true)); metadata(fd,42,43,0000,1);
    close(fd); assert(!unlinkat(directory,name,0));
}
static void staged(int directory) {
    int next=mdi_native_create(0,directory,"replacement",O_RDWR,0,0,0644);
    assert(next>=0);
    swap_before_sync=directory;
    assert(mdi_native_prepare(directory,"staged",O_RDWR,42,43,0400,NULL,0,true)==-EIO);
    assert(swap_before_sync<0);
    metadata(next,0,0,0644,1);
    assert(!unlinkat(directory,"staged",0));
    close(next);
    for (int point=1;point<=3;++point) for (int error=0;error<2;++error) {
        reset();
        if (error) {
            fail_at=point;
            assert(mdi_native_prepare(directory,"staged",O_RDWR,42,43,0400,NULL,0,true)==-EIO);
            fail_at=0;
            struct stat st; assert(fstatat(directory,"staged",&st,0)<0 && errno==ENOENT);
        } else {
            pid_t child=fork(); assert(child>=0);
            if (!child) { kill_after=point; (void)mdi_native_prepare(directory,"staged",O_RDWR,42,43,0400,NULL,0,true); _exit(98); }
            int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
            assert(!unlinkat(directory,"staged",0));
        }
    }
    reset();
    int fd=mdi_native_prepare(directory,"staged",O_WRONLY,42,43,0400,NULL,0,true); assert(fd>=0);
    assert(syncs==1 && sets==1);
    assert(!syscall(SYS_renameat2,directory,"staged",directory,"published",RENAME_NOREPLACE));
    metadata(fd,42,43,0400,1); close(fd);
    fd=openat(directory,"published",O_PATH); assert(fd>=0); metadata(fd,42,43,0400,1); close(fd);
    assert(!unlinkat(directory,"published",0));
    puts("PASS staged ownership: SIGKILL/IO faults before publication; complete metadata after atomic rename");
}
static void malformed(int directory) {
    int fd=mdi_native_create(0,directory,"malformed",O_RDWR,0,0,0600); assert(fd>=0);
    assert(!fchmod(fd,01700));
    struct stat st;
    char id[33],scope[33];
    assert(!fstat(fd,&st) && !mdi_leaf_id(st.st_dev,st.st_ino,MDI_ROOT,id));
    strcpy(scope,MDI_ROOT); scope[12]='g';
    assert(mdi_leaf_id(st.st_dev,st.st_ino,scope,id)==-EIO);
    scope[12]=0; assert(mdi_leaf_id(st.st_dev,st.st_ino,scope,id)==-EIO);
    assert(mdi_native_stat(0,fd,&st)==-EIO);
    assert(mdi_native_metadata(0,fd,1,2,0000,true)==-EIO);
    assert(!fsetxattr(fd,MDI_NATIVE_METADATA,"bad",3,0));
    assert(mdi_native_stat(0,fd,&st)==-EIO);
    uint32_t bad[4]={0x31464c53,UINT32_MAX,0,0600};
    assert(!fsetxattr(fd,MDI_NATIVE_METADATA,bad,sizeof(bad),0));
    assert(mdi_native_stat(0,fd,&st)==-EIO);
    bad[1]=0; bad[3]=010000;
    assert(!fsetxattr(fd,MDI_NATIVE_METADATA,bad,sizeof(bad),0));
    assert(mdi_native_stat(0,fd,&st)==-EIO);
    assert(mdi_native_metadata(0,fd,UINT32_MAX,0,0600,true)==-EINVAL);
    close(fd); assert(!unlinkat(directory,"malformed",0));
    puts("PASS missing, malformed and out-of-range private metadata fail explicitly");
}
static void metadata_reads(int directory) {
    int fd=mdi_native_prepare(directory,"metadata-reads",O_RDWR,42,43,0644,NULL,0,true); assert(fd>=0);
    int path=openat(directory,"metadata-reads",O_PATH|O_CLOEXEC); assert(path>=0);
    reset(); metadata(fd,42,43,0644,1); assert(gets==1);
    reset(); metadata(path,42,43,0644,1); assert(gets==2);
    struct { uint32_t version; struct md_acl_entry entries[44]; } acl={.version=2};
    acl.entries[0]=(struct md_acl_entry){MD_ACL_USER_OBJ,6,UINT32_MAX};
    for (unsigned i=1;i<=40;++i) acl.entries[i]=(struct md_acl_entry){MD_ACL_USER,4,1000+i};
    acl.entries[41]=(struct md_acl_entry){MD_ACL_GROUP_OBJ,4,UINT32_MAX};
    acl.entries[42]=(struct md_acl_entry){MD_ACL_MASK,4,UINT32_MAX};
    acl.entries[43]=(struct md_acl_entry){MD_ACL_OTHER,4,UINT32_MAX};
    assert(md_acl_valid(&acl,sizeof(acl)));
    struct stat selected;
    assert(!fstat(fd,&selected) && !mdi_native_attribute_set(0,fd,&selected,MD_ACL_ACCESS,&acl,sizeof(acl),0644,true));
    reset(); metadata(fd,42,43,0644,1); assert(gets==3);
    unsigned char actual[sizeof(acl)];
    assert(mdi_native_attribute(path,MD_ACL_ACCESS,actual,sizeof(actual))==sizeof(actual));
    assert(!memcmp(actual,&acl,sizeof(acl)));
    assert(mdi_native_attribute(fd,MD_ACL_ACCESS,actual,sizeof(actual)-1)==-ERANGE);
    assert(!mdi_native_metadata(0,path,44,45,0600,true)); metadata(fd,44,45,0600,1);
    assert(!fstat(fd,&selected) && !mdi_native_attribute_set(0,fd,&selected,MD_ACL_ACCESS,NULL,0,0600,true));
    reset(); metadata(path,44,45,0600,1); assert(gets==2);
    assert(mdi_native_attribute(fd,MD_ACL_ACCESS,NULL,0)==-ENODATA);
    close(path); close(fd); assert(!unlinkat(directory,"metadata-reads",0));
    puts("PASS sparse metadata: one complete read, O_PATH, large ACL spill, live changes and removal");
}
static void expect_cycles(const void *data,size_t size,int wd,const char *before,
        const char *after,unsigned rounds) {
    const unsigned masks[]={IN_CREATE,IN_MOVED_FROM,IN_MOVED_TO,IN_DELETE};
    size_t at=0;
    for (unsigned round=0;round<rounds;++round) {
        unsigned cookie=0;
        for (unsigned i=0;i<4;++i) {
            struct md_test_watch_event e;
            assert(md_test_watch_next(data,size,&at,&e));
            assert(e.wd==wd && e.mask==masks[i] && !strcmp(e.name,i<2 ? before : after));
            if (i==1) { cookie=e.cookie; assert(cookie); }
            else assert(e.cookie==(i==2 ? cookie : 0));
        }
    }
    assert(at==size);
}
static void watch(int directory) {
    int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC); assert(watch>=0);
    char path[64]; test_format(path,sizeof(path),"/proc/self/fd/%d",directory);
    int wd=inotify_add_watch(watch,path,IN_CREATE|IN_MOVED_FROM|IN_MOVED_TO|IN_DELETE); assert(wd>0);
    int fd=mdi_native_create(0,directory,"before",O_RDWR,0,0,0644); assert(fd>=0);
    assert(!renameat(directory,"before",directory,"after"));
    assert(!unlinkat(directory,"after",0)); close(fd);
    unsigned char events[4096] __attribute__((aligned(8)));
    ssize_t size=read(watch,events,sizeof(events)); assert(size>0);
    expect_cycles(events,(size_t)size,wd,"before","after",1); close(watch);
    puts("PASS native namespace emits CREATE, paired MOVE and DELETE without a logical event journal");
}
static int contains(const char *names,ssize_t length,const char *name) {
    for (ssize_t at=0;at<length;at+=(ssize_t)strlen(names+at)+1) if (!strcmp(names+at,name)) return 1;
    return 0;
}
static const struct { uint32_t version; struct md_acl_entry entries[5]; } promoted_acl={2,{
    {MD_ACL_USER_OBJ,6,UINT32_MAX},{MD_ACL_USER,4,1000},{MD_ACL_GROUP_OBJ,0,UINT32_MAX},
    {MD_ACL_MASK,4,UINT32_MAX},{MD_ACL_OTHER,0,UINT32_MAX}}};
static const uint32_t promoted_cap[]={0x02000001,1,0,0,0};
static mode_t inherited_mode;
static void inherited_barrier(int fd) {
    struct stat st;
    assert(!mdi_native_stat(0,fd,&st) && S_ISREG(st.st_mode));
    assert((st.st_mode&07777)==inherited_mode);
    _Alignas(struct md_acl) unsigned char bytes[sizeof(promoted_acl)];
    assert(mdi_native_attribute(fd,MD_ACL_ACCESS,bytes,sizeof(bytes))==sizeof(bytes));
    struct md_acl *acl=(void *)bytes;
    assert(md_acl_valid(acl,sizeof(bytes)) && md_acl_mode(acl,sizeof(bytes),0)==inherited_mode);
    assert(acl->entries[1].id==1000 && acl->entries[1].permissions==4);
}
static void inherited_birth(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    assert(!md_inode_mkdir(s,-1,"parent",0700));
    int dir=md_inode_open(s,-1,"parent",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    struct md_fs_result out={0};
    md_inode_acl(s,&(struct md_fs_request){.operation=MD_FS_SETACL,.directory={dir,-1},
        .mode=MD_ACL_DEFAULT,.value=&promoted_acl,.value_size=sizeof(promoted_acl),
        .capacity=sizeof(promoted_acl)},&out,NULL);
    assert(!out.error);
    s->creation_mask=0777;
    for (int restricted=0;restricted<=1;++restricted) {
        inherited_mode=restricted ? 0000 : 0640;
        reset();
        inspect_sync=inherited_barrier;
        int fd=md_inode_create(s,dir,"child",restricted ? 0000 : 0666);
        inspect_sync=NULL;
        assert(fd>=0 && syncs==1 && sets==1);
        assert(write(fd,"x",1)==1);
        assert(!md_inode_unlink(s,dir,"child",0));
        inherited_barrier(fd);
        close(fd);
    }
    /* A parent with catalogue custody can prepare a caller-owned open even
     * when the volume rejects the private native metadata record. */
    deny_metadata=1;
    mdi_leaf_admit(s);
    assert(!s->native_files);
    reset();
    struct md_inode_birth *birth=NULL;
    struct md_open_completion plan;
    int pin=md_inode_plan_open(s,dir,"pending",O_CREAT|O_EXCL|O_RDWR,0666,0,&plan,MD_INODE_PIN,&birth);
    assert(pin>=0 && birth && plan.kind==MD_OPEN_PLAN && !plan.native_leaf);
    assert(!sets && syncs==1);
    int fd=md_open_pinned(pin,O_RDWR);
    assert(fd>=0 && write(fd,"x",1)==1);
    close(pin);
    md_inode_acl(s,&(struct md_fs_request){.operation=MD_FS_REMOVEACL,.directory={dir,-1},
        .mode=MD_ACL_DEFAULT},&out,NULL);
    assert(!out.error);
    struct stat st;
    assert(md_inode_stat(s,dir,"pending",0,&st)==-ENOENT);
    assert(!md_inode_birth_commit(&birth) && !birth);
    assert(!md_inode_fstat(s,fd,&st) && st.st_size==1 && (st.st_mode&07777)==0640);
    unsigned char actual[sizeof(promoted_acl)];
    md_inode_acl(s,&(struct md_fs_request){.operation=MD_FS_GETACL,.directory={fd,-1},
        .mode=MD_ACL_ACCESS,.capacity=sizeof(actual)},&out,
        &(struct md_fs_output){.data=actual,.capacity=sizeof(actual)});
    assert(!out.error && out.size==sizeof(actual) && !memcmp(actual,&promoted_acl,sizeof(actual)));
    assert(!md_inode_unlink(s,dir,"pending",0));
    assert(!md_inode_fstat(s,fd,&st) && !st.st_nlink && (st.st_mode&07777)==0640);
    close(fd);
    deny_metadata=0;
    close(dir); md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS inherited births: one barrier covers final ACL and mode, including mode zero");
}
static int check_promoted(void *data,unsigned type,const void *value,size_t size) {
    unsigned *seen=data;
    assert(!(*seen&type));
    if (type==MD_ACL_ACCESS) assert(size==sizeof(promoted_acl) && !memcmp(value,&promoted_acl,size));
    else assert(type==MDI_FILE_CAPABILITY && size==sizeof(promoted_cap) && !memcmp(value,promoted_cap,size));
    *seen|=type;
    return 0;
}
static void catalogue(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open(path,1,&s));
    int directory=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(directory>=0);
    int fd=mdi_native_create(0,directory,"leaf",O_RDWR,0,0,0644); assert(fd>=0);
    assert(!mdi_native_metadata(0,fd,42,43,0640,true));
    assert(!fsetxattr(fd,"user.visible","yes",3,0));
    struct stat physical; assert(!fstat(fd,&physical));
    assert(!mdi_native_attribute_set(0,fd,&physical,MD_ACL_ACCESS,&promoted_acl,sizeof(promoted_acl),0640,true));
    assert(!fstat(fd,&physical));
    assert(!mdi_native_attribute_set(0,fd,&physical,MDI_FILE_CAPABILITY,promoted_cap,sizeof(promoted_cap),0640,true));
    char marker[256]; ssize_t marker_size=fgetxattr(fd,MDI_NATIVE_METADATA,marker,sizeof(marker));
    assert(marker_size>0);
    struct mdi_node parent,node;
    assert(!mdi_begin(s,0) && !mdi_fd(s,directory,&parent));
    reset();
    assert(!mdi_publication_promote(s,&parent,"leaf",&physical,&node));
    unsigned seen=0;
    assert(!mdi_stored_attributes(s,&node,check_promoted,&seen) && seen==(MD_ACL_ACCESS|MDI_FILE_CAPABILITY));
    /* One complete record before committing intent, one after the move. */
    if (metadata_gets>2) fprintf(stderr,"metadata reads during promotion: %d\n",metadata_gets);
    assert(metadata_gets<=2);
    assert(!mdi_finish(s,0));
    struct stat st; assert(!md_inode_fstat(s,fd,&st));
    assert(st.st_uid==42 && st.st_gid==43 && (st.st_mode&07777)==0640 && st.st_ino==physical.st_ino);
    char names[256];
    assert(!mdi_begin(s,0));
    for (int internal=0;internal<2;++internal) {
        ssize_t n=mdi_xattr_names(s,&node,names,sizeof(names),internal); assert(n>0);
        assert(contains(names,n,"user.visible") && !contains(names,n,MDI_NATIVE_METADATA));
    }
    assert(mdi_xattr_get(s,&node,MDI_NATIVE_METADATA,NULL,0)==-ENODATA);
    assert(!mdi_finish(s,0));
    struct md_fs_request q={.operation=MD_FS_XATTR_OBJECT,.directory={fd,-1},
        .path={NULL,MDI_NATIVE_METADATA},.mode=MD_FS_XATTR_SET,.value="bad",.value_size=3,.capacity=3};
    struct md_fs_result result={0};
    q.flags=XATTR_REPLACE;
    md_inode_xattr(s,&q,&result,NULL); assert(result.error==-ENODATA);
    q.flags=XATTR_CREATE;
    md_inode_xattr(s,&q,&result,NULL); assert(!result.error);
    md_inode_xattr(s,&q,&result,NULL); assert(result.error==-EEXIST);
    assert(!mdi_begin(s,0));
    assert(mdi_xattr_get(s,&node,MDI_NATIVE_METADATA,names,sizeof(names))==3 && !memcmp(names,"bad",3));
    for (int internal=0;internal<2;++internal) {
        ssize_t n=mdi_xattr_names(s,&node,names,sizeof(names),internal);
        assert(n>0 && contains(names,n,MDI_NATIVE_METADATA));
    }
    assert(!mdi_finish(s,0));
    assert(!md_inode_fstat(s,fd,&st) && st.st_uid==42 && st.st_gid==43 && (st.st_mode&07777)==0640);
    q.mode=MD_FS_XATTR_REMOVE; q.value=NULL; q.value_size=q.capacity=0;
    q.flags=0;
    md_inode_xattr(s,&q,&result,NULL); assert(!result.error);
    md_inode_xattr(s,&q,&result,NULL); assert(result.error==-ENODATA);
    q.mode=MD_FS_XATTR_SET; q.value="guest"; q.value_size=5;
    md_inode_xattr(s,&q,&result,NULL); assert(!result.error);
    assert(fgetxattr(fd,MDI_NATIVE_METADATA,names,sizeof(names))==marker_size
        && !memcmp(names,marker,(size_t)marker_size));
    int copy=md_inode_create(s,-1,"copy",0600); assert(copy>=0);
    assert(!mdi_copy_attributes(fd,copy));
    assert(fgetxattr(copy,MDI_NATIVE_METADATA,NULL,0)==-1 && errno==ENODATA);
    assert(fgetxattr(copy,"user.visible",names,sizeof(names))==3 && !memcmp(names,"yes",3));
    assert(!fsetxattr(copy,MDI_NATIVE_METADATA,"destination",11,0));
    assert(!mdi_replace_attributes(fd,copy));
    assert(fgetxattr(copy,MDI_NATIVE_METADATA,names,sizeof(names))==11 && !memcmp(names,"destination",11));
    assert(!mdi_overlay_replace_attributes(fd,copy));
    assert(fgetxattr(copy,MDI_NATIVE_METADATA,names,sizeof(names))==11 && !memcmp(names,"destination",11));
    assert(!mdi_replace_attributes(copy,copy) && !mdi_overlay_replace_attributes(copy,copy));
    assert(fgetxattr(copy,"user.visible",names,sizeof(names))==3 && !memcmp(names,"yes",3));
    /* A private-name guest write promotes an ordinary native leaf, while
     * leaving any inactive physical marker out of guest authority. */
    q.directory[0]=copy;
    md_inode_xattr(s,&q,&result,NULL); assert(!result.error);
    struct mdi_node destination;
    assert(!mdi_begin(s,0) && !mdi_fd(s,copy,&destination) && !destination.native);
    assert(mdi_xattr_get(s,&destination,MDI_NATIVE_METADATA,names,sizeof(names))==5
        && !memcmp(names,"guest",5));
    assert(!mdi_finish(s,0));
    assert(fgetxattr(copy,MDI_NATIVE_METADATA,names,sizeof(names))==11 && !memcmp(names,"destination",11));
    close(copy); close(fd); close(directory); md_inode_store_close(s);
    puts("PASS promotion and COW retain private host metadata; same-named guest attributes have independent custody");
}
static void restored(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open_inspect(path,&s));
    int fd=md_inode_open(s,-1,"leaf",O_RDONLY,0); assert(fd>=0);
    struct stat st; assert(!md_inode_fstat(s,fd,&st));
    assert(st.st_uid==42 && st.st_gid==43 && (st.st_mode&07777)==0640);
    assert(fgetxattr(fd,MDI_NATIVE_METADATA,NULL,0)==-1 && errno==ENODATA);
    char data[16]; assert(fgetxattr(fd,"user.visible",data,sizeof(data))==3 && !memcmp(data,"yes",3));
    struct mdi_node node;
    assert(!mdi_begin(s,0) && !mdi_fd(s,fd,&node));
    assert(mdi_xattr_get(s,&node,MDI_NATIVE_METADATA,data,sizeof(data))==5 && !memcmp(data,"guest",5));
    assert(!mdi_finish(s,0));
    close(fd); md_inode_store_close(s);
    puts("PASS real backup/restore retains logical ownership and user attributes without the physical metadata record");
}
static sqlite3_int64 scalar(struct md_inode_store *s,const char *sql) {
    sqlite3_stmt *q=NULL; assert(sqlite3_prepare_v2(s->db,sql,-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW); sqlite3_int64 value=sqlite3_column_int64(q,0);
    assert(sqlite3_finalize(q)==SQLITE_OK); return value;
}
static void detached_attributes(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open(path,1,&s));
    struct md_identity identity=md_identity_new(0,0); s->identity=&identity;
    assert(!md_inode_mkdir(s,-1,"work",0700));
    int directory=md_inode_open(s,-1,"work",O_RDONLY|O_DIRECTORY,0); assert(directory>=0);
    for (int promoted=0;promoted<2;++promoted) {
        int fd=md_inode_create(s,directory,"temporary",0600); assert(fd>=0);
        struct mdi_node initial;
        assert(!mdi_begin(s,0) && !mdi_fd(s,fd,&initial) && initial.native);
        assert(!mdi_finish(s,0));
        struct md_fs_request q={.operation=MD_FS_XATTR_OBJECT,.directory={fd,-1},
            .path={NULL,MDI_NATIVE_METADATA},.mode=MD_FS_XATTR_SET,
            .value="guest",.value_size=5,.flags=XATTR_CREATE};
        struct md_fs_result result={0};
        if (promoted) { md_inode_xattr(s,&q,&result,NULL); assert(!result.error); }
        assert(!md_inode_unlink(s,directory,"temporary",0));
        if (!promoted) { md_inode_xattr(s,&q,&result,NULL); assert(!result.error); }
        md_inode_xattr(s,&q,&result,NULL); assert(result.error==-EEXIST);
        int copy=dup(fd); assert(copy>=0); close(fd); q.directory[0]=copy;
        struct md_inode_store *peer; assert(!md_inode_store_open(path,0,&peer));
        peer->identity=&identity;
        struct mdi_node node; char names[256];
        assert(!mdi_begin(peer,0) && !mdi_fd(peer,copy,&node));
        assert(mdi_xattr_get(peer,&node,MDI_NATIVE_METADATA,names,sizeof(names))==5
            && !memcmp(names,"guest",5));
        ssize_t n=mdi_xattr_names(peer,&node,names,sizeof(names),0);
        assert(n>0 && contains(names,n,MDI_NATIVE_METADATA)
            && !contains(names,n,"user.shroot.detached-xattrs"));
        assert(!mdi_finish(peer,0));
        q.flags=XATTR_REPLACE; q.value="replaced"; q.value_size=8;
        md_inode_xattr(peer,&q,&result,NULL);
        if (result.error) fprintf(stderr,"detached xattr replace promoted=%d error=%d\n",promoted,result.error);
        assert(!result.error);
        assert(!mdi_begin(s,0) && !mdi_fd(s,copy,&node));
        assert(mdi_xattr_get(s,&node,MDI_NATIVE_METADATA,names,sizeof(names))==8
            && !memcmp(names,"replaced",8));
        assert(!mdi_finish(s,0));
        q.mode=MD_FS_XATTR_REMOVE; q.flags=0; q.value=NULL; q.value_size=0;
        md_inode_xattr(peer,&q,&result,NULL); assert(!result.error);
        md_inode_xattr(s,&q,&result,NULL); assert(result.error==-ENODATA);
        int fresh=md_inode_create(s,directory,"temporary",0600); assert(fresh>=0);
        assert(!mdi_begin(s,0) && !mdi_fd(s,fresh,&node));
        assert(mdi_xattr_get(s,&node,MDI_NATIVE_METADATA,names,sizeof(names))==-ENODATA);
        assert(!mdi_finish(s,0));
        close(fresh); assert(!md_inode_unlink(s,directory,"temporary",0));
        close(copy); md_inode_store_close(peer);
    }
    assert(scalar(s,"SELECT count(*) FROM detached_xattrs")==1);
    close(directory);
    md_inode_store_close(s);
    assert(!md_inode_store_open_exclusive(path,&s));
    assert(!scalar(s,"SELECT count(*) FROM detached_xattrs"));
    md_inode_store_close(s);
    md_identity_release(&identity);
    puts("PASS open-unlinked attributes: promotion, duplicated FDs, peer custody, name reuse and exclusive cleanup");
}
static int native_node(struct md_inode_store *s,int fd) {
    assert(!mdi_begin(s,0)); struct mdi_node node; assert(!mdi_fd(s,fd,&node));
    assert(!mdi_finish(s,0)); return node.native;
}
static int reject_delivery(void *context,const void *data,size_t size) {
    (void)context; (void)data; (void)size; return -EFAULT;
}
static void stable_source(struct md_inode_store *s,int dir) {
    int fd=md_inode_create(s,dir,"stable-source",0644); assert(fd>=0 && native_node(s,fd));
    struct stat before,after; assert(!fstat(fd,&before));
    char source[PATH_MAX];
    s->readonly=1;
    assert(md_inode_descriptor_source(s,fd,source,sizeof(source),1)==-EXDEV && native_node(s,fd));
    s->readonly=0;
    sqlite3_int64 changes=sqlite3_total_changes64(s->db);
    assert(md_inode_descriptor_source(s,fd,source,sizeof(source),0)==-EXDEV && native_node(s,fd));
    assert(sqlite3_total_changes64(s->db)==changes);
    assert(!md_inode_descriptor_source(s,fd,source,sizeof(source),1));
    assert(!native_node(s,fd));
    assert(!md_inode_rename(s,dir,"stable-source",dir,"renamed-source",0));
    assert(!md_inode_unlink(s,dir,"renamed-source",0));
    int reopened=open(source,O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(reopened>=0);
    assert(fcntl(reopened,F_GETFL)==(O_PATH|O_NOFOLLOW));
    assert(!fstat(reopened,&after) && before.st_dev==after.st_dev && before.st_ino==after.st_ino);
    close(reopened); close(fd);
    fd=md_inode_create(s,dir,"unlinked-source",0644); assert(fd>=0);
    assert(!md_inode_unlink(s,dir,"unlinked-source",0));
    assert(md_inode_descriptor_source(s,fd,source,sizeof(source),1)==-EXDEV); close(fd);
    puts("PASS O_PATH source discovery leaves native files unchanged; catalogue sources survive rename/unlink");
}
static void expect_empty_creation_watch(struct md_inode_store *s,int observer,const char *name,const char *step) {
    char events[4096];
    ssize_t count=md_inode_watch_read(s,observer,events,sizeof(events),NULL,NULL);
    if (count!=-EAGAIN) {
        fprintf(stderr,"%s after %s: unexpected watch read %zd\n",name,step,count);
        dump_events(events,count);
    }
    assert(count==-EAGAIN);
}
static void creation_events(struct md_inode_store *s,int dir) {
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    int wd=md_inode_watch_add(s,observer,dir,IN_CREATE|IN_OPEN|IN_CLOSE_WRITE); assert(wd>0);
    expect_empty_creation_watch(s,observer,"directory","watch registration");
    struct stat missing;
    assert(md_inode_stat(s,dir,"absent-events",0,&missing)==-ENOENT);
    expect_empty_creation_watch(s,observer,"directory","missing child lookup");
    for (unsigned variant=0;variant<3;++variant) {
        const char *name=variant==2 ? "catalogue-events" : variant ? "staged-events" : "native-events";
        s->native_files=variant!=2;
        int fd=md_inode_create(s,dir,name,variant==1 ? 0400 : 0644); assert(fd>=0); close(fd);
        s->native_files=1;
        union { struct inotify_event align; char data[4096]; } events;
        ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL); assert(count>0);
        unsigned n=0; const unsigned expected[]={IN_CREATE,IN_OPEN,IN_CLOSE_WRITE};
        for (size_t at=0;at<(size_t)count;) {
            struct md_test_watch_event e;
            assert(md_test_watch_next(events.data,(size_t)count,&at,&e));
            if (n>=3 || e.wd!=wd || e.mask!=expected[n] || strcmp(e.name,name))
                fprintf(stderr,"creation events variant=%u index=%u wd=%d mask=%x name=%s\n",variant,n,e.wd,e.mask,e.name);
            assert(n<3 && e.wd==wd && e.mask==expected[n] && !e.cookie && !strcmp(e.name,name)); ++n;
        }
        assert(n==3);
        struct stat observed;
        assert(!md_inode_stat(s,dir,name,0,&observed));
        assert((observed.st_mode&0777)==(variant==1 ? 0400 : 0644));
        expect_empty_creation_watch(s,observer,name,"stat");
        struct md_inode_birth *birth=NULL;
        assert(md_inode_plan_open(s,dir,name,O_CREAT|O_EXCL|O_WRONLY,0600,0,
            &(struct md_open_completion){0},1,&birth)==-EEXIST && !birth);
        expect_empty_creation_watch(s,observer,name,"exclusive create conflict");
        assert(!md_inode_rename(s,dir,name,dir,"renamed-events",0));
        expect_empty_creation_watch(s,observer,name,"rename");
        assert(!md_inode_rename(s,dir,"renamed-events",dir,name,0));
        expect_empty_creation_watch(s,observer,name,"rename back");
        assert(!md_inode_unlink(s,dir,name,0));
        expect_empty_creation_watch(s,observer,name,"unlink");
        s->native_files=variant!=2;
        assert(!md_inode_mknod(s,dir,name,S_IFREG|(variant==1 ? 0400 : 0644),0));
        s->native_files=1;
        count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL);
        expect_create(events.data,count,wd,name);
        expect_empty_creation_watch(s,observer,name,"mknod");
        assert(!md_inode_unlink(s,dir,name,0));
        expect_empty_creation_watch(s,observer,name,"unlink after mknod");
    }
    int sock=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(sock>=0);
    for (unsigned i=0;i<2;++i) {
        const char *name=i ? "socket-events" : "fifo-events";
        struct sockaddr_un bound;
        assert(!(i ? md_inode_socket_bind(s,dir,name,name,0600,sock,&bound) : md_inode_mkfifo(s,dir,name,0600)));
        union { struct inotify_event align; char data[4096]; } events;
        ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL);
        expect_create(events.data,count,wd,name);
        assert(!md_inode_unlink(s,dir,name,0));
        assert(md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL)==-EAGAIN);
    }
    close(sock); close(observer);
    puts("PASS creation events: open has CREATE/OPEN/CLOSE; mknod has only CREATE, for native and catalogue allocation");
}
static void delayed_readiness(struct md_inode_store *s,int dir) {
    int w=md_inode_watch_create(s,IN_NONBLOCK); assert(w>=0);
    int wd=md_inode_watch_add(s,w,dir,IN_CREATE); assert(wd>0);
    union { struct inotify_event event; char data[256]; } out;
    for (unsigned op=0;op<3;++op) {
        assert(!md_inode_mknod(s,dir,"delayed",S_IFREG|0644,0));
        delayed_epoll=md_inode_watch_pollfd(s); assert(delayed_epoll>=0);
        if (op==1) epoll_error=EINTR;
        ssize_t n;
        if (!op) n=md_inode_watch_read(s,w,out.data,sizeof(out),NULL,NULL);
        else if (op==1) {
            ssize_t bytes=md_inode_watch_bytes(s,w); assert(bytes>0);
            n=md_inode_watch_read(s,w,out.data,sizeof(out),NULL,NULL); assert(n==bytes);
        } else {
            n=md_inode_watch_reserve(s,w,out.data,sizeof(out)); assert(n>0);
            assert(!md_inode_watch_complete(s,w,1));
        }
        assert(delayed_epoll==-1);
        expect_create(out.data,n,wd,"delayed");
        assert(md_inode_watch_read(s,w,out.data,sizeof(out),NULL,NULL)==-EAGAIN);
        assert(!md_inode_unlink(s,dir,"delayed",0));
    }
    struct md_watch_source *provider=NULL;
    assert(!md_watch_source_new(&provider));
    int p=md_inode_watch_add_provider(s,w,provider,42,S_IFDIR|0755,IN_CREATE);
    assert(p>0 && p!=wd);
    md_watch_source_emit(provider,42,IN_CREATE,0,"provider",0);
    delayed_epoll=md_inode_watch_pollfd(s);
    ssize_t n=md_inode_watch_read(s,w,out.data,sizeof(out),NULL,NULL);
    assert(delayed_epoll==-1);
    expect_create(out.data,n,p,"provider");
    assert(md_inode_watch_read(s,w,out.data,sizeof(out),NULL,NULL)==-EAGAIN);
    md_watch_source_release(provider);
    close(w);
}
static void birth_fallback(struct md_inode_store *s,int dir) {
    const struct md_identity *previous=s->identity;
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    for (unsigned denied=0;denied<2;++denied) {
        struct md_inode_birth *birth=NULL;
        struct stat st;
        mknod_error=denied ? EPERM : 0;
        int pin=md_inode_plan_open(s,dir,"pin-fallback",O_CREAT|O_EXCL|O_RDWR,0644,0,
            &(struct md_open_completion){0},1,&birth);
        mknod_error=0;
        assert(pin>=0 && birth);
        assert(md_inode_stat(s,dir,"pin-fallback",0,&st)==-ENOENT);
        char proc[64]; test_format(proc,sizeof(proc),"/proc/self/fd/%d",pin);
        int fd=open(proc,O_RDWR|O_CLOEXEC); assert(fd>=0);
        assert(!md_inode_birth_commit(&birth) && !birth);
        assert(!md_inode_stat(s,dir,"pin-fallback",0,&st) && (st.st_mode&0777)==0644);
        /* This is the worker's FD budget, not the caller's. Checking a
         * conflicting name does not require opening the existing file. */
        struct rlimit saved;
        assert(!getrlimit(RLIMIT_NOFILE,&saved));
        assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){0,saved.rlim_max}));
        int conflict=md_inode_plan_open(s,dir,"pin-fallback",O_CREAT|O_EXCL|O_RDWR,0644,0,
            &(struct md_open_completion){0},1,&birth);
        assert(!setrlimit(RLIMIT_NOFILE,&saved));
        if (conflict!=-EEXIST) fprintf(stderr,"exclusive conflict without worker slots: %d\n",conflict);
        assert(conflict==-EEXIST && !birth);
        assert(!md_inode_unlink(s,dir,"pin-fallback",0));
        close(fd); close(pin);
    }
    s->identity=previous; md_identity_release(&root);
    puts("PASS native birth: denied metadata-only creation retains ordinary preparation and publication");
}
static void user_leaves(struct md_inode_store *s) {
    assert(!md_inode_mkdir(s,-1,"users",0777));
    int dir=md_inode_open(s,-1,"users",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    const struct md_identity *original=s->identity;
    struct md_identity ids=md_identity_new(42,43); s->identity=&ids;
    s->creation_mask=0027;
    sqlite3_int64 writes=sqlite3_total_changes64(s->db);
    int fd=md_inode_create(s,dir,"private",0666); assert(fd>=0 && native_node(s,fd));
    metadata(fd,42,43,0640,1);
    assert(sqlite3_total_changes64(s->db)==writes);
    assert(!md_inode_rename(s,dir,"private",dir,"renamed",0));
    struct md_inode_store *cold; assert(!md_inode_store_reconnect(s->lifetime,&cold)); cold->identity=&ids;
    struct stat st; assert(!md_inode_stat(cold,dir,"renamed",0,&st) && st.st_uid==42 && st.st_gid==43 && (st.st_mode&07777)==0640);
    assert(!md_inode_link(cold,dir,"renamed",dir,"alias",0));
    assert(!native_node(cold,fd));
    assert(!md_inode_fstat(cold,fd,&st) && st.st_nlink==2 && st.st_uid==42);
    assert(!md_inode_unlink(cold,dir,"alias",0) && !md_inode_unlink(cold,dir,"renamed",0));
    close(fd); md_inode_store_close(cold);
    s->creation_mask=0;
    birth_fallback(s,dir);
    creation_events(s,dir);
    s->identity=original; md_identity_release(&ids); close(dir);
    puts("PASS guest user native birth: umask, zero SQL writes, cold reopen, hardlink promotion and watch ordering");
}
static int match_key(void *context,const struct md_landlock_key *key) {
    return !strcmp(context,key->object);
}
static void pinned_rule(struct md_inode_store *s,int dir) {
    int fd=md_inode_create(s,dir,"pinned",0644); assert(fd>=0 && native_node(s,fd));
    struct md_landlock_key key={.store=s->lifetime}; assert(!md_inode_object_id(s,fd,key.object));
    unsigned before=md_test_open_fds();
    struct md_landlock_ruleset *rules=md_landlock_ruleset_new(MD_LL_FILE); assert(rules);
    assert(!md_landlock_rule_add(rules,&key,MD_LL_READ_FILE,fd));
    assert(md_test_open_fds()==before+1);
    assert(!md_landlock_rule_add(rules,&key,MD_LL_WRITE_FILE,fd));
    struct md_landlock_policy *policy=md_landlock_restrict(NULL,rules); assert(policy);
    struct md_landlock_policy *child=md_landlock_restrict(policy,rules); assert(child);
    assert(md_test_open_fds()==before+1);
    assert(!md_inode_unlink(s,dir,"pinned",0)); close(fd);
    fd=md_inode_create(s,dir,"pinned",0644); assert(fd>=0);
    char replacement[33]; assert(!md_inode_object_id(s,fd,replacement) && strcmp(key.object,replacement));
    assert(md_landlock_check(child,MD_LL_READ_FILE,match_key,replacement,NULL)==-EACCES);
    assert(!md_landlock_check(child,MD_LL_READ_FILE,match_key,key.object,NULL));
    uint64_t inherited[MD_LANDLOCK_LAYERS]={0};
    assert(!md_landlock_collect(child,match_key,key.object,inherited));
    assert(!md_landlock_check(child,MD_LL_READ_FILE|MD_LL_WRITE_FILE,match_key,replacement,inherited));
    inherited[1]=MD_LL_READ_FILE;
    assert(md_landlock_check(child,MD_LL_WRITE_FILE,match_key,replacement,inherited)==-EACCES);
    assert(!md_landlock_check(child,MD_LL_WRITE_FILE,match_key,key.object,inherited));
    md_landlock_ruleset_release(rules); md_landlock_release(policy);
    assert(md_test_open_fds()==before+1);
    md_landlock_release(child); assert(md_test_open_fds()==before);
    close(fd); assert(!md_inode_unlink(s,dir,"pinned",0));
    puts("PASS Landlock native inode pin: unlink/replacement isolation, immutable sharing and final FD release");
}
static void catalogue_absence(struct md_inode_store *s,int dir) {
    struct stat st;
    assert(md_inode_stat(s,dir,"absent-warm",0,&st)==-ENOENT);
    struct md_inode_statistics costs={0};
    md_inode_measure(s,&costs);
    for (unsigned i=0;i<128;++i) {
        char name[40]; test_format(name,sizeof(name),"unique-absent-%u",i);
        assert(md_inode_stat(s,dir,name,0,&st)==-ENOENT);
    }
    assert(costs.version.calls==128 && costs.step.calls==128 && !costs.transaction.calls);
    md_inode_measure(s,NULL);
    struct md_inode_store *writer;
    assert(!md_inode_store_reconnect(s->lifetime,&writer));
    int fd=md_inode_create(writer,dir,"catalogued",0644); assert(fd>=0);
    assert(!md_inode_stat(s,dir,"catalogued",0,&st) && st.st_nlink==1);
    assert(!md_inode_unlink(s,dir,"catalogued",0)); close(fd);
    assert(md_inode_stat(s,dir,"absent-again",0,&st)==-ENOENT);
    fd=md_inode_create(s,dir,"promoted",0644); assert(fd>=0 && native_node(s,fd));
    assert(!md_inode_link(writer,dir,"promoted",dir,"promoted-alias",0));
    assert(!md_inode_stat(s,dir,"promoted-alias",0,&st) && st.st_nlink==2);
    char parent[33]; assert(!md_inode_object_id(s,dir,parent));
    assert(!mdi_begin(s,1));
    assert(!mdi_delete_name(s,parent,"promoted") && !mdi_delete_name(s,parent,"promoted-alias"));
    struct mdi_node node;
    assert(mdi_catalogue_lookup(s,parent,"promoted-alias",&node)==-ENOENT);
    assert(mdi_finish(s,-ECANCELED)==-ECANCELED);
    assert(!md_inode_stat(s,dir,"promoted-alias",0,&st) && st.st_nlink==2);
    assert(!md_inode_unlink(s,dir,"promoted",0) && !md_inode_unlink(s,dir,"promoted-alias",0));
    close(fd); md_inode_store_close(writer);
    puts("PASS catalogue absence: unique native names skip SQL lookup; foreign insert/promotion and local rollback invalidate the proof");
}
static void stat_observation(struct md_inode_store *s,int dir,const char *path) {
    int fd=md_inode_create(s,dir,"stat-observed",0644); assert(fd>=0 && native_node(s,fd));
    assert(!ftruncate(fd,11));
    struct stat first,st;
    leaf_stats=0;
    assert(!md_inode_stat(s,-1,"/work/stat-observed",0,&first) && first.st_size==11);
    assert(leaf_stats==1 && first.st_uid==0 && first.st_gid==0 && (first.st_mode&07777)==0644);
    assert(!ftruncate(fd,37));
    leaf_stats=0;
    assert(!md_inode_stat(s,dir,"stat-observed",0,&st) && st.st_size==37 && st.st_ino==first.st_ino);
    assert(leaf_stats==1);
    struct md_fs_request check={.operation=MD_FS_ACCESS,.directory={dir},.path={"stat-observed"},.mode=R_OK};
    leaf_stats=0;
    assert(!md_inode_metadata(s,&check));
    unsigned access_stats=leaf_stats;
    struct md_fs_request chmod_request=check;
    chmod_request.operation=MD_FS_CHMOD; chmod_request.mode=0644;
    leaf_stats=0;
    assert(!md_inode_metadata(s,&chmod_request));
    if (access_stats!=1 || leaf_stats!=1)
        fprintf(stderr,"native metadata observations: access=%u chmod=%u\n",access_stats,leaf_stats);
    assert(access_stats==1 && leaf_stats==1);
    leaf_stats=0;
    int opened=md_inode_open(s,dir,"stat-observed",O_RDONLY,0);
    assert(opened>=0 && !fstat(opened,&st) && st.st_ino==first.st_ino);
    close(opened);
    unsigned open_stats=leaf_stats;
    struct md_inode_store *writer; assert(!md_inode_store_open(path,0,&writer)); writer->identity=s->identity;
    struct md_fs_request change={.operation=MD_FS_CHOWN,.directory={fd},.attributes={.uid=42,.gid=43}};
    assert(!md_inode_metadata(writer,&change));
    change.operation=MD_FS_CHMOD; change.mode=0400;
    assert(!md_inode_metadata(writer,&change));
    assert(!md_inode_stat(s,dir,"stat-observed",0,&st) && st.st_uid==42 && st.st_gid==43
        && (st.st_mode&07777)==0400 && st.st_size==37 && st.st_ino==first.st_ino);
    assert(!md_inode_symlink(s,"stat-observed",dir,"stat-link"));
    assert(!md_inode_stat(s,dir,"stat-link",0,&st) && st.st_ino==first.st_ino && st.st_uid==42);
    assert(!md_inode_stat(s,dir,"stat-link",AT_SYMLINK_NOFOLLOW,&st) && S_ISLNK(st.st_mode));
    assert(md_inode_stat(s,dir,"stat-observed/",0,&st)==-ENOTDIR);
    struct md_identity user=md_identity_new(1000,1000);
    s->identity=&user;
    leaf_stats=0;
    /* A named private xattr needs a second identity check after capture. */
    assert(md_inode_metadata(s,&check)==-EACCES && leaf_stats==2);
    s->identity=writer->identity;
    change=(struct md_fs_request){.operation=MD_FS_CHMOD,.directory={dir},.mode=0700};
    assert(!md_inode_metadata(writer,&change)); s->identity=&user;
    assert(md_inode_stat(s,-1,"/work/stat-observed",0,&st)==-EACCES);
    s->identity=writer->identity; md_identity_release(&user);
    change.mode=0755; assert(!md_inode_metadata(writer,&change));
    assert(!md_inode_rename(writer,dir,"stat-observed",dir,"stat-old",0));
    assert(md_inode_stat(s,dir,"stat-observed",0,&st)==-ENOENT);
    int replacement=md_inode_create(writer,dir,"stat-observed",0600); assert(replacement>=0);
    assert(!ftruncate(replacement,99));
    assert(!md_inode_stat(s,dir,"stat-observed",0,&st) && st.st_size==99 && st.st_ino!=first.st_ino && st.st_uid==0);
    assert(!md_inode_stat(s,dir,"stat-old",0,&st) && st.st_ino==first.st_ino && st.st_uid==42);
    assert(!md_inode_link(writer,dir,"stat-observed",dir,"stat-alias",0));
    assert(!md_inode_stat(s,dir,"stat-observed",0,&st) && st.st_nlink==2 && st.st_size==99);
    struct mdi_node promoted;
    assert(!mdi_begin(s,0) && !mdi_fd(s,replacement,&promoted) && !mdi_finish(s,0));
    assert(!promoted.native);
    observed_backing=promoted.backing;
    backing_stats=0;
    opened=md_inode_open_object(s,promoted.id,O_RDONLY);
    assert(opened>=0 && !fstat(opened,&st) && st.st_size==99);
    close(opened);
    unsigned object_stats=backing_stats;
    backing_stats=0;
    opened=md_inode_reopen(s,replacement,O_RDONLY,0);
    assert(opened>=0 && !fstat(opened,&st) && st.st_size==99);
    close(opened);
    observed_backing=NULL;
    if (open_stats!=1 || object_stats!=1 || backing_stats)
        fprintf(stderr,"named stat calls: leaf=%u object=%u reopen=%u\n",open_stats,object_stats,backing_stats);
    assert(open_stats==1 && object_stats==1 && !backing_stats);
    assert(!md_inode_unlink(writer,dir,"stat-observed",0));
    assert(md_inode_stat(s,dir,"stat-observed",0,&st)==-ENOENT);
    assert(!md_inode_unlink(writer,dir,"stat-alias",0));
    assert(!md_inode_unlink(writer,dir,"stat-old",0) && !md_inode_unlink(writer,dir,"stat-link",0));
    close(replacement); close(fd); md_inode_store_close(writer);
    puts("PASS stat observation: one leaf lookup, fresh data and foreign metadata/rename/replacement/promotion, symlinks and search permission");
}
static void stat_replacement(struct md_inode_store *s,int dir) {
    int before=md_inode_create(s,dir,"stat-race",0644);
    int after=md_inode_create(s,dir,"race-replacement",0600);
    assert(before>=0 && after>=0 && !ftruncate(after,73));
    replacement_directory=dir;
    assert(md_inode_open(s,dir,"stat-race",O_WRONLY|O_TRUNC,0)==-EIO);
    struct stat retained;
    assert(replacement_directory==-1 && !fstat(after,&retained) && retained.st_size==73);
    assert(!md_inode_unlink(s,dir,"stat-race",0));
    close(before); close(after);
    const unsigned operations[]={MD_FS_CHMOD,MD_FS_CHOWN,MD_FS_UTIMENS};
    for (unsigned i=0;i<sizeof(operations)/sizeof(operations[0]);++i) {
        int old=md_inode_create(s,dir,"stat-race",0644);
        int next=md_inode_create(s,dir,"race-replacement",0600);
        assert(old>=0 && next>=0);
        struct md_fs_request q={.operation=operations[i],
            .directory={dir},.path={"stat-race"},.mode=0400,.attributes={.uid=45,.gid=46,.seconds={1,2}}};
        replacement_directory=dir;
        int r=md_inode_metadata(s,&q);
        assert(replacement_directory==-1 && r==-ESTALE);
        metadata(next,0,0,0600,1);
        struct stat st;
        assert(!fstat(next,&st) && st.st_mtim.tv_sec!=2);
        assert(!md_inode_unlink(s,dir,"stat-race",0));
        close(old); close(next);
    }
    int original=md_inode_create(s,dir,"stat-race",0644);
    int replacement=md_inode_create(s,dir,"race-replacement",0644);
    assert(original>=0 && replacement>=0 && native_node(s,original) && native_node(s,replacement));
    assert(!mdi_native_metadata(0,original,41,42,0640,true));
    assert(!mdi_native_metadata(0,replacement,51,52,0600,true));
    replacement_directory=dir;
    struct stat st,actual;
    assert(md_inode_stat(s,dir,"stat-race",0,&st)==-ESTALE && replacement_directory==-1);
    assert(!fstat(replacement,&actual));
    assert(!md_inode_stat(s,dir,"stat-race",0,&st) && st.st_ino==actual.st_ino
        && st.st_uid==51 && st.st_gid==52 && (st.st_mode&07777)==0600);
    assert(!md_inode_unlink(s,dir,"stat-race",0));
    close(original); close(replacement);
    puts("PASS native metadata race: unpinned lookup rejects replacement between stat and private-attribute capture");
}
static void watched_leaf(struct md_inode_store *s,int dir,const char *path) {
    char name[NAME_MAX+1]; memset(name,'w',NAME_MAX); name[NAME_MAX]=0;
    struct md_inode_store *peer;
    assert(!md_inode_store_open(path,0,&peer)); peer->identity=s->identity;
    int watch=md_inode_watch_create(s,IN_NONBLOCK); assert(watch>=0);
    int other=md_inode_watch_create(s,IN_NONBLOCK); assert(other>=0);
    unsigned mask=IN_MODIFY|IN_DELETE_SELF|IN_MOVE_SELF;
    for (unsigned promote=0;promote<2;++promote) {
        int file=md_inode_create(s,dir,name,0644); assert(file>=0 && native_node(s,file));
        sqlite3_int64 before=sqlite3_total_changes64(s->db);
        int wd=md_inode_watch_add_path(s,watch,dir,name,mask); assert(wd>0);
        int second=md_inode_watch_add(s,other,file,mask); assert(second>0);
        assert(md_inode_watch_add(s,watch,file,mask|IN_MASK_CREATE)==-EEXIST);
        assert(sqlite3_total_changes64(s->db)==before && native_node(s,file));
        assert(!md_inode_rename(peer,dir,name,dir,"renamed-watch",0));
        struct inotify_event events[4];
        if (promote) {
            assert(!md_inode_link(peer,dir,"renamed-watch",dir,"watch-alias",0));
            assert(!native_node(s,file));
        } else assert(!md_inode_unlink(peer,dir,"renamed-watch",0));
        int replacement=md_inode_create(s,dir,name,0644); assert(replacement>=0);
        assert(write(replacement,"r",1)==1); close(replacement);
        assert(write(file,"w",1)==1);
        for (int k=0;k<2;++k) {
            int reader=k ? other : watch,expected=k ? second : wd;
            assert(md_inode_watch_read(s,reader,events,sizeof(events),NULL,NULL)==2*sizeof(*events));
            assert(events[0].wd==expected && events[0].mask==IN_MOVE_SELF);
            assert(events[1].wd==expected && events[1].mask==IN_MODIFY);
        }
        close(file);
        assert(!md_inode_unlink(peer,dir,name,0));
        if (promote) {
            assert(md_inode_watch_add_path(s,watch,dir,"watch-alias",mask)==wd);
            assert(!md_inode_unlink(peer,dir,"watch-alias",0));
            assert(!md_inode_unlink(peer,dir,"renamed-watch",0));
        }
        for (int k=0;k<2;++k) {
            int reader=k ? other : watch,expected=k ? second : wd;
            assert(md_inode_watch_read(s,reader,events,sizeof(events),NULL,NULL)==2*sizeof(*events));
            assert(events[0].wd==expected && events[0].mask==IN_DELETE_SELF);
            assert(events[1].wd==expected && events[1].mask==IN_IGNORED);
        }
    }
    close(other); close(watch); assert(!md_inode_watch_pump(s));
    md_inode_store_close(peer);
    puts("PASS native watches follow rename, open-unlinked IO and independent hardlink promotion");
}
static void hybrid(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    assert(s->native_files);
    assert(!md_inode_mkdir(s,-1,"work",0755));
    int dir=md_inode_open(s,-1,"work",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    struct stat work;
    assert(!md_inode_fstat(s,dir,&work) && work.st_gid==0 && (work.st_mode&07777)==0755);
    watched_leaf(s,dir,path);
    stat_observation(s,dir,path);
    stat_replacement(s,dir);
    stable_source(s,dir);
    int managed=md_inode_create(s,dir,"trusted-metadata",0644); assert(managed>=0 && native_node(s,managed));
    assert(!md_inode_unlink(s,dir,"trusted-metadata",0));
    s->identity=NULL;
    struct md_fs_request trusted={.operation=MD_FS_CHMOD,.directory={managed},.mode=0000};
    assert(!md_inode_metadata(s,&trusted));
    metadata(managed,0,0,0000,0);
    trusted.operation=MD_FS_CHOWN; trusted.attributes.uid=42; trusted.attributes.gid=43;
    assert(!md_inode_metadata(s,&trusted));
    metadata(managed,42,43,0000,0);
    s->identity=&ids; close(managed);
    puts("PASS trusted metadata updates preserve native logical permissions after unlink");
    catalogue_absence(s,dir);
    sqlite3_int64 objects=scalar(s,"SELECT count(*) FROM objects"),names=scalar(s,"SELECT count(*) FROM names");
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    int wd=md_inode_watch_add(s,observer,dir,IN_CREATE|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO); assert(wd>0);
    sqlite3_int64 changes_before=sqlite3_total_changes64(s->db);
    struct md_inode_statistics costs={0};
    md_inode_measure(s,&costs);
    for (unsigned i=0;i<128;++i) {
        int fd=md_inode_create(s,dir,"a",0644); assert(fd>=0 && native_node(s,fd));
        struct stat st; assert(!md_inode_fstat(s,fd,&st) && st.st_uid==0 && (st.st_mode&07777)==0644);
        assert(!md_inode_rename(s,dir,"a",dir,"b",RENAME_NOREPLACE));
        assert(!md_inode_unlink(s,dir,"b",0));
        assert(!md_inode_fstat(s,fd,&st) && !st.st_nlink); close(fd);
    }
    assert(sqlite3_total_changes64(s->db)==changes_before);
    assert(!costs.transaction.calls && !costs.write_admissions && costs.version.calls);
    md_inode_measure(s,NULL);
    assert(scalar(s,"SELECT count(*) FROM objects")==objects && scalar(s,"SELECT count(*) FROM names")==names);
    union { struct inotify_event align; char data[32768]; } events;
    ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL); assert(count>0);
    expect_cycles(events.data,(size_t)count,wd,"a","b",128);
    puts("PASS production native create/rename/unlink: zero catalogue writes, stable detached FD and exact native watch cookies");
    int ordered=md_inode_create(s,dir,"ordered",0644); assert(ordered>=0);
    assert(!md_inode_link(s,dir,"ordered",dir,"ordered-alias",0));
    assert(!md_inode_unlink(s,dir,"ordered",0));
    assert(!md_inode_unlink(s,dir,"ordered-alias",0)); close(ordered);
    count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL); assert(count>0);
    unsigned n=0;
    for (size_t at=0;at<(size_t)count;) {
        struct md_test_watch_event e;
        assert(md_test_watch_next(events.data,(size_t)count,&at,&e));
        assert(n<4 && e.wd==wd && !e.cookie && e.mask==(n<2 ? IN_CREATE : IN_DELETE));
        assert(!strcmp(e.name,n%2 ? "ordered-alias" : "ordered")); ++n;
    }
    assert(n==4);
    puts("PASS native and catalogue events retain mutation order across in-place promotion");
    int moved=md_inode_create(s,dir,"to-legacy",0644); assert(moved>=0 && native_node(s,moved));
    assert(!md_inode_rename(s,dir,"to-legacy",-1,"legacy-leaf",0));
    assert(!native_node(s,moved)); close(moved);
    assert(!md_inode_unlink(s,-1,"legacy-leaf",0));
    int fd=md_inode_create(s,dir,"retained (deleted)",0644); assert(fd>=0 && native_node(s,fd));
    char id[33],later[33],resolved[PATH_MAX]; assert(!md_inode_object_id(s,fd,id));
    assert(!md_inode_rename(s,dir,"retained (deleted)",dir,"moved (deleted)",0));
    assert(!md_inode_path(s,fd,resolved,sizeof(resolved)) && !strcmp(resolved,"/work/moved (deleted)"));
    assert(!md_inode_unlink(s,dir,"moved (deleted)",0));
    int replacement=md_inode_create(s,dir,"moved (deleted)",0644); assert(replacement>=0);
    struct md_fs_request q={.operation=MD_FS_CHOWN,.directory={fd,-1},.attributes={.uid=42,.gid=43}};
    assert(!md_inode_metadata(s,&q));
    q.operation=MD_FS_CHMOD; q.mode=0400; assert(!md_inode_metadata(s,&q));
    struct md_inode_store *cold; assert(!md_inode_store_reconnect(s->lifetime,&cold)); cold->identity=&ids;
    struct stat st; assert(!md_inode_fstat(cold,fd,&st) && !st.st_nlink && st.st_uid==42 && (st.st_mode&07777)==0400);
    assert(!md_inode_fstat(cold,replacement,&st) && st.st_nlink==1 && st.st_uid==0);
    assert(!md_inode_object_id(cold,fd,later) && !strcmp(id,later));
    assert(!md_inode_path(cold,fd,resolved,sizeof(resolved)) && !strcmp(resolved,"/work/moved (deleted) (deleted)"));
    md_inode_store_close(cold); close(fd); close(replacement);
    puts("PASS cold native descriptor discovery preserves renamed/deleted names, ownership and replacement isolation");
    int regular=md_inode_create(s,dir,"regular",0644); assert(regular>=0);
    assert(!md_inode_symlink(s,"regular",dir,"link"));
    int duplicate=dup(dir); assert(duplicate>=0);
    char data[64]; assert(md_inode_getdents_deliver(s,dir,data,sizeof(data),reject_delivery,NULL)==-EFAULT);
    assert(lseek(duplicate,0,SEEK_CUR)==0);
    assert(!md_inode_store_reconnect(s->lifetime,&cold)); cold->identity=&ids;
    unsigned found=0;
    while ((count=md_inode_getdents(cold,duplicate,data,sizeof(data)))>0) {
        assert((size_t)count<=sizeof(data));
        for (size_t at=0;at<(size_t)count;) {
            struct md_directory_entry entry;
            const char *name=md_test_directory_record(data+at,(size_t)count-at,&entry); assert(name);
            at+=entry.size;
            unsigned bit=!strcmp(name,".") ? 1 : !strcmp(name,"..") ? 2 : !strcmp(name,"link") ? 4
                : !strcmp(name,"regular") ? 8 : !strcmp(name,"moved (deleted)") ? 16 : 0;
            assert(bit && !(found&bit)); found|=bit;
        }
    }
    if (count || found!=31) fprintf(stderr,"hybrid readdir: result=%zd found=%u offset=%lld\n",count,found,(long long)lseek(duplicate,0,SEEK_CUR));
    assert(!count && found==31); close(duplicate); md_inode_store_close(cold);
    assert(md_inode_unlink(s,-1,"work",AT_REMOVEDIR)==-ENOTEMPTY);
    puts("PASS mixed directory enumeration: small buffers, rejected delivery, dup and cold shared cursor");
    assert(!md_inode_object_id(s,regular,id));
    struct { uint32_t version; struct md_acl_entry entries[5]; } acl={.version=2,.entries={
        {MD_ACL_USER_OBJ,6,UINT32_MAX},{MD_ACL_USER,4,1000},{MD_ACL_GROUP_OBJ,0,UINT32_MAX},
        {MD_ACL_MASK,4,UINT32_MAX},{MD_ACL_OTHER,0,UINT32_MAX}}};
    q=(struct md_fs_request){.operation=MD_FS_SETACL,.directory={regular,-1},.mode=MD_ACL_ACCESS,
        .value=&acl,.value_size=sizeof(acl),.capacity=sizeof(acl)};
    struct md_fs_result result={0}; md_inode_acl(s,&q,&result,NULL); assert(!result.error);
    assert(!mdi_begin(s,1)); struct mdi_node node; assert(!mdi_fd(s,regular,&node));
    assert(!mdi_xattr_virtual_set(s,&node,"user.overlay.whiteout","y",1)); assert(!mdi_finish(s,0));
    assert(!md_inode_link(s,dir,"regular",dir,"alias",0));
    assert(!native_node(s,regular)); assert(!md_inode_object_id(s,regular,later) && !strcmp(id,later));
    assert(!md_inode_fstat(s,regular,&st) && st.st_nlink==2);
    assert(!mdi_begin(s,0)); assert(!mdi_fd(s,regular,&node)); assert(node.acl_mask==MD_ACL_ACCESS);
    char value; assert(mdi_xattr_get(s,&node,"user.overlay.whiteout",&value,1)==1 && value=='y');
    assert(!mdi_finish(s,0));
    puts("PASS promotion preserves native identity, ACL and overlay attributes across virtual hardlinks");
    pinned_rule(s,dir);
    delayed_readiness(s,dir);
    creation_events(s,dir);
    user_leaves(s);
    close(regular); close(observer); close(dir); md_inode_store_close(s); md_identity_release(&ids);
}
static void kill_birth(enum md_inode_checkpoint point,void *context) {
    if (point==*(enum md_inode_checkpoint *)context) { kill(getpid(),SIGKILL); _exit(99); }
}
static void block_birth_marker(enum md_inode_checkpoint point,void *context) {
    if (point!=MD_NAMESPACE_STAGED) return;
    struct md_inode_store *s=context;
    assert(s->event_sequence>0);
    char name[64]; test_format(name,sizeof(name),"events.%" PRId64,(int64_t)s->event_sequence);
    assert(!mkdirat(s->lifetime->root,name,0700));
}
static void birth_substitution(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    assert(!md_inode_mkdir(s,-1,"physical",0700));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    assert(!md_inode_mkdir(s,-1,"virtual",0700));
    const char *parents[]={"physical","virtual"};
    enum { CANCEL, COMMIT, PREPARE, DIRECT };
    for (unsigned i=0;i<2;++i) {
        int dir=md_inode_open(s,-1,parents[i],O_RDONLY|O_DIRECTORY,0);
        struct mdi_node parent;
        assert(dir>=0 && !mdi_fd(s,dir,&parent) && (parent.mode<0)==!i);
        unsigned before=md_test_open_fds();
        struct md_inode_birth *pending=NULL;
        int kept=md_inode_plan_open(s,dir,"retry",O_CREAT|O_RDWR,0600,0,
            &(struct md_open_completion){0},1,&pending);
        assert(kept>=0 && pending);
        int staging=i ? s->lifetime->root : s->objects;
        stale_directory=staging;
        assert(md_inode_birth_discard(&pending)==-ESTALE && pending && stale_directory<0);
        assert(!md_inode_birth_discard(&pending) && !pending);
        struct stat discarded;
        assert(!fstat(kept,&discarded) && !discarded.st_nlink);
        close(kept);
        for (unsigned op=CANCEL;op<=(i ? DIRECT : PREPARE);++op) {
            char name[16]; test_format(name,sizeof(name),"born-%u",op);
            int other=openat(staging,"replacement",O_RDWR|O_EXCL|O_CREAT|O_CLOEXEC,0600);
            assert(other>=0 && write(other,"other",5)==5);
            if (op>=PREPARE) swap_after_sync=staging;
            struct md_inode_birth *birth=NULL;
            struct md_open_completion plan;
            int pin=op==DIRECT ? md_inode_create(s,dir,name,0400)
                : md_inode_plan_open(s,dir,name,O_CREAT|O_EXCL|O_RDWR,op==PREPARE ? 0400 : 0600,0,&plan,1,&birth);
            assert(swap_after_sync<0);
            if (op>=PREPARE) {
                assert(pin==-ESTALE && !birth);
            } else {
                assert(pin>=0 && birth && plan.kind==MD_OPEN_PLAN);
                int data=md_open_pinned(pin,O_RDWR);
                assert(data>=0 && write(data,"mine",4)==4);
                replace_stage(staging,pin,op==COMMIT);
                if (op==COMMIT) assert(md_inode_birth_commit(&birth)==-ESTALE && birth);
                close(data);
                assert(!md_inode_birth_discard(&birth) && !birth);
                struct stat retained;
                assert(!fstat(pin,&retained) && retained.st_size==4 && retained.st_nlink==(op==COMMIT));
                assert(md_fd_identity_same(plan.backing,md_fd_identity(&retained)));
                if (op==COMMIT) assert(!unlinkat(staging,"retained",0));
                close(pin);
            }
            struct stat st,original;
            assert(md_inode_stat(s,dir,name,AT_SYMLINK_NOFOLLOW,&st)==-ENOENT);
            assert(!fstat(other,&original));
            assert(!fstatat(staging,swapped_name,&st,AT_SYMLINK_NOFOLLOW));
            assert(md_fd_identity_same(md_fd_identity(&st),md_fd_identity(&original)));
            char bytes[5];
            assert(st.st_size==5 && pread(other,bytes,5,0)==5 && !memcmp(bytes,"other",5));
            assert(!unlinkat(staging,swapped_name,0));
            close(other);
        }
        assert(md_test_open_fds()==before);
        close(dir);
    }
    struct md_inode_birth *lost=NULL;
    int pin=md_inode_plan_open(s,-1,"virtual/lost",O_CREAT|O_EXCL|O_RDWR,0,0,
        &(struct md_open_completion){0},1,&lost);
    assert(pin>=0 && lost);
    md_inode_birth_forget(&lost);
    close(pin);
    md_inode_store_close(s);
    struct md_inode_audit audit;
    assert(!md_inode_store_open(path,0,&s));
    assert(!md_inode_audit(s,&audit) && audit.untracked==1);
    md_inode_store_close(s);
    assert(!md_inode_store_open_exclusive(path,&s));
    assert(!md_inode_audit(s,&audit) && !audit.untracked);
    md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS staged identity: protect replacements and reclaim an abandoned private file exclusively");
}
static void catalogue_births(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open(path,1,&s));
    assert(!md_inode_mkdir(s,-1,"host",0700));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    int dir=md_inode_open(s,-1,"host",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    struct mdi_node parent; assert(!mdi_fd(s,dir,&parent) && parent.mode<0);
    for (unsigned attempt=0;attempt<3;++attempt) {
        struct md_inode_birth *birth=NULL;
        reset();
        int pin=md_inode_plan_open(s,dir,"prepared",O_CREAT|O_EXCL|O_RDWR,0400,0,&(struct md_open_completion){0},1,&birth);
        assert(pin>=0 && birth && syncs==1);
        struct stat st; assert(md_inode_stat(s,dir,"prepared",0,&st)==-ENOENT);
        if (!attempt) { assert(!md_inode_birth_discard(&birth) && !birth); close(pin); continue; }
        char proc[64]; test_format(proc,sizeof(proc),"/proc/self/fd/%d",pin);
        int fd=open(proc,O_RDWR|O_CLOEXEC); assert(fd>=0 && write(fd,"body",4)==4);
        if (attempt==2) {
            int competing=md_inode_create(s,dir,"prepared",0644); assert(competing>=0); close(competing);
            assert(md_inode_birth_commit(&birth)==-EEXIST && birth && !md_inode_birth_discard(&birth));
        } else {
            assert(!md_inode_birth_commit(&birth) && !birth && !native_node(s,fd));
            assert(!md_inode_fstat(s,fd,&st) && st.st_uid==0 && (st.st_mode&07777)==0400 && st.st_size==4);
            assert(!md_inode_link(s,dir,"prepared",dir,"alias",0));
            assert(!md_inode_unlink(s,dir,"alias",0));
        }
        assert(!md_inode_unlink(s,dir,"prepared",0));
        close(fd); close(pin);
    }
    assert(!mdi_fd(s,dir,&parent) && parent.mode<0);
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    assert(md_inode_watch_add(s,observer,dir,IN_CREATE)>0);
    struct md_inode_birth *birth=NULL;
    int pin=md_inode_plan_open(s,dir,"marker-failure",O_CREAT|O_EXCL|O_RDWR,0600,0,&(struct md_open_completion){0},1,&birth);
    assert(pin>=0 && birth);
    md_inode_observe(s,block_birth_marker,s);
    int result=md_inode_birth_commit(&birth);
    assert(result<0 && !birth);
    md_inode_observe(s,NULL,NULL);
    char marker[64]; test_format(marker,sizeof(marker),"events.%" PRId64,(int64_t)s->event_sequence);
    assert(!unlinkat(s->lifetime->root,marker,AT_REMOVEDIR));
    struct stat published; assert(!md_inode_stat(s,dir,"marker-failure",0,&published));
    assert(!md_inode_unlink(s,dir,"marker-failure",0));
    close(pin); close(observer);
    close(dir); md_inode_store_close(s);
    const enum md_inode_checkpoint points[]={MD_NAMESPACE_STAGED,MD_NAMESPACE_COMMITTED};
    for (unsigned i=0;i<2;++i) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!md_inode_store_open(path,0,&s)); s->identity=&ids;
            struct md_inode_birth *birth=NULL;
            int pin=md_inode_plan_open(s,-1,"host/crash",O_CREAT|O_EXCL|O_RDWR,0640,0,&(struct md_open_completion){0},1,&birth);
            assert(pin>=0 && birth);
            enum md_inode_checkpoint point=points[i]; md_inode_observe(s,kill_birth,&point);
            md_inode_birth_commit(&birth); _exit(99);
        }
        int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        assert(!md_inode_store_open(path,0,&s)); s->identity=&ids;
        struct stat st;
        assert(md_inode_stat(s,-1,"host/crash",0,&st)==(i ? 0 : -ENOENT));
        if (i) { assert(st.st_uid==0 && (st.st_mode&07777)==0640); assert(!md_inode_unlink(s,-1,"host/crash",0)); }
        md_inode_store_close(s);
    }
    md_identity_release(&ids);
    puts("PASS catalogue birth ownership: unpublished discard/conflict, unchanged host parent, hardlinks, post-commit error and crash before/after commit");
}
static void contents(struct md_inode_store *s,const char *path,const char *text) {
    int fd=md_inode_open(s,-1,path,O_RDONLY,0); assert(fd>=0);
    char data[32]; assert(read(fd,data,sizeof(data))==(ssize_t)strlen(text) && !memcmp(data,text,strlen(text)));
    close(fd);
}
static int count_sql_work(void *data) {
    ++*(unsigned *)data;
    return 0;
}
static void materialization_cost(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    unsigned work[2]={0},created=0;
    for (unsigned pass=0;pass<2;++pass) {
        unsigned count=pass ? 128 : 32;
        for (;created<count;++created) {
            char name[32]; test_format(name,sizeof(name),"directory-%u",created);
            assert(!md_inode_mkdir(s,-1,name,0755));
        }
        assert(!mdi_begin(s,1));
        sqlite3_progress_handler(s->db,1,count_sql_work,&work[pass]);
        assert(!mdi_leaf_materialize(s));
        sqlite3_progress_handler(s->db,0,NULL,NULL);
        assert(!mdi_commit(s,0));
    }
    /* Count VM work, not elapsed time: four times the directories must not
     * cause a full scope scan and sort for each next directory. */
    printf("materialization SQL work: 32=%u 128=%u steps\n",work[0],work[1]);
    assert(work[0] && work[1]<=work[0]*6);
    md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS directory materialization SQL work grows linearly");
}
static void suffix_boundary(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity admin=md_identity_new(0,0); s->identity=&admin;
    assert(!md_inode_mkdir(s,-1,"work",0755));
    assert(!md_inode_mkdir(s,-1,"work/a",0755) && !md_inode_mkdir(s,-1,"work/a/b",0755));
    int a=md_inode_open(s,-1,"work/a",O_PATH|O_DIRECTORY,0);
    int b=md_inode_open(s,a,"b",O_PATH|O_DIRECTORY,0);
    assert(a>=0 && b>=0 && native_node(s,a) && native_node(s,b));
    char name[NAME_MAX+1]={0},full[NAME_MAX+16],before[33],after[33];
    assert(!md_inode_object_id(s,b,before));
    memset(name,'x',NAME_MAX-2);
    int fd=md_inode_create(s,b,name,0644);
    assert(fd>=0 && native_node(s,fd));
    assert(!native_node(s,a) && native_node(s,b));
    assert(!md_inode_object_id(s,b,after) && !strcmp(before,after));
    snprintf(full,sizeof(full),"/work/a/b/%s",name);
    struct stat expected,st;
    assert(!md_inode_fstat(s,fd,&expected) && !md_inode_stat(s,-1,full,0,&st) && st.st_ino==expected.st_ino);
    memset(name,'y',NAME_MAX);
    assert(!md_inode_mkdir(s,b,name,0755) && !native_node(s,b));
    int dir=md_inode_open(s,b,name,O_PATH|O_DIRECTORY,0);
    assert(dir>=0 && native_node(s,dir) && native_node(s,fd));
    assert(!md_inode_stat(s,-1,full,0,&st) && st.st_ino==expected.st_ino);
    close(a); close(b); close(dir); close(fd); md_inode_store_close(s); md_identity_release(&admin);
    puts("PASS native suffix limit moves only required ancestors across retained directory handles");
}
static void directory_route(const char *path) {
    struct md_inode_store *s,*peer;
    assert(!md_inode_store_open(path,1,&s) && !md_inode_store_open(path,0,&peer));
    struct md_identity admin=md_identity_new(0,0);
    s->identity=peer->identity=&admin;
    assert(!md_inode_mkdir(s,-1,"work",0755));
    assert(!md_inode_mkdir(s,-1,"work/a",0755) && !md_inode_mkdir(s,-1,"work/a/stat-observed",0755));
    int parent=md_inode_open(s,-1,"work/a",O_PATH|O_DIRECTORY,0);
    int held=md_inode_open(s,parent,"stat-observed",O_RDONLY|O_DIRECTORY,0);
    int fd=md_inode_create(s,held,"file",0644);
    assert(parent>=0 && held>=0 && fd>=0 && native_node(s,held));
    struct stat expected,st;
    assert(!md_inode_fstat(s,fd,&expected) && !close(fd));
    assert(!md_inode_stat(s,held,"file",0,&st) && st.st_ino==expected.st_ino);
    char page[64];
    leaf_stats=0;
    assert(md_inode_getdents(s,held,page,sizeof(page))>0);
    assert(!md_inode_stat(s,held,"file",0,&st) && st.st_ino==expected.st_ino);
    assert(!leaf_stats);
    assert(!md_inode_rename(peer,-1,"work/a",-1,"work/b",0));
    assert(!md_inode_mkdir(peer,-1,"work/a",0755) && !md_inode_mkdir(peer,-1,"work/a/stat-observed",0755));
    int replacement=md_inode_create(peer,-1,"work/a/stat-observed/file",0644);
    assert(replacement>=0 && !close(replacement));
    assert(!md_inode_stat(s,held,"file",0,&st) && st.st_ino==expected.st_ino);
    char id[33];
    assert(!md_inode_root_id(s,parent,id) && native_node(s,held));
    assert(!md_inode_stat(s,held,"file",0,&st) && st.st_ino==expected.st_ino);
    assert(!md_inode_unlink(peer,held,"file",0));
    assert(!md_inode_unlink(peer,parent,"stat-observed",AT_REMOVEDIR));
    assert(!md_inode_fstat(s,held,&st) && !st.st_nlink);
    close(held); close(parent);
    md_inode_store_close(peer); md_inode_store_close(s); md_identity_release(&admin);
    puts("PASS verified dirfd route across peer replacement, ancestor promotion and unlink");
}
static void removed_parent(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity admin=md_identity_new(0,0);
    s->identity=&admin;
    assert(!md_inode_mkdir(s,-1,"work",0755));
    assert(!md_inode_mkdir(s,-1,"work/p",0755) && !md_inode_mkdir(s,-1,"work/p/c",0755));
    int parent=md_inode_open(s,-1,"work/p",O_PATH|O_DIRECTORY,0);
    int child=md_inode_open(s,parent,"c",O_PATH|O_DIRECTORY,0);
    assert(parent>=0 && child>=0 && native_node(s,parent) && native_node(s,child));
    assert(!md_inode_unlink(s,parent,"c",AT_REMOVEDIR));
    struct stat expected,actual,physical,root;
    assert(!md_inode_stat(s,-1,"work",0,&root));
    unsigned slots=md_test_open_fds();
    for (int removed=0;removed<2;++removed) {
        if (removed) {
            assert(!md_inode_unlink(s,-1,"work/p",AT_REMOVEDIR));
            assert(!md_inode_mkdir(s,-1,"work/p",0755));
        }
        assert(!md_inode_fstat(s,parent,&expected));
        assert(!fstatat(child,"..",&physical,0));
        assert(physical.st_ino==expected.st_ino && (physical.st_nlink==0)==removed);
        assert(!md_inode_stat(s,child,"..",0,&actual));
        assert(actual.st_ino==expected.st_ino && actual.st_nlink==expected.st_nlink);
        assert(!md_inode_stat(s,child,"../..",0,&actual) && actual.st_ino==root.st_ino);
        int opened=md_inode_open(s,child,"..",O_PATH|O_DIRECTORY,0);
        assert(opened>=0 && !md_inode_fstat(s,opened,&actual) && actual.st_ino==expected.st_ino);
        assert(!close(opened) && md_test_open_fds()==slots);
    }
    assert(!md_inode_operation_window_begin(s) && !md_inode_read_scope_begin(s));
    struct mdi_node outer;
    assert(!mdi_walk_node(s,child,"..",MDI_FOLLOW,&outer,NULL));
    struct md_test_fd_capacity limit=md_test_fd_slots(6);
    for (unsigned i=0;i<16;++i) {
        assert(!md_inode_stat(s,child,"../..",0,&actual) && actual.st_ino==root.st_ino);
        assert(md_inode_stat(s,child,"../missing",0,&actual)==-ENOENT);
    }
    md_test_fd_restore(limit);
    assert(!mdi_stat(s,&outer,&actual) && actual.st_ino==expected.st_ino);
    assert(!md_inode_read_scope_end(s) && md_test_open_fds()==slots);
    assert(!md_inode_operation_window_end(s));
    close(parent); close(child); md_inode_store_close(s); md_identity_release(&admin);
    puts("PASS removed native directory retains its actual parent across removal and pathname reuse");
}
static void check_relative_access(struct md_inode_store *s,int dir,int expected) {
    struct stat st;
    assert(!s->directory_pins && !fstat(dir,&st));
    struct mdi_directory_pins pins={.count=1,.entries={{dir,st.st_dev,st.st_ino}}};
    for (int pinned=0;pinned<2;++pinned) {
        s->directory_pins=pinned ? &pins : NULL;
        directory_stats=0;
        observed_directory=dir;
        int r=md_inode_stat(s,dir,"nested/file",0,&st);
        observed_directory=-1;
        s->directory_pins=NULL;
        assert(r==expected && directory_stats==1);
    }
}
static void check_removal_order(struct md_inode_store *s,int dir,int denied) {
    assert(md_inode_unlink(s,dir,"nested",AT_REMOVEDIR)==(denied ? denied : -ENOTEMPTY));
    assert(md_inode_unlink(s,dir,"nested",0)==(denied ? denied : -EISDIR));
    assert(md_inode_unlink(s,dir,"plain",AT_REMOVEDIR)==(denied ? denied : -ENOTDIR));
    assert(md_inode_rename(s,dir,"plain",dir,"nested",0)==(denied ? denied : -EISDIR));
    assert(md_inode_rename(s,dir,"nested",dir,"plain",0)==(denied ? denied : -ENOTDIR));
    assert(md_inode_rename(s,dir,"nested",dir,"nested/child",0)==-EINVAL);
    assert(md_inode_rename(s,dir,"nested/file",dir,"nested",0)==-ENOTEMPTY);
    assert(md_inode_rename(s,dir,"nested/file",dir,"nested",RENAME_EXCHANGE)==-EINVAL);
}
static void directory_mode(const char *path) {
    struct md_inode_store *s,*peer;
    assert(!md_inode_store_open(path,1,&s) && !md_inode_store_open(path,0,&peer));
    struct md_identity admin=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&admin; peer->identity=&user;
    int root=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0);
    assert(root>=0 && !md_inode_import_metadata(s,root,0,0,0755) && !close(root));
    assert(!md_inode_mkdir(s,-1,"work",0755));
    assert(!md_inode_mkdir(s,-1,"work/d",0755) && !md_inode_mkdir(s,-1,"work/d/nested",0755));
    int held=md_inode_open(s,-1,"work/d",O_PATH|O_DIRECTORY,0);
    int fd=md_inode_create(s,held,"nested/file",0644);
    assert(held>=0 && fd>=0 && native_node(s,held));
    int temp=md_inode_create(s,held,"stage",0644);
    assert(temp>=0 && !close(temp));
    directory_stats=0;
    observed_directory=held;
    assert(!md_inode_unlink(s,held,"stage",0));
    observed_directory=-1;
    assert(directory_stats==1);
    temp=md_inode_create(s,held,"plain",0644);
    assert(temp>=0 && !close(temp));
    check_removal_order(peer,held,-EACCES);
    struct stat expected,st;
    assert(!md_inode_fstat(s,held,&expected));
    const char *name="work/d/nested/file";
    assert(!md_inode_stat(peer,-1,name,0,&st) && !md_inode_stat(peer,-1,name,0,&st));
    check_relative_access(peer,held,0);
    sqlite3_int64 changed=sqlite3_total_changes64(s->db);
    struct md_fs_request q={.operation=MD_FS_CHMOD,.directory={held,-1},.mode=0700};
    assert(!md_inode_metadata(s,&q));
    assert(md_inode_stat(peer,-1,name,0,&st)==-EACCES);
    check_relative_access(peer,held,-EACCES);
    assert(native_node(s,held) && sqlite3_total_changes64(s->db)==changed);
    q.directory[0]=-1; q.path[0]="work/d"; q.mode=0711;
    assert(!md_inode_metadata(s,&q) && !md_inode_stat(peer,-1,name,0,&st));
    check_relative_access(peer,held,0);
    assert(!md_inode_fstat(peer,held,&st) && (st.st_mode&07777)==0711 && st.st_ino==expected.st_ino);
    assert(!md_inode_import_metadata(s,held,0,0,0700));
    assert(md_inode_stat(peer,-1,name,0,&st)==-EACCES);
    check_relative_access(peer,held,-EACCES);
    assert(native_node(s,held) && sqlite3_total_changes64(s->db)==changed);
    q.mode=0555;
    assert(!md_inode_metadata(s,&q) && !native_node(s,held) && !md_inode_stat(peer,-1,name,0,&st));
    assert(!md_inode_fstat(peer,held,&st) && (st.st_mode&07777)==0555 && st.st_ino==expected.st_ino);
    int nested=md_inode_open(s,held,"nested",O_PATH|O_DIRECTORY,0);
    char id[33];
    assert(nested>=0 && !md_inode_root_id(s,nested,id) && !close(nested));
    check_removal_order(peer,held,-EACCES);
    q.mode=01777;
    assert(!md_inode_metadata(s,&q));
    check_removal_order(peer,held,-EPERM);
    q.mode=0777;
    assert(!md_inode_metadata(s,&q));
    check_removal_order(peer,held,0);
    close(fd); close(held); md_inode_store_close(s); md_inode_store_close(peer);
    md_identity_release(&admin); md_identity_release(&user);
    puts("PASS native chmod and peer permission invalidation before mandatory directory publication");
}
static void backing_metadata(const char *path) {
    struct md_inode_store *s,*peer;
    assert(!md_inode_store_open(path,1,&s) && !md_inode_store_open(path,0,&peer));
    struct md_identity owner=md_identity_new(0,0);
    int root=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0);
    assert(root>=0 && !md_inode_import_metadata(s,root,0,0,0755));
    close(root);
    s->identity=peer->identity=&owner;
    int fd=md_inode_create(s,-1,"file",0644);
    assert(fd>=0 && native_node(s,fd));
    struct md_fs_request times={.operation=MD_FS_UTIMENS,.directory={fd,-1},
        .attributes={.seconds={123,456},.nanos={78,90}}};
    struct md_fs_request attr={.operation=MD_FS_XATTR,.directory={-1,-1},
        .path={"file","user.sample"},.mode=MD_FS_XATTR_SET,.value="a",.value_size=1};
    struct md_fs_result result={0};
    for (unsigned promoted=0;promoted<2;++promoted) {
        if (promoted) assert(!md_inode_link(peer,-1,"file",-1,"alias",0));
        assert(native_node(s,fd)==!promoted);
        assert(!md_inode_read_scope_begin(s));
        assert(md_inode_metadata(s,&times)==-EDEADLK);
        assert(md_inode_metadata(s,&(struct md_fs_request){.operation=MD_FS_CHMOD,
            .directory={fd,-1},.mode=0600})==-EDEADLK);
        assert(md_inode_capability(s,&(struct md_fs_request){.operation=MD_FS_REMOVECAP,
            .directory={fd,-1}},NULL,0)==-EDEADLK);
        md_inode_acl(s,&(struct md_fs_request){.operation=MD_FS_REMOVEACL,
            .directory={fd,-1},.mode=MD_ACL_ACCESS},&result,NULL);
        assert(result.error==-EDEADLK);
        md_inode_xattr(s,&attr,&result,NULL);
        assert(result.error==-EDEADLK);
        assert(md_inode_create(s,-1,"new",0600)==-EDEADLK);
        assert(md_inode_mkdir(s,-1,"dir",0700)==-EDEADLK);
        assert(md_inode_rename(s,-1,"file",-1,"other",0)==-EDEADLK);
        assert(md_inode_unlink(s,-1,"file",0)==-EDEADLK);
        assert(!md_inode_read_scope_end(s));
        struct stat st;
        assert(!md_inode_stat(peer,-1,"file",0,&st) && (st.st_mode&0777)==0644);
        assert(st.st_mtim.tv_sec!=times.attributes.seconds[1]);
        assert(fgetxattr(fd,"user.sample",NULL,0)<0 && errno==ENODATA);
        struct md_inode_statistics cost={0};
        md_inode_measure(s,&cost);
        assert(!md_inode_metadata(s,&times));
        md_inode_xattr(s,&attr,&result,NULL);
        char byte;
        assert(!result.error && fgetxattr(fd,"user.sample",&byte,1)==1 && byte=='a');
        struct md_fs_request remove={.operation=MD_FS_XATTR_OBJECT,.directory={fd,-1},
            .path={NULL,"user.sample"},.mode=MD_FS_XATTR_REMOVE};
        md_inode_xattr(s,&remove,&result,NULL);
        assert(!result.error && fgetxattr(fd,"user.sample",&byte,1)<0 && errno==ENODATA);
        assert(!cost.write_admissions && !cost.transaction.calls);
        md_inode_measure(s,NULL);
        assert(!md_inode_stat(peer,-1,promoted ? "alias":"file",0,&st));
        assert(st.st_mtim.tv_sec==times.attributes.seconds[1] && st.st_mtim.tv_nsec==90);
        ++times.attributes.seconds[1];
    }
    int watch=md_inode_watch_create(peer,IN_NONBLOCK); assert(watch>=0);
    int wd=md_inode_watch_add(peer,watch,fd,IN_ATTRIB); assert(wd>0);
    times.directory[0]=-1; times.path[0]="alias";
    struct md_inode_statistics cost={0};
    md_inode_measure(s,&cost);
    for (unsigned i=0;i<2;++i) {
        if (!i) assert(!md_inode_metadata(s,&times));
        else { md_inode_xattr(s,&attr,&result,NULL); assert(!result.error); }
        struct inotify_event event[2];
        assert(md_inode_watch_read(peer,watch,event,sizeof(event),NULL,NULL)==sizeof(*event));
        assert(event->wd==wd && event->mask==IN_ATTRIB);
    }
    assert(cost.write_admissions==2);
    md_inode_measure(s,NULL);
    close(watch); close(fd);
    md_inode_store_close(peer); md_inode_store_close(s); md_identity_release(&owner);
    puts("PASS physical attributes respect read scopes and admit catalogue writes only for observers");
}
static void symlink_metadata(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    int root=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0);
    assert(root>=0 && !md_inode_import_metadata(s,root,0,0,0755));
    close(root);
    assert(!md_inode_mkdir(s,-1,"d",0755));
    int dir=md_inode_open(s,-1,"d",O_PATH|O_DIRECTORY,0);
    int file=md_inode_create(s,dir,"target",0644);
    struct stat target,link,st;
    assert(dir>=0 && file>=0 && !md_inode_fstat(s,file,&target));
    assert(!md_inode_symlink(s,"target",dir,"link") && !md_inode_stat(s,dir,"link",AT_SYMLINK_NOFOLLOW,&link));
    assert(S_ISLNK(link.st_mode) && native_node(s,dir));
    struct md_fs_request q={.directory={dir},.path={"link"},.flags=AT_SYMLINK_NOFOLLOW,
        .operation=MD_FS_UTIMENS,.attributes={.seconds={123,456},.nanos={78,90}}};
    for (int i=0;i<2;++i) {
        if (i) assert(!md_inode_unlink(s,dir,"target",0));
        q.attributes.seconds[1]+=i;
        assert(!md_inode_metadata(s,&q));
        assert(!md_inode_stat(s,dir,"link",AT_SYMLINK_NOFOLLOW,&st) && st.st_ino==link.st_ino);
        assert(st.st_mtim.tv_sec==456+i && st.st_mtim.tv_nsec==90 && native_node(s,dir));
        assert(!md_inode_fstat(s,file,&st) && st.st_mtim.tv_sec==target.st_mtim.tv_sec &&
            st.st_mtim.tv_nsec==target.st_mtim.tv_nsec);
    }
    q.operation=MD_FS_CHOWN; q.attributes.uid=21; q.attributes.gid=42;
    assert(!md_inode_metadata(s,&q));
    assert(!md_inode_stat(s,dir,"link",AT_SYMLINK_NOFOLLOW,&st) && st.st_ino==link.st_ino &&
        S_ISLNK(st.st_mode) && st.st_uid==21 && st.st_gid==42 && st.st_mtim.tv_sec==457);
    assert(md_inode_stat(s,dir,"link",0,&st)==-ENOENT);
    close(dir); close(file); md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS nofollow timestamps and ownership retain the symlink, including a dangling target");
}
static void tree_special(const char *path,int runtime) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    int root=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0);
    assert(root>=0 && !md_inode_import_metadata(s,root,0,0,0755));
    close(root);
    assert(!md_inode_mkdir(s,-1,"dev",0755));
    int dir=md_inode_open(s,-1,"dev",O_PATH|O_DIRECTORY,0);
    assert(dir>=0 && native_node(s,dir));
    char before[33],after[33];
    assert(!md_inode_object_id(s,dir,before));
    struct stat st;
    if (runtime) {
        assert(!md_inode_runtime_prepare(s));
        assert(!md_inode_stat(s,dir,"shm",0,&st) && S_ISDIR(st.st_mode) && (st.st_mode&07777)==01777);
        assert(!md_inode_runtime_prepare(s));
    } else {
        assert(!md_inode_rename(s,-1,"dev",-1,"ipc",0) && native_node(s,dir));
        int sock=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
        struct sockaddr_un bound;
        assert(sock>=0 && !md_inode_socket_bind(s,dir,"attach","/ipc/attach",0600,sock,&bound));
        assert(!md_inode_stat(s,-1,"ipc/attach",0,&st) && S_ISSOCK(st.st_mode));
        char address[sizeof(bound.sun_path)];
        assert(!md_inode_socket_address(s,dir,"attach",address,sizeof(address)));
        assert(!strcmp(address,bound.sun_path+1));
        assert(!md_inode_unlink(s,dir,"attach",0)); close(sock);
    }
    assert(!native_node(s,dir) && !md_inode_object_id(s,dir,after) && !strcmp(before,after));
    close(dir); s->identity=NULL; md_identity_release(&ids); md_inode_store_close(s);
    puts("PASS runtime and IPC child allocation retain the native parent ID");
}
static void tree_policy(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    assert(!md_inode_mkdir(s,-1,"work",0755));
    assert(!md_inode_mkdir(s,-1,"work/allowed",0755));
    assert(!md_inode_mkdir(s,-1,"work/allowed/nested",0755));
    int parent=md_inode_open(s,-1,"work/allowed",O_PATH|O_DIRECTORY,0);
    int dir=md_inode_open(s,parent,"nested",O_PATH|O_DIRECTORY,0);
    int file=md_inode_create(s,dir,"file",0644);
    int outside=md_inode_create(s,-1,"work/outside",0644);
    assert(file>=0 && outside>=0 && native_node(s,parent) && native_node(s,dir));
    struct md_landlock_key key={.store=s->lifetime};
    assert(!md_inode_object_id(s,parent,key.object));
    struct md_landlock_ruleset *rules=md_landlock_ruleset_new(MD_LL_FILE); assert(rules);
    assert(!md_landlock_rule_add(rules,&key,MD_LL_READ_FILE,parent));
    struct md_landlock_policy *policy=md_landlock_restrict(NULL,rules); assert(policy);
    md_landlock_ruleset_release(rules);
    for (unsigned step=0;step<3;++step) {
        if (step) {
            int current=step==1 ? parent : dir;
            assert(!md_inode_metadata(s,&(struct md_fs_request){.operation=MD_FS_CHMOD,
                .directory={current,-1},.mode=0711}));
            char anchor[33];
            assert(native_node(s,current) && !md_inode_root_id(s,current,anchor) && !native_node(s,current));
        }
        s->landlock=policy;
        int opened=md_inode_open(s,-1,"work/allowed/nested/file",O_RDONLY,0);
        assert(opened>=0 && !close(opened));
        assert(md_inode_open(s,dir,"file",O_WRONLY,0)==-EACCES);
        assert(md_inode_open(s,-1,"work/outside",O_RDONLY,0)==-EACCES);
        assert(!md_inode_snapshot_access(s,file,O_RDONLY));
        struct md_landlock_scope scope={0};
        s->landlock_scope=&scope;
        assert(!md_inode_object_id(s,dir,scope.root));
        assert(md_inode_open(s,dir,"file",O_RDONLY,0)==-EACCES);
        assert(md_inode_snapshot_access(s,file,O_RDONLY)==-EACCES);
        struct mdi_node target;
        assert(!mdi_begin(s,0) && !mdi_fd(s,dir,&target));
        assert(!mdi_landlock_collect(s,&target,scope.root,policy,scope.inherited));
        assert(!scope.inherited[0]);
        assert(!mdi_landlock_collect(s,&target,key.object,policy,scope.inherited));
        assert(scope.inherited[0]==MD_LL_READ_FILE && !mdi_finish(s,0));
        scope.inherited[0]=0;
        assert(!md_inode_object_id(s,parent,scope.root));
        opened=md_inode_open(s,dir,"file",O_RDONLY,0);
        assert(opened>=0 && !close(opened));
        s->landlock_scope=NULL; s->landlock=NULL;
        assert(!md_inode_rename(s,dir,"file",-1,"work/moved",0));
        s->landlock=policy;
        assert(md_inode_snapshot_access(s,file,O_RDONLY)==-EACCES);
        s->landlock=NULL;
        assert(!md_inode_rename(s,-1,"work/moved",dir,"file",0));
        s->landlock=policy;
        assert(!md_inode_snapshot_access(s,file,O_RDONLY));
        s->landlock=NULL;
    }
    md_landlock_release(policy);
    close(file); close(outside); close(dir); close(parent);
    md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS Landlock directory scope follows nested names and FDs across both ancestor promotions");
}
static void tree_watches(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    assert(!md_inode_mkdir(s,-1,"work",0755));
    assert(!md_inode_mkdir(s,-1,"work/watched",0755));
    int parent=md_inode_open(s,-1,"work",O_PATH|O_DIRECTORY,0);
    int dir=md_inode_open(s,-1,"work/watched",O_PATH|O_DIRECTORY,0);
    assert(parent>=0 && dir>=0 && native_node(s,dir));
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    unsigned mask=IN_CREATE|IN_MOVED_FROM|IN_MOVED_TO|IN_DELETE|IN_MOVE_SELF;
    int wd=md_inode_watch_add(s,observer,dir,mask); assert(wd>0);
    assert(md_inode_watch_add(s,observer,parent,mask)>0);
    for (unsigned pass=0;pass<2;++pass) {
        if (pass) {
            int data=md_inode_watch_create(s,IN_NONBLOCK); assert(data>=0);
            unsigned interest=IN_OPEN|IN_CLOSE|IN_ATTRIB;
            assert(md_inode_watch_add(s,data,dir,interest)>0);
            assert(md_inode_watch_add(s,data,parent,interest)>0);
            expect_empty_creation_watch(s,data,"watched","registration");
            struct mdi_node node;
            assert(!mdi_begin(s,0) && !mdi_fd(s,dir,&node) && node.native);
            assert(!mdi_leaf_promote(s,&node) && !node.native && !mdi_finish(s,0));
            expect_empty_creation_watch(s,observer,"watched","directory promotion");
            expect_empty_creation_watch(s,data,"watched","directory promotion");
            close(data);
        }
        int fd=md_inode_create(s,dir,"before",0644);
        assert(fd>=0 && native_node(s,fd)); close(fd);
        assert(!md_inode_rename(s,dir,"before",dir,"after",0));
        assert(!md_inode_unlink(s,dir,"after",0));
        union { struct inotify_event align; char data[4096]; } events;
        ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL);
        assert(count>0);
        expect_cycles(events.data,(size_t)count,wd,"before","after",1);
        expect_empty_creation_watch(s,observer,"watched","child events");
    }
    close(observer); close(dir); close(parent);
    md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS native directory watch keeps the same child event stream across promotion");
}
static void deep_seal(const char *path) {
    struct md_inode_store *s,*copy;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    char name[256]="work";
    assert(!md_inode_mkdir(s,-1,name,0755));
    for (unsigned i=0;i<32;++i) {
        strcat(name,"/d");
        assert(!md_inode_mkdir(s,-1,name,0755));
    }
    int dir=md_inode_open(s,-1,name,O_PATH|O_DIRECTORY,0);
    assert(dir>=0 && native_node(s,dir));
    assert(!md_inode_symlink(s,"file",dir,"link"));
    int file=md_inode_create(s,dir,"file",0644);
    assert(file>=0 && native_node(s,file) && write(file,"source",6)==6);
    struct md_test_fd_capacity limit=md_test_fd_slots(12);
    int result=md_inode_store_seal(s);
    md_test_fd_restore(limit);
    if (result) fprintf(stderr,"deep seal: %d\n",result);
    assert(!result && !native_node(s,file) && !native_node(s,dir));
    char target[PATH_MAX]; test_format(target,sizeof(target),"%s-copy",path);
    assert(!md_inode_store_open(target,1,&copy) && !md_inode_snapshot(s,copy));
    strcat(name,"/link");
    contents(copy,name,"source");
    int upper=md_inode_open(copy,-1,name,O_RDWR,0);
    assert(upper>=0 && pwrite(upper,"target",6,0)==6); close(upper);
    contents(copy,name,"target"); contents(s,name,"source");
    close(dir); close(file); md_inode_store_close(copy); md_inode_store_close(s);
    md_identity_release(&ids);
    puts("PASS bounded-FD tree seal: nested directory, symlink, retained file and snapshot isolation");
}
static void sealing(const char *path) {
    struct md_inode_store *s,*copy; assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    assert(!md_inode_mkdir(s,-1,"data",0755));
    int fd=md_inode_create(s,-1,"data/file",0644); assert(fd>=0 && native_node(s,fd));
    assert(write(fd,"lower",5)==5);
    char id[33],later[33]; assert(!md_inode_object_id(s,fd,id));
    assert(!md_inode_store_seal(s) && !native_node(s,fd));
    assert(!md_inode_object_id(s,fd,later) && !strcmp(id,later));
    char target[PATH_MAX]; test_format(target,sizeof(target),"%s-copy",path);
    assert(!md_inode_store_open(target,1,&copy) && !md_inode_snapshot(s,copy));
    int upper=md_inode_open(copy,-1,"data/file",O_RDWR,0); assert(upper>=0);
    assert(pwrite(upper,"upper",5,0)==5); close(upper);
    contents(copy,"data/file","upper"); contents(s,"data/file","lower");
    assert(md_inode_unlink(s,-1,"data/file",0)==-EROFS);
    assert(md_inode_rename(s,-1,"data/file",-1,"data/moved",0)==-EROFS);
    close(fd); md_inode_store_close(copy); md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS automatic native materialization at seal preserves identity, snapshot isolation and COW");
}
static void overlay_events(struct md_inode_store *base,int upper,struct md_inode_store *view,int merged) {
    struct md_inode_store *stores[]={base,view}; int directories[]={upper,merged},observers[2],watches[2];
    unsigned mask=IN_CREATE|IN_MOVED_FROM|IN_MOVED_TO|IN_DELETE;
    for (unsigned i=0;i<2;++i) {
        observers[i]=md_inode_watch_create(stores[i],IN_NONBLOCK); assert(observers[i]>=0);
        watches[i]=md_inode_watch_add(stores[i],observers[i],directories[i],mask); assert(watches[i]>0);
    }
    struct md_inode_birth *birth=NULL;
    int pin=md_inode_plan_open(view,merged,"before",O_CREAT|O_EXCL|O_RDWR,0644,0,&(struct md_open_completion){0},1,&birth);
    assert(pin>=0 && birth);
    char proc[64]; test_format(proc,sizeof(proc),"/proc/self/fd/%d",pin);
    int fd=open(proc,O_RDWR|O_CLOEXEC); assert(fd>=0);
    assert(!md_inode_birth_commit(&birth) && native_node(view,fd)); close(pin); close(fd);
    assert(!md_inode_rename(view,merged,"before",merged,"after",0));
    assert(!md_inode_unlink(view,merged,"after",0));
    for (unsigned i=0;i<2;++i) {
        union { struct inotify_event align; char data[4096]; } events;
        ssize_t count=md_inode_watch_read(stores[i],observers[i],events.data,sizeof(events.data),NULL,NULL); assert(count>0);
        expect_cycles(events.data,(size_t)count,watches[i],"before","after",1);
        assert(md_inode_watch_bytes(stores[i],observers[i])==0); close(observers[i]);
    }
    puts("PASS upper and merged native watchers retain exact create/rename/unlink events and paired cookies");
}
static void lose_parent_stat(enum md_inode_checkpoint point,void *context) {
    if (point==MD_NAMESPACE_STAGED) missing_backing=context;
}
static void overlay_publication(struct md_inode_store *base,struct md_inode_store *view,int root) {
    unsigned work[2]={0};
    for (unsigned i=0;i<32;++i) {
        char name[32]; test_format(name,sizeof(name),"link-%u",i);
        unsigned steps=0;
        if (i==1 || i==31) sqlite3_progress_handler(view->db,1,count_sql_work,&steps);
        assert(!md_inode_link(view,root,"cow",root,name,0));
        if (i==1 || i==31) {
            sqlite3_progress_handler(view->db,0,NULL,NULL);
            work[i==31]=steps;
        }
    }
    struct stat a,b;
    assert(!md_inode_stat(base,-1,"upper/cow",0,&a) && a.st_nlink==33);
    assert(!md_inode_stat(base,-1,"upper/link-31",0,&b) && b.st_ino==a.st_ino);
    assert(!md_inode_stat(base,-1,"lower/cow",0,&b) && b.st_nlink==1);
    for (unsigned i=0;i<32;++i) {
        char name[32]; test_format(name,sizeof(name),"link-%u",i);
        assert(!md_inode_unlink(view,root,name,0));
    }
    assert(!md_inode_stat(base,-1,"upper/cow",0,&a) && a.st_nlink==1);
    struct mdi_node parent;
    assert(!mdi_fd(view,root,&parent));
    md_inode_observe(view,lose_parent_stat,parent.backing);
    int result=md_inode_unlink(view,root,"file",0);
    md_inode_observe(view,NULL,NULL);
    fprintf(stderr,"overlay link SQL steps: second=%u last=%u; lost parent: %d\n",work[0],work[1],result);
    assert(!missing_backing && result==-ENOENT);
    contents(view,"file","upper");
    contents(base,"upper/file","upper");
    contents(base,"lower/file","lower");
    md_inode_observe(view,lose_parent_stat,parent.backing);
    result=md_inode_link(view,root,"cow",root,"unpublished",0);
    md_inode_observe(view,NULL,NULL);
    assert(!missing_backing && result==-ENOENT);
    assert(md_inode_stat(view,root,"unpublished",0,&b)==-ENOENT);
    assert(md_inode_stat(base,-1,"upper/unpublished",0,&b)==-ENOENT);
    int retained=md_inode_open(view,root,"cow",O_RDONLY,0);
    struct mdi_node node;
    assert(retained>=0 && !mdi_fd(view,retained,&node));
    assert(!renameat(view->objects,node.backing,view->objects,"retained-cow"));
    int other=openat(view->objects,node.backing,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(other>=0 && write(other,"other",5)==5);
    result=md_inode_link(view,root,"cow",root,"substitute",0);
    assert(!renameat(view->objects,"retained-cow",view->objects,node.backing));
    char data[5];
    assert(pread(retained,data,5,0)==5 && !memcmp(data,"upper",5));
    assert(pread(other,data,5,0)==5 && !memcmp(data,"other",5));
    close(retained); close(other);
    assert(result==-EIO);
    assert(md_inode_stat(view,root,"substitute",0,&b)==-ENOENT);
    assert(md_inode_stat(base,-1,"upper/substitute",0,&b)==-ENOENT);
    assert(work[0] && work[1]<=2*work[0]);
    puts("PASS overlay publication: bounded link work and parent lookup failure rolls back both names");
}
static void overlay_source(struct md_inode_store *view,struct md_inode_store *base,int lower) {
    int retained=md_inode_open(base,lower,"file",O_RDONLY,0);
    struct mdi_node node;
    assert(retained>=0 && !mdi_fd(base,retained,&node) && !node.native);
    int other=openat(base->objects,"replacement",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(other>=0 && write(other,"foreign",7)==7);
    /* Switch names immediately after the source has supplied its metadata.
     * The merged entry must never acquire the replacement's identity. */
    observed_backing=node.backing;
    backing_stats=0; swap_observed=1;
    int result=md_inode_overlay_layer(view,base,lower,1);
    observed_backing=NULL;
    assert(!result && !swap_observed);
    struct stat st;
    int lookup=md_inode_stat(view,-1,"file",0,&st);
    assert(!renameat(base->objects,"held-source",base->objects,node.backing));
    printf("overlay source observations=%u replaced lookup=%d\n",backing_stats,lookup);
    assert(lookup==-EIO && backing_stats==1);
    contents(view,"file","lower");
    char data[7];
    assert(pread(retained,data,5,0)==5 && !memcmp(data,"lower",5));
    assert(pread(other,data,7,0)==7 && !memcmp(data,"foreign",7));
    close(retained); close(other);
}
static void overlays(const char *path,int tree) {
    struct md_inode_store *s,*view=NULL; assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    if (tree) {
        int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0);
        assert(top>=0 && !md_inode_import_metadata(s,top,0,0,0755));
        close(top);
    }
    assert(!md_inode_mkdir(s,-1,"unrelated",0755));
    int unrelated=md_inode_create(s,-1,"unrelated/native",0644);
    assert(unrelated>=0 && native_node(s,unrelated));
    const char *names[]={"lower","upper","work"}; int dirs[3];
    for (unsigned i=0;i<3;++i) {
        assert(!md_inode_mkdir(s,-1,names[i],0755));
        dirs[i]=md_inode_open(s,-1,names[i],O_RDONLY|O_DIRECTORY,0); assert(dirs[i]>=0);
        int fd=md_inode_create(s,dirs[i],"file",0644); assert(fd>=0 && native_node(s,fd));
        assert(write(fd,names[i],strlen(names[i]))==(ssize_t)strlen(names[i])); close(fd);
    }
    assert(!md_inode_view_create(s,MD_FILESYSTEM_OVERLAY,&view));
    if (tree) {
        assert(native_node(s,dirs[0]) && native_node(s,dirs[1]) && native_node(s,dirs[2]));
        assert(!md_inode_mkdir(s,dirs[1],"inside",0755));
        int nested=md_inode_open(s,dirs[1],"inside",O_PATH|O_DIRECTORY,0);
        assert(nested>=0);
        assert(md_inode_overlay_prepare_upper(view,s,dirs[1],nested,1)==-EINVAL);
        assert(md_inode_overlay_prepare_upper(view,s,nested,dirs[1],1)==-EINVAL);
        assert(native_node(s,dirs[1]) && native_node(s,nested));
        close(nested);
        assert(!md_inode_unlink(s,dirs[1],"inside",AT_REMOVEDIR));
    }
    int layer_error=md_inode_overlay_layer(view,s,dirs[0],1);
    if (layer_error) fprintf(stderr,"overlay lower materialization: %d\n",layer_error);
    assert(!layer_error);
    assert(native_node(s,unrelated));
    assert(md_inode_overlay_prepare_upper(view,s,dirs[1],dirs[2],1)==-ENOTEMPTY);
    md_inode_store_close(view); view=NULL;
    assert(!md_inode_unlink(s,dirs[2],"file",0));
    int fd=md_inode_create(s,dirs[0],"cow",0644); assert(fd>=0 && native_node(s,fd));
    assert(write(fd,"lower",5)==5); close(fd);
    assert(!md_inode_mkdir(s,dirs[0],"nested",0755));
    assert(!md_inode_symlink(s,"nested/file",dirs[0],"lower-link"));
    fd=md_inode_create(s,dirs[0],"nested/file",0644); assert(fd>=0 && native_node(s,fd));
    assert(write(fd,"nested",6)==6); close(fd);
    assert(!md_inode_view_create(s,MD_FILESYSTEM_OVERLAY,&view));
    overlay_source(view,s,dirs[0]);
    assert(!md_inode_overlay_prepare_upper(view,s,dirs[1],dirs[2],1));
    assert(!md_inode_overlay_activate(view) && !md_inode_overlay_stash(view,&ids));
    assert(native_node(s,unrelated));
    view->identity=&ids;
    contents(view,"nested/file","nested");
    char target[32];
    assert(md_inode_readlink(view,-1,"lower-link",target,sizeof(target))==11 && !memcmp(target,"nested/file",11));
    assert(!md_inode_link(view,-1,"lower-link",-1,"second-link",0));
    assert(md_inode_readlink(s,dirs[1],"second-link",target,sizeof(target))==11 && !memcmp(target,"nested/file",11));
    struct stat alias;
    assert(!md_inode_stat(s,dirs[1],"lower-link",AT_SYMLINK_NOFOLLOW,&alias)
        && S_ISLNK(alias.st_mode) && alias.st_nlink==2);
    assert(!md_inode_stat(s,dirs[0],"lower-link",AT_SYMLINK_NOFOLLOW,&alias) && alias.st_nlink==1);
    struct md_inode_store *peer=NULL;
    assert(!md_inode_store_reconnect(view->lifetime,&peer)); peer->identity=&ids;
    contents(peer,"file","upper"); md_inode_store_close(peer);
    int root=md_inode_open(view,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(root>=0);
    overlay_events(s,dirs[1],view,root);
    creation_events(view,root); pinned_rule(view,root); user_leaves(view);
    contents(view,"file","upper"); contents(view,"cow","lower");
    fd=md_inode_open(view,-1,"cow",O_RDWR,0); assert(fd>=0);
    assert(pwrite(fd,"upper",5,0)==5); close(fd);
    contents(view,"cow","upper"); contents(s,"lower/cow","lower"); contents(s,"upper/cow","upper");
    overlay_publication(s,view,root);
    int native=md_inode_create(view,-1,"native",0644); assert(native>=0 && native_node(view,native));
    assert(write(native,"new",3)==3);
    contents(s,"upper/native","new");
    int original=md_inode_open(s,dirs[1],"native",O_RDONLY,0); assert(original>=0 && native_node(s,original));
    char merged_id[33],upper_id[33],after[33];
    assert(!md_inode_object_id(view,native,merged_id) && !md_inode_object_id(s,original,upper_id));
    assert(strcmp(merged_id,upper_id));
    assert(!md_inode_rename(view,-1,"native",-1,"moved",0));
    contents(s,"upper/moved","new");
    assert(!md_inode_link(view,-1,"moved",-1,"hardlink",0));
    assert(!native_node(view,native) && !native_node(s,original));
    assert(!md_inode_object_id(view,native,after) && !strcmp(merged_id,after));
    assert(!md_inode_object_id(s,original,after) && !strcmp(upper_id,after));
    contents(s,"upper/hardlink","new");
    assert(!md_inode_unlink(view,-1,"moved",0) && !md_inode_unlink(view,-1,"hardlink",0));
    struct stat gone; assert(!md_inode_fstat(view,native,&gone) && !gone.st_nlink);
    assert(!md_inode_fstat(s,original,&gone) && !gone.st_nlink);
    close(native); close(original);
    assert(!md_inode_mkdir(view,-1,"newdir",0755));
    native=md_inode_create(view,-1,"newdir/file",0644); assert(native>=0 && native_node(view,native));
    assert(write(native,"dir",3)==3); close(native);
    contents(s,"upper/newdir/file","dir");
    assert(!md_inode_unlink(view,-1,"cow",0));
    native=md_inode_create(view,-1,"cow",0644); assert(native>=0 && !native_node(view,native));
    close(native);
    assert(!md_inode_unlink(view,-1,"cow",0));
    md_inode_store_close(view);
    close(root);
    contents(s,"upper/newdir/file","dir");
    for (unsigned i=0;i<3;++i) close(dirs[i]);
    assert(native_node(s,unrelated)); close(unrelated);
    md_inode_store_close(s); md_identity_release(&ids);
    puts("PASS native overlay upper ownership, scoped promotion, retained FDs, whiteouts and transactional copy-up");
}
static void restored_hybrid(const char *path) {
    struct md_inode_store *s; assert(!md_inode_store_open_inspect(path,&s));
    struct stat st;
    assert(!md_inode_stat(s,-1,"work/moved (deleted)",0,&st) && S_ISREG(st.st_mode));
    assert(!md_inode_stat(s,-1,"work/regular",0,&st) && st.st_nlink==2);
    md_inode_store_close(s);
    puts("PASS backup materializes unpromoted native names together with catalogue hardlinks");
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IOLBF,0);
    if (argc==3 && !strcmp(argv[1],"--check-backup")) { restored(argv[2]); return 0; }
    if (argc==3 && !strcmp(argv[1],"--check-hybrid-backup")) { restored_hybrid(argv[2]); return 0; }
    assert(argc==2 && argv[1][0]=='/' && !mkdir(argv[1],0700)); umask(0);
    int directory=open(argv[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
    identities(); ordinary(directory); pinned_birth(directory); detached(directory); staged(directory);
    for (int point=1;point<=4;++point) for (int error=0;error<2;++error) interrupted(directory,point,error);
    puts("PASS SIGKILL and IO failures at all four metadata transition steps retain old-or-new logical permissions");
    reset(); malformed(directory); metadata_reads(directory); watch(directory); close(directory);
    char store[PATH_MAX]; test_format(store,sizeof(store),"%s/store",argv[1]); catalogue(store);
    test_format(store,sizeof(store),"%s/detached-attributes",argv[1]); detached_attributes(store);
    /* A setgid host directory must not become a guest group policy. */
    test_format(store,sizeof(store),"%s/host",argv[1]);
    struct stat host;
    assert(!mkdir(store,0700) && !stat(store,&host));
    if (!(host.st_mode&S_ISGID)) assert(!chmod(store,02700));
    assert(!stat(store,&host) && (host.st_mode&S_ISGID));
    test_format(store,sizeof(store),"%s/host/hybrid",argv[1]); hybrid(store);
    test_format(store,sizeof(store),"%s/inherited",argv[1]); inherited_birth(store);
    test_format(store,sizeof(store),"%s/births",argv[1]); catalogue_births(store);
    test_format(store,sizeof(store),"%s/substitution",argv[1]); birth_substitution(store);
    test_format(store,sizeof(store),"%s/materialization",argv[1]); materialization_cost(store);
    test_format(store,sizeof(store),"%s/sealed",argv[1]); sealing(store);
    test_format(store,sizeof(store),"%s/overlay",argv[1]); overlays(store,0);
    test_format(store,sizeof(store),"%s/tree-overlay",argv[1]); overlays(store,1);
    test_format(store,sizeof(store),"%s/suffix",argv[1]); suffix_boundary(store);
    test_format(store,sizeof(store),"%s/directory-mode",argv[1]); directory_mode(store);
    test_format(store,sizeof(store),"%s/dirfd-route",argv[1]); directory_route(store);
    test_format(store,sizeof(store),"%s/symlink-metadata",argv[1]); symlink_metadata(store);
    test_format(store,sizeof(store),"%s/backing-metadata",argv[1]); backing_metadata(store);
    test_format(store,sizeof(store),"%s/removed-parent",argv[1]); removed_parent(store);
    test_format(store,sizeof(store),"%s/tree-runtime",argv[1]); tree_special(store,1);
    test_format(store,sizeof(store),"%s/tree-socket",argv[1]); tree_special(store,0);
    test_format(store,sizeof(store),"%s/tree-watch",argv[1]); tree_watches(store);
    test_format(store,sizeof(store),"%s/tree-policy",argv[1]); tree_policy(store);
    test_format(store,sizeof(store),"%s/deep-seal",argv[1]); deep_seal(store);
    return 0;
}
