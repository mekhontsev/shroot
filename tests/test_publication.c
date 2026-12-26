#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_publication.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "inode_watch.h"
#include "inode_overlay.h"
#include "inode_view.h"
#include "fs_operation.h"
#include "test_fd_count.h"
#include "test_watch_record.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { KILL_AFTER_RENAME=-2 };
static int kill_point=-1, deny_catalogue, fail_move, fail_sync, journal_queries, sync_after_intent, skip_point;
static void interrupt_at(int point) {
    if (point==kill_point && !skip_point--) { kill(getpid(),SIGKILL); _exit(99); }
}
static void checkpoint(enum md_inode_checkpoint point,void *context) {
    (void)context;
    if (point==MD_PUBLICATION_INTENT && sync_after_intent) fail_sync=1;
    interrupt_at(point);
}
long __real_md_host_rename(int,const char *,int,const char *,unsigned);
long __wrap_md_host_rename(int a,const char *b,int c,const char *d,unsigned flags) {
    if (fail_move) return -ENOSPC;
    long result=__real_md_host_rename(a,b,c,d,flags);
    if (!result) interrupt_at(KILL_AFTER_RENAME);
    return result;
}
int __real_fsync(int);
int __wrap_fsync(int fd) {
    if (fail_sync) { errno=EIO; return -1; }
    return __real_fsync(fd);
}
static int authorize(void *ctx,int action,const char *a,const char *b,const char *db,const char *trigger) {
    (void)ctx; (void)b; (void)db; (void)trigger;
    return deny_catalogue && action==SQLITE_INSERT && a && !strcmp(a,"objects") ? SQLITE_DENY : SQLITE_OK;
}
static int trace(unsigned kind,void *ctx,void *statement,void *detail) {
    (void)ctx; (void)detail;
    if (kind==SQLITE_TRACE_STMT && strstr(sqlite3_sql(statement),"native_publication")) ++journal_queries;
    return 0;
}
static int setup(const char *path,struct md_inode_store **s,int *directory) {
    assert(!md_inode_store_open(path,1,s));
    assert(!md_inode_mkdir(*s,-1,"work",0700));
    *directory=md_inode_open(*s,-1,"work",O_RDONLY|O_DIRECTORY,0); assert(*directory>=0);
    assert(!md_inode_import_metadata(*s,*directory,0,0,0700));
    int fd=openat(*directory,"file",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    assert(!ftruncate(fd,4096) && pwrite(fd,"contents",8,0)==8);
    assert(!mdi_native_metadata(0,fd,41,42,0640,true));
    return fd;
}
static void lookup_filter(void) {
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getppid,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_recvmsg,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));
    assert(syscall(SYS_getppid)==-1 && errno==EACCES);
}
static void pinned_lookup(const char *path,int filtered) {
    struct md_inode_store *s;
    int directory,original=setup(path,&s,&directory);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    /* Admit a lazy executor's FD transport on a different inode. The measured
     * file remains untouched, including its first metadata-only lookup. */
    int probe=openat(directory,"probe",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(probe>=0);
    close(probe);
    probe=openat(directory,"probe",O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(probe>=0);
    close(probe); assert(!unlinkat(directory,"probe",0));
    int watch=md_inode_watch_create(s,IN_NONBLOCK); assert(watch>=0);
    assert(md_inode_watch_add(s,watch,directory,IN_OPEN|IN_CLOSE)>0);
    if (filtered) lookup_filter();
    unsigned before=md_test_open_fds();
    struct md_open_completion completion;
    for (unsigned i=0;i<64;++i) {
        int plan=i%2;
        assert(md_inode_plan_open(s,-1,"work/file/",O_RDONLY,0,0,&completion,plan,NULL)==-ENOTDIR);
        assert(md_inode_plan_open(s,-1,"work/file/child",O_RDONLY,0,0,&completion,plan,NULL)==-ENOTDIR);
        assert(md_inode_plan_open(s,-1,"work/file",O_DIRECTORY,0,0,&completion,plan,NULL)==-ENOTDIR);
        assert(md_inode_plan_open(s,-1,"work/missing",O_RDONLY,0,0,&completion,plan,NULL)==-ENOENT);
        s->readonly=1;
        assert(md_inode_plan_open(s,-1,"work/file",O_WRONLY,0,0,&completion,plan,NULL)==-EROFS);
        s->readonly=0;
    }
    unsigned after=md_test_open_fds();
    ssize_t queued=md_inode_watch_bytes(s,watch);
    if (after!=before || queued) fprintf(stderr,"pinned lookup descriptors=%u/%u watch-bytes=%zd\n",after,before,queued);
    if (queued>0) {
        union { struct inotify_event e; char bytes[4096]; } first;
        ssize_t n=md_inode_watch_read(s,watch,first.bytes,sizeof(first.bytes),NULL,NULL);
        if (n>=(ssize_t)sizeof(first.e) && first.e.len<=(size_t)n-sizeof(first.e))
            fprintf(stderr,"pinned lookup first event: wd=%d mask=%#x name=%.*s\n",
                first.e.wd,first.e.mask,(int)first.e.len,first.e.name);
    }
    assert(after==before && queued==0);
    struct mdi_location location;
    struct mdi_path_pin pin;
    assert(!mdi_begin(s,0));
    assert(!mdi_walk_pinned(s,-1,"work/file",MDI_FOLLOW,0,0,&location,&pin,0));
    assert(pin.fd>=0 && location.node.native && location.node.descriptor==pin.fd+1);
    assert(location.node.uid==41 && location.node.gid==42);
    assert(!renameat(directory,"file",directory,"old"));
    int replacement=openat(directory,"file",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(replacement>=0);
    assert(write(replacement,"replacement",11)==11 && !unlinkat(directory,"old",0));
    int data=mdi_backing_open(s,&location.node,O_RDONLY); assert(data>=0);
    char contents[9]={0}; assert(read(data,contents,8)==8 && !strcmp(contents,"contents"));
    struct stat st; assert(!fstat(data,&st) && st.st_ino==pin.physical.st_ino && !st.st_nlink);
    assert(!mdi_finish(s,0));
    close(data); close(pin.fd); close(replacement);
    close(watch); close(original); close(directory); md_inode_store_close(s); md_identity_release(&root);
    puts("PASS pinned lookup: one retained identity through replacement/unlink, fresh metadata, no speculative OPEN or error-path FD leaks");
}
static void filtered_lookup(const char *path) {
    fflush(NULL);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        pinned_lookup(path,1);
        fflush(NULL); _exit(0);
    }
    int status; assert(waitpid(child,&status,0)==child);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS filtered pinned lookup: policy preserved without speculative data opens");
}
static int promote(struct md_inode_store *s,int directory,int file) {
    struct stat st; assert(!fstat(file,&st));
    int r=mdi_begin(s,0); if (r) return r;
    struct mdi_node parent,node;
    r=mdi_fd(s,directory,&parent);
    if (!r) r=mdi_publication_promote(s,&parent,"file",&st,&node);
    return mdi_finish(s,r);
}
static void check(struct md_inode_store *s,int original) {
    struct stat native,logical,opened;
    assert(!fstat(original,&native));
    assert(!md_inode_stat(s,-1,"work/file",0,&logical));
    assert(native.st_dev==logical.st_dev && native.st_ino==logical.st_ino && logical.st_nlink==1);
    assert(logical.st_uid==41 && logical.st_gid==42 && (logical.st_mode&07777)==0640);
    int fd=md_inode_open(s,-1,"work/file",O_RDWR,0); assert(fd>=0);
    assert(!fstat(fd,&opened) && opened.st_dev==native.st_dev && opened.st_ino==native.st_ino);
    assert(!flock(original,LOCK_EX|LOCK_NB));
    assert(flock(fd,LOCK_EX|LOCK_NB)==-1 && errno==EWOULDBLOCK);
    assert(!flock(original,LOCK_UN));
    char bytes[9]={0}; assert(pread(fd,bytes,8,0)==8 && !strcmp(bytes,"contents"));
    close(fd);
    assert(!mdi_publication_pending(s));
    struct md_inode_audit audit; assert(!md_inode_audit(s,&audit) && !audit.untracked);
}
struct retained_io { int file,other,before,after; };
static void during_publication(enum md_inode_checkpoint point,void *context) {
    struct retained_io *io=context;
    if (point==MD_PUBLICATION_INTENT) assert(!close(io->before));
    if (point!=MD_PUBLICATION_MOVED) return;
    assert(!close(io->other));
    assert(pwrite(io->file,"c",1,0)==1);
    assert(!close(io->after));
}
static void watch_promotion(const char *path,int close_only) {
    struct md_inode_store *s;
    int dir,fd=setup(path,&s,&dir);
    char name[NAME_MAX+1]="file";
    if (close_only) {
        memset(name,'x',NAME_MAX); name[NAME_MAX]=0;
        assert(!renameat(dir,"file",dir,name));
    }
    int other=openat(dir,"other",O_CREAT|O_RDONLY|O_CLOEXEC,0600);
    assert(other>=0);
    struct retained_io io={fd,other,openat(dir,name,O_RDONLY),openat(dir,name,O_RDONLY)};
    assert(io.before>=0 && io.after>=0);
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    unsigned mask=close_only ? IN_CLOSE_NOWRITE : IN_OPEN|IN_CLOSE|IN_MODIFY|IN_MOVE_SELF;
    int parent=md_inode_watch_add(s,observer,dir,mask);
    int file=md_inode_watch_add(s,observer,fd,mask);
    assert(parent>0 && file>0 && !md_inode_watch_bytes(s,observer));
    md_inode_observe(s,during_publication,&io);
    struct mdi_node node;
    assert(!mdi_begin(s,0) && !mdi_fd(s,fd,&node) && node.native);
    assert(!mdi_leaf_promote(s,&node) && !mdi_finish(s,0));
    md_inode_observe(s,NULL,NULL);
    union { struct inotify_event align; char data[4096]; } events;
    ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL);
    assert(count>0);
    unsigned closed=0,modified=0,named=0,unexpected=0,self_close=0,named_close=0;
    for (size_t at=0;at<(size_t)count;) {
        struct md_test_watch_event e;
        assert(md_test_watch_next(events.data,(size_t)count,&at,&e));
        if (e.wd==parent && e.mask==IN_CLOSE_NOWRITE && !strcmp(e.name,"other")) ++closed;
        else if (e.wd==parent && e.mask==IN_CLOSE_NOWRITE && !strcmp(e.name,name)) ++named_close;
        else if (e.wd==file && e.mask==IN_CLOSE_NOWRITE && !*e.name) ++self_close;
        else if (e.wd==parent && e.mask==IN_MODIFY && !strcmp(e.name,name)) ++named;
        else if (e.wd==file && e.mask==IN_MODIFY && !*e.name) ++modified;
        else ++unexpected;
    }
    unsigned writes=!close_only;
    if (unexpected || closed!=1 || modified!=writes || named!=writes)
        fprintf(stderr,"publication events: unexpected=%u peer close=%u writes=%u/%u\n",unexpected,closed,modified,named);
    assert(!unexpected && closed==1 && modified==writes && named==writes);
    if (self_close!=2 || named_close!=2) fprintf(stderr,"publication closes=%u/%u\n",self_close,named_close);
    assert(self_close==2 && named_close==2);
    close(observer); close(fd); close(dir); md_inode_store_close(s);
    puts("PASS promotion hides internal opens without hiding retained writes or a concurrent close");
}
static void success(const char *path) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    struct md_open_completion plan;
    int pin=md_inode_plan_open(s,-1,"work/file",O_RDONLY,0,0,&plan,1,NULL);
    assert(pin>=0 && plan.kind==MD_OPEN_PLAN && plan.native_leaf);
    struct stat proven;
    assert(!md_inode_fstat_origin(s,pin,&proven,1) && proven.st_uid==41 && proven.st_gid==42);
    assert(!mdi_native_metadata(0,fd,43,44,0600,true));
    assert(!md_inode_fstat_origin(s,pin,&proven,1) && proven.st_uid==43 && proven.st_gid==44
        && (proven.st_mode&07777)==0600);
    assert(!mdi_native_metadata(0,fd,41,42,0640,true));
    char *memory=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0); assert(memory!=MAP_FAILED);
    int watch=md_inode_watch_create(s,IN_NONBLOCK); assert(watch>=0);
    assert(md_inode_watch_add(s,watch,directory,IN_CREATE|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO)>0);
    assert(!promote(s,directory,fd)); check(s,fd);
    assert(!md_inode_import_metadata(s,pin,73,74,0644));
    assert(!md_inode_fstat_origin(s,pin,&proven,1) && proven.st_uid==73 && proven.st_gid==74
        && (proven.st_mode&07777)==0644);
    assert(md_inode_watch_bytes(s,watch)==0);
    assert(!md_inode_link(s,-1,"work/file",-1,"work/alias",0));
    assert(!md_inode_fstat_origin(s,pin,&proven,1) && proven.st_nlink==2 && proven.st_uid==73);
    int alias=md_inode_open(s,-1,"work/alias",O_RDWR,0); assert(alias>=0);
    assert(pwrite(alias,"updated!",8,0)==8 && !memcmp(memory,"updated!",8));
    assert(!md_inode_unlink(s,-1,"work/file",0));
    assert(!md_inode_unlink(s,-1,"work/alias",0));
    struct stat st; assert(!md_inode_fstat(s,fd,&st) && st.st_nlink==0);
    assert(!md_inode_fstat_origin(s,pin,&proven,1) && proven.st_nlink==0 && proven.st_uid==73
        && proven.st_ino==st.st_ino && proven.st_dev==st.st_dev);
    assert(!memcmp(memory,"updated!",8));
    munmap(memory,4096); close(pin); close(alias); close(fd); close(directory); close(watch); md_inode_store_close(s);
    puts("PASS in-place promotion retains physical inode, mmap, flock and hardlink/unlinked descriptors; no namespace event for representation change");
}
static void renumbered_intent(const char *path) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    struct stat physical,logical;
    assert(!fstat(fd,&physical));
    dev_t original=physical.st_dev^65536;
    char *sql=sqlite3_mprintf("UPDATE objects SET device=%lld,logical_device=%lld;"
        "UPDATE backings SET device=%lld",(long long)original,(long long)original,(long long)original);
    assert(sql && !mdi_sql(s,sql)); sqlite3_free(sql); md_inode_store_close(s);
    assert(!md_inode_store_open(path,0,&s));
    char expected[33],id[33];
    assert(!mdi_leaf_id(original,physical.st_ino,MDI_ROOT,expected));
    assert(!md_inode_object_id(s,fd,id) && !strcmp(id,expected));
    assert(!md_inode_fstat_origin(s,fd,&logical,1) && logical.st_dev==original);
    md_inode_store_close(s);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!md_inode_store_open(path,0,&s));
        kill_point=MD_PUBLICATION_INTENT; md_inode_observe(s,checkpoint,NULL);
        (void)promote(s,directory,fd); _exit(97);
    }
    int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    assert(!md_inode_store_open(path,0,&s));
    assert(!md_inode_object_id(s,fd,id) && !strcmp(id,expected));
    assert(!md_inode_stat(s,-1,"work/file",0,&logical));
    assert(logical.st_dev==original && logical.st_ino==physical.st_ino);
    assert(!mdi_publication_pending(s));
    close(fd); close(directory); md_inode_store_close(s);
}
static void invalid_layout(const char *path,int directory) {
    char database[PATH_MAX];
    assert(snprintf(database,sizeof(database),"%s/namespace.db",path)<(int)sizeof(database));
    sqlite3 *db=NULL;
    assert(!sqlite3_open_v2(database,&db,SQLITE_OPEN_READWRITE,NULL));
    assert(!sqlite3_exec(db,"UPDATE properties SET value=-1 WHERE key='tree-owner'",NULL,NULL,NULL));
    assert(!sqlite3_close(db));
    struct md_inode_store *other=NULL;
    assert(md_inode_store_open(path,0,&other)==-EIO && !other);
    /* Reject the store before consuming the outstanding publication. */
    struct stat st; assert(!fstatat(directory,"file",&st,AT_SYMLINK_NOFOLLOW));
    assert(!sqlite3_open_v2(database,&db,SQLITE_OPEN_READWRITE,NULL));
    assert(!sqlite3_exec(db,"UPDATE properties SET value=0 WHERE key='tree-owner'",NULL,NULL,NULL));
    assert(!sqlite3_close(db));
}
static void killed(const char *path,int point,int cold) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    struct timespec times[2]={{0,UTIME_OMIT},{1650000001,987654321}};
    struct stat before,after;
    assert(!futimens(directory,times) && !fstat(directory,&before));
    struct stat unused; assert(!md_inode_stat(s,-1,"work/file",0,&unused));
    assert(!mdi_begin(s,0));
    struct mdi_node parent,node;
    assert(!mdi_fd(s,directory,&parent));
    assert(mdi_catalogue_lookup(s,parent.id,"file",&node)==-ENOENT);
    assert(!mdi_finish(s,0));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        struct md_inode_store *child=NULL; assert(!md_inode_store_open(path,0,&child));
        kill_point=point; md_inode_observe(child,checkpoint,NULL);
        (void)promote(child,directory,fd); _exit(97);
    }
    int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    if (cold) {
        md_inode_store_close(s);
        if (point==MD_PUBLICATION_INTENT) invalid_layout(path,directory);
        assert(!md_inode_store_open(path,0,&s));
    }
    check(s,fd);
    assert(!md_inode_stat(s,-1,"work",0,&after));
    assert(before.st_mtim.tv_sec==after.st_mtim.tv_sec && before.st_mtim.tv_nsec==after.st_mtim.tv_nsec);
    close(fd); close(directory); md_inode_store_close(s);
    printf("PASS SIGKILL at %d, %s owner recovers identity and invalidates negative lookup\n",point,cold ? "cold" : "already-open");
}
static void check_opaque(struct md_inode_store *s,int dir) {
    char value=0;
    struct md_fs_request q={.operation=MD_FS_XATTR_OBJECT,.directory={dir,-1},.mode=MD_FS_XATTR_GET,
        .path={NULL,"user.overlay.opaque"},.capacity=1};
    struct md_fs_result result={.fd=-1};
    struct md_fs_output output={.data=&value,.capacity=1};
    md_inode_xattr(s,&q,&result,&output);
    assert(!result.error && result.position==1 && value=='y');
}
static void exceptions(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    assert(!md_inode_mkdir(s,-1,"work",0700));
    assert(!md_inode_mkdir(s,-1,"work/upper",0700));
    int dir=md_inode_open(s,-1,"work/upper",O_RDONLY|O_DIRECTORY,0);
    assert(dir>=0);
    struct md_fs_request q={.operation=MD_FS_XATTR_OBJECT,.directory={dir,-1},.mode=MD_FS_XATTR_SET,
        .path={NULL,"user.overlay.opaque"},.value="y",.value_size=1};
    struct md_fs_result result={.fd=-1};
    md_inode_xattr(s,&q,&result,NULL);
    assert(!result.error); check_opaque(s,dir);
    char upper[33],boundary[33],id[33];
    assert(!md_inode_root_id(s,dir,upper)); check_opaque(s,dir); close(dir);
    assert(!md_inode_mkdir(s,-1,"work/boundary",0700));
    dir=md_inode_open(s,-1,"work/boundary",O_RDONLY|O_DIRECTORY,0);
    assert(dir>=0 && !md_inode_root_id(s,dir,boundary));
    char name[NAME_MAX+1]; memset(name,'x',NAME_MAX); name[NAME_MAX]=0;
    int fd=md_inode_create(s,dir,name,0600);
    assert(fd>=0 && !md_inode_object_id(s,fd,id)); close(fd); close(dir);
    fd=md_inode_create(s,-1,"work/file",0644); assert(fd>=0); close(fd);
    assert(!md_inode_link(s,-1,"work/file",-1,"work/other",0));
    assert(!md_inode_symlink(s,"file",-1,"work/link"));
    fd=md_inode_open(s,-1,"work/link",O_PATH|O_NOFOLLOW,0); assert(fd>=0); close(fd);
    struct md_inode_audit audit;
    assert(!md_inode_audit(s,&audit) && audit.names==6);
    s->identity=NULL; md_identity_release(&root); md_inode_store_close(s);
    assert(!md_inode_store_open_exclusive(path,&s));
    assert(!md_inode_store_compact(s));
    assert(!md_inode_audit(s,&audit) && audit.names==5 && !audit.untracked);
    md_inode_store_close(s);
    assert(!md_inode_store_open(path,0,&s));
    struct stat a,b;
    assert(!md_inode_stat(s,-1,"work/link",AT_SYMLINK_NOFOLLOW,&a) && S_ISLNK(a.st_mode));
    assert(!md_inode_stat(s,-1,"work/link",0,&a) && !md_inode_stat(s,-1,"work/other",0,&b));
    assert(a.st_ino==b.st_ino && a.st_nlink==2);
    dir=md_inode_open(s,-1,"work/upper",O_RDONLY|O_DIRECTORY,0);
    assert(dir>=0); check_opaque(s,dir); close(dir);
    dir=md_inode_open(s,-1,"work/boundary",O_RDONLY|O_DIRECTORY,0);
    char after[33]; assert(dir>=0 && !md_inode_object_id(s,dir,after) && !strcmp(boundary,after));
    fd=md_inode_open(s,dir,name,O_RDONLY,0);
    assert(fd>=0 && !md_inode_object_id(s,fd,after) && !strcmp(id,after));
    close(fd); close(dir); md_inode_store_close(s);
    puts("PASS compaction preserves directory controls, aliases and length anchors while releasing a symlink");
}
static void count_publications(enum md_inode_checkpoint point,void *context) {
    unsigned *count=context;
    if (point==MD_PUBLICATION_INTENT || point==MD_PUBLICATION_CATALOGUED || point==MD_PUBLICATION_STAGED)
        ++count[point];
}
struct chain_observation {
    unsigned count[MD_PUBLICATION_STAGED+1];
    int retained;
};
static void observe_chain(enum md_inode_checkpoint point,void *context) {
    struct chain_observation *o=context;
    count_publications(point,o->count);
    if (point==MD_PUBLICATION_INTENT && o->retained>=0) assert(!close(o->retained));
}
static void check_directory_close(struct md_inode_store *s,int observer,int parent,int child) {
    char data[512];
    ssize_t n=md_inode_watch_read(s,observer,data,sizeof(data),NULL,NULL);
    assert(n>0);
    unsigned named=0,self=0;
    for (size_t at=0;at<(size_t)n;) {
        struct md_test_watch_event e;
        assert(md_test_watch_next(data,(size_t)n,&at,&e));
        assert(e.mask==(IN_CLOSE_NOWRITE|IN_ISDIR));
        if (e.wd==parent && !strcmp(e.name,"b")) ++named;
        else if (e.wd==child && !*e.name) ++self;
        else assert(0);
    }
    assert(named==1 && self==1 && !md_inode_watch_bytes(s,observer));
}
static void chain(const char *path,int interrupt,int cold) {
    struct md_inode_store *s;
    int root,other=setup(path,&s,&root);
    struct md_identity admin=md_identity_new(0,0);
    s->identity=&admin;
    const char *names[]={"work/a","work/a/b","work/a/b/data"};
    assert(!md_inode_mkdir(s,-1,names[0],0755) && !md_inode_mkdir(s,-1,names[1],0711));
    int held[]={md_inode_open(s,-1,names[0],O_RDONLY|O_DIRECTORY,0),
        md_inode_open(s,-1,names[1],O_RDONLY|O_DIRECTORY,0),md_inode_create(s,-1,names[2],0600)};
    assert(held[0]>=0 && held[1]>=0 && held[2]>=0 && write(held[2],"body",4)==4);
    struct stat expected[3];
    for (int i=0;i<3;i++) {
        struct timespec times[2]={{0,UTIME_OMIT},{1650000001+i,987654321}};
        assert(!futimens(held[i],times) && !md_inode_fstat(s,held[i],&expected[i]));
    }
    if (interrupt<0) {
        struct chain_observation io={.retained=-1};
        if (interrupt==-2) {
            io.retained=openat(held[0],"b",O_RDONLY|O_DIRECTORY);
            assert(io.retained>=0);
        }
        int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
        int wd[3];
        for (int i=0;i<3;i++)
            assert((wd[i]=md_inode_watch_add(s,observer,held[i],IN_OPEN|IN_CLOSE|IN_MOVE_SELF|IN_MOVE))>0);
        assert(!md_inode_watch_bytes(s,observer));
        md_inode_observe(s,observe_chain,&io);
        assert(!md_inode_link(s,-1,names[2],-1,"alias",0));
        md_inode_observe(s,NULL,NULL);
        assert(io.count[MD_PUBLICATION_INTENT]==1 && io.count[MD_PUBLICATION_CATALOGUED]==1 &&
            io.count[MD_PUBLICATION_STAGED]==1);
        if (io.retained>=0) check_directory_close(s,observer,wd[0],wd[1]);
        else assert(!md_inode_watch_bytes(s,observer));
        close(observer);
    } else {
        pid_t pid=fork(); assert(pid>=0);
        if (!pid) {
            struct md_inode_store *child=NULL; assert(!md_inode_store_open(path,0,&child));
            child->identity=&admin;
            kill_point=KILL_AFTER_RENAME; skip_point=interrupt;
            (void)md_inode_link(child,-1,names[2],-1,"alias",0); _exit(97);
        }
        int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        if (cold) { md_inode_store_close(s); assert(!md_inode_store_open(path,0,&s)); s->identity=&admin; }
    }
    struct stat st;
    assert(md_inode_stat(s,-1,"alias",0,&st)==(interrupt<0 ? 0 : -ENOENT));
    assert(!mdi_begin(s,0));
    for (int i=0;i<3;i++) {
        struct mdi_node node;
        assert(!mdi_fd(s,held[i],&node) && !node.native);
    }
    assert(!mdi_finish(s,0));
    for (int i=0;i<3;i++) {
        assert(!md_inode_stat(s,-1,names[i],0,&st));
        assert(st.st_ino==expected[i].st_ino && st.st_mode==expected[i].st_mode);
        assert(st.st_mtim.tv_sec==expected[i].st_mtim.tv_sec && st.st_mtim.tv_nsec==expected[i].st_mtim.tv_nsec);
        close(held[i]);
    }
    assert(st.st_nlink==(interrupt<0 ? 2 : 1) && st.st_size==4);
    close(root); close(other); md_inode_store_close(s); md_identity_release(&admin);
}
static void check_quiet(struct md_inode_store *s,int observer) {
    if (!md_inode_watch_bytes(s,observer)) return;
    char data[4096];
    ssize_t n=md_inode_watch_read(s,observer,data,sizeof(data),NULL,NULL);
    for (size_t i=0;n>0 && i<(size_t)n;) {
        struct md_test_watch_event e;
        assert(md_test_watch_next(data,(size_t)n,&i,&e));
        fprintf(stderr,"unexpected: wd=%d mask=%x name=%s\n",e.wd,e.mask,e.name);
    }
    assert(0);
}
static void check_empty(const char *path,int catalogue) {
    struct md_inode_store *s;
    int parent,fd=setup(path,&s,&parent);
    struct md_identity admin=md_identity_new(0,0);
    s->identity=&admin;
    assert(!md_inode_mkdir(s,parent,"target",0755) && !md_inode_mkdir(s,parent,"source",0755));
    int dir=md_inode_open(s,parent,"target",O_RDONLY|O_DIRECTORY,0);
    assert(dir>=0);
    char id[33];
    if (catalogue) assert(!md_inode_root_id(s,dir,id));
    int child=md_inode_create(s,dir,"child",0600);
    assert(child>=0 && !close(child));
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    unsigned mask=IN_OPEN|IN_CLOSE|IN_ACCESS;
    assert(md_inode_watch_add(s,observer,parent,mask)>0 && md_inode_watch_add(s,observer,dir,mask)>0);
    check_quiet(s,observer);
    assert(md_inode_unlink(s,parent,"target",AT_REMOVEDIR)==-ENOTEMPTY);
    check_quiet(s,observer);
    assert(md_inode_rename(s,parent,"source",parent,"target",0)==-ENOTEMPTY);
    check_quiet(s,observer);
    char page[512];
    assert(md_inode_getdents(s,dir,page,sizeof(page))>0 && md_inode_watch_bytes(s,observer)>0);
    close(observer); close(dir); close(parent); close(fd); md_inode_store_close(s); md_identity_release(&admin);
}
static void siblings(const char *path,int interrupt) {
    struct md_inode_store *s;
    int parent,file=setup(path,&s,&parent);
    struct md_identity admin=md_identity_new(0,0);
    s->identity=&admin;
    assert(!md_inode_mkdir(s,parent,"dir",0711) && !md_inode_symlink(s,"file",parent,"link"));
    int sub=md_inode_open(s,parent,"dir",O_RDONLY|O_DIRECTORY,0);
    int other=md_inode_create(s,parent,"other",0600);
    assert(sub>=0 && other>=0 && write(other,"other",5)==5);
    struct stat expected[4];
    const char *names[]={"file","dir","link","other"};
    for (unsigned i=0;i<4;i++) assert(!md_inode_stat(s,parent,names[i],AT_SYMLINK_NOFOLLOW,&expected[i]));
    struct timespec times[2]={{0,UTIME_OMIT},{1650000011,987654321}};
    assert(!futimens(parent,times));
    if (interrupt) {
        pid_t pid=fork(); assert(pid>=0);
        if (!pid) {
            struct md_inode_store *child=NULL; assert(!md_inode_store_open(path,0,&child));
            kill_point=KILL_AFTER_RENAME; skip_point=1;
            (void)md_inode_store_seal(child); _exit(97);
        }
        int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        md_inode_store_close(s);
        assert(!md_inode_store_open(path,0,&s) && !s->readonly);
        s->identity=&admin;
    } else {
        int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
        int held[]={parent,file,sub,other};
        for (unsigned i=0;i<4;i++)
            assert(md_inode_watch_add(s,observer,held[i],IN_OPEN|IN_CLOSE|IN_ACCESS|IN_MOVE_SELF|IN_MOVE)>0);
        assert(!md_inode_watch_bytes(s,observer));
        unsigned count[MD_PUBLICATION_STAGED+1]={0};
        md_inode_observe(s,count_publications,count);
        assert(!md_inode_store_seal(s));
        md_inode_observe(s,NULL,NULL);
        assert(count[MD_PUBLICATION_INTENT]==1 && count[MD_PUBLICATION_CATALOGUED]==1 &&
            count[MD_PUBLICATION_STAGED]==1);
        check_quiet(s,observer);
        close(observer);
    }
    struct stat st;
    assert(!md_inode_fstat(s,parent,&st) && st.st_mtim.tv_sec==times[1].tv_sec &&
        st.st_mtim.tv_nsec==times[1].tv_nsec);
    for (unsigned i=0;i<4;i++) {
        assert(!md_inode_stat(s,parent,names[i],AT_SYMLINK_NOFOLLOW,&st));
        assert(st.st_ino==expected[i].st_ino && st.st_mode==expected[i].st_mode && st.st_uid==expected[i].st_uid);
        assert(st.st_mtim.tv_sec==expected[i].st_mtim.tv_sec && st.st_mtim.tv_nsec==expected[i].st_mtim.tv_nsec);
        assert(fstatat(parent,names[i],&st,AT_SYMLINK_NOFOLLOW)==-1 && errno==ENOENT);
    }
    assert(!md_inode_stat(s,parent,"link",0,&st) && st.st_ino==expected[0].st_ino);
    close(file); close(parent); close(other); close(sub); md_inode_store_close(s); md_identity_release(&admin);
}
static int no_compaction_sort(unsigned event,void *context,void *statement,void *elapsed) {
    (void)elapsed;
    assert(event==SQLITE_TRACE_PROFILE);
    ++*(unsigned *)context;
    /* Each newly eligible parent starts another range. Sorting the scope
     * on every lookup makes independent directories quadratic. */
    assert(!sqlite3_stmt_status(statement,SQLITE_STMTSTATUS_SORT,0));
    return 0;
}
static void partial_batch(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    assert(!md_inode_mkdir(s,-1,"a",0700) && !md_inode_mkdir(s,-1,"b",0700));
    const char *names[]={"a/a","b/b","a/c","b/d"};
    struct stat expected[4];
    for (int i=0;i<4;++i) {
        int fd=md_inode_create(s,-1,names[i],0600);
        assert(fd>=0 && write(fd,&i,sizeof(i))==sizeof(i));
        close(fd);
        assert(!md_inode_link(s,-1,names[i],-1,"alias",0));
        assert(!md_inode_unlink(s,-1,"alias",0));
        assert(!md_inode_stat(s,-1,names[i],0,&expected[i]));
    }
    s->identity=NULL; md_identity_release(&root); md_inode_store_close(s);
    for (int recovery=0;recovery<2;++recovery) {
        pid_t pid=fork(); assert(pid>=0);
        if (!pid) {
            kill_point=KILL_AFTER_RENAME; skip_point=!recovery;
            if (!md_inode_store_open_exclusive(path,&s) && !recovery) (void)md_inode_store_compact(s);
            _exit(97);
        }
        int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        assert(md_inode_store_open_inspect(path,&s)==-EBUSY && !s);
    }
    assert(!md_inode_store_open_exclusive(path,&s));
    for (int pass=0;pass<2;++pass) {
        if (pass) {
            unsigned statements=0;
            assert(!sqlite3_trace_v2(s->db,SQLITE_TRACE_PROFILE,no_compaction_sort,&statements));
            assert(!md_inode_store_compact(s));
            assert(!sqlite3_trace_v2(s->db,0,NULL,NULL) && statements);
        }
        struct md_inode_audit audit;
        assert(!md_inode_audit(s,&audit) && audit.names==(pass ? 2 : 6) && !audit.untracked);
        for (int i=0;i<4;++i) {
            int fd=md_inode_open(s,-1,names[i],O_RDONLY,0),value=-1;
            struct stat st;
            assert(fd>=0 && !md_inode_fstat(s,fd,&st) && st.st_ino==expected[i].st_ino);
            assert(read(fd,&value,sizeof(value))==sizeof(value) && value==i);
            close(fd);
        }
    }
    md_inode_store_close(s);
    puts("PASS interrupted multi-parent batch and interrupted rollback preserve all bodies");
}
static void compact(const char *path,int point,int directory) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity root=md_identity_new(0,0);
    s->identity=&root;
    assert(!md_inode_mkdir(s,-1,"work",0700));
    assert(!md_inode_mkdir(s,-1,"work/nested",0755));
    int file=md_inode_create(s,-1,"work/nested/data",0640);
    assert(file>=0 && write(file,"kept",4)==4);
    char id[33],dir_id[33],actual[33];
    assert(!md_inode_object_id(s,file,id));
    int dir=md_inode_open(s,-1,"work/nested",O_RDONLY|O_DIRECTORY,0);
    assert(dir>=0 && !md_inode_object_id(s,dir,dir_id));
    struct timespec times[2]={{0,UTIME_OMIT},{1650000011,123456789}};
    struct stat before,parent,promoted;
    assert(!futimens(dir,times) && !md_inode_stat(s,dir,".",0,&parent));
    assert(!md_inode_link(s,dir,"data",-1,"alias",0));
    assert(!md_inode_unlink(s,-1,"alias",0));
    assert(!md_inode_stat(s,dir,".",0,&promoted) && parent.st_mtim.tv_sec==promoted.st_mtim.tv_sec &&
        parent.st_mtim.tv_nsec==promoted.st_mtim.tv_nsec);
    assert(!md_inode_stat(s,dir,"data",0,&before));
    close(file); close(dir);
    struct md_inode_audit audit;
    assert(!md_inode_audit(s,&audit) && audit.names==3);
    assert(md_inode_store_compact(s)==-EBUSY);
    s->identity=NULL; md_identity_release(&root); md_inode_store_close(s);
    if (point!=-1) {
        pid_t pid=fork(); assert(pid>=0);
        if (!pid) {
            assert(!md_inode_store_open_exclusive(path,&s));
            kill_point=point; skip_point=directory; md_inode_observe(s,checkpoint,NULL);
            (void)md_inode_store_compact(s); _exit(97);
        }
        int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    }
    for (int pass=0;pass<3;++pass) {
        assert(!md_inode_store_open_exclusive(path,&s));
        if (pass) assert(!md_inode_store_compact(s));
        assert(!mdi_publication_pending(s) && !md_inode_audit(s,&audit) && !audit.untracked);
        unsigned removed=directory+(point==MD_PUBLICATION_CATALOGUED);
        assert(audit.names==(pass ? 1 : 3-removed));
        struct stat st;
        dir=md_inode_open(s,-1,"work/nested",O_RDONLY|O_DIRECTORY,0);
        assert(dir>=0 && !md_inode_object_id(s,dir,actual) && !strcmp(dir_id,actual));
        assert(!md_inode_stat(s,dir,".",0,&st) && st.st_nlink==parent.st_nlink &&
            st.st_mtim.tv_sec==parent.st_mtim.tv_sec && st.st_mtim.tv_nsec==parent.st_mtim.tv_nsec);
        assert(!md_inode_stat(s,dir,"data",0,&st) && st.st_ino==before.st_ino && st.st_dev==before.st_dev &&
            st.st_mode==before.st_mode && st.st_uid==before.st_uid && st.st_gid==before.st_gid && st.st_nlink==1);
        file=md_inode_open(s,dir,"data",O_RDONLY,0);
        char data[4];
        assert(file>=0 && !md_inode_object_id(s,file,actual) && !strcmp(id,actual) &&
            read(file,data,4)==4 && !memcmp(data,"kept",4));
        close(file); close(dir); md_inode_store_close(s);
    }
    printf("PASS exclusive compaction at %d: recovery, retry, IDs, inode, data and parent time\n",point);
}
static void errors(const char *path,int kind) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    assert(sqlite3_set_authorizer(s->db,authorize,NULL)==SQLITE_OK);
    md_inode_observe(s,checkpoint,NULL);
    fail_move=kind==0; deny_catalogue=kind==1; fail_sync=kind==2; sync_after_intent=kind==3;
    int r=promote(s,directory,fd);
    assert(r==(kind==0 ? -ENOSPC : -EIO));
    fail_move=deny_catalogue=fail_sync=sync_after_intent=0;
    if (kind==2) {
        assert(!mdi_publication_pending(s));
        struct stat st; assert(!fstatat(directory,"file",&st,AT_SYMLINK_NOFOLLOW));
        assert(!promote(s,directory,fd));
    }
    check(s,fd);
    close(fd); close(directory); md_inode_store_close(s);
    puts("PASS sync, move and catalogue failure preserve the original body and recover without replaying the guest operation");
}
static void recovery_killed(const char *path) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    int ready[2],resume[2]; assert(!pipe(ready) && !pipe(resume));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(ready[0]); close(resume[1]);
        struct md_inode_store *child; assert(!md_inode_store_open(path,0,&child));
        md_inode_observe(child,checkpoint,NULL); kill_point=MD_PUBLICATION_MOVED;
        char byte=1; assert(write(ready[1],&byte,1)==1);
        /* EVENT_WAIT: the parent has left a durable intent. Outer timeout
         * terminates a broken handshake, never substitutes elapsed time. */
        assert(read(resume[0],&byte,1)==1);
        struct stat st; (void)md_inode_stat(child,-1,"work/file",0,&st); _exit(96);
    }
    close(ready[1]); close(resume[0]); char byte;
    /* EVENT_WAIT: second owner is admitted before interruption; bounded by
     * the invocation's outer timeout. */
    assert(read(ready[0],&byte,1)==1);
    fail_move=1; assert(promote(s,directory,fd)==-ENOSPC); fail_move=0;
    struct md_inode_store *inspection=NULL;
    assert(md_inode_store_open_inspect(path,&inspection)==-EBUSY && !inspection);
    assert(write(resume[1],&byte,1)==1); close(resume[1]); close(ready[0]);
    int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    check(s,fd); close(fd); close(directory); md_inode_store_close(s);
    puts("PASS a second SIGKILL during recovery is recoverable; inspection never performs the pending mutation");
}
static void conflicts(const char *path) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    fail_move=1; assert(promote(s,directory,fd)==-ENOSPC); fail_move=0;
    assert(!renameat(directory,"file",directory,"original"));
    int foreign=openat(directory,"file",O_CREAT|O_EXCL|O_RDWR,0600); assert(foreign>=0);
    assert(write(foreign,"foreign",7)==7);
    struct stat st;
    assert(md_inode_stat(s,-1,"work/file",0,&st)==-ESTALE);
    char bytes[8]={0}; assert(pread(foreign,bytes,7,0)==7 && !strcmp(bytes,"foreign"));
    assert(!unlinkat(directory,"file",0) && !renameat(directory,"original",directory,"file"));
    close(foreign); check(s,fd);
    close(fd); close(directory); md_inode_store_close(s);
    puts("PASS conflicting identity blocks admission without replacing either file");
}
struct moved_conflict { int objects; char name[33]; mode_t kind; };
static void replace_moved(enum md_inode_checkpoint point,void *context) {
    if (point!=MD_PUBLICATION_MOVED) return;
    struct moved_conflict *c=context;
    assert(!renameat(c->objects,c->name,c->objects,"saved"));
    if (c->kind==S_IFDIR) { assert(!mkdirat(c->objects,c->name,0700)); return; }
    if (c->kind==S_IFLNK) { assert(!symlinkat("foreign",c->objects,c->name)); return; }
    int fd=openat(c->objects,c->name,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    assert(fd>=0 && write(fd,"foreign",7)==7);
    assert(!mdi_native_metadata(0,fd,41,42,0640,true) && !close(fd));
}
static void moved_conflict(const char *path,mode_t kind) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    if (kind!=S_IFREG) {
        assert(!close(fd) && !unlinkat(directory,"file",0));
        if (kind==S_IFDIR) assert(!mkdirat(directory,"file",0700));
        else assert(!symlinkat("original",directory,"file"));
        fd=openat(directory,"file",O_PATH|O_NOFOLLOW|O_CLOEXEC);
        assert(fd>=0);
    }
    struct moved_conflict c={.objects=s->objects,.kind=kind};
    assert(!md_inode_object_id(s,fd,c.name));
    md_inode_observe(s,replace_moved,&c);
    int result=promote(s,directory,fd);
    md_inode_observe(s,NULL,NULL);
    if (kind==S_IFREG) assert(result==-EIO);
    assert((result==-EIO || result==-ESTALE) && mdi_publication_pending(s));
    struct stat original,other;
    assert(!fstat(fd,&original) && !fstatat(s->objects,c.name,&other,AT_SYMLINK_NOFOLLOW));
    assert((other.st_mode&S_IFMT)==kind && other.st_ino!=original.st_ino);
    if (kind==S_IFREG) {
        int file=openat(s->objects,c.name,O_RDONLY|O_CLOEXEC);
        char data[8];
        assert(file>=0 && read(file,data,sizeof(data))==7 && !memcmp(data,"foreign",7));
        assert(!close(file));
    }
    assert(!unlinkat(s->objects,c.name,kind==S_IFDIR ? AT_REMOVEDIR : 0));
    assert(!renameat(s->objects,"saved",s->objects,c.name));
    if (kind==S_IFREG) check(s,fd);
    else {
        assert(!md_inode_stat(s,-1,"work/file",AT_SYMLINK_NOFOLLOW,&other));
        assert(other.st_ino==original.st_ino && !mdi_publication_pending(s));
    }
    close(fd); close(directory); md_inode_store_close(s);
}
static void hot_path(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    int fd=md_inode_create(s,-1,"ordinary",0600); assert(fd>=0); close(fd);
    journal_queries=0; assert(sqlite3_trace_v2(s->db,SQLITE_TRACE_STMT,trace,NULL)==SQLITE_OK);
    for (int i=0;i<100;++i) {
        struct stat st; assert(!md_inode_stat(s,-1,"ordinary",0,&st));
        assert(!md_inode_link(s,-1,"ordinary",-1,"alias",0));
        assert(!md_inode_unlink(s,-1,"alias",0));
    }
    assert(!journal_queries); md_inode_store_close(s);
    puts("PASS steady-state filesystem operations never query the publication journal");
}
static void snapshots(const char *path,const char *left_path,const char *right_path) {
    struct md_inode_store *base,*left,*right;
    int directory,fd=setup(path,&base,&directory);
    assert(!promote(base,directory,fd));
    assert(!md_inode_link(base,-1,"work/file",-1,"work/alias",0));
    assert(!md_inode_store_seal(base));
    assert(!md_inode_store_open(left_path,1,&left) && !md_inode_store_open(right_path,1,&right));
    assert(!md_inode_snapshot(base,left) && !md_inode_snapshot(base,right));
    int reader=md_inode_open(left,-1,"work/file",O_RDONLY,0); assert(reader>=0);
    char *mapped=mmap(NULL,4096,PROT_READ,MAP_SHARED,reader,0); assert(mapped!=MAP_FAILED);
    struct stat before,after,physical;
    assert(!md_inode_fstat(left,reader,&before));
    int writer=md_inode_open(left,-1,"work/alias",O_RDWR,0); assert(writer>=0);
    assert(pwrite(writer,"private!",8,0)==8);
    assert(!md_inode_fstat(left,writer,&after) && before.st_dev==after.st_dev && before.st_ino==after.st_ino);
    assert(!fstat(writer,&physical) && physical.st_ino!=before.st_ino);
    assert(!memcmp(mapped,"contents",8));
    int other=md_inode_open(right,-1,"work/file",O_RDONLY,0); assert(other>=0);
    char bytes[8]; assert(pread(other,bytes,8,0)==8 && !memcmp(bytes,"contents",8));
    assert(pread(fd,bytes,8,0)==8 && !memcmp(bytes,"contents",8));
    int current=md_inode_open(left,-1,"work/file",O_RDONLY,0); assert(current>=0);
    assert(pread(current,bytes,8,0)==8 && !memcmp(bytes,"private!",8));
    struct md_inode_audit audit;
    assert(!md_inode_audit(base,&audit) && !md_inode_audit(left,&audit) && !md_inode_audit(right,&audit));
    close(current); close(other); close(writer); munmap(mapped,4096); close(reader); close(fd); close(directory);
    md_inode_store_close(right); md_inode_store_close(left); md_inode_store_close(base);
    puts("PASS promoted body enters existing shared-source snapshots and COW with stable logical identity and isolated aliases");
}
static void admission(const char *path) {
    struct md_inode_store *s;
    int directory,fd=setup(path,&s,&directory);
    struct stat st; assert(!fstat(fd,&st));
    struct mdi_node parent,node;
    assert(!mdi_begin(s,0) && !mdi_fd(s,directory,&parent));
    assert(!mdi_begin(s,0));
    assert(mdi_publication_promote(s,&parent,"file",&st,&node)==-EDEADLK);
    assert(!mdi_finish(s,0) && !mdi_finish(s,0));
    assert(!mdi_begin(s,1));
    assert(!mdi_sql(s,"INSERT INTO properties VALUES('test-publication',1)"));
    assert(mdi_publication_promote(s,&parent,"file",&st,&node)==-EDEADLK);
    assert(mdi_finish(s,-ECANCELED)==-ECANCELED);
    assert(!mdi_begin(s,0));
    assert(mdi_publication_promote(s,&parent,"../file",&st,&node)==-EINVAL);
    struct stat wrong=st; ++wrong.st_ino;
    assert(mdi_publication_promote(s,&parent,"file",&wrong,&node)==-ESTALE);
    assert(!mdi_finish(s,0));
    assert(!mdi_publication_pending(s));
    assert(!promote(s,directory,fd)); check(s,fd);
    close(fd); close(directory); md_inode_store_close(s);
    puts("PASS nested/dirty transaction, unsafe name and stale inode are rejected before intent publication");
}
static void overlay_killed(const char *path,int point,int upper,int cold) {
    struct md_inode_store *s=NULL,*view=NULL;
    assert(!md_inode_store_open(path,1,&s));
    struct md_identity ids=md_identity_new(0,0); s->identity=&ids;
    const char *names[]={"lower","upper","work"}; int directories[3];
    for (unsigned i=0;i<3;++i) {
        assert(!md_inode_mkdir(s,-1,names[i],0755));
        directories[i]=md_inode_open(s,-1,names[i],O_RDONLY|O_DIRECTORY,0); assert(directories[i]>=0);
    }
    assert(!md_inode_view_create(s,MD_FILESYSTEM_OVERLAY,&view));
    assert(!md_inode_overlay_layer(view,s,directories[0],1));
    assert(!md_inode_overlay_prepare_upper(view,s,directories[1],directories[2],1));
    assert(!md_inode_overlay_activate(view) && !md_inode_overlay_stash(view,&ids)); view->identity=&ids;
    int fd=md_inode_create(view,-1,"file",0644); assert(fd>=0 && write(fd,"overlay",7)==7);
    int original=md_inode_open(s,directories[1],"file",O_RDONLY,0); assert(original>=0);
    char a[33],b[33],after[33];
    assert(!md_inode_object_id(view,fd,a) && !md_inode_object_id(s,original,b) && strcmp(a,b));
    int merged=md_inode_open(view,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(merged>=0);
    int watchers[2]={md_inode_watch_create(s,IN_NONBLOCK),md_inode_watch_create(view,IN_NONBLOCK)};
    assert(watchers[0]>=0 && watchers[1]>=0);
    unsigned mask=IN_CREATE|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO;
    assert(md_inode_watch_add(s,watchers[0],directories[1],mask)>0);
    assert(md_inode_watch_add(view,watchers[1],merged,mask)>0);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        struct md_inode_store *child=NULL;
        assert(!md_inode_store_reconnect(upper ? s->lifetime : view->lifetime,&child)); child->identity=&ids;
        kill_point=point; md_inode_observe(child,checkpoint,NULL);
        (void)md_inode_link(child,upper ? directories[1] : -1,"file",upper ? directories[1] : -1,"alias",0);
        _exit(96);
    }
    int status; assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    if (cold) {
        close(watchers[0]); close(watchers[1]); md_inode_store_close(view); view=NULL;
        md_inode_store_close(s); s=NULL; assert(!md_inode_store_open(path,0,&s)); s->identity=&ids;
    }
    struct stat st;
    assert(!md_inode_stat(s,directories[1],"file",0,&st) && st.st_size==7 && st.st_nlink==1);
    assert(!md_inode_object_id(s,original,after) && !strcmp(b,after));
    if (!cold) {
        assert(!md_inode_stat(view,-1,"file",0,&st) && st.st_size==7 && st.st_nlink==1);
        assert(!md_inode_object_id(view,fd,after) && !strcmp(a,after));
        assert(md_inode_watch_bytes(s,watchers[0])==0 && md_inode_watch_bytes(view,watchers[1])==0);
        close(watchers[0]); close(watchers[1]); md_inode_store_close(view);
    }
    close(fd); close(original); close(merged);
    for (unsigned i=0;i<3;++i) close(directories[i]);
    md_inode_store_close(s); md_identity_release(&ids);
    printf("PASS overlay SIGKILL at %d upper=%d cold=%d: both projections, identity and no false namespace events\n",point,upper,cold);
}
static void overlay_sync_batch(const char *path) {
    struct md_inode_store *s=NULL,*view=NULL;
    assert(!md_inode_store_open(path,1,&s));
    assert(!md_inode_mkdir(s,-1,"lower",0700));
    int lower=md_inode_open(s,-1,"lower",O_RDONLY|O_DIRECTORY,0); assert(lower>=0);
    for (unsigned i=0;i<64;++i) {
        char name[32]; snprintf(name,sizeof(name),"dir-%u",i);
        assert(!md_inode_mkdir(s,lower,name,0700));
    }
    assert(!md_inode_view_create(s,MD_FILESYSTEM_OVERLAY,&view));
    struct md_inode_statistics stats={0}; md_inode_measure(view,&stats);
    fail_sync=1;
    assert(md_inode_overlay_layer(view,s,lower,1)==-EIO);
    fail_sync=0;
    assert(stats.sync_directory.calls==1 && !view->directory_sync_batch);
    struct stat st;
    assert(md_inode_stat(view,-1,"dir-0",0,&st)==-ENOENT);
    assert(!md_inode_overlay_layer(view,s,lower,1));
    assert(stats.sync_directory.calls==2 && !view->directory_sync_batch);
    struct md_inode_lifetime *lifetime=md_inode_lifetime_retain(view->lifetime);
    md_inode_store_close(view); view=NULL;
    assert(!md_inode_store_reconnect(lifetime,&view));
    md_inode_lifetime_release(lifetime);
    for (unsigned i=0;i<64;++i) {
        char name[32]; snprintf(name,sizeof(name),"dir-%u",i);
        assert(!md_inode_stat(view,-1,name,0,&st) && S_ISDIR(st.st_mode));
    }
    md_inode_store_close(view); close(lower); md_inode_store_close(s);
    puts("PASS overlay durability batch: one directory sync, failure rollback, retry and reconnect");
}
int main(int argc,char **argv) {
    assert(argc==2 && argv[1][0]=='/' && !mkdir(argv[1],0700));
    char path[PATH_MAX];
    for (int move=-2;move<3;++move) for (int cold=0;cold<=(move>=0);++cold) {
        snprintf(path,sizeof(path),"%s/chain-%d-%d",argv[1],move,cold);
        chain(path,move,cold);
    }
    puts("PASS ordered path publication, silent moves and recovery after each rename");
    for (int catalogue=0;catalogue<2;++catalogue) {
        snprintf(path,sizeof(path),"%s/empty-%d",argv[1],catalogue);
        check_empty(path,catalogue);
    }
    puts("PASS failed rmdir and rename deliver no private directory read events");
    for (int interrupted=0;interrupted<2;++interrupted) {
        snprintf(path,sizeof(path),"%s/siblings-%d",argv[1],interrupted);
        siblings(path,interrupted);
    }
    puts("PASS heterogeneous directory publication and recovery after a partial move");
    snprintf(path,sizeof(path),"%s/batch",argv[1]); partial_batch(path);
    snprintf(path,sizeof(path),"%s/exceptions",argv[1]); exceptions(path);
    const int compaction[]={-1,MD_PUBLICATION_INTENT,KILL_AFTER_RENAME,MD_PUBLICATION_MOVED,
        MD_PUBLICATION_STAGED,MD_PUBLICATION_CATALOGUED};
    for (unsigned i=0;i<sizeof(compaction)/sizeof(*compaction);++i)
        for (int dir=0;dir<=!!i;++dir) {
            snprintf(path,sizeof(path),"%s/compact-%u-%d",argv[1],i,dir);
            compact(path,compaction[i],dir);
        }
    snprintf(path,sizeof(path),"%s/pinned",argv[1]); pinned_lookup(path,0);
    snprintf(path,sizeof(path),"%s/filtered-pinned",argv[1]); filtered_lookup(path);
    for (int cold=0;cold<2;++cold) {
        snprintf(path,sizeof(path),"%s/renamed-%d",argv[1],cold);
        killed(path,KILL_AFTER_RENAME,cold);
    }
    snprintf(path,sizeof(path),"%s/io",argv[1]); watch_promotion(path,0);
    snprintf(path,sizeof(path),"%s/close",argv[1]); watch_promotion(path,1);
    snprintf(path,sizeof(path),"%s/success",argv[1]); success(path);
    snprintf(path,sizeof(path),"%s/renumbered-intent",argv[1]); renumbered_intent(path);
    snprintf(path,sizeof(path),"%s/overlay-sync",argv[1]); overlay_sync_batch(path);
    const int points[]={MD_PUBLICATION_INTENT,MD_PUBLICATION_MOVED,MD_PUBLICATION_STAGED,MD_PUBLICATION_CATALOGUED};
    for (unsigned i=0;i<sizeof(points)/sizeof(*points);++i) for (int cold=0;cold<2;++cold) {
        snprintf(path,sizeof(path),"%s/kill-%u-%d",argv[1],i,cold); killed(path,points[i],cold);
    }
    for (unsigned i=0;i<sizeof(points)/sizeof(*points);++i) for (int upper=0;upper<2;++upper) for (int cold=0;cold<2;++cold) {
        snprintf(path,sizeof(path),"%s/overlay-%u-%d-%d",argv[1],i,upper,cold); overlay_killed(path,points[i],upper,cold);
    }
    for (int i=0;i<4;++i) {
        snprintf(path,sizeof(path),"%s/error-%d",argv[1],i); errors(path,i);
    }
    snprintf(path,sizeof(path),"%s/conflict",argv[1]); conflicts(path);
    snprintf(path,sizeof(path),"%s/replaced",argv[1]); moved_conflict(path,S_IFREG);
    snprintf(path,sizeof(path),"%s/replaced-link",argv[1]); moved_conflict(path,S_IFLNK);
    snprintf(path,sizeof(path),"%s/replaced-dir",argv[1]); moved_conflict(path,S_IFDIR);
    snprintf(path,sizeof(path),"%s/recovery",argv[1]); recovery_killed(path);
    snprintf(path,sizeof(path),"%s/hot",argv[1]); hot_path(path);
    snprintf(path,sizeof(path),"%s/admission",argv[1]); admission(path);
    char left[PATH_MAX],right[PATH_MAX];
    snprintf(left,sizeof(left),"%s/left",argv[1]); snprintf(right,sizeof(right),"%s/right",argv[1]);
    snprintf(path,sizeof(path),"%s/base",argv[1]); snapshots(path,left,right);
    return 0;
}
