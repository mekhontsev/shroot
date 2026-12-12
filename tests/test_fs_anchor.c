#define _GNU_SOURCE
#include "test_format.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "fd_messages.h"
#include "fd_cleanup.h"
#include "fs_wire.h"
#include "mount_graph.h"
#include "statx_abi.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned descriptors(void) {
    DIR *dir=opendir("/proc/self/fd"); assert(dir);
    unsigned n=0; struct dirent *entry;
    while ((entry=readdir(dir))) if (strcmp(entry->d_name,".") && strcmp(entry->d_name,"..")) ++n;
    closedir(dir); return n;
}
static struct md_fs_result request(struct md_filesystem *fs, const struct md_fs_anchor *origin,
        int fd, unsigned op, const char *path, unsigned flags, uint64_t resolve, struct md_fs_anchor **capture) {
    struct md_fs_request q={.operation=op,.directory={fd,-1},.origin={origin,NULL},
        .path={path,NULL},.flags=flags,.resolve=resolve,.mode=op==MD_FS_FSTAT ? MD_FS_STAT_MOUNT : 0};
    struct md_fs_result out;
    struct md_fs_output output={.origin=capture};
    md_fs_execute(fs,&q,&out,&output);
    assert(!fs->store->directory_pins);
    return out;
}
static struct md_fs_anchor *anchor(struct md_filesystem *fs, const char *path) {
    struct md_fs_anchor *p=NULL;
    struct md_fs_result r=request(fs,NULL,-1,MD_FS_OPEN,path,O_PATH,0,&p);
    assert(!r.error && r.fd>=0 && p); close(r.fd); return p;
}
static struct md_fs_result relative(struct md_filesystem *fs, const struct md_fs_anchor *base,
        const char *path, unsigned flags, uint64_t resolve, struct md_fs_anchor **capture) {
    return request(fs,base,md_fs_anchor_fd(base),MD_FS_OPEN,path,flags,resolve,capture);
}
static void opens(struct md_filesystem *fs, const struct md_fs_anchor *base,
        const char *path, unsigned flags, uint64_t resolve, int error) {
    struct md_fs_result r=relative(fs,base,path,flags,resolve,NULL);
    if (r.error!=error) fprintf(stderr,"anchor open %s flags=%u resolve=%llu: %d expected %d\n",
        path,flags,(unsigned long long)resolve,r.error,error);
    assert(r.error==error);
    if (!error) { assert(r.fd>=0); close(r.fd); } else assert(r.fd==-1);
}
static void contents(const char *path) {
    int fd=open(path,O_CREAT|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    assert(write(fd,"value",5)==5); close(fd);
}
static unsigned close_event(int watch) {
    struct inotify_event event;
    ssize_t n=read(watch,&event,sizeof(event));
    if (n<0) { assert(errno==EAGAIN); return 0; }
    assert(n==sizeof(event) && !event.len && (event.mask&~IN_ISDIR)==IN_CLOSE_NOWRITE);
    return event.mask;
}
static void path_anchor_events(struct md_filesystem *fs,const char *host,const char *suffix,mode_t kind) {
    char guest[PATH_MAX],path[PATH_MAX];
    test_format(guest,sizeof(guest),"/prepared%s",suffix);
    test_format(path,sizeof(path),"%s%s",host,suffix);
    struct md_fs_anchor *origin=NULL;
    struct md_fs_result r=request(fs,NULL,-1,MD_FS_OPEN,guest,O_PATH|O_CLOEXEC,0,&origin);
    assert(!r.error && r.fd>=0 && origin);
    struct md_fs_anchor *reopened_origin=NULL;
    struct md_fs_result reopened=request(fs,origin,r.fd,MD_FS_REOPEN,NULL,
        O_PATH|O_CLOEXEC,0,&reopened_origin);
    assert(!reopened.error && reopened.fd>=0 && reopened_origin);
    struct md_fs_result named=request(fs,NULL,-1,MD_FS_OPEN,guest,O_PATH|O_CLOEXEC,0,NULL);
    assert(!named.error && named.fd>=0);
    struct md_fs_anchor *data_origin=NULL;
    struct md_fs_result data=request(fs,origin,r.fd,MD_FS_REOPEN,NULL,O_RDONLY,0,&data_origin);
    assert(!data.error && data.fd>=0 && data_origin);
    int direct=open(path,O_PATH|O_CLOEXEC); assert(direct>=0);
    int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    assert(watch>=0 && inotify_add_watch(watch,path,IN_OPEN|IN_CLOSE)>=0);
    assert(!close(direct)); unsigned native=close_event(watch);
    md_fs_anchor_release(reopened_origin);
    assert(!close_event(watch));
    assert(!close(reopened.fd) && close_event(watch)==native);
    md_fs_anchor_release(origin);
    assert(!close_event(watch));
    struct stat st; assert(!fstat(r.fd,&st) && (st.st_mode&S_IFMT)==kind);
    assert(!close(r.fd) && close_event(watch)==native);
    assert(!close(named.fd) && close_event(watch)==native);
    /* A derived data open must not extend the public O_PATH description's lifetime. */
    close(watch);
    md_fs_anchor_release(data_origin); assert(!close(data.fd));
}
static void data_anchor_reopen(struct md_filesystem *fs,const char *guest,unsigned initial_flags,int one_slot) {
    struct md_fs_anchor *origin=NULL,*next=NULL;
    struct md_fs_result first=request(fs,NULL,-1,MD_FS_OPEN,guest,initial_flags,0,&origin);
    assert(!first.error && first.fd>=0 && origin);
    char path[64]; md_descriptor_path(path,0,(unsigned)first.fd);
    for (int limited=0;limited<=one_slot;++limited) {
        int watch=inotify_init1(IN_NONBLOCK|IN_CLOEXEC); assert(watch>=0);
        unsigned before=descriptors();
        struct rlimit original,limit;
        if (limited) {
            assert(!getrlimit(RLIMIT_NOFILE,&original));
            int free_slot=dup(first.fd); assert(free_slot>=0 && !close(free_slot));
            limit=original; limit.rlim_cur=(rlim_t)free_slot+1;
            assert(!setrlimit(RLIMIT_NOFILE,&limit));
        }
        struct md_fs_result second=request(fs,origin,first.fd,MD_FS_REOPEN,NULL,O_RDONLY,0,&next);
        if (limited) assert(!setrlimit(RLIMIT_NOFILE,&original));
        if (second.error) fprintf(stderr,"data reopen %s one-slot=%d: %d\n",guest,limited,second.error);
        assert(!second.error && second.fd>=0 && next);
        assert(inotify_add_watch(watch,path,IN_CLOSE)>=0);
        unsigned added=descriptors()-before;
        md_fs_anchor_release(next); next=NULL;
        unsigned extra=close_event(watch);
        if (extra) fprintf(stderr,"data reopen %s origin release: mask=%#x\n",guest,extra);
        if (added!=1) fprintf(stderr,"data reopen %s: %u additional descriptors\n",guest,added);
        assert(!extra && added==1);
        assert(!close(second.fd) && (close_event(watch)&~IN_ISDIR)==IN_CLOSE_NOWRITE);
        assert(!close(watch));
    }
    md_fs_anchor_release(origin); assert(!close(first.fd));
}
static void capture_failure(struct md_filesystem *fs) {
    unsigned before=descriptors();
    int stream[2]; assert(!pipe2(stream,O_CLOEXEC));
    int pin=stream[0], control=stream[1];
    struct rlimit original; assert(!getrlimit(RLIMIT_NOFILE,&original));
    struct rlimit limited=original; if (limited.rlim_cur>256) limited.rlim_cur=256;
    assert(!setrlimit(RLIMIT_NOFILE,&limited));
    int held[256]; unsigned count=0;
    for (;;) {
        int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if (fd<0) { assert(errno==EMFILE); break; }
        assert(count<256); held[count++]=fd;
    }
    struct md_fs_anchor *p=NULL;
    struct md_fs_output output={.origin=&p};
    struct md_fs_result out={.fd=pin,.open_completion={.kind=MD_OPEN_PIPE,.control=control}};
    md_view_capture(fs,fs->mounts,NULL,&out,&output);
    assert(out.error==-EMFILE && out.fd==-1 && !p && out.open_completion.kind==MD_OPEN_READY);
    assert(fcntl(pin,F_GETFD)<0 && errno==EBADF);
    assert(fcntl(control,F_GETFD)<0 && errno==EBADF);
    while (count) close(held[--count]);
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    assert(descriptors()==before);
}
static void backing_sources(struct md_inode_store *s) {
    unsigned before=descriptors();
    int created=md_inode_create(s,-1,"/source-file",0600); assert(created>=0); close(created);
    assert(!md_inode_mkdir(s,-1,"/source-dir",0700));
    assert(!md_inode_symlink(s,"missing-target",-1,"/source-link"));
    const char *names[]={"/source-file","/source-dir","/source-link"};
    for (unsigned i=0;i<3;++i) {
        int flags=O_PATH|O_NOFOLLOW|O_CLOEXEC|(i==1 ? O_DIRECTORY : 0);
        int fd=md_inode_open(s,-1,names[i],flags,0); assert(fd>=0);
        struct stat original; assert(!fstat(fd,&original));
        char source[96];
        assert(md_inode_descriptor_source(s,fd,source,1,1)==-ERANGE);
        assert(!md_inode_descriptor_source(s,fd,source,sizeof(source),1));
        assert(!md_inode_rename(s,-1,names[i],-1,"/source-moved",0));
        assert(!md_inode_unlink(s,-1,"/source-moved",i==1 ? AT_REMOVEDIR : 0));
        int opened=open(source,flags); assert(opened>=0);
        struct stat actual; assert(!fstat(opened,&actual));
        assert(actual.st_dev==original.st_dev && actual.st_ino==original.st_ino
            && actual.st_mode==original.st_mode);
        assert(fcntl(opened,F_GETFL)==(flags&~O_CLOEXEC));
        close(opened); close(fd);
    }
    int native=open("/dev/null",O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(native>=0);
    char source[96]; assert(md_inode_descriptor_source(s,native,source,sizeof(source),1)==-EXDEV);
    close(native); assert(descriptors()==before);
    puts("PASS backing-source lease preserves object/type/status after guest rename and unlink, without descriptor allocation");
}
static void pinned_opens(struct md_filesystem *fs) {
    unsigned before=descriptors();
    int fd=md_inode_create(fs->store,-1,"/pinned-open",0600); assert(fd>=0);
    assert(write(fd,"value",5)==5 && !close(fd));
    struct md_fs_anchor *origin=NULL;
    struct md_fs_result r=request(fs,NULL,-1,MD_FS_OPEN,"/pinned-open",O_RDONLY,0,&origin);
    assert(!r.error && r.fd>=0 && origin && r.open_completion.kind==MD_OPEN_READY);
    assert(!md_fs_anchor_check_fd(origin,r.fd));
    assert((fcntl(md_fs_anchor_fd(origin),F_GETFL)&O_PATH) && !(fcntl(r.fd,F_GETFL)&O_PATH));
    assert(!md_inode_unlink(fs->store,-1,"/pinned-open",0));
    char data[5]; assert(read(r.fd,data,5)==5 && !memcmp(data,"value",5));
    int probe=md_open_pinned(md_fs_anchor_fd(origin),O_RDONLY);
    assert(probe>=0 && read(probe,data,5)==5 && !memcmp(data,"value",5));
    close(probe); close(r.fd); md_fs_anchor_release(origin); origin=NULL;
    fd=md_inode_create(fs->store,-1,"/pinned-open",0600); assert(fd>=0); close(fd);
    r=request(fs,NULL,-1,MD_FS_OPEN,"/pinned-open",O_WRONLY|O_TRUNC,0,&origin);
    assert(!r.error && r.fd>=0 && origin && r.open_completion.kind==MD_OPEN_READY);
    assert((fcntl(r.fd,F_GETFL)&O_ACCMODE)==O_WRONLY && write(r.fd,"value",5)==5);
    close(r.fd); md_fs_anchor_release(origin); origin=NULL;
    r=request(fs,NULL,-1,MD_FS_OPEN,"/pinned-open",O_WRONLY|O_APPEND,0,&origin);
    assert(!r.error && r.fd>=0 && origin && (fcntl(r.fd,F_GETFL)&O_APPEND));
    assert(write(r.fd,"!",1)==1); close(r.fd); md_fs_anchor_release(origin); origin=NULL;
    struct rlimit original; assert(!getrlimit(RLIMIT_NOFILE,&original));
    struct rlimit limited=original; if (limited.rlim_cur>256) limited.rlim_cur=256;
    assert(!setrlimit(RLIMIT_NOFILE,&limited));
    int held[256]; unsigned count=0;
    for (;;) {
        fd=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if (fd<0) { assert(errno==EMFILE); break; }
        assert(count<256); held[count++]=fd;
    }
    assert(count); close(held[--count]);
    r=request(fs,NULL,-1,MD_FS_OPEN,"/pinned-open",O_WRONLY|O_TRUNC,0,&origin);
    assert(r.error==-EMFILE && r.fd==-1 && !origin);
    fd=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(fd>=0); close(fd);
    while (count) close(held[--count]);
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    struct stat st; assert(!md_inode_stat(fs->store,-1,"/pinned-open",0,&st) && st.st_size==6);
    assert(!md_inode_unlink(fs->store,-1,"/pinned-open",0));
    assert(descriptors()==before);
    puts("PASS shared pinned open: one identity, independent data OFD, write/append/truncate, open-unlinked and pre-effect EMFILE cleanup");
}
static void directory_identity(struct md_filesystem *fs) {
    struct md_inode_store *s=fs->store;
    const struct md_identity *previous=s->identity;
    struct md_identity owner=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&owner;
    assert(!md_inode_mkdir(s,-1,"/pinned-directory",0755));
    int file=md_inode_create(s,-1,"/pinned-directory/value",0644); assert(file>=0);
    struct md_fs_anchor *base=anchor(fs,"/pinned-directory");
    int fd=md_fs_anchor_fd(base);
    struct md_fs_context context={.filesystem=fs};
    int stream=md_open_pinned(fd,O_RDONLY|O_DIRECTORY);
    assert(stream>=0);
    struct md_fs_request scan={.operation=MD_FS_GETDENTS,.directory={stream,-1},.origin={base,NULL}};
    assert(md_fs_context_operation_window(&context,&scan,0)==s);
    scan.directory[0]=file;
    assert(!md_fs_context_operation_window(&context,&scan,0));
    scan.directory[0]=stream; scan.origin[0]=NULL;
    assert(!md_fs_context_operation_window(&context,&scan,0));
    assert(!close(stream));
    s->identity=&user;
    opens(fs,base,"value",O_RDONLY,0,0);
    s->identity=&owner;
    assert(!md_inode_import_metadata(s,fd,0,0,0700));
    s->identity=&user;
    opens(fs,base,"value",O_RDONLY,0,-EACCES);
    s->identity=&owner;
    assert(!md_inode_import_metadata(s,fd,0,0,0755));
    assert(!md_inode_rename(s,-1,"/pinned-directory",-1,"/pinned-moved",0));
    assert(!ftruncate(file,17));
    struct md_fs_result r=request(fs,base,fd,MD_FS_STAT,"value",0,0,NULL);
    assert(!r.error && r.info.size==17);
    assert(!md_inode_mkdir(s,-1,"/pinned-target",0755));
    struct md_fs_anchor *target=anchor(fs,"/pinned-target");
    struct md_fs_request move={.operation=MD_FS_RENAME,
        .directory={fd,md_fs_anchor_fd(target)},.origin={base,target},.path={"value","value"}};
    md_fs_execute(fs,&move,&r,NULL);
    assert(!r.error && !s->directory_pins);
    opens(fs,base,"value",O_RDONLY,0,-ENOENT);
    opens(fs,target,"value",O_RDONLY,0,0);
    r=request(fs,target,md_fs_anchor_fd(target),MD_FS_UNLINK,"value",0,0,NULL);
    assert(!r.error);
    md_fs_anchor_release(target);
    assert(!md_inode_unlink(s,-1,"/pinned-target",AT_REMOVEDIR));
    opens(fs,base,"value",O_RDONLY,0,-ENOENT);
    assert(!close(file));
    assert(!md_inode_unlink(s,-1,"/pinned-moved",AT_REMOVEDIR));
    r=request(fs,base,fd,MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!r.error && S_ISDIR(r.info.mode));
    md_fs_anchor_release(base);
    s->identity=previous; md_identity_release(&owner); md_identity_release(&user);
    puts("PASS directory identity pins: live permissions, rename, size, unlink and operation-local lifetime");
}
static void base_file_mount_probe(struct md_filesystem *fs) {
    const char *path="/mnt/probe";
    int fd=md_inode_create(fs->store,-1,path,0600);
    assert(fd>=0);
    for (unsigned by_fd=0;by_fd<=1;++by_fd) {
        struct md_fs_request q={.operation=by_fd ? MD_FS_FSTAT : MD_FS_STAT,
            .directory={by_fd ? fd : -1,-1},.path={by_fd ? NULL : path,NULL},.mode=MD_FS_STAT_MOUNT_ROOT};
        struct md_inode_statistics costs={0};
        struct md_fs_result out;
        mdi_cache_invalidate(fs->store);
        md_inode_measure(fs->store,&costs);
        md_fs_inode_execute(fs,&q,&out,NULL);
        md_inode_measure(fs->store,NULL);
        assert(!out.error && S_ISREG(out.info.mode));
        assert((out.info.attributes_mask&STATX_ATTR_MOUNT_ROOT) && !(out.info.attributes&STATX_ATTR_MOUNT_ROOT));
        assert(!costs.path.calls);
    }
    assert(!close(fd) && !md_inode_unlink(fs->store,-1,path,0));
}
static void empty_views(struct md_inode_store *s) {
    struct md_filesystem fs={.store=s}, copy={.store=s};
    struct md_fs_location root={0}, selected;
    assert(!md_fs_mounts_open(&fs,NULL,0));
    base_file_mount_probe(&fs);
    pinned_opens(&fs);
    directory_identity(&fs);
    assert(!md_fs_mounts_copy(&fs,&root,&copy.mounts,&selected));
    struct md_fs_anchor *base=anchor(&fs,"/"), *fifo=NULL, *second=NULL;
    struct md_inode_statistics costs[2]={0};
    for (unsigned annotated=0; annotated<2; ++annotated) {
        md_inode_measure(s,&costs[annotated]);
        struct md_fs_result opened=request(&fs,annotated ? base : NULL,md_fs_anchor_fd(base),
            MD_FS_OPEN,"mnt",O_PATH|O_DIRECTORY,0,NULL);
        assert(!opened.error && opened.fd>=0); close(opened.fd);
        md_inode_measure(s,NULL);
        printf("anchor open annotated=%u: steps=%llu transactions=%llu pins=%llu\n",annotated,
            (unsigned long long)costs[annotated].step.calls,
            (unsigned long long)costs[annotated].transaction.calls,
            (unsigned long long)costs[annotated].directory_pin_hits);
    }
    assert(costs[0].step.calls==costs[1].step.calls
        && costs[0].transaction.calls==costs[1].transaction.calls);
    assert(!costs[0].directory_pin_hits && costs[1].directory_pin_hits);
    struct md_fs_anchor *directory=anchor(&fs,"/mnt");
    for (unsigned selected=0;selected<2;++selected) {
        struct md_filesystem owner=fs;
        owner.inode_mount=selected ? &fs.mounts->base : NULL;
        mdi_cache_invalidate(s);
        struct md_inode_statistics mount_stat={0};
        md_inode_measure(s,&mount_stat);
        struct md_fs_request q={.operation=MD_FS_FSTAT,.directory={md_fs_anchor_fd(directory),-1},
            .origin={directory,NULL},.mode=MD_FS_STAT_MOUNT};
        struct md_fs_result mounted;
        md_fs_inode_execute(&owner,&q,&mounted,NULL);
        md_inode_measure(s,NULL);
        assert(!mounted.error && mounted.info.mount_id==fs.mounts->base.id);
        assert(selected ? !mount_stat.path.calls : mount_stat.path.calls>0);
    }
    md_fs_anchor_release(directory);
    int wrong=md_inode_open(s,-1,"/jail",O_PATH|O_DIRECTORY,0); assert(wrong>=0);
    struct md_fs_result stale=request(&fs,base,wrong,MD_FS_OPEN,"mnt",O_PATH,0,NULL);
    assert(stale.error==-ESTALE);
    stale=request(&fs,base,wrong,MD_FS_OPEN,"/mnt",O_PATH,0,NULL);
    assert(!stale.error && stale.fd>=0); close(stale.fd);
    stale=request(&fs,base,wrong,MD_FS_OPEN,"/mnt",O_PATH,RESOLVE_IN_ROOT,NULL);
    assert(stale.error==-ESTALE);
    stale=request(&fs,base,wrong,MD_FS_OPEN,"/mnt",O_PATH,RESOLVE_BENEATH,NULL);
    assert(stale.error==-EXDEV); close(wrong);
    stale=request(&fs,base,MD_INODE_ROOT,MD_FS_OPEN,"mnt",O_PATH,0,NULL);
    assert(!stale.error && stale.fd>=0); close(stale.fd);
    assert(!md_inode_mkfifo(s,-1,"/stream",0600));
    int flags=O_RDONLY|O_NONBLOCK|O_CLOEXEC;
    struct md_fs_result r=relative(&copy,base,"stream",flags,0,&fifo);
    assert(!r.error && fifo && r.open_completion.kind==MD_OPEN_PIPE);
    int reader=md_complete_open(r.fd,flags,r.open_completion); assert(reader>=0);
    r=request(&copy,fifo,reader,MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!r.error && S_ISFIFO(r.info.mode) && r.info.mount_id==fs.mounts->base.id);
    flags=O_WRONLY|O_NONBLOCK|O_CLOEXEC;
    r=request(&copy,fifo,reader,MD_FS_REOPEN,NULL,flags,0,&second);
    assert(!r.error && second && r.open_completion.kind==MD_OPEN_PIPE);
    int writer=md_complete_open(r.fd,flags,r.open_completion); assert(writer>=0);
    assert(write(writer,"x",1)==1); char byte; assert(read(reader,&byte,1)==1 && byte=='x');
    close(writer); assert(read(reader,&byte,1)==0); close(reader);
    md_fs_anchor_release(second); md_fs_anchor_release(fifo);
    capture_failure(&fs);
    md_fs_anchor_release(base); md_fs_mounts_close(&copy); md_fs_mounts_close(&fs);
}
static void store_custody(const char *base) {
    unsigned before=descriptors();
    char lower[PATH_MAX], upper[PATH_MAX], moved[PATH_MAX], host[PATH_MAX], file[PATH_MAX];
    test_format(lower,sizeof(lower),"%s/custody-lower",base);
    test_format(upper,sizeof(upper),"%s/custody-upper",base);
    test_format(moved,sizeof(moved),"%s/custody-moved",base);
    test_format(host,sizeof(host),"%s/custody-host",base); assert(!mkdir(host,0700));
    test_format(file,sizeof(file),"%s/value",host); contents(file);
    struct md_inode_store *image=NULL, *store=NULL, *probe=NULL;
    assert(!md_inode_store_open(lower,1,&image) && !md_inode_store_open(upper,1,&store));
    assert(!md_inode_mkdir(image,-1,"/native",0700));
    int fd=md_inode_create(image,-1,"/value",0600); assert(fd>=0);
    assert(write(fd,"lower",5)==5 && !close(fd));
    assert(!md_inode_store_seal(image) && !md_inode_snapshot(image,store));
    struct md_filesystem fs={.store=store};
    struct md_fs_attachment entry={host,"/native",1};
    assert(!md_fs_mounts_open(&fs,&entry,1));
    struct md_fs_anchor *pins[]={anchor(&fs,"/"),anchor(&fs,"/value"),anchor(&fs,"/native")};
    struct md_fd_origins *source=md_fd_origins_new(); assert(source);
    int fds[3]; struct md_fd_origin_update updates[3];
    struct md_fd_object *objects[3];
    for (unsigned i=0;i<3;++i) objects[i]=md_fs_anchor_object(pins[i]);
    assert(!md_fd_origins_prepare_batch(source,objects,0,3,updates));
    for (unsigned i=0;i<3;++i) fds[i]=md_fs_anchor_fd(pins[i]);
    assert(!md_fd_origins_finish_batch(updates,3,fds,3));
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(source,&turn,NULL)==1 && !md_fd_order_start(&turn));
    struct md_fd_message *message=NULL;
    unsigned captured=descriptors();
    assert(!md_fd_message_capture(source,fds,3,&message) && descriptors()==captured);
    assert(!md_fd_order_complete(&turn));
    md_fd_origins_release(source);
    for (unsigned i=0;i<3;++i) md_fs_anchor_release(pins[i]);
    md_fs_mounts_close(&fs); md_inode_store_close(store); md_inode_store_close(image);
    /* No SQLite connection or data FD remains, only message-origin pins. */
    assert(md_inode_store_open_exclusive(upper,&probe)==-EBUSY && !probe);
    assert(md_inode_store_open_exclusive(lower,&probe)==-EBUSY && !probe);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        /* Do not mistake inherited copies of the parent's locks for evidence
         * that its message-origin owner still excludes an independent process. */
        assert(!md_close_fds_except(3,NULL,0,MD_FD_CLEANUP_RANGES));
        assert(md_inode_store_open_exclusive(upper,&probe)==-EBUSY && !probe);
        assert(md_inode_store_open_exclusive(lower,&probe)==-EBUSY && !probe);
        _exit(0);
    }
    int status;
    /* EVENT_WAIT: independent maintenance probe exits; runner bounds failure. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!rename(upper,moved));
    assert(!md_inode_store_open(moved,0,&store));
    fs=(struct md_filesystem){.store=store}; assert(!md_fs_mounts_open(&fs,NULL,0));
    struct md_fs_anchor *origins[3];
    for (unsigned i=0;i<3;++i) origins[i]=md_fs_anchor_from_object(md_fd_message_origins(message)[i]);
    opens(&fs,origins[0],"value",O_RDONLY,0,0);
    opens(&fs,origins[2],"value",O_RDWR,0,-EROFS);
    struct md_fs_result r=request(&fs,origins[1],md_fs_anchor_fd(origins[1]),MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!r.error && r.info.size==5);
    fd=md_inode_open(store,-1,"/value",O_RDWR,0); assert(fd>=0);
    assert(pwrite(fd,"upper",5,0)==5 && !close(fd));
    assert(!md_inode_unlink(store,-1,"/value",0));
    r=request(&fs,origins[1],md_fs_anchor_fd(origins[1]),MD_FS_REOPEN,NULL,O_RDONLY,0,NULL);
    char bytes[5]; assert(!r.error && read(r.fd,bytes,5)==5 && !memcmp(bytes,"upper",5)); close(r.fd);
    /* Same backing inode in another store is not the same logical namespace. */
    assert(!md_inode_store_open(lower,0,&image));
    struct md_filesystem foreign={.store=image}; assert(!md_fs_mounts_open(&foreign,NULL,0));
    r=request(&foreign,origins[1],md_fs_anchor_fd(origins[1]),MD_FS_FSTAT,NULL,0,0,NULL);
    assert(r.error==-ESTALE);
    md_fs_mounts_close(&foreign); md_inode_store_close(image);
    assert(!md_inode_store_open(upper,1,&image));
    foreign=(struct md_filesystem){.store=image}; assert(!md_fs_mounts_open(&foreign,NULL,0));
    opens(&foreign,origins[0],"value",O_RDONLY,0,-ESTALE);
    md_fs_mounts_close(&foreign); md_inode_store_close(image);
    md_fs_mounts_close(&fs); md_inode_store_close(store);
    assert(md_inode_store_open_exclusive(moved,&probe)==-EBUSY && !probe);
    assert(md_inode_store_open_exclusive(lower,&probe)==-EBUSY && !probe);
    md_fd_message_release(message);
    /* Dropping the final message origin releases existing locks, not a timeout. */
    assert(!md_inode_store_open_exclusive(moved,&probe)); md_inode_store_close(probe); probe=NULL;
    assert(!md_inode_store_open_exclusive(lower,&probe)); md_inode_store_close(probe);
    assert(descriptors()==before);
    puts("PASS message backing custody: source connection exit, layer locks, no extra descriptors for pins, reopen after rename, readonly origins, copy-up/unlink and foreign-store rejection");
}
void test_fs_mount_transport(const char *base) {
    char host[PATH_MAX],inner[PATH_MAX],store[PATH_MAX],point[PATH_MAX];
    test_format(host,sizeof(host),"%s/transport-source",base); assert(!mkdir(host,0700));
    test_format(inner,sizeof(inner),"%s/transport-inner",base); assert(!mkdir(inner,0700));
    test_format(point,sizeof(point),"%s/inner",host); assert(!mkdir(point,0700));
    for (unsigned variant=0;variant<3;++variant) {
        test_format(store,sizeof(store),"%s/transport-store-%u",base,variant);
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            struct md_filesystem fs={0}; assert(!md_inode_store_open(store,1,&fs.store));
            assert(!md_inode_mkdir(fs.store,-1,"/host",0700));
            if (variant) {
                unsigned nr=variant==1 ? SYS_socketpair : SYS_sendmsg;
                struct sock_filter rules[]={
                    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,nr,0,1),
                    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
                    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
                struct sock_fprog program={sizeof(rules)/sizeof(*rules),rules};
                assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
                assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
            }
            struct md_fs_attachment attachments[]={{host,"/host",0},{inner,"/host/inner",0}};
            int mounted=md_fs_mounts_open(&fs,attachments,2);
            if (mounted) fprintf(stderr,"local mount with transport policy %u: %d\n",variant,mounted);
            assert(!mounted);
            if (!variant) {
                struct rlimit saved,limit; assert(!getrlimit(RLIMIT_NOFILE,&saved));
                int first=dup(fs.store->objects), second=dup(fs.store->objects);
                assert(first>=0 && second>first && !close(first) && !close(second));
                limit=saved; limit.rlim_cur=(rlim_t)first;
                assert(!setrlimit(RLIMIT_NOFILE,&limit));
                assert(md_mount_graph_check_export(fs.mounts)==-EMFILE);
                limit.rlim_cur=(rlim_t)second+1;
                assert(!setrlimit(RLIMIT_NOFILE,&limit));
                int check=md_mount_graph_check_export(fs.mounts);
                assert(!setrlimit(RLIMIT_NOFILE,&saved));
                if (check) fprintf(stderr,"graph with two free slots: %d\n",check);
                assert(!check);
            }
            struct md_mount_graph_parcel parcel={0};
            int result=md_mount_graph_export(fs.mounts,fs.store->lifetime->root,&parcel);
            int expected=variant==1 ? -EACCES : variant==2 ? -EOPNOTSUPP : 0;
            if (result!=expected) fprintf(stderr,"graph export policy %u: %d expected %d\n",variant,result,expected);
            assert(result==expected && (!!parcel.count==!expected));
            md_mount_graph_parcel_close(&parcel);
            struct md_fs_result stat=request(&fs,NULL,-1,MD_FS_STAT,"/host",0,0,NULL);
            assert(!stat.error && S_ISDIR(stat.info.mode));
            md_fs_mounts_close(&fs); md_inode_store_close(fs.store); _exit(0);
        }
        int status;
        /* EVENT_WAIT: the child with its own syscall policy completes; the runner bounds failure. */
        assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    puts("PASS local mount and graph export: independent admission, transport errors and denied rights");
}
void test_fs_data_reopen(const char *base) {
    char store[PATH_MAX],host[PATH_MAX],path[PATH_MAX];
    test_format(store,sizeof(store),"%s/reopen-store",base);
    test_format(host,sizeof(host),"%s/reopen-source",base); assert(!mkdir(host,0700));
    test_format(path,sizeof(path),"%s/value",host); contents(path);
    struct md_inode_store *s; assert(!md_inode_store_open(store,1,&s));
    struct md_filesystem fs={.store=s};
    struct md_fs_attachment attachment={.source=host,.target="/prepared",
        .flags=MD_FS_ATTACHMENT_CREATE|MD_FS_ATTACHMENT_READONLY};
    assert(!md_fs_mounts_open(&fs,&attachment,1));
    data_anchor_reopen(&fs,"/prepared/value",O_RDONLY,1);
    data_anchor_reopen(&fs,"/prepared",O_RDONLY,1);
    md_fs_mounts_close(&fs);
    assert(!md_fs_mounts_open(&fs,NULL,0));
    int data=md_inode_create(s,-1,"/data-reopen",0600); assert(data>=0 && !close(data));
    data_anchor_reopen(&fs,"/data-reopen",O_CREAT|O_RDONLY,0);
    /* Without O_CREAT the inode plan transfers its lookup pin to the origin. */
    data_anchor_reopen(&fs,"/data-reopen",O_RDONLY,0);
    md_fs_mounts_close(&fs); md_inode_store_close(s);
    puts("PASS data reopens: single descriptor, independent guest close and retained origin");
}
void test_fs_anchor(const char *base) {
    store_custody(base);
    test_fs_mount_transport(base);
    test_fs_data_reopen(base);
    unsigned before=descriptors();
    char store[PATH_MAX],host[2][PATH_MAX],path[PATH_MAX],next[PATH_MAX];
    test_format(store,sizeof(store),"%s/anchor-store",base);
    for (unsigned i=0; i<2; ++i) {
        test_format(host[i],sizeof(host[i]),"%s/anchor-source-%u",base,i); assert(!mkdir(host[i],0700));
        test_format(path,sizeof(path),"%s/value",host[i]); contents(path);
    }
    test_format(path,sizeof(path),"%s/child",host[0]); assert(!mkdir(path,0700));
    test_format(path,sizeof(path),"%s/relative",host[0]); assert(!symlink("child/value",path));
    test_format(path,sizeof(path),"%s/absolute",host[0]); assert(!symlink("/mnt/child/value",path));
    test_format(path,sizeof(path),"%s/confined",host[0]); assert(!symlink("/child/value",path));
    struct md_inode_store *s; assert(!md_inode_store_open(store,1,&s));
    struct md_fs_attachment prepared={.source=host[0],.target="/prepared"};
    struct md_filesystem preparation={.store=s};
    assert(md_fs_mounts_open(&preparation,&prepared,1)==-ENOENT);
    prepared.flags=MD_FS_ATTACHMENT_CREATE|MD_FS_ATTACHMENT_READONLY;
    assert(!md_fs_mounts_open(&preparation,&prepared,1));
    path_anchor_events(&preparation,host[0],"/value",S_IFREG);
    path_anchor_events(&preparation,host[0],"",S_IFDIR);
    struct md_fs_result imported=request(&preparation,NULL,-1,MD_FS_OPEN,"/prepared/value",O_RDONLY,0,NULL);
    assert(!imported.error && imported.fd>=0); close(imported.fd);
    imported=request(&preparation,NULL,-1,MD_FS_OPEN,"/prepared/value",O_RDWR,0,NULL);
    assert(imported.error==-EROFS);
    md_fs_mounts_close(&preparation);
    assert(!md_fs_mounts_open(&preparation,&prepared,1));
    md_fs_mounts_close(&preparation);
    prepared.target="/missing-parent/child";
    assert(md_fs_mounts_open(&preparation,&prepared,1)==-ENOENT);
    int existing=md_inode_create(s,-1,"/not-directory",0600); assert(existing>=0); close(existing);
    prepared.target="/not-directory";
    assert(md_fs_mounts_open(&preparation,&prepared,1)==-ENOTDIR);
    assert(!md_inode_mkdir(s,-1,"/mnt",0700)); assert(!md_inode_mkdir(s,-1,"/jail",0700));
    struct md_filesystem original={.store=s}, current={.store=s};
    struct md_fs_attachment entries[]={{host[0],"/mnt",0},{host[1],"/mnt/child",1}};
    assert(!md_fs_mounts_open(&original,entries,2));
    struct md_fs_location root={0},rebased;
    assert(!md_fs_mounts_copy(&original,&root,&current.mounts,&rebased));
    assert(!md_mount_policy_set(&current.mounts->tree->mounts[0].policy,MD_MOUNT_READONLY));
    assert(!md_mount_policy_set(&current.mounts->tree->mounts[1].policy,0));
    struct md_fs_anchor *old_root=anchor(&original,"/"), *old=anchor(&original,"/mnt");
    struct md_fs_anchor *old_child=anchor(&original,"/mnt/child"), *new=anchor(&current,"/mnt");
    opens(&current,old,"value",O_RDWR,0,0);
    opens(&current,new,"value",O_RDWR,0,-EROFS);
    opens(&current,old,"child/value",O_RDWR,0,-EROFS);
    opens(&current,new,"child/value",O_RDWR,0,0);
    opens(&current,old_root,"mnt/child/value",O_RDWR,0,-EROFS);
    opens(&current,old_child,"../value",O_RDWR,0,0);
    opens(&current,old_child,"../../mnt/child/value",O_RDWR,0,-EROFS);
    opens(&current,old,"relative",O_RDWR,0,-EROFS);
    opens(&current,old,"absolute",O_RDWR,0,0);
    opens(&current,old,"/mnt/child/value",O_RDWR,0,0);
    opens(&current,old,"absolute",O_RDONLY,RESOLVE_BENEATH,-EXDEV);
    opens(&current,old,"absolute",O_RDONLY,RESOLVE_NO_XDEV,-EXDEV);
    opens(&current,old_child,"../value",O_RDONLY,RESOLVE_NO_XDEV,-EXDEV);
    opens(&current,old,"confined",O_RDWR,RESOLVE_IN_ROOT,-EROFS);
    opens(&current,old,"/child/value",O_RDWR,RESOLVE_IN_ROOT,-EROFS);
    opens(&current,old,"confined",O_RDONLY,RESOLVE_IN_ROOT|RESOLVE_NO_XDEV,-EXDEV);
    opens(&current,old,"../value",O_RDONLY,RESOLVE_IN_ROOT,0);
    opens(&current,old,"relative",O_RDONLY,RESOLVE_NO_SYMLINKS,-ELOOP);
    /* Resetting a link to another mount is a crossing even within one view. */
    opens(&original,old,"absolute",O_RDONLY,RESOLVE_NO_XDEV,-EXDEV);

    struct md_fs_anchor *file=NULL,*copied=NULL;
    struct md_fs_result r=relative(&current,old,"value",O_RDWR,0,&file); assert(!r.error && file);
    int data=r.fd, duplicate=dup(data); assert(duplicate>=0);
    r=request(&current,file,duplicate,MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!r.error && r.info.mount_id==original.mounts->tree->mounts[0].id);
    r=request(&current,file,duplicate,MD_FS_REOPEN,NULL,O_RDONLY,0,&copied);
    assert(!r.error && copied); close(r.fd);
    r=request(&current,copied,md_fs_anchor_fd(copied),MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!r.error && r.info.mount_id==original.mounts->tree->mounts[0].id);
    md_fs_anchor_release(copied);
    r=relative(&current,old,"absolute",O_RDONLY,0,&copied); assert(!r.error && copied);
    struct md_fs_result metadata=request(&current,copied,r.fd,MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!metadata.error && metadata.info.mount_id==current.mounts->tree->mounts[1].id);
    close(r.fd); md_fs_anchor_release(copied);
    /* Reused descriptor numbers cannot silently select another inode. */
    assert(dup2(md_fs_anchor_fd(old_child),duplicate)==duplicate);
    r=request(&current,file,duplicate,MD_FS_FSTAT,NULL,0,0,NULL); assert(r.error==-ESTALE);
    close(duplicate);
    test_format(path,sizeof(path),"%s/value",host[0]);
    int other=open(path,O_RDWR|O_CLOEXEC); assert(other>=0);
    assert(!flock(data,LOCK_EX|LOCK_NB));
    assert(flock(other,LOCK_EX|LOCK_NB)<0 && errno==EWOULDBLOCK);
    struct flock lock={.l_type=F_WRLCK,.l_whence=SEEK_SET,.l_len=1};
    assert(!fcntl(data,F_OFD_SETLK,&lock));
    assert(fcntl(other,F_OFD_SETLK,&lock)<0 && (errno==EAGAIN || errno==EACCES));
    close(data); assert(!flock(other,LOCK_EX|LOCK_NB) && !fcntl(other,F_OFD_SETLK,&lock)); close(other);
    r=request(&current,file,md_fs_anchor_fd(file),MD_FS_REOPEN,NULL,O_RDWR,0,NULL);
    assert(!r.error); close(r.fd);

    struct md_fs_request pair={.operation=MD_FS_RENAME,
        .directory={md_fs_anchor_fd(old_root),-1},.origin={old_root,NULL},.path={"jail","/other"}};
    md_fs_execute(&current,&pair,&r,NULL); assert(r.error==-EXDEV);
    pair.path[0]="mnt/value"; pair.path[1]="/mnt/renamed";
    md_fs_execute(&current,&pair,&r,NULL); assert(r.error==-EXDEV);
    pair.operation=MD_FS_LINK; md_fs_execute(&current,&pair,&r,NULL); assert(r.error==-EXDEV);
    int jail=md_inode_open(s,-1,"/jail",O_PATH|O_DIRECTORY,0); assert(jail>=0);
    assert(!md_fs_root_capture(&current,jail,NULL,&root)); close(jail);
    assert(!md_fs_root_select(&current,&root));
    opens(&current,old_root,"jail/../mnt/value",O_RDWR,0,0);
    opens(&current,old,"absolute",O_RDONLY,0,-ENOENT);
    r=request(&current,old_root,md_fs_anchor_fd(old_root),MD_FS_FSTAT,NULL,0,0,NULL);
    assert(!r.error && r.info.mount_id==original.mounts->base.id);
    assert(!strcmp(s->root_id,root.object));
    assert(!md_fs_root_select(&current,&(struct md_fs_location){0}));
    test_format(path,sizeof(path),"%s/child",host[0]);
    test_format(next,sizeof(next),"%s/moved",host[0]); assert(!rename(path,next));
    opens(&current,old,"moved/value",O_RDWR,0,-EROFS);
    opens(&current,old_child,"../value",O_RDWR,0,0);
    md_fs_mounts_close(&original);
    opens(&current,old,"moved/value",O_RDONLY,0,0);
    struct md_fs_anchor *shared=md_fs_anchor_retain(old);
    md_fs_anchor_release(old); opens(&current,shared,"value",O_RDWR,0,0);
    char bytes[128]; struct md_fs_output output={.data=bytes,.capacity=sizeof(bytes)};
    struct md_fs_request cwd={.operation=MD_FS_PATH,.directory={md_fs_anchor_fd(shared),-1},.origin={shared,NULL}};
    md_fs_execute(&current,&cwd,&r,&output); assert(r.error==-ENOENT);
    /* Foreign store identities are rejected without touching that store. */
    struct md_filesystem foreign=current; foreign.store=NULL;
    assert(md_view_anchor_check(&foreign,md_fs_anchor_fd(shared),shared)==-ESTALE);
    md_fs_anchor_release(shared); md_fs_anchor_release(old_child); md_fs_anchor_release(old_root); md_fs_anchor_release(new);
    md_fs_anchor_release(file); md_fs_mounts_close(&current);
    empty_views(s); backing_sources(s); md_inode_store_close(s);
    assert(descriptors()==before);
    puts("PASS explicit path origins across copied views, readonly policy, nested mounts and absolute/relative links");
    puts("PASS origin-aware openat2, cross-view link/rename rejection and root-context restoration");
    puts("PASS captured FD identity, reopen, reused-number rejection, flock/OFD release and source-view lifetime");
    puts("PASS empty-view inode origins, completed FIFO identity/EOF and failed capture descriptor cleanup");
    puts("PASS same-view inode origins retain one path walk, stale-base checks and absolute/scoped path rules");
    puts("PASS explicit mountpoint preparation, idempotence, missing-parent and non-directory rejection");
}
