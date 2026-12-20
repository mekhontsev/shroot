#define _GNU_SOURCE
#include "fs_mount_internal.h"
#include "fs_continuation.h"
#include "exec_prepare.h"
#include "test_fd_count.h"
#include "procfs_view.h"
#include "proc_file.h"
#include "directory_record.h"
#include "task_resources.h"
#include "inode_internal.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct { unsigned admitted,completed,cancelled; int ready,capture; } calls;
struct lookup {
    struct md_provider_lookup base;
    struct md_fs_task_input input;
    int directory,done;
    char name[NAME_MAX+1],path[PATH_MAX];
};
static int ready(struct md_provider_lookup *p) {
    return p->task_input ? p->task_input->completed : calls.ready;
}
static int complete(struct md_provider_lookup *base) {
    struct lookup *p=(void *)base;
    assert(ready(base) && !p->done); p->done=1; ++calls.completed;
    if (!strcmp(p->name,"remote-error")) return -EREMOTE;
    if (base->task_input) {
        if (p->input.error) return p->input.error;
        int fd=p->input.descriptor; p->input.descriptor=-1; return fd;
    }
    int fd=openat(p->directory,p->name,O_PATH|O_NOFOLLOW|O_CLOEXEC);
    return fd<0 ? -errno : fd;
}
static void destroy(struct md_provider_lookup *base) {
    struct lookup *p=(void *)base;
    if (!p->done) ++calls.cancelled;
    if (p->input.descriptor>=0) close(p->input.descriptor);
    close(p->directory); free(p);
}
static int lookup(void *context,int directory,const char *name,const struct md_control_actor *actor,
        struct md_provider_lookup **out) {
    (void)context; (void)actor;
    struct lookup *p=calloc(1,sizeof(*p)); assert(p);
    p->base=(struct md_provider_lookup){.ready=ready,.complete=complete,.destroy=destroy};
    p->input.descriptor=-1;
    p->directory=fcntl(directory,F_DUPFD_CLOEXEC,3); assert(p->directory>=0);
    assert(strlen(name)<=NAME_MAX); strcpy(p->name,name);
    if (calls.capture) {
        snprintf(p->path,sizeof(p->path),"/proc/self/fd/%d/%s",p->directory,name);
        p->input.request=(struct md_fs_task_capture){p->path,O_PATH|O_NOFOLLOW|O_CLOEXEC};
        p->base.task_input=&p->input; p->base.metadata=&p->input.metadata;
    }
    ++calls.admitted; calls.ready=0; *out=&p->base; return MD_OPERATION_PENDING;
}
static const struct md_provider_tree_ops operations={.lookup=lookup};
static void proc_capture_admission(void) {
    struct md_identity root=md_identity_new(0,0);
    struct md_inode_store store={.identity=&root};
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_task_resources resources={0};
    assert(!md_task_registry_publish(tasks,INT_MAX,INT_MAX,&root,&resources));
    struct md_task_snapshot actor={.tid=getpid(),.tgid=getpid()};
    struct md_filesystem fs={.tasks=tasks,.store=&store,.actor=&actor};
    struct md_fs_request request={.operation=MD_FS_OPEN,.directory={-1,-1},.flags=O_RDONLY};
    struct md_fs_result result;
    struct md_fs_output output={0};
    char path[64]; snprintf(path,sizeof(path),"/proc/%d/stat",INT_MAX);
    assert(md_fs_proc_task(&fs,NULL,path,&request,&result,&output));
    assert(result.error==-ENOENT && result.requires_task_capture);
    root.caps.effective=0;
    assert(md_fs_proc_task(&fs,NULL,path,&request,&result,&output));
    assert(result.error==-ENOENT && !result.requires_task_capture);
    md_task_registry_destroy(tasks); md_identity_release(&root);
    puts("PASS proc capture admission: denied native observation requests task context only with guest authority");
}
static long proc_page(struct md_proc_file *file,struct md_task_registry *tasks,
        void *bytes,size_t size,int reject) {
    struct md_proc_file_io io={0};
    assert(md_proc_file_io_begin(&io,file,MD_PROC_FILE_GETDENTS,0,0,0,size,NULL)==1);
    io.tasks=tasks;
    long result=md_proc_file_io_execute(&io,NULL,NULL,bytes,size,(size_t)getpagesize());
    if (result>0) assert(!md_proc_file_io_offer(&io));
    assert(!md_proc_file_io_finish(&io,reject ? -EFAULT : result));
    return result;
}
static void proc_seek(struct md_proc_file *file,int64_t offset) {
    struct md_proc_file_io io={0};
    assert(md_proc_file_io_begin(&io,file,MD_PROC_FILE_SEEK,0,offset,SEEK_SET,0,NULL)==1);
    assert(md_proc_file_io_execute(&io,NULL,NULL,NULL,0,(size_t)getpagesize())==offset);
    assert(!md_proc_file_io_finish(&io,0));
}
static void proc_pages(struct md_proc_file *source,struct md_proc_file *copy,struct md_task_registry *tasks) {
    char bulk[16384],page[512];
    long size=proc_page(source,tasks,bulk,sizeof(bulk),0);
    assert(size>0 && size<=(long)sizeof(bulk) && md_proc_file_position(source)==size);
    assert(!proc_page(source,tasks,page,sizeof(page),0) && !md_proc_file_position(copy));
    for (long at=0;at<size;) {
        struct md_directory_entry entry;
        assert(md_directory_record_read(bulk+at,(size_t)(size-at),&entry));
        assert(entry.size<=sizeof(page) && entry.next==at+entry.size);
        assert(proc_page(copy,tasks,page,entry.size,1)==entry.size);
        assert(md_proc_file_position(copy)==at);
        assert(proc_page(copy,tasks,page,entry.size,0)==entry.size);
        assert(!memcmp(page,bulk+at,entry.size));
        at=entry.next;
    }
    assert(md_proc_file_position(source)==size && md_proc_file_position(copy)==size);
    const long invalid[]={8,size-8};
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);++i) {
        proc_seek(copy,invalid[i]);
        long result=proc_page(copy,tasks,page,sizeof(page),0);
        if (result!=-EINVAL) fprintf(stderr,"proc: offset=%ld size=%ld result=%ld\n",invalid[i],size,result);
        assert(result==-EINVAL && md_proc_file_position(copy)==invalid[i]);
    }
    proc_seek(copy,0);
    assert(proc_page(copy,tasks,page,24,0)==24 && !memcmp(page,bulk,24));
    proc_seek(copy,size+8);
    assert(!proc_page(copy,tasks,page,sizeof(page),0));
}
static void captured_proc_identity(enum md_proc_file_kind kind,int snapshot) {
    const pid_t number=INT_MAX;
    struct md_task_registry *tasks=md_task_registry_create(); assert(tasks);
    struct md_filesystem fs={.tasks=tasks};
    struct md_identity before=md_identity_new(1234,1235),after=md_identity_new(5678,5679);
    struct md_task_resources resources={0};
    assert(!md_task_registry_publish(tasks,number,number,&before,&resources));
    struct md_task_snapshot target={0};
    assert(!md_task_registry_proc(tasks,number,&target));
    uint64_t generation=target.generation; assert(generation);
    md_task_snapshot_release(&target);
    int directory=md_proc_file_directory(kind);
    int flags=directory ? O_RDONLY|O_DIRECTORY : O_RDONLY;
    int fd=open(directory ? "/proc/self" : "/proc/self/status",flags|O_CLOEXEC); assert(fd>=0);
    struct stat raw,metadata;
    assert(!fstat(fd,&raw)); metadata=raw;
    struct md_proc_file_node node;
    md_proc_file_task_metadata(number,&before,NULL,kind,&node,&metadata);
    struct md_proc_file *file=md_proc_file_open(NULL,kind,&before,flags); assert(file);
    node.generation=generation;
    md_proc_file_node(file,node);
    assert(!md_proc_file_backing(file,fd,&raw));
    if (snapshot) {
        char entries[16384];
        ssize_t size=syscall(SYS_getdents64,fd,entries,sizeof(entries)); assert(size>0);
        assert(md_proc_file_directory_snapshot(file,entries,1)==-EIO);
        assert(md_proc_file_directory_snapshot(file,entries,(size_t)size-1)==-EIO);
        assert(!md_proc_file_directory_snapshot(file,entries,(size_t)size));
    }
    close(fd);
    struct stat st;
    assert(!md_fs_proc_control_stat(&fs,md_proc_file_control(file),&st) && st.st_uid==1234);
    assert((S_ISDIR(st.st_mode)!=0)==directory);
    uint64_t inode=st.st_ino;
    assert(!md_proc_file_retained_stat(file,tasks,1,&st) && st.st_uid==1234 && st.st_ino==inode);
    struct md_control_opener opener={.identity=&before};
    struct md_proc_file *reopened=md_proc_file_reopen(file,&opener,flags,&st); assert(reopened);
    if (snapshot) proc_pages(file,reopened,tasks);
    md_proc_file_release(file); file=reopened;
    assert(md_proc_file_get_node(file).generation==generation);
    if (directory) {
        proc_seek(file,0);
        struct md_proc_file_io io={0};
        char entries[16384];
        assert(md_proc_file_io_begin(&io,file,MD_PROC_FILE_GETDENTS,0,0,0,sizeof(entries),NULL)>=0);
        io.tasks=tasks;
        long size=md_proc_file_io_execute(&io,&before,NULL,entries,sizeof(entries),(size_t)getpagesize());
        assert(size>0);
        assert(!md_proc_file_io_cancel(&io));
    }
    assert(!md_task_registry_publish(tasks,number,number,&after,&resources));
    assert(!md_fs_proc_control_stat(&fs,md_proc_file_control(file),&st) && st.st_uid==5678);
    assert(!md_proc_file_retained_stat(file,tasks,1,&st) && st.st_uid==5678);
    md_task_registry_forget(tasks,number);
    assert(!md_fs_proc_control_stat(&fs,md_proc_file_control(file),&st) && st.st_uid==0);
    assert(md_proc_file_retained_stat(file,tasks,1,&st)==-ESRCH);
    if (directory) {
        struct md_proc_file_io io={0};
        char entries[16384];
        assert(md_proc_file_io_begin(&io,file,MD_PROC_FILE_GETDENTS,0,0,0,sizeof(entries),NULL)>=0);
        io.tasks=tasks;
        assert(md_proc_file_io_execute(&io,&before,NULL,entries,sizeof(entries),(size_t)getpagesize())==-ESRCH);
        assert(!md_proc_file_io_cancel(&io));
    }
    assert(!md_task_registry_publish(tasks,number,number,&after,&resources));
    assert(!md_fs_proc_control_stat(&fs,md_proc_file_control(file),&st) && st.st_uid==0 && st.st_ino==inode);
    assert(md_proc_file_retained_stat(file,tasks,1,&st)==-ESRCH);
    md_proc_file_release(file); md_task_registry_destroy(tasks);
    md_identity_release(&before); md_identity_release(&after);
    puts("PASS captured proc metadata: credentials refresh, reopen, retirement and PID reuse");
}
static struct md_fs_result resume_lookup(struct md_fs_context *context,struct md_fs_continuation **pending) {
    struct md_fs_continuation *old=*pending;
    assert(old && !old->ready(old));
    calls.ready=1;
    assert(!!old->task_input==calls.capture);
    if (old->task_input) {
        struct md_fs_task_input *input=old->task_input;
        input->descriptor=open(input->request.path,input->request.flags);
        input->error=input->descriptor<0 ? -errno : fstat(input->descriptor,&input->metadata) ? -errno : 0;
        input->completed=1;
    }
    assert(old->ready(old));
    *pending=NULL;
    struct md_fs_result r;
    md_fs_context_resume(context,old,&r,&(struct md_fs_output){.continuation=pending});
    int suspended=md_fs_continuation_pending(old,pending,&r);
    assert(suspended==(r.error==MD_OPERATION_PENDING));
    return r;
}
static struct md_fs_result run(struct md_filesystem *fs,const char *path,unsigned flags,unsigned expected) {
    struct md_fs_context context={.filesystem=fs};
    struct md_fs_request q={.operation=MD_FS_STAT,.directory={-1,-1},.path={path,NULL},.flags=flags};
    struct md_fs_result r;
    struct md_fs_continuation *pending=NULL;
    struct md_fs_output output={.continuation=&pending};
    unsigned before=calls.admitted;
    md_fs_context_execute(&context,&q,&r,&output);
    for (unsigned waits=0;r.error==MD_OPERATION_PENDING;++waits) {
        assert(waits<32 && pending && !pending->ready(pending));
        /* Another operation progresses while the provider has not replied. */
        struct md_fs_request other={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/",NULL}};
        struct md_fs_result result; md_fs_execute(fs,&other,&result,NULL); assert(!result.error);
        r=resume_lookup(&context,&pending);
    }
    assert(!pending && calls.admitted-before==expected);
    return r;
}
static unsigned descriptors_for(int fd) {
    struct stat expected; assert(!fstat(fd,&expected));
    DIR *d=opendir("/proc/thread-self/fd"); assert(d);
    unsigned count=0;
    for (int current;(current=md_test_fd_next(d))>=0;) {
        if (current==dirfd(d)) continue;
        struct stat st; assert(!fstat(current,&st));
        if (md_view_same(&st,&expected)) ++count;
    }
    assert(!closedir(d)); return count;
}
static struct md_fs_continuation *after_crossing(struct md_fs_context *context,const struct md_fs_request *q) {
    struct md_fs_continuation *pending=NULL;
    struct md_fs_result r;
    unsigned before=calls.admitted;
    md_fs_context_execute(context,q,&r,&(struct md_fs_output){.continuation=&pending});
    assert(r.error==MD_OPERATION_PENDING && pending);
    /* Finish the provider's lookup of "mounted", then stop at ".." or the rename destination. */
    r=resume_lookup(context,&pending);
    assert(r.error==MD_OPERATION_PENDING && pending && !pending->ready(pending) && calls.admitted==before+2);
    return pending;
}
static void suspended_mounts(struct md_filesystem *fs,struct md_view_mount *provider,int root) {
    assert(!mkdirat(root,"mounted",0700));
    struct md_view_location target={.view=fs->mounts,.mount=provider,.parent=-1,
        .fd=openat(root,"mounted",O_PATH|O_DIRECTORY|O_CLOEXEC)};
    struct md_mount_source source={.backing=MD_MOUNT_NATIVE,.fd=openat(root,"dir",O_PATH|O_DIRECTORY|O_CLOEXEC)};
    struct md_view_mount *child=NULL;
    assert(target.fd>=0 && source.fd>=0 && !md_view_attach_source(fs,&source,&target,&child));
    md_view_location_close(&target);
    struct md_fs_context context={.filesystem=fs};
    unsigned roots=descriptors_for(root),dirs=descriptors_for(source.fd),cancelled=calls.cancelled;
    struct md_fs_request up={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/deferred/mounted/..",NULL}};
    struct md_fs_continuation *pending=after_crossing(&context,&up);
    /* The lookup itself holds the covered directory, not the provider root. */
    int parent_pinned=descriptors_for(root)==roots+1;
    if (!parent_pinned) fprintf(stderr,"suspended .. did not pin the provider root\n");
    pending->destroy(pending);
    assert(calls.cancelled==cancelled+1 && descriptors_for(root)==roots && descriptors_for(source.fd)==dirs);
    struct md_fs_result r=run(fs,up.path[0],0,2);
    assert(!r.error && S_ISDIR(r.info.mode) && descriptors_for(root)==roots && descriptors_for(source.fd)==dirs);

    struct md_fs_request rename={.operation=MD_FS_RENAME,.directory={-1,-1},
        .path={"/deferred/mounted/leaf","/deferred/mounted/new"}};
    struct stat before,after;
    assert(!fstatat(source.fd,"leaf",&before,0));
    pending=after_crossing(&context,&rename);
    r=resume_lookup(&context,&pending);
    assert(!r.error && !pending && !fstatat(source.fd,"new",&after,0) && md_view_same(&before,&after));
    assert(fstatat(source.fd,"leaf",&after,0)<0 && errno==ENOENT);
    assert(descriptors_for(source.fd)==dirs && descriptors_for(root)==roots);

    rename.path[0]="/deferred/mounted/new"; rename.path[1]="/deferred/mounted/leaf";
    pending=after_crossing(&context,&rename);
    /* The source is a parent-only dentry. Its directory FD alone cannot prevent mount slot reuse. */
    unsigned id=child->id;
    assert(id && !md_view_mount_detach(fs,child) && !md_view_mount_collect_detached(fs));
    int source_pinned=child->id==id;
    if (!source_pinned) fprintf(stderr,"suspended rename lost its detached source mount\n");
    pending->destroy(pending);
    assert(calls.cancelled==cancelled+2 && calls.completed+calls.cancelled==calls.admitted);
    assert(!md_view_mount_collect_detached(fs) && !child->id);
    assert(!fstatat(source.fd,"new",&after,0) && md_view_same(&before,&after));
    assert(fstatat(source.fd,"leaf",&after,0)<0 && errno==ENOENT);
    assert(descriptors_for(source.fd)==dirs-1 && descriptors_for(root)==roots);
    close(source.fd);
    assert(parent_pinned && source_pinned);
    puts("PASS suspended mount crossings: provider root pin, rename creation, detached source and cancellation");
}
static void suspended_exec(struct md_filesystem *fs,const char *path,int cancel) {
    struct md_fs_context context={.filesystem=fs};
    struct md_fs_request q={.operation=MD_FS_OPEN_IMAGE,.directory={-1,-1},.path={path,NULL}};
    struct md_command_recipe recipe={0};
    struct md_command_images images=MD_COMMAND_IMAGES_EMPTY;
    struct md_exec_preparation *owner=NULL;
    struct md_fs_anchor *origin=NULL,*binary=NULL;
    struct md_exec_image *setid=NULL;
    struct md_program *proc=NULL;
    unsigned before=md_test_open_fds(),admitted=calls.admitted;
    int error=md_fs_command_prepare(&context,&q,&proc,&recipe,&images,&origin,&binary,&setid,&owner);
    if (error!=MD_OPERATION_PENDING) fprintf(stderr,"exec %s did not suspend: %d\n",path,error);
    assert(error==MD_OPERATION_PENDING && owner && !md_exec_preparation_ready(owner));
    if (cancel) md_exec_preparation_destroy(owner);
    else {
        calls.ready=1;
        assert(md_exec_preparation_ready(owner)>0);
        error=md_fs_command_prepare(&context,&q,&proc,&recipe,&images,&origin,&binary,&setid,&owner);
        if (error!=-EREMOTE || proc) fprintf(stderr,"exec %s: error=%d proc=%d\n",path,error,!!proc);
        assert(error==-EREMOTE && !owner);
    }
    assert(!proc && !origin && !binary && !setid && !recipe.redirects);
    assert(images.program<0 && images.loader<0 && images.execfd<0);
    assert(calls.admitted==admitted+1 && calls.completed+calls.cancelled==calls.admitted);
    assert(md_test_open_fds()==before);
}
static void provider_errors(struct md_filesystem *fs) {
    static const char script[]="#!/deferred/remote-error\n";
    int fd=md_inode_open(fs->store,MD_INODE_ROOT,"/script",O_CREAT|O_EXCL|O_WRONLY,0755);
    assert(fd>=0 && write(fd,script,sizeof(script)-1)==sizeof(script)-1 && !close(fd));
    suspended_exec(fs,"/script",1);
    suspended_exec(fs,"/script",0);
    suspended_exec(fs,"/deferred/remote-error",0);

    struct md_fs_context context={.filesystem=fs};
    struct md_fs_request q={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/deferred/remote-error",NULL}};
    struct md_fs_result r;
    struct md_fs_continuation *pending=NULL;
    char previous[PATH_MAX]="/proc/self/exe";
    struct md_fs_output output={.continuation=&pending,.data=previous,.capacity=sizeof(previous)};
    md_fs_context_execute(&context,&q,&r,&output);
    assert(r.error==MD_OPERATION_PENDING && pending);
    struct md_fs_continuation *old=pending;
    calls.ready=1;
    md_fs_context_resume(&context,old,&r,&output);
    assert(!md_fs_continuation_pending(old,&pending,&r));
    assert(r.error==-EREMOTE && !r.host_path && !r.size && r.fd<0);
    puts("PASS provider errors: suspended exec, interpreter cancellation and stale path buffer");
}
static void continuation_descriptors(struct md_filesystem *fs) {
    int fd=open("/proc/self",O_PATH|O_DIRECTORY|O_CLOEXEC); assert(fd>=0);
    struct stat st; assert(!fstat(fd,&st));
    struct md_fs_anchor *origin=NULL;
    assert(!md_view_anchor_pin(fs,NULL,NULL,fd,&st,&origin));
    int pin=md_fs_anchor_fd(origin);
    struct md_fs_request q={.operation=MD_FS_ACCESS,.directory={pin,fd},.origin={origin,origin}};
    struct md_fs_continuation c={0};
    assert(!md_fs_continuation_capture(&c,&q));
    assert(c.request.directory[0]==pin && c.request.directory[1]!=fd && c.request.directory[1]!=pin);
    int copy=c.request.directory[1];
    assert(!close(fd)); md_fs_anchor_release(origin);
    assert(!fstat(pin,&st) && !md_fs_anchor_check_fd(c.request.origin[1],copy));
    md_fs_continuation_clear(&c);
    assert(fcntl(pin,F_GETFD)==-1 && errno==EBADF);
    assert(fcntl(copy,F_GETFD)==-1 && errno==EBADF);
    puts("PASS continuation descriptors: owned pin reuse, external copy and exact release");
}
void md_test_fs_provider_async(struct md_filesystem *fs) {
    continuation_descriptors(fs);
    proc_capture_admission();
    captured_proc_identity(MD_PROC_FILE_STATUS,0);
    captured_proc_identity(MD_PROC_FILE_PROCESS_DIRECTORY,0);
    captured_proc_identity(MD_PROC_FILE_PROCESS_DIRECTORY,1);
    captured_proc_identity(MD_PROC_FILE_CGROUP,0);
    captured_proc_identity(MD_PROC_FILE_UID_MAP,0);
    struct md_fs_request mkdir={.operation=MD_FS_MKDIR,.directory={-1,-1},.path={"/deferred",NULL},.mode=0755};
    struct md_fs_result result; md_fs_execute(fs,&mkdir,&result,NULL); assert(!result.error);
    int parent=md_fs_private_mounts_parent(fs->store); assert(parent>=0);
    struct md_provider_tree *tree=md_provider_tree_new(parent,-1,NULL,0,&operations,NULL); close(parent); assert(tree);
    int root=md_provider_tree_root(tree); assert(!mkdirat(root,"dir",0700));
    int fd=openat(root,"dir/leaf",O_CREAT|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    assert(write(fd,"data",4)==4); close(fd); assert(!symlinkat("dir/leaf",root,"link"));
    struct md_view_mount *provider=NULL;
    assert(!md_fs_provider_mount(fs,tree,"/deferred",&provider));
    result=run(fs,"/deferred/dir/leaf",0,2); assert(!result.error && result.info.size==4);
    result=run(fs,"/deferred/dir/../link",0,5); assert(!result.error && result.info.size==4);
    result=run(fs,"/deferred/link",AT_SYMLINK_NOFOLLOW,1); assert(!result.error && S_ISLNK(result.info.mode));
    result=run(fs,"/deferred/dir/leaf/",0,2); assert(result.error==-ENOTDIR);
    result=run(fs,"/deferred/absent",0,1); assert(result.error==-ENOENT);
    unsigned before=calls.admitted;
    struct md_fs_request q={.operation=MD_FS_STAT,.directory={-1,-1},.path={"/deferred/dir/leaf",NULL}};
    md_fs_execute(fs,&q,&result,NULL); assert(result.error==-EOPNOTSUPP && calls.admitted==before);
    struct md_fs_continuation *pending=NULL;
    struct md_fs_output output={.continuation=&pending};
    md_fs_execute(fs,&q,&result,&output); assert(result.error==MD_OPERATION_PENDING && pending);
    pending->destroy(pending); assert(calls.cancelled==1 && calls.completed+calls.cancelled==calls.admitted);
    calls.capture=1;
    result=run(fs,"/deferred/dir/leaf",0,2); assert(!result.error && result.info.size==4);
    result=run(fs,"/deferred/dir/../link",0,5); assert(!result.error && result.info.size==4);
    result=run(fs,"/deferred/absent",0,1); assert(result.error==-ENOENT);
    pending=NULL;
    md_fs_execute(fs,&q,&result,&output); assert(result.error==MD_OPERATION_PENDING && pending && pending->task_input);
    struct md_fs_task_input *input=pending->task_input;
    input->descriptor=open(input->request.path,input->request.flags); assert(input->descriptor>=0);
    fd=input->descriptor;
    pending->destroy(pending);
    assert(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
    assert(calls.cancelled==2 && calls.completed+calls.cancelled==calls.admitted);
    suspended_mounts(fs,provider,root);
    calls.capture=0;
    provider_errors(fs);
    md_provider_tree_release(tree);
    puts("PASS asynchronous path walk: exact-stage resume, symlinks, errors, cancellation and unrelated progress");
    puts("PASS task-affine lookup: metadata receipt, chained suspension, captured FD cancellation and exact ownership");
}
