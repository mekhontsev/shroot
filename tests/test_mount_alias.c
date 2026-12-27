#define _GNU_SOURCE
#include "test_format.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "task_registry.h"
#include "task_resources.h"
#include "test_fd_capacity.h"
#include "test_fd_count.h"
#include "test_fd_flags.h"
#include "test_ofd_control.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static struct md_fs_result call(struct md_filesystem *fs, unsigned op, const char *path,
        int fd, struct md_fs_anchor *origin, unsigned flags, void *data, size_t capacity,
        struct md_fs_anchor **capture) {
    struct md_fs_request q={.actor=123,.operation=op,.directory={fd,-1},.origin={origin,NULL},
        .path={path,NULL},.flags=flags,.mode=op==MD_FS_FSTAT ? MD_FS_STAT_MOUNT : 0};
    struct md_fs_output output={.data=data,.capacity=capacity,.origin=capture};
    struct md_fs_result r;
    md_fs_execute(fs,&q,&r,&output); return r;
}
/* Replace the name after the real access check, not before path selection.
 * The replacement may also be the first object at an absent name. */
static _Thread_local int replace_directory=-1;
static _Thread_local int second_directory=-1;
static _Thread_local int open_slots=-1;
static _Thread_local struct md_test_fd_capacity capacity;
int __real_md_fs_landlock_native(struct md_filesystem *,const struct md_fs_request *,
    struct md_view_mount *,int,mode_t);
int __wrap_md_fs_landlock_native(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_view_mount *mount,int fd,mode_t kind) {
    int error=__real_md_fs_landlock_native(fs,q,mount,fd,kind);
    if (!error && replace_directory>=0 && q->operation==MD_FS_OPEN) {
        int dir=replace_directory;
        replace_directory=-1;
        assert(!renameat(dir,"incoming",dir,"selected"));
    } else if (!error && second_directory>=0 && q->operation==MD_FS_OPEN) {
        int dir=second_directory;
        second_directory=-1;
        assert(!renameat(dir,"target",dir,"second"));
    }
    if (!error && open_slots>=0 && q->operation==MD_FS_OPEN) {
        assert(fd>=0);
        capacity=md_test_fd_slots((unsigned)open_slots);
        open_slots=-1;
    }
    return error;
}
static void native_open_slots(struct md_filesystem *fs) {
    /* Once the walk has a private path FD, only an independent result
     * description needs a spare slot. A plan returns the pin itself. */
    int query_ofd=0;
    for (unsigned i=0;i<4;++i) {
        struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
            .path={"/rw/planned",NULL},.flags=i==1 ? O_PATH : O_RDONLY};
        struct md_fs_result r;
        struct md_fs_anchor *origin=NULL;
        open_slots=i==2 ? 0 : 1;
        md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.native_open_plan=i==2,.caller_open=i==3});
        assert(open_slots==-1);
        md_test_fd_restore(capacity);
        if (r.error) fprintf(stderr,"native pin custody case=%u: error=%d\n",i,r.error);
        assert(!r.error && origin && md_fs_anchor_fd(origin)>=0);
        int pin=md_fs_anchor_fd(origin);
        assert(fcntl(pin,F_GETFD)==FD_CLOEXEC && (md_test_status_flags(pin)&O_PATH));
        if (i==2) assert(r.open_completion.kind==MD_OPEN_PLAN && r.fd<0);
        else {
            assert(r.fd>=0 && r.fd!=pin && !md_fs_anchor_check_fd(origin,r.fd));
            if (i==0) query_ofd=md_test_exact_ofd(r.fd);
            if (i==1) {
                assert(md_test_status_flags(pin)==md_test_status_flags(r.fd));
                if (query_ofd) assert(fcntl(r.fd,F_DUPFD_QUERY,pin)==1);
            }
            if (i==3) assert(r.open_completion.kind==MD_OPEN_CALLER);
            else assert(r.open_completion.kind==MD_OPEN_READY && !(md_test_status_flags(r.fd)&O_NOFOLLOW));
            close(r.fd);
        }
        md_fs_anchor_release(origin);
    }
}
static void native_open_selection(struct md_filesystem *fs,const char *parent) {
    unsigned before=md_test_open_fds();
    int dir=open(parent,O_PATH|O_DIRECTORY|O_CLOEXEC);
    assert(dir>=0);
    int replacement=openat(dir,"target",O_CREAT|O_EXCL|O_RDWR,0600);
    assert(replacement>=0 && write(replacement,"keep",4)==4);
    struct md_fs_anchor *origin=NULL;
    struct md_fs_result r;
    assert(!symlinkat("target",dir,"selected"));
    struct md_image_identity image;
    r=call(fs,MD_FS_OPEN_IMAGE,"/ro/selected",-1,NULL,O_NOFOLLOW,&image,sizeof(image),&origin);
    assert(r.error==-ELOOP && r.fd<0 && !origin);
    r=call(fs,MD_FS_OPEN_IMAGE,"/ro",-1,NULL,O_NOFOLLOW,&image,sizeof(image),&origin);
    assert(r.error==-EACCES && r.fd<0 && !origin);
    unsigned path_flags=O_PATH|O_CREAT|O_EXCL|O_TRUNC;
    int direct=openat(dir,"selected",path_flags,0600);
    assert(direct>=0);
    r=call(fs,MD_FS_OPEN,"/ro/selected",-1,NULL,path_flags,NULL,0,&origin);
    assert(!r.error && r.fd>=0 && origin && !md_fs_anchor_check_fd(origin,replacement));
    assert(md_test_status_flags(r.fd)==md_test_status_flags(direct));
    close(direct); close(r.fd); md_fs_anchor_release(origin); origin=NULL;
    assert(!unlinkat(dir,"selected",0));
    r=call(fs,MD_FS_OPEN,"/ro/selected",-1,NULL,path_flags,NULL,0,&origin);
    assert(r.error==-ENOENT && r.fd<0 && !origin);

    /* A competing creator publishes a guest symlink, not a host path.
     * Only the nonexclusive open may select its target. */
    for (unsigned i=0;i<3;++i) {
        assert(!symlinkat("/rw/target",dir,"incoming"));
        replace_directory=dir;
        unsigned flags=O_CREAT|O_RDWR|(i==1 ? O_EXCL : i==2 ? O_NOFOLLOW : 0);
        r=call(fs,MD_FS_OPEN,"/rw/selected",-1,NULL,flags,NULL,0,&origin);
        assert(replace_directory==-1);
        if (!i) {
            assert(!r.error && r.fd>=0 && origin && !md_fs_anchor_check_fd(origin,replacement));
            char text[4];
            assert(read(r.fd,text,4)==4 && !memcmp(text,"keep",4));
            close(r.fd); md_fs_anchor_release(origin); origin=NULL;
        } else assert(r.error==(i==1 ? -EEXIST : -ELOOP) && r.fd<0 && !origin);
        assert(!unlinkat(dir,"selected",0));
    }
    /* A second collision after following the new link must not replay
     * the open indefinitely or truncate the new winner. */
    assert(!symlinkat("second",dir,"incoming"));
    replace_directory=second_directory=dir;
    r=call(fs,MD_FS_OPEN,"/rw/selected",-1,NULL,O_CREAT|O_TRUNC|O_RDWR,NULL,0,&origin);
    assert(replace_directory==-1 && second_directory==-1);
    assert(r.error==-EAGAIN && r.fd<0 && !origin);
    assert(!renameat(dir,"second",dir,"target") && !unlinkat(dir,"selected",0));
    int original=openat(dir,"selected",O_CREAT|O_EXCL|O_RDWR,0600);
    assert(original>=0 && write(original,"old",3)==3);
    assert(!renameat(dir,"target",dir,"incoming"));
    replace_directory=dir;
    r=call(fs,MD_FS_OPEN,"/rw/selected",-1,NULL,O_CREAT|O_TRUNC|O_RDWR,NULL,0,&origin);
    assert(replace_directory==-1 && !r.error && r.fd>=0 && origin);
    struct stat old,current;
    assert(!fstat(original,&old) && !fstat(replacement,&current));
    assert(old.st_size==0 && current.st_size==4);
    assert(!md_fs_anchor_check_fd(origin,original) && !md_fs_anchor_check_fd(origin,r.fd));
    assert(md_fs_anchor_check_fd(origin,replacement)==-ESTALE);
    assert(!(md_test_status_flags(r.fd)&O_NOFOLLOW));
    close(r.fd); md_fs_anchor_release(origin); close(original);
    assert(!unlinkat(dir,"selected",0));
    close(replacement); close(dir);
    assert(md_test_open_fds()==before);
    puts("PASS native open: retained truncation target, competing create and guest symlink resolution");
}
static void captured_lifetime(struct md_filesystem *fs, const char *parent) {
    unsigned before=md_test_open_fds(), objects=fs->mounts->tree->objects;
    char path[PATH_MAX]; test_format(path,sizeof(path),"%s/transient",parent);
    for (unsigned i=0;i<1024;++i) {
        struct md_fs_anchor *origin=NULL;
        struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
            .path={"/rw/transient",NULL},.flags=O_RDWR|O_CREAT|O_EXCL,.mode=0600};
        struct md_fs_result r;
        md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin});
        assert(!r.error && r.fd>=0 && origin);
        assert(fs->mounts->tree->objects==objects && md_test_open_fds()==before+2);
        assert(!md_fs_anchor_check_fd(origin,md_fs_anchor_fd(origin)));
        assert(!md_fs_anchor_check_fd(origin,r.fd));
        assert(md_fs_anchor_check_fd(origin,md_mount_fd(fs->mounts->tree->mounts[0].source))==-ESTALE);
        assert(!write(r.fd,"",0) && !unlink(path));
        int fd=r.fd;
        r=call(fs,MD_FS_FSTAT,NULL,fd,origin,0,NULL,0,NULL);
        assert(!r.error && !r.info.links && r.info.mount_id==fs->mounts->tree->mounts[0].id);
        r=call(fs,MD_FS_REOPEN,NULL,fd,origin,O_RDWR,NULL,0,NULL);
        assert(!r.error && r.fd>=0); close(r.fd);
        close(fd); md_fs_anchor_release(origin);
        assert(fs->mounts->tree->objects==objects && md_test_open_fds()==before);
    }
}
static void native_open_plans(struct md_filesystem *fs,const char *parent) {
    char path[PATH_MAX]; test_format(path,sizeof(path),"%s/planned",parent);
    int fd=open(path,O_CREAT|O_WRONLY|O_CLOEXEC,0600); assert(fd>=0);
    assert(write(fd,"plan",4)==4); close(fd);
    unsigned before=md_test_open_fds();
    native_open_slots(fs);
    for (unsigned flags_index=0;flags_index<3;++flags_index) {
        unsigned flags=flags_index==0 ? O_RDONLY : flags_index==1 ? O_PATH : O_WRONLY|O_TRUNC;
        for (unsigned readonly=0;readonly<2;++readonly) {
            struct md_fs_anchor *origin=NULL;
            struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
                .path={readonly ? "/ro/planned" : "/rw/planned",NULL},.flags=flags};
            struct md_fs_result r;
            md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.native_open_plan=1});
            if (readonly && flags_index==2) { assert(r.error==-EROFS && !origin && r.fd<0); continue; }
            assert(!r.error && r.fd==-1 && origin && r.open_completion.kind==MD_OPEN_PLAN);
            assert(md_fs_anchor_policy(origin)&MD_MOUNT_READONLY ? readonly : !readonly);
            struct stat st; assert(!fstat(md_fs_anchor_fd(origin),&st) && st.st_size==4);
            assert(md_fd_identity_same(r.open_completion.backing,md_fd_identity(&st)));
            /* Admission must not perform O_TRUNC. Cancellation only drops pins. */
            md_fs_anchor_release(origin);
            assert(md_test_open_fds()==before);
        }
    }
    struct md_fs_anchor *origin=NULL;
    struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
        .path={"/rw/planned",NULL},.flags=O_RDONLY};
    struct md_fs_result r;
    md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.native_open_plan=1});
    assert(!r.error && origin);
    assert(!unlink(path));
    int opened=md_open_pinned(md_fs_anchor_fd(origin),O_RDONLY); assert(opened>=0);
    char data[4]; assert(read(opened,data,sizeof(data))==4 && !memcmp(data,"plan",4));
    close(opened); md_fs_anchor_release(origin);
    q.path[0]="/rw/missing-plan"; q.flags=O_CREAT|O_RDWR; q.mode=0600;
    origin=NULL;
    md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.native_open_plan=1});
    assert(r.error==MD_OPEN_PLAN_DECLINED && !origin && r.fd<0);
    q.flags=O_RDONLY;
    md_fs_execute(fs,&q,&r,NULL); assert(r.error==-ENOENT);
    test_format(path,sizeof(path),"%s/no-search",parent); assert(!mkdir(path,0000));
    q.path[0]="/rw/no-search"; q.flags=O_PATH|O_NOFOLLOW;
    md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.native_open_plan=1});
    assert(!r.error && origin && r.fd<0 && r.open_completion.kind==MD_OPEN_PLAN);
    char source[64];
    unsigned flags=md_open_plan_path(source,0,(unsigned)md_fs_anchor_fd(origin),q.flags,r.open_completion.mode);
    opened=open(source,(int)flags);
    assert(opened>=0 && fcntl(opened,F_GETFL)==(O_PATH|O_NOFOLLOW));
    close(opened); md_fs_anchor_release(origin); origin=NULL;
    md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin});
    assert(!r.error && r.fd>=0 && origin && fcntl(r.fd,F_GETFL)==(O_PATH|O_NOFOLLOW));
    close(r.fd); md_fs_anchor_release(origin);
    assert(!chmod(path,0700) && !rmdir(path));
    assert(md_test_open_fds()==before);
    puts("PASS native mount open plans: policy, cancellation, no speculative effects and unlinked identity");
}
static void observable_native_open(struct md_filesystem *fs,const char *parent) {
    char path[PATH_MAX]; test_format(path,sizeof(path),"%s/observable",parent);
    int created=open(path,O_CREAT|O_EXCL|O_WRONLY,0600);
    assert(created>=0 && !close(created));
    int previous=fs->store->path_pin_events;
    fs->store->path_pin_events=1;
    static const unsigned cases[]={O_RDONLY,O_WRONLY,O_RDONLY|O_CREAT,O_RDONLY|O_NOFOLLOW,
        O_RDONLY|O_NONBLOCK,O_RDWR|O_NONBLOCK|O_NOFOLLOW};
    for (unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
        unsigned flags=cases[i];
        int control=open(path,flags|O_CLOEXEC,0600);
        assert(control>=0);
        unsigned expected=md_test_status_flags(control);
        assert(!close(control));
        struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
            .path={"/rw/observable",NULL},.flags=flags};
        struct md_fs_anchor *origin=NULL;
        struct md_fs_result r;
        md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.slot_origin=1,.native_open_plan=1});
        assert(r.error==MD_OPEN_PLAN_DECLINED && r.fd<0 && !origin);
        md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.slot_origin=1,.caller_open=1});
        assert(!r.error && r.fd>=0 && origin && md_fs_anchor_fd(origin)<0);
        assert(r.open_completion.kind==MD_OPEN_READY && r.open_completion.slot_data);
        /* The guarded open must not follow a replacement link. Only its
         * recorded lookup-bit difference may separate it from a normal open. */
        unsigned actual=md_test_status_flags(r.fd);
        assert(actual&O_NOFOLLOW);
        assert((actual^md_fs_anchor_status_difference(origin))==expected);
        close(r.fd); md_fs_anchor_release(origin);
    }
    int directory=open(parent,O_PATH|O_DIRECTORY|O_CLOEXEC);
    assert(directory>=0);
    int selected=openat(directory,"selected",O_CREAT|O_EXCL|O_WRONLY,0600);
    int incoming=openat(directory,"incoming",O_CREAT|O_EXCL|O_WRONLY,0600);
    assert(selected>=0 && incoming>=0);
    assert(!close(selected) && !close(incoming));
    replace_directory=directory;
    struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
        .path={"/rw/selected",NULL},.flags=O_RDONLY};
    struct md_fs_anchor *origin=NULL;
    struct md_fs_result r;
    md_fs_execute(fs,&q,&r,&(struct md_fs_output){.origin=&origin,.slot_origin=1});
    assert(replace_directory==-1 && r.error==-ESTALE && r.fd<0 && !origin);
    assert(!unlinkat(directory,"selected",0) && !close(directory));
    fs->store->path_pin_events=previous;
    assert(!unlink(path));
}
static void file_aliases(struct md_filesystem *fs, const char *path, int reverse) {
    int created=open(path,O_CREAT|O_WRONLY|O_CLOEXEC,0600); assert(created>=0);
    assert(write(created,"value",5)==5); close(created);
    struct md_fs_anchor *origin[2]={0};
    const char *paths[]={"/rw/value","/ro/value"};
    int fds[2]; char ids[2][33];
    for (unsigned turn=0;turn<2;++turn) {
        unsigned i=reverse ? 1-turn : turn;
        struct md_fs_result r=call(fs,MD_FS_OPEN,paths[i],-1,NULL,O_RDONLY,NULL,0,&origin[i]);
        if (r.error) fprintf(stderr,"alias open %s: %d\n",paths[i],r.error);
        assert(!r.error && r.fd>=0 && origin[i]); fds[i]=r.fd;
    }
    struct stat x,y; assert(!fstat(fds[0],&x) && !fstat(fds[1],&y));
    assert(md_view_same(&x,&y));
    struct md_fs_location root;
    assert(md_fs_root_capture(fs,fds[0],origin[0],&root)==-ENOTDIR);
    assert(md_fs_root_capture(fs,md_mount_fd(fs->mounts->tree->mounts[0].source),origin[0],&root)==-ESTALE);
    for (unsigned i=0;i<2;++i) {
        struct md_fs_result r=call(fs,MD_FS_FSTAT,NULL,fds[i],origin[i],0,NULL,0,NULL);
        assert(!r.error && r.info.mount_id==fs->mounts->tree->mounts[i].id);
        r=call(fs,MD_FS_OBJECT_ID,NULL,fds[i],origin[i],0,ids[i],sizeof(ids[i]),NULL);
        assert(!r.error && r.size==sizeof(ids[i]));
        r=call(fs,MD_FS_REOPEN,NULL,fds[i],origin[i],O_RDWR,NULL,0,NULL);
        if (i) assert(r.error==-EROFS && r.fd==-1);
        else { assert(!r.error); close(r.fd); }
        struct md_image_identity image;
        r=call(fs,MD_FS_OPEN_IMAGE,paths[i],-1,NULL,0,&image,sizeof(image),NULL);
        assert(!r.error && !strcmp(image.object,ids[i]) && !strcmp(image.path,paths[i])); close(r.fd);
        struct md_fs_anchor *reopened=NULL;
        r=call(fs,MD_FS_OPEN_OBJECT,ids[i],-1,NULL,O_RDONLY,NULL,0,&reopened);
        assert(!r.error && reopened && reopened->mount==origin[i]->mount);
        close(r.fd); md_fs_anchor_release(reopened);
    }
    assert(strcmp(ids[0],ids[1]));
    /* Neither the first opened alias nor cache insertion order determines policy. */
    for (unsigned i=0;i<2;++i) {
        struct md_fs_result r=call(fs,MD_FS_FSTAT,NULL,fds[i],NULL,0,NULL,0,NULL);
        assert(r.error==-ENOTSUP);
    }
    unsigned objects=fs->mounts->tree->objects;
    for (unsigned i=0;i<100;++i) {
        char id[33]; unsigned which=i%2;
        struct md_fs_result r=call(fs,MD_FS_OBJECT_ID,NULL,fds[which],origin[which],0,id,sizeof(id),NULL);
        assert(!r.error && !strcmp(id,ids[which]));
    }
    assert(fs->mounts->tree->objects==objects);
    assert(!unlink(path));
    for (unsigned i=0;i<2;++i) {
        struct md_fs_result r=call(fs,MD_FS_OPEN_OBJECT,ids[i],-1,NULL,O_RDONLY,NULL,0,NULL);
        assert(!r.error); char byte; assert(read(r.fd,&byte,1)==1 && byte=='v'); close(r.fd);
        r=call(fs,MD_FS_REOPEN,NULL,fds[i],origin[i],O_RDWR,NULL,0,NULL);
        if (i) assert(r.error==-EROFS);
        else { assert(!r.error); close(r.fd); }
        close(fds[i]); md_fs_anchor_release(origin[i]);
    }
}
static void root_aliases(struct md_filesystem *fs) {
    struct md_fs_anchor *origins[2]={0};
    const char *paths[]={"/rw","/ro"};
    for (unsigned i=0;i<2;++i) {
        struct md_fs_result r=call(fs,MD_FS_OPEN,paths[i],-1,NULL,O_PATH|O_DIRECTORY,NULL,0,&origins[i]);
        assert(!r.error && origins[i]); close(r.fd);
    }
    struct md_guest_domain *domain=md_domain_new(); assert(domain);
    struct md_identity identity=md_identity_new(0,0);
    fs->tasks=md_task_registry_create(); assert(fs->tasks);
    struct md_task_resources resources={.fs=domain,.mounts=fs->mounts};
    assert(!md_task_registry_publish(fs->tasks,123,123,&identity,&resources));
    for (unsigned i=0;i<2;++i) {
        assert(!md_domain_set_root(domain,&(struct md_fs_location){0}));
        struct md_fs_result r=call(fs,MD_FS_CHROOT,paths[i],-1,NULL,0,NULL,0,NULL);
        assert(!r.error);
        struct md_task_snapshot selected;
        assert(!md_task_registry_read(fs->tasks,123,123,&selected));
        assert(selected.root.mount==fs->mounts->tree->mounts[i].id);
        struct md_mount_namespace *copy=NULL;
        struct md_fs_location copied;
        assert(!md_fs_mounts_copy(fs,&selected.root,&copy,&copied));
        struct md_filesystem next={.store=fs->store,.mounts=copy};
        struct md_fs_location invalid;
        assert(md_fs_root_capture(&next,md_fs_anchor_fd(origins[i]),origins[i],&invalid)==-ESTALE);
        assert(!md_fs_root_select(&next,&copied));
        assert(next.native_root->mount==&copy->tree->mounts[i]);
        assert(md_view_readonly(next.native_root->mount)==(int)i);
        md_fs_mounts_close(&next); fs->store->root_id=NULL;
        md_task_snapshot_release(&selected);
        r=call(fs,MD_FS_OPEN,"/created",-1,NULL,O_WRONLY|O_CREAT,NULL,0,NULL);
        if (i) assert(r.error==-EROFS);
        else { assert(!r.error); close(r.fd); }
    }
    assert(!md_domain_set_root(domain,&(struct md_fs_location){0}));
    md_task_registry_destroy(fs->tasks); fs->tasks=NULL;
    md_identity_release(&identity); md_domain_release(domain);
    md_fs_anchor_release(origins[0]); md_fs_anchor_release(origins[1]);
}
void test_mount_alias(const char *base) {
    unsigned before=md_test_open_fds();
    char store[PATH_MAX], host[2][PATH_MAX], files[2][PATH_MAX];
    test_format(store,sizeof(store),"%s/alias-store",base);
    for (unsigned i=0;i<2;++i) {
        test_format(host[i],sizeof(host[i]),"%s/alias-source-%u",base,i); assert(!mkdir(host[i],0700));
        test_format(files[i],sizeof(files[i]),"%s/value",host[i]);
    }
    struct md_inode_store *s; assert(!md_inode_store_open(store,1,&s));
    assert(!md_inode_mkdir(s,-1,"/rw",0700) && !md_inode_mkdir(s,-1,"/ro",0700));
    struct md_fs_attachment entries[]={{host[0],"/rw",0},{host[1],"/ro",1}};
    struct md_filesystem fs={.store=s}; assert(!md_fs_mounts_open(&fs,entries,2));
    /* Construct an internal alias: launch attachments reject overlapping
     * sources, but a guest bind can still share this underlying object. */
    struct md_view_mount *rw=&fs.mounts->tree->mounts[0], *ro=&fs.mounts->tree->mounts[1];
    md_mount_endpoint_release(ro->source); ro->source=md_mount_endpoint_retain(rw->source);
    ro->native=rw->native;
    captured_lifetime(&fs,host[0]);
    native_open_plans(&fs,host[0]);
    observable_native_open(&fs,host[0]);
    native_open_selection(&fs,host[0]);
    file_aliases(&fs,files[0],0); file_aliases(&fs,files[0],1); root_aliases(&fs);
    md_fs_mounts_close(&fs); md_inode_store_close(s);
    assert(md_test_open_fds()==before);
    puts("PASS per-mount native object IDs, readonly aliases, image identity and open-unlinked lifetime");
    puts("PASS ambiguous unannotated FDs fail explicitly; captured roots and copied trees retain exact mount policy");
    puts("PASS captured opens retain no view-lifetime object pins; unlinked origins and FD checks remain valid");
}
