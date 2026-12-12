#define _GNU_SOURCE
#include "test_format.h"
#include "fs_mount_internal.h"
#include "fs_mount_propagation.h"
#include "guest_identity.h"
#include "inode_internal.h"
#include "resource_order.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <unistd.h>

static unsigned descriptors(void) {
    DIR *dir=opendir("/proc/self/fd"); assert(dir);
    unsigned n=0; struct dirent *entry;
    while ((entry=readdir(dir))) if (strcmp(entry->d_name,".") && strcmp(entry->d_name,"..")) ++n;
    closedir(dir); return n;
}
static int opened(struct md_filesystem *fs, const char *path, unsigned flags) {
    struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},.path={path,NULL},.flags=flags};
    struct md_fs_result r; md_fs_execute(fs,&q,&r,NULL);
    assert(!r.error && r.fd>=0); return r.fd;
}
static uint64_t mount_id(struct md_filesystem *fs, const char *path) {
    struct md_fs_request q={.operation=MD_FS_STAT,.directory={-1,-1},.path={path,NULL},.mode=MD_FS_STAT_MOUNT};
    struct md_fs_result r; md_fs_execute(fs,&q,&r,NULL);
    assert(!r.error && r.info.mount_id); return r.info.mount_id;
}
static void copy_with_one_pin(struct md_filesystem *fs, const struct md_fs_location *root,
        struct md_filesystem *copy, struct md_fs_location *selected) {
    unsigned before=descriptors();
    struct rlimit original; assert(!getrlimit(RLIMIT_NOFILE,&original));
    /* Hold the lowest free slot so closing it gives the copy exactly one FD. */
    int spare=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(spare>=0);
    struct rlimit limited=original; limited.rlim_cur=(rlim_t)spare+1;
    assert(!setrlimit(RLIMIT_NOFILE,&limited));

    struct md_mount_namespace *plain=NULL;
    assert(!md_fs_mounts_copy(fs,&(struct md_fs_location){0},&plain,selected));
    assert(plain && plain->tree && plain->tree->count==fs->mounts->tree->count && !plain->tree->objects);
    md_mount_namespace_release(plain);

    *selected=(struct md_fs_location){.mount=UINT32_MAX,.object="unchanged"};
    assert(md_fs_mounts_copy(fs,root,&copy->mounts,selected)==-EMFILE);
    assert(!copy->mounts && selected->mount==UINT32_MAX && !strcmp(selected->object,"unchanged"));
    assert(!close(spare) && descriptors()==before);
    int error=md_fs_mounts_copy(fs,root,&copy->mounts,selected);
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    assert(!error && copy->mounts && copy->mounts->tree);
    assert(descriptors()==before+1 && copy->mounts->tree->objects==1);
}
static void detached_copy(struct md_inode_store *store,const char *source) {
    struct md_filesystem fs={.store=store},copy={.store=store};
    struct md_fs_attachment entry={source,"/tree",0};
    assert(!md_fs_mounts_open(&fs,&entry,1));
    int event=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(event>=0);
    struct md_resource_wakeup *wake=NULL;
    assert(!md_resource_wakeup_create(event,&wake));
    md_mount_family_wakeup(fs.mounts,wake);
    struct md_view_mount *mount=&fs.mounts->tree->mounts[0];
    struct md_fs_anchor *held=NULL,*copied=NULL;
    assert(!md_view_anchor_duplicate(&fs,fs.mounts,mount,md_mount_fd(mount->source),&held));
    assert(!md_view_mount_detach(&fs,mount));
    struct md_fs_location root={0},selected;
    assert(!md_fs_mounts_copy(&fs,&root,&copy.mounts,&selected));
    assert(!md_fs_mounts_copy_cwd(fs.mounts,copy.mounts,held,&copied));
    uint64_t signals=0;
    assert(read(event,&signals,sizeof(signals))==sizeof(signals) && signals==1);
    assert(!md_mount_family_collect(&fs));
    assert(mount->id && copy.mounts->tree->mounts[0].id);
    md_fs_anchor_release(held);
    assert(read(event,&signals,sizeof(signals))==sizeof(signals) && signals==1);
    assert(!md_mount_family_collect(&fs));
    assert(!mount->id && copy.mounts->tree->mounts[0].id);
    md_fs_anchor_release(copied);
    assert(read(event,&signals,sizeof(signals))==sizeof(signals) && signals==1);
    assert(!md_mount_family_collect(&fs));
    assert(!copy.mounts->tree->mounts[0].id);
    assert(!atomic_load(&fs.mounts->detached_mounts) && !atomic_load(&copy.mounts->detached_mounts));
    assert(!md_mount_family_collect(&fs));
    assert(read(event,&signals,sizeof(signals))<0 && errno==EAGAIN);
    md_mount_family_wakeup(fs.mounts,NULL);
    md_resource_wakeup_release(wake); close(event);
    md_fs_mounts_close(&copy); md_fs_mounts_close(&fs);
    puts("PASS detached namespace copy: retained cwd, coalesced retirement and last-anchor wakeup");
}
static void recursive_detached_copy(struct md_inode_store *store,const struct md_fs_attachment *entries) {
    struct md_filesystem fs={.store=store};
    assert(!md_fs_mounts_open(&fs,entries,2));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    store->identity=&identity;
    uint64_t source=mount_id(&fs,"/tree"),nested=mount_id(&fs,"/tree/scope/child/value");
    unsigned before=descriptors();
    struct md_fs_anchor *root=NULL,*child=NULL;
    struct md_fs_request clone={.operation=MD_FS_OPEN_TREE,.mode=OPEN_TREE_CLONE|AT_RECURSIVE,
        .directory={-1,-1},.path={"/tree",NULL}};
    struct md_fs_result tree,file;
    md_fs_execute(&fs,&clone,&tree,&(struct md_fs_output){.origin=&root});
    assert(!tree.error && tree.fd>=0 && root && root->mount);
    struct md_view_mount *parent=root->mount;
    assert(parent->id && parent->id!=source && parent->detached && !parent->parent);

    /* A live tree FD must keep even the as-yet unopened child reachable. */
    assert(!md_view_mount_collect_detached(&fs));
    struct md_fs_request open_child={.operation=MD_FS_OPEN,.flags=O_RDONLY,
        .directory={tree.fd,-1},.origin={root,NULL},.path={"scope/child/value",NULL}};
    md_fs_execute(&fs,&open_child,&file,&(struct md_fs_output){.origin=&child});
    assert(!file.error && file.fd>=0 && child && child->mount);
    struct md_view_mount *submount=child->mount;
    assert(submount->id && submount->id!=nested && submount->parent==parent && !submount->detached);
    unsigned parent_id=parent->id,child_id=submount->id;
    close(tree.fd); md_fs_anchor_release(root);
    assert(!md_mount_family_collect(&fs));
    assert(parent->id==parent_id && submount->id==child_id);
    char bytes[5];
    assert(read(file.fd,bytes,sizeof(bytes))==5 && !memcmp(bytes,"value",5));
    close(file.fd); md_fs_anchor_release(child);
    assert(!md_mount_family_collect(&fs));
    assert(!parent->id && !submount->id);
    assert(!atomic_load(&fs.mounts->detached_mounts) && descriptors()==before);
    assert(mount_id(&fs,"/tree")==source && mount_id(&fs,"/tree/scope/child/value")==nested);
    store->identity=saved;
    md_fs_mounts_close(&fs);
    puts("PASS recursive open_tree: child retains detached tree until last close");
}
static void shared_move_target(struct md_inode_store *store,const struct md_fs_attachment *entries) {
    unsigned before=descriptors();
    struct md_filesystem fs={.store=store},peer={.store=store};
    assert(!md_fs_mounts_open(&fs,entries,2));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    store->identity=&identity;
    struct md_fs_request bind={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND,
        .directory={MD_INODE_ROOT,MD_INODE_ROOT},.path={"/jail","/"}};
    assert(!md_fs_mount_change(&fs,NULL,&bind));
    struct md_fs_mounts *tree=fs.mounts->tree;
    struct md_view_mount *mounts=tree->mounts;
    assert(tree->count==3 && mounts[1].parent==&mounts[0]);
    assert(!md_view_mount_propagation(&fs,&mounts[2],MS_SHARED,0));
    struct md_fs_location root={0},selected;
    assert(!md_fs_mounts_copy(&fs,&root,&peer.mounts,&selected));

    /* /jail/tree covers the same directory as /tree through a different parent.
     * Exercise placement directly with a retained target instead of a fresh dup. */
    struct md_mount_endpoint *target=mounts[0].target,*child=mounts[1].target;
    unsigned owners=atomic_load(&target->refs),children=atomic_load(&child->refs);
    struct md_view_mount base=fs.mounts->base,*pending=md_view_mount_array_new();
    assert(pending);
    memcpy(pending,mounts,tree->count*sizeof(*pending));
    const unsigned slots[]={1,2};
    pending[0].parent=&mounts[2];
    pending[0].target=md_mount_endpoint_retain(target);
    pending[0].transport=MD_MOUNT_UNTESTED;
    pending[0].links=md_mount_links_copy(&mounts[0].links);
    pending[1].links=md_mount_links_copy(&mounts[1].links);
    pending[1].links.unbindable=1;
    assert(md_view_mount_place(&fs,&base,pending,tree->count,slots,2,1)==-EINVAL);
    assert(mounts[0].parent==&fs.mounts->base && peer.mounts->tree->count==3);
    assert(atomic_load(&target->refs)==owners+1 && atomic_load(&child->refs)==children);
    pending[1].links.unbindable=0;
    assert(!md_view_mount_place(&fs,&base,pending,tree->count,slots,2,1));
    md_view_mount_array_free(pending);
    assert(mount_id(&fs,"/jail/tree/scope/child/value")==mounts[1].id);
    assert(mount_id(&peer,"/jail/tree/scope/child/value")!=mounts[1].id);
    /* Only the new peer replica adds one owner of each target. */
    assert(atomic_load(&target->refs)==owners+1 && atomic_load(&child->refs)==children+1);
    store->identity=saved;
    md_identity_release(&identity);
    md_fs_mounts_close(&peer); md_fs_mounts_close(&fs);
    assert(descriptors()==before);
}
static void repeated_bind(struct md_inode_store *store,const struct md_fs_attachment *entries) {
    unsigned before=descriptors();
    struct md_filesystem fs={.store=store},peer={.store=store};
    assert(!md_fs_mounts_open(&fs,entries,2));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    store->identity=&identity;
    struct md_fs_location root={0},selected;
    assert(!md_fs_mounts_copy(&fs,&root,&peer.mounts,&selected));
    struct md_fs_request bind={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND,
        .directory={MD_INODE_ROOT,MD_INODE_ROOT},.path={"/jail","/dev/shm"}};
    assert(!md_fs_mount_change(&fs,NULL,&bind));
    unsigned first=descriptors();
    assert(!md_fs_mount_change(&peer,NULL,&bind));
    unsigned second=descriptors();
    const struct md_view_mount *a=&fs.mounts->tree->mounts[2],*b=&peer.mounts->tree->mounts[2];
    /* Share each private pin across views, never the source with its covered directory. */
    assert(a->source && a->source==b->source && a->source->family && a->source->mount_id);
    assert(a->target && a->target==b->target && a->target->family && a->target->mount_id);
    assert(a->source!=a->target);
    assert(first==second);
    unsigned id=mount_id(&peer,"/jail");
    assert(id!=mount_id(&fs,"/jail"));
    assert(!md_mount_policy_set(&fs.mounts->tree->mounts[2].policy,MD_MOUNT_READONLY));
    assert(!md_view_readonly(b));
    md_fs_mounts_close(&fs);
    assert(id==mount_id(&peer,"/jail"));
    md_fs_mounts_close(&peer);
    store->identity=saved;
    md_identity_release(&identity);
    assert(descriptors()==before);
    puts("PASS independent bind mounts: shared private paths, separate IDs and policies, final release");
}
static void descriptor_origins(struct md_filesystem *fs) {
    struct md_view_mount *mount=&fs->mounts->tree->mounts[0];
    int parent=md_mount_fd(mount->source);
    int data=openat(parent,"late",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(data>=0);
    struct stat st; assert(!fstat(data,&st));
    struct md_fs_anchor *native=NULL,*child=NULL,*tree=NULL;
    struct md_fs_result opened={.fd=data},result;
    md_view_capture_open(fs,NULL,NULL,&opened,&(struct md_fs_output){.origin=&native},O_RDWR);
    assert(!opened.error && native && !native->view);
    assert(!md_view_anchor_child(fs,NULL,NULL,parent,&st,"late",&child));
    struct md_fs_request q={.operation=MD_FS_OPEN_TREE,.mode=OPEN_TREE_CLONE,.flags=O_PATH,
        .directory={md_fs_anchor_fd(child),-1},.origin={child,NULL},.path={"",NULL}};
    struct md_fs_output output={.origin=&tree};
    struct md_view_location location;
    unsigned objects=fs->mounts->tree->objects, before=descriptors();

    /* With no spare FD a virtual leaf must still reject use of its parent.
     * With one spare FD an ordinary origin needs only its result descriptor. */
    struct rlimit original; assert(!getrlimit(RLIMIT_NOFILE,&original));
    int spare=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(spare>=0);
    struct rlimit limited=original; limited.rlim_cur=(rlim_t)spare+1;
    assert(!setrlimit(RLIMIT_NOFILE,&limited));
    assert(md_view_descriptor(fs,parent,native,&location)==-ESTALE);
    assert(md_view_descriptor(fs,q.directory[0],child,&location)==-EOPNOTSUPP);
    md_fs_execute(fs,&q,&result,&output);
    assert(result.error==-EOPNOTSUPP && result.fd<0 && !tree);
    assert(!close(spare));
    assert(!md_view_descriptor(fs,md_fs_anchor_fd(native),native,&location));
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    assert(!location.view && !location.mount && location.fd>=0);
    md_view_location_close(&location);
    assert(descriptors()==before && fs->mounts->tree->objects==objects);

    /* The unannotated import establishes the attachment policy. Its registry
     * pin must survive the clone and the loss of the original path. */
    q.directory[0]=data; q.origin[0]=NULL;
    md_fs_execute(fs,&q,&result,&output);
    assert(!result.error && result.fd>=0 && tree && md_view_readonly(tree->mount));
    close(result.fd); md_fs_anchor_release(tree); tree=NULL;
    assert(!md_view_mount_collect_detached(fs));
    assert(!renameat(parent,"late",parent,"../late-moved"));
    assert(!unlinkat(parent,"../late-moved",0));
    assert(!md_view_descriptor(fs,data,NULL,&location) && location.mount==mount);
    md_view_location_close(&location);
    assert(fs->mounts->tree->objects==objects+1 && descriptors()==before+1);

    /* The same inode with explicit native provenance is not an alias of the
     * readonly attachment, even after an unannotated lookup cached it. */
    q.origin[0]=native;
    int inputs[]={md_fs_anchor_fd(native),data};
    for (unsigned i=0;i<2;++i) {
        q.directory[0]=inputs[i];
        md_fs_execute(fs,&q,&result,&output);
        assert(!result.error && result.fd>=0 && tree && !md_view_readonly(tree->mount));
        int flags=fcntl(result.fd,F_GETFL); assert(flags>=0 && (flags&O_PATH));
        close(result.fd); md_fs_anchor_release(tree); tree=NULL;
        assert(!md_view_mount_collect_detached(fs) && descriptors()==before+1);
    }
    md_fs_anchor_release(child); md_fs_anchor_release(native); close(data);
    puts("PASS descriptor origins: virtual child rejection, exact native pin and late readonly lookup");
}
static void slot_endpoints(struct md_inode_store *store,const char *directory) {
    unsigned before=descriptors();
    struct md_filesystem fs={.store=store};
    struct md_fs_attachment entry={directory,"/tree",0};
    assert(!md_fs_mounts_open(&fs,&entry,1));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    store->identity=&identity;
    struct md_view_mount *parent=&fs.mounts->tree->mounts[0];
    const char *names[]={"slot-source","slot-target"};
    struct md_fs_anchor *slot[2]={0};
    int data[2],probe[2];
    for (unsigned i=0;i<2;++i) {
        char path[64]; test_format(path,sizeof(path),"/tree/%s",names[i]);
        struct md_fs_request open_file={.operation=MD_FS_OPEN,.directory={-1,-1},.path={path,NULL},
            .flags=O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,.mode=0600};
        struct md_fs_result file;
        md_fs_execute(&fs,&open_file,&file,&(struct md_fs_output){.origin=&slot[i],.slot_origin=1});
        assert(!file.error && file.fd>=0 && slot[i] && slot[i]->mount==parent && md_fs_anchor_fd(slot[i])<0);
        data[i]=file.fd;
        probe[i]=openat(md_mount_fd(parent->source),names[i],O_RDWR|O_CLOEXEC);
        assert(probe[i]>=0 && !flock(data[i],LOCK_EX|LOCK_NB));
        assert(flock(probe[i],LOCK_EX|LOCK_NB)<0 && errno==EWOULDBLOCK);
    }

    assert(!md_mount_policy_set(&parent->policy,md_mount_policy_flags(&parent->policy)|MD_MOUNT_READONLY));
    struct md_fs_request clone={.operation=MD_FS_OPEN_TREE,.mode=OPEN_TREE_CLONE,.flags=O_PATH,
        .directory={data[1],-1},.origin={slot[0],NULL},.path={"",NULL}};
    struct md_fs_anchor *root=NULL;
    struct md_fs_output output={.origin=&root,.reopens_path=1};
    struct md_fs_result tree;
    md_fs_execute(&fs,&clone,&tree,&output);
    assert(tree.error==-ESTALE && tree.fd<0 && !root);
    clone.directory[0]=data[0];
    md_fs_execute(&fs,&clone,&tree,&output);
    assert(!tree.error && tree.fd>=0 && root && root->mount && root->mount->detached);
    assert(md_view_readonly(root->mount) && fcntl(tree.fd,F_GETFL)==O_PATH);
    struct md_fs_request move={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_MOVE_FD,
        .flags=MOVE_MOUNT_F_EMPTY_PATH|MOVE_MOUNT_T_EMPTY_PATH,.path={"",""},
        .directory={data[1],tree.fd},.origin={slot[1],root}};
    assert(!md_fs_mount_change(&fs,NULL,&move));
    assert(!root->mount->detached && root->mount->parent==parent);
    assert(!close(tree.fd));

    /* Both endpoints outlive their data slots, but neither owns the data OFD. */
    int pins[]={md_mount_fd(root->mount->source),md_mount_fd(root->mount->target)};
    for (unsigned i=0;i<2;++i) {
        struct stat st,expected;
        assert(fcntl(pins[i],F_GETFL)==O_PATH);
        assert(!fstat(pins[i],&st) && !fstat(probe[i],&expected) && md_view_same(&st,&expected));
        assert(!close(data[i]) && !flock(probe[i],LOCK_EX|LOCK_NB));
        md_fs_anchor_release(slot[i]); close(probe[i]);
        assert(!unlinkat(md_mount_fd(parent->source),names[i],0));
    }
    md_fs_anchor_release(root);
    store->identity=saved;
    md_identity_release(&identity);
    md_fs_mounts_close(&fs);
    assert(descriptors()==before);
}
static void inherited_clone(struct md_inode_store *store,const char *directory) {
    char path[PATH_MAX]; test_format(path,sizeof(path),"%s/value",directory);
    struct md_fs_attachment entry={directory,"/tree",MD_FS_ATTACHMENT_READONLY};
    int target=md_inode_open(store,MD_INODE_ROOT,"/bound",O_CREAT|O_RDWR,0600);
    assert(target>=0 && !close(target));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    unsigned failures=0;
    for (unsigned attached=0;attached<2;++attached) {
        struct md_filesystem fs={.store=store};
        assert(!md_fs_mounts_open(&fs,attached ? &entry : NULL,attached));
        if (attached) {
            store->identity=&identity;
            descriptor_origins(&fs);
            store->identity=saved;
        }
        int data=open(path,O_RDWR|O_CLOEXEC),probe=open(path,O_RDWR|O_CLOEXEC);
        assert(data>=0 && probe>=0 && !flock(data,LOCK_EX|LOCK_NB));
        assert(flock(probe,LOCK_EX|LOCK_NB)<0 && errno==EWOULDBLOCK);
        /* AT_EMPTY_PATH reaches the worker as an empty name and a borrowed FD,
         * without an origin for an inherited application description. */
        struct md_fs_request clone={.operation=MD_FS_OPEN_TREE,.mode=OPEN_TREE_CLONE,
            .flags=O_PATH|O_CLOEXEC,.directory={data,-1},.path={"",NULL}};
        struct md_fs_anchor *origin=NULL;
        struct md_fs_result tree;
        store->identity=&identity;
        md_fs_execute(&fs,&clone,&tree,&(struct md_fs_output){.origin=&origin});
        store->identity=saved;
        assert(!tree.error && tree.fd>=0 && origin && origin->mount && origin->mount->detached);
        if (attached) assert(md_view_readonly(origin->mount));
        struct stat input,output;
        assert(!fstat(data,&input) && !fstat(tree.fd,&output) && md_view_same(&input,&output));
        int flags=fcntl(tree.fd,F_GETFL); assert(flags>=0);
        struct md_mount_namespace *copy=NULL;
        struct md_fs_location selected;
        assert(!md_fs_mounts_copy(&fs,&(struct md_fs_location){0},&copy,&selected));
        /* Neither the live placement nor its copy may keep the data OFD locked. */
        assert(!close(tree.fd) && !close(data));
        int error=flock(probe,LOCK_EX|LOCK_NB) ? errno : 0;
        if (!(flags&O_PATH) || error) {
            fprintf(stderr,"inherited open_tree (%s): flags=%#x, flock errno=%d\n",
                attached ? "attached" : "external",flags,error);
            ++failures;
        }
        close(probe); md_mount_namespace_release(copy);
        md_fs_anchor_release(origin); origin=NULL;
        assert(!md_view_mount_collect_detached(&fs));

        /* The placement retains the exact private path. The result is a
         * fresh O_PATH description, independent of the source's lookup flags. */
        int pin=open(path,O_PATH|O_NOFOLLOW|O_CLOEXEC); assert(pin>=0);
        int original=fcntl(pin,F_GETFL); assert(original>=0 && (original&O_NOFOLLOW));
        unsigned before=descriptors();
        clone.directory[0]=pin;
        store->identity=&identity;
        md_fs_execute(&fs,&clone,&tree,&(struct md_fs_output){.origin=&origin});
        store->identity=saved;
        assert(!tree.error && tree.fd>=0 && origin && descriptors()==before+3);
        assert(fcntl(pin,F_GETFL)==original && fcntl(md_mount_fd(origin->mount->source),F_GETFL)==original);
        assert(fcntl(tree.fd,F_GETFL)==O_PATH && fcntl(md_fs_anchor_fd(origin),F_GETFL)==O_PATH);
        if (attached) assert(md_view_readonly(origin->mount));
        close(tree.fd); md_fs_anchor_release(origin);
        assert(!md_view_mount_collect_detached(&fs) && descriptors()==before);
        close(pin);

        /* A proc-FD bind reaches the same importer with its source in slot 1. */
        data=open(path,O_RDWR|O_CLOEXEC); probe=open(path,O_RDWR|O_CLOEXEC);
        assert(data>=0 && probe>=0 && !flock(data,LOCK_EX|LOCK_NB));
        struct md_fs_request bind={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND,
            .directory={MD_INODE_ROOT,data},.path={"/bound",""}};
        store->identity=&identity;
        assert(!md_fs_mount_change(&fs,NULL,&bind));
        store->identity=saved;
        assert(!close(data) && !flock(probe,LOCK_EX|LOCK_NB));
        struct md_view_location bound;
        assert(!md_view_walk(&fs,MD_INODE_ROOT,NULL,"/bound",1,0,0,&bound));
        assert(!fstat(bound.fd,&output) && md_view_same(&input,&output));
        if (attached) assert(md_view_readonly(bound.mount));
        md_view_location_close(&bound);
        close(probe); md_fs_mounts_close(&fs);
    }
    md_identity_release(&identity);
    assert(!failures);
    puts("PASS inherited empty-path clone and bind: O_PATH, attachment policy and data lock release across copies");
}
void test_mount_copy(const char *base) {
    unsigned before=descriptors();
    char store[PATH_MAX], source[2][PATH_MAX], path[PATH_MAX], moved[PATH_MAX];
    test_format(store,sizeof(store),"%s/copy-store",base);
    for (unsigned i=0; i<2; ++i) {
        test_format(source[i],sizeof(source[i]),"%s/copy-source-%u",base,i);
        assert(!mkdir(source[i],0700));
    }
    test_format(path,sizeof(path),"%s/scope",source[0]); assert(!mkdir(path,0700));
    test_format(path,sizeof(path),"%s/scope/child",source[0]); assert(!mkdir(path,0700));
    test_format(path,sizeof(path),"%s/value",source[1]);
    int fd=open(path,O_CREAT|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    assert(write(fd,"value",5)==5); close(fd);
    struct md_inode_store *store_owner=NULL; assert(!md_inode_store_open(store,1,&store_owner));
    assert(!md_inode_mkdir(store_owner,-1,"/tree",0700));
    assert(!md_inode_mkdir(store_owner,-1,"/jail",0700));
    assert(!md_inode_mkdir(store_owner,-1,"/dev",0755));
    assert(!md_inode_mkdir(store_owner,-1,"/dev/shm",01777));
    struct md_filesystem fs={.store=store_owner};
    struct md_fs_attachment entries[]={{source[0],"/tree",1},{source[1],"/tree/scope/child",0}};
    inherited_clone(store_owner,source[1]);
    slot_endpoints(store_owner,source[1]);
    recursive_detached_copy(store_owner,entries);
    shared_move_target(store_owner,entries);
    repeated_bind(store_owner,entries);
    assert(!md_fs_mounts_open(&fs,entries,2));
    int scope=opened(&fs,"/tree/scope",O_PATH|O_DIRECTORY);
    struct md_fs_location root; assert(!md_fs_root_capture(&fs,scope,NULL,&root)); close(scope);
    /* Populate a cache that the copied topology must not duplicate. */
    for (unsigned i=0; i<32; ++i) {
        test_format(path,sizeof(path),"%s/cache-%u",source[1],i);
        fd=open(path,O_CREAT|O_RDWR|O_CLOEXEC,0600); assert(fd>=0); close(fd);
        test_format(path,sizeof(path),"/tree/scope/child/cache-%u",i);
        fd=opened(&fs,path,O_RDONLY); close(fd);
    }
    unsigned original_objects=fs.mounts->tree->objects;
    assert(original_objects>=33);
    struct md_fs_location copied_root;
    struct md_filesystem copy={.store=store_owner};
    assert(md_mount_policy_share(&fs.mounts->tree->mounts[1].policy)>=0);
    copy_with_one_pin(&fs,&root,&copy,&copied_root);
    assert(copied_root.mount!=root.mount && strcmp(copied_root.object,root.object));
    assert(md_fs_root_select(&copy,&root)==-ESTALE);
    assert(md_fs_root_select(&fs,&copied_root)==-ESTALE);
    assert(fs.mounts->tree->objects==original_objects);
    assert(copy.mounts->tree->mounts[1].parent==&copy.mounts->tree->mounts[0]);
    assert(md_view_readonly(&copy.mounts->tree->mounts[0]) && !md_view_readonly(&copy.mounts->tree->mounts[1]));
    assert(!copy.mounts->tree->mounts[1].policy.page);
    for (unsigned i=0; i<2; ++i) {
        struct md_view_mount *a=&fs.mounts->tree->mounts[i], *b=&copy.mounts->tree->mounts[i];
        assert(a->id && b->id && a->id!=b->id);
    }
    const char *paths[]={"/","/dev/shm","/tree","/tree/scope/child/value"};
    for (unsigned i=0; i<4; ++i) assert(mount_id(&fs,paths[i])!=mount_id(&copy,paths[i]));
    uint64_t native_a,native_b,again;
    assert(!md_fs_native_mount(&fs,1234,&native_a) && !md_fs_native_mount(&copy,1234,&native_b));
    assert(native_a!=native_b);
    assert(!md_fs_native_mount(&copy,1234,&again) && again==native_b);
    assert(!md_fs_native_mount(&fs,1234,&again) && again==native_a);
    /* Model a policy change in the candidate, not a guest remount syscall. */
    assert(!md_mount_policy_set(&copy.mounts->tree->mounts[1].policy,MD_MOUNT_READONLY));
    struct md_fs_request q={.operation=MD_FS_OPEN,.directory={-1,-1},
        .path={"/tree/scope/child/value",NULL},.flags=O_RDWR};
    struct md_fs_result r; md_fs_execute(&copy,&q,&r,NULL); assert(r.error==-EROFS);
    md_fs_execute(&fs,&q,&r,NULL); assert(!r.error); close(r.fd);
    assert(!md_mount_policy_set(&copy.mounts->tree->mounts[1].policy,0));
    struct md_fs_location bad=root; ++bad.mount;
    struct md_mount_namespace *failed=NULL;
    unsigned prior=descriptors();
    assert(md_fs_mounts_copy(&fs,&bad,&failed,&bad)==-ESTALE && !failed);
    assert(descriptors()==prior);

    /* No readable/writable OFD is retained by either the object registry or a
     * tree copy. A closed writer delivers EOF, and a closed lock owner unlocks. */
    int locked=opened(&fs,"/tree/scope/child/value",O_RDWR);
    test_format(path,sizeof(path),"%s/value",source[1]);
    int independent=open(path,O_RDWR|O_CLOEXEC); assert(independent>=0);
    assert(!flock(locked,LOCK_EX|LOCK_NB));
    assert(flock(independent,LOCK_EX|LOCK_NB)<0 && errno==EWOULDBLOCK);
    struct flock lock={.l_type=F_WRLCK,.l_whence=SEEK_SET,.l_len=1};
    assert(!fcntl(locked,F_OFD_SETLK,&lock));
    assert(fcntl(independent,F_OFD_SETLK,&lock)<0 && (errno==EAGAIN || errno==EACCES));
    /* Shell SELinux may reject native mkfifo. The runtime's guest FIFO backing
     * is also a kernel pipe, so exercise pin lifetime without native mknod. */
    int stream[2]; assert(!pipe2(stream,O_NONBLOCK|O_CLOEXEC));
    int reader=stream[0], writer=stream[1];
    struct md_view_object *object;
    assert(!md_view_record(&fs,writer,&fs.mounts->tree->mounts[1],&object));
    struct md_filesystem retained={.store=store_owner};
    struct md_fs_location retained_root;
    assert(!md_fs_mounts_copy(&fs,&root,&retained.mounts,&retained_root));
    close(writer); char bytes[4096]; assert(read(reader,bytes,1)==0); close(reader);
    close(locked);
    assert(!flock(independent,LOCK_EX|LOCK_NB) && !fcntl(independent,F_OFD_SETLK,&lock));
    close(independent);
    md_fs_mounts_close(&retained);

    test_format(path,sizeof(path),"%s/scope",source[0]);
    test_format(moved,sizeof(moved),"%s/renamed",source[0]); assert(!rename(path,moved));
    assert(!md_fs_root_select(&copy,&copied_root));
    md_fs_mounts_close(&fs);
    fd=opened(&copy,"/../../child/value",O_RDONLY);
    assert(read(fd,bytes,5)==5 && !memcmp(bytes,"value",5)); close(fd);
    int table=md_fs_mount_table(&copy,1,O_RDONLY); assert(table>=0);
    ssize_t size=read(table,bytes,sizeof(bytes)-1); assert(size>0); bytes[size]=0; close(table);
    assert(strstr(bytes," / ro - none attachment rw") && strstr(bytes," /child rw - none attachment rw"));
    assert(!strstr(bytes,"/tree") && !strstr(bytes,base));
    md_fs_mounts_close(&copy);

    detached_copy(store_owner,source[0]);

    /* Empty views and inode roots need no attachment tree or descriptor cache. */
    assert(!md_fs_mounts_open(&fs,NULL,0));
    fd=md_inode_open(store_owner,-1,"/jail",O_PATH|O_DIRECTORY,0); assert(fd>=0);
    assert(!md_fs_root_capture(&fs,fd,NULL,&root)); close(fd);
    prior=descriptors();
    assert(!md_fs_mounts_copy(&fs,&root,&copy.mounts,&copied_root));
    assert(!copy.mounts->tree && !copy.mounts->native_ids && descriptors()==prior);
    assert(!copied_root.mount && !strcmp(copied_root.object,root.object));
    assert(!md_fs_root_select(&copy,&copied_root));
    fd=opened(&copy,"/",O_PATH|O_DIRECTORY); close(fd);
    copy.native_root=NULL; store_owner->root_id=NULL;
    md_fs_mounts_close(&copy); md_fs_mounts_close(&fs); md_inode_store_close(store_owner);
    assert(descriptors()==before);
    puts("PASS mount-tree copy, distinct IDs, explicit root rebasing and independent policy");
    puts("PASS mount-copy FD budget: inherited mounts need no FDs, scoped root rollback and one-pin retry");
    puts("PASS mount-copy rename and source teardown");
    puts("PASS lazy object caches, FIFO EOF and flock/OFD-lock release with live mount views");
}
