#define _GNU_SOURCE
#include "test_format.h"
#include "fs_mount_internal.h"
#include "fs_mount_propagation.h"
#include "guest_identity.h"
#include "inode_internal.h"
#include "resource_order.h"
#include "test_fd_count.h"
#include "test_fd_capacity.h"
#include "test_mount_change.h"
#include "test_mount_fault.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <unistd.h>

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
struct copy_probe {
    unsigned reads;
    struct md_namespace_reference ref;
};
static const struct md_namespace_reference *copy_namespace(void *data) {
    struct copy_probe *probe=data;
    ++probe->reads;
    return probe->ref.value.mount ? &probe->ref : NULL;
}
static void *copy_retain(void *p) { return p; }
static void copy_release(void *p) { (void)p; }
static void deep_copy(void) {
    static const struct md_control_file_ops ops={.retain=copy_retain,.release=copy_release,
        .namespace_reference=copy_namespace};
    struct md_filesystem fs={.mounts=md_mount_namespace_new()};
    assert(fs.mounts);
    struct md_fs_mounts *tree=fs.mounts->tree=md_view_tree_new(); assert(tree);
    /* A detached chain needs no target IO. Every child precedes its parent
     * in storage, including children of the omitted namespace reference. */
    const unsigned count=MD_FS_MOUNTS_MAX,cut=count/2;
    tree->count=count;
    for (unsigned i=0;i<count;++i) {
        struct md_view_mount *m=&tree->mounts[i];
        m->generation=1; m->detached=1;
        if (i+1<count) m->parent=m+1;
        assert(!md_mount_id_allocate(&m->id));
    }
    struct copy_probe top={0},branch={.ref={.kind=MD_NAMESPACE_MOUNT,.value.mount=md_mount_namespace_new()}};
    assert(branch.ref.value.mount);
    tree->mounts[count-1].file=(struct md_control_file){&ops,&top};
    tree->mounts[cut].file=(struct md_control_file){&ops,&branch};
    struct md_mount_namespace *copy=NULL;
    struct md_fs_location selected;
    assert(!md_fs_mounts_copy(&fs,&(struct md_fs_location){0},&copy,&selected));
    assert(copy->tree->count==count);
    for (unsigned i=0;i<count;++i) {
        const struct md_view_mount *m=&copy->tree->mounts[i];
        assert(!!m->id==(i>cut) && m->generation==1);
        assert(m->parent==(i>cut && i+1<count ? m+1 : NULL));
    }
    if (top.reads!=1 || branch.reads!=1)
        fprintf(stderr,"namespace copy: %u top queries, %u branch queries\n",top.reads,branch.reads);
    assert(top.reads==1 && branch.reads==1);
    md_mount_namespace_release(copy);
    md_mount_namespace_release(fs.mounts);
    md_namespace_reference_release(&branch.ref);
}
static void copy_with_one_pin(struct md_filesystem *fs, const struct md_fs_location *root,
        struct md_filesystem *copy, struct md_fs_location *selected) {
    unsigned before=md_test_open_fds();
    int spare;
    struct md_test_fd_capacity capacity=md_test_fd_hold(&spare,1);

    struct md_mount_namespace *plain=NULL;
    assert(!md_fs_mounts_copy(fs,&(struct md_fs_location){0},&plain,selected));
    assert(plain && plain->tree && plain->tree->count==fs->mounts->tree->count && !plain->tree->objects);
    md_mount_namespace_release(plain);

    *selected=(struct md_fs_location){.mount=UINT32_MAX,.object="unchanged"};
    assert(md_fs_mounts_copy(fs,root,&copy->mounts,selected)==-EMFILE);
    assert(!copy->mounts && selected->mount==UINT32_MAX && !strcmp(selected->object,"unchanged"));
    assert(!close(spare) && md_test_open_fds()==before);
    int error=md_fs_mounts_copy(fs,root,&copy->mounts,selected);
    md_test_fd_restore(capacity);
    assert(!error && copy->mounts && copy->mounts->tree);
    assert(md_test_open_fds()==before+1 && copy->mounts->tree->objects==1);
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
    test_mount_block_heap(1);
    int detached=md_view_mount_detach(&fs,mount);
    test_mount_block_heap(0);
    assert(!detached);
    struct md_fs_location root={0},selected;
    assert(!md_fs_mounts_copy(&fs,&root,&copy.mounts,&selected));
    assert(!md_fs_mounts_copy_cwd(fs.mounts,copy.mounts,held,&copied));
    assert(md_fs_anchor_kind(held)==S_IFDIR && md_fs_anchor_kind(copied)==S_IFDIR);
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
    /* Only the peer needs collection. A failed family snapshot must not
     * consume the sole notification from its final anchor. */
    test_mount_block_heap(1);
    int failed=md_mount_family_collect(&fs);
    test_mount_block_heap(0);
    assert(failed==-ENOMEM && copy.mounts->tree->mounts[0].id);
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
    unsigned before=md_test_open_fds();
    struct md_fs_anchor *root=NULL,*child=NULL;
    struct md_fs_request clone={.operation=MD_FS_OPEN_TREE,.mode=OPEN_TREE_CLONE|AT_RECURSIVE,
        .directory={-1,-1},.path={"/tree",NULL}};
    struct md_fs_result tree,file;
    test_mount_reservation_failure(1);
    md_fs_execute(&fs,&clone,&tree,&(struct md_fs_output){.origin=&root});
    test_mount_reservation_failure(0);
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
    uint64_t parent_generation=parent->generation,child_generation=submount->generation;
    close(file.fd); md_fs_anchor_release(child);
    assert(!md_mount_family_collect(&fs));
    assert(!parent->id && !submount->id);
    assert(!atomic_load(&fs.mounts->detached_mounts) && md_test_open_fds()==before);

    root=NULL;
    md_fs_execute(&fs,&clone,&tree,&(struct md_fs_output){.origin=&root});
    assert(!tree.error && tree.fd>=0 && root && root->mount==parent);
    assert(parent->generation==parent_generation+1 && submount->generation==child_generation+1);
    assert(submount->id && submount->parent==parent);
    close(tree.fd); md_fs_anchor_release(root);
    test_mount_block_heap(1);
    int collected=md_mount_family_collect(&fs);
    test_mount_block_heap(0);
    assert(!collected);
    assert(!md_mount_family_collect(&fs));
    assert(!parent->id && !submount->id);
    assert(!atomic_load(&fs.mounts->detached_mounts) && md_test_open_fds()==before);
    assert(mount_id(&fs,"/tree")==source && mount_id(&fs,"/tree/scope/child/value")==nested);
    store->identity=saved;
    md_identity_release(&identity);
    md_fs_mounts_close(&fs);
    puts("PASS recursive open_tree: child retains detached tree until last close");
}
static void shared_move_target(struct md_inode_store *store,const struct md_fs_attachment *entries) {
    unsigned before=md_test_open_fds();
    struct md_filesystem fs={.store=store},peer={.store=store};
    assert(!md_fs_mounts_open(&fs,entries,2));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    store->identity=&identity;
    struct md_fs_request bind={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND,
        .directory={MD_INODE_ROOT,MD_INODE_ROOT},.path={"/jail","/"}};
    assert(!test_mount_change(&fs,&bind));
    struct md_fs_mounts *tree=fs.mounts->tree;
    struct md_view_mount *mounts=tree->mounts;
    assert(tree->count==3 && mounts[1].parent==&mounts[0]);
    const unsigned node=3;
    assert(!md_view_mount_propagate_links(fs.mounts,&node,1,MS_SHARED));
    struct md_fs_location root={0},selected;
    assert(!md_fs_mounts_copy(&fs,&root,&peer.mounts,&selected));

    /* A local transition without a master needs neither a family snapshot
     * nor a copy of the mount layout. The peer must keep its own group. */
    test_mount_block_heap(1);
    int changed=md_view_mount_propagate_links(peer.mounts,&node,1,MS_PRIVATE);
    test_mount_block_heap(0);
    assert(!changed && !peer.mounts->tree->mounts[2].links.shared && mounts[2].links.shared);
    md_fs_mounts_close(&peer);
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
    assert(md_test_open_fds()==before);
}
static void repeated_bind(struct md_inode_store *store,const struct md_fs_attachment *entries) {
    unsigned before=md_test_open_fds();
    struct md_filesystem fs={.store=store},peer={.store=store};
    assert(!md_fs_mounts_open(&fs,entries,2));
    struct md_identity identity=md_identity_new(0,0);
    const struct md_identity *saved=store->identity;
    store->identity=&identity;
    struct md_fs_location root={0},selected;
    assert(!md_fs_mounts_copy(&fs,&root,&peer.mounts,&selected));
    struct md_fs_request bind={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND,
        .directory={MD_INODE_ROOT,MD_INODE_ROOT},.path={"/jail","/dev/shm"}};
    assert(!test_mount_change(&fs,&bind));
    unsigned first=md_test_open_fds();
    assert(!test_mount_change(&peer,&bind));
    unsigned second=md_test_open_fds();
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
    assert(md_test_open_fds()==before);
    puts("PASS independent bind mounts: shared private paths, separate IDs and policies, final release");
}
static void tree_descriptor_budget(struct md_filesystem *fs,struct md_view_mount *mount) {
    unsigned before=md_test_open_fds();
    int parent=md_mount_fd(mount->source);
    struct md_fs_anchor *input=NULL,*output=NULL;
    assert(!md_view_anchor_duplicate(fs,fs->mounts,mount,parent,&input));
    struct md_fs_request q={.operation=MD_FS_OPEN_TREE,.mode=AT_EMPTY_PATH,
        .directory={md_fs_anchor_fd(input),-1},.origin={input,NULL},.path={"",NULL}};
    /* Resolved path, returned tree and returned origin. */
    struct md_test_fd_capacity capacity=md_test_fd_slots(3);
    struct md_fs_result result;
    md_fs_mount_execute(fs,&q,&result,&(struct md_fs_output){.origin=&output});
    md_test_fd_restore(capacity);
    if (result.error) fprintf(stderr,"open_tree descriptor budget: %d\n",result.error);
    assert(!result.error && result.fd>=0 && output && output->mount==mount);
    assert(!md_view_anchor_check(fs,q.directory[0],input));
    assert(!md_view_anchor_check(fs,result.fd,output));
    assert(!close(result.fd));
    md_fs_anchor_release(output); md_fs_anchor_release(input);
    assert(md_test_open_fds()==before);
}
static void descriptor_origins(struct md_filesystem *fs) {
    struct md_view_mount *mount=&fs->mounts->tree->mounts[0];
    tree_descriptor_budget(fs,mount);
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
    unsigned objects=fs->mounts->tree->objects, before=md_test_open_fds();

    /* With no spare FD a virtual leaf must still reject use of its parent.
     * With one spare FD an ordinary origin needs only its result descriptor. */
    int spare;
    struct md_test_fd_capacity capacity=md_test_fd_hold(&spare,1);
    assert(md_view_descriptor(fs,parent,native,&location)==-ESTALE);
    assert(md_view_descriptor(fs,q.directory[0],child,&location)==-EOPNOTSUPP);
    md_fs_execute(fs,&q,&result,&output);
    assert(result.error==-EOPNOTSUPP && result.fd<0 && !tree);
    assert(!close(spare));
    assert(!md_view_descriptor(fs,md_fs_anchor_fd(native),native,&location));
    md_test_fd_restore(capacity);
    assert(!location.view && !location.mount && location.fd>=0);
    md_view_location_close(&location);
    assert(md_test_open_fds()==before && fs->mounts->tree->objects==objects);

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
    assert(fs->mounts->tree->objects==objects+1 && md_test_open_fds()==before+1);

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
        assert(!md_view_mount_collect_detached(fs) && md_test_open_fds()==before+1);
    }
    md_fs_anchor_release(child); md_fs_anchor_release(native); close(data);
    puts("PASS descriptor origins: virtual child rejection, exact native pin and late readonly lookup");
}
static void slot_endpoints(struct md_inode_store *store,const char *directory) {
    unsigned before=md_test_open_fds();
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
    assert(!test_mount_change(&fs,&move));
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
    assert(md_test_open_fds()==before);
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
        unsigned before=md_test_open_fds();
        clone.directory[0]=pin;
        store->identity=&identity;
        md_fs_execute(&fs,&clone,&tree,&(struct md_fs_output){.origin=&origin});
        store->identity=saved;
        assert(!tree.error && tree.fd>=0 && origin && md_test_open_fds()==before+3);
        assert(fcntl(pin,F_GETFL)==original && fcntl(md_mount_fd(origin->mount->source),F_GETFL)==original);
        assert(fcntl(tree.fd,F_GETFL)==O_PATH && fcntl(md_fs_anchor_fd(origin),F_GETFL)==O_PATH);
        if (attached) assert(md_view_readonly(origin->mount));
        close(tree.fd); md_fs_anchor_release(origin);
        assert(!md_view_mount_collect_detached(&fs) && md_test_open_fds()==before);
        close(pin);

        /* A proc-FD bind reaches the same importer with its source in slot 1. */
        data=open(path,O_RDWR|O_CLOEXEC); probe=open(path,O_RDWR|O_CLOEXEC);
        assert(data>=0 && probe>=0 && !flock(data,LOCK_EX|LOCK_NB));
        struct md_fs_request bind={.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND,
            .directory={MD_INODE_ROOT,data},.path={"/bound",""}};
        store->identity=&identity;
        assert(!test_mount_change(&fs,&bind));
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
static void native_ids(void) {
    struct md_filesystem fs={0};
    uint64_t base,id=0;
    assert(md_fs_native_mount(&fs,0,&id)==-EINVAL && !fs.mounts);
    assert(!md_fs_base_mount(&fs,0,&base) && !fs.mounts->native_ids);
    /* A failed admission cannot renumber existing mounts or require memory
     * to look them up. All of these native IDs share their low 32 bits. */
    unsigned assigned[MD_FS_MOUNTS_MAX];
    for (unsigned i=0;i<MD_FS_MOUNTS_MAX;++i) {
        uint64_t key=UINT64_MAX-((uint64_t)i<<32);
        id=0;
        test_mount_block_heap(1);
        int r=md_fs_native_mount(&fs,key,&id);
        if (r) {
            assert(r==-ENOMEM && !id);
            if (i) assert(!md_fs_native_mount(&fs,UINT64_MAX,&id) && id==assigned[0]);
        }
        test_mount_block_heap(0);
        if (r) assert(!md_fs_native_mount(&fs,key,&id));
        assert(id>base && id<=UINT_MAX && (!i || id>assigned[i-1]));
        assigned[i]=(unsigned)id;
    }
    test_mount_block_heap(1);
    assert(md_fs_native_mount(&fs,1,&id)==-ENOSPC);
    for (unsigned i=0;i<MD_FS_MOUNTS_MAX;++i) {
        uint64_t key=UINT64_MAX-((uint64_t)i<<32);
        assert(!md_fs_native_mount(&fs,key,&id) && id==assigned[i]);
    }
    test_mount_block_heap(0);
    md_fs_mounts_close(&fs);
    puts("PASS native mount IDs: full-width keys, allocation failure, capacity and stable allocation-free hits");
}
void test_mount_copy(const char *base) {
    native_ids();
    unsigned before=md_test_open_fds();
    deep_copy();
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
    unsigned prior=md_test_open_fds();
    assert(md_fs_mounts_copy(&fs,&bad,&failed,&bad)==-ESTALE && !failed);
    assert(md_test_open_fds()==prior);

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
    struct md_view_object *current=copy.native_root;
    assert(current && md_fs_root_select(&copy,&bad)==-ESTALE && copy.native_root==current);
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
    prior=md_test_open_fds();
    assert(!md_fs_mounts_copy(&fs,&root,&copy.mounts,&copied_root));
    assert(!copy.mounts->tree && !copy.mounts->native_ids && md_test_open_fds()==prior);
    assert(!copied_root.mount && !strcmp(copied_root.object,root.object));
    assert(!md_fs_root_select(&copy,&copied_root));
    fd=opened(&copy,"/",O_PATH|O_DIRECTORY); close(fd);
    copy.native_root=NULL; store_owner->root_id=NULL;
    md_fs_mounts_close(&copy); md_fs_mounts_close(&fs); md_inode_store_close(store_owner);
    assert(md_test_open_fds()==before);
    puts("PASS mount-tree copy, distinct IDs, explicit root rebasing and independent policy");
    puts("PASS mount-copy FD budget: inherited mounts need no FDs, scoped root rollback and one-pin retry");
    puts("PASS mount-copy rename and source teardown");
    puts("PASS lazy object caches, FIFO EOF and flock/OFD-lock release with live mount views");
}
