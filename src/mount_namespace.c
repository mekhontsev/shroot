#define _GNU_SOURCE
#include "fs_mount_internal.h"
#include "file_open.h"
#include "mount_graph.h"
#include "fs_wire.h"
#include "mount_topology.h"
#include "inode_lifetime.h"
#include "user_namespace.h"
#include "namespace_identity.h"
#include "native_mounts.h"
#include "inode_mount_boundary.h"
#include "pinned_mount.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* IDs belong to mount instances, not array positions or native inode numbers.
 * Never recycle an ID while retained locations may still name an older view. */
static atomic_uint next_mount_id = 1;
struct md_view_mount *md_view_mount_array_new(void) {
    void *p=mmap(NULL,MD_FS_MOUNTS_MAX*sizeof(struct md_view_mount),PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    return p==MAP_FAILED ? NULL : p;
}
void md_view_mount_array_free(struct md_view_mount *entries) {
    if (entries) munmap(entries,MD_FS_MOUNTS_MAX*sizeof(*entries));
}
struct md_fs_mounts *md_view_tree_new(void) {
    struct md_fs_mounts *tree=calloc(1,sizeof(*tree));
    if (!tree) return NULL;
    tree->mounts=md_view_mount_array_new();
    if (!tree->mounts) { int error=errno; free(tree); errno=error; return NULL; }
    int error=pthread_mutex_init(&tree->directory_lock,NULL);
    if (error) { md_view_mount_array_free(tree->mounts); free(tree); errno=error; return NULL; }
    atomic_init(&tree->directory_count,0);
    return tree;
}
void md_view_tree_free(struct md_fs_mounts *tree) {
    if (!tree) return;
    pthread_mutex_destroy(&tree->directory_lock);
    md_view_mount_array_free(tree->mounts); free(tree);
}
void md_view_mount_lookup_changed(struct md_mount_namespace *view) {
    if (view && view->tree) view->tree->lookup.valid=0;
}
static unsigned placement_hash(const struct md_view_mount *parent,const struct stat *st) {
    return md_mount_key_hash((uintptr_t)parent,st->st_dev,st->st_ino)&1023;
}
static void index_placement(struct md_mount_namespace *view,unsigned i,int append) {
    struct md_fs_mounts *tree=view->tree;
    struct md_view_mount *m=md_view_mount_node(view,i);
    if (!m->source || m->detached) return;
    uint16_t *link=&tree->lookup.buckets[placement_hash(m->parent,&m->guest)];
    /* Keep ascending slot precedence in both the reverse build and a leaf append. */
    if (append) while (*link) link=&tree->lookup.next[*link-1];
    tree->lookup.next[i]=*link;
    *link=(uint16_t)(i+1);
    /* A relocated root has a source FD but is not a child of the base. */
    int parent=m->parent ? md_view_mount_slot(view,m->parent,tree->count) : -1;
    if (parent>=0) tree->lookup.children[parent]|=md_inode_mount_bit(m->guest.st_dev,m->guest.st_ino);
}
void md_view_mount_append(struct md_mount_namespace *view) {
    struct md_fs_mounts *tree=view->tree;
    unsigned slot=++tree->count;
    if (!tree->lookup.valid || tree->lookup.count!=slot-1) return;
    tree->lookup.children[slot]=0;
    index_placement(view,slot,1);
    tree->lookup.count=slot;
}
static void placement_index(struct md_mount_namespace *view) {
    struct md_fs_mounts *tree=view->tree;
    if (tree->lookup.valid && tree->lookup.count==tree->count) return;
    memset(tree->lookup.buckets,0,sizeof(tree->lookup.buckets));
    memset(tree->lookup.children,0,(tree->count+1)*sizeof(*tree->lookup.children));
    for (unsigned end=tree->count+1;end;--end) index_placement(view,end-1,0);
    tree->lookup.count=tree->count; tree->lookup.valid=1;
}
uint64_t md_view_mount_children(struct md_mount_namespace *view,const struct md_view_mount *parent) {
    if (!view || !view->tree) return 0;
    int slot=md_view_mount_slot(view,parent,view->tree->count);
    if (slot<0) return UINT64_MAX;
    placement_index(view);
    return view->tree->lookup.children[slot];
}
struct md_view_mount *md_view_mount_lookup(struct md_mount_namespace *view,
        const struct md_view_mount *parent,const struct stat *st) {
    struct md_fs_mounts *tree=view ? view->tree : NULL;
    if (!tree) return NULL;
    if (tree->count<=8) {
        for (unsigned i=0;i<=tree->count;++i) {
            struct md_view_mount *m=md_view_mount_node(view,i);
            if (m->source && !m->detached && m->parent==parent && md_view_same(st,&m->guest)) return m;
        }
        return NULL;
    }
    placement_index(view);
    for (unsigned link=tree->lookup.buckets[placement_hash(parent,st)];link;link=tree->lookup.next[link-1]) {
        struct md_view_mount *m=md_view_mount_node(view,link-1);
        if (m->parent==parent && md_view_same(st,&m->guest)) return m;
    }
    return NULL;
}
int md_view_mount_vacant(const struct md_view_mount *entries,unsigned count,unsigned first) {
    for (unsigned i=first;i<count;++i)
        if (!entries[i].id && entries[i].generation<UINT64_MAX) return (int)i;
    unsigned slot=first>count ? first : count;
    return slot<MD_FS_MOUNTS_MAX ? (int)slot : -ENOSPC;
}
int md_mount_topology_order(unsigned count, const unsigned *parents, unsigned *order) {
    if (count>MD_FS_MOUNTS_MAX+1 || (count && (!parents || !order))) return -EINVAL;
    unsigned pass[count+1], chain[count+1], offsets[count+1];
    for (unsigned i=0;i<count;++i) pass[i]=UINT_MAX;
    memset(offsets,0,sizeof(offsets));
    for (unsigned i=0;i<count;++i) if (parents[i]>count || parents[i]==i+1) return -EINVAL;
    /* Preserve ascending scan-pass order without rescanning an entire tree
     * for each reversed edge. A child preceding its parent needs one more
     * pass; the forest is visited once, then stably bucketed by pass number. */
    for (unsigned i=0;i<count;++i) if (pass[i]==UINT_MAX) {
        unsigned next=i, depth=0;
        while (pass[next]==UINT_MAX) {
            pass[next]=UINT_MAX-1; chain[depth++]=next;
            if (!parents[next]) break;
            next=parents[next]-1;
        }
        while (depth) {
            unsigned node=chain[--depth], p=parents[node];
            if (p && pass[p-1]==UINT_MAX-1) return -ELOOP;
            pass[node]=p ? pass[p-1]+(node<p-1) : 0;
            ++offsets[pass[node]+1];
        }
    }
    for (unsigned i=1;i<count;++i) offsets[i]+=offsets[i-1];
    for (unsigned i=0;i<count;++i) order[offsets[pass[i]]++]=i;
    return 0;
}
int md_view_topology_order(const struct md_mount_namespace *view, unsigned *order) {
    const struct md_fs_mounts *tree=view ? view->tree : NULL;
    if (!view || !order) return -EINVAL;
    unsigned count=tree ? tree->count : 0;
    if (count>MD_FS_MOUNTS_MAX) return -EINVAL;
    unsigned parents[count+1];
    memset(parents,0,sizeof(parents));
    for (unsigned i=0;i<=count;++i) {
        const struct md_view_mount *m=i ? &tree->mounts[i-1] : &view->base;
        if (!m->id) continue;
        if (!m->parent) { if (m!=view->root && !m->detached) return -EINVAL; continue; }
        if (m==view->root) return -EINVAL;
        if (m->parent==&view->base) { parents[i]=1; continue; }
        int slot=md_view_mount_slot(view,m->parent,count);
        if (slot<=0 || !tree->mounts[slot-1].id) return -EINVAL;
        parents[i]=(unsigned)slot+1;
    }
    return md_mount_topology_order(count+1,parents,order);
}
int md_mount_id_allocate(unsigned *out) {
    unsigned next=atomic_load_explicit(&next_mount_id,memory_order_relaxed);
    do {
        if (next==UINT_MAX) return -EOVERFLOW;
    } while (!atomic_compare_exchange_weak_explicit(&next_mount_id,&next,next+1,
        memory_order_relaxed,memory_order_relaxed));
    *out=next; return 0;
}
int md_view_ensure(struct md_filesystem *fs) {
    if (fs->mounts) return 0;
    fs->mounts=md_mount_namespace_new();
    return fs->mounts ? 0 : -errno;
}
int md_fs_base_mount(struct md_filesystem *fs,int shared_memory,uint64_t *guest) {
    int r=md_view_ensure(fs);
    if (!r) *guest=shared_memory ? fs->mounts->shm_id : fs->mounts->base.id;
    return r;
}

/* statx, fdinfo and both proc tables must observe the same assignment even
 * after a table refresh. Native ID zero is never a valid lookup. */
struct native_id { uint64_t native; unsigned guest; };
struct md_mount_identity { unsigned count,capacity; struct native_id entries[]; };
static struct native_id *native_slot(struct md_mount_identity *ids,uint64_t native) {
    unsigned mask=ids->capacity-1;
    unsigned at=md_mount_key_hash(0,0,native)&mask;
    while (ids->entries[at].native && ids->entries[at].native!=native) at=(at+1)&mask;
    return &ids->entries[at];
}
int md_fs_native_mount(struct md_filesystem *fs,uint64_t native,uint64_t *guest) {
    if (!native) return -EINVAL;
    int r=md_view_ensure(fs);
    if (r) return r;
    struct md_mount_identity *ids=fs->mounts->native_ids;
    struct native_id *slot=ids ? native_slot(ids,native) : NULL;
    if (slot && slot->native) { *guest=slot->guest; return 0; }
    if (ids && ids->count==MD_FS_MOUNTS_MAX) return -ENOSPC;
    if (!ids || ids->count==ids->capacity/2) {
        unsigned capacity=ids ? 2*ids->capacity : 16;
        struct md_mount_identity *next=calloc(1,sizeof(*next)+capacity*sizeof(*slot));
        if (!next) return -ENOMEM;
        next->capacity=capacity;
        if (ids) {
            for (unsigned i=0;i<ids->capacity;++i) {
                struct native_id entry=ids->entries[i];
                if (entry.native) *native_slot(next,entry.native)=entry;
            }
            next->count=ids->count;
            free(ids);
        }
        fs->mounts->native_ids=ids=next;
        slot=native_slot(ids,native);
    }
    r=md_mount_id_allocate(&slot->guest);
    if (r) return r;
    slot->native=native;
    ++ids->count;
    *guest=slot->guest;
    return 0;
}
struct md_mount_namespace *md_mount_namespace_new(void) {
    struct md_mount_namespace *n=calloc(1,sizeof(*n));
    if (n) {
        n->base=(struct md_view_mount){.backing=MD_MOUNT_INODE,.generation=1};
        n->root=&n->base;
        int r=md_mount_id_allocate(&n->base.id);
        if (!r) r=md_mount_id_allocate(&n->shm_id);
        if (!r) r=md_namespace_identity_new(&n->inode);
        if (!r) r=-pthread_mutex_init(&n->domains_lock,NULL);
        if (r) { free(n); errno=-r; return NULL; }
        r=-pthread_mutex_init(&n->tables_lock,NULL);
        if (r) { pthread_mutex_destroy(&n->domains_lock); free(n); errno=-r; return NULL; }
        atomic_init(&n->refs,1);
        atomic_init(&n->managed_paths,0);
        atomic_init(&n->detached_mounts,0);
        r=md_mount_family_new(n);
        if (r) { md_mount_namespace_release(n); errno=-r; return NULL; }
    }
    return n;
}
struct md_mount_namespace *md_mount_namespace_retain(struct md_mount_namespace *n) {
    if (n) atomic_fetch_add_explicit(&n->refs,1,memory_order_relaxed);
    return n;
}
uint64_t md_mount_namespace_inode(const struct md_mount_namespace *n) { return n->inode; }
struct md_user_namespace *md_mount_namespace_owner(const struct md_mount_namespace *n) { return n ? n->owner : NULL; }
void md_mount_namespace_set_owner(struct md_mount_namespace *n, struct md_user_namespace *owner) {
    struct md_user_namespace *old=n->owner;
    n->owner=md_user_namespace_retain(owner); md_user_namespace_release(old);
}
int md_mount_namespace_lock_inherited(struct md_mount_namespace *n) {
    struct md_mount_members members={0};
    int error=0;
    unsigned count=n->tree ? n->tree->count : 0;
    for (unsigned i=0;!error && i<=count;++i) {
        struct md_view_mount *m=md_view_mount_node(n,i);
        if (!m->id) continue;
        m->locked=1; error=md_mount_policy_lock(&m->policy);
        if (!error && m->links.shared) {
            struct md_mount_links links={0};
            error=md_mount_links_change(n,&members,&m->links,MS_SLAVE,&links);
            if (!error) { md_mount_links_release(&m->links); m->links=links; }
        }
    }
    md_mount_members_release(&members);
    return error;
}
int md_mount_endpoint_take(struct md_mount_endpoint **out,int fd) {
    if (fd<0) return -errno;
    struct md_mount_endpoint *pin=malloc(sizeof(*pin));
    if (!pin) { close(fd); return -ENOMEM; }
    atomic_init(&pin->refs,1);
    pin->fd=fd; pin->family=NULL; *out=pin;
    return 0;
}
enum { PIN_BUCKETS=256 };
static unsigned pin_bucket(dev_t device,ino_t inode) {
    return (unsigned)(device^inode^(inode>>16))%PIN_BUCKETS;
}
int md_mount_endpoint_copy(struct md_mount_endpoint **out,struct md_mount_namespace *view,
        const struct md_view_mount *owner,int fd,const struct stat *st) {
    /* A store gives each backing a single physical name, even for logical
     * hardlinks. Never merge arbitrary host dentries, control descriptors or
     * files in a provider's native lower tree by device and inode alone. */
    int eligible=owner && (owner->backing==MD_MOUNT_INODE
        ? S_ISDIR(st->st_mode) || (S_ISREG(st->st_mode) && st->st_nlink==1)
        : owner->backing==MD_MOUNT_PROC && owner->provider && S_ISDIR(st->st_mode));
    struct md_mount_family *family=eligible && view ? view->family : NULL;
    struct md_statx identity;
    uint64_t mount_id=0;
    int flags=family ? fcntl(fd,F_GETFL) : -1;
    if (flags<0 || !(flags&O_PATH)
            || syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_MNT_ID,&identity)
            || md_pinned_mount_id(fd,&identity,&mount_id) || !mount_id)
        return md_mount_endpoint_take(out,fcntl(fd,F_DUPFD_CLOEXEC,3));
    unsigned bucket=pin_bucket(st->st_dev,st->st_ino);
    /* Admission is worker-owned. Last release can run on a different thread;
     * never hold the family lock across a descriptor operation. */
    pthread_mutex_lock(&family->lock);
    if (!family->index) family->index=calloc(PIN_BUCKETS,sizeof(*family->index));
    int indexed=family->index!=NULL;
    for (struct md_mount_endpoint *p=indexed ? family->index[bucket] : NULL;p;p=p->next) {
        if (p->device==st->st_dev && p->inode==st->st_ino && p->mount_id==mount_id) {
            *out=md_mount_endpoint_retain(p);
            pthread_mutex_unlock(&family->lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&family->lock);
    /* A descriptor operand can belong to the caller. Only index our own
     * description of the admitted object, never an alias of that operand. */
    int private_fd=indexed ? md_open_pinned(fd,O_PATH|(S_ISDIR(st->st_mode) ? O_DIRECTORY : 0)) : -1;
    if (private_fd<0) return md_mount_endpoint_take(out,fcntl(fd,F_DUPFD_CLOEXEC,3));
    int r=md_mount_endpoint_take(out,private_fd);
    if (r) return r;
    struct md_mount_endpoint *p=*out;
    p->device=st->st_dev; p->inode=st->st_ino;
    p->mount_id=mount_id; p->family=family;
    pthread_mutex_lock(&family->lock);
    p->next=family->index[bucket]; family->index[bucket]=p; ++family->pins;
    pthread_mutex_unlock(&family->lock);
    return 0;
}
struct md_mount_endpoint *md_mount_endpoint_retain(struct md_mount_endpoint *pin) {
    if (pin) atomic_fetch_add_explicit(&pin->refs,1,memory_order_relaxed);
    return pin;
}
void md_mount_endpoint_release(struct md_mount_endpoint *pin) {
    if (!pin) return;
    struct md_mount_family *family=pin->family;
    if (family) pthread_mutex_lock(&family->lock);
    int last=atomic_fetch_sub_explicit(&pin->refs,1,memory_order_acq_rel)==1;
    if (family && last) {
        struct md_mount_endpoint **at=&family->index[pin_bucket(pin->device,pin->inode)];
        while (*at!=pin) at=&(*at)->next;
        *at=pin->next; --family->pins;
        md_mount_family_unlock_after_drop(family);
    } else if (family) pthread_mutex_unlock(&family->lock);
    if (!last) return;
    close(pin->fd); free(pin);
}
void md_view_mount_close(struct md_view_mount *mount) {
    /* A mount pin can duplicate the provider's shared directory lease.
     * Drop our pins before the last owner checks for independent holders. */
    md_mount_endpoint_release(mount->source);
    md_mount_endpoint_release(mount->target);
    md_mount_links_release(&mount->links);
    md_mount_policy_close(&mount->policy);
    md_inode_lifetime_release(mount->storage);
    md_pid_namespace_release(mount->pid_namespace);
    md_devpts_release(mount->devpts);
    md_cgroup_release(mount->cgroup);
    md_sysfs_release(mount->sysfs);
    md_provider_tree_release(mount->provider);
    md_ipc_namespace_release(mount->ipc_namespace);
    md_control_file_release(mount->file);
    *mount=(struct md_view_mount){.detached=1,.generation=mount->generation};
}
static int host_backing(const struct md_view_mount *m) {
    return m && (m->backing==MD_MOUNT_NATIVE || m->backing==MD_MOUNT_PROC);
}
int md_view_mount_check_transport(struct md_view_mount *m,const struct md_view_mount *parent) {
    if (m->transport!=MD_MOUNT_UNTESTED) return m->transport==MD_MOUNT_LOCAL ? -EOPNOTSUPP : 0;
    int fds[2]; unsigned count=0;
    if (host_backing(m)) fds[count++]=md_mount_fd(m->source);
    if (host_backing(parent)) fds[count++]=md_mount_fd(m->target);
    int r=count ? md_fs_rights_transferable(fds,count) : MD_RIGHTS_TRANSFERABLE;
    if (r<0) return r;
    if (r==MD_RIGHTS_STRIPPED) return -EOPNOTSUPP;
    m->transport=r==MD_RIGHTS_TRANSFERABLE ? MD_MOUNT_TRANSFERABLE : MD_MOUNT_LOCAL;
    return r==MD_RIGHTS_TRANSFERABLE ? 0 : -EOPNOTSUPP;
}
int md_view_mount_clone(struct md_view_mount *out,const struct md_view_mount *source,
        struct md_view_mount *parent,uint64_t generation) {
    *out=(struct md_view_mount){.generation=generation,
        .source=md_mount_endpoint_retain(source->source),.target=md_mount_endpoint_retain(source->target),
        .native=source->native,.guest=source->guest,
        .parent=parent,.backing=source->backing,.locked=source->locked,
        .root_providers=source->root_providers,
        .links=md_mount_links_copy(&source->links),
        .storage=md_inode_lifetime_retain(source->storage),
        .pid_namespace=md_pid_namespace_retain(source->pid_namespace),
        .devpts=md_devpts_retain(source->devpts),.cgroup=md_cgroup_retain(source->cgroup),
        .sysfs=md_sysfs_retain(source->sysfs),.provider=md_provider_tree_retain(source->provider),
        .ipc_namespace=md_ipc_namespace_retain(source->ipc_namespace),
        .file=md_control_file_retain(source->file),
        .policy={.local=md_mount_policy_flags(&source->policy)}};
    atomic_init(&out->anchors,0);
    return generation ? md_mount_id_allocate(&out->id) : -EOVERFLOW;
}
static void forget_objects(struct md_fs_mounts *tree,struct md_view_mount *mount) {
    if (!tree->objects) return;
    for (unsigned i=0;i<MD_VIEW_BUCKETS;++i) {
        struct md_view_object **p=&tree->by_id[i];
        while (*p) {
            if ((*p)->mount==mount) *p=(*p)->id_next;
            else p=&(*p)->id_next;
        }
    }
    for (unsigned i=0;i<MD_VIEW_BUCKETS;++i) {
        struct md_view_object **p=&tree->table[i];
        while (*p) {
            if ((*p)->mount!=mount) { p=&(*p)->next; continue; }
            struct md_view_object *old=*p; *p=old->next;
            close(old->fd); free(old); --tree->objects;
        }
    }
}
void md_view_mount_forget(struct md_fs_mounts *tree, struct md_view_mount *mount) {
    tree->lookup.valid=0;
    forget_objects(tree,mount);
    md_view_mount_close(mount);
}
void md_mount_namespace_release(struct md_mount_namespace *n) {
    if (!n || atomic_fetch_sub_explicit(&n->refs,1,memory_order_acq_rel)!=1) return;
    md_mount_family_leave(n);
    struct md_fs_mounts *m=n->tree;
    if (m) {
        if (m->objects) for (unsigned i=0;i<MD_VIEW_BUCKETS;++i) {
            struct md_view_object *p=m->table[i];
            while (p) { struct md_view_object *next=p->next; close(p->fd); free(p); p=next; }
        }
        for (unsigned i=0;i<m->count;++i) md_view_mount_close(&m->mounts[i]);
        md_view_tree_free(m);
    }
    md_mount_graph_close(n->graph);
    md_user_namespace_release(n->owner);
    md_view_mount_close(&n->base);
    pthread_mutex_destroy(&n->domains_lock);
    pthread_mutex_destroy(&n->tables_lock);
    md_native_mounts_release(n->native_mounts);
    free(n->native_ids); free(n);
}
int md_mount_namespace_attached(const struct md_mount_namespace *n) {
    return n && n->tree && n->tree->count;
}
int md_mount_namespace_managed_paths(const struct md_mount_namespace *n) {
    return n && atomic_load_explicit(&n->managed_paths,memory_order_acquire);
}
