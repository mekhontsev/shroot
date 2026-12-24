#define _GNU_SOURCE
#include "linux_abi.h"
#include "mount_graph.h"
#include "sealed_manifest.h"
#include "fs_mount_internal.h"
#include "mount_topology.h"
#include "parcel_rights.h"
#include "inode_internal.h"
#include "mount_stream.h"
#include "fd_bundle.h"
#include "mount_pin.h"
#include "temporary_directory.h"
#include "host_fs_view.h"
#include "device_tree.h"
#include "procfs_view.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { MAGIC=0x4d444d47U, VERSION=19, HEADER=144 };
enum { INODE=1, DETACHED=2, RETIRED=4, LOCKED=8, PROC=16, PARENTLESS=32, ROOT_PROVIDERS=64, HOST_SYSFS=128, HOST_DEVFS=256, HOST_DEVICES=512, HOST_PROCFS=1024 };
enum { DEVPTS=2048 };
#define HOST_PROVIDERS (HOST_SYSFS|HOST_DEVFS|HOST_DEVICES|HOST_PROCFS|DEVPTS)
struct entry { uint32_t parent, flags; struct md_fd_identity source, target, policy, super_policy;
    uint32_t storage, descriptor; uint64_t generation, proc_namespace;
    uint32_t shared, master, unbindable, reserved; struct md_procfs_policy proc_policy; };
struct store_key { struct md_fd_identity catalogue; char scope[32]; };
struct storage { struct store_key key; uint32_t start, count; };
struct manifest {
    uint32_t magic, version, count, storages;
    struct md_fd_identity root_policy;
    struct md_fd_identity stream, pin;
    uint64_t revision, unavailable;
    struct md_fd_identity base_source, base_target;
    uint32_t root, base_parent, base_flags, base_descriptor;
    uint32_t shared, master, unbindable, reserved;
    struct entry *entries;
    struct storage *storage;
    void *allocation;
};
struct retained_root { const struct md_inode_lifetime *owner; uint32_t flags; };
struct md_mount_graph {
    int fd, reader, writer, pin, placement;
    struct retained_root *roots;
    uint64_t revision, observed;
    struct md_fd_identity identity;
};
_Static_assert(sizeof(struct entry)==128 && sizeof(struct storage)==56,"mount graph entry layout");
_Static_assert(offsetof(struct manifest,entries)==HEADER,"mount graph header layout");

static void manifest_release(struct manifest *m) {
    free(m->allocation); *m=(struct manifest){0};
}

static struct md_mount_graph *create(void) {
    struct md_mount_graph *g=calloc(1,sizeof(*g));
    if (!g) return NULL;
    g->fd=g->reader=g->writer=g->pin=g->placement=-1;
    return g;
}
int md_mount_graph_foreign(const struct md_mount_namespace *view) {
    return view && view->graph && view->graph->writer<0;
}
struct md_mount_namespace *md_mount_graph_owner(struct md_mount_namespace *member,struct md_fd_identity stream) {
    if (!member || !member->family) return NULL;
    struct md_mount_family *f=member->family;
    struct md_mount_namespace *owner=NULL;
    pthread_mutex_lock(&f->lock);
    for (struct md_mount_namespace *v=f->first;v;v=v->family_next) {
        if (v->graph && v->graph->writer>=0 && md_fd_identity_same(v->graph->identity,stream)
                && md_mount_member_acquire(v)) {
            owner=v;
            break;
        }
    }
    pthread_mutex_unlock(&f->lock);
    return owner;
}
static int slot(const struct md_mount_namespace *view, const struct md_view_mount *m) {
    return view && view->graph && m ? md_view_mount_slot(view,m,view->tree ? view->tree->count : 0) : -ESTALE;
}
int md_mount_graph_acquire_pin(struct md_mount_namespace *view, const struct md_view_mount *m) {
    int index=slot(view,m);
    if (index<0 || !m->id) return -ESTALE;
    uint64_t generation=m->generation;
    int detached=m->detached;
    int pin=md_mount_pin_acquire(view->graph->pin,(unsigned)index);
    if (pin<0) return pin;
    /* A writer may have retired this slot between path resolution and lock
     * acquisition. Refresh while holding the lease before adopting its origin. */
    int r=md_mount_graph_sync(view);
    if (!r && (!m->id || m->generation!=generation || m->detached!=detached)) r=-ESTALE;
    if (r) { close(pin); return r; }
    return pin;
}
int md_mount_graph_exclude(const struct md_mount_namespace *view, const struct md_view_mount *m, int *lease) {
    *lease=-1;
    if (!view || !view->graph) return 0;
    if (view->graph->writer<0) return -EPERM;
    int index=slot(view,m);
    if (index<0) return index;
    int fd=md_mount_pin_exclude(view->graph->pin,(unsigned)index);
    if (fd<0) return fd;
    *lease=fd; return 0;
}
int md_mount_graph_check_pin(const struct md_mount_namespace *view, int pin) {
    return view && view->graph ? md_mount_pin_check(view->graph->pin,pin) : -EPROTO;
}
static size_t manifest_size(const struct manifest *m) {
    return HEADER+m->count*sizeof(struct entry)+m->storages*sizeof(struct storage);
}
static int publish_manifest(const struct manifest *m) {
    /* Described records already occupy their wire offsets. Empty and
     * unavailable graphs consist solely of the in-struct header. */
    if (m->allocation) memcpy(m->allocation,m,HEADER);
    return md_sealed_manifest_create("shroot-mount-graph",m->allocation ? m->allocation : m,manifest_size(m));
}
static int manifest_same(const struct manifest *a, const struct manifest *b) {
    return a->count==b->count && a->storages==b->storages
        && !memcmp(a,b,HEADER)
        && (!a->count || !memcmp(a->entries,b->entries,a->count*sizeof(struct entry)))
        && (!a->storages || !memcmp(a->storage,b->storage,a->storages*sizeof(struct storage)));
}
static struct store_key store_key(const struct md_inode_lifetime *owner) {
    struct store_key key={.catalogue={owner->device,owner->inode}};
    memcpy(key.scope,owner->scope,sizeof(key.scope));
    return key;
}
static int same_store(const struct store_key *a,const struct store_key *b) {
    return md_fd_identity_same(a->catalogue,b->catalogue) && !memcmp(a->scope,b->scope,sizeof(a->scope));
}
static unsigned store_hash(uint64_t device,uint64_t inode,const char scope[32]) {
    uint64_t words[4];
    memcpy(words,scope,sizeof(words));
    return md_mount_key_hash(words[0]^words[1]^words[2]^words[3],device,inode);
}
_Static_assert(MD_FS_MOUNTS_MAX<=UINT16_MAX,"one-based graph indices");
static unsigned index_capacity(unsigned count) {
    unsigned capacity=4;
    while (capacity<2*count) capacity*=2;
    return capacity;
}
/* Preserve first occurrence order, including for different leases on the
 * same scope. A single shared store needs no hash table initialization. */
static unsigned stores(const struct md_view_mount *entries,unsigned size,
        struct md_inode_lifetime **owners,uint16_t *indices) {
    unsigned count=0,capacity=index_capacity(size);
    uint16_t slots[capacity];
    for (unsigned i=0;i<size;++i) {
        struct md_inode_lifetime *owner=entries[i].storage;
        if (!owner) continue;
        unsigned id=1;
        if (!count) owners[count++]=owner;
        else if (owner!=owners[0] && !md_inode_lifetime_same(owner,owners[0])) {
            if (count==1) memset(slots,0,sizeof(slots));
            unsigned at=store_hash(owner->device,owner->inode,owner->scope)&(capacity-1);
            while ((id=slots[at]) && !md_inode_lifetime_same(owner,owners[id-1]))
                at=(at+1)&(capacity-1);
            if (!id) {
                owners[count++]=owner;
                id=count;
                slots[at]=(uint16_t)id;
            }
        }
        if (indices) indices[i]=(uint16_t)id;
    }
    return count;
}
static struct md_mount_policy *super_policy(const struct md_view_mount *m) {
    return m->devpts ? md_devpts_super_policy(m->devpts) : m->provider ? md_provider_tree_super_policy(m->provider) : NULL;
}
int md_mount_graph_capture_rights(struct md_mount_namespace *view) {
    if (!view || (view->tree && view->tree->count>MD_FS_MOUNTS_MAX)) return -EINVAL;
    int error=md_mount_graph_sync(view);
    if (error) return error;
    struct md_inode_lifetime *owners[(view->tree ? view->tree->count : 0)+1];
    unsigned count=stores(view->tree ? view->tree->mounts : NULL,view->tree ? view->tree->count : 0,owners,NULL), rights=2;
    for (unsigned i=0;i<count;++i) {
        unsigned n=md_inode_custody_rights(owners[i]);
        if (n!=MD_INODE_CUSTODY_ROOT_FDS) rights+=n;
    }
    return rights;
}
static void replace_manifest(struct md_mount_graph *g,int fd,uint64_t revision) {
    free(g->roots); g->roots=NULL;
    if (g->placement>=0) close(g->placement);
    if (g->fd>=0) close(g->fd);
    g->placement=-1; g->fd=fd; g->revision=revision;
}
void md_mount_graph_close(struct md_mount_graph *graph) {
    if (graph) {
        replace_manifest(graph,-1,0);
        if (graph->reader>=0) close(graph->reader);
        if (graph->writer>=0) close(graph->writer);
        if (graph->pin>=0) close(graph->pin);
        free(graph);
    }
}
void md_mount_graph_parcel_close(struct md_mount_graph_parcel *p) {
    if (!p) return;
    unsigned count=p->count>MD_MOUNT_GRAPH_FDS ? MD_MOUNT_GRAPH_FDS : p->count;
    md_parcel_rights_close(p->fd,count);
    free(p->fd); *p=(struct md_mount_graph_parcel){0};
}
static int path_object(int fd,struct md_fd_identity expected,struct stat *st,int directory) {
    int r=md_parcel_path(fd,expected,st,-EPROTO);
    if (!r && directory && !S_ISDIR(st->st_mode)) return -EPROTO;
    return r;
}
static int source_object(int fd,struct md_fd_identity expected,struct stat *st,unsigned flags) {
    if (!(flags&HOST_PROVIDERS)) return path_object(fd,expected,st,0);
    int mode=fcntl(fd,F_GETFL);
    if (mode<0) return -errno;
    if ((mode&O_PATH) || (mode&MD_O_ACCMODE)!=O_RDONLY) return -EPROTO;
    if (fstat(fd,st)) return -errno;
    if (!md_fd_identity_same(md_fd_identity(st),expected)) return -EPROTO;
    return md_temporary_directory_check(fd);
}
/* Store scopes are unique within a catalogue; attached targets are unique within a
 * parent. Index record numbers without reordering the wire descriptor spans. */
static int unique_keys(const struct manifest *m,int storage) {
    unsigned count=storage ? m->storages : m->count;
    if (count<2) return 1;
    unsigned capacity=index_capacity(count);
    uint16_t slots[capacity];
    memset(slots,0,sizeof(slots));
    for (unsigned i=0;i<count;++i) {
        const struct entry *e=storage ? NULL : m->entries+i;
        if (e && ((e->flags&DETACHED) || m->root==i+1)) continue;
        unsigned parent=e ? e->parent : 0;
        struct md_fd_identity key=e ? e->target : m->storage[i].key.catalogue;
        unsigned hash=e ? md_mount_key_hash(parent,key.device,key.inode)
            : store_hash(key.device,key.inode,m->storage[i].key.scope);
        unsigned at=hash&(capacity-1);
        while (slots[at]) {
            unsigned j=slots[at]-1;
            if (storage ? same_store(&m->storage[i].key,&m->storage[j].key)
                    : parent==m->entries[j].parent && md_fd_identity_same(key,m->entries[j].target)) return 0;
            at=(at+1)&(capacity-1);
        }
        slots[at]=(uint16_t)(i+1);
    }
    return 1;
}
static int topology(const struct manifest *m) {
    if (m->reserved || m->unbindable>1 || (m->unbindable && (m->shared || m->master))
            || (m->shared && m->shared==m->master)) return -EPROTO;
    if (m->root>m->count || m->base_parent>m->count || (m->base_flags&~(DETACHED|LOCKED|ROOT_PROVIDERS))) return -EPROTO;
    if (m->root ? (!m->base_descriptor || !m->base_parent) : (m->base_parent || (m->base_flags&DETACHED))) return -EPROTO;
    if (m->base_parent && (m->entries[m->base_parent-1].flags&RETIRED)) return -EPROTO;
    if (m->root && (m->entries[m->root-1].parent || (m->entries[m->root-1].flags&(DETACHED|RETIRED)))) return -EPROTO;
    if (!unique_keys(m,0)) return -EINVAL;
    unsigned parents[m->count+1], order[m->count+1];
    memset(parents,0,sizeof(parents));
    parents[0]=m->root ? m->base_parent+1 : 0;
    for (unsigned i=0;i<m->count;++i) {
        const struct entry *e=&m->entries[i];
        if (e->reserved || e->unbindable>1 || (e->unbindable && (e->shared || e->master))
                || (e->shared && e->shared==e->master)) return -EPROTO;
        if ((e->flags&PARENTLESS) && (e->parent || !(e->flags&DETACHED) || m->root==i+1)) return -EPROTO;
        parents[i+1]=(e->flags&(RETIRED|PARENTLESS)) || m->root==i+1 ? 0 : e->parent+1;
    }
    return md_mount_topology_order(m->count+1,parents,order);
}
static int parse_manifest(unsigned char *bytes,size_t n,struct manifest *out) {
    if (n<HEADER) return -EPROTO;
    memcpy(out,bytes,HEADER);
    if (out->magic!=MAGIC || out->version!=VERSION || out->storages>out->count
            || out->count>MD_FS_MOUNTS_MAX || manifest_size(out)!=n
            || !out->revision) return -EPROTO;
    if (out->unavailable) {
        struct manifest expected={.magic=MAGIC,.version=VERSION,
            .stream=out->stream,.revision=out->revision,.unavailable=EOPNOTSUPP};
        return n!=HEADER || memcmp(out,&expected,HEADER) ? -EPROTO : 0;
    }
    out->entries=(struct entry *)(bytes+HEADER);
    out->storage=(struct storage *)(bytes+HEADER+out->count*sizeof(struct entry));
    unsigned owners=0, next=3;
    if (out->base_descriptor) {
        if (out->base_descriptor!=next) return -EPROTO;
        next+=2;
    } else if (out->base_source.device || out->base_source.inode || out->base_target.device
            || out->base_target.inode) return -EPROTO;
    for (unsigned i=0;i<out->count;++i) {
        const struct entry *e=&out->entries[i];
        if (!e->generation || e->flags&~(INODE|DETACHED|RETIRED|LOCKED|PROC|PARENTLESS|ROOT_PROVIDERS|HOST_PROVIDERS) || e->storage>out->storages
                || e->storage>owners+1 || (e->storage && !(e->flags&INODE))) return -EPROTO;
        if (!!(e->flags&PROC)!=!!e->proc_namespace || (e->flags&(INODE|PROC))==(INODE|PROC)) return -EPROTO;
        if (e->flags&HOST_PROCFS) {
            if (!(e->flags&PROC) || !md_procfs_policy_valid(&e->proc_policy)) return -EPROTO;
        } else if (memcmp(&e->proc_policy,&(struct md_procfs_policy){0},sizeof(e->proc_policy))) return -EPROTO;
        unsigned type=e->flags&(INODE|HOST_PROVIDERS|((e->flags&HOST_PROCFS) ? 0 : PROC));
        if (type && (type&(type-1))) return -EPROTO;
        if (e->flags&RETIRED) {
            struct entry empty={.flags=DETACHED|RETIRED,.generation=e->generation};
            if (memcmp(e,&empty,sizeof(empty))) return -EPROTO;
            continue;
        }
        if (e->descriptor!=next) return -EPROTO;
        next+=3+!!(e->flags&HOST_PROVIDERS);
        if (!(e->flags&HOST_PROVIDERS) && (e->super_policy.device || e->super_policy.inode)) return -EPROTO;
        if (e->parent && (e->parent>out->count || (out->entries[e->parent-1].flags&RETIRED))) return -EPROTO;
        if (e->storage==owners+1) ++owners;
    }
    if (owners!=out->storages) return -EPROTO;
    for (unsigned i=0;i<owners;++i) {
        const struct storage *s=&out->storage[i];
        if (s->start!=next || s->count<2 || s->count>MD_INODE_CUSTODY_FDS) return -EPROTO;
        next+=s->count;
    }
    return !unique_keys(out,1) || topology(out) ? -EPROTO : 0;
}
static int read_manifest(int fd,struct manifest *out,struct md_fd_identity *id) {
    struct md_sealed_payload payload;
    int r=md_sealed_manifest_load(fd,HEADER,
        HEADER+(sizeof(struct entry)+sizeof(struct storage))*MD_FS_MOUNTS_MAX,&payload);
    if (r) return r;
    r=parse_manifest(payload.data,payload.size,out);
    if (r) { free(payload.data); *out=(struct manifest){0}; }
    else {
        out->allocation=payload.data;
        if (id) *id=payload.identity;
    }
    return r;
}
static struct md_mount_layout layout(struct md_mount_namespace *view) {
    return (struct md_mount_layout){.base=&view->base,.root=view->root,
        .entries=view->tree ? view->tree->mounts : NULL,.count=view->tree ? view->tree->count : 0};
}
static int mount_portable(const struct md_view_mount *m) {
    if (m->cgroup || m->sysfs || m->ipc_namespace || m->file.ops) return 0;
    if (m->devpts) {
        struct stat root;
        return !md_devpts_owner(m->devpts) && !fstat(md_devpts_root(m->devpts),&root)
            && md_view_same(&root,&m->native);
    }
    if (!m->provider) return 1;
    enum md_host_fs_view kind=md_host_fs_kind(m->provider);
    if (kind==MD_HOST_FS_LIVE_SYS) return 0;
    if (kind==MD_HOST_FS_DEVICES && !md_device_tree_portable(m->provider)) return 0;
    return (kind || (m->backing==MD_MOUNT_PROC && md_procfs_export(m->provider,NULL)))
        && md_provider_tree_root_matches(m->provider,&m->native);
}
static int check_layout(const struct md_mount_namespace *view,const struct md_mount_layout *l,int exporting) {
    for (unsigned i=0;i<=l->count;++i) {
        struct md_view_mount *m=i ? &l->entries[i-1] : l->base;
        if (!m->id) continue;
        if (!mount_portable(m)) return -EOPNOTSUPP;
        const struct md_view_mount *parent=NULL;
        if (m->parent) {
            int slot=md_view_mount_slot(view,m->parent,l->count);
            if (slot<0) return -EOPNOTSUPP;
            parent=slot ? &l->entries[slot-1] : l->base;
        }
        /* Host projection carriers may open locally yet be rejected by
         * SCM_RIGHTS. Only guest-owned attachment points are portable. */
        if (exporting) {
            if (parent && parent->provider && md_provider_tree_private(parent->provider,md_mount_fd(m->target))!=1)
                return -EOPNOTSUPP;
            int error=md_view_mount_check_transport(m,parent);
            if (error) return error;
        }
    }
    return 0;
}
int md_mount_graph_check_export(struct md_mount_namespace *view) {
    if (!view) return 0;
    struct md_mount_layout l=layout(view);
    return check_layout(view,&l,1);
}
static int describe(struct md_mount_namespace *view, const struct md_mount_layout *l, struct manifest *out,
        int fds[MD_MOUNT_GRAPH_PLACEMENT_FDS], struct md_inode_lifetime **owners) {
    if (l->count>MD_FS_MOUNTS_MAX) return -EINVAL;
    /* A comparison describes the live topology, but sends none of its FDs.
     * Source and target identities were captured with the owned descriptions.
     * Fresh incoming rights and every actual export are validated separately. */
    int eligible=check_layout(view,l,fds!=NULL);
    if (eligible) return eligible;
    const struct md_view_mount *entries=l->entries;
    unsigned count=l->count;
    uint16_t indices[count+1];
    *out=(struct manifest){.magic=MAGIC,.version=VERSION,.count=count,.storages=stores(entries,count,owners,indices),
        .stream=view->graph->identity,.revision=view->graph->revision};
    if (count) {
        out->allocation=calloc(1,manifest_size(out));
        if (!out->allocation) return -ENOMEM;
        out->entries=(struct entry *)((unsigned char *)out->allocation+HEADER);
        out->storage=(struct storage *)(out->entries+count);
    }
    int root=md_mount_policy_share(&view->base.policy);
    if (root<0) return root;
    struct stat root_stat;
    if (fstat(root,&root_stat)) return -errno;
    out->root_policy=md_fd_identity(&root_stat);
    if (fstat(view->graph->pin,&root_stat)) return -errno;
    out->pin=md_fd_identity(&root_stat);
    if (fds) { fds[1]=root; fds[2]=view->graph->pin; }
    int root_slot=md_view_mount_slot(view,l->root,count), base_parent=md_view_mount_slot(view,l->base->parent,count);
    if (root_slot<0 || base_parent<0) return -EINVAL;
    out->root=(unsigned)root_slot; out->base_parent=(unsigned)base_parent;
    out->shared=md_mount_group_id(l->base->links.shared);
    out->master=md_mount_group_id(l->base->links.master);
    out->unbindable=l->base->links.unbindable;
    out->base_flags=(l->base->detached ? DETACHED : 0) | (l->base->locked ? LOCKED : 0);
    if (l->base->root_providers) out->base_flags|=ROOT_PROVIDERS;
    if (l->base->source) {
        if (fds) {
            int r=path_object(md_mount_fd(l->base->source),md_fd_identity(&l->base->native),&(struct stat){0},1);
            if (!r) r=path_object(md_mount_fd(l->base->target),md_fd_identity(&l->base->guest),&(struct stat){0},1);
            if (r) return r;
            fds[3]=md_mount_fd(l->base->source); fds[4]=md_mount_fd(l->base->target);
        }
        out->base_descriptor=3;
        out->base_source=md_fd_identity(&l->base->native); out->base_target=md_fd_identity(&l->base->guest);
    }
    unsigned next=out->base_descriptor ? 5 : 3;
    for (unsigned i=0;i<count;++i) {
        const struct md_view_mount *m=&entries[i]; struct entry *e=&out->entries[i];
        if (!m->generation) return -EINVAL;
        e->generation=m->generation;
        if (!m->id) { e->flags=DETACHED|RETIRED; continue; }
        e->shared=md_mount_group_id(m->links.shared);
        e->master=md_mount_group_id(m->links.master);
        e->unbindable=m->links.unbindable;
        struct md_mount_policy *extra=super_policy(m);
        e->descriptor=next; next+=3+!!extra;
        if (m->storage) {
            if (!md_view_inode(m)) return -EINVAL;
            e->storage=indices[i];
        }
        e->flags=(md_view_inode(m) ? INODE : 0) | (m->detached ? DETACHED : 0) | (m->locked ? LOCKED : 0);
        if (m->root_providers) e->flags|=ROOT_PROVIDERS;
        if (m->devpts) e->flags|=DEVPTS;
        if (m->provider) {
            enum md_host_fs_view kind=md_host_fs_kind(m->provider);
            e->flags|=md_procfs_export(m->provider,&e->proc_policy) ? HOST_PROCFS
                : kind==MD_HOST_FS_SYS ? HOST_SYSFS : kind==MD_HOST_FS_DEVICES ? HOST_DEVICES : HOST_DEVFS;
        }
        if (!m->parent && l->root!=&view->tree->mounts[i]) e->flags|=PARENTLESS;
        if (m->backing==MD_MOUNT_PROC) {
            e->flags|=PROC; e->proc_namespace=md_pid_namespace_inode(m->pid_namespace);
        }
        int parent=md_view_mount_slot(view,m->parent,count);
        if (parent<0 || (parent && !entries[parent-1].id)) return -EINVAL;
        e->parent=(unsigned)parent;
        if (fds) {
            int source=m->devpts ? md_devpts_root(m->devpts) : m->provider ? md_provider_tree_root(m->provider) : md_mount_fd(m->source);
            int r=source_object(source,md_fd_identity(&m->native),&(struct stat){0},e->flags);
            if (!r) r=path_object(md_mount_fd(m->target),md_fd_identity(&m->guest),&(struct stat){0},0);
            if (r) return r;
            fds[e->descriptor]=source; fds[e->descriptor+1]=md_mount_fd(m->target);
        }
        e->source=md_fd_identity(&m->native); e->target=md_fd_identity(&m->guest);
        int policy=md_mount_policy_share((struct md_mount_policy *)&m->policy);
        if (policy<0) return policy;
        struct stat st; if (fstat(policy,&st)) return -errno;
        e->policy=md_fd_identity(&st);
        if (fds) fds[e->descriptor+2]=policy;
        if (extra) {
            int super=md_mount_policy_share(extra);
            if (super<0) return super;
            if (fstat(super,&st)) return -errno;
            e->super_policy=md_fd_identity(&st);
            if (fds) fds[e->descriptor+3]=super;
        }
    }
    for (unsigned i=0;i<out->storages;++i) {
        out->storage[i]=(struct storage){.key=store_key(owners[i]),
            .start=next,.count=md_inode_custody_rights(owners[i])};
        next+=out->storage[i].count;
    }
    return topology(out);
}
static unsigned placement_rights(const struct manifest *data) {
    unsigned count=data->base_descriptor ? 5 : 3;
    for (unsigned i=0;i<data->count;++i) if (!(data->entries[i].flags&RETIRED))
        count+=3+!!(data->entries[i].flags&HOST_PROVIDERS);
    return count;
}
static unsigned snapshot_rights(const struct manifest *data,unsigned placement) {
    unsigned n=placement;
    for (unsigned i=0;i<data->storages;++i)
        if (data->storage[i].count==MD_INODE_CUSTODY_ROOT_FDS) n+=MD_INODE_CUSTODY_ROOT_FDS;
    return n;
}
static int snapshot(const struct manifest *data,const int *fds,struct md_inode_lifetime **owners,
        unsigned placement,struct md_mount_graph *g) {
    unsigned width=snapshot_rights(data,placement);
    if (width==placement && g->placement>=0) return 0;
    uint32_t flags[data->storages+1];
    int current=g->placement>=0;
    for (unsigned i=0;i<data->storages;++i) {
        if (data->storage[i].count!=MD_INODE_CUSTODY_ROOT_FDS) continue;
        int r=md_inode_custody_root_flags(owners[i],&flags[i]);
        if (r) return r;
        if (!g->roots || g->roots[i].owner!=owners[i] || g->roots[i].flags!=flags[i]) current=0;
    }
    if (current) return 0;
    struct retained_root *roots=width==placement ? NULL : calloc(data->storages,sizeof(*roots));
    int *rights=malloc((width+1)*sizeof(*rights)), next=-1, r=0;
    unsigned used=placement;
    if ((width!=placement && !roots) || !rights) r=-ENOMEM;
    if (!r) memcpy(rights,fds,placement*sizeof(*rights));
    for (unsigned i=0;!r && i<data->storages;++i) {
        if (data->storage[i].count!=MD_INODE_CUSTODY_ROOT_FDS) continue;
        struct md_inode_custody_parcel p={0};
        r=md_inode_custody_export(owners[i],&p);
        if (!r && p.count!=MD_INODE_CUSTODY_ROOT_FDS) r=-ESTALE;
        if (!r) {
            memcpy(rights+used,p.fd,p.count*sizeof(int)); used+=p.count; p.count=0;
            roots[i]=(struct retained_root){owners[i],flags[i]};
        }
        md_inode_custody_parcel_close(&p);
    }
    if (!r) {
        /* This message snapshot is never itself published into the stream. */
        rights[used]=g->reader;
        r=md_fd_bundle_pack(rights,used+1,&next);
    }
    while (used>placement) close(rights[--used]);
    free(rights);
    if (r) { free(roots); return r; }
    if (g->placement>=0) close(g->placement);
    free(g->roots); g->roots=roots; g->placement=next;
    return 0;
}
/* Synchronous publication can borrow the layout's descriptors until send.
 * The custody suffix and all descriptors in an escaping parcel are owned. */
static void release_prepared(struct md_mount_graph_parcel *p,unsigned borrowed) {
    while (p->count>borrowed) close(p->fd[--p->count]);
    free(p->fd);
}
static int parcel(const struct manifest *data, int *fds, struct md_inode_lifetime **owners,
        struct md_mount_graph *capture, struct md_mount_graph_parcel *out,unsigned *borrowed) {
    unsigned placement=placement_rights(data), sent=capture ? 2 : placement, rights=sent;
    for (unsigned i=0;i<data->storages;++i)
        if (!capture || data->storage[i].count!=MD_INODE_CUSTODY_ROOT_FDS) rights+=data->storage[i].count;
    struct md_mount_graph_parcel candidate={.fd=calloc(rights,sizeof(int))};
    if (!candidate.fd) return -ENOMEM;
    int r=0;
    /* A snapshot never retains optional loaded sources or credentials. */
    if (capture) r=snapshot(data,fds,owners,placement,capture);
    if (borrowed) {
        memcpy(candidate.fd,fds,sent*sizeof(int));
        candidate.count=sent;
    }
    for (unsigned i=candidate.count;!r && i<sent;++i) {
        int fd=fcntl(capture && i==1 ? capture->placement : fds[i],F_DUPFD_CLOEXEC,3);
        if (fd<0) { r=-errno; break; }
        candidate.fd[candidate.count++]=fd;
    }
    unsigned position=placement;
    for (unsigned i=0;!r && i<data->storages;++i) {
        if (position!=data->storage[i].start) { r=-ESTALE; break; }
        position+=data->storage[i].count;
        if (capture && data->storage[i].count==MD_INODE_CUSTODY_ROOT_FDS) continue;
        struct md_inode_custody_parcel p={0};
        r=md_inode_custody_export(owners[i],&p);
        if (!r && (p.count!=data->storage[i].count || p.count>rights-candidate.count)) r=-ESTALE;
        if (!r) { memcpy(candidate.fd+candidate.count,p.fd,p.count*sizeof(int)); candidate.count+=p.count; p.count=0; }
        md_inode_custody_parcel_close(&p);
    }
    if (r) release_prepared(&candidate,borrowed ? sent : 0);
    else {
        *out=candidate;
        if (borrowed) *borrowed=sent;
    }
    return r;
}
struct prepared { int manifest; unsigned borrowed; struct md_mount_graph_parcel parcel; };
static int prepare_update(struct md_mount_namespace *view,const struct md_mount_layout *l,
        struct prepared *out,struct md_mount_stream_change *stream) {
    struct md_mount_graph *g=view->graph;
    if (g->writer<0) return -EPERM;
    if (g->revision==UINT64_MAX) return -EOVERFLOW;
    if (l->count>MD_FS_MOUNTS_MAX) return -EINVAL;
    struct manifest data={0}; int fds[6+4*l->count];
    struct md_inode_lifetime *owners[l->count+1];
    int r=describe(view,l,&data,fds,owners);
    /* Exportability is not mount authority. A local typed provider publishes
     * an unavailable revision so foreign views cannot use stale topology or
     * mistake its Android carrier for the logical provider. */
    if (r==-EOPNOTSUPP) {
        manifest_release(&data);
        data=(struct manifest){.magic=MAGIC,.version=VERSION,
            .stream=g->identity,.unavailable=EOPNOTSUPP};
        r=0;
    }
    if (r) { manifest_release(&data); return r; }
    data.revision=g->revision+1;
    int fd=publish_manifest(&data);
    if (fd<0) { manifest_release(&data); return fd; }
    fds[0]=fd;
    out->manifest=fd;
    /* Every subscriber imports a complete snapshot before observing the
     * stream. No subscriber can be behind revision one, even if a later
     * multi-view update aborts back to it. Only changes need a replay payload. */
    int payload=g->revision && !data.unavailable;
    if (payload) r=parcel(&data,fds,owners,NULL,&out->parcel,&out->borrowed);
    if (!r) *stream=(struct md_mount_stream_change){g->reader,g->writer,g->revision,
        payload ? out->parcel.fd : &out->manifest,payload ? out->parcel.count : 1};
    manifest_release(&data); return r;
}
int md_mount_graph_update_many(const struct md_mount_graph_change *changes,unsigned count) {
    if (count && !changes) return -EINVAL;
    unsigned used=0;
    for (unsigned i=0;i<count;++i) used+=changes[i].view && changes[i].view->graph;
    if (!used) return 0;
    struct prepared one={0},*p=&one;
    struct md_mount_stream_change stream,*streams=&stream;
    if (used>1) {
        p=calloc(used,sizeof(*p));
        if (!p) return -ENOMEM;
        streams=calloc(used,sizeof(*streams));
        if (!streams) { free(p); return -ENOMEM; }
    }
    for (unsigned i=0;i<used;++i) p[i].manifest=-1;
    int r=0; unsigned n=0;
    for (unsigned i=0;i<count && !r;++i) {
        if (!changes[i].view || !changes[i].view->graph) continue;
        r=prepare_update(changes[i].view,&changes[i].layout,p+n,streams+n);
        ++n;
    }
    if (!r) r=md_mount_stream_publish_many(streams,used);
    n=0;
    for (unsigned i=0;i<count && !r;++i) {
        struct md_mount_graph *g=changes[i].view ? changes[i].view->graph : NULL;
        if (!g) continue;
        replace_manifest(g,p[n].manifest,g->revision+1); p[n++].manifest=-1;
    }
    for (unsigned i=0;i<used;++i) {
        if (p[i].manifest>=0) close(p[i].manifest);
        release_prepared(&p[i].parcel,p[i].borrowed);
    }
    if (used>1) { free(streams); free(p); }
    return r;
}
int md_mount_graph_update(struct md_mount_namespace *view,const struct md_mount_layout *layout) {
    const struct md_mount_graph_change change={view,*layout};
    return md_mount_graph_update_many(&change,1);
}
static int export_graph(struct md_mount_namespace *view,int root,int capture,struct md_mount_graph_parcel *out) {
    if (!view || !out || out->count || out->fd) return -EINVAL;
    int r=md_mount_graph_sync(view);
    if (r) return r;
    if (!view->graph) {
        r=md_mount_graph_check_export(view);
        if (r) return r;
        struct md_mount_graph *g=create();
        if (!g) return -ENOMEM;
        int pin=md_mount_pin_create(root);
        if (pin<0) r=pin; else g->pin=pin;
        if (!r) r=md_mount_stream_new(&g->reader,&g->writer);
        struct stat st;
        if (!r && fstat(g->reader,&st)) r=-errno;
        if (!r) {
            g->identity=md_fd_identity(&st); view->graph=g;
            struct md_mount_layout l=layout(view);
            r=md_mount_graph_update(view,&l);
        }
        if (r) { view->graph=NULL; md_mount_graph_close(g); return r; }
    }
    struct manifest data={0},known={0};
    struct md_mount_layout l=layout(view);
    int fds[6+4*l.count]; struct md_inode_lifetime *owners[l.count+1];
    r=describe(view,&l,&data,fds,owners);
    if (!r) r=read_manifest(view->graph->fd,&known,NULL);
    /* A previous transfer could lose a right without a permanent denial.
     * Only the writer can replace that unavailable revision, and only after
     * the entire live layout has passed export validation again. */
    if (!r && known.unavailable && view->graph->writer>=0 &&
            known.revision==data.revision && md_fd_identity_same(known.stream,data.stream)) {
        manifest_release(&known);
        r=md_mount_graph_update(view,&l);
        if (!r) {
            data.revision=view->graph->revision;
            r=read_manifest(view->graph->fd,&known,NULL);
        }
    }
    if (!r && !manifest_same(&known,&data)) r=-ESTALE;
    if (r) { manifest_release(&known); manifest_release(&data); return r; }
    fds[0]=view->graph->fd;
    struct md_mount_graph_parcel p={0};
    r=parcel(&data,fds,owners,capture ? view->graph : NULL,&p,NULL);
    manifest_release(&known); manifest_release(&data);
    if (!r && !capture) {
        int *grown=realloc(p.fd,(p.count+1)*sizeof(int));
        if (!grown) r=-ENOMEM;
        else {
            p.fd=grown;
            int reader=fcntl(view->graph->reader,F_DUPFD_CLOEXEC,3);
            if (reader<0) r=-errno; else p.fd[p.count++]=reader;
        }
    }
    if (r) md_mount_graph_parcel_close(&p); else *out=p;
    return r;
}
int md_mount_graph_export(struct md_mount_namespace *view,int root,struct md_mount_graph_parcel *out) {
    return export_graph(view,root,0,out);
}
int md_mount_graph_capture(struct md_mount_namespace *view,int root,struct md_fd_identity *stream,
        struct md_mount_graph_parcel *out) {
    if (!stream) return -EINVAL;
    int r=export_graph(view,root,1,out);
    if (!r) *stream=view->graph->identity;
    return r;
}
static int take(struct md_mount_graph_parcel *p, unsigned index) {
    int fd=p->fd[index]; p->fd[index]=-1; return fd;
}
static int same_objects(const struct manifest *old, const struct manifest *next) {
    if (old->revision>next->revision) return same_objects(next,old);
    unsigned count=old->count<next->count ? old->count : next->count;
    if (!md_fd_identity_same(old->root_policy,next->root_policy)
            || !md_fd_identity_same(old->pin,next->pin)) return -ESTALE;
    if (old->base_descriptor && (!next->base_descriptor
            || !md_fd_identity_same(old->base_source,next->base_source))) return -ESTALE;
    for (unsigned i=0;i<count;++i) {
        const struct entry *a=&old->entries[i], *b=&next->entries[i];
        if (a->generation>b->generation) return -ESTALE;
        if (a->generation<b->generation) continue;
        if (b->flags&RETIRED) continue;
        if (a->flags&RETIRED) return -ESTALE;
        if ((a->flags&(INODE|PROC|HOST_PROVIDERS))!=(b->flags&(INODE|PROC|HOST_PROVIDERS)) || a->proc_namespace!=b->proc_namespace
                || memcmp(&a->proc_policy,&b->proc_policy,sizeof(a->proc_policy))
                || !md_fd_identity_same(a->source,b->source)
                || !md_fd_identity_same(a->policy,b->policy)
                || !md_fd_identity_same(a->super_policy,b->super_policy)
                || !!a->storage!=!!b->storage) return -ESTALE;
        if (a->storage && !same_store(&old->storage[a->storage-1].key,
                &next->storage[b->storage-1].key)) return -ESTALE;
    }
    return 0;
}
static int merge_known(struct md_mount_namespace *view,struct md_mount_namespace *next,
        struct manifest before,struct manifest after) {
    int r=same_objects(&before,&after);
    if (!r && before.count>after.count) r=-ESTALE;
    for (unsigned i=0;!r && i<before.count;++i) {
        const struct entry *a=&before.entries[i], *b=&after.entries[i];
        if ((a->generation!=b->generation || (b->flags&RETIRED))
                && atomic_load_explicit(&view->tree->mounts[i].anchors,memory_order_relaxed)) r=-EBUSY;
    }
    if (r) return r;
    if (!view->tree && after.count) {
        view->tree=md_view_tree_new();
        if (!view->tree) return -ENOMEM;
    }
    /* Existing slots and cached object IDs remain stable. Only prepared
     * placement descriptors change; no fallible operation follows publication. */
    md_view_mount_lookup_changed(view);
    for (unsigned i=0;i<after.count;++i) {
        struct md_view_mount *a=&view->tree->mounts[i], *b=&next->tree->mounts[i];
        unsigned parent=after.entries[i].parent;
        if (i>=before.count || a->generation!=b->generation || !a->id || !b->id) {
            if (i<before.count) md_view_mount_forget(view->tree,a);
            *a=*b;
            *b=(struct md_view_mount){0};
        } else {
            md_mount_endpoint_release(a->target); a->target=b->target; b->target=NULL;
            a->transport=MD_MOUNT_UNTESTED;
            a->guest=b->guest; a->detached=b->detached;
            a->locked=b->locked;
            a->root_providers=b->root_providers;
            md_mount_links_release(&a->links); a->links=b->links;
            b->links=(struct md_mount_links){0};
        }
        a->parent=a->id && after.root!=i+1 && !(after.entries[i].flags&PARENTLESS)
            ? (parent ? &view->tree->mounts[parent-1] : &view->base) : NULL;
    }
    md_mount_endpoint_release(view->base.source);
    md_mount_endpoint_release(view->base.target);
    view->base.source=next->base.source; next->base.source=NULL;
    view->base.target=next->base.target; next->base.target=NULL;
    view->base.transport=MD_MOUNT_UNTESTED;
    view->base.native=next->base.native; view->base.guest=next->base.guest;
    view->base.detached=next->base.detached;
    view->base.locked=next->base.locked;
    view->base.root_providers=next->base.root_providers;
    md_mount_links_release(&view->base.links); view->base.links=next->base.links;
    next->base.links=(struct md_mount_links){0};
    view->base.parent=after.base_parent ? &view->tree->mounts[after.base_parent-1] : NULL;
    view->root=after.root ? &view->tree->mounts[after.root-1] : &view->base;
    if (view->tree) view->tree->count=after.count;
    replace_manifest(view->graph,next->graph->fd,next->graph->revision); next->graph->fd=-1;
    return 0;
}
static int merge(struct md_mount_namespace *view,struct md_mount_namespace *next,struct manifest after) {
    struct manifest before={0};
    int r=read_manifest(view->graph->fd,&before,NULL);
    if (!r) r=merge_known(view,next,before,after);
    manifest_release(&before); return r;
}
static int import_source(struct md_view_mount *m,struct md_mount_graph_parcel *p,const struct entry *e) {
    if (!(e->flags&HOST_PROVIDERS)) return md_mount_endpoint_take(&m->source,take(p,e->descriptor));
    int lease=p->fd[e->descriptor];
    if (e->flags&DEVPTS) m->devpts=md_devpts_import(lease);
    else m->provider=e->flags&HOST_PROCFS ? md_procfs_import(lease,&e->proc_policy)
        : md_host_fs_import(lease,e->flags&HOST_SYSFS ? MD_HOST_FS_SYS
        : e->flags&HOST_DEVICES ? MD_HOST_FS_DEVICES : MD_HOST_FS_DEV);
    struct md_mount_policy *policy=super_policy(m);
    if (!policy) return -errno;
    /* The provider now owns the shared lease. Reuse the parcel's slot for
     * the path description, never exposing the lease through open_tree. */
    close(take(p,e->descriptor));
    int root=m->devpts ? md_devpts_root(m->devpts) : md_provider_tree_root(m->provider);
    int r=md_mount_endpoint_take(&m->source,openat(root,".",O_PATH|O_DIRECTORY|O_CLOEXEC));
    if (!r) r=md_mount_policy_import(policy,p->fd[e->descriptor+3]);
    if (!r) take(p,e->descriptor+3);
    return r;
}
static int import_known(struct md_mount_graph_parcel *p,struct md_mount_namespace **out,struct manifest data) {
    int r=0;
    if (data.unavailable) {
        if (p->count!=2) return -EPROTO;
        struct stat stream;
        if (fstat(p->fd[1],&stream)) return -errno;
        if (!S_ISSOCK(stream.st_mode) || !md_fd_identity_same(md_fd_identity(&stream),data.stream)) return -EPROTO;
        if (*out && (!(*out)->graph || !md_fd_identity_same((*out)->graph->identity,data.stream)
                || data.revision<=(*out)->graph->revision)) return -ESTALE;
        return -EOPNOTSUPP;
    }
    unsigned rights=placement_rights(&data);
    for (unsigned i=0;i<data.storages;++i) rights+=data.storage[i].count;
    if (p->count!=rights+1) return -EPROTO;
    struct stat root_stat;
    if (fstat(p->fd[1],&root_stat)) return -errno;
    if (!md_fd_identity_same(md_fd_identity(&root_stat),data.root_policy)) return -EPROTO;
    if (fstat(p->fd[2],&root_stat)) return -errno;
    if (!md_fd_identity_same(md_fd_identity(&root_stat),data.pin)
            || !S_ISREG(root_stat.st_mode) || root_stat.st_nlink || root_stat.st_size) return -EPROTO;
    struct stat stream;
    if (fstat(p->fd[rights],&stream)) return -errno;
    if (!S_ISSOCK(stream.st_mode) || !md_fd_identity_same(md_fd_identity(&stream),data.stream)) return -EPROTO;
    if (*out && (!(*out)->graph || !md_fd_identity_same((*out)->graph->identity,data.stream))) return -ESTALE;
    if (data.base_descriptor) {
        r=path_object(p->fd[3],data.base_source,&root_stat,1);
        if (!r) r=path_object(p->fd[4],data.base_target,&root_stat,1);
        if (r) return r;
    }
    /* Validate even an interned graph's rights; identity never excuses swapped
     * or truncated descriptors. A known view retains its original caches/IDs. */
    for (unsigned i=0;i<data.count;++i) {
        struct entry *e=&data.entries[i]; struct stat st;
        if (e->flags&RETIRED) continue;
        r=source_object(p->fd[e->descriptor],e->source,&st,e->flags);
        if (!r) r=path_object(p->fd[e->descriptor+1],e->target,&st,0);
        if (!r && fstat(p->fd[e->descriptor+2],&st)) r=-errno;
        if (!r && !md_fd_identity_same(md_fd_identity(&st),e->policy)) r=-EPROTO;
        if (!r && (e->flags&HOST_PROVIDERS)) {
            if (fstat(p->fd[e->descriptor+3],&st)) r=-errno;
            else if (!md_fd_identity_same(md_fd_identity(&st),e->super_policy)) r=-EPROTO;
        }
        if (r) return r;
    }
    struct md_inode_lifetime *owners[data.storages+1];
    memset(owners,0,sizeof(owners));
    for (unsigned i=0;!r && i<data.storages;++i) {
        const struct storage *s=&data.storage[i];
        struct md_inode_custody_parcel custody={.count=s->count};
        for (unsigned j=0;j<s->count;++j) custody.fd[j]=take(p,s->start+j);
        r=md_inode_custody_import(&custody,custody.fd[1],&owners[i]);
        if (!r) {
            struct store_key actual=store_key(owners[i]);
            if (!same_store(&actual,&s->key)) r=-EPROTO;
        }
    }
    if (!r && *out) {
        struct manifest known={0};
        struct md_mount_layout l=layout(*out);
        struct md_inode_lifetime *existing[l.count+1];
        r=describe(*out,&l,&known,NULL,existing);
        /* An authenticated older snapshot can still be in flight when its
         * writer acquires a local provider. All incoming rights were checked
         * above. Never replace the writer or apply the old topology to it. */
        if (r==-EOPNOTSUPP && (*out)->graph->writer>=0 && (*out)->graph->revision>data.revision) {
            manifest_release(&known);
            r=0;
            goto done;
        }
        if (!r && known.revision==data.revision && !manifest_same(&known,&data)) r=-ESTALE;
        if (!r) r=same_objects(&known,&data);
        if (!r && known.revision<data.revision && (*out)->graph->writer>=0) r=-ESTALE;
        int complete=r || known.revision>=data.revision;
        manifest_release(&known);
        if (complete) goto done;
    }
    if (r) goto done;
    struct md_mount_namespace *view=md_mount_namespace_new();
    if (!view) { r=-errno; goto done; }
    atomic_store_explicit(&view->managed_paths,1,memory_order_relaxed);
    view->graph=create();
    if (!view->graph) { md_mount_namespace_release(view); r=-ENOMEM; goto done; }
    view->graph->fd=take(p,0); view->graph->reader=take(p,rights);
    view->graph->revision=data.revision; view->graph->identity=data.stream;
    view->graph->pin=take(p,2);
    r=md_mount_policy_import(&view->base.policy,p->fd[1]);
    if (!r) take(p,1);
    if (!r) r=md_mount_links_observe(data.shared,data.master,data.unbindable,&view->base.links);
    if (!r && data.count) {
        view->tree=md_view_tree_new();
        if (!view->tree) r=-ENOMEM;
    }
    for (unsigned i=0;!r && i<data.count;++i) {
        struct md_view_mount *m=&view->tree->mounts[i];
        struct entry *e=&data.entries[i];
        m->generation=e->generation;
        ++view->tree->count;
        if (e->flags&RETIRED) { m->detached=1; continue; }
        r=md_mount_links_observe(e->shared,e->master,e->unbindable,&m->links);
        if (r) break;
        m->backing=(e->flags&INODE) ? MD_MOUNT_INODE : e->flags&PROC ? MD_MOUNT_PROC
            : e->flags&DEVPTS ? MD_MOUNT_DEVPTS : e->flags&HOST_PROVIDERS ? MD_MOUNT_PROVIDER : MD_MOUNT_NATIVE;
        if ((e->flags&PROC) && e->proc_namespace!=md_pid_namespace_inode(NULL)) {
            m->pid_namespace=md_pid_namespace_by_inode(e->proc_namespace);
            if (!m->pid_namespace) { r=-EXDEV; break; }
        }
        m->storage=e->storage ? md_inode_lifetime_retain(owners[e->storage-1]) : NULL;
        atomic_init(&m->anchors,0);
        m->detached=!!(e->flags&DETACHED);
        m->locked=!!(e->flags&LOCKED);
        m->root_providers=!!(e->flags&ROOT_PROVIDERS);
        r=import_source(m,p,e);
        if (!r) r=md_mount_endpoint_take(&m->target,take(p,e->descriptor+1));
        if (!r && (fstat(md_mount_fd(m->source),&m->native) || fstat(md_mount_fd(m->target),&m->guest))) r=-errno;
        if (!r) r=md_mount_policy_import(&m->policy,p->fd[e->descriptor+2]);
        if (!r) { take(p,e->descriptor+2); r=md_mount_id_allocate(&m->id); }
        m->parent=data.root==i+1 || (e->flags&PARENTLESS) ? NULL
            : e->parent ? &view->tree->mounts[e->parent-1] : &view->base;
    }
    if (!r && data.base_descriptor) {
        r=md_mount_endpoint_take(&view->base.source,take(p,3));
        if (!r) r=md_mount_endpoint_take(&view->base.target,take(p,4));
        if (!r && (fstat(md_mount_fd(view->base.source),&view->base.native) || fstat(md_mount_fd(view->base.target),&view->base.guest))) r=-errno;
    }
    if (!r) {
        view->base.parent=data.base_parent ? &view->tree->mounts[data.base_parent-1] : NULL;
        view->base.detached=!!(data.base_flags&DETACHED);
        view->base.locked=!!(data.base_flags&LOCKED);
        view->base.root_providers=!!(data.base_flags&ROOT_PROVIDERS);
        view->root=data.root ? &view->tree->mounts[data.root-1] : &view->base;
    }
    if (!r && *out) r=merge(*out,view,data);
    if (r || *out) md_mount_namespace_release(view);
    else *out=view;
done:
    for (unsigned i=0;i<data.storages;++i) md_inode_lifetime_release(owners[i]);
    return r;
}
static int import(struct md_mount_graph_parcel *p,struct md_mount_namespace **out) {
    if (!out || !p->fd || !p->count || p->count>MD_MOUNT_GRAPH_FDS) return -EINVAL;
    int r=md_parcel_rights_check(p->fd,p->count,-EINVAL);
    struct manifest data={0};
    if (!r) r=read_manifest(p->fd[0],&data,NULL);
    if (!r) r=import_known(p,out,data);
    manifest_release(&data); return r;
}
int md_mount_graph_import(struct md_mount_graph_parcel *p, struct md_mount_namespace **out) {
    if (!p) return -EINVAL;
    int r=import(p,out); md_mount_graph_parcel_close(p); return r;
}
int md_mount_graph_restore(struct md_mount_graph_parcel *p,struct md_fd_identity stream,struct md_mount_namespace **out) {
    if (!p) return -EINVAL;
    struct manifest data={0}; struct md_fd_identity id;
    int r=!out || !p->fd || p->count<2 || p->count>MD_MOUNT_GRAPH_FDS ? -EPROTO : md_parcel_rights_check(p->fd,p->count,-EINVAL);
    if (!r) r=read_manifest(p->fd[0],&data,&id);
    unsigned placement=r ? 0 : placement_rights(&data);
    unsigned held=r ? 0 : snapshot_rights(&data,placement)+1, sent=2;
    for (unsigned i=0;!r && i<data.storages;++i)
        if (data.storage[i].count!=MD_INODE_CUSTODY_ROOT_FDS) sent+=data.storage[i].count;
    if (!r && (data.unavailable || !md_fd_identity_same(data.stream,stream)
            || sent!=p->count || held>MD_MOUNT_GRAPH_FDS-(sent-2))) r=-EPROTO;
    struct md_mount_graph_parcel flat={0};
    if (!r && !(flat.fd=malloc((held+sent-2)*sizeof(int)))) r=-ENOMEM;
    if (!r) r=md_fd_bundle_probe(p->fd[1],held,flat.fd);
    if (!r) {
        flat.count=held;
        struct stat st;
        if (fstat(flat.fd[0],&st)) r=-errno;
        else if (!md_fd_identity_same(md_fd_identity(&st),id)) r=-EPROTO;
    }
    if (!r) {
        /* Expand dense immutable fields backwards, inserting each dynamic
         * store at its original offset. No new FD is opened during expansion. */
        unsigned end=held-1, incoming=sent;
        int reader=take(&flat,end);
        for (unsigned i=data.storages;i--;) {
            const struct storage *s=&data.storage[i];
            if (s->count==MD_INODE_CUSTODY_ROOT_FDS) {
                end-=s->count; memmove(flat.fd+s->start,flat.fd+end,s->count*sizeof(int));
            } else {
                incoming-=s->count;
                for (unsigned j=0;j<s->count;++j) flat.fd[s->start+j]=take(p,incoming+j);
            }
        }
        flat.count=held+sent-3;
        flat.fd[flat.count++]=reader;
        r=import_known(&flat,out,data);
    }
    manifest_release(&data);
    md_mount_graph_parcel_close(&flat); md_mount_graph_parcel_close(p); return r;
}
int md_mount_graph_sync(struct md_mount_namespace *view) {
    if (!view || !view->graph || view->graph->writer>=0) return 0;
    uint64_t sequence,revision=0;
    int r=md_mount_stream_revision(view->graph->reader,&sequence);
    if (r || sequence==view->graph->observed) return r;
    if (sequence<view->graph->observed) return -ESTALE;
    struct md_mount_graph_parcel p={0};
    int settled=0;
    r=md_mount_stream_read(view->graph->reader,&revision,&p.fd,&p.count,&settled);
    if (!r && revision<view->graph->revision) r=-ESTALE;
    int changed=!r && revision!=view->graph->revision;
    if (changed) {
        int *grown=realloc(p.fd,(p.count+1)*sizeof(int));
        if (!grown) r=-ENOMEM;
        else {
            p.fd=grown;
            int fd=fcntl(view->graph->reader,F_DUPFD_CLOEXEC,3);
            if (fd<0) r=-errno; else p.fd[p.count++]=fd;
        }
    }
    if (!r && changed) r=import(&p,&view);
    if (!r && settled) view->graph->observed=sequence;
    md_mount_graph_parcel_close(&p);
    return r;
}
