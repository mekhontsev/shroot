#define _GNU_SOURCE
#include "fs_mount_propagation.h"
#include "fs_mount_internal.h"
#include "mount_graph.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int md_mount_family_collect(struct md_filesystem *fs) {
    struct md_mount_members members={0};
    int pending=md_mount_family_take_collection(fs->mounts,&members);
    if (pending<=0) return pending;
    int error=0;
    for (unsigned i=0;!error && i<members.count;++i) {
        struct md_mount_namespace *view=members.views[i];
        if (!atomic_load_explicit(&view->detached_mounts,memory_order_acquire)
                || md_mount_graph_foreign(view)) continue;
        struct md_filesystem selected=*fs; selected.mounts=view;
        if (view!=fs->mounts) selected.native_root=NULL;
        error=md_view_mount_collect_detached(&selected);
        if (error) md_mount_family_retire(view);
    }
    md_mount_members_release(&members); return error;
}

struct relocation {
    unsigned slot;
    struct md_mount_endpoint *target;
    struct stat guest;
    struct md_view_mount *parent;
    struct relocation *next;
};
struct draft {
    struct md_mount_namespace *view;
    struct md_view_mount *base;
    struct md_view_mount *entries;
    unsigned count, next;
    unsigned char created[MD_FS_MOUNTS_MAX];
    struct relocation *relocations;
};
static struct md_view_mount *node(struct md_view_mount *base,struct md_view_mount *entries,unsigned n) {
    return n ? &entries[n-1] : base;
}
struct mapping {
    struct md_mount_group *parent,*child;
    unsigned source;
    struct mapping *next;
};
static int vacant(struct draft *d) {
    int slot=md_view_mount_vacant(d->entries,d->count,d->next);
    if (slot>=0) {
        d->next=(unsigned)slot+1;
        if (d->count<d->next) d->count=d->next;
    }
    return slot;
}
static int stack_replica(struct draft *d,unsigned slot) {
    struct md_view_mount *mounted=&d->entries[slot];
    for (unsigned i=0;i<d->count;++i) {
        struct md_view_mount *old=&d->entries[i];
        if (i==slot || !old->id || old->detached || old->parent!=mounted->parent
                || !md_view_same(&old->guest,&mounted->guest)) continue;
        struct relocation *r=malloc(sizeof(*r));
        if (!r) return -ENOMEM;
        struct md_mount_endpoint *target=md_mount_endpoint_retain(mounted->source);
        *r=(struct relocation){i,old->target,old->guest,old->parent,d->relocations};
        d->relocations=r;
        /* Propagation inserts beneath an existing mount at the destination,
         * not as an unreachable sibling. Keep its old top visible. */
        old->target=target; old->guest=mounted->native;
        old->parent=&d->view->tree->mounts[slot];
        old->transport=MD_MOUNT_UNTESTED;
        break;
    }
    return 0;
}
static int group(struct mapping **map,struct md_mount_group *parent,unsigned source,
        struct md_mount_group **out) {
    for (struct mapping *m=*map;m;m=m->next)
        if (m->parent==parent && m->source==source) { *out=m->child; return 0; }
    if (!parent) return -EXDEV;
    struct md_mount_group *upstream=NULL;
    int r=group(map,md_mount_group_parent(parent),source,&upstream);
    if (r) return r;
    struct mapping *m=calloc(1,sizeof(*m));
    if (!m) return -ENOMEM;
    m->child=md_mount_group_new(upstream);
    if (!m->child) { r=-errno; free(m); return r; }
    m->parent=parent; m->source=source; m->next=*map; *map=m; *out=m->child; return 0;
}
static int covered(struct md_filesystem *fs,const struct md_view_mount *parent,int target) {
    if (!parent->source) return 1;
    return md_view_backing_contains(fs,parent,md_mount_fd(parent->source),target);
}
static int replica(struct draft *d,struct md_view_mount *parent,
        struct md_mount_namespace *source_view,const struct md_view_mount *entries,
        const struct md_view_mount *base,const unsigned *slots,unsigned created,unsigned root,struct mapping **map) {
    unsigned copied[created+1];
    for (unsigned i=0;i<created;++i) {
        unsigned source=slots[i];
        const struct md_view_mount *a=source ? &entries[source-1] : base;
        struct md_view_mount *owner=parent;
        if (source!=root) {
            unsigned j=0;
            while (j<i && a->parent!=md_view_mount_node(source_view,slots[j])) ++j;
            if (j==i) return -EINVAL;
            owner=&d->view->tree->mounts[copied[j]];
        }
        int index=vacant(d);
        if (index<0) return index;
        copied[i]=(unsigned)index; d->created[index]=1;
        struct md_view_mount *b=&d->entries[index];
        int r=md_view_mount_clone(b,a,owner,b->generation+1);
        if (r) return r;
        if (md_view_file_cycle(b->file,d->view)) return -EINVAL;
        struct md_mount_group *g=NULL;
        r=group(map,parent->links.shared ? parent->links.shared : parent->links.master,source,&g);
        if (r) return r;
        md_mount_links_release(&b->links);
        b->links=parent->links.shared
            ? (struct md_mount_links){md_mount_group_retain(g),md_mount_group_retain(md_mount_group_parent(g)),0}
            : (struct md_mount_links){NULL,md_mount_group_retain(g),0};
        if (md_mount_namespace_owner(d->view)!=md_mount_namespace_owner(source_view)) b->locked=1;
        if (source==root) {
            r=stack_replica(d,(unsigned)index);
            if (r) return r;
        }
    }
    return 0;
}
static void publish_slots(struct md_mount_namespace *view,unsigned count) {
    md_view_mount_lookup_changed(view);
    view->tree->count=count;
    atomic_store_explicit(&view->managed_paths,1,memory_order_release);
}
static int attach(struct md_filesystem *fs,struct md_view_mount *base,struct md_view_mount *entries,unsigned count,
        const unsigned *slots,unsigned created,unsigned root,int replacing) {
    struct md_view_mount *source=node(base,entries,root),*parent=source->parent;
    struct md_mount_group *shared=parent ? parent->links.shared : NULL;
    struct md_mount_members members={0};
    int r=shared ? md_mount_family_capture(fs->mounts,&members) : 0;
    unsigned capacity=members.count+1,used=1;
    struct draft *drafts=calloc(capacity,sizeof(*drafts));
    struct md_mount_graph_change *changes=calloc(capacity,sizeof(*changes));
    if (!drafts || !changes) {
        free(drafts); free(changes); md_mount_members_release(&members);
        return -ENOMEM;
    }
    drafts[0]=(struct draft){.view=fs->mounts,.base=base,.entries=entries,.count=count};
    struct mapping *map=NULL;
    for (unsigned i=0;!r && shared && i<created;++i) {
        struct md_view_mount *m=node(base,entries,slots[i]);
        if (m->links.unbindable) { r=-EINVAL; break; }
        if (!m->links.shared) {
            m->links.shared=md_mount_group_new(m->links.master);
            if (!m->links.shared) { r=-errno; break; }
        }
        struct mapping *item=calloc(1,sizeof(*item));
        if (!item) { r=-ENOMEM; break; }
        *item=(struct mapping){shared,md_mount_group_retain(m->links.shared),slots[i],map}; map=item;
    }
    for (unsigned v=0;!r && shared && v<members.count;++v) {
        struct md_mount_namespace *view=members.views[v];
        unsigned original=view->tree ? view->tree->count : 0;
        for (unsigned n=0;!r && n<=original;++n) {
            struct md_view_mount *p=md_view_mount_node(view,n);
            if (!p->id || p->detached || p==parent || (p->links.shared!=shared
                    && !md_mount_group_contains(p->links.master,shared))) continue;
            int inside=covered(fs,p,md_mount_fd(source->target));
            if (inside<0) { r=inside; break; }
            if (!inside) continue;
            if (md_mount_graph_foreign(view)) { r=-EXDEV; break; }
            unsigned d=0; while (d<used && drafts[d].view!=view) ++d;
            if (d==used) {
                if (!view->tree) {
                    view->tree=md_view_tree_new();
                    if (!view->tree) { r=-ENOMEM; break; }
                }
                struct md_view_mount *copy=md_view_mount_array_new();
                if (!copy) { r=-ENOMEM; break; }
                memcpy(copy,view->tree->mounts,original*sizeof(*copy));
                drafts[used++]=(struct draft){.view=view,.base=&view->base,.entries=copy,.count=original};
            }
            r=replica(&drafts[d],p,fs->mounts,entries,base,slots,created,root,&map);
        }
    }
    for (unsigned i=0;!r && i<used;++i) {
        struct draft *d=&drafts[i];
        if (d->view->graph) for (unsigned j=0;!r && j<d->count;++j)
            if (d->entries[j].id) {
                int fd=md_mount_policy_share(&d->entries[j].policy);
                if (fd<0) r=fd;
            }
        changes[i]=(struct md_mount_graph_change){d->view,
            {d->base,d->entries,d->view->root,d->count}};
    }
    if (!r) r=md_mount_graph_update_many(changes,used);
    for (unsigned i=0;i<used;++i) {
        struct draft *d=&drafts[i];
        if (!r) {
            for (unsigned j=0;j<d->count;++j)
                if (d->created[j]) d->view->tree->mounts[j]=d->entries[j];
            if (!i) for (unsigned j=0;j<created;++j) {
                struct md_view_mount *old=md_view_mount_node(d->view,slots[j]),*next=node(d->base,d->entries,slots[j]);
                if (!replacing) *old=*next;
                else {
                    /* Only the moved root transfers a target reference, even
                     * when it retained the same endpoint. Children borrow theirs. */
                    if (slots[j]==root) {
                        md_mount_endpoint_release(old->target);
                        old->target=next->target; old->parent=next->parent;
                        old->transport=next->transport;
                        old->guest=next->guest; old->detached=next->detached;
                    }
                    md_mount_links_release(&old->links); old->links=next->links;
                }
                if (old->detached) atomic_store_explicit(&d->view->detached_mounts,1,memory_order_release);
            }
            publish_slots(d->view,d->count);
        }
        while (d->relocations) {
            struct relocation *change=d->relocations;
            struct md_view_mount *next=&d->entries[change->slot];
            if (!r) {
                struct md_view_mount *old=&d->view->tree->mounts[change->slot];
                old->target=next->target; old->guest=next->guest; old->parent=next->parent;
                old->transport=next->transport;
                md_mount_endpoint_release(change->target);
            } else {
                md_mount_endpoint_release(next->target); next->target=change->target;
                next->guest=change->guest; next->parent=change->parent;
            }
            d->relocations=change->next; free(change);
        }
        if (r) for (unsigned j=0;j<d->count;++j) if (d->created[j]) md_view_mount_close(&d->entries[j]);
    }
    if (!r) for (unsigned i=1;i<used;++i) {
        struct md_filesystem selected=*fs; selected.mounts=drafts[i].view;
        md_fs_mount_table_changed(&selected);
    }
    while (map) { struct mapping *next=map->next; md_mount_group_release(map->child); free(map); map=next; }
    for (unsigned i=1;i<used;++i) md_view_mount_array_free(drafts[i].entries);
    free(changes); free(drafts); md_mount_members_release(&members);
    return r;
}
static int publish_additions(struct md_filesystem *fs,struct md_mount_addition *items,unsigned n) {
    struct md_mount_namespace *view=fs->mounts;
    struct md_fs_mounts *tree=view->tree;
    unsigned count=items[n-1].slot+1;
    if (count<tree->count) count=tree->count;
    const struct md_view_mount *parent=items[0].mount.parent;
    if (!view->graph && !(parent && parent->links.shared)) {
        /* No replica or graph can reject this transaction. Publish only the
         * prepared slots, without copying unrelated live mount instances. */
        for (unsigned i=0;i<n;++i) {
            tree->mounts[items[i].slot]=items[i].mount;
            if (items[i].mount.detached)
                atomic_store_explicit(&view->detached_mounts,1,memory_order_release);
        }
        publish_slots(view,count);
        return 0;
    }
    struct md_view_mount *layout=md_view_mount_array_new();
    if (!layout) return -ENOMEM;
    memcpy(layout,tree->mounts,tree->count*sizeof(*layout));
    unsigned nodes[n];
    for (unsigned i=0;i<n;++i) {
        nodes[i]=items[i].slot+1;
        layout[items[i].slot]=items[i].mount;
    }
    int r=attach(fs,&view->base,layout,count,nodes,n,nodes[0],0);
    /* A rejected publication may still have prepared policy pages or peer
     * groups. Return those references to the original rollback owner. */
    if (r) for (unsigned i=0;i<n;++i) items[i].mount=layout[items[i].slot];
    md_view_mount_array_free(layout);
    return r;
}
int md_view_mount_attach(struct md_filesystem *fs,struct md_mount_addition *items,unsigned n) {
    if (!n || n>MD_FS_MOUNTS_MAX) return -EINVAL;
    struct md_cost *cost=fs->statistics ? &fs->statistics->mount_attach : NULL;
    int64_t start=md_cost_begin(cost);
    int r=publish_additions(fs,items,n);
    md_cost_end(cost,start); return r;
}
int md_view_mount_place(struct md_filesystem *fs,struct md_view_mount *base,struct md_view_mount *entries,unsigned count,
        const unsigned *slots,unsigned placed,unsigned root) {
    struct md_cost *cost=fs->statistics ? &fs->statistics->mount_attach : NULL;
    int64_t start=md_cost_begin(cost);
    int r=attach(fs,base,entries,count,slots,placed,root,1);
    md_cost_end(cost,start); return r;
}

static int publish_links(struct md_mount_namespace *view,const unsigned *slots,
        const struct md_mount_links *links,unsigned n) {
    struct md_view_mount base=view->base;
    unsigned count=view->tree ? view->tree->count : 0;
    struct md_view_mount *entries=NULL;
    if (count) {
        entries=malloc(count*sizeof(*entries));
        if (!entries) return -ENOMEM;
        memcpy(entries,view->tree->mounts,count*sizeof(*entries));
    }
    for (unsigned i=0;i<n;++i) node(&base,entries,slots[i])->links=links[i];
    int r=md_mount_graph_update(view,&(struct md_mount_layout){&base,entries,view->root,count});
    free(entries);
    return r;
}
int md_view_mount_propagate_links(struct md_mount_namespace *view,const unsigned *slots,unsigned n,unsigned kind) {
    if (md_mount_graph_foreign(view)) return -EPERM;
    if (!n) return -EINVAL;
    struct md_mount_members members={0};
    struct md_mount_links one,*links=n==1 ? &one : malloc(n*sizeof(*links));
    if (!links) return -ENOMEM;
    int r=0;
    unsigned prepared=0;
    for (;prepared<n;++prepared) {
        struct md_view_mount *m=md_view_mount_node(view,slots[prepared]);
        r=md_mount_links_change(view,&members,&m->links,kind,&links[prepared]);
        if (r) break;
    }
    if (!r && view->graph) r=publish_links(view,slots,links,n);
    for (unsigned i=0;i<prepared;++i) {
        if (r) md_mount_links_release(&links[i]);
        else {
            struct md_view_mount *m=md_view_mount_node(view,slots[i]);
            md_mount_links_release(&m->links); m->links=links[i];
        }
    }
    if (links!=&one) free(links);
    md_mount_members_release(&members);
    return r;
}
