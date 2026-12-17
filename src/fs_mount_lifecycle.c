#define _GNU_SOURCE
#include "fs_mount_internal.h"
#include "fs_storage.h"
#include "mount_graph.h"
#include "mount_topology.h"
#include "inode_internal.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned node_index(const struct md_mount_namespace *view, const struct md_view_mount *mount) {
    return mount==&view->base ? 0 : (unsigned)(mount-view->tree->mounts)+1;
}

/* Published layouts borrow the live endpoints. Only the copy of the
 * affected view is provisional, and only graph readers need such a copy. */
static int stage_detach(struct md_mount_namespace *view,const unsigned char *removed,
        struct md_mount_graph_change *change) {
    unsigned count=view->tree ? view->tree->count : 0;
    struct md_view_mount *nodes=calloc(count+1,sizeof(*nodes));
    if (!nodes) return -ENOMEM;
    nodes[0]=view->base;
    if (count) memcpy(nodes+1,view->tree->mounts,count*sizeof(*nodes));
    for (unsigned i=0;i<=count;++i) if (removed[i]) {
        nodes[i].detached=1;
        nodes[i].links=(struct md_mount_links){0};
    }
    *change=(struct md_mount_graph_change){view,{nodes,nodes+1,view->root,count}};
    return 0;
}
static void commit_detach(struct md_mount_namespace *view,const unsigned char *removed) {
    unsigned count=view->tree ? view->tree->count : 0;
    for (unsigned i=0;i<=count;++i) if (removed[i]) {
        struct md_view_mount *m=md_view_mount_node(view,i);
        m->detached=1;
        md_mount_links_release(&m->links);
    }
    md_view_mount_lookup_changed(view);
    atomic_store_explicit(&view->detached_mounts,1,memory_order_release);
    md_mount_family_retire(view);
}
static int detach(struct md_filesystem *fs,const unsigned char *removed) {
    struct md_mount_namespace *view=fs->mounts;
    /* A foreign view observes local deletion but cannot publish it. */
    if (view->graph && !md_mount_graph_foreign(view)) {
        struct md_mount_graph_change change;
        int r=stage_detach(view,removed,&change);
        if (r) return r;
        r=md_mount_graph_update(view,&change.layout);
        free(change.layout.base);
        if (r) return r;
    }
    commit_detach(view,removed);
    return 0;
}
static int include_descendants(struct md_mount_namespace *view,unsigned char *removed) {
    unsigned count=view->tree ? view->tree->count : 0;
    unsigned order[count+1];
    int r=md_view_topology_order(view,order);
    if (r) return r;
    for (unsigned n=0;n<=count;++n) {
        unsigned i=order[n];
        const struct md_view_mount *m=md_view_mount_node(view,i);
        if (m->id && m->parent) removed[i]|=removed[node_index(view,m->parent)];
    }
    return 0;
}
static int detach_branch(struct md_filesystem *fs,const struct md_view_mount *root) {
    unsigned count=fs->mounts->tree ? fs->mounts->tree->count : 0;
    int slot=md_view_mount_slot(fs->mounts,root,count);
    if (slot<0) return slot;
    unsigned char removed[count+1];
    memset(removed,0,sizeof(removed));
    removed[slot]=1;
    int r=include_descendants(fs->mounts,removed);
    return r ? r : detach(fs,removed);
}
int md_view_mount_detach(struct md_filesystem *fs, const struct md_view_mount *root) {
    if (md_mount_graph_foreign(fs->mounts)) return -EPERM;
    return detach_branch(fs,root);
}

struct removal {
    unsigned char *removed;
    int *leases;
    unsigned held;
};
static int in_use(struct md_mount_namespace *view,const struct md_view_mount *mount) {
    return atomic_load_explicit(&mount->anchors,memory_order_relaxed)
        || md_domain_mount_root_used(view,mount->id);
}
static int select_detach(struct md_mount_namespace *view,const struct md_view_mount *root,
        int lazy,struct removal *p) {
    unsigned count=view->tree ? view->tree->count : 0;
    struct md_mount_group *shared=root->parent->links.shared;
    for (unsigned i=0;i<=count;++i) {
        struct md_view_mount *m=md_view_mount_node(view,i);
        if (!m->id || m->detached || !m->parent) continue;
        if (m!=root) {
            if (!md_view_same(&m->guest,&root->guest)) continue;
            if (m->parent->links.shared!=shared && !md_mount_group_contains(m->parent->links.master,shared)) continue;
            if (!lazy && md_view_mount_children(view,m)) continue;
            if (!lazy && in_use(view,m)) return -EBUSY;
        }
        if (!p->removed) {
            p->removed=calloc(count+1,sizeof(*p->removed));
            if (!p->removed) return -ENOMEM;
            if (!lazy && view->graph) {
                p->leases=calloc(count+1,sizeof(*p->leases));
                if (!p->leases) return -ENOMEM;
            }
        }
        if (p->leases) {
            int r=md_mount_graph_exclude(view,m,&p->leases[p->held]);
            if (r) return r;
            ++p->held;
        }
        p->removed[i]=1;
    }
    return p->removed ? include_descendants(view,p->removed) : 0;
}
static int detach_shared(struct md_filesystem *fs,struct md_view_mount *root,int lazy) {
    struct md_mount_members members={0};
    int r=md_mount_family_capture(fs->mounts,&members);
    if (r) return r;
    struct removal *pending=calloc(members.count,sizeof(*pending));
    if (!pending) { md_mount_members_release(&members); return -ENOMEM; }
    struct md_mount_graph_change *changes=NULL;
    unsigned changed=0;
    for (unsigned i=0;!r && i<members.count;++i) {
        struct md_mount_namespace *view=members.views[i];
        r=select_detach(view,root,lazy,&pending[i]);
        if (r || !pending[i].removed || !view->graph) continue;
        if (!changes) {
            changes=calloc(members.count,sizeof(*changes));
            if (!changes) { r=-ENOMEM; break; }
        }
        r=stage_detach(view,pending[i].removed,&changes[changed]);
        if (!r) ++changed;
    }
    if (!r && changed) r=md_mount_graph_update_many(changes,changed);
    if (!r) for (unsigned i=0;i<members.count;++i) if (pending[i].removed) {
        struct md_mount_namespace *view=members.views[i];
        commit_detach(view,pending[i].removed);
        if (view!=fs->mounts) {
            struct md_filesystem selected=*fs; selected.mounts=view;
            md_fs_mount_table_changed(&selected);
        }
    }
    /* Hold exclusions until every participating view has committed. */
    for (unsigned i=0;i<members.count;++i) {
        struct removal *p=&pending[i];
        while (p->held) close(p->leases[--p->held]);
        free(p->leases); free(p->removed);
    }
    for (unsigned i=0;i<changed;++i) free(changes[i].layout.base);
    free(changes); free(pending); md_mount_members_release(&members);
    return r;
}
int md_view_mount_unmount(struct md_filesystem *fs,struct md_view_mount *root,int lazy) {
    if (!lazy && ((fs->native_root && fs->native_root->mount==root)
            || in_use(fs->mounts,root) || md_view_mount_children(fs->mounts,root))) return -EBUSY;
    if (root->parent && root->parent->links.shared) return detach_shared(fs,root,lazy);
    int lease=-1;
    int r=lazy ? 0 : md_mount_graph_exclude(fs->mounts,root,&lease);
    if (!r) r=md_view_mount_detach(fs,root);
    if (lease>=0) close(lease);
    return r;
}

static int finish_snapshot(struct md_fs_storage_scope *scope,int result) {
    if (scope->store) {
        result=mdi_finish(scope->store,result);
        md_fs_storage_leave(scope);
    }
    return result;
}
static int target_removed(struct md_filesystem *fs,const struct md_view_mount *m,
        struct md_fs_storage_scope *scope) {
    struct stat st;
    int r=0;
    if (md_view_inode(m->parent)) {
        struct md_inode_lifetime *storage=m->parent->storage ? m->parent->storage : fs->store->lifetime;
        if (scope->store && !md_inode_lifetime_same(storage,scope->store->lifetime))
            r=finish_snapshot(scope,0);
        if (!r && !scope->store) {
            r=md_fs_storage_enter(fs,m->parent,scope);
            if (!r) {
                r=mdi_begin(scope->store,0);
                if (r) md_fs_storage_leave(scope);
            }
        }
        if (!r) r=md_inode_fstat(scope->store,md_mount_fd(m->target),&st);
    } else {
        r=finish_snapshot(scope,0);
        if (!r && fstat(md_mount_fd(m->target),&st)) r=-errno;
    }
    /* proc dentries can lose their task before their retained target FD is
     * released. ENOENT and an unlinked inode both retire that placement. */
    return r ? (r==-ENOENT ? 1 : r) : !st.st_nlink;
}
int md_view_mount_reconcile_branch(struct md_filesystem *fs,struct md_view_mount *mount) {
    struct md_mount_namespace *view=fs->mounts;
    if (!view || !view->tree || !mount || !mount->parent || mount->detached) return 0;
    struct md_cost *cost=fs->statistics ? &fs->statistics->mount_reconcile : NULL;
    int64_t start=md_cost_begin(cost);
    struct md_fs_storage_scope scope={0};
    struct md_view_mount *missing=NULL;
    int r=0;
    unsigned depth=0;
    for (struct md_view_mount *m=mount;m && m->parent && !r;m=m->parent) {
        if (++depth>view->tree->count+1) { r=-ELOOP; break; }
        if (m->detached) break;
        int removed=target_removed(fs,m,&scope);
        if (removed<0) r=removed;
        else if (removed) missing=m;
    }
    r=finish_snapshot(&scope,r);
    if (!r && missing) r=detach_branch(fs,missing);
    md_cost_end(cost,start);
    return r;
}
static int reconcile(struct md_filesystem *fs,const struct md_view_mount *root,unsigned *order) {
    struct md_mount_namespace *view=fs->mounts;
    if (!view->tree) return md_view_topology_order(view,order);
    struct md_cost *cost=fs->statistics ? &fs->statistics->mount_reconcile : NULL;
    int64_t start=md_cost_begin(cost);
    unsigned changed=0;
    unsigned char selected[view->tree->count+1],removed[view->tree->count+1];
    memset(removed,0,sizeof(removed));
    memset(selected,0,sizeof(selected));
    int r=md_view_topology_order(view,order);
    struct md_fs_storage_scope scope={0};
    for (unsigned n=0;!r && n<=view->tree->count;++n) {
        unsigned i=order[n];
        const struct md_view_mount *m=md_view_mount_node(view,i);
        selected[i]=!root || m==root || (m->parent && selected[node_index(view,m->parent)]);
        if (!selected[i]) continue;
        if (!m->id || m->detached || !m->parent) continue;
        if (removed[node_index(view,m->parent)]) removed[i]=1;
        else {
            /* One fresh snapshot per consecutive store run. Never hold
             * a store gate across another provider or topology changes. */
            int missing=target_removed(fs,m,&scope);
            if (missing<0) r=missing;
            else removed[i]=(unsigned char)missing;
        }
        changed|=removed[i];
    }
    r=finish_snapshot(&scope,r);
    if (!r && changed) r=detach(fs,removed);
    md_cost_end(cost,start);
    return r;
}
int md_view_mount_reconcile_order(struct md_filesystem *fs,unsigned *order) {
    return reconcile(fs,NULL,order);
}
static int reconcile_view(struct md_filesystem *fs,const struct md_view_mount *root) {
    if (!fs->mounts || !fs->mounts->tree) return 0;
    unsigned order[fs->mounts->tree->count+1];
    return reconcile(fs,root,order);
}
int md_view_mount_reconcile(struct md_filesystem *fs) {
    return reconcile_view(fs,NULL);
}
int md_view_mount_reconcile_subtree(struct md_filesystem *fs,struct md_view_mount *root) {
    int r=md_view_mount_reconcile_branch(fs,root);
    if (r || (root && (root->detached || !md_view_mount_children(fs->mounts,root)))) return r;
    return reconcile_view(fs,root);
}
