#include "inode_internal.h"
#include "temporary_directory.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Under the catalogue gate the writer may use its new capabilities. Custody
 * transfers still describe the committed source set until SQL commits. */
struct mdi_source_update {
    struct mdi_source_update *next;
    struct md_inode_lifetime *lifetime;
    unsigned volumes;
    unsigned char added[MDI_SOURCES/8], retired[MDI_SOURCES/8];
};
static int source_change(struct md_inode_store *s,unsigned id,int retire) {
    if (sqlite3_get_autocommit(s->db)) return 0;
    struct md_inode_store *owner=s->connection_owner ? s->connection_owner : s;
    struct md_inode_lifetime *p=s->lifetime;
    struct mdi_source_update *update=p->source_update;
    if (!update) {
        update=calloc(1,sizeof(*update));
        if (!update) return -ENOMEM;
        update->lifetime=md_inode_lifetime_retain(p);
        update->volumes=p->external_count;
        update->next=owner->source_updates;
        owner->source_updates=p->source_update=update;
    }
    if (id) (retire ? update->retired : update->added)[id/8]|=1u<<(id%8);
    return 0;
}
int mdi_source_changing(struct md_inode_store *s,unsigned added) {
    return source_change(s,added,0);
}
int mdi_source_retiring(struct md_inode_store *s,unsigned id) {
    return s->lifetime->sources[id]<0 ? 0 : source_change(s,id,1);
}
int mdi_source_exportable(const struct md_inode_lifetime *p,unsigned id) {
    return !p->source_update || !(p->source_update->added[id/8]&(1u<<(id%8)));
}
void mdi_sources_finish(struct md_inode_store *owner,int committed) {
    while (owner->source_updates) {
        struct mdi_source_update *u=owner->source_updates;
        struct md_inode_lifetime *p=u->lifetime;
        owner->source_updates=u->next;
        const unsigned char *drop=committed ? u->retired : u->added;
        for (unsigned i=1;i<p->source_limit;++i) if (drop[i/8]&(1u<<(i%8))) {
            close(p->sources[i]); close(p->source_leases[i]);
            p->sources[i]=p->source_leases[i]=-1;
        }
        while (p->source_limit>1 && p->sources[p->source_limit-1]<0) --p->source_limit;
        if (!committed) p->external_count=u->volumes;
        p->source_update=NULL;
        md_inode_lifetime_release(p);
        free(u);
    }
}

struct md_inode_lifetime *mdi_lifetime_new(int root, const struct stat *st) {
    struct md_inode_lifetime *p=calloc(1,sizeof(*p));
    if (!p) return NULL;
    atomic_init(&p->refs,1);
    p->root=root; p->device=st->st_dev; p->inode=st->st_ino;
    memcpy(p->scope,MDI_ROOT,sizeof(p->scope)); p->scope_lease=-1;
    p->source_limit=1;
    for (unsigned i=0;i<MDI_SOURCES;++i) p->sources[i]=p->source_leases[i]=-1;
    return p;
}
void mdi_lifetime_add_source(struct md_inode_lifetime *p,unsigned id,int objects,int lease) {
    p->sources[id]=objects;
    p->source_leases[id]=lease;
    if (p->source_limit<=id) p->source_limit=id+1;
}
int mdi_lifetime_branch(const struct md_inode_lifetime *from,struct md_inode_lifetime **out) {
    int root=fcntl(from->root,F_DUPFD_CLOEXEC,3);
    if (root<0) return -errno;
    struct stat identity={.st_dev=from->device,.st_ino=from->inode};
    struct md_inode_lifetime *p=mdi_lifetime_new(root,&identity);
    if (!p) { close(root); return -ENOMEM; }
    p->temporary=from->temporary;
    *out=p;
    return 0;
}
struct md_inode_lifetime *md_inode_store_lifetime(const struct md_inode_store *s) {
    return s ? s->lifetime : NULL;
}
struct md_inode_lifetime *md_inode_lifetime_retain(struct md_inode_lifetime *p) {
    if (p) atomic_fetch_add_explicit(&p->refs,1,memory_order_relaxed);
    return p;
}
void md_inode_lifetime_release(struct md_inode_lifetime *p) {
    if (!p || atomic_fetch_sub_explicit(&p->refs,1,memory_order_acq_rel)!=1) return;
    for (unsigned i=1;i<p->source_limit;++i) {
        if (p->sources[i]>=0) close(p->sources[i]);
        if (p->source_leases[i]>=0) close(p->source_leases[i]);
    }
    if (p->scope_lease>=0) close(p->scope_lease);
    free(p->external);
    if (p->temporary) md_temporary_directory_release(p->root);
    else close(p->root);
    md_user_namespace_release(p->owner);
    if (p->overlay_identity) { md_identity_release(p->overlay_identity); free(p->overlay_identity); }
    free(p);
}
int md_inode_lifetime_catalogue_same(const struct md_inode_lifetime *a, const struct md_inode_lifetime *b) {
    return a==b || (a && b && a->device==b->device && a->inode==b->inode);
}
int md_inode_lifetime_same(const struct md_inode_lifetime *a, const struct md_inode_lifetime *b) {
    return a==b || (a && b && md_inode_lifetime_catalogue_same(a,b) && !strcmp(a->scope,b->scope));
}
