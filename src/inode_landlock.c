#include "inode_internal.h"
#include "inode_leaf.h"
#include <errno.h>
#include <string.h>

struct selection {
    struct md_inode_store *store;
    const struct mdi_node *node,*parent;
    const char *root;
    struct mdi_leaf_ancestors *ancestors;
};
static int matches(void *data,const struct md_landlock_key *key) {
    struct selection *selected=data;
    struct md_inode_store *s=selected->store;
    const struct mdi_node *node=selected->node;
    const char *root=selected->root;
    if (!md_inode_lifetime_same(key->store,s->lifetime)) return 0;
    if (node && !strcmp(key->object,node->id)) return 1;
    /* A native object has a single name. Catalogue hardlinks must instead
     * use the resolved dentry, never another alias of the same file. */
    const struct mdi_node *base=node && (node->native || node->kind==S_IFDIR) ? node : selected->parent;
    if (!base) return 0;
    const char *anchor=base->id;
    int granted=0;
    if (base->native) {
        if (!base->attached || (root && !strcmp(root,base->id))) return 0;
        if (!root && !strcmp(key->object,base->parent)) return 1;
        struct mdi_leaf_ancestors *chain=selected->ancestors;
        if (!chain->count) {
            int r=mdi_leaf_ancestors(s,base,chain);
            if (r) return r;
        }
        anchor=chain->id[0];
        /* Stop at a native mount root even when the grant is in SQL. */
        for (unsigned i=chain->count;i>0;--i) {
            const char *id=chain->id[i-1];
            if (!strcmp(id,key->object)) granted=1;
            if (root && !strcmp(id,root)) return granted;
        }
    }
    if (root && *root) {
        int inside=mdi_ancestor(s,root,granted ? anchor : key->object);
        if (inside<=0) return inside;
    }
    return granted ? 1 : mdi_ancestor(s,key->object,anchor);
}
int mdi_landlock_collect(struct md_inode_store *s,const struct mdi_node *node,const char *root,
        const struct md_landlock_policy *policy,uint64_t *grants) {
    struct mdi_leaf_ancestors ancestors;
    ancestors.count=0;
    struct selection selected={s,node,NULL,root,&ancestors};
    return md_landlock_collect(policy,matches,&selected,grants);
}
int mdi_landlock(struct md_inode_store *s,const struct mdi_node *node,
        const struct mdi_node *parent,uint64_t access) {
    if (!s->landlock || !access) return 0;
    struct mdi_leaf_ancestors ancestors;
    ancestors.count=0;
    struct selection selected={s,node,parent,s->landlock_scope ? s->landlock_scope->root : NULL,&ancestors};
    return md_landlock_check(s->landlock,access,matches,&selected,
        s->landlock_scope ? s->landlock_scope->inherited : NULL);
}
int mdi_landlock_object(struct md_inode_store *s,const struct mdi_node *node,uint64_t access) {
    if (!s->landlock || !md_landlock_handles(s->landlock,access)) return 0;
    struct mdi_node parent;
    if (node->kind==S_IFDIR || node->native) return mdi_landlock(s,node,NULL,access);
    /* Without retained dentry provenance, a unique attached name is enough.
     * Ambiguous aliases fail closed instead of selecting a more permissive one. */
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT parent FROM names WHERE object=?1 LIMIT 2",&q);
    if (!r) r=mdi_bind_id(q,1,node->id);
    int found=0;
    char id[33];
    if (!r) {
        int rc=mdi_step(s,q);
        if (rc==SQLITE_ROW) {
            r=mdi_read_id(q,0,id);
            found=!r;
            if (!r) { rc=mdi_step(s,q); if (rc==SQLITE_ROW) found=0; else if (rc!=SQLITE_DONE) r=mdi_sql_failure(rc); }
        } else if (rc!=SQLITE_DONE) r=mdi_sql_failure(rc);
    }
    sqlite3_finalize(q);
    if (!r && found) r=mdi_node(s,id,&parent);
    return r ? r : mdi_landlock(s,node,found ? &parent : NULL,access);
}
