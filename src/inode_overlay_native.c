#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include <errno.h>

int mdi_overlay_native_name(struct md_inode_store *s,const struct mdi_node *parent,const char *name) {
    if (!s->overlay) return 0;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_OVERLAY_NATIVE_NAME,&q);
    if (!r) r=mdi_bind_id(q,1,parent->id);
    if (!r) r=mdi_bind_id(q,2,parent->backing);
    if (!r) r=mdi_bind_name(q,3,name);
    if (!r) {
        int next=mdi_step(s,q);
        r=next==SQLITE_ROW ? 0 : next==SQLITE_DONE ? -EOPNOTSUPP : mdi_sql_failure(next);
    }
    return mdi_query_release(q,r);
}

/* Publication owns the transaction and durable intent. Every writable alias
 * of this directory is catalogued before the native name disappears from the
 * recovery protocol; no runtime-only callback is needed after a crash. */
int mdi_overlay_publish_leaf(struct md_inode_store *s,const struct mdi_node *parent,
        const struct mdi_node *node,const char *name) {
    sqlite3_stmt *q=NULL,*insert=NULL;
    int r=mdi_prepare(s,"SELECT object,scope FROM objects WHERE backing=?1 AND source=0 "
        "AND kind=16384 AND object!=?2",&q);
    if (!r) r=mdi_bind_id(q,1,parent->backing);
    if (!r) r=mdi_bind_id(q,2,parent->id);
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        char id[33],scope[33];
        if (mdi_read_id(q,0,id) || mdi_read_id(q,1,scope)) { r=-EIO; break; }
        struct mdi_node target={.kind=S_IFREG};
        r=mdi_leaf_id(node->logical_device,node->logical_inode,scope,target.id);
        if (!r && !insert) r=mdi_prepare(s,"INSERT INTO objects(object,kind,device,inode,backing,logical_inode,logical_device,mode,uid,gid,scope) "
            "SELECT ?1,kind,device,inode,backing,logical_inode,logical_device,mode,uid,gid,?2 FROM objects WHERE object=?3",&insert);
        if (!r) r=mdi_bind_id(insert,1,target.id);
        if (!r) r=mdi_bind_id(insert,2,scope);
        if (!r) r=mdi_bind_id(insert,3,node->id);
        if (!r) r=mdi_sql_error(mdi_step(s,insert));
        r=mdi_query_release(insert,r);
        if (!r) r=mdi_leaf_copy_attributes(s,&target,node);
        if (!r) r=mdi_add_name(s,id,name,target.id);
    }
    sqlite3_finalize(insert);
    sqlite3_finalize(q); q=NULL;
    if (!r) r=mdi_prepare(s,"INSERT INTO overlay_links(object,upper,lower) "
        "SELECT v.object,u.object,0 FROM overlay_links l "
        "JOIN names v ON v.parent=l.object JOIN names u ON u.parent=l.upper AND u.name=v.name "
        "JOIN objects o ON o.object=v.object WHERE o.backing=?1 AND v.name=?2 "
        "ON CONFLICT(object) DO UPDATE SET upper=excluded.upper",&q);
    if (!r) r=mdi_bind_id(q,1,node->backing);
    if (!r) r=mdi_bind_name(q,2,name);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    sqlite3_finalize(q); return r;
}
