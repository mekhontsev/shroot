#define _GNU_SOURCE
#include "inode_view.h"
#include "inode_internal.h"
#include "inode_overlay.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

static int select_new_scope(struct md_inode_store *s) {
    struct md_inode_lifetime *fresh=NULL;
    int r=mdi_lifetime_branch(s->lifetime,&fresh);
    if (r) return r;
    r=mdi_random_id(fresh->scope);
    if (r) { md_inode_lifetime_release(fresh); return r; }
    fresh->owner=md_user_namespace_retain(s->lifetime->owner);
    md_inode_lifetime_release(s->lifetime);
    s->lifetime=fresh;
    s->super_checked=0;
    mdi_cache_invalidate(s);
    return 0;
}
int md_inode_view_validate(struct md_inode_store *s) {
    if (!strcmp(s->lifetime->scope,MDI_ROOT)) return s->lifetime->scope_lease<0 ? 0 : -EPROTO;
    if (s->lifetime->scope_lease<0) return -ESTALE;
    struct mdi_node root;
    /* The initial root body owns the lease even when a writable overlay
     * projects another directory. Backing history retains this identity. */
    struct stat st;
    int r=mdi_fd_identity(s,s->lifetime->scope_lease,&root,&st);
    if (!r && (root.kind!=S_IFDIR || !S_ISDIR(st.st_mode)
            || strcmp(root.id,s->lifetime->scope) || strcmp(root.parent,root.id)
            || strcmp(root.scope,s->lifetime->scope))) r=-ESTALE;
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_prepare(s,"SELECT kind FROM inode_views WHERE scope=?1",&q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    if (!r) {
        int next=mdi_step(s,q);
        r=next==SQLITE_DONE ? -ESTALE : next!=SQLITE_ROW ? mdi_sql_failure(next)
            : sqlite3_column_int(q,0)!=(int)s->lifetime->filesystem_kind ? -EPROTO : 0;
    }
    sqlite3_finalize(q); return r;
}
int md_inode_view_create(struct md_inode_store *base, enum md_filesystem_kind kind,
        struct md_inode_store **out) {
    if (!base || !out || *out || kind!=MD_FILESYSTEM_OVERLAY) return -EINVAL;
    if (base->readonly) return -EROFS;
    struct md_inode_store *s=NULL;
    int r=mdi_store_open_projection(base,&s);
    if (r) return r;
    s->identity=base->identity;
    /* Admit the write under the parent's policy before changing scope. */
    r=mdi_begin(s,1);
    if (r) { md_inode_store_close(s); return r; }
    r=mdi_views_collect(s);
    if (!r) r=select_new_scope(s);
    struct mdi_node root;
    if (!r) r=mdi_allocate_root(s,&root);
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_prepare(s,"INSERT INTO inode_views(scope,kind) VALUES(?1,?2)",&q);
    if (!r) r=mdi_bind_id(q,1,root.id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,kind));
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    sqlite3_finalize(q);
    if (!r) {
        s->lifetime->scope_lease=openat(s->objects,root.backing,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (s->lifetime->scope_lease<0) r=-errno;
        else if (flock(s->lifetime->scope_lease,LOCK_SH|LOCK_NB)) r=-errno;
    }
    r=mdi_commit(s,r);
    if (r) md_inode_store_close(s);
    else { s->lifetime->filesystem_kind=kind; *out=s; }
    return r;
}
static const char *const retire[]={
    /* Other stores may retain these native bodies through source leases. Remove
     * only the projection metadata while ordinary maintenance leases are held.
     * Event rows have no live object ownership. Keep them until journal trimming:
     * holes in its shared sequence would falsely overflow unrelated watchers. */
    "DELETE FROM names WHERE parent IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM file_paths WHERE object IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM dentry_paths WHERE object IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM sockets WHERE object IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM file_capabilities WHERE object IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM inode_acls WHERE object IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM native_cookies WHERE parent IN (SELECT object FROM objects WHERE scope=?1)",
    "DELETE FROM backings WHERE scope=?1",
    "DELETE FROM inode_views WHERE scope=?1",
    "DELETE FROM properties WHERE key='runtime_readonly/'||?1",
    "DELETE FROM objects WHERE scope=?1",
    "DELETE FROM sources WHERE scope=?1",
    ("UPDATE temp.view_gc SET blockers=blockers-1 WHERE blockers>0 "
            "AND scope IN (SELECT parent FROM temp.view_edges WHERE child=?1)"),
    "DELETE FROM temp.view_gc WHERE scope=?1"
};
static int collection_plan(struct md_inode_store *s) {
    /* Snapshot ownership once under the writer transaction. Busy descendants
     * keep their edges; deleting a leaf wakes only its direct parents. */
    return mdi_sql(s,
        "CREATE TEMP TABLE view_edges(child TEXT,parent TEXT,PRIMARY KEY(child,parent)) WITHOUT ROWID;"
        "INSERT OR IGNORE INTO view_edges SELECT c.scope,u.scope FROM inode_views c "
            "JOIN objects u ON u.object=c.upper WHERE c.scope!=u.scope;"
        "INSERT OR IGNORE INTO view_edges SELECT c.scope,u.scope FROM inode_views c "
            "JOIN objects u ON u.object=c.work WHERE c.scope!=u.scope;"
        "INSERT OR IGNORE INTO view_edges SELECT c.scope,u.scope FROM overlay_links l "
            "JOIN objects c ON c.object=l.object JOIN objects u ON u.object=l.upper WHERE c.scope!=u.scope;"
        "CREATE INDEX temp.view_edges_parent ON view_edges(parent);"
        "CREATE TEMP TABLE view_gc(scope TEXT PRIMARY KEY,blockers INTEGER NOT NULL) WITHOUT ROWID;"
        "INSERT INTO view_gc SELECT v.scope,(SELECT count(*) FROM view_edges e WHERE e.parent=v.scope) "
            "FROM inode_views v JOIN objects o ON o.object=v.scope WHERE v.scope>'" MDI_ROOT "';"
        "CREATE INDEX temp.view_gc_ready ON view_gc(scope) WHERE blockers=0;");
}
static int view_lease(struct md_inode_store *s,const char *scope) {
    int fd=openat(s->objects,scope,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -errno;
    if (!flock(fd,LOCK_EX|LOCK_NB)) return fd;
    int r=errno==EWOULDBLOCK ? -EBUSY : -errno;
    close(fd);
    return r;
}
/* Do not allocate a dependency graph or invalidate the statement cache when
 * every view is still leased. Only the writer transaction can add a view. */
static int has_candidate(struct md_inode_store *s) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT scope FROM inode_views WHERE scope>'" MDI_ROOT "'",&q);
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        char scope[33]; r=mdi_read_id(q,0,scope);
        if (r) break;
        int lease=view_lease(s,scope);
        if (lease>=0) { close(lease); r=1; }
        else if (lease!=-EBUSY) r=lease;
    }
    sqlite3_finalize(q);
    return r;
}
static int scope_update(struct md_inode_store *s,sqlite3_stmt **q,const char *sql,const char *scope) {
    int r=*q ? 0 : mdi_prepare(s,sql,q);
    if (!r) r=mdi_bind_id(*q,1,scope);
    if (!r) r=mdi_sql_error(mdi_step(s,*q));
    return mdi_query_release(*q,r);
}
int mdi_views_collect(struct md_inode_store *s) {
    int r=has_candidate(s);
    if (r<=0) return r;
    r=collection_plan(s);
    enum { RETIRE_COUNT=sizeof(retire)/sizeof(retire[0]) };
    sqlite3_stmt *ready=NULL,*busy=NULL,*remove[RETIRE_COUNT]={0};
    if (!r) r=mdi_prepare(s,"SELECT scope FROM temp.view_gc WHERE blockers=0 ORDER BY scope LIMIT 1",&ready);
    while (!r) {
        int next=mdi_step(s,ready);
        if (next==SQLITE_DONE) break;
        char scope[33];
        r=next==SQLITE_ROW ? mdi_read_id(ready,0,scope) : mdi_sql_failure(next);
        r=mdi_query_release(ready,r);
        if (r) break;
        int lease=view_lease(s,scope);
        if (lease==-EBUSY)
            r=scope_update(s,&busy,"UPDATE temp.view_gc SET blockers=-1 WHERE scope=?1",scope);
        else if (lease<0) r=lease;
        else {
            for (unsigned i=0;!r && i<RETIRE_COUNT;++i)
                r=scope_update(s,&remove[i],retire[i],scope);
            close(lease);
        }
    }
    sqlite3_finalize(ready);
    sqlite3_finalize(busy);
    for (unsigned i=0;i<RETIRE_COUNT;++i) sqlite3_finalize(remove[i]);
    int cleanup=mdi_sql(s,"DROP TABLE IF EXISTS temp.view_gc; DROP TABLE IF EXISTS temp.view_edges;");
    return r ? r : cleanup;
}
int mdi_views_drain(struct md_inode_store *s) {
    int r=mdi_views_collect(s);
    if (r) return r;
    /* Sealing requires an empty projection catalogue, not a second lease
     * probe which could miss an owner that just closed after collection. */
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,"SELECT 1 FROM inode_views WHERE scope>'" MDI_ROOT "' LIMIT 1",&q);
    if (!r) {
        int next=mdi_step(s,q);
        if (next!=SQLITE_DONE) r=next==SQLITE_ROW ? -EBUSY : mdi_sql_failure(next);
    }
    sqlite3_finalize(q);
    return r;
}
int mdi_views_maintain(struct md_inode_store *s) {
    int r=0;
    if (!s->readonly) {
        r=mdi_begin(s,1);
        if (!r) {
            r=mdi_views_collect(s);
            if (!r) r=mdi_retire_detached_objects(s);
            s->sync_requested=1;
            r=mdi_commit(s,r);
        }
    }
    if (!r) {
        r=mdi_begin(s,0);
        if (!r) r=mdi_finish(s,mdi_discard_untracked_backings(s));
    }
    return r;
}
