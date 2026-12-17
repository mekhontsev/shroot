#define _GNU_SOURCE
#include "inode_internal.h"
#include "private_tree.h"
#include "private_stage.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

/* Only for an unpublished tree or an exclusively held writable store, inside
 * its writer transaction. A surviving projection has its own roots and edges:
 * never infer its reachability from the ordinary namespace. */
int mdi_retire_detached_objects(struct md_inode_store *s) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT 1 WHERE EXISTS(SELECT 1 FROM inode_views WHERE scope!='" MDI_ROOT "') "
        "OR EXISTS(SELECT 1 FROM native_publication)",&q);
    int step=r ? SQLITE_ERROR : mdi_step(s,q);
    sqlite3_finalize(q);
    if (r || step==SQLITE_ROW) return r;
    if (step!=SQLITE_DONE) return mdi_sql_failure(step);

    /* Names are ownership; deleted-dentry history is only descriptor custody.
     * Set subtraction also handles whole subtrees retired during image import. */
    return mdi_sql(s,
        "CREATE TEMP TABLE retired_objects(object TEXT PRIMARY KEY) WITHOUT ROWID;"
        "INSERT INTO retired_objects WITH RECURSIVE live(object) AS (SELECT '" MDI_ROOT "' UNION "
            "SELECT n.object FROM names n JOIN live l ON n.parent=l.object) "
            "SELECT object FROM objects EXCEPT SELECT object FROM live;"
        "DELETE FROM names WHERE parent IN retired_objects;"
        "DELETE FROM dentry_paths WHERE cookie IS NULL;"
        "DELETE FROM file_paths WHERE object IN retired_objects OR parent IN retired_objects "
            "OR (ambiguous AND object IN (SELECT object FROM objects WHERE name_count=1));"
        "INSERT INTO file_paths SELECT o.object,n.parent,n.name,o.name_count>1 FROM objects o "
            "JOIN names n ON n.cookie=(SELECT min(cookie) FROM names WHERE object=o.object) "
            "WHERE o.kind!=16384 AND NOT EXISTS(SELECT 1 FROM file_paths p WHERE p.object=o.object);"
        "DELETE FROM sockets WHERE object IN retired_objects;"
        "DELETE FROM file_capabilities WHERE object IN retired_objects;"
        "DELETE FROM inode_acls WHERE object IN retired_objects;"
        "DELETE FROM backings WHERE object IN retired_objects;"
        "DELETE FROM objects WHERE object IN retired_objects;"
        "DROP TABLE retired_objects");
}

static int discard_leaf(int fd,const char *name,void *unused) {
    (void)unused;
    struct stat st;
    if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (!S_ISREG(st.st_mode) || st.st_nlink!=1) return -EIO;
    return unlinkat(fd,name,0) ? -errno : 0;
}
static int discard_leaves(int objects,const char *name) {
    if (!unlinkat(objects,name,AT_REMOVEDIR)) return 0;
    if (errno!=ENOTEMPTY && errno!=EEXIST) return -errno;
    int ref=openat(objects,name,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (ref<0) return -errno;
    struct stat pinned;
    int fd=fstat(ref,&pinned) ? -errno : md_private_directory_for_removal(ref,pinned.st_mode);
    int r=fd<0 ? fd : md_directory_consume(fd,discard_leaf,NULL);
    if (!r) r=md_name_check(objects,name,&pinned);
    if (!r && unlinkat(objects,name,AT_REMOVEDIR)) r=-errno;
    close(ref);
    return r;
}
struct backing_sweep {
    struct md_inode_store *store;
    sqlite3_stmt *tracked;
    int (*visit)(int,const char *,void *);
    void *context;
};
static int check_backing(int objects,const char *name,void *data) {
    struct backing_sweep *sweep=data;
    sqlite3_stmt *q=sweep->tracked;
    int r=mdi_bind_id(q,1,name);
    int next=r ? SQLITE_ERROR : mdi_step(sweep->store,q);
    if (!r && next!=SQLITE_ROW && next!=SQLITE_DONE) r=mdi_sql_failure(next);
    r=mdi_query_release(q,r);
    if (r || next==SQLITE_ROW) return r;
    return sweep->visit(objects,name,sweep->context);
}
static int discard_backing(int objects,const char *name,void *unused) {
    (void)unused;
    if (!md_hex_id(name)) return -EIO;
    struct stat st;
    if (fstatat(objects,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (S_ISDIR(st.st_mode)) return discard_leaves(objects,name);
    return unlinkat(objects,name,0) ? -errno : 0;
}
/* Copy-up stages live outside objects to keep preparation invisible to watches.
 * Only an exclusive owner can know that no publisher is still writing one. */
static int discard_copy(int root,const char *name,void *data) {
    if (!md_stage_name(name,MDI_COPY_PREFIX)) return 0;
    struct stat st;
    if (fstatat(root,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (!S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_uid!=getuid()) return 0;
    if (unlinkat(root,name,0)) return -errno;
    *(int *)data=1;
    return 0;
}
static int visit_untracked(struct md_inode_store *s,int (*visit)(int,const char *,void *),void *context) {
    struct backing_sweep sweep={.store=s,.visit=visit,.context=context};
    /* The scan spans all scopes. Index its snapshot once rather than scanning
     * the scope-keyed backing table for every native directory entry. */
    int r=mdi_sql(s,"CREATE TEMP TABLE maintenance_backings(backing TEXT PRIMARY KEY) WITHOUT ROWID;"
        "INSERT OR IGNORE INTO maintenance_backings SELECT backing FROM backings WHERE source=0;"
        "INSERT OR IGNORE INTO maintenance_backings SELECT backing FROM allocation_reserve");
    if (!r) r=mdi_prepare(s,"SELECT 1 FROM temp.maintenance_backings WHERE backing=?1",&sweep.tracked);
    if (!r) r=md_directory_each(s->objects,check_backing,&sweep);
    sqlite3_finalize(sweep.tracked);
    int drop=mdi_sql(s,"DROP TABLE IF EXISTS temp.maintenance_backings");
    return r ? r : drop;
}
int mdi_discard_untracked_backings(struct md_inode_store *s) {
    int r=visit_untracked(s,discard_backing,NULL);
    /* Exclusive maintenance has no live inode custodians. Detached native
     * bodies have no names and cannot outlive those custodians. */
    if (!r) r=mdi_sql(s,"DELETE FROM detached_xattrs");
    if (!r) r=mdi_sync(s,s->objects);
    int changed=0;
    if (!r) r=md_directory_each(s->lifetime->root,discard_copy,&changed);
    if (!r && changed) r=mdi_sync(s,s->lifetime->root);
    return r;
}

#ifdef MD_INODE_TESTING
static int count_untracked(int objects,const char *name,void *context) {
    (void)objects; (void)name;
    struct md_inode_audit *audit=context;
    ++audit->untracked;
    return 0;
}
static int audit_node(struct md_inode_store *s,const struct mdi_node *node,void *context) {
    struct md_inode_audit *audit=context;
    struct stat st;
    int r=mdi_stat(s,node,&st);
    if (!r && node->kind==S_IFDIR && st.st_nlink) {
        int rooted=mdi_ancestor(s,node->scope,node->id);
        if (rooted!=1) r=rooted<0 ? rooted : -EIO;
    }
    if (!r) { ++audit->objects; audit->detached+=!st.st_nlink; }
    return r;
}
int md_inode_audit(struct md_inode_store *s, struct md_inode_audit *audit) {
    memset(audit, 0, sizeof(*audit));
    int r = mdi_begin(s, 0);
    if (r) return r;
    sqlite3_stmt *q = NULL;
    r = mdi_prepare(s, "PRAGMA integrity_check", &q);
    if (!r && (mdi_step(s, q) != SQLITE_ROW || strcmp((const char *)sqlite3_column_text(q, 0), "ok"))) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "PRAGMA foreign_key_check", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT 1 FROM objects o WHERE "
        "name_count!=(SELECT count(*) FROM names WHERE object=o.object) OR "
        "acl_mask!=(SELECT coalesce(sum(type),0) FROM inode_acls WHERE object=o.object) OR "
        "directory_count!=(SELECT count(*) FROM names n JOIN objects c ON c.object=n.object "
            "WHERE n.parent=o.object AND c.kind=16384) LIMIT 1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT 1 FROM objects o LEFT JOIN file_paths p ON p.object=o.object "
        "WHERE o.kind!=16384 AND o.name_count>0 AND (p.object IS NULL OR "
        "(p.ambiguous=0 AND (o.name_count!=1 OR NOT EXISTS(SELECT 1 FROM names n "
        "WHERE n.parent=p.parent AND n.name=p.name AND n.object=o.object)))) LIMIT 1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r=mdi_visit_nodes(s,audit_node,audit);
    if (!r) r = mdi_prepare(s, "SELECT n.parent,n.name,n.object,o.parent,o.kind "
        "FROM names n JOIN objects o ON n.object=o.object", &q);
    while (!r) {
        int rc = mdi_step(s, q);
        if (rc != SQLITE_ROW) { r = mdi_sql_error(rc); break; }
        char parent[33], object[33];
        r = mdi_read_id(q, 0, parent);
        if (!r) r = mdi_read_id(q, 2, object);
        const char *name;
        if (!r && mdi_borrow_name(q,1,&name)<0) r=-EIO;
        struct mdi_node node;
        if (!r) r = mdi_node(s, parent, &node);
        if (!r && node.kind != S_IFDIR) r = -EIO;
        if (!r && sqlite3_column_int(q, 4) == S_IFDIR) {
            char owner[33]; r = mdi_read_id(q, 3, owner);
            if (!r && (strcmp(owner, parent) || !strcmp(object, MDI_ROOT))) r = -EIO;
        }
        if (!r) ++audit->names;
    }
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT n.object FROM names n JOIN objects o ON n.object=o.object "
        "WHERE o.kind=16384 GROUP BY n.object HAVING count(*)>1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q);
    if (!r) r=visit_untracked(s,count_untracked,audit);
    return mdi_finish(s,r);
}
#endif
