#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "inode_publication.h"
#include "private_tree.h"
#include "private_stage.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Use the primary-key range for both the scan and single-parent probes.
 * The node check below admits only the root scope: binding it here would
 * select the nonselective (scope,device,inode) index and sort every batch. */
static const char candidates[]=
    "SELECT o.object,n.parent,n.name FROM objects o CROSS JOIN names n ON n.object=o.object "
    "JOIN objects p ON p.object=n.parent "
    "WHERE o.object BETWEEN ?1 AND ?2 AND o.object!=?3 "
    "AND o.source=0 AND o.shared=0 AND o.name_count=1 "
    "AND o.backing=o.object AND o.logical_device=o.device AND o.logical_inode=o.inode "
    "AND o.mode>=0 AND o.acl_mask=0 AND p.source=0 AND p.mode>=0 AND p.scope=o.scope "
    "AND NOT EXISTS(SELECT 1 FROM inode_views WHERE scope!='" MDI_ROOT "') "
    "AND NOT EXISTS(SELECT 1 FROM names WHERE parent=o.object) "
    "AND NOT EXISTS(SELECT 1 FROM inode_xattrs WHERE object=o.object) "
    "AND NOT EXISTS(SELECT 1 FROM file_capabilities WHERE object=o.object) "
    "AND (SELECT count(*) FROM backings WHERE object=o.object)=1 "
    "ORDER BY o.object";

static int fits(int fd,const char *name,const struct stat *st,size_t length,void *data) {
    (void)fd; (void)name;
    if (!mdi_native_kind(st->st_mode&S_IFMT)) return -EIO;
    return length+*(const size_t *)data>NAME_MAX ? 1 : 0;
}
static int candidate(struct md_inode_store *s,sqlite3_stmt *q,struct mdi_publication_entry *p) {
    struct mdi_node current;
    const struct mdi_node *node=&current;
    char id[33];
    int r=mdi_read_id(q,0,p->object);
    if (!r) r=mdi_read_id(q,1,p->parent);
    if (!r) r=mdi_read_name(q,2,p->name);
    if (!r) r=mdi_node(s,p->object,&current);
    if (r || strcmp(node->scope,MDI_ROOT)) return r;
    r=mdi_leaf_id(s->volume,node->inode,node->scope,id);
    if (r || strcmp(id,node->id)) return r;
    struct stat st;
    r=mdi_backing_stat(s,node,&st);
    if (r) return r;
    if (node->kind==S_IFREG) {
        if (!mdi_native_direct(s->file_owner,node->uid,node->gid,node->mode,st.st_mode)) return 0;
    } else if (!mdi_native_tree_eligible(s->tree_owner,node->kind,node->uid,node->gid,node->mode) ||
            (int)(st.st_mode&07777)!=node->mode) return 0;
    if (node->kind!=S_IFLNK) {
        int fd=mdi_backing_open(s,node,O_RDONLY|O_NONBLOCK);
        if (fd<0) return fd;
        r=mdi_backing_fstat(node,fd,&st);
        if (!r && node->kind==S_IFDIR) {
            size_t prefix=strlen(p->name)+1;
            r=md_directory_walk(fd,fits,&prefix);
        }
        if (!r) r=mdi_sync(s,fd);
        close(fd);
        if (r) return r<0 ? r : 0;
    }
    p->device=node->device; p->inode=node->inode; p->child_mtime=st.st_mtim;
    p->mode=node->mode; p->kind=node->kind; p->uid=node->uid; p->gid=node->gid;
    return 1;
}
/* No entry in a batch can be another's ancestor: a surviving catalogue
 * child excludes its parent. Bound both work in memory and crash recovery. */
static int collect(struct md_inode_store *s,sqlite3_stmt *q,struct mdi_publication_entry *batch,
        size_t *count,const char *first,const char *last,char *cursor) {
    int r=mdi_bind_id(q,1,first);
    if (!r) r=mdi_bind_id(q,2,last);
    if (!r) r=mdi_bind_id(q,3,cursor ? cursor : MDI_ROOT);
    while (!r && *count<MDI_PUBLICATION_BATCH) {
        int step=mdi_step(s,q);
        if (step==SQLITE_DONE) break;
        if (step!=SQLITE_ROW) { r=mdi_sql_failure(step); break; }
        struct mdi_publication_entry *p=batch+*count;
        int eligible=candidate(s,q,p);
        if (eligible<0) { r=eligible; break; }
        if (cursor) strcpy(cursor,p->object);
        *count+=eligible;
    }
    return mdi_query_release(q,r);
}
static int compact_candidates(struct md_inode_store *s,sqlite3_stmt *q) {
    char cursor[33],last[33];
    int r=mdi_leaf_id(s->volume,0,MDI_ROOT,cursor);
    if (!r) r=mdi_leaf_id(s->volume,UINT64_MAX,MDI_ROOT,last);
    struct mdi_publication_entry *batch=calloc(MDI_PUBLICATION_BATCH,sizeof(*batch));
    if (!batch) return -ENOMEM;
    while (!r) {
        size_t count=0;
        r=collect(s,q,batch,&count,cursor,last,cursor);
        if (!count) break;
        while (!r && count) {
            r=mdi_publication_compact(s,batch,count);
            /* A parent becomes eligible only after its last catalogue child
             * moves. Reconsider each affected parent once, even if its ID
             * preceded the scan cursor. Fold the next frontier in place. */
            size_t next=0;
            for (size_t i=0;!r && i<count;) {
                char parent[33];
                strcpy(parent,batch[i].parent);
                do ++i; while (i<count && !strcmp(batch[i].parent,parent));
                r=collect(s,q,batch,&next,parent,parent,NULL);
            }
            count=next;
        }
    }
    free(batch);
    return r;
}
int md_inode_store_compact(struct md_inode_store *s) {
    if (!s->exclusive) return -EBUSY;
    if (!s->native_files || s->readonly) return 0;
    int r=mdi_begin(s,0);
    if (r) return r;
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,candidates,&q);
    if (!r) r=mdi_sql(s,"PRAGMA synchronous=FULL");
    if (!r) r=compact_candidates(s,q);
    sqlite3_finalize(q);
    int restore=mdi_sql(s,"PRAGMA synchronous=NORMAL");
    return mdi_finish(s,r ? r : restore);
}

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

static int discard_leaf(int fd,const char *name,const struct stat *st,size_t length,void *unused) {
    (void)length; (void)unused;
    int dir=S_ISDIR(st->st_mode);
    if (!dir && ((!S_ISREG(st->st_mode) && !S_ISLNK(st->st_mode)) || st->st_nlink!=1)) return -EIO;
    return unlinkat(fd,name,dir ? AT_REMOVEDIR : 0) ? -errno : 0;
}
static int discard_leaves(int objects,const char *name) {
    if (!unlinkat(objects,name,AT_REMOVEDIR)) return 0;
    if (errno!=ENOTEMPTY && errno!=EEXIST) return -errno;
    int ref=openat(objects,name,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (ref<0) return -errno;
    struct stat pinned;
    int r=fstat(ref,&pinned) ? -errno : md_private_directory_writable(ref,pinned.st_mode);
    if (!r) r=md_directory_walk(ref,discard_leaf,NULL);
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
/* Both copy-up and native births use these private regular files. Only
 * exclusive maintenance can establish that no publisher is still active. */
struct stage_sweep { unsigned count; int discard; };
static int private_stage(int root,const char *name,void *data) {
    if (!md_stage_name(name,MDI_STAGE_PREFIX)) return 0;
    struct stat st;
    if (fstatat(root,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (!S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_uid!=getuid()) return 0;
    struct stage_sweep *sweep=data;
    if (sweep->discard && unlinkat(root,name,0)) return -errno;
    ++sweep->count;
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
    struct stage_sweep stages={.discard=1};
    if (!r) r=md_directory_each(s->lifetime->root,private_stage,&stages);
    if (!r && stages.count) r=mdi_sync(s,s->lifetime->root);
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
    struct stage_sweep stages={0};
    if (!r) r=md_directory_each(s->lifetime->root,private_stage,&stages);
    if (!r) audit->untracked+=stages.count;
    return mdi_finish(s,r);
}
#endif
