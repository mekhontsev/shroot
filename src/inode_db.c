#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_watch.h"
#include "inode_view.h"
#include "inode_overlay.h"
#include "storage_database.h"
#include "inode_schema.h"
#include "inode_publication.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "host_open.h"
#include "host_random.h"
#include "private_tree.h"
#include <linux/fs.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

int mdi_sql_error(int rc) {
    return md_database_result(rc);
}
int mdi_sql(struct md_inode_store *s, const char *text) {
    mdi_cache_invalidate(s);
    struct md_cost *cost = s->statistics ? &s->statistics->transaction : NULL;
    int64_t begin = md_cost_begin(cost);
    int result = md_database_error(s->db, sqlite3_exec(s->db, text, NULL, NULL, NULL));
    md_cost_end(cost, begin); return result;
}
int mdi_sql_failure(int rc) {
    int error = mdi_sql_error(rc);
    return error ? error : -EIO;
}
int mdi_prepare(struct md_inode_store *s, const char *text, sqlite3_stmt **out) {
    struct md_cost *cost = s->statistics ? &s->statistics->prepare : NULL;
    int64_t begin = md_cost_begin(cost);
    int result = md_database_error(s->db, sqlite3_prepare_v2(s->db, text, -1, out, NULL));
    md_cost_end(cost, begin); return result;
}
int mdi_step(struct md_inode_store *s, sqlite3_stmt *q) {
    struct md_cost *cost = s->statistics ? &s->statistics->step : NULL;
    uint64_t before=cost ? cost->nanoseconds : 0;
    int64_t begin = md_cost_begin(cost);
    int result = md_database_step(q);
    md_cost_end(cost, begin);
    if (s->statistics) {
        struct md_cost *kind=q==s->queries[MDI_DATA_VERSION] ? &s->statistics->version
            : q==s->queries[MDI_FD] ? &s->statistics->descriptor
            : q==s->queries[MDI_DIRECTORY_NAME] || q==s->queries[MDI_FILE_PATH] ? &s->statistics->path : NULL;
        if (kind) { ++kind->calls; kind->nanoseconds+=cost->nanoseconds-before; }
    }
    return result;
}
void md_inode_measure(struct md_inode_store *s, struct md_inode_statistics *statistics) {
    s->statistics = statistics;
}
static int name_component(const char *name,size_t n) {
    return !(name[0]=='.' && (n==1 || (n==2 && name[1]=='.'))) && !memchr(name,'/',n);
}
int mdi_name_valid(const char *name) {
    if (!name) return -EFAULT;
    size_t n = strnlen(name, NAME_MAX+1);
    if (!n) return -ENOENT;
    if (n > NAME_MAX) return -ENAMETOOLONG;
    return name_component(name,n) ? 0 : -EINVAL;
}
int mdi_borrow_name(sqlite3_stmt *q,int column,const char **out) {
    const char *name=sqlite3_column_blob(q,column);
    int n=sqlite3_column_bytes(q,column);
    if (!name || n<1 || n>NAME_MAX || memchr(name,0,(size_t)n) || !name_component(name,(size_t)n)) return -EIO;
    *out=name;
    return n;
}
int mdi_read_name(sqlite3_stmt *q,int column,char out[NAME_MAX+1]) {
    const char *name;
    int n=mdi_borrow_name(q,column,&name);
    if (n<0) return n;
    memcpy(out,name,(size_t)n);
    out[n]=0;
    return 0;
}
int mdi_bind_name(sqlite3_stmt *q, int slot, const char *name) {
    return mdi_sql_error(sqlite3_bind_blob(q, slot, name, (int)strlen(name), SQLITE_TRANSIENT));
}
int mdi_bind_id(sqlite3_stmt *q, int slot, const char *id) {
    return mdi_sql_error(sqlite3_bind_text(q, slot, id, -1, SQLITE_TRANSIENT));
}
static int acquire_lock(struct md_inode_store *s) {
    if (s->locked) return -EDEADLK;
    if (flock(s->objects, LOCK_EX | LOCK_NB)) {
        if (errno != EWOULDBLOCK) return -errno;
#ifdef MD_INODE_TESTING
        if (s->observe) s->observe(MD_STORE_CONTENDED, s->context);
#endif
        /* EVENT_WAIT: another store operation releases its kernel lock (also on
         * owner death). Signal interruption fails before BEGIN, never replays IO.
         * Client RPC deadlines remain cancellation bounds on observation only. */
        if (flock(s->objects, LOCK_EX)) return -errno;
    }
    s->locked = 1;
    return 0;
}
static int store_lock(struct md_inode_store *s) {
    struct md_cost *cost = s->statistics ? &s->statistics->lock : NULL;
    int64_t begin = md_cost_begin(cost);
    int result = acquire_lock(s);
    md_cost_end(cost, begin); return result;
}
static int store_unlock(struct md_inode_store *s, int result) {
    if (s->locked) {
        if (flock(s->objects, LOCK_UN)) return result ? result : -errno;
        s->locked = 0;
    }
    return result;
}
static int transaction(struct md_inode_store *s, enum mdi_query slot) {
    struct md_cost *cost = s->statistics ? &s->statistics->transaction : NULL;
    int64_t begin = md_cost_begin(cost);
    struct md_cost *commit = s->statistics && slot == MDI_COMMIT ? &s->statistics->commit : NULL;
    int64_t commit_begin = md_cost_begin(commit);
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, slot, &q);
    if (!r) { int rc = mdi_step(s, q); r = rc == SQLITE_DONE ? 0 : mdi_sql_failure(rc); }
    r = mdi_query_release(q, r);
    md_cost_end(commit, commit_begin);
    md_cost_end(cost, begin);
    return r;
}
int mdi_watch_present(struct md_inode_store *s) {
    if (!flock(s->watch_presence,LOCK_EX|LOCK_NB))
        return flock(s->watch_presence,LOCK_UN) ? -errno : 0;
    return errno==EWOULDBLOCK ? 1 : -errno;
}
static int watch_writes(struct md_inode_store *s) {
    int present=mdi_watch_present(s);
    if (present<0) return present;
    s->recording=present;
    return 0;
}
static int admit_write(struct md_inode_store *s,const struct mdi_node *backing) {
    int r=mdi_mutation(s);
    if (r || s->write_transaction) return r;
    /* Native attributes and their events belong to the kernel. A private
     * catalogue body only needs SQL for event delivery. The gate excludes
     * new observers until the physical operation completes. */
    if (backing && backing->native) return 0;
    r=watch_writes(s);
    if (r || (backing && !backing->shared && !s->overlay && !s->recording)) return r;
    mdi_directory_checks_reset(s);
    if (sqlite3_get_autocommit(s->db)) r=transaction(s,MDI_BEGIN_WRITE);
    if (!r) {
        s->write_transaction=1; s->read_depth=0;
        if (s->statistics) ++s->statistics->write_admissions;
    }
    return r;
}
int mdi_write(struct md_inode_store *s) { return admit_write(s,NULL); }
int mdi_backing_write(struct md_inode_store *s,const struct mdi_node *node) {
    return admit_write(s,node);
}
static void begin_read(struct md_inode_store *s) {
    s->recording=0; s->event_sequence=0; s->read_depth=1;
    s->operation_changes=sqlite3_total_changes64(s->db);
}
static int begin(struct md_inode_store *s,int write,int runtime) {
    if (write && !runtime && (s->readonly || s->mount_readonly)) return -EROFS;
    if (s->read_depth) {
        if (write) return -EDEADLK;
        ++s->read_depth; return 0;
    }
    if (s->write_transaction) return -EDEADLK;
    /* A retained gate already validated this catalogue. Start a fresh operation
     * without repeating admission; promotion still owns its transaction. */
    int retained=mdi_window_retained(s);
    if (retained && !write && s->cache_checked==1
            && s->super_checked && s->super_version==s->locked_version
            && !mdi_publication_pending(s)) {
        begin_read(s); return 0;
    }
    int r = retained ? 0 : store_lock(s);
    if (r) return r;
    if (!retained || write) mdi_directory_checks_reset(s);
    if (mdi_publication_pending(s)) {
        r=mdi_publication_recover(s);
        if (r) return retained ? r : store_unlock(s,r);
    }
    s->recording = 0;
    s->event_sequence=0;
    s->write_transaction=!!write;
    if (!retained) s->cache_checked=0;
    if (write) r=watch_writes(s);
    /* The store lock serializes all catalogue owners. Read-only scopes need
     * no SQLite transaction; promotion admits one before the first write. */
    if (!r && write) r=transaction(s,MDI_BEGIN_WRITE);
    if (!r && write && s->statistics) ++s->statistics->write_admissions;
    if (!r) {
        if (!retained) {
            sqlite3_stmt *query=NULL;
            r=mdi_query_acquire(s,MDI_DATA_VERSION,&query);
            if (!r) {
                int rc=mdi_step(s,query);
                if (rc!=SQLITE_ROW) r=mdi_sql_failure(rc);
            }
            if (!r) s->locked_version=sqlite3_column_int64(query,0);
            r=mdi_query_release(query,r);
        }
        /* The gate, not an individual read call, validates cached catalogue
         * rows. Writes and rollback still invalidate through the row hooks. */
        if (!r && (write || s->cache_checked!=1)) mdi_cache_snapshot(s,s->locked_version);
        if (!r) r=mdi_super_refresh(s,s->locked_version);
        if (!r && write && !runtime && s->super_readonly) r=-EROFS;
        if (r) { if (!sqlite3_get_autocommit(s->db)) transaction(s,MDI_ROLLBACK); }
        else {
            if (!write) begin_read(s);
            else s->operation_changes=sqlite3_total_changes64(s->db);
        }
    }
    if (r) {
        s->read_depth=s->write_transaction=s->cache_checked=0;
        return retained ? r : store_unlock(s,r);
    }
    return 0;
}
int mdi_begin(struct md_inode_store *s,int write) { return begin(s,write,0); }
int mdi_runtime_begin(struct md_inode_store *s) { return begin(s,1,1); }
int md_inode_read_scope_begin(void *store) { return mdi_begin(store,0); }
int md_inode_read_scope_end(void *store) { return mdi_finish(store,0); }
int md_inode_operation_window_begin(void *store) {
    struct md_inode_store *s=store;
    if (s->locked || s->operation_window) return -EDEADLK;
    int r=mdi_begin(s,0);
    if (!r) { s->read_depth=0; s->operation_window=1; md_inode_store_retain(s); }
    return r;
}
int md_inode_operation_window_end(void *store) {
    struct md_inode_store *s=store;
    if (!s->operation_window || (!s->locked && !s->operation_window_paused)) return -EINVAL;
    if (s->read_depth || s->write_transaction || !sqlite3_get_autocommit(s->db)) return -EBUSY;
    s->operation_window=s->operation_window_paused=0; s->cache_checked=0;
    int r=store_unlock(s,0);
    md_inode_store_close(s);
    return r;
}
int md_inode_operation_window_pause(struct md_inode_store *s) {
    if (!mdi_window_retained(s)) return 0;
    if (s->read_depth || s->write_transaction || !sqlite3_get_autocommit(s->db)) return -EBUSY;
    /* The executor retains the lifetime until its normal window end. Foreign
     * providers use ordinary scopes; no store gate crosses their acquisition. */
    int r=store_unlock(s,0);
    if (!r) { s->operation_window_paused=1; s->cache_checked=0; }
    return r;
}
static void rolled_back(void *context) {
    struct md_inode_store *s=context;
    if (s->source_updates) mdi_sources_finish(s,0);
    mdi_cache_rolled_back(s);
}
static int finish(struct md_inode_store *s, int result, int *committed) {
    if (s->removed_parents) mdi_leaf_release_parents(s);
    if (s->read_depth) {
        if (--s->read_depth) return result;
        if (mdi_window_retained(s) && !s->event_sequence && !s->sync_requested
                && sqlite3_get_autocommit(s->db)) {
            if (!result && committed) *committed=1;
            return result;
        }
    }
    if (!mdi_window_retained(s)) s->cache_checked=0;
    if (!result && s->write_transaction && s->overlay) result=mdi_overlay_flush(s);
    if (!result && !sqlite3_get_autocommit(s->db)) result = transaction(s, MDI_COMMIT);
    if (result && !sqlite3_get_autocommit(s->db)) transaction(s, MDI_ROLLBACK);
    if (s->source_updates) mdi_sources_finish(s,!result);
    if (!result && committed) *committed=1;
    if (!result) result=mdi_events_committed(s);
    if (!result && s->sync_requested) result=mdi_checkpoint(s);
    s->sync_requested=0;
    s->write_transaction=0;
    return mdi_window_retained(s) ? result : store_unlock(s, result);
}
int mdi_finish(struct md_inode_store *s,int result) { return finish(s,result,NULL); }
#ifndef MD_INODE_TESTING
enum { MD_OBJECT_SYNCED, MD_NAMESPACE_STAGED, MD_NAMESPACE_COMMITTED };
#endif
static int checkpoint(struct md_inode_store *s, int point) {
#ifdef MD_INODE_TESTING
    if (s->observe) {
        /* Spill uncommitted pages before the deterministic kill point. */
        if (point == MD_NAMESPACE_STAGED) {
            int r = mdi_sql_error(sqlite3_db_cacheflush(s->db));
            if (r) return r;
        }
        s->observe(point, s->context);
    }
#else
    (void)s; (void)point;
#endif
    return 0;
}
int mdi_commit_owned(struct md_inode_store *s,int r,int *committed) {
    if (committed) *committed=0;
    if (!r) r = checkpoint(s, MD_NAMESPACE_STAGED);
    r = finish(s, r, committed);
    if (!r) r = checkpoint(s, MD_NAMESPACE_COMMITTED);
    return r;
}
int mdi_commit(struct md_inode_store *s,int r) { return mdi_commit_owned(s,r,NULL); }
int mdi_read_id(sqlite3_stmt *q, int column, char out[33]) {
    const char *value = (const char *)sqlite3_column_text(q, column);
    if (sqlite3_column_bytes(q,column)!=32 || !md_hex_id_field(value)) return -EIO;
    memcpy(out, value, 33);
    return 0;
}
int mdi_column_node(struct md_inode_store *s,sqlite3_stmt *q,int column,struct mdi_node *node) {
    char id[33];
    int r=mdi_read_id(q,column,id);
    return r ? r : mdi_node(s,id,node);
}
static int read_node(struct md_inode_store *s, sqlite3_stmt *q, struct mdi_node *node) {
    int rc = mdi_step(s, q);
    if (rc != SQLITE_ROW) return rc == SQLITE_DONE ? -ENOENT : mdi_sql_failure(rc);
    struct mdi_node value = {0};
    int r = mdi_read_id(q, 0, value.id);
    value.kind = (mode_t)sqlite3_column_int(q, 1);
    dev_t label=(dev_t)sqlite3_column_int64(q,2);
    if (!r) r=mdi_volume_live(s,label,&value.device);
    value.inode = (ino_t)sqlite3_column_int64(q, 3);
    if (!r && value.kind == S_IFDIR) r = mdi_read_id(q, 4, value.parent);
    if (!r) r = mdi_read_id(q, 7, value.backing);
    if (!r) r = mdi_read_id(q,16,value.scope);
    value.shared = sqlite3_column_int(q, 8);
    value.logical_inode = (ino_t)sqlite3_column_int64(q, 9);
    value.logical_device = (dev_t)sqlite3_column_int64(q, 11);
    value.source = sqlite3_column_int(q, 10);
    if (!value.source && label!=s->volume) r=-EIO;
    value.mode = sqlite3_column_int(q, 12);
    value.uid = (uint32_t)sqlite3_column_int64(q, 13);
    value.gid = (uint32_t)sqlite3_column_int64(q, 14);
    value.acl_mask = (unsigned)sqlite3_column_int(q, 15);
    value.rdev = (dev_t)sqlite3_column_int64(q, 17);
    if (value.source < 0 || value.source >= MDI_SOURCES) r = -EIO;
    if (!r && !mdi_backing_kind(value.kind)) r=-EIO;
    sqlite3_int64 names = sqlite3_column_int64(q, 5), children = sqlite3_column_int64(q, 6);
    if (names < 0 || children < 0 || children > INT64_MAX - 2) r = -EIO;
    value.attached = names != 0 || (value.kind==S_IFDIR && !strcmp(value.id,value.parent));
    value.links = value.kind == S_IFDIR ? (value.attached ? (nlink_t)children + 2 : 0) : (nlink_t)names;
    if (!r) *node = value;
    return r;
}
#define NODE_COLUMNS "o.object,o.kind,o.device,o.inode,o.parent,o.name_count,o.directory_count,o.backing,o.shared,o.logical_inode,o.source,o.logical_device,o.mode,o.uid,o.gid,o.acl_mask,o.scope,o.rdev"
int mdi_visit_nodes(struct md_inode_store *s,
        int (*visit)(struct md_inode_store *,const struct mdi_node *,void *),void *context) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT " NODE_COLUMNS " FROM objects o",&q);
    while (!r) {
        struct mdi_node node;
        r=read_node(s,q,&node);
        if (r==-ENOENT) { r=0; break; }
        if (!r) r=visit(s,&node,context);
    }
    sqlite3_finalize(q);
    return r;
}
int mdi_query_acquire(struct md_inode_store *s, enum mdi_query slot, sqlite3_stmt **out) {
    /* Namespace and virtual ownership share one transaction snapshot. Sizes
     * and data timestamps remain properties of the native open description. */
    static const char *const sql[MDI_QUERY_COUNT] = {
        [MDI_NODE] = "SELECT " NODE_COLUMNS " FROM objects o WHERE o.object=?1",
        [MDI_FD] = "SELECT " NODE_COLUMNS " FROM objects o JOIN backings b ON b.object=o.object "
            "WHERE b.device=?1 AND b.inode=?2 AND b.scope=?3",
        [MDI_LOOKUP] = "SELECT " NODE_COLUMNS " FROM objects o "
            "JOIN names n ON n.object=o.object WHERE n.parent=?1 AND n.name=?2",
        /* A directory has one incoming name. A parent-index range is also a
         * SEARCH to SQLite, but scans every sibling on large directory trees. */
        [MDI_DIRECTORY_NAME] = "SELECT name FROM names INDEXED BY names_object WHERE parent=?1 AND object=?2",
        [MDI_READDIR] = ("SELECT n.cookie,n.name,o.logical_inode,o.kind,n.object FROM names n JOIN objects o ON o.object=n.object "
            "WHERE n.parent=?1 AND n.cookie>?2 ORDER BY n.cookie"),
        [MDI_BEGIN_WRITE] = "BEGIN IMMEDIATE",
        [MDI_COMMIT] = "COMMIT", [MDI_ROLLBACK] = "ROLLBACK",
        [MDI_EVENT] = "INSERT INTO events(parent,object,name,mask,cookie) VALUES(?1,?2,?3,?4,?5)",
        [MDI_EVENT_TRIM] = "DELETE FROM events WHERE sequence<=?1-65536",
        [MDI_EVENT_END] = "SELECT coalesce(max(sequence),0) FROM events",
        [MDI_EVENT_SCAN] = "SELECT sequence,parent,object,name,mask,cookie FROM events WHERE sequence>?1 ORDER BY sequence",
        [MDI_EVENT_BIRTH] = "SELECT sequence FROM events WHERE object=?1 AND sequence>?2 AND (mask&256)!=0 ORDER BY sequence LIMIT 1",
        [MDI_EVENT_NAMES] = "SELECT n.parent,n.name FROM names n JOIN backings b ON b.object=n.object WHERE b.backing=?1 AND b.source=?2 AND b.scope=?3",
        [MDI_BACKING_OBJECT] = "SELECT b.object,o.kind FROM backings b JOIN objects o ON o.object=b.object "
            "WHERE b.backing=?1 AND b.source=?2 AND b.scope=?3",
        [MDI_FILE_PATH] = "SELECT parent,name,ambiguous FROM file_paths WHERE object=?1",
        [MDI_CHANNEL] = "SELECT channel,source FROM inode_channels WHERE object=?1",
        [MDI_FIFO_DESCRIPTOR] = "SELECT c.object,p.owner FROM fifo_pins p JOIN inode_channels c ON c.channel=p.channel "
            "WHERE p.device=?1 AND p.inode=?2 AND c.scope=?3",
        [MDI_DENTRY_CAPTURE] = "SELECT d.id FROM names n JOIN dentry_paths d ON d.cookie=n.cookie "
            "WHERE n.parent=?1 AND n.name=?2 AND n.object=?3",
        [MDI_DENTRY_PATH] = "SELECT parent,name,cookie IS NULL FROM dentry_paths WHERE id=?1 AND object=?2",
        [MDI_DENTRY_BIRTH] = "SELECT parent,name,cookie IS NULL FROM dentry_paths WHERE object=?2 ORDER BY id LIMIT 1",
        [MDI_ACL] = "SELECT value FROM inode_acls WHERE object=?1 AND type=?2",
        [MDI_ACL_SET] = "INSERT INTO inode_acls VALUES(?1,?2,?3) ON CONFLICT(object,type) DO UPDATE SET value=excluded.value",
        [MDI_ACL_REMOVE] = "DELETE FROM inode_acls WHERE object=?1 AND type=?2",
        [MDI_CAP_GET] = "SELECT value FROM file_capabilities WHERE object=?1",
        [MDI_CAP_SET] = "INSERT OR REPLACE INTO file_capabilities VALUES(?1,?2)",
        [MDI_CAP_REMOVE] = "DELETE FROM file_capabilities WHERE object=?1",
        [MDI_STORED_ATTRIBUTES] = "SELECT type,value FROM inode_acls WHERE object=?1 "
            "UNION ALL SELECT 4,value FROM file_capabilities WHERE object=?1",
        [MDI_XATTR_NAMES] = "SELECT name,value IS NOT NULL FROM inode_xattrs WHERE object=?1",
        [MDI_XATTR_VALUES] = "SELECT name,value FROM inode_xattrs WHERE object=?1",
        [MDI_XATTR_CLEAR] = "DELETE FROM inode_xattrs WHERE object=?1",
        [MDI_XATTR_GET] = "SELECT value FROM inode_xattrs WHERE object=?1 AND name=?2",
        [MDI_XATTR_SET] = "INSERT INTO inode_xattrs(object,name,value) VALUES(?1,?2,?3) "
            "ON CONFLICT(object,name) DO UPDATE SET value=excluded.value",
        [MDI_DETACHED_XATTR_GET] = "SELECT value FROM detached_xattrs WHERE identity=?1 AND name=?2",
        [MDI_DETACHED_XATTR_SET] = "INSERT INTO detached_xattrs(identity,name,value) VALUES(?1,?2,?3) "
            "ON CONFLICT(identity,name) DO UPDATE SET value=excluded.value",
        [MDI_DETACHED_XATTR_NAMES] = "SELECT name,value IS NOT NULL FROM detached_xattrs WHERE identity=?1",
        [MDI_OVERLAY_LINK] = "SELECT upper,lower FROM overlay_links WHERE object=?1",
        [MDI_OVERLAY_NATIVE_NAME] = "SELECT 1 FROM overlay_links l JOIN objects u ON u.object=l.upper "
            "WHERE l.object=?1 AND u.backing=?2 AND u.source=0 "
            "AND NOT EXISTS(SELECT 1 FROM overlay_lower_names WHERE parent=?1 AND name=?3) "
            "AND NOT EXISTS(SELECT 1 FROM names WHERE parent=u.object AND name=?3)",
        [MDI_DATA_VERSION] = "PRAGMA main.data_version",
        [MDI_SUPER_READONLY] = "SELECT coalesce((SELECT value FROM properties WHERE key='runtime_readonly/'||?1),0)",
        [MDI_OVERLAY_READONLY] = "SELECT coalesce(max(value),0) FROM properties WHERE key IN "
            "('runtime_readonly/'||?1,(SELECT 'runtime_readonly/'||o.scope FROM inode_views v "
            "JOIN objects o ON o.object=v.upper WHERE v.scope=?1))",
        [MDI_ADD_NAME] = "INSERT INTO names(parent,name,object) VALUES(?1,?2,?3)",
        [MDI_DELETE_NAME] = "DELETE FROM names WHERE parent=?1 AND name=?2",
        [MDI_RETAIN_DIRECTORY_NAME] = "INSERT INTO file_paths(parent,name,object,ambiguous) VALUES(?1,?2,?3,0) "
            "ON CONFLICT(object) DO UPDATE SET parent=excluded.parent,name=excluded.name",
        [MDI_REPARENT] = "UPDATE objects SET parent=?1 WHERE object=?2",
        [MDI_EMPTY] = "SELECT NOT EXISTS(SELECT 1 FROM names WHERE parent=?1)",
        [MDI_CREATE_OBJECT] = "INSERT INTO objects(object,kind,device,inode,parent,backing,logical_inode,logical_device,mode,uid,gid,scope) "
            "VALUES(?1,?2,?3,?4,?5,?1,?4,?3,?6,?7,?8,?9)",
        [MDI_IMPORT_SHARED] = "INSERT INTO objects(object,kind,device,inode,backing,shared,source,logical_inode,logical_device,scope) "
            "VALUES(?1,32768,?2,?3,?4,1,?5,?3,?2,?6)",
        [MDI_BIND_BODY] = "UPDATE objects SET backing=?1,device=?2,inode=?3,shared=0,source=0 WHERE object=?4",
        [MDI_METADATA] = "UPDATE objects SET uid=?1,gid=?2,mode=?3 WHERE object=?4 "
            "AND (uid!=?1 OR gid!=?2 OR mode!=?3)",
        [MDI_RESERVE_FIRST] = "SELECT backing FROM allocation_reserve ORDER BY backing LIMIT 1",
        [MDI_RESERVE_ADD] = "INSERT INTO allocation_reserve(backing) VALUES(?1)",
        /* Reserve names are store-wide. A live or historical backing in
         * any scope precludes reuse, even if its own name has disappeared. */
        [MDI_RESERVE_TAKE] = "DELETE FROM allocation_reserve WHERE backing=?1 AND NOT EXISTS("
            "SELECT 1 FROM backings WHERE device=?2 AND inode=?3)"
    };
#undef NODE_COLUMNS
    int result = 0;
    if (!s->queries[slot]) result = mdi_prepare(s, sql[slot], &s->queries[slot]);
    else if (s->statistics) s->statistics->query_reuses++;
    if (!result && (slot==MDI_FD || slot==MDI_EVENT_NAMES || slot==MDI_BACKING_OBJECT))
        result=mdi_sql_error(sqlite3_bind_text(s->queries[slot],3,s->lifetime->scope,32,SQLITE_STATIC));
    if (!result) *out = s->queries[slot];
    return result;
}
int mdi_query_release(sqlite3_stmt *q, int result) {
    if (!q) return result;
    /* Statement reuse never retains bindings or a read snapshot. */
    int reset = mdi_sql_error(sqlite3_reset(q));
    int clear = mdi_sql_error(sqlite3_clear_bindings(q));
    return result ? result : reset ? reset : clear;
}
static int read_empty(struct md_inode_store *s,const struct mdi_cache_key *key) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_EMPTY,&q);
    if (!r) r=mdi_bind_id(q,1,key->id);
    if (!r) {
        int rc=mdi_step(s,q);
        r=rc==SQLITE_ROW ? sqlite3_column_int(q,0) : mdi_sql_failure(rc);
    }
    r=mdi_query_release(q,r);
    if (r>=0) mdi_cache_put(s,key,NULL,r ? -ENOENT : 0);
    return r;
}
static int catalogue_empty(struct md_inode_store *s,const char *parent) {
    const struct mdi_cache_key key={.query=MDI_EMPTY,.id=parent};
    int cached;
    return mdi_cache_get(s,&key,NULL,&cached) ? cached==-ENOENT : read_empty(s,&key);
}
static int select_node(struct md_inode_store *s,const struct mdi_cache_key *key,struct mdi_node *node) {
    int cached;
    if (mdi_cache_get(s,key,node,&cached)) return cached;
    const struct mdi_cache_key empty={.query=MDI_EMPTY,.id=key->id};
    int check_empty=key->query==MDI_LOOKUP && s->native_files;
    int known=check_empty && mdi_cache_get(s,&empty,NULL,&cached);
    if (known && cached==-ENOENT) return -ENOENT;

    /* Keys may be borrowed from the output node. Publish the exact query
     * before replacing that node, without copying keys on cache hits. */
    struct mdi_node value;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,key->query,&q);
    if (key->query==MDI_FD) {
        dev_t label;
        if (!r && mdi_volume_label(s,key->device,&label)) r=-ENOENT;
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,1,(sqlite3_int64)label));
        if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,(sqlite3_int64)key->inode));
    } else {
        if (!r) r=mdi_bind_id(q,1,key->id);
        if (!r && key->name) r=mdi_bind_name(q,2,key->name);
    }
    if (!r) r=read_node(s,q,&value);
    r=mdi_query_release(q,r);
    if (check_empty && !known) {
        if (!r) mdi_cache_put(s,&empty,NULL,0);
        else if (r==-ENOENT) {
            int absent=read_empty(s,&empty);
            if (absent<0) r=absent;
        }
    }
    mdi_cache_put(s,key,&value,r);
    if (!r) *node=value;
    return r;
}
int mdi_node(struct md_inode_store *s,const char *id,struct mdi_node *node) {
    const struct mdi_cache_key key={.query=MDI_NODE,.id=id};
    return select_node(s,&key,node);
}
int mdi_backing_node(struct md_inode_store *s,struct md_fd_identity id,struct mdi_node *node) {
    const struct mdi_cache_key key={.query=MDI_FD,.device=id.device,.inode=id.inode};
    int r=select_node(s,&key,node);
    return r==-ENOENT ? -EXDEV : r;
}
int mdi_descriptor_node(struct md_inode_store *s,const struct stat *st,struct mdi_node *node) {
    if (S_ISFIFO(st->st_mode)) return mdi_fifo_descriptor(s,st,node);
    return mdi_backing_node(s,md_fd_identity(st),node);
}
int mdi_catalogue_lookup(struct md_inode_store *s,const char *parent,const char *name,struct mdi_node *node) {
    const struct mdi_cache_key key={.query=MDI_LOOKUP,.id=parent,.name=name};
    return select_node(s,&key,node);
}
int mdi_lookup(struct md_inode_store *s,const struct mdi_node *parent,const char *name,struct mdi_node *node,struct stat *attributes,struct mdi_path_pin *pin) {
    int r=parent->native ? -ENOENT : mdi_catalogue_lookup(s,parent->id,name,node);
    if (r==-ENOENT) return mdi_leaf_lookup(s,parent,name,node,attributes,pin);
    return !r && attributes ? mdi_stat(s,node,attributes) : r;
}
static int write_name(struct md_inode_store *s,enum mdi_query query,
        const char *parent,const char *name,const char *object) {
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, query, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_name(q, 2, name);
    if (!r) r = mdi_bind_id(q, 3, object);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    return mdi_query_release(q,r);
}
int mdi_add_name(struct md_inode_store *s, const char *parent, const char *name, const char *object) {
    return write_name(s,MDI_ADD_NAME,parent,name,object);
}
int mdi_delete_name(struct md_inode_store *s, const char *parent, const char *name) {
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_DELETE_NAME, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_name(q, 2, name);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    if (!r && !sqlite3_changes(s->db)) r = -ENOENT;
    return mdi_query_release(q,r);
}
int mdi_unlink_name(struct md_inode_store *s,const struct mdi_location *loc) {
    int r=mdi_delete_name(s,loc->parent.id,loc->name);
    /* A directory has one name. Keep its final spelling only on removal,
     * never on open or while moving an entry between live parents. */
    if (!r && loc->node.kind==S_IFDIR)
        r=write_name(s,MDI_RETAIN_DIRECTORY_NAME,loc->parent.id,loc->name,loc->node.id);
    return r;
}
int mdi_reparent(struct md_inode_store *s, const struct mdi_node *node, const char *parent) {
    if (node->kind != S_IFDIR) return 0;
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_REPARENT, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_id(q, 2, node->id);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    return mdi_query_release(q,r);
}
static int not_empty(const char *name,void *context) { (void)name; (void)context; return 1; }
int mdi_empty(struct md_inode_store *s, const struct mdi_node *node) {
    int r=catalogue_empty(s,node->id);
    if (r==1) { int native=mdi_publication_scan(s,node,not_empty,NULL); r=native<0 ? native : !native; }
    return r;
}
int mdi_register_object(struct md_inode_store *s,const char *id,mode_t kind,int mode,
        uint32_t uid,uint32_t gid,const struct stat *st,const char *parent,const char *scope,struct mdi_node *node) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_CREATE_OBJECT,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,(int)kind));
    if (!r && st->st_dev!=s->lifetime->device) r=-EXDEV;
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,3,(sqlite3_int64)s->volume));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,4,(sqlite3_int64)st->st_ino));
    if (!r) r=kind==S_IFDIR && parent ? mdi_bind_id(q,5,parent) : mdi_sql_error(sqlite3_bind_null(q,5));
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,6,mode));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,7,uid));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,8,gid));
    if (!r) r=mdi_bind_id(q,9,scope);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    r=mdi_query_release(q,r);
    return r ? r : mdi_node(s,id,node);
}
static int make_unopened(struct md_inode_store *s,const char *id,mode_t mode,struct stat *st) {
    char stage[33];
    int r=s->recording ? mdi_random_id(stage) : 0;
    if (r) return r;
    if (!s->recording) memcpy(stage,id,33);
    int data=openat(s->objects,stage,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,mode);
    if (data<0) return -errno;
    r=fstat(data,st) ? -errno : mdi_sync(s,data);
    if (close(data) && !r) r=-errno;
    /* Preparation has no catalogue identity. Publish only its final name,
     * under the existing watch gate, without synthesizing a guest data open. */
    if (!r && s->recording) r=md_name_check(s->objects,stage,st);
    if (!r && s->recording) r=mdi_watch_marker(s,"publication-v1.begin");
    if (!r && s->recording) {
        r=(int)md_host_rename(s->objects,stage,s->objects,id,RENAME_NOREPLACE);
        int end=mdi_watch_marker(s,"publication-v1.end");
        if (!r) r=end;
    }
    return r;
}
static int make_object(struct md_inode_store *s, char id[33], mode_t kind, mode_t mode, int flags,
        const char *target, const char *parent, struct mdi_node *node, int *result_fd,
        mdi_fill fill, const void *context,const struct mdi_node *resolved) {
    int unused, *fd=result_fd ? result_fd : &unused;
    mode_t physical=mdi_backing_kind(kind);
    if (!physical || (!result_fd && flags!=O_PATH)) return -EINVAL;
    struct mdi_node lookup;
    if (!resolved && s->identity && parent && strcmp(parent,id)) {
        int r=mdi_node(s,parent,&lookup);
        if (r) return r;
        resolved=&lookup;
    }
    struct mdi_birth_attributes attributes;
    int error=mdi_birth_attributes(s,resolved,kind,mode,&attributes);
    if (error) return error;
    mode=attributes.mode;
    mode_t native = s->identity ? (kind == S_IFDIR ? 0700 : mdi_catalogue_file_mode(mode)) : mode;
    *fd = -1;
    if (kind == S_IFIFO || kind == S_IFCHR || kind == S_IFBLK) native = 0600;
    /* Directory observers can resolve queued native preparation events after
     * commit. Keep their single-open publication path; reserve IO is private
     * only while the store's existing watch-presence gate excludes observers. */
    int reserved=kind==S_IFREG && !(flags&O_PATH) && s->identity && !s->lifetime->temporary && !s->recording;
    if (!reserved && !*id) { int r=mdi_random_id(id); if (r) return r; }
    struct stat st;
    if (reserved) {
        *fd=mdi_reserve_file(s,id,flags,native,&st);
        if (*fd<0) return *fd;
    } else if (physical==S_IFREG) {
        if (flags&O_PATH) {
            int r=make_unopened(s,id,native,&st);
            if (r) return r;
        } else {
            *fd=openat(s->objects,id,O_CREAT|O_EXCL|flags|O_CLOEXEC,native);
            if (*fd<0) return -errno;
            if (fstat(*fd,&st)) return -errno;
        }
    } else if (kind == S_IFDIR) {
        if (mkdirat(s->objects, id, native)) return -errno;
    } else if (symlinkat(target, s->objects, id)) return -errno;
    if (fill) {
        int r=fill(*fd,context);
        if (r) return r;
    }
    int r=0;
    if (*fd>=0) r=mdi_sync(s,*fd);
    if (!r && !reserved) r = mdi_sync(s,s->objects);
    if (!r) r = checkpoint(s, MD_OBJECT_SYNCED);
    if (!r && physical!=S_IFREG) {
        if (fstatat(s->objects,id,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
        else if ((st.st_mode&S_IFMT)!=physical) r=-ESTALE;
    } else if (!r && (flags&O_PATH) && result_fd) {
        *fd=mdi_open_created(s,id,O_PATH,&st);
        if (*fd<0) return *fd;
    } else if (!r) r=md_name_check(s->objects,id,&st);
    if (!r) r=mdi_register_object(s,id,kind,s->identity || kind==S_IFIFO || kind==S_IFCHR
        || kind==S_IFBLK ? (int)(mode&07777) : -1,attributes.uid,attributes.gid,&st,parent,s->lifetime->scope,node);
    if (!r && attributes.inherit) {
        r=mdi_acl_inherit(s,resolved,node,mode);
        if (!r) r=mdi_node(s,id,node);
    }
    return r;
}
int mdi_random_id(char id[33]) {
    int r=md_random_id(id);
    if (r) return r;
    if (!strcmp(id, MDI_ROOT)) return -EEXIST;
    return 0;
}
int mdi_allocate(struct md_inode_store *s, mode_t kind, mode_t mode, int flags, const char *target,
        const char *parent, struct mdi_node *node, int *fd) {
    char id[33]={0};
    return make_object(s, id, kind, mode, flags, target, parent, node, fd, NULL, NULL,NULL);
}
int mdi_allocate_child(struct md_inode_store *s,struct mdi_node *parent,mode_t kind,
        mode_t mode,int flags,const char *target,struct mdi_node *node,int *fd) {
    int r=parent->native ? mdi_leaf_promote(s,parent) : 0;
    if (!r) r=mdi_write(s);
    char id[33]={0};
    return r ? r : make_object(s,id,kind,mode,flags,target,parent->id,node,fd,NULL,NULL,parent);
}
int mdi_allocate_filled(struct md_inode_store *s,const char *parent,struct mdi_node *node,
        mdi_fill fill,const void *context) {
    char id[33]={0};
    int fd=-1;
    int r=make_object(s,id,S_IFREG,0600,O_RDWR,NULL,parent,node,&fd,fill,context,NULL);
    if (fd>=0 && close(fd) && !r) r=-errno;
    return r;
}
int mdi_allocate_root(struct md_inode_store *s, struct mdi_node *node) {
    int fd;
    char id[33]; memcpy(id,s->lifetime->scope,sizeof(id));
    return make_object(s,id,S_IFDIR,0700,0,NULL,s->lifetime->scope,node,&fd,NULL,NULL,NULL);
}
enum store_mode { STORE_OPEN, STORE_CREATE, STORE_INSPECT, STORE_EXCLUSIVE, STORE_PROJECT };
static int catalogue_open(const char *directory,enum store_mode mode,struct md_inode_lifetime **out) {
    if (!directory || directory[0]!='/') return -EINVAL;
    if (mode==STORE_CREATE && mkdir(directory,0700)) return -errno;
    int root=open(directory,O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (root < 0) return -errno;
    /* Maintenance must fail before waiting for a live owner's operation gate. */
    if (mode==STORE_EXCLUSIVE && flock(root,LOCK_EX|LOCK_NB)) {
        int error=errno==EWOULDBLOCK ? -EBUSY : -errno;
        close(root); return error;
    }
    struct stat opened;
    if (fstat(root,&opened) || !opened.st_nlink) { close(root); return -ESTALE; }
    *out=mdi_lifetime_new(root,&opened);
    if (!*out) { close(root); return -ENOMEM; }
    return 0;
}
int mdi_store_properties(struct md_inode_store *s) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT a.value,b.value,c.value FROM properties a,properties b,properties c "
        "WHERE a.key='sealed' AND b.key='tree-owner' AND c.key='file-owner'",&q);
    if (!r) {
        int rc=mdi_step(s,q);
        if (rc!=SQLITE_ROW) r=rc==SQLITE_DONE ? -EIO : mdi_sql_failure(rc);
    }
    if (!r) {
        sqlite3_int64 sealed=sqlite3_column_int64(q,0);
        uint64_t tree=sqlite3_column_int64(q,1),file=sqlite3_column_int64(q,2);
        if ((sealed!=0 && sealed!=1) ||
                (uint32_t)tree==UINT32_MAX || (tree>>32)==UINT32_MAX ||
                (uint32_t)file==UINT32_MAX || (file>>32)==UINT32_MAX) r=-EIO;
        else {
            s->tree_owner=tree;
            s->file_owner=file;
            s->readonly=(int)sealed;
        }
    }
    sqlite3_finalize(q);
    return r;
}
static int store_open(const char *directory,enum store_mode mode,
        struct md_inode_lifetime *retained,struct md_inode_store **out) {
    if (!out) return -EFAULT;
    *out=NULL;
    const int create=mode==STORE_CREATE,exclusive=mode==STORE_EXCLUSIVE;
    const int prepare=mode!=STORE_INSPECT && !retained;
    struct md_inode_store *s = calloc(1, sizeof(*s));
    if (!s) return -ENOMEM;
    s->refs=1;
    s->exclusive=exclusive;
    int r=0;
    if (retained) s->lifetime=md_inode_lifetime_retain(retained);
    else r=catalogue_open(directory,mode,&s->lifetime);
    if (r) { free(s); return r; }
    int root=s->lifetime->root;
    s->volume=s->lifetime->device;
    if (create && mkdirat(root,"objects",0700)) r=-errno;
    s->objects = s->watch_presence = -1;
    if (!r && (s->objects = openat(root, "objects", O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)) < 0) r = -errno;
    /* Host setgid inheritance must stop before the first guest directory.
     * Only guest metadata decides whether future children inherit a group. */
    if (!r && create && fchmod(s->objects,0700)) r=-errno;
    if (!r) r = store_lock(s);
    /* Serialize first-owner admission under the existing store gate. Other
     * openers wait here instead of mistaking cold admission for maintenance.
     * The root lease keeps runtime policy alive across peers and exec. */
    int first=0;
    if (!r && !retained) {
        first=exclusive || !flock(root,LOCK_EX|LOCK_NB);
        if (!first && flock(root,LOCK_SH|LOCK_NB))
            r=errno==EWOULDBLOCK ? -EBUSY : -errno;
        struct stat named;
        if (!r && (lstat(directory,&named) || named.st_dev!=s->lifetime->device
                || named.st_ino!=s->lifetime->inode)) r=-ESTALE;
    }
    if (!r) r = md_database_open(root,"namespace.db",create,&s->db);
    if (!r) sqlite3_rollback_hook(s->db,rolled_back,s);
    if (!r) r = mdi_sql_error(sqlite3_extended_result_codes(s->db, 1));
    if (!r) r = mdi_sql(s, "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF");
    if (!r && !create) r=mdi_schema_admit(s,prepare,first,&mdi_schema_current);
    if (!r) r=mdi_schema_configure(s,create);
    if (!r && create) {
        r = mdi_schema_begin_create(s);
        struct mdi_node node; int fd;
        char id[33]=MDI_ROOT;
        if (!r) r = make_object(s, id, S_IFDIR, 0700, 0, NULL, MDI_ROOT, &node, &fd, NULL, NULL,NULL);
        if (!r) r = mdi_sql(s,"INSERT INTO inode_views(scope,kind) VALUES('" MDI_ROOT "',0)");
        if (!r) r = mdi_sql(s, "COMMIT");
        if (r) mdi_sql(s, "ROLLBACK");
        if (!r) r=mdi_checkpoint(s);
    }
    /* Reject an invalid physical interpretation before recovery can move a body. */
    if (!r) r=mdi_store_properties(s);
    if (!r && (create || prepare)) r=mdi_schema_indexes(s);
    if (!r && !create) r=mdi_volume_open(s);
    if (!r) r=mdi_volume_check_root(s,create || (prepare && first));
    if (!r && mode!=STORE_PROJECT) r=mdi_sources_admit(s,prepare && first);
    /* A new transient store starts with a retained private lifetime. Only
     * existing stores need to establish first ownership via the root lease. */
    if (!r) r=mdi_publication_open(s,mode!=STORE_INSPECT,create || first);
    if (!r && first) r=mdi_sql(s,"DELETE FROM properties WHERE key GLOB 'runtime_readonly/*'");
    if (!r && (s->watch_presence = openat(root, "watch.lock",
            O_RDWR | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT | O_EXCL : 0), 0600)) < 0) r = -errno;
    if (!r && create) r = mdi_sync(s,root);
    if (!r) r = md_inode_view_validate(s);
    if (!r && mode!=STORE_PROJECT) r=mdi_overlay_writer_open(s);
    if (!r && mode!=STORE_INSPECT && mode!=STORE_PROJECT) mdi_leaf_admit(s);
    if (!r && first && !exclusive && flock(root,LOCK_SH|LOCK_NB)) r=-errno;
    r = store_unlock(s, r);
    if (!r && exclusive) r=mdi_views_maintain(s);
    if (r) md_inode_store_close(s); else *out = s;
    return r;
}
int md_inode_store_open(const char *directory, int create, struct md_inode_store **out) {
    return store_open(directory,create ? STORE_CREATE : STORE_OPEN,NULL,out);
}
int md_inode_store_open_inspect(const char *directory, struct md_inode_store **out) {
    return store_open(directory,STORE_INSPECT,NULL,out);
}
int md_inode_store_open_exclusive(const char *directory, struct md_inode_store **out) {
    return store_open(directory,STORE_EXCLUSIVE,NULL,out);
}
int md_inode_store_reconnect(struct md_inode_lifetime *owner, struct md_inode_store **out) {
    if (!owner) return -EINVAL;
    return store_open(NULL,STORE_OPEN,owner,out);
}
int md_inode_store_initialize(struct md_inode_lifetime *owner, struct md_inode_store **out) {
    if (!owner) return -EINVAL;
    return store_open(NULL,STORE_CREATE,owner,out);
}
int mdi_store_open_projection(struct md_inode_store *base,struct md_inode_store **out) {
    /* A new scope shares the live catalogue's gate and backing capabilities,
     * not the parent scope's sources, triggers or writable upper. */
    int r=store_open(NULL,STORE_PROJECT,base->lifetime,out);
    if (!r) (*out)->native_files=base->native_files;
    return r;
}
struct md_inode_store *md_inode_store_retain(struct md_inode_store *s) {
    if (s) ++s->refs;
    return s;
}
void md_inode_store_close(struct md_inode_store *s) {
    if (!s || --s->refs) return;
    mdi_overlay_writer_close(s);
    md_inode_watch_close(s);
    mdi_fifo_close(s);
    mdi_publication_close(s);
    for (unsigned i = 0; i < MDI_QUERY_COUNT; i++) sqlite3_finalize(s->queries[i]);
    if (s->db) {
        /* The last WAL connection checkpoints and removes its sidecars. Keep
         * that lifecycle inside the same gate as admission and transactions. */
        int r;
        do { r=store_lock(s); } while (r==-EINTR);
        sqlite3_close(s->db);
        if (s->source_updates) mdi_sources_finish(s,0);
        store_unlock(s,0);
    }
    if (s->objects >= 0) close(s->objects);
    if (s->watch_presence >= 0) close(s->watch_presence);
    md_inode_lifetime_release(s->lifetime);
    mdi_path_cache_destroy(s);
    mdi_directory_batch_destroy(s);
    free(s->read_cache); free(s);
}
#ifdef MD_INODE_TESTING
void md_inode_observe(struct md_inode_store *s, void (*observer)(enum md_inode_checkpoint, void *), void *context) {
    s->observe = observer; s->context = context;
}
#endif
