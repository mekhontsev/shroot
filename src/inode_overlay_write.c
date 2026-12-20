#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_overlay.h"
#include "inode_xattr.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <unistd.h>

struct mdi_overlay_writer {
    struct md_inode_store upper;
    sqlite3_stmt *touch;
    int user_xattr,flushing;
};
static int link_info(struct md_inode_store *s,const struct mdi_node *node,char upper[33],int *lower) {
    *upper=0; *lower=0;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_OVERLAY_LINK,&q);
    if (!r) r=mdi_bind_id(q,1,node->id);
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_ROW) {
            if (sqlite3_column_type(q,0)!=SQLITE_NULL) r=mdi_read_id(q,0,upper);
            *lower=sqlite3_column_int(q,1);
        } else if (next!=SQLITE_DONE) r=mdi_sql_failure(next);
    }
    return mdi_query_release(q,r);
}
int mdi_overlay_upper(struct md_inode_store *s,const struct mdi_node *node,
        struct md_inode_store **store,struct mdi_node *out) {
    if (!s->overlay) return 0;
    if (node->native) { *store=&s->overlay->upper; *out=*node; return 1; }
    char mapped[33]; int lower=0;
    int r=link_info(s,node,mapped,&lower);
    if (r || !*mapped) return r;
    *store=&s->overlay->upper;
    r=mdi_node(*store,mapped,out);
    return r ? r : 1;
}
int mdi_overlay_rename_directory(struct md_inode_store *s,const struct mdi_node *node) {
    if (!s->overlay || node->kind!=S_IFDIR) return 0;
    char id[33]; int lower=0;
    int r=link_info(s,node,id,&lower);
    return r ? r : lower ? -EXDEV : 0;
}
static int copy_permission(struct md_inode_store *s,const struct mdi_node *node,int lower,const char *upper) {
    return s->lifetime->overlay_identity && lower && !*upper && node->kind==S_IFREG
        ? mdi_permission_as(s,node,R_OK,s->lifetime->overlay_identity) : 0;
}
int mdi_overlay_touch(struct md_inode_store *s,const struct mdi_node *node) {
    struct mdi_overlay_writer *w=s->overlay;
    if (!w || w->flushing || node->native) return 0;
    int r=0;
    if (s->lifetime->overlay_identity && node->kind==S_IFREG) {
        char upper[33]; int lower=0;
        r=link_info(s,node,upper,&lower);
        if (!r) r=copy_permission(s,node,lower,upper);
    }
    if (!r) r=mdi_bind_id(w->touch,1,node->id);
    if (!r) r=mdi_sql_error(mdi_step(s,w->touch));
    return mdi_query_release(w->touch,r);
}

static int clear_detached_directory(struct md_inode_store *s,const struct mdi_node *old) {
    if (old->kind!=S_IFDIR) return 0;
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT 1 FROM overlay_links l JOIN objects o ON o.object=l.object "
        "WHERE l.upper=?1 AND o.scope=?2 AND o.name_count>0",&q);
    if (!r) r=mdi_bind_id(q,1,old->id);
    if (!r) r=mdi_bind_id(q,2,s->lifetime->scope);
    int retained=0;
    if (!r) {
        int next=mdi_step(s,q);
        retained=next==SQLITE_ROW;
        if (next!=SQLITE_ROW && next!=SQLITE_DONE) r=mdi_sql_failure(next);
    }
    sqlite3_finalize(q); q=NULL;
    if (r || retained) return r;
    /* A logically empty merged directory may still contain upper whiteouts.
     * Retire their names, never the bodies retained by open descriptors. */
    r=mdi_prepare(s,"WITH RECURSIVE dirs(id) AS (SELECT ?1 UNION "
        "SELECT n.object FROM names n JOIN dirs d ON n.parent=d.id JOIN objects o "
        "ON o.object=n.object WHERE o.kind=16384) DELETE FROM names WHERE parent IN(SELECT id FROM dirs)",&q);
    if (!r) r=mdi_bind_id(q,1,old->id);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    sqlite3_finalize(q); return r;
}
static int set_name(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        const struct mdi_node *node) {
    struct md_inode_store *u=&s->overlay->upper;
    struct mdi_node old;
    int r=mdi_lookup(u,parent,name,&old,NULL,NULL);
    if (!r && node && !strcmp(old.id,node->id)) return 0;
    if (r && r!=-ENOENT) return r;
    int permission=mdi_permission_as(u,parent,W_OK|X_OK,s->lifetime->overlay_identity);
    if (permission) return permission;
    if (!r) {
        struct mdi_location loc={.parent=*parent,.node=old};
        r=mdi_sticky_as(u,&loc,s->lifetime->overlay_identity);
        if (!r) r=clear_detached_directory(s,&old);
        if (!r) r=mdi_delete_name(u,parent->id,name);
        if (!r) {
            memcpy(loc.name,name,strlen(name)+1);
            r=mdi_removed_event(u,&loc,1);
        }
    } else if (r==-ENOENT) r=0;
    if (!r && node) r=mdi_add_name(u,parent->id,name,node->id);
    if (!r && node) r=mdi_reparent(u,node,parent->id);
    if (!r && node) r=mdi_event(u,parent->id,node,name,IN_CREATE,NULL);
    return r;
}
enum promotion { UPPER_PARENT, UPPER_TARGET, SYNC_DIRTY_OBJECT };
static int promote(struct md_inode_store *s,struct mdi_node *node,struct mdi_node *upper,
        enum promotion purpose,unsigned depth) {
    if (depth>256) return -ELOOP;
    char mapped[33]; int lower=0;
    int r=link_info(s,node,mapped,&lower);
    struct md_inode_store *u=&s->overlay->upper;
    if (!r && *mapped) {
        r=mdi_node(u,mapped,upper);
        if (r || purpose==UPPER_PARENT) return r;
        if (purpose==UPPER_TARGET) {
            /* An existing mapping does not prove that the linked body is
             * still the same. Directory access is checked by set_name. */
            struct stat st;
            return mdi_backing_stat(s,node,&st);
        }
    }
    /* A name-only change may be the first request to copy this lower body.
     * An already prepared dirty body was authorized before its metadata changed. */
    if (!r && (purpose==UPPER_TARGET || node->shared)) r=copy_permission(s,node,lower,mapped);
    if (!r && node->kind==S_IFREG) r=mdi_copy_up(s,node);
    struct stat observed;
    if (!r) r=mdi_stat(s,node,&observed);
    if (!r && !*mapped) {
        if (node->kind==S_IFREG) {
            r=mdi_import_shared(u,0,node->backing,mdi_physical_id(node),upper);
            if (!r) r=mdi_bind_body(s,node,upper);
        } else {
            int fd=-1;
            r=mdi_overlay_allocate_special(u,mdi_root(u),s,node,upper,&fd);
            if (fd>=0) close(fd);
            if (!r && node->kind==S_IFDIR) r=mdi_bind_body(s,node,upper);
            if (!r && node->kind==S_IFDIR && !lower) r=mdi_xattr_virtual_set(u,upper,
                s->overlay->user_xattr ? "user.overlay.opaque" : "trusted.overlay.opaque","y",1);
        }
        if (!r) r=mdi_xattr_virtual_copy(u,upper,s,node,MDI_XATTR_COPY_UP);
        sqlite3_stmt *q=NULL;
        if (!r) r=mdi_prepare(s,"INSERT INTO overlay_links(object,upper,lower) VALUES(?1,?2,0) "
            "ON CONFLICT(object) DO UPDATE SET upper=excluded.upper",&q);
        if (!r) r=mdi_bind_id(q,1,node->id);
        if (!r) r=mdi_bind_id(q,2,upper->id);
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        sqlite3_finalize(q);
    } else if (!r && node->kind==S_IFREG) r=mdi_bind_body(s,node,upper);
    if (!r) r=mdi_overlay_metadata(u,upper,s,node,&observed,MDI_WRITE_UPPER);
    if (r || *mapped) return r;
    /* Only first publication needs the complete set of existing aliases.
     * Subsequent namespace changes have individual entries in overlay_names. */
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,"SELECT parent,name FROM names WHERE object=?1",&q);
    if (!r) r=mdi_bind_id(q,1,node->id);
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        char parent[33],name[NAME_MAX+1];
        r=mdi_read_id(q,0,parent);
        if (!r) r=mdi_read_name(q,1,name);
        struct mdi_node base,upper_parent;
        if (!r) r=mdi_node(s,parent,&base);
        if (!r) r=promote(s,&base,&upper_parent,UPPER_PARENT,depth+1);
        if (!r) r=set_name(s,&upper_parent,name,upper);
    }
    sqlite3_finalize(q);
    /* A caller about to publish a child needs the copied owner, mode and ACL,
     * not the mounter's temporary allocation permissions. */
    if (!r && purpose==UPPER_PARENT) r=mdi_node(u,upper->id,upper);
    return r;
}
static int sync_name(struct md_inode_store *s,const char *parent,const char *name) {
    struct mdi_node up,node,base;
    int r=mdi_node(s,parent,&base);
    if (!r) r=promote(s,&base,&up,UPPER_PARENT,0);
    if (r) return r;
    int found=mdi_lookup(s,&base,name,&node,NULL,NULL);
    if (found && found!=-ENOENT) return found;
    if (!found) {
        struct mdi_node target;
        r=promote(s,&node,&target,UPPER_TARGET,0);
        return r ? r : set_name(s,&up,name,&target);
    }
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,"SELECT 1 FROM overlay_lower_names WHERE parent=?1 AND name=?2",&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) r=mdi_bind_name(q,2,name);
    int lower=0;
    if (!r) {
        int next=mdi_step(s,q); lower=next==SQLITE_ROW;
        if (next!=SQLITE_ROW && next!=SQLITE_DONE) r=mdi_sql_failure(next);
    }
    sqlite3_finalize(q);
    if (r) return r;
    if (!lower) return set_name(s,&up,name,NULL);
    int fd=-1; struct md_inode_store *u=&s->overlay->upper;
    r=mdi_allocate(u,S_IFREG,0600,O_RDWR,NULL,up.id,&node,&fd);
    if (fd>=0) close(fd);
    if (!r) r=mdi_xattr_virtual_set(u,&node,
        s->overlay->user_xattr ? "user.overlay.whiteout" : "trusted.overlay.whiteout","",0);
    if (!r) r=set_name(s,&up,name,&node);
    return r;
}
int mdi_overlay_flush(struct md_inode_store *s) {
    struct mdi_overlay_writer *w=s->overlay;
    if (!w || w->flushing) return 0;
    w->flushing=1;
    w->upper.recording=s->recording;
    w->upper.identity=s->lifetime->overlay_identity;
    int r=mdi_sql(s,"UPDATE temp.overlay_journal SET flushing=1");
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_prepare(s,"SELECT object FROM temp.overlay_dirty",&q);
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        char id[33];
        r=mdi_read_id(q,0,id);
        struct mdi_node node,upper;
        if (!r) r=mdi_node(s,id,&node);
        if (!r) r=promote(s,&node,&upper,SYNC_DIRTY_OBJECT,0);
    }
    sqlite3_finalize(q); q=NULL;
    if (!r) r=mdi_prepare(s,"SELECT parent,name FROM temp.overlay_names",&q);
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        char parent[33],name[NAME_MAX+1];
        r=mdi_read_id(q,0,parent);
        if (!r) r=mdi_read_name(q,1,name);
        if (!r) r=sync_name(s,parent,name);
    }
    sqlite3_finalize(q);
    if (!r) r=mdi_sql(s,"DELETE FROM temp.overlay_dirty; DELETE FROM temp.overlay_names; "
        "UPDATE temp.overlay_journal SET flushing=0");
    w->flushing=0; return r;
}
void mdi_overlay_writer_close(struct md_inode_store *s) {
    struct mdi_overlay_writer *w=s->overlay;
    if (!w) return;
    sqlite3_finalize(w->touch);
    for (unsigned i=0;i<MDI_QUERY_COUNT;++i) sqlite3_finalize(w->upper.queries[i]);
    md_inode_lifetime_release(w->upper.lifetime);
    mdi_sql(s,"DROP TRIGGER IF EXISTS temp.overlay_insert; DROP TRIGGER IF EXISTS temp.overlay_update; "
        "DROP TRIGGER IF EXISTS temp.overlay_name_add; DROP TRIGGER IF EXISTS temp.overlay_name_remove; "
        "DROP TRIGGER IF EXISTS temp.overlay_cap_add; DROP TRIGGER IF EXISTS temp.overlay_cap_remove; "
        "DROP TABLE IF EXISTS temp.overlay_names; DROP TABLE IF EXISTS temp.overlay_dirty; "
        "DROP TABLE IF EXISTS temp.overlay_journal");
    free(w); s->overlay=NULL;
}
int mdi_overlay_writer_open(struct md_inode_store *s) {
    if (s->overlay || s->lifetime->filesystem_kind!=MD_FILESYSTEM_OVERLAY
            || !strcmp(s->lifetime->scope,MDI_ROOT)) return 0;
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"SELECT o.scope,v.user_xattr FROM inode_views v JOIN objects o ON o.object=v.upper "
        "WHERE v.scope=?1 AND v.writable=1",&q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    char scope[33]={0}; int user=0;
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_ROW) {
            r=mdi_read_id(q,0,scope);
            user=sqlite3_column_int(q,1);
        } else if (next!=SQLITE_DONE) r=mdi_sql_failure(next);
    }
    sqlite3_finalize(q);
    if (r || !*scope) return r;
    if (strcmp(scope,MDI_ROOT)) return -EOPNOTSUPP;
    struct mdi_overlay_writer *w=calloc(1,sizeof(*w));
    if (!w) return -ENOMEM;
    s->overlay=w; w->user_xattr=user;
    r=mdi_lifetime_branch(s->lifetime,&w->upper.lifetime);
    if (!r) {
        w->upper.db=s->db; w->upper.objects=s->objects;
        w->upper.connection_owner=s;
        w->upper.volume=s->volume;
        r=mdi_sources_open(&w->upper);
    }
    if (!r) r=mdi_sql(s,"CREATE TEMP TABLE overlay_dirty(object TEXT PRIMARY KEY); "
        "CREATE TEMP TABLE overlay_names(parent TEXT,name BLOB,PRIMARY KEY(parent,name)); "
        "CREATE TEMP TABLE overlay_journal(flushing INTEGER); INSERT INTO overlay_journal VALUES(0)");
    char *sql=NULL;
    if (!r) {
        sql=sqlite3_mprintf(
            "CREATE TEMP TRIGGER overlay_insert AFTER INSERT ON main.objects "
            "WHEN NEW.scope='%q' AND (SELECT flushing FROM overlay_journal)=0 BEGIN "
            "INSERT OR IGNORE INTO overlay_dirty VALUES(NEW.object); END;"
            "CREATE TEMP TRIGGER overlay_update AFTER UPDATE OF uid,gid,mode,backing,source,acl_mask,parent ON main.objects "
            "WHEN NEW.scope='%q' AND (SELECT flushing FROM overlay_journal)=0 BEGIN "
            "INSERT OR IGNORE INTO overlay_dirty VALUES(NEW.object); END;"
            "CREATE TEMP TRIGGER overlay_name_add AFTER INSERT ON main.names "
            "WHEN (SELECT scope FROM objects WHERE object=NEW.parent)='%q' AND (SELECT flushing FROM overlay_journal)=0 BEGIN "
            "INSERT OR IGNORE INTO overlay_names VALUES(NEW.parent,NEW.name); END;"
            "CREATE TEMP TRIGGER overlay_name_remove AFTER DELETE ON main.names "
            "WHEN (SELECT scope FROM objects WHERE object=OLD.parent)='%q' AND (SELECT flushing FROM overlay_journal)=0 BEGIN "
            "INSERT OR IGNORE INTO overlay_names VALUES(OLD.parent,OLD.name); END;"
            "CREATE TEMP TRIGGER overlay_cap_add AFTER INSERT ON main.file_capabilities "
            "WHEN (SELECT scope FROM objects WHERE object=NEW.object)='%q' AND (SELECT flushing FROM overlay_journal)=0 BEGIN "
            "INSERT OR IGNORE INTO overlay_dirty VALUES(NEW.object); END;"
            "CREATE TEMP TRIGGER overlay_cap_remove AFTER DELETE ON main.file_capabilities "
            "WHEN (SELECT scope FROM objects WHERE object=OLD.object)='%q' AND (SELECT flushing FROM overlay_journal)=0 BEGIN "
            "INSERT OR IGNORE INTO overlay_dirty VALUES(OLD.object); END;",
            s->lifetime->scope,s->lifetime->scope,s->lifetime->scope,
            s->lifetime->scope,s->lifetime->scope,s->lifetime->scope);
        if (!sql) r=-ENOMEM;
    }
    if (!r) r=mdi_sql(s,sql);
    sqlite3_free(sql);
    if (!r) r=mdi_prepare(s,"INSERT OR IGNORE INTO temp.overlay_dirty VALUES(?1)",&w->touch);
    if (r) mdi_overlay_writer_close(s);
    return r;
}
int md_inode_overlay_activate(struct md_inode_store *s) {
    if (!s || s->readonly || s->overlay || s->lifetime->filesystem_kind!=MD_FILESYSTEM_OVERLAY) return -EINVAL;
    int r=mdi_begin(s,1);
    if (r) return r;
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,"UPDATE inode_views SET writable=1 WHERE scope=?1 AND upper IS NOT NULL AND writable=0",&q);
    if (!r) r=mdi_bind_id(q,1,s->lifetime->scope);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    if (!r && sqlite3_changes(s->db)!=1) r=-EINVAL;
    sqlite3_finalize(q);
    r=mdi_commit(s,r);
    return r ? r : mdi_overlay_writer_open(s);
}
