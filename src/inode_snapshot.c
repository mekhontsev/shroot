#define _GNU_SOURCE
#include "inode_internal.h"
#include "storage_paths.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct snapshot {
    struct md_inode_store *target;
    sqlite3_stmt *update;
    int origin;
};
static int clone_node(struct md_inode_store *source,const struct mdi_node *node,void *context) {
    struct snapshot *snapshot=context;
    struct md_inode_store *target=snapshot->target;
    struct stat st;
    int r = mdi_backing_stat(source, node, &st);
    if (r) return r;
    if (node->kind == S_IFLNK) {
        char value[PATH_MAX];
        ssize_t n = readlinkat(source->objects, node->backing, value, sizeof(value));
        if (n < 0) return -errno;
        if ((size_t)n >= sizeof(value)) return -ENAMETOOLONG;
        value[n] = 0;
        if (symlinkat(value, target->objects, node->backing)) return -errno;
        struct timespec times[2] = {st.st_atim, st.st_mtim};
        if (utimensat(target->objects, node->backing, times, AT_SYMLINK_NOFOLLOW)) return -errno;
    } else if (node->kind == S_IFDIR) {
        if (strcmp(node->id, MDI_ROOT) && mkdirat(target->objects, node->backing, 0700)) return -errno;
        int fd = openat(target->objects, node->backing, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return -errno;
        struct timespec times[2] = {st.st_atim, st.st_mtim};
        int from=openat(source->objects,node->backing,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if (from<0) r=-errno;
        else { r=mdi_replace_attributes(from,fd); close(from); }
        if (!r && (fchmod(fd, st.st_mode & 01777) || futimens(fd, times))) r = -errno;
        if (!r) r=mdi_sync(target,fd);
        if (close(fd) && !r) r=-errno;
        if (r) return r;
    } else if (node->kind == S_IFIFO || node->kind == S_IFCHR || node->kind == S_IFBLK) {
        int fd = openat(target->objects, node->backing, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return -errno;
        struct timespec times[2] = {st.st_atim, st.st_mtim};
        if (futimens(fd, times)) r = -errno;
        if (!r) r=mdi_sync(target,fd);
        if (close(fd) && !r) r=-errno;
        if (r) return r;
    } else if (node->kind != S_IFREG) return -ENOTSUP;
    /* sqlite3_backup already copied external immutable references verbatim. */
    else if (node->source && node->shared) return 0;
    if (node->kind != S_IFREG && fstatat(target->objects, node->backing, &st, AT_SYMLINK_NOFOLLOW)) return -errno;
    sqlite3_stmt *q=snapshot->update;
    dev_t label;
    if (!r) r=mdi_volume_label(target,st.st_dev,&label);
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 1, (sqlite3_int64)label));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 2, (sqlite3_int64)st.st_ino));
    if (!r) r = mdi_bind_id(q, 3, node->id);
    if (!r) r = mdi_sql_error(sqlite3_bind_int(q, 4, node->kind == S_IFREG ? (node->source ? node->source : snapshot->origin) : 0));
    if (!r) r = mdi_sql_error(mdi_step(target, q));
    return mdi_query_release(q,r);
}
static int destination_empty(struct md_inode_store *target) {
    if (target->lifetime->source_limit>1) return -ENOTEMPTY;
    struct mdi_node root;
    int r=mdi_node(target,MDI_ROOT,&root);
    if (r) return r;
    int empty=mdi_empty(target,&root);
    if (empty!=1) return empty<0 ? empty : -ENOTEMPTY;
    /* A backup replaces the entire catalogue, including unlinked objects
     * with retained FDs and dependencies not reachable from root names. */
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(target,"SELECT 1 WHERE EXISTS(SELECT 1 FROM sources) OR "
        "EXISTS(SELECT 1 FROM objects WHERE object>'" MDI_ROOT "')",&q);
    if (!r) {
        int next=mdi_step(target,q);
        r=next==SQLITE_DONE ? 0 : next==SQLITE_ROW ? -ENOTEMPTY : mdi_sql_failure(next);
    }
    sqlite3_finalize(q);
    return r;
}
int md_inode_snapshot(struct md_inode_store *source, struct md_inode_store *target) {
    if (!source || !target || source == target) return -EINVAL;
    if (!source->readonly || target->readonly || strcmp(source->lifetime->scope,MDI_ROOT)
            || strcmp(target->lifetime->scope,MDI_ROOT)) return -EINVAL;
    struct stat a, b;
    if (fstat(source->lifetime->root, &a) || fstat(target->lifetime->root, &b)) return -errno;
    if (a.st_dev == b.st_dev && a.st_ino == b.st_ino) return -EINVAL;
    /* The destination is unpublished. Shared bodies retain an explicit source
     * directory identity; no host hardlinks or implicit source copying. */
    int r = mdi_begin(target, 1);
    if (r) return r;
    r=mdi_finish(target,destination_empty(target));
    if (r) return r;
    r = mdi_begin(source, 0);
    if (r) return r;
    sqlite3_backup *backup = sqlite3_backup_init(target->db, "main", source->db, "main");
    if (!backup) r = mdi_sql_failure(sqlite3_errcode(target->db));
    if (!r) {
        int rc = sqlite3_backup_step(backup, -1);
        if (rc != SQLITE_DONE) r = mdi_sql_failure(rc);
        int done = sqlite3_backup_finish(backup);
        if (!r) r = mdi_sql_error(done);
    }
    if (!r) {
        r = mdi_runtime_begin(target);
        if (!r) {
            /* The backup transferred the source catalogue's label namespace. */
            target->volume=mdi_volume_new(source,b.st_dev);
            target->tree_owner=source->tree_owner;
            target->file_owner=source->file_owner;
            target->lifetime->external_count=0;
            mdi_cache_invalidate(target);
            r=mdi_volume_admit(target,source->volume,a.st_dev);
            for (unsigned i=0;!r && i<source->lifetime->external_count;++i)
                r=mdi_volume_admit(target,source->lifetime->external[i].label,source->lifetime->external[i].live);
            if (!r) r = mdi_sql(target, "DELETE FROM allocation_reserve; DELETE FROM backings; DELETE FROM events; DELETE FROM sockets; DELETE FROM fifo_pins; "
                "DELETE FROM properties WHERE key GLOB 'runtime_readonly/*' OR key IN ('volume-root','volume-objects','volume-birth'); "
                "UPDATE inode_channels SET channel=lower(hex(randomblob(16))),source=0; "
                "UPDATE properties SET value=0 WHERE key='sealed'");
            if (!r) r=mdi_volume_check_root(target,1);
            char previous[PATH_MAX],destination[PATH_MAX];
            if (!r) r=md_storage_directory_path(source->lifetime->root,previous,sizeof(previous));
            if (!r) r=md_storage_directory_path(target->lifetime->root,destination,sizeof(destination));
            if (!r) r=md_storage_sources_rebase(target->db,previous,destination,NULL);
            int origin = 0;
            sqlite3_stmt *local = NULL;
            if (!r) r = mdi_prepare(target, "SELECT 1 FROM objects WHERE kind=32768 AND source=0 LIMIT 1", &local);
            if (!r) {
                int rc = mdi_step(target, local);
                if (rc == SQLITE_ROW) r = mdi_source_register(target, source->objects, &origin);
                else if (rc != SQLITE_DONE) r = mdi_sql_failure(rc);
            }
            sqlite3_finalize(local);
            struct snapshot snapshot={.target=target,.origin=origin};
            if (!r) r=mdi_prepare(target,"UPDATE objects SET device=?1,inode=?2,shared=(kind=32768),"
                "source=?4 WHERE object=?3",&snapshot.update);
            if (!r) r=mdi_visit_nodes(source,clone_node,&snapshot);
            sqlite3_finalize(snapshot.update);
            if (!r) r = mdi_sql(target, "INSERT INTO backings SELECT backing,object,device,inode,source,scope FROM objects");
            if (!r) r=mdi_sources_prune(target);
            if (!r) r=mdi_sync(target,target->objects);
            target->sync_requested=1;
            r = mdi_commit(target, r);
        }
    }
    r = mdi_finish(source, r);
    target->super_checked=0;
    if (!r) r = mdi_sources_open(target);
    return r;
}
