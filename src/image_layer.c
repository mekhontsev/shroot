#define _GNU_SOURCE
#include "image_layer.h"
#include "image_tar_reader.h"
#include "image_acl.h"
#include "image_pool.h"
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_xattr.h"
#include "inode_native.h"
#include "image_io.h"
#include "image_json.h"
#include "file_capability.h"
#include "proc_paths.h"
#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int path_name(const char *input, char out[PATH_MAX]) {
    if (!input || input[0] == '/') return -EINVAL;
    size_t n = 0;
    while (*input) {
        const char *end = strchr(input, '/');
        size_t size = end ? (size_t)(end - input) : strlen(input);
        if (size == 2 && !memcmp(input, "..", 2)) return -EINVAL;
        if (size && !(size == 1 && *input == '.')) {
            if (size > NAME_MAX || n + size + 1 >= PATH_MAX) return -ENAMETOOLONG;
            out[n++] = '/'; memcpy(out + n, input, size); n += size;
        }
        if (!end) break;
        input = end + 1;
    }
    if (!n) out[n++] = '/';
    out[n] = 0; return 0;
}
static int remove_tree(struct md_inode_store *s, struct mdi_location *loc, int children_only) {
    sqlite3_stmt *q = NULL;
    int r = 0;
    if (loc->node.kind == S_IFDIR) {
        r = mdi_prepare(s, "WITH RECURSIVE tree(object) AS (SELECT ?1 UNION ALL "
            "SELECT n.object FROM names n JOIN tree t ON n.parent=t.object "
            "JOIN objects o ON o.object=n.object WHERE o.kind=16384) "
            "DELETE FROM names WHERE parent IN tree", &q);
        if (!r) r = mdi_bind_id(q, 1, loc->node.id);
        if (!r) r = mdi_sql_error(mdi_step(s, q));
        sqlite3_finalize(q);
    }
    if (!r && !children_only) r = loc->special ? -EBUSY : mdi_delete_name(s, loc->parent.id, loc->name);
    return r;
}
/* These statements reference temporary tables and live for exactly one layer. */
struct layer_writer {
    struct md_inode_store *store;
    sqlite3_stmt *path, *metadata, *link, *parent, *late;
    int direct;
};
/* A child can precede its parent's header. Claim only a directory declared
 * at this exact path in the preflight, never a symlink alias or an implicit
 * directory with no header. The ordinary header still owns final times. */
static int planned_parent(struct layer_writer *writer,const char *path,struct mdi_location *loc) {
    if (!writer->direct || loc->special || loc->parent.source) return 0;
    struct md_inode_store *s=writer->store;
    int r=writer->parent ? 0 : mdi_prepare(s,
        "UPDATE temp.layer_paths SET early=1 WHERE path=?1 AND tree=?2 AND directory IS NOT NULL "
        "AND early IS NULL RETURNING directory",&writer->parent);
    sqlite3_stmt *q=writer->parent;
    if (!r) r=mdi_sql_error(sqlite3_bind_text(q,1,path,-1,SQLITE_STATIC));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,2,(sqlite3_int64)s->tree_owner));
    int rc=r ? SQLITE_DONE : mdi_step(s,q);
    mode_t mode=rc==SQLITE_ROW ? sqlite3_column_int(q,0) : 0;
    r=mdi_query_release(q,r ? r : mdi_sql_error(rc));
    if (r || rc==SQLITE_DONE) return r;
    r=mdi_leaf_anchor_import(s,&loc->parent,loc->name);
    if (r) return r;
    int dir=mdi_backing_open(s,&loc->parent,O_RDONLY|O_DIRECTORY);
    if (dir<0) return dir;
    r=mdi_native_import_directory(dir,loc->name,mode);
    close(dir);
    return r ? r : 1;
}
static int parents(struct layer_writer *writer,char *path) {
    struct md_inode_store *s=writer->store;
    for (char *p = path + 1; *p; ++p) if (*p == '/') {
        *p = 0;
        struct mdi_location loc;
        int r = mdi_walk(s, MD_INODE_ROOT, path, MDI_FOLLOW, 1, &loc);
        if (!r && !loc.exists) {
            r=planned_parent(writer,path,&loc);
            if (!r) {
                struct mdi_node node; int fd;
                if (loc.parent.native) r=mdi_leaf_import_promote(s,&loc.parent);
                if (!r) r = mdi_allocate(s, S_IFDIR, 0700, 0, NULL, loc.parent.id, &node, &fd);
                if (!r) r = mdi_add_name(s, loc.parent.id, loc.name, node.id);
            } else if (r>0) r=0;
        } else if (!r && loc.node.kind != S_IFDIR) r = -ENOTDIR;
        *p = '/';
        if (r) return r;
    }
    return 0;
}
static int whiteout(struct md_inode_store *s, char *path) {
    char *name = strrchr(path, '/') + 1;
    if (strncmp(name, ".wh.", 4)) return 0;
    int opaque = !strcmp(name, ".wh..wh..opq");
    if (opaque) {
        if (name == path + 1) name[0] = 0; else name[-1] = 0;
    } else {
        if (!name[4] || !strcmp(name + 4, ".") || !strcmp(name + 4, "..")) return -EINVAL;
        memmove(name, name + 4, strlen(name + 4) + 1);
    }
    struct mdi_location loc;
    int r = mdi_walk(s, MD_INODE_ROOT, path, MDI_ENTRY, 0, &loc);
    if (r == -ENOENT) return 1;
    if (!r && opaque && loc.node.kind != S_IFDIR) r = -ENOTDIR;
    if (!r) r = remove_tree(s, &loc, opaque);
    return r ? r : 1;
}
static int record_metadata(struct layer_writer *writer, struct archive_entry *entry, const char *key, mode_t mode) {
    struct md_inode_store *s = writer->store;
    la_int64_t uid = archive_entry_uid(entry), gid = archive_entry_gid(entry);
    if (uid < 0 || gid < 0 || uid >= UINT32_MAX || gid >= UINT32_MAX) return -EINVAL;
    int r = writer->metadata ? 0 : mdi_prepare(s,
        "INSERT OR REPLACE INTO temp.image_metadata VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", &writer->metadata);
    sqlite3_stmt *q = writer->metadata;
    if (!r) r = key[0]=='/' ? mdi_sql_error(sqlite3_bind_text(q,1,key,-1,SQLITE_STATIC)) : mdi_bind_id(q, 1, key);
    if (!r) r = mdi_sql_error(sqlite3_bind_int(q, 2, mode & 07777));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 3, archive_entry_mtime(entry)));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 4, archive_entry_mtime_nsec(entry)));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 5, uid));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 6, gid));
    if (!r && archive_entry_atime_is_set(entry)) {
        r = mdi_sql_error(sqlite3_bind_int64(q, 7, archive_entry_atime(entry)));
        if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 8, archive_entry_atime_nsec(entry)));
    }
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    return mdi_query_release(q,r);
}
static int plain_member(struct archive_entry *entry) {
    mode_t kind=archive_entry_filetype(entry);
    if (archive_entry_hardlink(entry) || archive_entry_xattr_count(entry) || archive_entry_acl_types(entry)) return 0;
    if (kind==S_IFLNK && (!archive_entry_symlink(entry) || !*archive_entry_symlink(entry)
            || strlen(archive_entry_symlink(entry))>=PATH_MAX)) return 0;
    return kind==S_IFREG || mdi_native_tree_mode(kind,archive_entry_perm(entry));
}
static int unique_path(struct layer_writer *writer, const char *path,struct archive_entry *entry) {
    int r = mdi_sql_error(sqlite3_bind_text(writer->path, 1, path, -1, SQLITE_STATIC));
    if (!r && writer->direct && path[1] && plain_member(entry)) {
        la_int64_t uid=archive_entry_uid(entry),gid=archive_entry_gid(entry);
        if (uid<0 || gid<0 || uid>=UINT32_MAX || gid>=UINT32_MAX) return -EINVAL;
        uint64_t owner=mdi_owner_pair(uid,gid);
        int file=archive_entry_filetype(entry)==S_IFREG;
        if (!file || (owner && mdi_native_eligible(owner,uid,gid,archive_entry_perm(entry))))
            r=mdi_sql_error(sqlite3_bind_int64(writer->path,file ? 3 : 2,(sqlite3_int64)owner));
        if (!r && archive_entry_filetype(entry)==S_IFDIR)
            r=mdi_sql_error(sqlite3_bind_int(writer->path,4,archive_entry_perm(entry)));
    }
    if (!r) r = mdi_sql_error(mdi_step(writer->store, writer->path));
    return mdi_query_release(writer->path,r);
}
/* The unpublished restore owns a fresh store and a seekable unpacked layer.
 * Choose the most frequent representable pairs by count, never by order.
 * Regular files always have the root fast path regardless of that choice. */
static int restore_owners(struct md_inode_store *s) {
    int r=mdi_sql(s,
        "UPDATE properties SET value=coalesce((SELECT tree FROM temp.layer_paths WHERE tree IS NOT NULL "
        "GROUP BY tree ORDER BY count(*) DESC,tree<0,tree LIMIT 1),0) WHERE key='tree-owner';"
        "UPDATE properties SET value=coalesce((SELECT file FROM temp.layer_paths WHERE file IS NOT NULL "
        "GROUP BY file ORDER BY count(*) DESC,file<0,file LIMIT 1),0) WHERE key='file-owner'");
    return r ? r : mdi_store_properties(s);
}
/* PRoot-Distro v5 wraps one guest in NAME/rootfs. Only tar member names
 * and hardlink references use that namespace; symlink contents are guest data. */
struct proot_tree { char root[NAME_MAX+sizeof("//rootfs")]; size_t length; int saw_root, saw_child; };
static char *proot_relative(const struct proot_tree *tree,char *path) {
    if (strncmp(tree->root,path,tree->length)) return NULL;
    char *p=path+tree->length;
    return !*p || *p=='/' ? p : NULL;
}
static int proot_member(struct proot_tree *tree,struct archive_entry *entry,char *path,char **guest) {
    *guest=NULL;
    int dir=archive_entry_filetype(entry)==S_IFDIR && !archive_entry_hardlink(entry) && !archive_entry_size(entry);
    if (!strcmp(path,"/")) return dir ? 0 : -EINVAL;
    size_t n=1+strcspn(path+1,"/");
    if (!tree->length) {
        memcpy(tree->root,path,n);
        memcpy(tree->root+n,"/rootfs",sizeof("/rootfs"));
        tree->length=n+sizeof("/rootfs")-1;
    }
    if (tree->length!=n+sizeof("/rootfs")-1 || memcmp(tree->root,path,n)) return -EINVAL;
    if (!path[n]) return dir ? 0 : -EINVAL;
    if (!strcmp(path+n,"/manifest.json"))
        return archive_entry_filetype(entry)==S_IFREG && !archive_entry_hardlink(entry)
            && (uint64_t)archive_entry_size(entry)<=MD_IMAGE_JSON_LIMIT ? 0 : -EINVAL;
    char *p=proot_relative(tree,path);
    if (!p) return -EINVAL;
    if (!*p) {
        if (!dir) return -EINVAL;
        tree->saw_root=1;
        /* The archive root directory supplies the guest root's permissions. */
        path[1]=0;
        *guest=path;
    } else { tree->saw_child=1; *guest=p; }
    return 0;
}
struct entry_body { struct archive *archive; uint64_t size; };
static int fill_entry(int fd,const void *context) {
    const struct entry_body *body=context;
    return md_image_tar_copy(body->archive,fd,body->size);
}
/* An unpublished single-layer backup, never a shared image.
 * 0 means use the normal importer. After creating a name, fail the whole
 * uncommitted import on error, just as the catalogue allocator does. */
static int direct_member(struct layer_writer *w,struct archive *ar,struct archive_entry *e,
        const char *path,struct mdi_location *loc,uint64_t size) {
    struct md_inode_store *s=w->store;
    mode_t kind=archive_entry_filetype(e),mode=archive_entry_perm(e);
    la_int64_t uid=archive_entry_uid(e),gid=archive_entry_gid(e);
    if (uid<0 || gid<0 || uid>=UINT32_MAX || gid>=UINT32_MAX) return -EINVAL;
    if (loc->exists || loc->special || loc->parent.source || !plain_member(e)) return 0;
    if (kind!=S_IFREG && !mdi_native_tree_eligible(s->tree_owner,kind,uid,gid,mode)) return 0;
    int r=mdi_leaf_anchor_import(s,&loc->parent,loc->name);
    if (r) return r;
    int dir=mdi_backing_open(s,&loc->parent,O_RDONLY|O_DIRECTORY);
    if (dir<0) return dir;
    struct timespec times[2]={{0,UTIME_OMIT},{archive_entry_mtime(e),archive_entry_mtime_nsec(e)}};
    if (archive_entry_atime_is_set(e))
        times[0]=(struct timespec){archive_entry_atime(e),archive_entry_atime_nsec(e)};
    const char *name=loc->name;
    if (kind==S_IFDIR) {
        r=mdi_native_import_directory(dir,name,mode);
        if (!r) r=record_metadata(w,e,path,mode);
    } else if (kind==S_IFLNK) {
        if (symlinkat(archive_entry_symlink(e),dir,name) ||
                utimensat(dir,name,times,AT_SYMLINK_NOFOLLOW)) r=-errno;
    } else {
        int fd=mdi_native_import_file(s->file_owner,dir,name,uid,gid,mode,false);
        if (fd<0) r=fd;
        else {
            r=md_image_tar_copy(ar,fd,size);
            if (!r && futimens(fd,times)) r=-errno;
            r=md_image_finish_file(fd,r);
        }
    }
    close(dir);
    return r ? r : 1;
}
static int restore_attributes(struct md_inode_store *s,const struct mdi_node *node,
        struct archive_entry *entry,int backup) {
    char native[NAME_MAX+96];
    int have_path=0,rc;
    struct md_tar_xattr attr;
    archive_entry_xattr_reset(entry);
    while ((rc=md_image_tar_next_xattr(entry,backup,&attr))>0) {
        const void *value=attr.size ? attr.value : "";
        if (mdi_xattr_virtual(attr.name)) {
            int r=mdi_xattr_virtual_set(s,node,attr.name,value,attr.size);
            if (r) return r;
        } else if (backup && !strncmp(attr.name,"user.",5)) {
            if (!have_path) {
                int r=mdi_backing_path(s,node,native,sizeof(native));
                if (r) return r;
                have_path=1;
            }
            if (!lsetxattr(native,attr.name,value,attr.size,XATTR_CREATE)) continue;
            if (errno!=EEXIST) return -errno;
            void *existing=malloc(attr.size ? attr.size : 1);
            if (!existing) return -ENOMEM;
            int same=lgetxattr(native,attr.name,existing,attr.size)==(ssize_t)attr.size
                && !memcmp(existing,value,attr.size);
            free(existing);
            if (!same) return -EINVAL;
        }
    }
    return rc;
}
static int entry_file(struct layer_writer *writer, struct archive *ar, struct archive_entry *entry,
        char *path, uint64_t *bytes, int source, uint64_t index, int backup,const struct proot_tree *tree) {
    struct md_inode_store *s = writer->store;
    mode_t kind = archive_entry_filetype(entry);
    const char *link = archive_entry_hardlink(entry);
    const void *capability = NULL; size_t capability_size = 0;
    mode_t mode = archive_entry_perm(entry);
    int attributes=0,r;
    struct md_tar_xattr attr;
    archive_entry_xattr_reset(entry);
    while ((r=md_image_tar_next_xattr(entry,backup,&attr))>0) {
        int acl=md_acl_kind(attr.name);
        if (acl) {
            if (link) return -EINVAL;
            int error=md_image_acl_xattr(s,path,acl,attr.value,attr.size);
            if (error) return error;
            continue;
        }
        if ((backup && !strncmp(attr.name, "user.", 5)) || mdi_xattr_virtual(attr.name)) {
            if (attr.size > 65536 || strlen(attr.name) > 255 || link) return -EINVAL;
            attributes=1;
            continue;
        }
        if (strcmp(attr.name, MD_FILE_CAPABILITY_NAME)) {
            fprintf(stderr,"Guest image: unsupported extended attribute %s on %s\n",attr.name,path);
            return -ENOTSUP;
        }
        if (!md_file_capability_valid(attr.value,attr.size)) return -EINVAL;
        /* Tar producers may publish both SCHILY and LIBARCHIVE encodings. */
        if (capability && (capability_size != attr.size || memcmp(capability,attr.value,attr.size))) return -EINVAL;
        capability=attr.value; capability_size=attr.size;
    }
    if (r) return r;
    if (archive_entry_is_encrypted(entry)) return -ENOTSUP;
    int device=kind==S_IFCHR || kind==S_IFBLK;
    if (device && !link) {
        if (archive_entry_symlink(entry) || archive_entry_size(entry)
                || archive_entry_uid(entry) < 0 || archive_entry_uid(entry) >= UINT32_MAX
                || archive_entry_gid(entry) < 0 || archive_entry_gid(entry) >= UINT32_MAX
                || (uint64_t)archive_entry_rdevmajor(entry) > UINT32_MAX
                || (uint64_t)archive_entry_rdevminor(entry) > UINT32_MAX) return -EINVAL;
    }
    if (!link && !device && kind != S_IFREG && kind != S_IFDIR && kind != S_IFLNK && kind != S_IFIFO) return -ENOTSUP;
    if (kind == S_IFIFO && archive_entry_size(entry)) return -EINVAL;
    r = md_image_acl_record(s,entry,path);
    if (r) return r;
    struct mdi_location loc;
    r = mdi_walk(s, MD_INODE_ROOT, path, MDI_ENTRY, 1, &loc);
    /* An absent final name is already a valid insertion point. Only an
     * absent intermediate directory needs the archive's implicit parents. */
    if (r == -ENOENT) {
        r = parents(writer, path);
        if (!r) r = mdi_walk(s, MD_INODE_ROOT, path, MDI_ENTRY, 1, &loc);
    }
    if (!r && loc.exists && loc.node.native) {
        if (!writer->direct || kind!=S_IFDIR || loc.node.kind!=S_IFDIR || !plain_member(entry)
                || mode!=(mode_t)loc.node.mode || loc.node.uid!=archive_entry_uid(entry)
                || loc.node.gid!=archive_entry_gid(entry)) return -EEXIST;
        if (!writer->late) r=mdi_prepare(s,"SELECT 1 FROM temp.layer_paths WHERE path=?1 AND early=1",&writer->late);
        if (!r) r=mdi_sql_error(sqlite3_bind_text(writer->late,1,path,-1,SQLITE_STATIC));
        if (!r) {
            int rc=mdi_step(s,writer->late);
            r=rc==SQLITE_ROW ? 0 : rc==SQLITE_DONE ? -EEXIST : mdi_sql_failure(rc);
        }
        r=mdi_query_release(writer->late,r);
        return r ? r : record_metadata(writer,entry,path,mode);
    }
    if (!r && loc.exists && (link || kind != S_IFDIR || loc.node.kind != S_IFDIR))
        r = remove_tree(s, &loc, 0);
    if (r) return r;
    if (link) {
        if (loc.parent.native && (r=mdi_leaf_import_promote(s,&loc.parent))) return r;
        char target[PATH_MAX];
        r = path_name(link, target);
        char *guest_target=target;
        if (!r && tree) {
            guest_target=proot_relative(tree,target);
            if (!guest_target || !*guest_target) r=-EINVAL;
        }
        if (!r && !writer->link) r = mdi_prepare(s,
            "INSERT INTO temp.layer_links(parent,name,target,capability) VALUES(?1,?2,?3,?4)", &writer->link);
        sqlite3_stmt *q = writer->link;
        if (!r) r = mdi_bind_id(q, 1, loc.parent.id);
        if (!r) r = mdi_bind_name(q, 2, loc.name);
        if (!r) r = mdi_sql_error(sqlite3_bind_text(q, 3, guest_target, -1, SQLITE_STATIC));
        if (!r && capability) r = mdi_sql_error(sqlite3_bind_blob(q,4,capability,capability_size,SQLITE_STATIC));
        if (!r) r = mdi_sql_error(mdi_step(s, q));
        return mdi_query_release(q,r);
    }
    struct mdi_node node = loc.node;
    int fd = -1;
    uint64_t size = kind == S_IFREG ? (uint64_t)archive_entry_size(entry) : 0;
    if (size > MD_IMAGE_MAX_BYTES - *bytes) return -EFBIG;
    if (writer->direct) {
        r=direct_member(writer,ar,entry,path,&loc,size);
        if (r<0) return r;
        if (r) { *bytes+=size; return 0; }
        if (loc.parent.native && (r=mdi_leaf_import_promote(s,&loc.parent))) return r;
    }
    if (!(loc.exists && kind == S_IFDIR && loc.node.kind == S_IFDIR)) {
        const char *target = kind == S_IFLNK ? archive_entry_symlink(entry) : NULL;
        if (kind == S_IFLNK && (!target || !*target || strlen(target) >= PATH_MAX)) return -EINVAL;
        int shared = source && kind == S_IFREG;
        if (shared) {
            char backing[33]; md_image_pool_name(index, backing);
            struct stat st;
            if (fstatat(s->lifetime->sources[source], backing, &st, AT_SYMLINK_NOFOLLOW)) r = -errno;
            else if (!S_ISREG(st.st_mode) || st.st_size != archive_entry_size(entry)
                    || (st.st_mode & 07777) != mdi_catalogue_file_mode(archive_entry_perm(entry))
                    || st.st_mtim.tv_sec != archive_entry_mtime(entry)
                    || st.st_mtim.tv_nsec != archive_entry_mtime_nsec(entry)) r = -ESTALE;
            if (!r) r = mdi_import_shared(s, source, backing, md_fd_identity(&st), &node);
            /* Reapplying a layer can replace one name while a hardlink retains
             * its previous inode. Equal provenance must not merge those objects. */
            if (r == -EEXIST) { shared = 0; r = 0; }
        }
        if (!r && !shared) {
            if (kind == S_IFREG)
                r = mdi_allocate_filled(s,NULL,&node,fill_entry,&(struct entry_body){ar,size});
            else r = mdi_allocate(s, kind, kind == S_IFDIR ? 0700 : 0600, O_RDWR, target,
                kind == S_IFDIR ? loc.parent.id : NULL, &node, &fd);
        }
        if (!r && device) r=mdi_device_number(s,&node,
            makedev(archive_entry_rdevmajor(entry),archive_entry_rdevminor(entry)));
        if (!r) r = mdi_add_name(s, loc.parent.id, loc.name, node.id);
    }
    if (fd >= 0 && close(fd) && !r) r = -errno;
    if (!r) *bytes += size;
    if (!r) r = record_metadata(writer, entry, node.id, mode);
    if (!r && capability) r = mdi_file_capability(s,&node,capability,capability_size);
    if (!r && attributes) r=restore_attributes(s,&node,entry,backup);
    return r;
}
static int links(struct md_inode_store *s) {
    sqlite3_stmt *ready=NULL,*wake=NULL,*remove=NULL,*wait=NULL;
    int r=mdi_prepare(s,"SELECT rowid,parent,name,target,capability,ready FROM temp.layer_links "
        "WHERE ready IS NOT NULL ORDER BY ready,rowid LIMIT 1",&ready);
    if (!r) r=mdi_prepare(s,"UPDATE temp.layer_links SET ready=?1+(rowid<=?2),waiting_parent=NULL,waiting_name=NULL "
        "WHERE waiting_parent=?3 AND waiting_name=?4",&wake);
    if (!r) r=mdi_prepare(s,"DELETE FROM temp.layer_links WHERE rowid=?1",&remove);
    if (!r) r=mdi_prepare(s,"UPDATE temp.layer_links SET ready=NULL,waiting_parent=?2,waiting_name=?3 WHERE rowid=?1",&wait);
    /* Preserve pass/entry ordering (including capability writes), but wake
     * only links waiting for a newly published name. */
    while (!r) {
        sqlite3_stmt *q=ready;
        int rc=mdi_step(s,q);
        if (rc==SQLITE_DONE) break;
        if (rc!=SQLITE_ROW) { r=mdi_sql_failure(rc); break; }
        sqlite3_int64 id=sqlite3_column_int64(q,0),round=sqlite3_column_int64(q,5);
        char parent[33],name[NAME_MAX+1];
        r=mdi_read_id(q,1,parent);
        if (!r) r=mdi_read_name(q,2,name);
        struct mdi_location target={0};
        int found=r ? r : mdi_walk(s,MD_INODE_ROOT,(const char *)sqlite3_column_text(q,3),MDI_NOFOLLOW,0,&target);
        if (!r && !found && target.node.kind==S_IFDIR) r=-EPERM;
        if (!r && !found && target.node.native) r=mdi_leaf_import_promote(s,&target.node);
        if (!r && !found) {
            r=mdi_add_name(s,parent,name,target.node.id);
            if (!r && sqlite3_column_type(q,4)!=SQLITE_NULL)
                r=mdi_file_capability(s,&target.node,sqlite3_column_blob(q,4),sqlite3_column_bytes(q,4));
        }
        r=mdi_query_release(q,r);
        if (!r && !found) {
            r=mdi_sql_error(sqlite3_bind_int64(wake,1,round));
            if (!r) r=mdi_sql_error(sqlite3_bind_int64(wake,2,id));
            if (!r) r=mdi_bind_id(wake,3,parent);
            if (!r) r=mdi_bind_name(wake,4,name);
            if (!r) r=mdi_sql_error(mdi_step(s,wake));
            r=mdi_query_release(wake,r);
            if (!r) r=mdi_sql_error(sqlite3_bind_int64(remove,1,id));
            if (!r) r=mdi_sql_error(mdi_step(s,remove));
            r=mdi_query_release(remove,r);
        } else if (!r && found==-ENOENT && *target.parent.id) {
            r=mdi_sql_error(sqlite3_bind_int64(wait,1,id));
            if (!r) r=mdi_bind_id(wait,2,target.parent.id);
            if (!r) r=mdi_bind_name(wait,3,target.name);
            if (!r) r=mdi_sql_error(mdi_step(s,wait));
            r=mdi_query_release(wait,r);
        } else if (!r) r=found;
    }
    sqlite3_finalize(ready); sqlite3_finalize(wake); sqlite3_finalize(remove); sqlite3_finalize(wait);
    if (!r) {
        sqlite3_stmt *q=NULL;
        r=mdi_prepare(s,"SELECT 1 FROM temp.layer_links LIMIT 1",&q);
        int rc=r ? SQLITE_ERROR : mdi_step(s,q);
        if (!r) r=rc==SQLITE_DONE ? 0 : rc==SQLITE_ROW ? -ENOENT : mdi_sql_failure(rc);
        sqlite3_finalize(q);
    }
    return r;
}
static int metadata(struct md_inode_store *s, int preserve) {
    sqlite3_stmt *q = NULL;
    int r = mdi_prepare(s, "SELECT object,mode,seconds,nanos,uid,gid,atime,atime_nanos FROM temp.image_metadata", &q);
    while (!r) {
        int rc = mdi_step(s, q);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = mdi_sql_failure(rc); break; }
        struct mdi_node node;
        const char *key=(const char *)sqlite3_column_text(q,0);
        int direct=key && key[0]=='/';
        r=direct ? mdi_walk_node(s,MD_INODE_ROOT,key,MDI_ENTRY,&node,NULL) : mdi_column_node(s,q,0,&node);
        if (r) break;
        const char *object=node.id;
        struct timespec times[2] = {{0, UTIME_OMIT},
            {sqlite3_column_int64(q, 2), sqlite3_column_int64(q, 3)}};
        if (sqlite3_column_type(q, 6) != SQLITE_NULL)
            times[0] = (struct timespec){sqlite3_column_int64(q, 6), sqlite3_column_int64(q, 7)};
        if (direct) {
            if (node.kind!=S_IFDIR) { r=-ESTALE; break; }
            int fd=mdi_backing_open(s,&node,O_RDONLY|O_DIRECTORY);
            if (fd<0) r=fd;
            else r=md_image_finish_file(fd,futimens(fd,times) ? -errno : 0);
            continue;
        }
        if (!r && preserve) r = mdi_metadata(s, &node, (uint32_t)sqlite3_column_int64(q, 4),
            (uint32_t)sqlite3_column_int64(q, 5), (mode_t)sqlite3_column_int(q, 1));
        if (!r && node.kind == S_IFLNK && utimensat(s->objects, object, times, AT_SYMLINK_NOFOLLOW)) r = -errno;
        int carrier=!r && (node.kind==S_IFIFO || node.kind==S_IFCHR || node.kind==S_IFBLK);
        if (!r && carrier) {
            if (utimensat(s->objects, object, times, AT_SYMLINK_NOFOLLOW)) r = -errno;
            if (!r && !preserve) r = mdi_metadata(s, &node, node.uid, node.gid, sqlite3_column_int(q, 1));
        }
        if (!r && node.kind != S_IFLNK && !carrier && !node.shared) {
            int fd = openat(s->objects, object, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) r = -errno;
            else {
                if ((!preserve && fchmod(fd, (mode_t)sqlite3_column_int(q, 1) & 01777))
                        || futimens(fd, times)) r = -errno;
                r = md_image_finish_file(fd, r);
            }
        }
        if (!r && !preserve && node.shared) r = mdi_metadata(s, &node, geteuid(), getegid(),
            (mode_t)sqlite3_column_int(q, 1) & 01777);
        if (!r && preserve) r=mdi_acl_chmod(s,&node,(mode_t)sqlite3_column_int(q,1));
        if (!r && !preserve && node.acl_mask) r=-ENOTSUP;
    }
    sqlite3_finalize(q); return r;
}
enum tree_layout { TREE_LAYER, TREE_ROOTFS, TREE_BACKUP, TREE_PROOT_DISTRO, TREE_RESTORE };
#define IMAGE_METADATA "CREATE TEMP TABLE IF NOT EXISTS image_metadata(object TEXT PRIMARY KEY,mode INTEGER," \
    "seconds INTEGER,nanos INTEGER,uid INTEGER,gid INTEGER,atime INTEGER,atime_nanos INTEGER);"
static int read_tree(struct md_inode_store *s, int fd, uint64_t *bytes, uint64_t *entries, enum tree_layout layout, int objects) {
    int overlay=layout==TREE_LAYER, backup=layout==TREE_BACKUP || layout==TREE_RESTORE;
    int r = mdi_begin(s, 1);
    if (r) return r;
    int source = 0;
    if (objects >= 0) r = mdi_source_register(s, objects, &source);
    if (!r && source) r = mdi_sources_open(s);
    /* A layer publishes one transaction. Keep individual data barriers, but
     * flush its shared backing directory only before that transaction commits. */
    int batching=0;
    if (!r) { r=mdi_sync_batch_begin(s); batching=!r; }
    if (!r) r = mdi_sql(s, IMAGE_METADATA
        "CREATE TEMP TABLE layer_links(parent TEXT,name BLOB,target TEXT,capability BLOB,ready INTEGER DEFAULT 0,waiting_parent TEXT,waiting_name BLOB,UNIQUE(parent,name));"
        "CREATE INDEX temp.layer_links_ready ON layer_links(ready) WHERE ready IS NOT NULL;"
        "CREATE INDEX temp.layer_links_waiting ON layer_links(waiting_parent,waiting_name) WHERE waiting_parent IS NOT NULL;"
        "CREATE TEMP TABLE layer_acls(path TEXT,type INTEGER,value BLOB,PRIMARY KEY(path,type));");
    struct layer_writer writer = {.store=s,.direct=layout==TREE_RESTORE && s->native_files};
    if (!r) r=mdi_sql(s,writer.direct ? "CREATE TEMP TABLE layer_paths(path TEXT PRIMARY KEY,tree INTEGER,file INTEGER,directory INTEGER,early INTEGER)"
        : "CREATE TEMP TABLE layer_paths(path TEXT PRIMARY KEY)");
    if (!r) r=mdi_prepare(s,writer.direct ? "INSERT INTO temp.layer_paths VALUES(?1,?2,?3,?4,NULL)"
        : "INSERT INTO temp.layer_paths VALUES(?1)",&writer.path);
    enum { SCAN, FILES };
    int start=overlay || writer.direct ? SCAN : FILES;
    for (int pass=start; pass<=FILES && !r; ++pass) {
        int first=pass==start;
        struct archive *ar = archive_read_new();
        if (!ar) { r = -ENOMEM; break; }
        struct md_image_xz *xz;
        r = md_image_tar_open(ar, fd, !overlay && !backup, &xz);
        struct archive_entry *entry;
        uint64_t index = 0;
        struct proot_tree tree={0};
        while (!r) {
            int rc = archive_read_next_header(ar, &entry);
            if (rc == ARCHIVE_EOF) break;
            if (rc != ARCHIVE_OK) { r = -EBADMSG; break; }
            ++index;
            if (first && ++*entries > MD_IMAGE_MAX_ENTRIES) { r = -EFBIG; break; }
            char path[PATH_MAX];
            const char *name_in = archive_entry_pathname(entry);
            r = path_name(name_in, path);
            if (!r && first) r = unique_path(&writer,path,entry);
            if (r) break;
            char *guest=path;
            if (layout==TREE_PROOT_DISTRO) {
                r=proot_member(&tree,entry,path,&guest);
                if (r || !guest) continue;
            }
            const char *name = strrchr(guest, '/') + 1;
            int marker = overlay && !strncmp(name, ".wh.", 4);
            if (marker && (archive_entry_filetype(entry) != S_IFREG || archive_entry_size(entry) != 0
                    || archive_entry_hardlink(entry))) { r = -EINVAL; break; }
            if (pass == SCAN && marker) { int removed = whiteout(s, guest); if (removed < 0) r = removed; }
            if (pass == FILES && !marker) r = entry_file(&writer, ar, entry, guest, bytes, source, index, backup,
                layout==TREE_PROOT_DISTRO ? &tree : NULL);
            if (r) fprintf(stderr,"Guest image: entry %s: %s\n",path,strerror(-r));
        }
        if (!r && layout==TREE_PROOT_DISTRO && (!tree.saw_root || !tree.saw_child)) r=-EINVAL;
        if (r==-EINVAL && layout==TREE_PROOT_DISTRO)
            fprintf(stderr,"Guest image: expected one PRoot-Distro backup with NAME/rootfs/\n");
        int close_result = md_image_tar_close(ar, xz, !r && first);
        if (!r) r = close_result;
        if (!r && pass==SCAN && writer.direct) r=restore_owners(s);
    }
    sqlite3_finalize(writer.path);
    sqlite3_finalize(writer.parent);
    sqlite3_finalize(writer.late);
    sqlite3_finalize(writer.metadata);
    if (!r && writer.link) r = links(s);
    sqlite3_finalize(writer.link);
    if (!r) r = md_image_acls_finish(s);
    if (!r) r = mdi_sql(s, "DROP TABLE temp.layer_links; DROP TABLE temp.layer_paths; DROP TABLE temp.layer_acls");
    if (!r) r=mdi_sync(s,s->objects);
    if (batching) r=mdi_sync_batch_end(s,r);
    return mdi_commit(s, r);
}
int md_image_layer(struct md_inode_store *s, int fd, uint64_t *bytes, uint64_t *entries) {
    return read_tree(s, fd, bytes, entries, TREE_LAYER, -1);
}
int md_image_layer_shared(struct md_inode_store *s, int fd, int objects, uint64_t *bytes, uint64_t *entries) {
    return read_tree(s, fd, bytes, entries, TREE_LAYER, objects);
}
int md_image_rootfs(struct md_inode_store *s, int fd, uint64_t *bytes, uint64_t *entries) {
    return read_tree(s, fd, bytes, entries, TREE_ROOTFS, -1);
}
int md_image_proot_distro(struct md_inode_store *s, int fd, uint64_t *bytes, uint64_t *entries) {
    return read_tree(s, fd, bytes, entries, TREE_PROOT_DISTRO, -1);
}
int md_image_backup_tree(struct md_inode_store *s, int fd, uint64_t *bytes, uint64_t *entries,int direct) {
    return read_tree(s, fd, bytes, entries, direct ? TREE_RESTORE : TREE_BACKUP, -1);
}
int md_image_layers_finish(struct md_inode_store *s, struct md_image_owner_policy identity) {
    int r = mdi_begin(s, 1);
    if (r) return r;
    /* The unpublished tree stays traversable while applying layers. Final
     * permissions belong to publication, not the importer's access rights. */
    r=mdi_sql(s,IMAGE_METADATA);
    if (!r && identity.preserve_ownership) {
        struct mdi_node root;
        r = mdi_node(s, MDI_ROOT, &root);
        if (!r) r = mdi_metadata(s, &root, 0, 0, 0755);
    }
    if (!r) r = metadata(s, identity.preserve_ownership);
    if (!r) r = mdi_sql(s, identity.guest_users ? "INSERT INTO properties VALUES('image-users',1)"
        : "INSERT INTO properties VALUES('image-users',0)");
    if (!r) r = mdi_sql(s, "DROP TABLE temp.image_metadata");
    if (!r) r=mdi_retire_detached_objects(s);
    if (!r) r=mdi_sources_prune(s);
    s->sync_requested=1;
    r=mdi_commit(s,r);
    if (!r) {
        r=mdi_begin(s,0);
        if (!r) r=mdi_finish(s,mdi_discard_untracked_backings(s));
    }
    return r;
}
