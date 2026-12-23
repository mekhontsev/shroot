#define _GNU_SOURCE
#include "inode_leaf.h"
#include "inode_native.h"
#include "host_open.h"
#include "image_import.h"
#include "image_oci_archive.h"
#include "image_backup.h"
#include "image_publish.h"
#include "image_layer.h"
#include "image_io.h"
#include "image_launch.h"
#include "fs_operation.h"
#include "inode_internal.h"
#include "inode_xattr.h"
#include <archive.h>
#include <archive_entry.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

static const char default_config[] = "{\"architecture\":\"arm64\",\"os\":\"linux\",\"config\":{\"Cmd\":[\"/bin/sh\"],\"WorkingDir\":\"/\"}}";
static int archive_attribute(void *entry, unsigned type, const void *value, size_t size) {
    const char *name = type == MDI_FILE_CAPABILITY ? MD_FILE_CAPABILITY_NAME :
        type == MD_ACL_ACCESS ? MD_ACL_ACCESS_NAME : MD_ACL_DEFAULT_NAME;
    archive_entry_xattr_add_entry(entry, name, value, size);
    return 0;
}
static int attributes(struct md_inode_store *s, const struct mdi_node *node, struct archive_entry *entry,
        char *names, size_t capacity) {
    ssize_t size = mdi_xattr_names(s, node, names, capacity, 1);
    if (size < 0) return (int)size;
    int r = 0;
    for (size_t at = 0; !r && at < (size_t)size;) {
        const char *name = names + at;
        size_t length = strnlen(name, (size_t)size-at);
        if (length == (size_t)size-at) { r = -EIO; break; }
        at += length+1;
        if (strncmp(name, "user.", 5) && !mdi_xattr_virtual(name)) { r = -ENOTSUP; break; }
        ssize_t count = mdi_xattr_get(s,node,name,NULL,0);
        if (count < 0 || count > MD_FS_VALUE_MAX) { r = count < 0 ? (int)count : -E2BIG; break; }
        void *value = malloc(count ? (size_t)count : 1);
        if (!value) { r = -ENOMEM; break; }
        if (mdi_xattr_get(s,node,name,value,count) != count) r = -ESTALE;
        if (!r) archive_entry_xattr_add_entry(entry, name, value, count);
        free(value);
    }
    return r;
}

struct exported_links { sqlite3_stmt *find, *add; };
static int hardlink(struct md_inode_store *s, struct exported_links *links, const struct mdi_node *node,
        const char *name, struct archive_entry *entry) {
    if (node->kind == S_IFDIR || node->links < 2) return 0;
    int r = 0;
    if (!links->find) {
        r = mdi_sql(s, "CREATE TEMP TABLE exported(object TEXT PRIMARY KEY,path TEXT NOT NULL) WITHOUT ROWID");
        if (!r) r = mdi_prepare(s, "SELECT path FROM exported WHERE object=?1", &links->find);
        if (!r) r = mdi_prepare(s, "INSERT INTO exported VALUES(?1,?2)", &links->add);
    }
    if (!r) r = mdi_bind_id(links->find, 1, node->id);
    if (!r) {
        int rc = mdi_step(s, links->find);
        if (rc == SQLITE_ROW) {
            const char *first = (const char *)sqlite3_column_text(links->find, 0);
            if (!first) r = -ENOMEM;
            else archive_entry_set_hardlink(entry, first);
        } else if (rc != SQLITE_DONE) r = mdi_sql_failure(rc);
    }
    r = mdi_query_release(links->find, r);
    if (r || archive_entry_hardlink(entry)) return r;
    r = mdi_bind_id(links->add, 1, node->id);
    if (!r) r = mdi_sql_error(sqlite3_bind_text(links->add, 2, name, -1, SQLITE_STATIC));
    if (!r) r = mdi_sql_error(mdi_step(s, links->add));
    return mdi_query_release(links->add, r);
}
struct export_state {
    struct md_inode_store *s;
    struct archive *ar;
    struct exported_links links;
    uint64_t total,entries;
    char path[PATH_MAX];
};
struct physical_walk { struct export_state *state; const struct mdi_node *dir; size_t length; };
static int write_member(struct export_state *state,struct mdi_node node,struct stat st) {
    struct md_inode_store *s=state->s;
    struct archive *ar=state->ar;
    const char *path=state->path;
    if (++state->entries>MD_IMAGE_MAX_ENTRIES) return -EFBIG;
    if (node.kind==S_IFSOCK) { fprintf(stderr,"Guest backup: omitted socket %s\n",path); return 0; }
    struct archive_entry *e = archive_entry_new();
    if (!e) return -ENOMEM;
    const char *name = *path ? path+1 : ".";
    archive_entry_set_pathname(e, name); archive_entry_set_mode(e, st.st_mode);
    archive_entry_set_uid(e, st.st_uid); archive_entry_set_gid(e, st.st_gid);
    archive_entry_set_rdev(e,st.st_rdev);
    archive_entry_set_mtime(e, st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    archive_entry_set_atime(e, st.st_atim.tv_sec, st.st_atim.tv_nsec);
    archive_entry_set_size(e, 0);
    int r = hardlink(s, &state->links, &node, name, e);
    int linked = archive_entry_hardlink(e) != NULL;
    int fd = -1;
    if (!r && !linked && node.kind == S_IFREG) {
        if (st.st_size < 0 || (uint64_t)st.st_size > MD_IMAGE_MAX_BYTES-state->total) r = -EFBIG;
        else { state->total += st.st_size; archive_entry_set_size(e, st.st_size); }
        int directory = mdi_backing_directory(s, &node);
        if (!r && directory < 0) r = directory;
        if (!r && (fd = openat(directory, node.backing, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) < 0) r = -errno;
    }
    if (!r && !linked && node.kind == S_IFLNK) {
        char target[PATH_MAX];
        ssize_t n = mdi_readlink(s, &node, target, sizeof(target), 0);
        if (n < 0) r = (int)n;
        else if ((size_t)n == sizeof(target)) r = -ENAMETOOLONG;
        else { target[n] = 0; archive_entry_set_symlink(e, target); }
    }
    char buffer[MD_FS_VALUE_MAX];
    if (!r && !linked && node.native && fd>=0) {
        struct stat physical;
        r=mdi_backing_fstat(&node,fd,&physical);
        if (!r) r=mdi_native_attributes(fd,&physical,archive_attribute,e);
    }
    if (!r && !linked && !node.native) r=mdi_stored_attributes(s,&node,archive_attribute,e);
    if (!r && !linked) r = attributes(s, &node, e, buffer, sizeof(buffer));
    if (!r && archive_write_header(ar, e) != ARCHIVE_OK) r = -EIO;
    for (off_t offset = 0; !r && fd >= 0 && offset < st.st_size;) {
        size_t n = (uint64_t)(st.st_size-offset) > sizeof(buffer) ? sizeof(buffer) : (size_t)(st.st_size-offset);
        ssize_t got = pread(fd, buffer, n, offset);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { r = got < 0 ? -errno : -EIO; break; }
        if (archive_write_data(ar, buffer, got) != got) r = -EIO;
        offset += got;
    }
    if (fd >= 0) close(fd);
    archive_entry_free(e);
    return r;
}
static int write_physical(const char *name,void *context) {
    const struct physical_walk *walk=context;
    struct export_state *state=walk->state;
    struct md_inode_store *s=state->s;
    size_t off=walk->length,len=strlen(name);
    if (len+off+2>sizeof(state->path)) return -EFBIG;
    state->path[off]='/';
    memcpy(state->path+off+1,name,len+1);
    struct mdi_node node;
    struct stat st;
    int r=mdi_leaf_lookup(s,walk->dir,name,&node,&st,NULL);
    if (!r) r=write_member(state,node,st);
    if (!r && node.kind==S_IFDIR) {
        struct physical_walk sub={state,&node,len+off+1};
        r=mdi_leaf_snapshot(s,&node,write_physical,&sub);
    }
    state->path[off]=0;
    return r;
}
static int write_tree(struct md_inode_store *s, struct archive *ar) {
    struct export_state state={.s=s,.ar=ar};
    sqlite3_stmt *q = NULL;
    int r = mdi_prepare(s, "WITH RECURSIVE tree(object,path,depth) AS (SELECT '" MDI_ROOT "','',0 UNION ALL "
        "SELECT n.object,t.path||'/'||CAST(n.name AS TEXT),t.depth+1 FROM tree t JOIN names n ON n.parent=t.object) "
        "SELECT object,path FROM tree ORDER BY depth,path", &q);
    while (!r) {
        int rc = mdi_step(s, q); if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = mdi_sql_failure(rc); break; }
        const char *path = (const char *)sqlite3_column_text(q, 1);
        int length=sqlite3_column_bytes(q,1);
        if (!path || memchr(path,0,(size_t)length)) { r=-EIO; break; }
        if (length >= PATH_MAX) { r=-EFBIG; break; }
        memcpy(state.path,path,length+1);
        struct mdi_node node; struct stat st;
        r=mdi_column_node(s,q,0,&node);
        if (!r) r=mdi_stat(s,&node,&st);
        if (!r) r=write_member(&state,node,st);
        if (!r && node.kind==S_IFDIR && !node.source && !s->readonly) {
            struct physical_walk walk={&state,&node,(size_t)length};
            r=mdi_leaf_snapshot(s,&node,write_physical,&walk);
        }
    }
    sqlite3_finalize(state.links.find);
    sqlite3_finalize(state.links.add);
    sqlite3_finalize(q); return r;
}
int md_image_backup(const char *store, const char *destination) {
    struct md_inode_store *s = NULL;
    int r = md_inode_store_open_exclusive(store, &s);
    if (r) return r;
    char *config = NULL;
    r = md_image_config_read(s, &config);
    if (r == -ENOENT) r = (config = strdup(default_config)) ? 0 : -ENOMEM;
    sqlite3_stmt *q = NULL;
    int guest_users = 0;
    if (!r) r = mdi_prepare(s, "SELECT value FROM properties WHERE key='image-users'", &q);
    if (!r) {
        int rc = mdi_step(s, q);
        if (rc == SQLITE_ROW) guest_users = sqlite3_column_int(q, 0) != 0;
        else if (rc != SQLITE_DONE) r = mdi_sql_failure(rc);
    }
    sqlite3_finalize(q);
    struct md_image_publish publication = {.parent=-1, .stage=-1};
    if (!r) r = md_image_publish_begin(destination, &publication);
    int fd = -1;
    if (!r && (fd = openat(publication.stage, "store", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)) < 0) r = -errno;
    int layer = -1;
    if (!r && (layer=(int)md_host_temporary(publication.stage,".",0600))<0) r=layer;
    struct archive *ar = archive_write_new();
    if (!ar && !r) r = -ENOMEM;
    /* PAX must preserve guest pathname and link bytes, not transcode from the host locale. */
    if (!r && (archive_write_set_format_pax(ar) != ARCHIVE_OK ||
            archive_write_set_options(ar,"hdrcharset=BINARY,xattrheader=SCHILY") != ARCHIVE_OK ||
            archive_write_open_fd(ar, layer) != ARCHIVE_OK)) r = -EIO;
    if (!r) r = write_tree(s, ar);
    if (ar) { if (archive_write_close(ar) != ARCHIVE_OK && !r) r = -EIO; archive_write_free(ar); }
    if (!r) r=md_oci_archive_write(fd,layer,s->db,config,guest_users);
    if (layer>=0) close(layer);
    if (fd >= 0) r = md_image_finish_file(fd, r);
    if (!r) r = md_image_publish_data(&publication);
    md_image_publish_close(&publication);
    free(config); md_inode_store_close(s); return r;
}
static int archive_install(int snapshot, struct md_image_publish *p, enum md_archive_kind kind) {
    if (kind==MD_ARCHIVE_BACKUP) return md_image_import_archive(snapshot,p,NULL,1,NULL,1);
    struct md_inode_store *s = NULL;
    int r = md_inode_store_open(p->path, 1, &s);
    uint64_t bytes = 0, entries = 0;
    if (!r) r = kind==MD_ARCHIVE_PROOT_DISTRO ? md_image_proot_distro(s,snapshot,&bytes,&entries)
        : md_image_rootfs(s, snapshot, &bytes, &entries);
    if (!r) r = md_image_layers_finish(s,
        (struct md_image_owner_policy){.preserve_ownership=1, .guest_users=1});
    if (!r) r = md_image_save(s->lifetime->root, "image-config.json", default_config);
    if (!r) r = md_inode_store_seal(s);
    if (!r && fsync(s->lifetime->root)) r = -errno;
    md_inode_store_close(s);
    if (!r) r = md_image_publish_store(p);
    return r;
}
int md_image_archive_snapshot(int snapshot, const char *destination, enum md_archive_kind kind) {
    struct md_image_publish p = {.parent=-1, .stage=-1};
    int r = md_image_publish_begin(destination, &p);
    if (!r && lseek(snapshot,0,SEEK_SET)<0) r=-errno;
    if (!r) r=archive_install(snapshot,&p,kind);
    md_image_publish_close(&p); return r;
}
int md_image_archive_import(const char *archive, const char *destination, enum md_archive_kind kind) {
    int fd = open(archive, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct md_image_publish p = {.parent=-1, .stage=-1};
    int r = md_image_publish_begin(destination, &p);
    int snapshot = -1;
    if (!r) r = md_image_snapshot(fd, p.stage, MD_IMAGE_MAX_BYTES, &snapshot, NULL);
    if (!r) r=archive_install(snapshot,&p,kind);
    if (snapshot>=0) close(snapshot);
    md_image_publish_close(&p); close(fd); return r;
}
