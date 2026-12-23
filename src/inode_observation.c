#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static int descriptor_matches(const struct mdi_node *node,const struct stat *st) {
    mode_t kind=st->st_mode&S_IFMT;
    return kind==mdi_backing_kind(node->kind) || (kind==node->kind && kind!=S_IFSOCK);
}

int mdi_directory_pin(const struct md_inode_store *s,const struct mdi_node *node) {
    const struct mdi_directory_pins *pins=s->directory_pins;
    if (!pins || node->kind!=S_IFDIR || node->source || !node->attached) return -1;
    for (unsigned i=0;i<pins->count;++i)
        if (pins->entries[i].device==node->device && pins->entries[i].inode==node->inode)
            return pins->entries[i].fd;
    return -1;
}
int mdi_fd_identity(struct md_inode_store *s, int fd, struct mdi_node *node, struct stat *physical) {
    const struct mdi_directory_pins *pins=s->directory_pins;
    if (pins) for (unsigned i=0;i<pins->count;++i) if (pins->entries[i].fd==fd) {
        *physical=(struct stat){.st_dev=pins->entries[i].device,
            .st_ino=pins->entries[i].inode,.st_mode=S_IFDIR};
        int r=mdi_descriptor_node(s,physical,node);
        if (r!=-EXDEV) {
            if (s->statistics) ++s->statistics->directory_pin_hits;
            return r ? r : node->kind==S_IFDIR ? 0 : -EIO;
        }
        /* The pin has ruled out a catalogue entry. Only the native
         * attributes are missing; do not query that identity again. */
        if (fstat(fd,physical)) return -errno;
        if (!S_ISDIR(physical->st_mode) || physical->st_dev!=pins->entries[i].device
                || physical->st_ino!=pins->entries[i].inode) return -EIO;
        return mdi_leaf_descriptor(s,fd,physical,node);
    }
    if (fstat(fd,physical)) return -errno;
    int r=mdi_descriptor_node(s,physical,node);
    if (r==-EXDEV) return mdi_leaf_descriptor(s,fd,physical,node);
    return !r && !descriptor_matches(node,physical) ? -EIO : r;
}
int mdi_fd(struct md_inode_store *s, int fd, struct mdi_node *node) {
    struct stat physical;
    return mdi_fd_identity(s,fd,node,&physical);
}

static void project_kind(const struct mdi_node *node,struct stat *st) {
    st->st_mode = (st->st_mode & ~S_IFMT) | node->kind;
    if (node->kind == S_IFIFO || node->kind == S_IFCHR || node->kind == S_IFBLK)
        st->st_size = st->st_blocks = 0;
    st->st_rdev = node->rdev;
}
static int backing_identity(const struct mdi_node *node,struct stat *st) {
    if (st->st_dev!=node->device || st->st_ino!=node->inode ||
            (st->st_mode&S_IFMT)!=mdi_backing_kind(node->kind)) return -EIO;
    project_kind(node,st);
    return 0;
}
int mdi_backing_fstat(const struct mdi_node *node,int fd,struct stat *st) {
    return fstat(fd,st) ? -errno : backing_identity(node,st);
}
int mdi_backing_stat(struct md_inode_store *s, const struct mdi_node *node, struct stat *st) {
    if (node->descriptor) return mdi_backing_fstat(node,node->descriptor-1,st);
    int directory = mdi_backing_directory(s, node);
    return directory < 0 ? directory : fstatat(directory, node->backing, st, AT_SYMLINK_NOFOLLOW) ? -errno : backing_identity(node, st);
}

int mdi_fstat_origin(struct md_inode_store *s, int fd, struct mdi_node *node, struct stat *st, int native_leaf) {
    if (fstat(fd, st)) return -errno;
    return mdi_fstat_observed(s,fd,node,st,native_leaf);
}
int mdi_fstat_observed(struct md_inode_store *s,int fd,struct mdi_node *node,struct stat *st,int native_leaf) {
    if (s->statistics) s->statistics->link_count_queries++;
    int r = mdi_descriptor_node(s, st, node);
    /* The pipe is the data endpoint. Named FIFO metadata, including times,
     * belongs to its backing inode just as it does for path-based stat. */
    if (!r && S_ISFIFO(st->st_mode) && node->kind==S_IFIFO) return mdi_stat(s,node,st);
    if (r==-EXDEV && native_leaf && S_ISREG(st->st_mode) && st->st_nlink<=1 && st->st_dev==s->lifetime->device) {
        /* The retained pin proves membership, not metadata. A catalogue entry
         * above takes precedence after hardlink/OCI/COW promotion. */
        unsigned acl=0;
        r=mdi_native_project(s->file_owner,fd,st,&acl);
        if (!r) *node=(struct mdi_node){.native=1,.descriptor=fd+1,.kind=S_IFREG,
            .device=st->st_dev,.inode=st->st_ino,.logical_device=s->volume,.logical_inode=st->st_ino,
            .links=st->st_nlink,.attached=!!st->st_nlink,.mode=st->st_mode&07777,.uid=st->st_uid,.gid=st->st_gid,
            .acl_mask=acl};
    }
    if (r==-EXDEV) r=mdi_leaf_descriptor(s,fd,st,node);
    if (!r && !descriptor_matches(node,st)) r=-EIO;
    if (!r) mdi_stat_project(node,st);
    return r;
}
int mdi_fstat(struct md_inode_store *s, int fd, struct mdi_node *node, struct stat *st) {
    return mdi_fstat_origin(s,fd,node,st,0);
}
int mdi_observe_regular_stat(struct md_inode_store *s,struct stat *st,const char *proc_path,int native_birth) {
    if (!S_ISREG(st->st_mode)) return -EXDEV;
    int r=mdi_begin(s,0);
    if (r) return r;
    struct stat projected=*st;
    struct mdi_node node;
    r=mdi_descriptor_node(s,st,&node);
    if (!r) {
        /* Regular backings can also carry a non-regular logical object. */
        if (node.kind!=S_IFREG) r=-EXDEV;
        else mdi_stat_project(&node,&projected);
    } else if (r==-EXDEV && native_birth && st->st_nlink<=1 && st->st_dev==s->lifetime->device) {
        r=mdi_native_project_proc(s->file_owner,proc_path,&projected);
        if (!r) projected.st_dev=s->volume;
    }
    r=mdi_finish(s,r);
    if (!r) *st=projected;
    return r;
}

static void project_metadata(const struct mdi_node *node,struct stat *st) {
    nlink_t native_children=node->kind==S_IFDIR && !node->native && node->attached &&
        !node->source && node->mode>=0 && st->st_nlink>2 ? st->st_nlink-2 : 0;
    if (node->mode >= 0) { st->st_mode = node->kind | node->mode; st->st_uid = node->uid; st->st_gid = node->gid; }
    /* A directory route can outlive a mkdir beneath it. Its physical link
     * count, unlike the identity of the route, is not a reusable fact. */
    if (!node->native) st->st_nlink=node->links+native_children;
    st->st_ino = node->logical_inode; st->st_dev = node->logical_device;
}
void mdi_stat_project(const struct mdi_node *node,struct stat *st) {
    project_kind(node,st);
    project_metadata(node,st);
}
int mdi_stat(struct md_inode_store *s, const struct mdi_node *node, struct stat *st) {
    int r = mdi_backing_stat(s, node, st);
    if (!r) project_metadata(node,st);
    return r;
}

static int object_id(struct md_inode_store *s, int fd, char out[33],int root) {
    if (!out) return -EFAULT;
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_node node;
    r = mdi_fd(s, fd, &node);
    if (!r && root && node.kind!=S_IFDIR) r=-ENOTDIR;
    if (!r && root && node.native) r=mdi_leaf_promote(s,&node);
    if (!r) memcpy(out, node.id, sizeof(node.id));
    return mdi_finish(s, r);
}
int md_inode_object_id(struct md_inode_store *s,int fd,char out[33]) {
    return object_id(s,fd,out,0);
}
int md_inode_root_id(struct md_inode_store *s,int fd,char out[33]) {
    return object_id(s,fd,out,1);
}
static int stat_location(struct md_inode_store *s,const struct mdi_node *node) {
    struct mdi_stat_location *p=s->stat_location;
    p->device=node->device; p->inode=node->inode;
    p->root=!strcmp(node->id,s->lifetime->scope);
    return p->path && (!p->directory_only || node->kind==S_IFDIR);
}
int md_inode_stat(struct md_inode_store *s, int dirfd, const char *path, int flags, struct stat *st) {
    if (!st) return -EFAULT;
    if (flags & ~AT_SYMLINK_NOFOLLOW) return -EINVAL;
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_location loc;
    struct mdi_stat_location *p=s->stat_location;
    enum mdi_follow follow=flags&AT_SYMLINK_NOFOLLOW ? MDI_NOFOLLOW : MDI_FOLLOW;
    r=p && p->path ? mdi_walk_stat(s,dirfd,path,follow,&loc,st)
        : mdi_walk_node(s,dirfd,path,follow,p ? &loc.node : NULL,st);
    if (!r && p && stat_location(s,&loc.node) && mdi_location_path(s,&loc,p->path,PATH_MAX)) p->path[0]=0;
    return mdi_finish(s, r);
}
int md_inode_fstat_origin(struct md_inode_store *s, int fd, struct stat *st, int native_leaf) {
    if (!st) return -EFAULT;
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_node node;
    struct mdi_stat_location *p=s->stat_location;
    r = mdi_fstat_origin(s, fd, &node, st, native_leaf && (!p || p->directory_only));
    if (!r && p && stat_location(s,&node) && mdi_node_path(s,&node,p->path,PATH_MAX)) p->path[0]=0;
    return mdi_finish(s, r);
}
int md_inode_fstat(struct md_inode_store *s, int fd, struct stat *st) {
    return md_inode_fstat_origin(s,fd,st,0);
}
