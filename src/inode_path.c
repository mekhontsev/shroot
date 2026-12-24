#define _GNU_SOURCE
#include "inode_internal.h"
#include "path_cursor.h"
#include "inode_leaf.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>

int mdi_host_boundary(struct md_inode_store *s, const char *parent, const char *name, const char *tail, uint64_t resolve) {
    if (!s->boundary || strcmp(mdi_root(s),s->lifetime->scope)
            || strcmp(parent,s->lifetime->scope)) return 0;
    if (strcmp(name,"proc") && strcmp(name,"dev")) return 0;
    const char *next=md_path_skip_slashes(tail);
    if (!strcmp(name,"dev") && md_path_dev_shm(next)) return 0;
    s->boundary->mount_root=!*next;
    s->boundary->native_directory=!strcmp(name,"dev");
    if ((resolve&RESOLVE_NO_XDEV) || (*next && !s->boundary->native_directory
            && (resolve&(RESOLVE_IN_ROOT|RESOLVE_BENEATH)))) return -EXDEV;
    if (!s->boundary->path) return MD_FS_HOST_PATH;
    int n=snprintf(s->boundary->path,s->boundary->capacity,"/%s%s",name,tail);
    return n<0 || (size_t)n>=s->boundary->capacity ? -ENAMETOOLONG : MD_FS_HOST_PATH;
}

int mdi_path_step(struct md_inode_store *s, const struct mdi_node *current,
        const char *name, const char *tail, uint64_t resolve, struct mdi_node *next,struct stat *attributes,
        struct mdi_path_pin *pin) {
    int r=mdi_access(s,current,X_OK);
    if (!r) r=mdi_host_boundary(s,current->id,name,tail,resolve);
    if (r) return r;
    if (!strcmp(name,".") || (!strcmp(name,"..") && !strcmp(current->id,mdi_root(s)))) {
        *next=*current;
    } else if (!strcmp(name,"..")) {
        r=mdi_leaf_parent(s,current,next);
    } else {
        r=mdi_lookup(s,current,name,next,attributes,pin);
        if (r) return r;
        if (s->mount_boundary && md_inode_mount_contains(s->mount_boundary,next->device,next->inode)) return -EXDEV;
        return 0;
    }
    if (!r && s->mount_boundary && md_inode_mount_contains(s->mount_boundary,next->device,next->inode)) return -EXDEV;
    return !r && attributes ? mdi_stat(s,next,attributes) : r;
}
struct walk_result {
    struct mdi_location *location;
    struct mdi_node *node;
    struct stat *attributes;
    struct mdi_path_pin *pin;
};
static int walk_from(struct md_inode_store *,const struct mdi_node *,const char *,size_t,enum mdi_follow,int,uint64_t,
        const struct walk_result *);
static int walk(struct md_inode_store *,int,const char *,enum mdi_follow,int,uint64_t,const struct walk_result *);
int mdi_walk(struct md_inode_store *s, int dirfd, const char *path,
        enum mdi_follow follow, int missing, struct mdi_location *out) {
    return mdi_walk_resolved(s, dirfd, path, follow, missing, 0, out);
}
int mdi_walk_resolved(struct md_inode_store *s, int dirfd, const char *path,
        enum mdi_follow follow, int missing, uint64_t resolve, struct mdi_location *out) {
    return walk(s,dirfd,path,follow,missing,resolve,&(struct walk_result){.location=out});
}
int mdi_walk_pinned(struct md_inode_store *s,int dirfd,const char *path,
        enum mdi_follow follow,int missing,uint64_t resolve,struct mdi_location *out,struct mdi_path_pin *pin,int regular_error) {
    *pin=(struct mdi_path_pin){.fd=-1,.regular_error=regular_error};
    int r=walk(s,dirfd,path,follow,missing,resolve,&(struct walk_result){.location=out,.pin=pin});
    if (r && pin->fd>=0) { close(pin->fd); pin->fd=-1; }
    return r;
}
int mdi_walk_node(struct md_inode_store *s,int dirfd,const char *path,
        enum mdi_follow follow,struct mdi_node *node,struct stat *attributes) {
    return walk(s,dirfd,path,follow,0,0,&(struct walk_result){.node=node,.attributes=attributes});
}
int mdi_walk_stat(struct md_inode_store *s,int dirfd,const char *path,
        enum mdi_follow follow,struct mdi_location *out,struct stat *attributes) {
    return walk(s,dirfd,path,follow,0,0,&(struct walk_result){.location=out,.attributes=attributes});
}
static int walk(struct md_inode_store *s,int dirfd,const char *path,
        enum mdi_follow follow,int missing,uint64_t resolve,const struct walk_result *result) {
    if (resolve & ~(RESOLVE_BENEATH | RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS |
            RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV | RESOLVE_CACHED)) return -EINVAL;
    if ((resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT)) == (RESOLVE_BENEATH | RESOLVE_IN_ROOT))
        return -EINVAL;
    /* The metadata service performs IO; it cannot promise a cache-only walk. */
    if (resolve & RESOLVE_CACHED) return -EAGAIN;
    if (!path) return -EFAULT;
    if (!*path) return -ENOENT;
    if (*path == '/' && (resolve & RESOLVE_BENEATH)) return -EXDEV;
    size_t length = strnlen(path, PATH_MAX);
    if (length == PATH_MAX) return -ENAMETOOLONG;
    int root=(path[0]=='/' && !(resolve&RESOLVE_IN_ROOT)) || dirfd==MD_INODE_ROOT;
    struct mdi_node base;
    int r=root ? mdi_node(s,mdi_root(s),&base) : mdi_fd(s,dirfd,&base);
    if (r==-EXDEV) {
        struct stat native;
        if (fstat(dirfd,&native)) return -errno;
        if (!S_ISDIR(native.st_mode)) return -ENOTDIR;
    }
    if (r) return r;
    if (root && s->mount_boundary && md_inode_mount_contains(s->mount_boundary,base.device,base.inode)) return -EXDEV;
    if (base.kind!=S_IFDIR) return -ENOTDIR;
    const struct mdi_directory_pins *previous=s->directory_pins;
    struct mdi_directory_pins local;
    if (!root && !previous && base.attached && !base.source) {
        local=(struct mdi_directory_pins){.count=1,.entries={{dirfd,base.device,base.inode}}};
        s->directory_pins=&local;
    }
    r=walk_from(s,&base,path,length,follow,missing,resolve,result);
    if (!r && result->location)
        result->location->parent_descriptor=mdi_directory_pin(s,&result->location->parent)+1;
    s->directory_pins=previous;
    return r;
}
static int walk_from(struct md_inode_store *s,const struct mdi_node *boundary,const char *path,size_t length,
        enum mdi_follow follow,int missing,uint64_t resolve,const struct walk_result *result) {
    struct mdi_location *out=result->location;
    struct stat *attributes=result->attributes;
    char scratch[PATH_MAX];
    struct md_path_cursor cursor={path,path+length};
    struct mdi_node current=*boundary;
    int r;
    struct mdi_path_prefix prefix;
    prefix.count=0;
    size_t prefix_length=0;
    if (!resolve && !current.native && !current.descriptor) {
        /* Bound the proof scratch space, not the length of a warm route. */
        do {
            path=cursor.tail;
            r=mdi_path_prefix_start(s,&cursor,&current,&prefix);
            if (r) return r;
        } while (prefix.count==MDI_PATH_PREFIX_DEPTH);
    }
    unsigned links = 0;
    if (out) memset(out,0,sizeof(*out));
    for (;;) {
        char name[NAME_MAX+1];
        int count=md_path_take(&cursor,name);
        if (count<0) return count;
        if (!count) {
            if (out) {
                out->node=out->parent=current;
                out->exists=out->special=out->trailing=1;
            }
            if (result->node) *result->node=current;
            return attributes ? mdi_stat(s,&current,attributes) : 0;
        }
        int slash = *cursor.tail == '/';
        int last = !*md_path_skip_slashes(cursor.tail);
        struct mdi_node next;
        int special = !strcmp(name, ".") || !strcmp(name, "..");
        if (prefix.count && (last || special)) {
            mdi_path_prefix_put(s,path,prefix_length,&prefix);
            prefix.count=0;
        }
        if (!strcmp(name,"..") && (resolve&(RESOLVE_BENEATH|RESOLVE_IN_ROOT))
                && !strcmp(current.id,boundary->id)) {
            r=mdi_access(s,&current,X_OK);
            if (!r && (resolve&RESOLVE_BENEATH)) r=-EXDEV;
            next=current;
            if (!r && last && attributes) r=mdi_stat(s,&next,attributes);
        } else {
            struct mdi_path_pin directory={.fd=-1,.regular_error=-ENOTDIR};
            struct mdi_path_pin *selection=!last || (slash && follow!=MDI_ENTRY) ? &directory : result->pin;
            r=mdi_path_step(s,&current,name,cursor.tail,resolve,&next,last ? attributes : NULL,selection);
        }
        /* Preserve the first unresolved component for dependency-driven import.
         * Ordinary callers still accept only an absent terminal component. */
        if (r == -ENOENT && !special && out) {
            out->parent = current; strcpy(out->name, name);
            out->trailing = slash;
            return last && missing ? 0 : r;
        }
        if (r) return r;
        if (next.kind == S_IFLNK && (!last || follow == MDI_FOLLOW
                || (follow == MDI_NOFOLLOW && slash))) {
            if (prefix.count) mdi_path_prefix_put(s,path,prefix_length,&prefix);
            prefix.count=0;
            if (resolve & RESOLVE_NO_SYMLINKS) return -ELOOP;
            if (++links > MD_PATH_LINK_MAX) return -ELOOP;
            size_t space=md_path_link_space(&cursor,scratch);
            ssize_t n=mdi_readlink(s,&next,scratch,space,0);
            /* A terminal lookup can become intermediate when following a
             * link. The returned pin must belong only to the final target. */
            if (result->pin && result->pin->fd>=0) {
                close(result->pin->fd);
                result->pin->fd=-1;
            }
            if (n<0) return (int)n;
            if ((r=md_path_link_finish(&cursor,scratch,n))) return r;
            if (*cursor.tail == '/') {
                if (resolve & RESOLVE_BENEATH) return -EXDEV;
                if (resolve & RESOLVE_IN_ROOT) current = *boundary;
                else if ((r = mdi_node(s, mdi_root(s), &current))) return r;
                if (s->mount_boundary && md_inode_mount_contains(s->mount_boundary,current.device,current.inode)) return -EXDEV;
            }
            continue;
        }
        if ((!last || (slash && follow != MDI_ENTRY)) && next.kind != S_IFDIR) return -ENOTDIR;
        if (last) {
            if (out) {
                out->parent=current; out->node=next; strcpy(out->name,name);
                out->exists=1; out->special=special; out->trailing=slash;
            }
            if (result->node) *result->node=next;
            return 0;
        }
        if (prefix.count) {
            /* Keep the SQL prefix across unrelated physical directory moves. */
            if (next.descriptor || (next.native && !current.native)) mdi_path_prefix_put(s,path,prefix_length,&prefix);
            if (next.descriptor) prefix.count=0;
            else {
                prefix.nodes[prefix.count++]=next;
                prefix_length=(size_t)(cursor.tail-path);
                if (prefix.count==MDI_PATH_PREFIX_DEPTH) {
                    mdi_path_prefix_put(s,path,prefix_length,&prefix);
                    prefix.nodes[0]=next;
                    prefix.count=1;
                    path=cursor.tail;
                    prefix_length=0;
                }
            }
        }
        current = next;
    }
}

int mdi_ancestor(struct md_inode_store *s, const char *ancestor, const char *child) {
    sqlite3_stmt *q = NULL;
    /* UNION (not UNION ALL) terminates even for a corrupt parent cycle. */
    int r = mdi_prepare(s, "WITH RECURSIVE chain(object,parent) AS ("
        "SELECT object,parent FROM objects WHERE object=?1 UNION "
        "SELECT o.object,o.parent FROM objects o JOIN chain c ON o.object=c.parent) "
        "SELECT EXISTS(SELECT 1 FROM chain WHERE object=?2)", &q);
    if (!r) r = mdi_bind_id(q, 1, child);
    if (!r) r = mdi_bind_id(q, 2, ancestor);
    if (!r) {
        int rc = mdi_step(s, q);
        r = rc == SQLITE_ROW ? sqlite3_column_int(q, 0) : mdi_sql_failure(rc);
    }
    sqlite3_finalize(q);
    return r;
}

static int path_name(struct md_inode_store *s, const struct mdi_node *node, struct mdi_path_name *name) {
    int directory=node->kind==S_IFDIR && node->attached;
    struct mdi_cache_key key={.query=directory ? MDI_DIRECTORY_NAME : MDI_FILE_PATH,
        .id=node->id,.name=directory ? node->parent : NULL};
    if (mdi_cache_name_get(s,&key,name)) return 0;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,key.query,&q);
    if (!r) r=mdi_bind_id(q,1,directory ? node->parent : node->id);
    if (!r && directory) r=mdi_bind_id(q,2,node->id);
    if (!r) {
        int rc=mdi_step(s,q);
        if (rc!=SQLITE_ROW) r=rc==SQLITE_DONE ? (node->kind==S_IFDIR ? -ENOENT : -ENOTSUP) : mdi_sql_failure(rc);
        else {
            if (directory) memcpy(name->parent,node->parent,33);
            else r=mdi_read_id(q,0,name->parent);
            if (!r) r=mdi_read_name(q,directory ? 0 : 1,name->name);
            name->ambiguous=directory ? 0 : sqlite3_column_int(q,2);
        }
    }
    r=mdi_query_release(q,r);
    if (!r) mdi_cache_name_put(s,&key,name);
    return r;
}
static int directory_path(struct md_inode_store *s,struct mdi_node node,int retained,char *out,size_t size) {
    int r = node.kind == S_IFDIR ? 0 : -ENOTDIR;
    char path[PATH_MAX];
    char *p=path+sizeof(path)-1;
    *p=0;
    if (!r && node.native) {
        if (!node.attached && !retained) return -ENOENT;
        /* Names below the catalogue anchor are already in guest order. */
        size_t n=strlen(node.backing+32);
        p-=n;
        memcpy(p,node.backing+32,n);
        r=mdi_leaf_anchor(s,node.backing,&node);
    }
    while (!r && strcmp(node.id, mdi_root(s))) {
        if ((!node.attached && !retained) || !strcmp(node.id,s->lifetime->scope)) return -ENOENT;
        struct mdi_path_name name;
        r=path_name(s,&node,&name);
        if (!r) {
            size_t n=strlen(name.name);
            if (n>=(size_t)(p-path)) r=-ENAMETOOLONG;
            else {
                p-=n;
                memcpy(p,name.name,n);
                *--p='/';
            }
        }
        if (!r) r=mdi_node(s,name.parent,&node);
    }
    if (!r) {
        if (!*p) *--p='/';
        size_t bytes=(size_t)(path+sizeof(path)-p);
        if (bytes>size) r = -ERANGE;
        else memcpy(out,p,bytes);
    }
    return r;
}
int md_inode_contains(struct md_inode_store *s,int root,int object) {
    int r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node parent,child;
    r=root==MD_INODE_ROOT ? mdi_node(s,mdi_root(s),&parent) : mdi_fd(s,root,&parent);
    if (!r) r=mdi_fd(s,object,&child);
    if (r==-EXDEV) r=0;
    else if (!r) {
        if (!strcmp(parent.id,child.id)) r=1;
        else if (parent.kind!=S_IFDIR) r=0;
        else if (child.native || child.kind==S_IFDIR) r=mdi_contains_node(s,&parent,&child);
        else {
            struct mdi_path_name name;
            r=path_name(s,&child,&name);
            if (!r) r=name.ambiguous ? -ENOTSUP : mdi_ancestor(s,parent.id,name.parent);
        }
    }
    int error=mdi_finish(s,r<0 ? r : 0);
    return error ? error : r;
}
int md_inode_path(struct md_inode_store *s, int dirfd, char *out, size_t size) {
    if (!out) return -EFAULT;
    if (!size) return -ERANGE;
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_node node;
    r = dirfd == MD_INODE_ROOT ? mdi_node(s, mdi_root(s), &node) : mdi_fd(s, dirfd, &node);
    if (!r) r = mdi_node_path(s, &node, out, size);
    return mdi_finish(s, r);
}
int mdi_dentry_capture(struct md_inode_store *s,const struct mdi_location *loc,uint64_t *id) {
    *id=0;
    if (loc->node.native || loc->node.kind==S_IFDIR) return 0;
    int cached=mdi_cache_dentry_get(s,loc,id);
    if (cached) return cached<0 ? cached : 0;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_DENTRY_CAPTURE,&q);
    if (!r) r=mdi_bind_id(q,1,loc->parent.id);
    if (!r) r=mdi_bind_name(q,2,loc->name);
    if (!r) r=mdi_bind_id(q,3,loc->node.id);
    if (!r) {
        int next=mdi_step(s,q);
        if (next!=SQLITE_ROW) r=next==SQLITE_DONE ? -ESTALE : mdi_sql_failure(next);
        else *id=(uint64_t)sqlite3_column_int64(q,0);
    }
    r=mdi_query_release(q,r);
    if (!r) mdi_cache_dentry_put(s,loc,*id);
    return r;
}
int mdi_dentry_move(struct md_inode_store *s,uint64_t id,const char *parent,const char *name) {
    if (!id) return 0;
    /* Rename retains the old entry identity, not the newly allocated readdir
     * cookie. Unlink retains a tombstone until its inode's normal collection. */
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,"DELETE FROM dentry_paths WHERE cookie=(SELECT cookie FROM names "
        "WHERE parent=?1 AND name=?2)",&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) r=mdi_bind_name(q,2,name);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    sqlite3_finalize(q); q=NULL;
    if (!r) r=mdi_prepare(s,"UPDATE dentry_paths SET parent=?1,name=?2,"
        "cookie=(SELECT cookie FROM names WHERE parent=?1 AND name=?2) WHERE id=?3",&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) r=mdi_bind_name(q,2,name);
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,3,(sqlite3_int64)id));
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    if (!r && sqlite3_changes(s->db)!=1) r=-ESTALE;
    sqlite3_finalize(q); return r;
}
static int deleted_path(char *out,size_t length,size_t size) {
    if (length+sizeof(" (deleted)")>size) return -ERANGE;
    memcpy(out+length," (deleted)",sizeof(" (deleted)"));
    return 0;
}
static int path_below(struct md_inode_store *s,const struct mdi_node *parent,const char *suffix,
        int deleted,char *out,size_t size) {
    int r=directory_path(s,*parent,deleted,out,size);
    if (r) return r;
    size_t n=strlen(out),length=strlen(suffix);
    if (n==1) n=0;
    if (n+1+length>=size) return -ERANGE;
    out[n++]='/';
    memcpy(out+n,suffix,length+1);
    return deleted ? deleted_path(out,n+length,size) : 0;
}
static int dentry_path(struct md_inode_store *s,const struct mdi_node *node,uint64_t id,
        int native_birth,char *out,size_t size) {
    if (node->kind==S_IFDIR && !node->attached) {
        int r=directory_path(s,*node,1,out,size);
        return r ? r : deleted_path(out,strlen(out),size);
    }
    if (node->native || node->kind==S_IFDIR || (!id && !native_birth))
        return mdi_node_path(s,node,out,size);
    enum mdi_query slot=id ? MDI_DENTRY_PATH : MDI_DENTRY_BIRTH;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,slot,&q);
    if (!r && id) r=mdi_sql_error(sqlite3_bind_int64(q,1,(sqlite3_int64)id));
    if (!r) r=mdi_bind_id(q,2,node->id);
    struct mdi_location loc={.node=*node};
    int deleted=0;
    char parent[33];
    if (!r) {
        int next=mdi_step(s,q);
        if (next!=SQLITE_ROW) r=next==SQLITE_DONE ? -ESTALE : mdi_sql_failure(next);
        else {
            r=mdi_read_id(q,0,parent);
            if (!r) r=mdi_read_name(q,1,loc.name);
            deleted=sqlite3_column_int(q,2);
        }
    }
    r=mdi_query_release(q,r);
    if (!r) r=mdi_node(s,parent,&loc.parent);
    return r ? r : path_below(s,&loc.parent,loc.name,deleted,out,size);
}
int md_inode_dentry_path(struct md_inode_store *s,int fd,uint64_t id,int native_birth,char *out,size_t size) {
    if (fd==MD_INODE_ROOT && !id && !native_birth) return md_inode_path(s,fd,out,size);
    if (!out) return -EFAULT;
    if (!size) return -ERANGE;
    int r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node node;
    r=mdi_fd(s,fd,&node);
    if (!r) r=dentry_path(s,&node,id,native_birth,out,size);
    return mdi_finish(s,r);
}
int mdi_observe_regular(struct md_inode_store *s,const struct stat *physical,const char *link,
        uint64_t dentry,int native_birth,char *out,size_t size,uint64_t *logical_inode) {
    if (!physical || (!out && !logical_inode)) return -EINVAL;
    if (!S_ISREG(physical->st_mode)) return -EXDEV;
    if (out && !size) return -ERANGE;
    int r=mdi_begin(s,0);
    if (r) return r;
    /* A promoted leaf keeps its birth dentry, but the catalogue now owns
     * its logical identity even for an older, still open backing. */
    struct mdi_node node;
    uint64_t inode=physical->st_ino;
    r=mdi_descriptor_node(s,physical,&node);
    if (!r) {
        if (node.kind!=S_IFREG) r=-EXDEV;
        else {
            inode=node.logical_inode;
            if (out) r=dentry_path(s,&node,dentry,native_birth,out,size);
        }
    } else if (r==-EXDEV && !dentry && physical->st_nlink<=1) {
        if (!out && native_birth) r=0;
        else if (out && link) {
            struct mdi_node anchor;
            char backing[NAME_MAX+34];
            r=mdi_leaf_link(s,physical,link,&anchor,backing);
            if (!r) r=path_below(s,&anchor,backing+33,!physical->st_nlink,out,size);
        }
    }
    r=mdi_finish(s,r);
    if (!r && logical_inode) *logical_inode=inode;
    return r;
}
int mdi_node_path(struct md_inode_store *s, const struct mdi_node *node, char *out, size_t size) {
    if (node->kind==S_IFDIR) return directory_path(s,*node,0,out,size);
    struct mdi_node parent;
    if (node->native) {
        int r=mdi_leaf_anchor(s,node->backing,&parent);
        return r ? r : path_below(s,&parent,node->backing+33,!node->links,out,size);
    }
    /* A remaining alias cannot identify which dentry an inherited FD opened. */
    struct mdi_path_name name;
    int r=path_name(s,node,&name);
    if (!r && name.ambiguous) r=-ENOTSUP;
    if (!r) r=mdi_node(s,name.parent,&parent);
    return r ? r : path_below(s,&parent,name.name,!node->links,out,size);
}
int md_inode_realpath(struct md_inode_store *s, int base, const char *path, char *out, size_t size) {
    if (!out) return -EFAULT;
    if (!size) return -ERANGE;
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_location location;
    r = mdi_walk(s, base, path, MDI_FOLLOW, 0, &location);
    if (!r) r = mdi_location_path(s, &location, out, size);
    return mdi_finish(s, r);
}
int mdi_location_path(struct md_inode_store *s, const struct mdi_location *location, char *out, size_t size) {
    if (!out) return -EFAULT;
    if (!size) return -ERANGE;
    if (location->node.kind == S_IFDIR) return directory_path(s,location->node,0,out,size);
    return path_below(s,&location->parent,location->name,0,out,size);
}
