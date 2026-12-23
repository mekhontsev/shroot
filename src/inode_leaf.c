#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "inode_publication.h"
#include "private_tree.h"
#include "host_open.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/inotify.h>

void mdi_leaf_admit(struct md_inode_store *s) {
    s->native_files=0;
    if (s->readonly) return;
    int fd=md_inode_temporary(s);
    if (fd<0) return;
    struct stat st;
    int r=mdi_native_metadata(s->file_owner,fd,1,1,0,false);
    if (!r) r=mdi_native_stat(s->file_owner,fd,&st);
    s->native_files=!r && st.st_uid==1 && st.st_gid==1 && !(st.st_mode&07777);
    close(fd);
}
static int native_parent(const struct md_inode_store *s,const struct mdi_node *parent) {
    return s->native_files && parent->mode>=0;
}
static int prepare_attributes(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        mode_t kind,mode_t mode,struct mdi_birth_attributes *attributes) {
    if (!s->identity || !parent->attached || parent->source)
        return -EOPNOTSUPP;
    int r=mdi_overlay_native_name(s,parent,name);
    return r ? r : mdi_birth_attributes(s,parent,kind,mode,attributes);
}
struct catalogue_metadata {
    uint32_t uid,gid;
    mode_t mode;
    struct md_acl *access;
    size_t size;
};
static int prepare_backing(struct md_inode_store *s,const struct mdi_node *parent,const struct mdi_stage *stage,
        int flags,const struct mdi_birth_attributes *a,struct catalogue_metadata *catalogue) {
    unsigned mode=a->mode;
    struct md_acl *access=NULL; size_t size=0;
    if (a->inherit) {
        int r=mdi_acl_birth(s,parent,NULL,&mode,&access,&size);
        if (r) return r;
    }
    /* A catalogue birth already owns the metadata until publication. Never
     * encode it in a private xattr just to read it back in the same worker. */
    if (catalogue) {
        *catalogue=(struct catalogue_metadata){a->uid,a->gid,mode,access,size};
        int fd=mdi_native_create(0,stage->directory,stage->name,flags,0,0,mdi_catalogue_file_mode(mode));
        if (fd>=0) {
            int r=mdi_sync(s,fd);
            if (r) { md_discard_open_file(stage->directory,stage->name,fd); return r; }
        }
        return fd;
    }
    if (!access && mdi_native_eligible(s->file_owner,a->uid,a->gid,mode))
        return mdi_native_create(s->file_owner,stage->directory,stage->name,flags,a->uid,a->gid,mode);
    int fd=mdi_native_prepare(stage->directory,stage->name,flags,a->uid,a->gid,mode,access,size,!s->lifetime->temporary);
    free(access);
    return fd;
}
/* Preparation can span a caller's data open. The random name reserves a
 * location, not the identity that may be published or discarded there. */
static int stage_matches(const struct stat *st,struct md_fd_identity expected) {
    return S_ISREG(st->st_mode) && st->st_nlink==1 && md_fd_identity_same(md_fd_identity(st),expected);
}
/* A confirmed mismatch relinquishes the name. A lookup error does not. */
static int stage_owned(const struct mdi_stage *stage,struct md_fd_identity expected) {
    struct stat st;
    return fstatat(stage->directory,stage->name,&st,AT_SYMLINK_NOFOLLOW) ? -errno : stage_matches(&st,expected);
}
static int publish_stage(struct md_inode_store *s,const struct mdi_stage *stage,struct md_fd_identity expected,
        int directory,ino_t parent,const char *backing,const char *name) {
    char target[NAME_MAX+34];
    if (directory<0) {
        int r=mdi_native_child(target,sizeof(target),backing,name);
        if (r) return r;
        directory=s->objects; name=target;
    }
    int owned=stage_owned(stage,expected);
    if (owned<=0) return owned ? owned : -ESTALE;
    mdi_membership_changing(s,parent);
    return (int)md_host_rename(stage->directory,stage->name,directory,name,RENAME_NOREPLACE);
}
int mdi_leaf_create_entry(struct md_inode_store *s,const struct mdi_location *loc,mode_t kind,mode_t mode,const char *target) {
    const struct mdi_node *parent=&loc->parent;
    if ((kind!=S_IFDIR && kind!=S_IFLNK) || s->overlay || !native_parent(s,parent)) return -EOPNOTSUPP;
    struct mdi_birth_attributes a;
    int r=prepare_attributes(s,parent,loc->name,kind,mode,&a);
    if (r) return r;
    if (a.inherit || !mdi_native_tree_eligible(s->tree_owner,kind,a.uid,a.gid,a.mode))
        return -EOPNOTSUPP;
    char name[NAME_MAX+34];
    r=mdi_native_child(name,sizeof(name),parent->backing,loc->name);
    if (r) return r;
    mdi_membership_changing(s,parent->inode);
    r=kind==S_IFDIR ? mkdirat(s->objects,name,a.mode) : symlinkat(target,s->objects,name);
    return r ? -errno : 0;
}
int mdi_leaf_mknod(struct md_inode_store *s,const struct mdi_location *loc,mode_t mode) {
    const struct mdi_node *parent=&loc->parent;
    if (!native_parent(s,parent)) return -EOPNOTSUPP;
    struct mdi_birth_attributes a;
    int r=prepare_attributes(s,parent,loc->name,S_IFREG,mode,&a);
    if (r || a.inherit) return r ? r : -EOPNOTSUPP;
    int dir=loc->parent_descriptor-1;
    mdi_membership_changing(s,parent->inode);
    return mdi_native_mknod_in(s->file_owner,dir<0 ? s->objects : dir,dir<0 ? parent->backing : NULL,loc->name,a.uid,a.gid,a.mode);
}
int mdi_leaf_create(struct md_inode_store *s,const struct mdi_location *loc,int flags,mode_t mode) {
    const struct mdi_node *parent=&loc->parent;
    const char *name=loc->name;
    if (!native_parent(s,parent)) return -EOPNOTSUPP;
    struct mdi_birth_attributes a;
    int r=prepare_attributes(s,parent,name,S_IFREG,mode,&a);
    if (r) return r;
    flags&=~(O_CREAT|O_EXCL|O_TRUNC|O_NOCTTY);
    int dir=loc->parent_descriptor-1;
    if (!a.inherit && mdi_native_eligible(s->file_owner,a.uid,a.gid,a.mode)) {
        mdi_membership_changing(s,parent->inode);
        return mdi_native_create_in(s->file_owner,dir<0 ? s->objects : dir,dir<0 ? parent->backing : NULL,name,flags,a.uid,a.gid,a.mode);
    }
    struct mdi_stage stage;
    r=mdi_name_valid(name);
    if (!r) r=mdi_stage_init(s,&stage,0);
    if (r) return r;
    int fd=prepare_backing(s,parent,&stage,flags,&a,NULL);
    if (fd<0) return fd;
    struct stat st;
    r=fstat(fd,&st) ? -errno : publish_stage(s,&stage,md_fd_identity(&st),dir,parent->inode,parent->backing,name);
    if (r) md_discard_open_file(stage.directory,stage.name,fd);
    return r ? r : fd;
}

struct md_inode_birth {
    struct md_inode_store *store;
    struct md_fd_identity identity;
    struct catalogue_metadata metadata;
    struct mdi_stage stage;
    char parent[33],backing[33],name[NAME_MAX+1];
    ino_t parent_inode;
    int directory,catalogue,synchronous;
};
static void birth_release(struct md_inode_birth *birth) {
    if (!birth) return;
    free(birth->metadata.access);
    if (birth->directory>=0) close(birth->directory);
    md_inode_store_close(birth->store);
    free(birth);
}
static int prepare_pin(struct md_inode_birth *birth,const struct mdi_node *parent,
        int flags,const struct mdi_birth_attributes *a) {
    struct md_inode_store *s=birth->store;
    if (!birth->catalogue && !a->inherit) {
        int pin=mdi_native_pin_create(s->file_owner,birth->stage.directory,birth->stage.name,a->uid,a->gid,a->mode);
        if (pin!=-EOPNOTSUPP) return pin;
    }
    flags&=~(O_CREAT|O_EXCL|O_TRUNC|O_NOFOLLOW|O_NOCTTY);
    int fd=prepare_backing(s,parent,&birth->stage,flags,a,birth->catalogue ? &birth->metadata : NULL);
    if (fd<0) return fd;
    /* Derive the caller's lookup pin from the creator, not a second selection
     * by name after installing metadata or synchronizing the backing. */
    int pin=md_open_pinned(fd,O_PATH);
    if (pin<0) md_discard_open_file(birth->stage.directory,birth->stage.name,fd);
    else close(fd);
    return pin;
}
int mdi_leaf_prepare_birth(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        int flags,mode_t mode,struct md_inode_birth **out,struct md_open_completion *completion) {
    if (!out || *out || !completion) return -EINVAL;
    int catalogue=!native_parent(s,parent);
    /* A catalogue entry requires a published parent. Promotion must not
     * intervene between lookup and the caller's data open. */
    if (catalogue && parent->native) return -EOPNOTSUPP;
    struct mdi_birth_attributes a;
    int r=prepare_attributes(s,parent,name,S_IFREG,mode,&a);
    if (!r) r=mdi_name_valid(name);
    if (r) return r;
    struct md_inode_birth *birth=calloc(1,sizeof(*birth));
    if (!birth) return -ENOMEM;
    birth->store=md_inode_store_retain(s);
    birth->directory=-1;
    birth->catalogue=catalogue;
    birth->synchronous=!!(flags&O_DSYNC);
    if (parent->native) {
        /* No catalogue entry protects the parent's identity across the
         * caller's open. Its old pathname may already name a replacement. */
        int dir=mdi_directory_pin(s,parent);
        if (dir>=0) {
            birth->directory=fcntl(dir,F_DUPFD_CLOEXEC,0);
            if (birth->directory<0) r=-errno;
        } else {
            struct stat st;
            birth->directory=mdi_backing_pin(s,parent,&st);
            if (birth->directory<0) r=birth->directory;
        }
        if (r) { birth_release(birth); return r; }
    }
    strcpy(birth->parent,parent->id);
    birth->parent_inode=parent->inode;
    strcpy(birth->backing,parent->native ? parent->id : parent->backing);
    strcpy(birth->name,name);
    r=mdi_stage_init(s,&birth->stage,birth->catalogue);
    int fd=r ? r : prepare_pin(birth,parent,flags,&a);
    if (fd<0) { birth_release(birth); return fd; }
    struct stat st;
    r=fstat(fd,&st) ? -errno : 0;
    if (!r && (!S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_dev!=s->lifetime->device)) r=-ESTALE;
    if (r) {
        close(fd);
        birth_release(birth);
        return r;
    }
    *completion=md_open_plan(&st);
    completion->native_leaf=!catalogue;
    birth->identity=completion->backing;
    *out=birth; return fd;
}
int md_inode_birth_discard(struct md_inode_birth **owner) {
    if (!owner || !*owner) return 0;
    struct md_inode_birth *birth=*owner;
    int owned=stage_owned(&birth->stage,birth->identity);
    if (owned<0 && owned!=-ENOENT) return owned;
    if (owned>0 && unlinkat(birth->stage.directory,birth->stage.name,0) && errno!=ENOENT) return -errno;
    md_inode_birth_forget(owner); return 0;
}
void md_inode_birth_forget(struct md_inode_birth **owner) {
    if (owner) { birth_release(*owner); *owner=NULL; }
}
static int catalogue_birth(struct md_inode_birth **owner,const struct mdi_node *parent) {
    struct md_inode_birth *birth=*owner;
    struct md_inode_store *s=birth->store;
    char id[33];
    int r=mdi_random_id(id);
    struct stat st;
    if (!r && fstatat(birth->stage.directory,birth->stage.name,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r && !stage_matches(&st,birth->identity)) r=-ESTALE;
    if (!r) r=mdi_write(s);
    /* Staging events never acquire a catalogue identity. Only the final move
     * publishes CREATE/OPEN; failure before commit leaves an owned orphan. */
    if (!r) r=(int)md_host_rename(birth->stage.directory,birth->stage.name,s->objects,id,RENAME_NOREPLACE);
    if (!r) strcpy(birth->stage.name,id);
    struct mdi_node node;
    const struct catalogue_metadata *a=&birth->metadata;
    if (!r) r=mdi_register_object(s,id,S_IFREG,a->mode,a->uid,a->gid,
        &st,parent->id,parent->scope,&node);
    if (!r && a->access) r=mdi_acl_store(s,&node,MD_ACL_ACCESS,a->access,a->size);
    if (!r) r=mdi_add_name(s,birth->parent,birth->name,id);
    if (!r) r=mdi_event(s,birth->parent,&node,birth->name,IN_CREATE,NULL);
    if (!r) r=mdi_sync(s,s->objects);
    if (!r && birth->synchronous) s->sync_requested=1;
    int committed=0;
    r=mdi_commit_owned(s,r,&committed);
    if (committed) md_inode_birth_forget(owner);
    return r;
}
struct md_inode_store *md_inode_birth_store(const struct md_inode_birth *birth) {
    return birth ? birth->store : NULL;
}
int md_inode_birth_commit(struct md_inode_birth **owner) {
    if (!owner || !*owner) return -EINVAL;
    struct md_inode_birth *birth=*owner;
    struct md_inode_store *s=birth->store;
    int r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node parent,entry;
    r=mdi_mutation(s);
    if (!r) r=mdi_node(s,birth->parent,&parent);
    /* A peer can promote the parent while the name is private. In that case
     * the same pin still selects it, but a catalogue alias can now conflict. */
    int native=r==-ENOENT && birth->directory>=0;
    if (native) r=0;
    else if (!r && (!parent.attached || parent.source || strcmp(parent.backing,birth->backing))) r=-ENOENT;
    if (!r && !native) {
        /* Catalogue names need explicit admission. For a native destination,
         * RENAME_NOREPLACE itself checks physical occupancy atomically; another
         * path stat adds no identity or publication guarantee. */
        int found=birth->catalogue ? mdi_lookup(s,&parent,birth->name,&entry,NULL,NULL)
            : mdi_catalogue_lookup(s,parent.id,birth->name,&entry);
        r=found==-ENOENT ? 0 : found ? found : -EEXIST;
    }
    if (!r && !native) r=mdi_overlay_native_name(s,&parent,birth->name);
    if (!r && birth->catalogue) return catalogue_birth(owner,&parent);
    int committed=0;
    if (!r) {
        int dir=birth->directory>=0 ? birth->directory : mdi_directory_pin(s,&parent);
        r=publish_stage(s,&birth->stage,birth->identity,dir,birth->parent_inode,birth->backing,birth->name);
        if (!r) committed=1;
    }
    /* Consuming the owner records the accepted rename even if retirement fails.
     * The caller must not replay or discard a committed creation. */
    r=mdi_finish(s,r);
    if (committed) md_inode_birth_forget(owner);
    return r;
}

int mdi_leaf_id(dev_t volume,ino_t inode,const char *scope,char out[33]) {
    static const char hex[]="0123456789abcdef";
    const uint64_t values[]={volume,inode};
    for (unsigned part=0;part<2;++part) for (unsigned i=0;i<16;++i)
        out[part*16+i]=hex[(values[part]>>(60-4*i))&15];
    out[32]=0;
    if (!strcmp(scope,MDI_ROOT)) return 0;
    /* A backing can be visible in both upper and merged scopes. Preserve the
     * root identity and derive each view's stable identity before promotion. */
    for (unsigned i=0;i<32;++i) {
        const char *digit=strchr(hex,scope[i]);
        if (!scope[i] || !digit) return -EIO;
        out[i]=hex[(strchr(hex,out[i])-hex)^(digit-hex)];
    }
    return 0;
}
static int leaf(struct md_inode_store *s,int directory,const char *selected,const char *scope,const char *parent,
        const char *backing,int descriptor,const struct stat *physical,struct mdi_node *out,struct stat *attributes) {
    const mode_t kind=physical->st_mode&S_IFMT;
    if (!mdi_native_kind(kind)) return -EXDEV;
    if (kind!=S_IFDIR && physical->st_nlink>1) return -EXDEV;
    if (physical->st_dev!=s->lifetime->device) return -EXDEV;
    struct mdi_node node={.native=1,.descriptor=descriptor<0 ? 0 : descriptor+1,
        .kind=kind,.device=physical->st_dev,.inode=physical->st_ino,
        .logical_device=s->volume,.logical_inode=physical->st_ino,
        .links=physical->st_nlink,.attached=!!physical->st_nlink};
    int id=mdi_leaf_id(s->volume,node.inode,scope,node.id);
    if (id) return id;
    strcpy(node.parent,parent); strcpy(node.scope,scope);
    strcpy(node.backing,backing);
    struct stat logical=*physical;
    if (kind==S_IFDIR && !node.attached) {
        int r=mdi_native_project(s->tree_owner,descriptor,&logical,&node.acl_mask);
        if (r) return r;
    } else if (kind!=S_IFREG) {
        mdi_owner_project(s->tree_owner,&logical);
    } else if (physical->st_mode&S_ISVTX) {
        int r=descriptor>=0 ? mdi_native_project(s->file_owner,descriptor,&logical,&node.acl_mask)
            : mdi_native_project_named(s->file_owner,directory,selected,&logical,&node.acl_mask);
        if (r) return r;
    } else {
        if (!mdi_native_eligible(0,0,0,physical->st_mode&07777)) return -EIO;
        logical.st_uid=logical.st_gid=0;
    }
    node.mode=logical.st_mode&07777; node.uid=logical.st_uid; node.gid=logical.st_gid;
    /* Return this lookup's observation, not a second pathname lookup which can
     * select a different object. Nothing survives the enclosing operation. */
    if (attributes) { *attributes=logical; mdi_stat_project(&node,attributes); }
    *out=node; return 0;
}
int mdi_leaf_lookup(struct md_inode_store *s,const struct mdi_node *parent,const char *name,struct mdi_node *out,struct stat *attributes,struct mdi_path_pin *pin) {
    if (parent->kind!=S_IFDIR || parent->source || !parent->attached) return -ENOENT;
    char path[NAME_MAX+34];
    int result=mdi_native_child(path,sizeof(path),parent->backing,name);
    if (result==-ENAMETOOLONG && parent->native) {
        /* Missing names are normal. A present entry beyond the representation
         * bound is evidence against the invariant, not a negative lookup. */
        char full[2*NAME_MAX+35];
        if (mdi_native_child(full,sizeof(full),parent->backing,name)) return -EIO;
        struct stat st;
        return fstatat(s->objects,full,&st,AT_SYMLINK_NOFOLLOW) ? -errno : -EIO;
    }
    if (result) return result;
    int directory=mdi_directory_pin(s,parent);
    const char *selected=directory<0 ? path : name;
    if (directory<0) directory=s->objects;
    struct stat st;
    if (pin && pin->regular_error) {
        /* A known type-only rejection must not open an fd. Even O_PATH
         * publishes OPEN/CLOSE on some kernels. Never authorize by name. */
        if (fstatat(directory,selected,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
        if (S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode))
            return leaf(s,directory,selected,parent->scope,parent->id,path,-1,&st,out,attributes);
        if (!S_ISREG(st.st_mode) || st.st_nlink>1) return -EXDEV;
        if (s->mount_boundary && md_inode_mount_contains(s->mount_boundary,st.st_dev,st.st_ino)) return -EXDEV;
        return pin->regular_error;
    }
    if (pin) {
        int fd=openat(directory,selected,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) return -errno;
        int r=fstat(fd,&st) ? -errno : leaf(s,directory,selected,parent->scope,parent->id,path,fd,&st,out,attributes);
        if (r) close(fd);
        else *pin=(struct mdi_path_pin){.fd=fd,.physical=st};
        return r;
    }
    if (fstatat(directory,selected,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    return leaf(s,directory,selected,parent->scope,parent->id,path,-1,&st,out,attributes);
}
int mdi_leaf_link(struct md_inode_store *s,const struct stat *st,const char *path,
        struct mdi_node *directory,char backing[NAME_MAX+34]) {
    char root[PATH_MAX];
    int r=md_host_fd_name(s->objects,root,sizeof(root));
    if (r) return r;
    size_t length=strlen(root);
    if (strncmp(path,root,length) || path[length]!='/') return -EXDEV;
    const char *relative=path+length+1;
    size_t size=strlen(relative);
    /* The kernel appends this suffix only after final unlink. A real filename
     * ending in the same bytes is left untouched while it still has a link. */
    const char suffix[]=" (deleted)";
    if (!st->st_nlink) {
        if (size<sizeof(suffix)-1 || strcmp(relative+size-(sizeof(suffix)-1),suffix)) return -EXDEV;
        size-=sizeof(suffix)-1;
    }
    if (size<=33 || size>NAME_MAX+33) return -EXDEV;
    memcpy(backing,relative,size); backing[size]=0;
    if (!mdi_native_backing_valid(backing)) return -EXDEV;
    r=mdi_leaf_anchor(s,backing,directory);
    if (r) return r;
    struct stat actual;
    r=mdi_backing_stat(s,directory,&actual);
    if (r) return r;
    if (st->st_nlink) {
        if (fstatat(s->objects,backing,&actual,AT_SYMLINK_NOFOLLOW)) return -errno;
        if (st->st_dev!=actual.st_dev || st->st_ino!=actual.st_ino) return -ESTALE;
    }
    return 0;
}
/* A native path starts with a backing name. In another view of the same
 * directory that need not be the object ID in the caller's scope. */
int mdi_leaf_anchor(struct md_inode_store *s,const char *backing,struct mdi_node *directory) {
    char parent[33];
    memcpy(parent,backing,32); parent[32]=0;
    int r=mdi_node(s,parent,directory);
    if (!r && !strcmp(directory->scope,s->lifetime->scope) && !strcmp(directory->backing,parent))
        goto selected;
    if (r && r!=-ENOENT) return r;
    sqlite3_stmt *q=NULL;
    r=mdi_query_acquire(s,MDI_BACKING_OBJECT,&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,0));
    char id[33];
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_ROW) r=mdi_read_id(q,0,id);
        else r=next==SQLITE_DONE ? -ENOENT : mdi_sql_failure(next);
    }
    r=mdi_query_release(q,r);
    if (!r) r=mdi_node(s,id,directory);
    if (r) return r==-ENOENT ? -EXDEV : r;
selected:
    if (directory->kind!=S_IFDIR || directory->source || strcmp(directory->scope,s->lifetime->scope)
            || strcmp(directory->backing,parent)) return -EXDEV;
    return 0;
}
/* The gate pins this validated native suffix below its catalogue anchor.
 * Only the immediate parent's inode contributes to the child's identity.
 * A detached descriptor has no parent to resolve at the former spelling. */
static int from_anchor(struct md_inode_store *s,const struct mdi_node *anchor,char *path,int fd,
        const struct stat *st,struct mdi_node *out) {
    char id[33];
    const char *parent=anchor->id;
    char *end=strrchr(path,'/');
    if (!end || end<path+32) return -EIO;
    if (st->st_nlink && end!=path+32) {
        *end=0;
        struct stat dir;
        int r=fstatat(s->objects,path,&dir,AT_SYMLINK_NOFOLLOW) ? -errno : 0;
        *end='/';
        if (r) return r;
        if (!S_ISDIR(dir.st_mode) || dir.st_dev!=st->st_dev) return -ESTALE;
        r=mdi_leaf_id(s->volume,dir.st_ino,anchor->scope,id);
        if (r) return r;
        parent=id;
    }
    return leaf(s,s->objects,path,anchor->scope,parent,path,fd,st,out,NULL);
}
int mdi_leaf_descriptor(struct md_inode_store *s,int fd,const struct stat *st,struct mdi_node *out) {
    if (!mdi_native_kind(st->st_mode&S_IFMT)) return -EXDEV;
    int attached=S_ISDIR(st->st_mode) && st->st_nlink;
    if (attached) {
        const struct mdi_directory_route *route=mdi_cache_route_get(s,st);
        if (route) return leaf(s,s->objects,route->backing,s->lifetime->scope,
            route->parent,route->backing,fd,st,out,NULL);
    }
    char path[PATH_MAX],selected[NAME_MAX+34];
    struct mdi_node directory;
    int r=md_host_fd_name(fd,path,sizeof(path));
    if (!r) r=mdi_leaf_link(s,st,path,&directory,selected);
    if (!r) r=from_anchor(s,&directory,selected,fd,st,out);
    if (!r && attached) mdi_cache_route_put(s,out,&directory);
    return r;
}
static int physical_chain(struct md_inode_store *s,const struct mdi_node *node,
        const struct mdi_node *ancestor,struct mdi_leaf_ancestors *chain) {
    if (!node->attached) return -ENOENT;
    char path[NAME_MAX+34];
    strcpy(path,node->backing);
    char *tail=strrchr(path,'/');
    if (!tail || tail<path+32) return -EIO;
    *tail=0;
    path[32]=0;
    struct mdi_node current;
    int r=mdi_leaf_anchor(s,path,&current);
    if (!r && chain) strcpy(chain->id[chain->count++],current.id);
    if (!r && ancestor && !ancestor->native)
        return mdi_ancestor(s,ancestor->id,current.id);
    if (tail!=path+32) {
        char *part=path+33;
        while (!r) {
            char *end=strchr(part,'/');
            if (end) *end=0;
            struct mdi_node next;
            r=mdi_leaf_lookup(s,&current,part,&next,NULL,NULL);
            if (!r && next.kind!=S_IFDIR) r=-ESTALE;
            if (r) break;
            if (ancestor && !strcmp(next.id,ancestor->id)) return 1;
            if (chain) strcpy(chain->id[chain->count++],next.id);
            current=next;
            if (!end) break;
            part=end+1;
        }
    }
    return r;
}
/* After rmdir the kernel dentry, not the old spelling, owns "..". The
 * parent usually still has a route. Only a chain of removed directories
 * needs temporary descriptors until the outer operation consumes them. */
struct mdi_removed_parent {
    int fd;
    unsigned depth;
    struct mdi_removed_parent *next;
};
void mdi_leaf_release_parents(struct md_inode_store *s) {
    while (s->removed_parents && s->removed_parents->depth>=s->read_depth) {
        struct mdi_removed_parent *p=s->removed_parents;
        s->removed_parents=p->next;
        close(p->fd);
        free(p);
    }
}
static int removed_parent(struct md_inode_store *s,const struct mdi_node *node,struct mdi_node *out) {
    if (!node->descriptor || node->kind!=S_IFDIR) return -ENOENT;
    int fd=openat(node->descriptor-1,"..",O_PATH|O_CLOEXEC|O_DIRECTORY);
    if (fd<0) return -errno;
    int r=mdi_fd(s,fd,out);
    if (!r && out->native && !out->attached) {
        struct md_inode_store *owner=s->connection_owner ? s->connection_owner : s;
        struct mdi_removed_parent *p=malloc(sizeof(*p));
        if (p) {
            *p=(struct mdi_removed_parent){fd,owner->read_depth,owner->removed_parents};
            owner->removed_parents=p;
            return 0;
        }
        r=-ENOMEM;
    }
    if (!r) out->descriptor=0;
    close(fd);
    return r;
}
int mdi_leaf_parent(struct md_inode_store *s,const struct mdi_node *node,struct mdi_node *out) {
    if (node->native && !node->attached) return removed_parent(s,node,out);
    if (!node->native || !strchr(node->backing+33,'/')) return mdi_node(s,node->parent,out);
    char path[NAME_MAX+34];
    strcpy(path,node->backing);
    *strrchr(path,'/')=0;
    struct mdi_node anchor;
    int r=mdi_leaf_anchor(s,path,&anchor);
    if (r) return r;
    struct stat st;
    if (fstatat(s->objects,path,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (!S_ISDIR(st.st_mode)) return -ESTALE;
    r=from_anchor(s,&anchor,path,-1,&st,out);
    return !r && strcmp(out->id,node->parent) ? -ESTALE : r;
}
int mdi_leaf_ancestors(struct md_inode_store *s,const struct mdi_node *node,struct mdi_leaf_ancestors *chain) {
    chain->count=0;
    if (!strchr(node->backing+33,'/')) {
        strcpy(chain->id[chain->count++],node->parent);
        return 0;
    }
    return physical_chain(s,node,NULL,chain);
}
/* A native directory cannot have catalogued children. Walk only the side
 * of the nearest anchor on which the requested ancestor can reside. */
int mdi_contains_node(struct md_inode_store *s,const struct mdi_node *ancestor,const struct mdi_node *node) {
    if (!strcmp(ancestor->id,node->id)) return 1;
    if (ancestor->kind!=S_IFDIR) return 0;
    if (node->native && !node->attached) return -ENOENT;
    if (node->native && strchr(node->backing+33,'/')) return physical_chain(s,node,ancestor,NULL);
    if (ancestor->native) return 0;
    return mdi_ancestor(s,ancestor->id,node->native ? node->parent : node->id);
}
/* Only for a disposable unpublished import. On error the entire destination
 * is discarded, so no independent journal commits are needed or allowed. */
static int stage_object(struct md_inode_store *s,const struct mdi_node *parent,
        const char *name,const struct stat *st,struct mdi_node *node) {
    if (!s->write_transaction || !s->directory_sync_batch || s->identity) return -EINVAL;
    struct mdi_node before=*node;
    if (before.kind==S_IFDIR) mdi_directory_changing(s);
    int r=(int)md_host_rename(s->objects,before.backing,s->objects,before.id,RENAME_NOREPLACE);
    if (!r) r=mdi_register_object(s,before.id,before.kind,before.mode,before.uid,before.gid,
        st,parent->id,parent->scope,node);
    if (!r) r=mdi_add_name(s,parent->id,name,before.id);
    return r ? r : mdi_node(s,before.id,node);
}
enum promotion { PUBLISH, STAGE, STAGE_ALIAS };
static int promote_path(struct md_inode_store *s,const char *route,const struct mdi_node *expected,
        enum promotion mode,struct mdi_node *out) {
    /* An earlier promotion in this same operation may have moved
     * a common prefix. Walk the original components from the anchor. */
    char path[NAME_MAX+34];
    strcpy(path,route); path[32]=0;
    struct mdi_node dir;
    int r=mdi_leaf_anchor(s,path,&dir);
    struct timespec saved={0};
    int moved=0;
    char *part=path+33;
    while (!r) {
        char *end=strchr(part,'/');
        if (end) *end=0;
        struct mdi_node next;
        r=mdi_lookup(s,&dir,part,&next,NULL,NULL);
        if (r) break;
        if (end && next.kind!=S_IFDIR) return -ESTALE;
        if (!end && expected && (next.device!=expected->device || next.inode!=expected->inode ||
                    next.kind!=expected->kind)) return -ESTALE;
        if (next.native) {
            if (mode==PUBLISH) {
                if (end) *end='/';
                struct stat st={.st_dev=expected->device,.st_ino=expected->inode,.st_mode=expected->kind};
                return mdi_publication_promote(s,&dir,part,&st,out);
            }
            /* A second name can arrive after the source branch has been
             * closed. Preserve each finalized parent's pre-move timestamp,
             * including a directory moved just before descending into it. */
            struct stat st;
            if (mode==STAGE_ALIAS && !moved) {
                r=mdi_backing_stat(s,&dir,&st);
                if (r) break;
                saved=st.st_mtim;
            }
            r=mdi_backing_stat(s,&next,&st);
            if (!r) r=stage_object(s,&dir,part,&st,&next);
            if (!r && mode==STAGE_ALIAS) {
                int fd=mdi_backing_open(s,&dir,O_RDONLY|O_DIRECTORY);
                if (fd<0) return fd;
                r=mdi_sync_mtime(s,fd,saved);
                close(fd);
                saved=st.st_mtim; moved=1;
            }
            if (r) break;
        }
        if (!end) { *out=next; return 0; }
        dir=next; part=end+1;
    }
    return r;
}
int mdi_leaf_import_resolve(struct md_inode_store *s,const char *route,struct mdi_node *out,int alias) {
    if (!mdi_native_backing_valid(route) || !route[32]) return -EIO;
    return promote_path(s,route,NULL,alias ? STAGE_ALIAS : STAGE,out);
}
static int promote(struct md_inode_store *s,struct mdi_node *node,int staging) {
    if (!node->native) return 0;
    if (!node->attached) return -ENOENT;
    if (staging || node->kind==S_IFDIR || strchr(node->backing+33,'/'))
        return promote_path(s,node->backing,node,staging ? STAGE : PUBLISH,node);
    struct mdi_node parent;
    int r=mdi_node(s,node->parent,&parent);
    struct stat st;
    if (!r) r=mdi_backing_stat(s,node,&st);
    if (!r) r=mdi_publication_promote(s,&parent,strchr(node->backing,'/')+1,&st,node);
    return r;
}
int mdi_leaf_promote(struct md_inode_store *s,struct mdi_node *node) {
    return promote(s,node,0);
}
int mdi_leaf_import_promote(struct md_inode_store *s,struct mdi_node *node) {
    return promote(s,node,1);
}
/* Publish only the prefix that will not fit. Descendants keep both their
 * identities and their immediate parent; only the backing prefix changes. */
static int anchor_birth(struct md_inode_store *s,struct mdi_node *parent,const char *name,int staging) {
    if (!parent->native) return 0;
    size_t length=strlen(parent->backing)+1+strlen(name);
    if (length<sizeof(parent->backing)) return 0;
    size_t excess=length-(sizeof(parent->backing)-1);
    char *tail=strchr(parent->backing+32+excess,'/');
    if (!tail) return promote(s,parent,staging);
    char prefix[sizeof(parent->backing)];
    size_t n=tail-parent->backing;
    memcpy(prefix,parent->backing,n); prefix[n]=0;
    struct mdi_node anchor,cut;
    struct stat st;
    int r=mdi_leaf_anchor(s,prefix,&anchor);
    if (!r && fstatat(s->objects,prefix,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r && !S_ISDIR(st.st_mode)) r=-ESTALE;
    if (!r) r=from_anchor(s,&anchor,prefix,-1,&st,&cut);
    if (!r) r=promote(s,&cut,staging);
    if (!r) {
        memmove(parent->backing+32,tail,strlen(tail)+1);
        memcpy(parent->backing,cut.backing,32);
    }
    return r;
}
int mdi_leaf_anchor_birth(struct md_inode_store *s,struct mdi_location *loc) {
    return anchor_birth(s,&loc->parent,loc->name,0);
}
int mdi_leaf_anchor_import(struct md_inode_store *s,struct mdi_node *parent,const char *name) {
    return anchor_birth(s,parent,name,1);
}
int mdi_leaf_prepare_metadata(struct md_inode_store *s,struct mdi_node *node) {
    if (node->native && node->attached && node->kind!=S_IFREG)
        return mdi_leaf_promote(s,node);
    return 0;
}
ssize_t mdi_leaf_attribute(struct md_inode_store *s,const struct mdi_node *node,unsigned type,void *out,size_t size) {
    if (node->kind!=S_IFREG && (node->attached || node->kind!=S_IFDIR || type==MDI_FILE_CAPABILITY))
        return -ENODATA;
    if (node->descriptor) return mdi_native_attribute(node->descriptor-1,type,out,size);
    struct stat st;
    int r=mdi_backing_stat(s,node,&st);
    if (r) return r;
    int dir=mdi_backing_directory(s,node);
    return dir<0 ? dir : mdi_native_attribute_named(dir,node->backing,&st,type,out,size);
}
/* Borrow an existing descriptor (including unlinked and unpublished leaves).
 * A named mutation must still select the object that passed permission checks. */
static int metadata_pin(struct md_inode_store *s,const struct mdi_node *node,struct stat *st) {
    int fd=node->descriptor ? node->descriptor-1 : mdi_backing_open(s,node,O_PATH);
    if (fd<0) return fd;
    int r=fstat(fd,st) ? -errno : 0;
    if (!node->descriptor) {
        if (!r && (st->st_dev!=node->device || st->st_ino!=node->inode)) r=-ESTALE;
        if (r) close(fd);
    }
    return r ? r : fd;
}
int mdi_leaf_metadata(struct md_inode_store *s,const struct mdi_node *node,
        uint32_t uid,uint32_t gid,mode_t mode,int chown) {
    struct stat st;
    int fd=metadata_pin(s,node,&st);
    if (fd<0) return fd;
    uint64_t owner=node->kind==S_IFDIR ? s->tree_owner : s->file_owner;
    if (node->kind==S_IFDIR && node->attached && (st.st_mode&07777)!=mode)
        mdi_directory_changing(s);
    int r=mdi_native_setattr(owner,fd,&st,uid,gid,mode,chown,!s->lifetime->temporary);
    if (!node->descriptor) close(fd);
    return r;
}
int mdi_leaf_utimens(struct md_inode_store *s,const struct mdi_node *node,const struct timespec times[2]) {
    struct stat st;
    int fd=node->descriptor ? node->descriptor-1 : metadata_pin(s,node,&st);
    if (fd<0) return fd;
    char path[64];
    md_descriptor_path(path,0,fd);
    int r=utimensat(AT_FDCWD,path,times,0) ? -errno : 0;
    if (!node->descriptor) close(fd);
    return r;
}
int mdi_leaf_attribute_set(struct md_inode_store *s,const struct mdi_node *node,unsigned type,
        const void *value,size_t size,mode_t mode) {
    struct stat st;
    int fd=metadata_pin(s,node,&st);
    if (fd<0) return fd;
    uint64_t owner=node->kind==S_IFDIR ? s->tree_owner : s->file_owner;
    int r=mdi_native_attribute_set(owner,fd,&st,type,value,size,mode,!s->lifetime->temporary);
    if (!node->descriptor) close(fd);
    return r;
}
int mdi_leaf_import_attributes(struct md_inode_store *s,const struct mdi_node *node,int fd) {
    const struct mdi_node native={.native=1,.descriptor=fd+1,.kind=S_IFREG};
    return mdi_leaf_copy_attributes(s,node,&native);
}
struct name_list { char *data; size_t length,capacity,count; };
static int remember(const char *name,void *context) {
    struct name_list *list=context;
    size_t size=strlen(name)+1;
    if (size>list->capacity-list->length) {
        if (list->capacity>SIZE_MAX/2) return -ENOMEM;
        size_t capacity=list->capacity ? list->capacity*2 : NAME_MAX+1;
        char *data=realloc(list->data,capacity);
        if (!data) return -ENOMEM;
        list->data=data; list->capacity=capacity;
    }
    memcpy(list->data+list->length,name,size);
    list->length+=size;
    ++list->count;
    return 0;
}
int mdi_leaf_snapshot(struct md_inode_store *s,const struct mdi_node *parent,
        int (*visit)(const char *,void *),void *context) {
    struct name_list names={0};
    int r=mdi_leaf_list(s,parent,remember,&names);
    for (size_t i=0;!r && i<names.length;) {
        const char *name=names.data+i;
        r=visit(name,context);
        i+=strlen(name)+1;
    }
    free(names.data);
    return r;
}
static int materialize_directory(struct md_inode_store *s,const struct mdi_node *parent,
        struct name_list *dirs) {
    if (!parent->attached) return 0;
    if (parent->native) return -EINVAL;
    struct name_list names={0};
    int r=mdi_publication_scan(s,parent,remember,&names);
    struct mdi_publication_entry single,*batch=&single;
    if (!r && names.count>1) {
        size_t capacity=names.count<MDI_PUBLICATION_BATCH ? names.count : MDI_PUBLICATION_BATCH;
        batch=malloc(capacity*sizeof(*batch));
        if (!batch) r=-ENOMEM;
    }
    for (size_t offset=0;!r && offset<names.length;) {
        size_t count=0;
        while (offset<names.length && count<MDI_PUBLICATION_BATCH) {
            const char *name=names.data+offset;
            strcpy(batch[count++].name,name);
            offset+=strlen(name)+1;
        }
        r=mdi_publication_children(s,parent,batch,count);
        for (size_t i=0;!r && dirs && i<count;++i)
            if (batch[i].kind==S_IFDIR) r=remember(batch[i].object,dirs);
    }
    if (batch!=&single) free(batch);
    free(names.data);
    return r;
}
int mdi_leaf_materialize_directory(struct md_inode_store *s,const struct mdi_node *parent) {
    return materialize_directory(s,parent,NULL);
}
static int materialize_directories(struct md_inode_store *s,const char *sql,const char *id) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,sql,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    struct name_list dirs={0};
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        char directory[33];
        r=mdi_read_id(q,0,directory);
        if (!r) r=remember(directory,&dirs);
    }
    sqlite3_finalize(q);
    /* Promotion temporarily commits its recovery journal. Snapshot directory
     * identities and close the cursor before crossing that transaction boundary. */
    while (!r && dirs.length) {
        struct mdi_node parent;
        dirs.length-=33;
        r=mdi_node(s,dirs.data+dirs.length,&parent);
        if (!r) r=materialize_directory(s,&parent,&dirs);
    }
    free(dirs.data); return r;
}
int mdi_leaf_materialize_tree(struct md_inode_store *s,struct mdi_node *root) {
    int r=mdi_leaf_promote(s,root);
    if (r) return r;
    return materialize_directories(s,"WITH RECURSIVE dirs(object) AS (SELECT ?1 UNION "
        "SELECT n.object FROM names n JOIN dirs d ON n.parent=d.object "
        "JOIN objects o ON o.object=n.object WHERE o.kind=16384) SELECT object FROM dirs",root->id);
}
int mdi_leaf_materialize(struct md_inode_store *s) {
    return materialize_directories(s,
        "SELECT object FROM objects WHERE kind=16384 AND scope=?1",s->lifetime->scope);
}
