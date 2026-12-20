#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "inode_publication.h"
#include "private_tree.h"
#include "host_open.h"
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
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
    int r=mdi_native_metadata(fd,1,1,0,false);
    if (!r) r=mdi_native_stat(fd,&st);
    s->native_files=!r && st.st_uid==1 && st.st_gid==1 && !(st.st_mode&07777);
    close(fd);
}
static int birth_attributes(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        uint32_t *uid,uint32_t *gid,mode_t *mode) {
    if (!s->native_files || !s->identity || !parent->attached || parent->source)
        return -EOPNOTSUPP;
    int allowed=mdi_overlay_native_name(s,parent,name);
    if (allowed) return allowed;
    struct stat st={.st_mode=parent->mode,.st_uid=parent->uid,.st_gid=parent->gid};
    int r=parent->mode<0 ? mdi_stat(s,parent,&st) : 0;
    if (r) return r;
    *uid=s->identity->uid.fs; *gid=s->identity->gid.fs;
    if (st.st_mode&S_ISGID) *gid=st.st_gid;
    if ((*mode&S_ISGID) && !md_identity_file_capable(s->identity,st.st_uid,st.st_gid,CAP_FSETID)
            && !md_identity_in_group(s->identity,*gid)) *mode&=~S_ISGID;
    if (!(parent->acl_mask&MD_ACL_DEFAULT)) *mode&=~s->creation_mask;
    return 0;
}
static int prepare_backing(struct md_inode_store *s,const struct mdi_node *parent,const char *stage,
        int flags,uint32_t uid,uint32_t gid,mode_t mode) {
    int fd=mdi_native_eligible(uid,gid,mode)
        ? mdi_native_create(s->objects,stage,flags,uid,gid,mode)
        : mdi_native_prepare(s->objects,stage,flags,uid,gid,mode,!s->lifetime->temporary);
    if (fd<0) return fd;
    if (parent->acl_mask&MD_ACL_DEFAULT) {
        struct mdi_node node={.native=1,.descriptor=fd+1,.kind=S_IFREG,.mode=mode,.uid=uid,.gid=gid};
        int r=mdi_acl_inherit(s,parent,&node,mode);
        if (r) { md_discard_open_file(s->objects,stage,fd); return r; }
    }
    return fd;
}
static int leaf_path(char out[NAME_MAX+34],const char *parent,const char *name) {
    size_t prefix=strlen(parent),length=strlen(name);
    if (prefix+length+1>=NAME_MAX+34) return -ENAMETOOLONG;
    memcpy(out,parent,prefix); out[prefix]='/'; memcpy(out+prefix+1,name,length+1);
    return 0;
}
/* Preparation can span a caller's data open. The random name reserves a
 * location, not the identity that may be published or discarded there. */
static int stage_matches(const struct stat *st,struct md_fd_identity expected) {
    return S_ISREG(st->st_mode) && st->st_nlink==1 && md_fd_identity_same(md_fd_identity(st),expected);
}
/* A confirmed mismatch relinquishes the name. A lookup error does not. */
static int stage_owned(int objects,const char *stage,struct md_fd_identity expected) {
    struct stat st;
    return fstatat(objects,stage,&st,AT_SYMLINK_NOFOLLOW) ? -errno : stage_matches(&st,expected);
}
static int publish_stage(struct md_inode_store *s,const char *stage,struct md_fd_identity expected,
        int directory,const char *backing,const char *name) {
    char target[NAME_MAX+34];
    if (directory<0) {
        int r=leaf_path(target,backing,name);
        if (r) return r;
        directory=s->objects; name=target;
    }
    int owned=stage_owned(s->objects,stage,expected);
    if (owned<=0) return owned ? owned : -ESTALE;
    return (int)md_host_rename(s->objects,stage,directory,name,RENAME_NOREPLACE);
}
int mdi_leaf_mknod(struct md_inode_store *s,const struct mdi_location *loc,mode_t mode) {
    const struct mdi_node *parent=&loc->parent;
    if (parent->mode<0 || (parent->acl_mask&MD_ACL_DEFAULT)) return -EOPNOTSUPP;
    uint32_t uid,gid;
    int r=birth_attributes(s,parent,loc->name,&uid,&gid,&mode);
    int dir=loc->parent_descriptor-1;
    return r ? r : mdi_native_mknod_in(dir<0 ? s->objects : dir,dir<0 ? parent->backing : NULL,loc->name,uid,gid,mode);
}
int mdi_leaf_create(struct md_inode_store *s,const struct mdi_location *loc,int flags,mode_t mode) {
    const struct mdi_node *parent=&loc->parent;
    const char *name=loc->name;
    if (parent->mode<0) return -EOPNOTSUPP;
    uint32_t uid,gid;
    int r=birth_attributes(s,parent,name,&uid,&gid,&mode);
    if (r) return r;
    flags&=~(O_CREAT|O_EXCL|O_TRUNC|O_NOCTTY);
    int dir=loc->parent_descriptor-1;
    if (!(parent->acl_mask&MD_ACL_DEFAULT) && mdi_native_eligible(uid,gid,mode))
        return mdi_native_create_in(dir<0 ? s->objects : dir,dir<0 ? parent->backing : NULL,name,flags,uid,gid,mode);
    char stage[33];
    r=mdi_name_valid(name);
    if (!r) r=mdi_random_id(stage);
    if (r) return r;
    int fd=prepare_backing(s,parent,stage,flags,uid,gid,mode);
    if (fd<0) return fd;
    /* Only unpublished native births move out of the backing root. The watch
     * owner uses this exact kernel move cookie to publish CREATE then OPEN. */
    struct stat st;
    r=fstat(fd,&st) ? -errno : publish_stage(s,stage,md_fd_identity(&st),dir,parent->backing,name);
    if (r) md_discard_open_file(s->objects,stage,fd);
    return r ? r : fd;
}

struct md_inode_birth {
    struct md_inode_store *store;
    struct md_fd_identity identity;
    char parent[33],backing[33],stage[33],name[NAME_MAX+1];
    int catalogue,synchronous;
};
static void birth_release(struct md_inode_birth *birth) {
    if (!birth) return;
    md_inode_store_close(birth->store);
    free(birth);
}
static int prepare_pin(struct md_inode_birth *birth,const struct mdi_node *parent,
        int flags,uint32_t uid,uint32_t gid,mode_t mode) {
    struct md_inode_store *s=birth->store;
    if (!birth->catalogue && !(parent->acl_mask&MD_ACL_DEFAULT)) {
        int pin=mdi_native_pin_create(s->objects,birth->stage,uid,gid,mode);
        if (pin!=-EOPNOTSUPP) return pin;
    }
    flags&=~(O_CREAT|O_EXCL|O_TRUNC|O_NOFOLLOW|O_NOCTTY);
    int fd=prepare_backing(s,parent,birth->stage,flags,uid,gid,mode);
    if (fd<0) return fd;
    /* Derive the caller's lookup pin from the creator, not a second selection
     * by name after installing metadata or synchronizing the backing. */
    int r=birth->catalogue ? mdi_sync(s,fd) : 0;
    int pin=r ? r : md_open_pinned(fd,O_PATH);
    if (pin<0) md_discard_open_file(s->objects,birth->stage,fd);
    else close(fd);
    return pin;
}
int mdi_leaf_prepare_birth(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        int flags,mode_t mode,struct md_inode_birth **out,struct mdi_path_pin *pin) {
    if (!out || *out || !pin || pin->fd>=0) return -EINVAL;
    uint32_t uid,gid;
    int r=birth_attributes(s,parent,name,&uid,&gid,&mode);
    if (!r) r=mdi_name_valid(name);
    if (r) return r;
    struct md_inode_birth *birth=calloc(1,sizeof(*birth));
    if (!birth) return -ENOMEM;
    birth->store=md_inode_store_retain(s);
    birth->catalogue=parent->mode<0;
    birth->synchronous=!!(flags&O_DSYNC);
    strcpy(birth->parent,parent->id); strcpy(birth->backing,parent->backing); strcpy(birth->name,name);
    r=mdi_random_id(birth->stage);
    int fd=r ? r : prepare_pin(birth,parent,flags,uid,gid,mode);
    if (fd<0) { birth_release(birth); return fd; }
    struct stat *st=&pin->physical;
    r=fstat(fd,st) ? -errno : 0;
    if (!r && (!S_ISREG(st->st_mode) || st->st_nlink!=1 || st->st_dev!=s->lifetime->device)) r=-ESTALE;
    if (r) {
        close(fd);
        birth_release(birth);
        return r;
    }
    birth->identity=md_fd_identity(st);
    pin->fd=fd;
    *out=birth; return 0;
}
int md_inode_birth_discard(struct md_inode_birth **owner) {
    if (!owner || !*owner) return 0;
    struct md_inode_birth *birth=*owner;
    int objects=birth->store->objects;
    int owned=stage_owned(objects,birth->stage,birth->identity);
    if (owned<0 && owned!=-ENOENT) return owned;
    if (owned>0 && unlinkat(objects,birth->stage,0) && errno!=ENOENT) return -errno;
    md_inode_birth_forget(owner); return 0;
}
void md_inode_birth_forget(struct md_inode_birth **owner) {
    if (owner) { birth_release(*owner); *owner=NULL; }
}
static int catalogue_birth(struct md_inode_birth **owner) {
    struct md_inode_birth *birth=*owner;
    struct md_inode_store *s=birth->store;
    char id[33];
    int r=mdi_random_id(id);
    int pin=r ? r : openat(s->objects,birth->stage,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin<0 && !r) r=-errno;
    struct stat st;
    if (!r && fstat(pin,&st)) r=-errno;
    if (!r && !stage_matches(&st,birth->identity)) r=-ESTALE;
    if (!r) r=mdi_native_project(pin,&st,NULL);
    if (!r) r=mdi_write(s);
    /* Staging events never acquire a catalogue identity. Only the final move
     * publishes CREATE/OPEN; failure before commit leaves an owned orphan. */
    if (!r) r=(int)md_host_rename(s->objects,birth->stage,s->objects,id,RENAME_NOREPLACE);
    if (!r) strcpy(birth->stage,id);
    struct mdi_node node;
    if (!r) r=mdi_register_object(s,id,S_IFREG,st.st_mode&07777,st.st_uid,st.st_gid,&st,NULL,&node);
    if (!r) r=mdi_leaf_import_attributes(s,&node,pin);
    if (!r) r=mdi_add_name(s,birth->parent,birth->name,id);
    if (!r) r=mdi_event(s,birth->parent,&node,birth->name,IN_CREATE,NULL);
    if (!r) r=mdi_sync(s,s->objects);
    if (!r && birth->synchronous) s->sync_requested=1;
    if (pin>=0) close(pin);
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
    r=mdi_readonly(s) ? -EROFS : mdi_node(s,birth->parent,&parent);
    if (!r && (!parent.attached || parent.source || strcmp(parent.backing,birth->backing))) r=-ENOENT;
    if (!r) {
        /* Catalogue names need explicit admission. For a native destination,
         * RENAME_NOREPLACE itself checks physical occupancy atomically; another
         * path stat adds no identity or publication guarantee. */
        int found=birth->catalogue ? mdi_lookup(s,&parent,birth->name,&entry,NULL,NULL)
            : mdi_catalogue_lookup(s,parent.id,birth->name,&entry);
        r=found==-ENOENT ? 0 : found ? found : -EEXIST;
    }
    if (!r) r=mdi_overlay_native_name(s,&parent,birth->name);
    if (!r && birth->catalogue) return catalogue_birth(owner);
    int committed=0;
    if (!r) {
        r=publish_stage(s,birth->stage,birth->identity,mdi_directory_pin(s,&parent),parent.backing,birth->name);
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
static int leaf(struct md_inode_store *s,int directory,const char *selected,const struct mdi_node *parent,
        const char *backing,int descriptor,const struct stat *physical,struct mdi_node *out,struct stat *attributes) {
    if (!S_ISREG(physical->st_mode) || physical->st_nlink>1) return -EXDEV;
    if (physical->st_dev!=s->lifetime->device) return -EXDEV;
    struct mdi_node node={.native=1,.descriptor=descriptor<0 ? 0 : descriptor+1,
        .kind=S_IFREG,.device=physical->st_dev,.inode=physical->st_ino,
        .logical_device=s->volume,.logical_inode=physical->st_ino,
        .links=physical->st_nlink,.attached=!!physical->st_nlink};
    int id=mdi_leaf_id(s->volume,node.inode,parent->scope,node.id);
    if (id) return id;
    strcpy(node.parent,parent->id); strcpy(node.scope,parent->scope);
    strcpy(node.backing,backing);
    struct stat logical=*physical;
    if (physical->st_mode&S_ISVTX) {
        int r=descriptor>=0 ? mdi_native_project(descriptor,&logical,&node.acl_mask)
            : mdi_native_project_named(directory,selected,&logical,&node.acl_mask);
        if (r) return r;
    } else {
        if (!mdi_native_eligible(0,0,physical->st_mode&07777)) return -EIO;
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
    int result=leaf_path(path,parent->backing,name);
    if (result) return result;
    int directory=mdi_directory_pin(s,parent);
    const char *selected=directory<0 ? path : name;
    if (directory<0) directory=s->objects;
    struct stat st;
    if (pin && pin->regular_error) {
        /* A known type-only rejection must not open an fd. Even O_PATH
         * publishes OPEN/CLOSE on some kernels. Never authorize by name. */
        if (fstatat(directory,selected,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
        if (!S_ISREG(st.st_mode) || st.st_nlink>1) return -EXDEV;
        if (s->mount_boundary && md_inode_mount_contains(s->mount_boundary,st.st_dev,st.st_ino)) return -EXDEV;
        return pin->regular_error;
    }
    if (pin) {
        int fd=openat(directory,selected,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) return -errno;
        int r=fstat(fd,&st) ? -errno : leaf(s,directory,selected,parent,path,fd,&st,out,attributes);
        if (r) close(fd);
        else *pin=(struct mdi_path_pin){.fd=fd,.physical=st};
        return r;
    }
    if (fstatat(directory,selected,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    return leaf(s,directory,selected,parent,path,-1,&st,out,attributes);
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
    if (size<=33 || size>NAME_MAX+33 || relative[32]!='/' || !md_hex_id_field(relative))
        return -EXDEV;
    char parent[33];
    memcpy(parent,relative,32); parent[32]=0;
    memcpy(backing,relative,size); backing[size]=0;
    if (mdi_name_valid(backing+33)) return -EXDEV;
    r=mdi_node(s,parent,directory);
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
    struct stat actual;
    r=mdi_backing_stat(s,directory,&actual);
    if (r) return r;
    if (st->st_nlink) {
        if (fstatat(s->objects,backing,&actual,AT_SYMLINK_NOFOLLOW)) return -errno;
        if (st->st_dev!=actual.st_dev || st->st_ino!=actual.st_ino) return -ESTALE;
    }
    return 0;
}
int mdi_leaf_descriptor(struct md_inode_store *s,int fd,const struct stat *st,struct mdi_node *out) {
    if (!S_ISREG(st->st_mode) || st->st_nlink>1) return -EXDEV;
    char path[PATH_MAX],selected[NAME_MAX+34];
    struct mdi_node directory;
    int r=md_host_fd_name(fd,path,sizeof(path));
    if (!r) r=mdi_leaf_link(s,st,path,&directory,selected);
    if (r) return r;
    return leaf(s,s->objects,selected,&directory,selected,fd,st,out,NULL);
}
int mdi_leaf_promote(struct md_inode_store *s,struct mdi_node *node) {
    if (!node->native) return 0;
    if (!node->attached) return -ENOENT;
    struct mdi_node parent;
    int r=mdi_node(s,node->parent,&parent);
    struct stat st;
    if (!r) r=mdi_backing_stat(s,node,&st);
    if (!r) r=mdi_publication_promote(s,&parent,strchr(node->backing,'/')+1,&st,node);
    return r;
}
ssize_t mdi_leaf_attribute(struct md_inode_store *s,const struct mdi_node *node,int cap,void *out,size_t size) {
    if (node->descriptor) return mdi_native_attribute(node->descriptor-1,cap,out,size);
    struct stat st;
    int r=mdi_backing_stat(s,node,&st);
    if (r) return r;
    int dir=mdi_backing_directory(s,node);
    return dir<0 ? dir : mdi_native_attribute_named(dir,node->backing,&st,cap,out,size);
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
    int r=mdi_native_setattr(fd,&st,uid,gid,mode,chown,!s->lifetime->temporary);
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
int mdi_leaf_attribute_set(struct md_inode_store *s,const struct mdi_node *node,int cap,
        const void *value,size_t size,mode_t mode) {
    struct stat st;
    int fd=metadata_pin(s,node,&st);
    if (fd<0) return fd;
    int r=mdi_native_attribute_set(fd,&st,cap,value,size,mode,!s->lifetime->temporary);
    if (!node->descriptor) close(fd);
    return r;
}
int mdi_leaf_import_attributes(struct md_inode_store *s,const struct mdi_node *node,int fd) {
    const struct mdi_node native={.native=1,.descriptor=fd+1,.kind=S_IFREG};
    return mdi_leaf_copy_attributes(s,node,&native);
}
int mdi_leaf_list(struct md_inode_store *s,const struct mdi_node *parent,int (*visit)(const char *,void *),void *context) {
    /* Real-permission directories never allocate native guest leaves. They may
     * be mode 000, and removing an empty one must not require read access. */
    if (parent->mode<0) return 0;
    int fd=mdi_backing_open(s,parent,O_RDONLY|O_DIRECTORY);
    if (fd<0) return fd;
    DIR *dir=fdopendir(fd);
    if (!dir) { int r=-errno; close(fd); return r; }
    int r=0;
    while (!r) {
        errno=0; struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        int regular=entry->d_type==DT_REG;
        if (entry->d_type==DT_UNKNOWN) {
            struct stat st;
            if (fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)) { r=-errno; break; }
            regular=S_ISREG(st.st_mode);
        }
        if (!regular || mdi_name_valid(entry->d_name)) { r=-EIO; break; }
        r=visit(entry->d_name,context);
    }
    closedir(dir); return r;
}
struct materialize { struct md_inode_store *store; const struct mdi_node *parent; };
static int promote_name(const char *name,void *data) {
    struct materialize *m=data;
    struct mdi_node node;
    int r=mdi_leaf_lookup(m->store,m->parent,name,&node,NULL,NULL);
    return r ? r : mdi_leaf_promote(m->store,&node);
}
int mdi_leaf_materialize_directory(struct md_inode_store *s,const struct mdi_node *parent) {
    struct materialize m={s,parent};
    return parent->attached ? mdi_leaf_list(s,parent,promote_name,&m) : 0;
}
static int materialize_directories(struct md_inode_store *s,const char *sql,const char *id) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,sql,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    char (*ids)[33]=NULL;
    size_t count=0,capacity=0;
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        if (count==capacity) {
            if (capacity>SIZE_MAX/2/sizeof(*ids)) { r=-ENOMEM; break; }
            size_t size=capacity ? capacity*2 : 16;
            void *grown=realloc(ids,size*sizeof(*ids));
            if (!grown) { r=-ENOMEM; break; }
            ids=grown; capacity=size;
        }
        r=mdi_read_id(q,0,ids[count++]);
    }
    sqlite3_finalize(q);
    /* Promotion temporarily commits its recovery journal. Snapshot directory
     * identities and close the cursor before crossing that transaction boundary. */
    for (size_t i=0;!r && i<count;++i) {
        struct mdi_node parent;
        r=mdi_node(s,ids[i],&parent);
        if (!r) r=mdi_leaf_materialize_directory(s,&parent);
    }
    free(ids); return r;
}
int mdi_leaf_materialize_tree(struct md_inode_store *s,const struct mdi_node *root) {
    return materialize_directories(s,"WITH RECURSIVE dirs(object) AS (SELECT ?1 UNION "
        "SELECT n.object FROM names n JOIN dirs d ON n.parent=d.object "
        "JOIN objects o ON o.object=n.object WHERE o.kind=16384) SELECT object FROM dirs",root->id);
}
int mdi_leaf_materialize(struct md_inode_store *s) {
    return materialize_directories(s,
        "SELECT object FROM objects WHERE kind=16384 AND scope=?1",s->lifetime->scope);
}
