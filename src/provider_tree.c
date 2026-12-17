#define _GNU_SOURCE
#include "host_open.h"
#include "provider_tree.h"
#include "directory_cursor.h"
#include "temporary_directory.h"
#include "directory_record.h"
#include "user_namespace.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int md_provider_placeholder(int directory,const char *path,mode_t mode) {
    if (mode&~07777) return -EINVAL;
    if (!mknodat(directory,path,S_IFREG|mode,0)) return 0;
    if (errno!=EPERM && errno!=EACCES && errno!=ENOSYS && errno!=EOPNOTSUPP) return -errno;
    int fd=openat(directory,path,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,mode);
    if (fd<0) return -errno;
    return close(fd) ? -errno : 0;
}

struct directory_identity {
    dev_t device;
    ino_t inode;
    struct timespec modified,changed;
};
struct directory_checkpoint {
    off_t position,native;
    unsigned layer;
};
struct directory_hints {
    char *path;
    struct directory_identity roots[2];
    struct directory_checkpoint positions[4];
    unsigned next;
};
struct md_provider_tree {
    atomic_uint references;
    int upper,lower;
    struct { dev_t device; ino_t inode; } roots[2];
    char **opaque;
    unsigned opaque_count;
    const struct md_provider_tree_ops *ops;
    void *context;
    struct md_user_namespace *owner;
    struct md_mount_policy super_policy;
    /* Optional scan hints, not cursor ownership. Cold imports, arbitrary seeks
     * and eviction replay the ordinal from the shared OFD. No FD is retained. */
    struct directory_hints directories[16];
    unsigned next_directory;
    pthread_mutex_t directory_lock;
};
static int below(const char *path,const char *root) {
    size_t length=strlen(root);
    return !strncmp(path,root,length) && (!path[length] || path[length]=='/');
}
static int capture_roots(struct md_provider_tree *tree) {
    const int roots[]={tree->upper,tree->lower};
    for (unsigned i=0;i<2;++i) if (roots[i]>=0) {
        struct stat st;
        if (fstat(roots[i],&st)) return -errno;
        tree->roots[i].device=st.st_dev; tree->roots[i].inode=st.st_ino;
    }
    return 0;
}
static struct md_provider_tree *create(int parent,int upper,int lower,const char *const *opaque,
        unsigned count,const struct md_provider_tree_ops *ops,void *context) {
    struct md_provider_tree *tree=calloc(1,sizeof(*tree));
    if (!tree) return NULL;
    int error=pthread_mutex_init(&tree->directory_lock,NULL);
    if (error) { free(tree); errno=error; return NULL; }
    atomic_init(&tree->references,1); tree->upper=tree->lower=-1;
    if (lower>=0) { tree->lower=fcntl(lower,F_DUPFD_CLOEXEC,3); if (tree->lower<0) goto failed; }
    if (upper>=0) {
        tree->upper=fcntl(upper,F_DUPFD_CLOEXEC,3);
        if (tree->upper<0) goto failed;
    } else {
        tree->upper=md_temporary_directory_new(parent);
        if (tree->upper<0) { errno=-tree->upper; goto failed; }
    }
    error=capture_roots(tree);
    if (error) { errno=-error; goto failed; }
    if (count && !(tree->opaque=calloc(count,sizeof(*tree->opaque)))) goto failed;
    for (unsigned i=0;i<count;++i) {
        if (!opaque[i] || opaque[i][0]!='/' || strstr(opaque[i],"..")) { errno=EINVAL; goto failed; }
        tree->opaque[i]=strdup(opaque[i]); if (!tree->opaque[i]) goto failed;
        tree->opaque_count++;
    }
    tree->ops=ops; tree->context=ops && ops->retain ? ops->retain(context) : context;
    return tree;
failed:
    error=errno; md_provider_tree_release(tree); errno=error; return NULL;
}
struct md_provider_tree *md_provider_tree_new(int parent,int lower,const char *const *opaque,
        unsigned count,const struct md_provider_tree_ops *ops,void *context) {
    if (count>32 || (count && !opaque)) { errno=EINVAL; return NULL; }
    return create(parent,-1,lower,opaque,count,ops,context);
}
struct md_provider_tree *md_provider_tree_retain(struct md_provider_tree *tree) {
    if (tree) atomic_fetch_add_explicit(&tree->references,1,memory_order_relaxed);
    return tree;
}
struct md_provider_tree *md_provider_tree_import(int upper,int lower,const struct md_provider_tree_ops *ops) {
    return md_provider_tree_import_context(upper,lower,ops,NULL);
}
struct md_provider_tree *md_provider_tree_import_context(int upper,int lower,const struct md_provider_tree_ops *ops,void *context) {
    int error=md_temporary_directory_check(upper);
    if (error) { errno=-error; return NULL; }
    return create(-1,upper,lower,NULL,0,ops,context);
}
int md_provider_tree_matches(const struct md_provider_tree *tree,const struct md_provider_tree_ops *ops) {
    return tree && tree->ops==ops;
}
void md_provider_tree_release(struct md_provider_tree *tree) {
    if (!tree || atomic_fetch_sub_explicit(&tree->references,1,memory_order_acq_rel)!=1) return;
    if (tree->ops && tree->ops->release) tree->ops->release(tree->context);
    md_user_namespace_release(tree->owner);
    md_mount_policy_close(&tree->super_policy);
    if (tree->lower>=0) close(tree->lower);
    if (tree->upper>=0) md_temporary_directory_release(tree->upper);
    for (unsigned i=0;i<tree->opaque_count;++i) free(tree->opaque[i]);
    for (unsigned i=0;i<sizeof(tree->directories)/sizeof(*tree->directories);++i) free(tree->directories[i].path);
    pthread_mutex_destroy(&tree->directory_lock);
    free(tree->opaque); free(tree);
}
int md_provider_tree_root(struct md_provider_tree *tree) { return tree->upper; }
int md_provider_tree_root_matches(const struct md_provider_tree *tree,const struct stat *st) {
    return tree->roots[0].device==st->st_dev && tree->roots[0].inode==st->st_ino;
}
void md_provider_tree_set_owner(struct md_provider_tree *tree,const struct md_user_namespace *owner) {
    struct md_user_namespace *previous=tree->owner;
    tree->owner=md_user_namespace_retain((struct md_user_namespace *)owner); md_user_namespace_release(previous);
}
struct md_user_namespace *md_provider_tree_owner(const struct md_provider_tree *tree) { return tree->owner; }
struct md_mount_policy *md_provider_tree_super_policy(struct md_provider_tree *tree) { return &tree->super_policy; }
unsigned md_provider_tree_super_flags(const struct md_provider_tree *tree) {
    return tree ? md_mount_policy_flags(&tree->super_policy) : 0;
}
void *md_provider_tree_context(struct md_provider_tree *tree,const struct md_provider_tree_ops *ops) {
    return tree && tree->ops==ops ? tree->context : NULL;
}
int md_provider_tree_private(struct md_provider_tree *tree,int fd) {
    return md_provider_tree_upper(tree,fd,NULL,NULL,0);
}
unsigned long md_provider_tree_filesystem(struct md_provider_tree *tree) { return tree->ops ? tree->ops->filesystem : 0; }
int md_provider_tree_filesystem_at(struct md_provider_tree *tree,int fd,unsigned long *type) {
    *type=md_provider_tree_filesystem(tree);
    if (!*type || tree->lower<0) return 0;
    struct stat selected;
    if (fstat(fd,&selected)) return -errno;
    /* A read-through projection does not own host submounts such as devpts
     * below /dev. Its private carriers and lower root retain the view type. */
    if (selected.st_dev!=tree->roots[0].device && selected.st_dev!=tree->roots[1].device) *type=0;
    return 0;
}
int md_provider_tree_readonly(struct md_provider_tree *tree,int fd) {
    if (tree->ops && tree->ops->readonly_node) return tree->ops->readonly_node(tree->context,fd);
    return tree->ops && tree->ops->readonly ? 1 : md_provider_tree_private(tree,fd);
}
static int locate(struct md_provider_tree *tree,int fd,const struct stat *metadata,unsigned count,
        char *out,size_t size) {
    const int roots[]={tree->upper,tree->lower};
    const int layers[]={MD_PROVIDER_UPPER,MD_PROVIDER_LOWER};
    /* Pinned root identities survive rename and cannot be recycled while the
     * tree owns them. Reuse the walk's metadata, never a cached dentry path. */
    for (unsigned i=0;i<count;++i) if (roots[i]>=0 && (fd==roots[i]
            || (metadata && S_ISDIR(metadata->st_mode)
                && metadata->st_dev==tree->roots[i].device && metadata->st_ino==tree->roots[i].inode))) {
        if (!out) return layers[i];
        if (size<2) return -ENAMETOOLONG;
        memcpy(out,"/",2); return layers[i];
    }
    char path[PATH_MAX],root[PATH_MAX]; int error=md_host_fd_name(fd,path,sizeof(path));
    if (error) return error;
    for (unsigned i=0;i<count;++i) {
        if (roots[i]<0) continue;
        error=md_host_fd_name(roots[i],root,sizeof(root)); if (error) return error;
        if (!below(path,root)) continue;
        if (!out) return layers[i];
        const char *suffix=path+strlen(root); if (!*suffix) suffix="/";
        size_t length=strlen(suffix);
        if (length>=size) return -ENAMETOOLONG;
        memcpy(out,suffix,length+1); return layers[i];
    }
    return 0;
}
int md_provider_tree_upper(struct md_provider_tree *tree,int fd,const struct stat *metadata,char *out,size_t size) {
    /* Private carriers belong to the temporary tree's filesystem. Equal
     * devices alone prove nothing: resolve the live name in that case. */
    if (fd<0 || (metadata && metadata->st_dev!=tree->roots[0].device)) return 0;
    int found=locate(tree,fd,metadata,1,out,size);
    return found<0 ? found : found==MD_PROVIDER_UPPER;
}
int md_provider_tree_resolve(struct md_provider_tree *tree,int fd,const struct stat *metadata,
        char *out,size_t size,int *upper) {
    if (upper) *upper=0;
    if (tree->ops && tree->ops->path) return tree->ops->path(tree->context,fd,out,size);
    int found=locate(tree,fd,metadata,2,out,size);
    if (found<=0) return found ? found : -EXDEV;
    if (upper) *upper=found==MD_PROVIDER_UPPER;
    return 0;
}
static int opaque(struct md_provider_tree *tree,const char *path) {
    for (unsigned i=0;i<tree->opaque_count;++i) if (below(path,tree->opaque[i])) return 1;
    return 0;
}
static const char *relative(const char *path) { return path[1] ? path+1 : "."; }
static int lower_visible(struct md_provider_tree *tree,const char *path) {
    return !tree->ops || !tree->ops->lower_visible || tree->ops->lower_visible(path);
}
static int internal(const char *directory,const char *name) {
    return !strcmp(directory,"/") && !strcmp(name,MD_TEMPORARY_DIRECTORY_MARKER);
}
static int step(struct md_provider_tree *tree,char path[PATH_MAX],const char *name,int host) {
    if (tree->ops && tree->ops->lookup) return -EOPNOTSUPP;
    if (internal(path,name)) return -ENOENT;
    if (!strcmp(name,"..")) {
        char *slash=strrchr(path,'/'); if (slash==path) path[1]=0; else *slash=0;
    } else if (strcmp(name,".")) {
        if (!*name || strchr(name,'/')) return -EINVAL;
        size_t length=strlen(path),n=strlen(name);
        if (length+n+2>PATH_MAX) return -ENAMETOOLONG;
        if (length>1) path[length++]='/';
        memcpy(path+length,name,n+1);
    }
    if (!host) {
        int fd=openat(tree->upper,relative(path),O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (fd>=0) return fd;
        if (errno!=ENOENT) return -errno;
    }
    if (opaque(tree,path) || tree->lower<0 || !lower_visible(tree,path)) return -ENOENT;
    int fd=openat(tree->lower,relative(path),O_PATH|O_NOFOLLOW|O_CLOEXEC);
    return fd<0 ? -errno : fd;
}
int md_provider_tree_step_path(struct md_provider_tree *tree,const char *directory,const char *name,int host) {
    char path[PATH_MAX];
    size_t length=strnlen(directory,sizeof(path));
    if (length==sizeof(path)) return -ENAMETOOLONG;
    if (directory[0]!='/') return -EINVAL;
    memcpy(path,directory,length+1);
    return step(tree,path,name,host);
}
int md_provider_tree_lookup(struct md_provider_tree *tree,int directory,const struct stat *metadata,const char *name,
        const struct md_control_actor *actor,struct md_provider_lookup **pending) {
    if (tree->ops && tree->ops->lookup)
        return pending ? tree->ops->lookup(tree->context,directory,name,actor,pending) : -EOPNOTSUPP;
    char path[PATH_MAX]; int error=md_provider_tree_path(tree,directory,metadata,path,sizeof(path));
    return error ? error : step(tree,path,name,0);
}
static int directory_identity(int fd,struct directory_identity *out) {
    *out=(struct directory_identity){0};
    if (fd<0) return 1;
    struct stat st;
    if (fstat(fd,&st)) return 0;
    *out=(struct directory_identity){st.st_dev,st.st_ino,st.st_mtim,st.st_ctim};
    return 1;
}
static int same_directory(const struct directory_identity *a,const struct directory_identity *b) {
    return a->device==b->device && a->inode==b->inode
        && a->modified.tv_sec==b->modified.tv_sec && a->modified.tv_nsec==b->modified.tv_nsec
        && a->changed.tv_sec==b->changed.tv_sec && a->changed.tv_nsec==b->changed.tv_nsec;
}
/* Readers need not advance in lockstep. Keep a short position history per
 * projection so a busy directory cannot evict unrelated readers. Both
 * lookups run under directory_lock; failure to cache never fails a read. */
static struct directory_hints *directory_hints(struct md_provider_tree *tree,
        const char *path,const struct directory_identity roots[2],int create) {
    unsigned count=sizeof(tree->directories)/sizeof(*tree->directories);
    for (unsigned i=0;i<count;++i) {
        struct directory_hints *d=&tree->directories[i];
        if (d->path && same_directory(&d->roots[0],&roots[0])
                && same_directory(&d->roots[1],&roots[1]) && !strcmp(d->path,path)) return d;
    }
    char *key=create ? strdup(path) : NULL;
    if (!key) return NULL;
    struct directory_hints *d=&tree->directories[tree->next_directory++%count];
    free(d->path);
    *d=(struct directory_hints){.path=key,.roots={roots[0],roots[1]}};
    return d;
}
static struct directory_checkpoint *directory_position(struct md_provider_tree *tree,const char *path,
        const struct directory_identity roots[2],off_t position,int create) {
    struct directory_hints *d=directory_hints(tree,path,roots,create);
    if (!d) return NULL;
    unsigned count=sizeof(d->positions)/sizeof(*d->positions);
    for (unsigned i=0;i<count;++i) if (d->positions[i].position==position) return &d->positions[i];
    return create ? &d->positions[d->next++%count] : NULL;
}
static int unavailable(int error) {
    return error==EACCES || error==EPERM || error==ENOENT;
}
static int directory_open(int root,const char *path,int retained) {
    int fd=openat(root,relative(path),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd>=0) return fd;
    int error=errno;
    if (!unavailable(error)) return -error;
    char actual[PATH_MAX],base[PATH_MAX];
    if (md_host_fd_name(retained,actual,sizeof(actual)) || md_host_fd_name(root,base,sizeof(base))
            || !below(actual,base)) return -error;
    const char *suffix=actual+strlen(base);
    if (strcmp(*suffix ? suffix : "/",path)) return -error;
    /* The OFD turn also owns this retained cursor. A protected proc directory
     * can remain readable even when its pathname cannot be reopened. */
    fd=fcntl(retained,F_DUPFD_CLOEXEC,3);
    if (fd<0) return -errno;
    error=md_directory_seek_exact(fd,0);
    if (error) { close(fd); return error; }
    return fd;
}
ssize_t md_provider_tree_read_directory(struct md_provider_tree *tree,int fd,const char *path,
        enum md_provider_layers layers,void *out,size_t capacity) {
    int error=0;
    off_t position=lseek(fd,0,SEEK_CUR); if (position<0) return -errno;
    int upper=layers==MD_PROVIDER_LOWER ? -ENOENT : directory_open(tree->upper,path,fd);
    if (upper<0 && (layers==MD_PROVIDER_UPPER || !unavailable(-upper))) return upper;
    int lower=-ENOENT;
    if (layers!=MD_PROVIDER_UPPER && !opaque(tree,path) && tree->lower>=0 && lower_visible(tree,path)) {
        lower=directory_open(tree->lower,path,fd);
        if (lower<0 && !unavailable(-lower)) error=lower;
    }
    if (upper<0 && lower<0) return lower==-ENOENT ? upper : lower;
    struct directory_checkpoint checkpoint={0};
    struct directory_identity identities[2];
    int cache=!error && directory_identity(upper,&identities[0]) && directory_identity(lower,&identities[1]);
    unsigned first=0;
    size_t used=0; off_t index=0,next=position,native=0;
    if (cache && position) {
        pthread_mutex_lock(&tree->directory_lock);
        const struct directory_checkpoint *p=directory_position(tree,path,identities,position,0);
        if (p) { index=position; first=p->layer; native=p->native; }
        pthread_mutex_unlock(&tree->directory_lock);
    }
    int roots[]={upper,lower},stop=0;
    DIR *streams[2]={0};
    /* A hint must never turn a previously readable directory into an error. */
    if (native && md_directory_seek_exact(roots[first],native)) {
        error=md_directory_seek_exact(roots[first],0);
        first=0; index=0; native=0;
    }
    for (unsigned i=first;i<2 && !error && !stop;++i) {
        if (roots[i]<0) continue;
        /* fdopendir owns this temporary cursor. Keep the upper stream alive
         * for shadow checks until the lower scan is also finished. */
        DIR *dir=streams[i]=fdopendir(roots[i]);
        if (!dir) { error=-errno; break; }
        off_t cursor=i==first ? native : 0;
        for (;;) {
            errno=0; struct dirent *e=readdir(dir);
            if (!e) {
                if (errno) error=-errno;
                else if (used) {
                    /* Resume after the final page just like a full page. The
                     * next read still consults the backing directory. */
                    checkpoint.position=next; checkpoint.layer=i; checkpoint.native=cursor;
                }
                break;
            }
            off_t before=cursor; cursor=e->d_off;
            if (internal(path,e->d_name)) continue;
            if (i && tree->ops && tree->ops->lower_visible
                    && strcmp(e->d_name,".") && strcmp(e->d_name,"..")) {
                char child[PATH_MAX];
                int length=snprintf(child,sizeof(child),"%s%s%s",path,strcmp(path,"/") ? "/" : "",e->d_name);
                if (length<0 || (size_t)length>=sizeof(child)) { error=-ENAMETOOLONG; break; }
                if (!lower_visible(tree,child)) continue;
            }
            struct stat st;
            if (i && upper>=0 && !fstatat(upper,e->d_name,&st,AT_SYMLINK_NOFOLLOW)) continue;
            if (index++<position) continue;
            uint64_t inode=e->d_ino;
            unsigned char type=e->d_type;
            if (!i && (type==DT_REG || type==DT_UNKNOWN) && tree->ops && tree->ops->entry) {
                int projected=tree->ops->entry(tree->context,tree->roots[0].device,e->d_ino,&st);
                if (projected<0) { error=projected; break; }
                if (projected) { type=md_directory_record_type(st.st_mode); inode=st.st_ino; }
            }
            size_t size=md_directory_record_write((char *)out+used,capacity-used,
                e->d_name,strlen(e->d_name),inode,index,type);
            if (!size) {
                if (!used) error=-EINVAL;
                checkpoint.position=next; checkpoint.layer=i; checkpoint.native=before;
                stop=1; break;
            }
            used+=size; next=index;
        }
    }
    for (unsigned i=0;i<2;++i) {
        if (streams[i]) closedir(streams[i]);
        else if (roots[i]>=0) close(roots[i]);
    }
    int seek=md_directory_seek_exact(fd,error ? position : next);
    if (seek) error=seek;
    if (!error && cache && checkpoint.position) {
        pthread_mutex_lock(&tree->directory_lock);
        struct directory_checkpoint *slot=directory_position(tree,path,identities,checkpoint.position,1);
        if (slot) *slot=checkpoint;
        pthread_mutex_unlock(&tree->directory_lock);
    }
    return error ? error : (ssize_t)used;
}
ssize_t md_provider_tree_getdents(struct md_provider_tree *tree,int fd,void *out,size_t capacity) {
    char path[PATH_MAX]; int error=md_provider_tree_path(tree,fd,NULL,path,sizeof(path));
    return error ? error : md_provider_tree_read_directory(tree,fd,path,MD_PROVIDER_MERGED,out,capacity);
}
int md_provider_tree_control(struct md_provider_tree *tree,int fd,const struct stat *metadata,struct md_control_file *out) {
    if (!tree->ops || !tree->ops->control || fd<0) return 0;
    struct stat st;
    if (!metadata) {
        if (fstat(fd,&st)) return -errno;
        metadata=&st;
    }
    return tree->ops->control(tree->context,metadata,out);
}
