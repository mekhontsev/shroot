#define _GNU_SOURCE
#include "device_tree.h"
#include "sysfs_view.h"
#include "provider_tree.h"
#include "fuse_device.h"
#include "kmsg_device.h"
#include "network_tun.h"
#include "render_device.h"
#include "private_tree.h"
#include "path_number.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct node { struct node *next; dev_t device; ino_t inode; struct md_control_file file; };
enum portability { PREPARING, PORTABLE, LOCAL };
struct registry { atomic_uint references; pthread_mutex_t lock; struct node *nodes; enum portability mode; };
static const struct device_template {
    const char *path;
    int (*create)(struct md_control_file *);
    int required;
} templates[]={
    {"fuse",md_fuse_device_node,1},
    {"net/tun",md_tun_device_node,0},
    {"kmsg",md_kmsg_device_node,0}
};
static void *retain(void *context) {
    struct registry *r=context; atomic_fetch_add_explicit(&r->references,1,memory_order_relaxed); return r;
}
static void release(void *context) {
    struct registry *r=context;
    if (atomic_fetch_sub_explicit(&r->references,1,memory_order_acq_rel)!=1) return;
    while (r->nodes) {
        struct node *n=r->nodes; r->nodes=n->next; md_control_file_release(n->file); free(n);
    }
    pthread_mutex_destroy(&r->lock); free(r);
}
static struct node **find(struct registry *r,dev_t device,ino_t inode) {
    struct node **p=&r->nodes;
    while (*p && ((*p)->device!=device || (*p)->inode!=inode)) p=&(*p)->next;
    return p;
}
static int lookup(struct registry *r,dev_t device,ino_t inode,struct md_control_file *out) {
    pthread_mutex_lock(&r->lock);
    struct node *n=*find(r,device,inode);
    if (n) *out=md_control_file_retain(n->file);
    int found=n!=NULL;
    pthread_mutex_unlock(&r->lock); return found;
}
static int control(void *context,const struct stat *st,struct md_control_file *out) {
    return S_ISREG(st->st_mode) ? lookup(context,st->st_dev,st->st_ino,out) : 0;
}
static int entry(void *context,dev_t device,ino_t inode,struct stat *out) {
    struct md_control_file file;
    if (!lookup(context,device,inode,&file)) return 0;
    int error=file.ops->stat(file.context,out);
    md_control_file_release(file);
    return error ? error : 1;
}
static const struct md_provider_tree_ops operations={.retain=retain,.release=release,
    .control=control,.entry=entry,.filesystem=TMPFS_MAGIC};
static const struct md_provider_tree_ops attributes={.retain=retain,.release=release,
    .control=control,.filesystem=SYSFS_MAGIC,.lower_visible=md_sysfs_host_visible,.readonly=1};
int md_device_attributes_match(const struct md_provider_tree *tree) {
    return md_provider_tree_matches(tree,&attributes);
}
static struct registry *registry(struct md_provider_tree *tree) {
    return md_provider_tree_context(tree,md_device_attributes_match(tree) ? &attributes : &operations);
}
static struct registry *registry_new(enum portability mode) {
    struct registry *r=calloc(1,sizeof(*r)); if (!r) return NULL;
    atomic_init(&r->references,1);
    int error=pthread_mutex_init(&r->lock,NULL);
    if (error) { free(r); errno=error; return NULL; }
    r->mode=mode; return r;
}
struct md_provider_tree *md_device_attributes_new(int parent,int lower) {
    struct registry *r=registry_new(LOCAL);
    if (!r) return NULL;
    struct md_provider_tree *tree=md_provider_tree_new(parent,lower,NULL,0,&attributes,r);
    int saved=errno;
    release(r);
    if (!tree) errno=saved;
    return tree;
}
int md_device_tree_layout(int upper) {
    /* devtmpfs itself supplies no fd aliases. Both guest projections must
     * resolve them through the guest's proc mount, including after a bind. */
    if (mkdirat(upper,"shm",0755) || mkdirat(upper,"pts",0755)
            || symlinkat("/proc/self/fd",upper,"fd")
            || symlinkat("/proc/self/fd/0",upper,"stdin")
            || symlinkat("/proc/self/fd/1",upper,"stdout")
            || symlinkat("/proc/self/fd/2",upper,"stderr")) return -errno;
    return 0;
}
struct md_provider_tree *md_device_tree_new(int parent,int managed) {
    struct registry *r=registry_new(managed ? LOCAL : PREPARING); if (!r) return NULL;
    int error;
    int lower=open("/dev",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (lower<0) { error=errno; release(r); errno=error; return NULL; }
    const char *opaque[2]; unsigned count=0;
    if (managed&MD_DEVICE_INPUT) opaque[count++]="/input";
    if (managed&MD_DEVICE_USB) opaque[count++]="/bus/usb";
    struct md_provider_tree *tree=md_provider_tree_new(parent,lower,opaque,count,&operations,r);
    error=errno; close(lower); release(r);
    if (!tree) { errno=error; return NULL; }
    int upper=md_provider_tree_root(tree);
    error=md_device_tree_layout(upper);
    if (!error && (mkdirat(upper,"net",0755) || ((managed&MD_DEVICE_INPUT) && mkdirat(upper,"input",0755))
            || symlinkat("pts/ptmx",upper,"ptmx"))) error=-errno;
    if (error) { md_provider_tree_release(tree); errno=-error; return NULL; }
    return tree;
}
int md_device_tree_matches(const struct md_provider_tree *tree) { return md_provider_tree_matches(tree,&operations); }
int md_device_tree_portable(const struct md_provider_tree *tree) {
    struct registry *r=md_provider_tree_context((struct md_provider_tree *)tree,&operations);
    if (!r) return 0;
    pthread_mutex_lock(&r->lock);
    int portable=r->mode==PORTABLE;
    pthread_mutex_unlock(&r->lock); return portable;
}
static void install(struct registry *r,struct node *n,const struct stat *identity) {
    n->device=identity->st_dev; n->inode=identity->st_ino;
    n->next=r->nodes; r->nodes=n;
}
static int import_node(struct registry *r,int dir,const char *name,const struct device_template *device,unsigned render) {
    struct stat identity;
    if (fstatat(dir,name,&identity,AT_SYMLINK_NOFOLLOW))
        return device && !device->required && errno==ENOENT ? 0 : -errno;
    if (!S_ISREG(identity.st_mode)) return -EPROTO;
    struct node *n=calloc(1,sizeof(*n)); if (!n) return -ENOMEM;
    int error=device ? device->create(&n->file) : md_render_device_restore(render,&n->file);
    if (error) { free(n); return error; }
    install(r,n,&identity); return 0;
}
static int import_render(int dir,const char *name,void *context) {
    if (strncmp(name,"renderD",7)) return 0;
    int minor=md_path_number(name+7,NULL);
    return minor<=0 ? -EPROTO : import_node(context,dir,name,NULL,(unsigned)minor);
}
struct md_provider_tree *md_device_tree_import(int upper) {
    struct registry *r=registry_new(PORTABLE); if (!r) return NULL;
    int lower=open("/dev",O_PATH|O_DIRECTORY|O_CLOEXEC);
    struct md_provider_tree *tree=lower<0 ? NULL : md_provider_tree_import_context(upper,lower,&operations,r);
    int error=tree ? 0 : -errno;
    if (lower>=0) close(lower);
    if (!error) {
        struct stat st;
        if (!fstatat(upper,"net",&st,AT_SYMLINK_NOFOLLOW)) {
            if (!S_ISDIR(st.st_mode)) error=-EPROTO;
        } else if (errno!=ENOENT) error=-errno;
    }
    for (unsigned i=0;!error && i<sizeof(templates)/sizeof(*templates);++i)
        error=import_node(r,upper,templates[i].path,&templates[i],0);
    if (!error) {
        int dir=openat(upper,"dri",O_DIRECTORY|O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (dir>=0) { error=md_directory_each(dir,import_render,r); close(dir); }
        else if (errno!=ENOENT) error=errno==ENOTDIR ? -EPROTO : -errno;
    }
    release(r);
    if (error) { md_provider_tree_release(tree); errno=-error; return NULL; }
    return tree;
}
static int publish(struct md_provider_tree *tree,const char *path,struct md_control_file file,int local) {
    struct registry *r=registry(tree);
    if (!r || !file.ops || !path || !*path || *path=='/') return -EINVAL;
    struct node *n=calloc(1,sizeof(*n)); if (!n) return -ENOMEM;
    n->file=md_control_file_retain(file);
    /* Keep the lock across carrier creation: lookup cannot observe an ordinary
     * file between publication of its name and its typed authority. */
    pthread_mutex_lock(&r->lock);
    struct stat identity;
    int error=md_private_carrier(md_provider_tree_root(tree),path,S_IFREG,NULL,&identity);
    if (!error) {
        if (local) r->mode=LOCAL;
        install(r,n,&identity);
    }
    pthread_mutex_unlock(&r->lock);
    if (error) { md_control_file_release(n->file); free(n); }
    return error;
}
int md_device_tree_populate(struct md_provider_tree *tree,struct md_control_file render) {
    struct registry *r=md_provider_tree_context(tree,&operations);
    if (!r || (render.ops && !md_render_device_is_node(render))) return -EINVAL;
    for (unsigned i=0;i<sizeof(templates)/sizeof(*templates);++i) {
        struct md_control_file file={0};
        int error=templates[i].create(&file);
        if (!error) error=publish(tree,templates[i].path,file,0);
        md_control_file_release(file);
        if (error) return error;
    }
    if (render.ops) {
        char path[32]; snprintf(path,sizeof(path),"dri/renderD%u",md_render_device_minor(render));
        if (mkdirat(md_provider_tree_root(tree),"dri",0755)) return -errno;
        int error=publish(tree,path,render,md_render_device_has_queue(render));
        if (error) return error;
    }
    if (r->mode==PREPARING) r->mode=PORTABLE;
    return 0;
}
int md_device_tree_publish(struct md_provider_tree *tree,const char *path,struct md_control_file file) {
    return publish(tree,path,file,1);
}
int md_device_tree_remove(struct md_provider_tree *tree,const char *path) {
    struct registry *r=registry(tree);
    if (!r || !path || !*path || *path=='/') return -EINVAL;
    pthread_mutex_lock(&r->lock);
    struct stat st; struct node *removed=NULL;
    int error=fstatat(md_provider_tree_root(tree),path,&st,AT_SYMLINK_NOFOLLOW) ? -errno : 0;
    if (!error) {
        struct node **p=find(r,st.st_dev,st.st_ino);
        if (!*p) error=-EINVAL;
        else if (unlinkat(md_provider_tree_root(tree),path,0)) error=-errno;
        else { removed=*p; *p=removed->next; r->mode=LOCAL; }
    }
    pthread_mutex_unlock(&r->lock);
    if (removed) { md_control_file_release(removed->file); free(removed); }
    return error==-ENOENT ? 0 : error ? error : 1;
}
