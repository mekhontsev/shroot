#define _GNU_SOURCE
#include "host_open.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "native_mounts.h"
#include "fs_control.h"
#include "fs_storage.h"
#include "procfs_view.h"
#include "fuse_view.h"
#include "proc_paths.h"
#include "proc_file.h"
#include "mount_graph.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <termios.h>
#include <unistd.h>

struct table_path {
    const struct md_view_mount *mount;
    const struct md_inode_lifetime *storage;
    char *path;
    int readonly;
};
static int path_order(const void *left,const void *right) {
    unsigned a=((const struct table_path *)left)->mount->id;
    unsigned b=((const struct table_path *)right)->mount->id;
    return (a>b)-(a<b);
}
static void paths_release(struct table_path *paths,unsigned count) {
    for (unsigned i=0;i<count;++i) free(paths[i].path);
    free(paths);
}
static int paths_capture(struct md_filesystem *fs,const struct md_view_mount *selected,
        struct table_path **out,unsigned *count) {
    struct md_fs_mounts *tree=fs->mounts->tree;
    *out=NULL; *count=0;
    if (!tree) return 0;
    struct table_path *paths=calloc(tree->count+1,sizeof(*paths));
    if (!paths) return -ENOMEM;
    int r=0, captured=0;
    struct md_view_path_root root;
    for (unsigned i=0;!r && i<=tree->count;++i) {
        const struct md_view_mount *m=i ? &tree->mounts[i-1] : &fs->mounts->base;
        if (m->detached || m==selected || !m->parent) continue;
        if (!captured) {
            r=md_view_path_root(fs,&root);
            if (r) break;
            captured=1;
        }
        char path[PATH_MAX]; r=md_view_path_at(fs,&root,md_mount_fd(m->target),m->parent,NULL,path,sizeof(path));
        /* A retained mount may no longer have a reachable target, including
         * proc task dentries after exit, not just paths outside a chroot. */
        if (r==-ENOENT) { r=0; continue; }
        if (r) break;
        paths[*count]=(struct table_path){.mount=m,.path=strdup(path)};
        if (!paths[*count].path) r=-ENOMEM;
        else ++*count;
    }
    if (r) { paths_release(paths,*count); *count=0; }
    else *out=paths;
    return r;
}
static int native_covered(const struct md_filesystem *fs,const struct table_path *paths,
        unsigned count,const char *path) {
    for (unsigned i=0;i<count;++i) {
        if (paths[i].mount->parent!=&fs->mounts->base) continue;
        size_t n=strlen(paths[i].path);
        if (!strncmp(path,paths[i].path,n) && (!path[n] || path[n]=='/')) return 1;
    }
    return 0;
}
/* Only the native projection is cached. Guest overmounts and IDs belong to
 * the selected view and can change without a native mountinfo event. */
static int native_entries(struct md_filesystem *fs,FILE *out,unsigned info,unsigned *dev_id,
        const struct table_path *paths,unsigned count,const struct md_native_mount *rows,size_t size) {
    for (size_t i=0;i<size;++i) {
        const struct md_native_mount *m=&rows[i];
        if (native_covered(fs,paths,count,m->path)) continue;
        if (!info) { fputs(m->mounts,out); continue; }
        uint64_t id,owner=fs->mounts->base.id;
        int r=md_fs_native_mount(fs,m->id,&id);
        int dev=!strcmp(m->path,"/dev");
        if (!r && !dev && strcmp(m->path,"/proc")) r=md_fs_native_mount(fs,m->parent,&owner);
        if (r) return r;
        if (dev) *dev_id=(unsigned)id;
        fprintf(out,"%llu %llu %s",(unsigned long long)id,(unsigned long long)owner,m->info);
    }
    return 0;
}

static void escaped(FILE *stream, const char *text) {
    for (const unsigned char *p=(const unsigned char *)text; *p; ++p) {
        if (*p==' ' || *p=='\t' || *p=='\n' || *p=='\\') fprintf(stream,"\\%03o",*p);
        else fputc(*p,stream);
    }
}
static void entry(FILE *stream, unsigned info, unsigned id, unsigned parent, dev_t device,
        const char *path, const char *type, const char *source, unsigned policy,int super_readonly,const char *super_options,
        const struct md_mount_links *links,const struct md_mount_members *members) {
    char options[64];
    snprintf(options,sizeof(options),"%s%s%s%s%s",policy&MD_MOUNT_READONLY ? "ro" : "rw",
        policy&MD_MOUNT_NOSUID ? ",nosuid" : "",policy&MD_MOUNT_NODEV ? ",nodev" : "",
        policy&MD_MOUNT_NOEXEC ? ",noexec" : "",policy&MD_MOUNT_NOSYMFOLLOW ? ",nosymfollow" : "");
    if (info) {
        fprintf(stream,"%u %u %u:%u / ",id,parent,major(device),minor(device)); escaped(stream,path);
        fprintf(stream," %s",options);
        if (links) {
            unsigned shared=md_mount_group_id(links->shared);
            struct md_mount_group *master=links->master;
            if (!md_mount_links_foreign(links)) master=md_mount_group_live(members,master,NULL);
            if (shared) fprintf(stream," shared:%u",shared);
            if (master) fprintf(stream," master:%u",md_mount_group_id(master));
            if (links->unbindable) fputs(" unbindable",stream);
        }
        fputs(" - ",stream); escaped(stream,type); fputc(' ',stream); escaped(stream,source);
        fprintf(stream," %s%s\n",super_readonly ? "ro" : "rw",super_options);
    } else {
        if (super_readonly) memcpy(options,"ro",2);
        escaped(stream,source); fputc(' ',stream); escaped(stream,path); fputc(' ',stream); escaped(stream,type);
        fprintf(stream," %s%s 0 0\n",options,super_options);
    }
}
static int super_readonly(struct md_filesystem *fs,const struct md_view_mount *mount) {
    if (mount && mount->devpts) return !!(md_mount_policy_flags(md_devpts_super_policy(mount->devpts))&MD_MOUNT_READONLY);
    if (mount && mount->provider) return !!(md_provider_tree_super_flags(mount->provider)&MD_MOUNT_READONLY);
    if (!md_view_inode(mount)) return 0;
    return md_fs_storage_readonly(fs,mount);
}
static int storage_order(const void *left,const void *right) {
    const struct md_inode_lifetime *a=((const struct table_path *)left)->storage;
    const struct md_inode_lifetime *b=((const struct table_path *)right)->storage;
    if (!a || !b) return (a!=NULL)-(b!=NULL);
    if (a->device!=b->device) return (a->device>b->device)-(a->device<b->device);
    if (a->inode!=b->inode) return (a->inode>b->inode)-(a->inode<b->inode);
    return strcmp(a->scope,b->scope);
}
static const struct md_inode_lifetime *table_store(struct md_filesystem *fs,const struct md_view_mount *m) {
    if (!md_view_inode(m) || (m && (m->devpts || m->provider))) return NULL;
    return m && m->storage ? m->storage : md_inode_store_lifetime(fs->store);
}
static int policies_capture(struct md_filesystem *fs,struct table_path *paths,unsigned count,
        const struct md_view_mount *selected,int root_readonly) {
    const struct md_inode_lifetime *root=table_store(fs,selected);
    int ordered=1,grouped=1;
    for (unsigned i=0;i<count;++i) {
        paths[i].storage=table_store(fs,paths[i].mount);
        if (i && ordered && path_order(&paths[i-1],&paths[i])>0) ordered=0;
        if (i && grouped && storage_order(&paths[i-1],&paths[i])>0) grouped=0;
    }
    /* Read each scope once, keeping scopes from one catalogue adjacent. Bind
     * aliases must not churn the bounded connection cache. No policy survives
     * this snapshot: a peer's remount is observed on the next export. */
    if (!grouped) qsort(paths,count,sizeof(*paths),storage_order);
    for (unsigned i=0;i<count;++i) {
        struct table_path *p=&paths[i];
        if (i && p->storage && !storage_order(p,&paths[i-1])) p->readonly=paths[i-1].readonly;
        else if (p->storage && md_inode_lifetime_same(p->storage,root)) p->readonly=root_readonly;
        else p->readonly=super_readonly(fs,p->mount);
        if (p->readonly<0) return p->readonly;
    }
    /* Public IDs, unlike reusable slots, preserve namespace insertion order. */
    if (!ordered || !grouped) qsort(paths,count,sizeof(*paths),path_order);
    return 0;
}
static const char *filesystem_type(struct md_filesystem *fs,const struct md_view_mount *mount,dev_t device) {
    if (mount && mount->file.ops) {
        if (mount->file.ops->filesystem==NSFS_MAGIC) return "nsfs";
        if (mount->file.ops->filesystem==PROC_SUPER_MAGIC) return "proc";
    }
    if (mount && mount->backing==MD_MOUNT_PROC) return "proc";
    if (mount && mount->backing==MD_MOUNT_DEVPTS) return "devpts";
    if (mount && mount->backing==MD_MOUNT_SYSFS) return "sysfs";
    if (mount && mount->provider) {
        unsigned long type=md_provider_tree_filesystem(mount->provider);
        return type==FUSE_SUPER_MAGIC ? md_fuse_view_type(mount->provider) : type==SYSFS_MAGIC ? "sysfs"
            : type==BINFMTFS_MAGIC ? "binfmt_misc" : "tmpfs";
    }
    if (mount && mount->backing==MD_MOUNT_MQUEUE) return "mqueue";
    if (mount && mount->cgroup) return md_cgroup_legacy(mount->cgroup) ? "cgroup" : "cgroup2";
    if (!md_view_inode(mount)) return "none";
    if (mount && mount->storage && mount->storage->filesystem_kind)
        return md_filesystem_name(mount->storage->filesystem_kind);
    /* Ordinary storage already returns its backing statfs type/capacity. Keep
     * inventory consistent, without exposing Android paths or block devices. */
    const char *type=md_native_mounts_type(fs->mounts->native_mounts,device);
    return type ? type : "guestfs";
}
static const char *filesystem_source(const struct md_view_mount *mount,const char *type,dev_t device,char *name,size_t size) {
    if (mount && md_fuse_view_matches(mount->provider)) return md_fuse_view_label(mount->provider);
    if (!md_view_inode(mount)) return "attachment";
    if (mount && (mount->provider || mount->cgroup || mount->file.ops
            || (mount->storage && mount->storage->filesystem_kind))) return type;
    snprintf(name,size,"guest:%u:%u",major(device),minor(device)); return name;
}
static void filesystem_entry(struct md_filesystem *fs,FILE *stream,unsigned info,
        const struct md_view_mount *mount,unsigned id,unsigned parent,dev_t device,
        const char *path,unsigned policy,int readonly,const char *options,
        const struct md_mount_links *links,const struct md_mount_members *members) {
    char source[64];
    const char *type=filesystem_type(fs,mount,device);
    entry(stream,info,id,parent,device,path,type,filesystem_source(mount,type,device,source,sizeof(source)),
        policy,readonly,options,links,members);
}
static int filesystem_options(struct md_filesystem *fs,const struct md_view_mount *mount,char *out,size_t size) {
    if (mount && mount->backing==MD_MOUNT_PROC) return md_procfs_options(mount,fs->store->identity,out,size);
    if (mount && md_fuse_view_matches(mount->provider))
        return md_fuse_view_options(mount->provider,fs->store->identity,out,size);
    if (mount && mount->cgroup) return md_cgroup_options(mount->cgroup,out,size);
    snprintf(out,size,"%s","");
    return 0;
}
int md_fs_mount_table(struct md_filesystem *fs, unsigned info, unsigned flags) {
    if (info>1 || (flags&~(O_PATH|O_CLOEXEC))) return -EINVAL;
    int r=md_view_ensure(fs);
    if (!r) r=md_view_mount_reconcile(fs);
    const struct md_native_mount *native=NULL; size_t native_size=0;
    if (!r) r=md_native_mounts_read(&fs->mounts->native_mounts,&native,&native_size);
    if (r) return r;
    int fd=md_inode_temporary(fs->store);
    if (fd<0) return fd;
    FILE *stream=fdopen(fd,"w+");
    if (!stream) { int error=-errno; close(fd); return error; }
    struct md_mount_members members={0};
    struct stat root;
    int root_fd=md_view_root_fd(fs);
    r=root_fd<0 ? root_fd : fstat(root_fd,&root) ? -errno : 0;
    if (root_fd>=0) close(root_fd);
    const struct md_view_mount *selected=md_view_root_mount(fs);
    struct table_path *paths=NULL; unsigned count=0;
    if (!r) r=paths_capture(fs,selected,&paths,&count);
    unsigned dev_id=fs->mounts->base.id;
    /* Only local master links need a family snapshot to resolve live peers.
     * The mounts format does not report propagation at all. */
    if (!r && info) for (unsigned i=0;i<=count;++i) {
        const struct md_view_mount *m=i ? paths[i-1].mount : selected;
        if (m && m->links.master && !md_mount_links_foreign(&m->links)) {
            r=md_mount_family_capture(fs->mounts,&members);
            break;
        }
    }
    int readonly=r ? 0 : super_readonly(fs,selected);
    if (!r && readonly<0) r=readonly;
    if (!r && count) r=policies_capture(fs,paths,count,selected,readonly);
    if (!r) {
        if (!md_view_base(fs->mounts,selected)) {
            const struct md_view_mount *m=selected;
            char options[128]; r=filesystem_options(fs,m,options,sizeof(options));
            if (!r) filesystem_entry(fs,stream,info,m,m->id,m->parent ? m->parent->id : m->id,
                md_fuse_view_matches(m->provider) ? md_fuse_view_device(m->provider) : root.st_dev,"/",
                md_mount_policy_flags(&m->policy),readonly,options,&m->links,&members);
        } else filesystem_entry(fs,stream,info,&fs->mounts->base,fs->mounts->base.id,fs->mounts->base.id,root.st_dev,"/",
            md_mount_policy_flags(&fs->mounts->base.policy),readonly,"",&fs->mounts->base.links,&members);
        if (!fs->store->root_id && !fs->native_root && selected==&fs->mounts->base) {
            r=native_entries(fs,stream,info,&dev_id,paths,count,native,native_size);
            if (!r && !native_covered(fs,paths,count,"/dev/shm"))
                filesystem_entry(fs,stream,info,&fs->mounts->base,fs->mounts->shm_id,dev_id,root.st_dev,"/dev/shm",0,readonly,"",NULL,&members);
        }
    }
    for (unsigned i=0; !r && i<count; ++i) {
        const struct md_view_mount *m=paths[i].mount;
        struct stat st=m->native;
        if (md_fuse_view_matches(m->provider)) st.st_dev=md_fuse_view_device(m->provider);
        if (!r && m->file.ops) r=m->file.ops->stat(m->file.context,&st);
        readonly=paths[i].readonly;
        char options[128];
        if (!r) r=filesystem_options(fs,m,options,sizeof(options));
        if (!r) filesystem_entry(fs,stream,info,m,m->id,m->parent ? m->parent->id : fs->mounts->base.id,
            st.st_dev,paths[i].path,md_mount_policy_flags(&m->policy),readonly,options,&m->links,&members);
    }
    paths_release(paths,count);
    if (!r && (fflush(stream) || ferror(stream))) r=-EIO;
    int readable=-1;
    if (!r) {
        char path[64]; md_descriptor_path(path,0,fd);
        readable=open(path,(int)flags|O_CLOEXEC);
        if (readable<0) r=-errno;
    }
    if (fclose(stream) && !r) r=-errno;
    md_mount_members_release(&members);
    if (r && readable>=0) close(readable);
    return r ? r : readable;
}

struct md_mount_table_file {
    atomic_uint references;
    struct md_mount_table_file *next;
    struct md_mount_namespace *view;
    struct md_fs_location root;
    struct md_fs_anchor *root_anchor;
    struct md_identity identity;
    int has_identity;
    pthread_mutex_t lock;
    struct stat metadata;
    char path[64];
    unsigned info;
    uint64_t generation;
    int proc_leaf, latest, reading, error, dirty;
    int reader, writer, packet;
};
static void *table_retain(void *context) {
    struct md_mount_table_file *f=context;
    atomic_fetch_add_explicit(&f->references,1,memory_order_relaxed); return f;
}
static void table_release(void *context) {
    struct md_mount_table_file *f=context;
    struct md_mount_namespace *view=f->view;
    if (view) pthread_mutex_lock(&view->tables_lock);
    int last=atomic_fetch_sub_explicit(&f->references,1,memory_order_acq_rel)==1;
    if (last && view) {
        struct md_mount_table_file **link=&view->tables;
        while (*link && *link!=f) link=&(*link)->next;
        if (*link) *link=f->next;
    }
    if (view) pthread_mutex_unlock(&view->tables_lock);
    if (!last) return;
    if (f->proc_leaf>=0) close(f->proc_leaf);
    if (f->latest>=0) close(f->latest);
    if (f->reading>=0) close(f->reading);
    if (f->reader>=0) close(f->reader);
    if (f->writer>=0) close(f->writer);
    md_fs_anchor_release(f->root_anchor); md_identity_release(&f->identity);
    pthread_mutex_destroy(&f->lock);
    md_mount_namespace_release(view); free(f);
}
static int table_stat(void *context,struct stat *out) {
    *out=((struct md_mount_table_file *)context)->metadata; return 0;
}
static const char *table_path(void *context) {
    return ((struct md_mount_table_file *)context)->path;
}
static int table_access(void *context,const struct md_identity *id,unsigned mode) {
    (void)context; (void)id;
    return mode&~7U ? -EINVAL : mode&(W_OK|X_OK) ? -EACCES : 0;
}
static int table_descriptor(void *context,int flags) {
    struct md_mount_table_file *f=context;
    /* The control owns the proc inode. A pin carries neither the native
     * mount view nor an open monitor's read and notification authority. */
    int fd=flags&O_PATH ? open("/dev/null",O_PATH|O_CLOEXEC)
        : fcntl(f->reader>=0 ? f->reader : f->latest,F_DUPFD_CLOEXEC,3);
    return fd<0 ? -errno : fd;
}
static int table_snapshot(struct md_mount_table_file *f) {
    int fd=fcntl(f->latest,F_DUPFD_CLOEXEC,3);
    if (fd<0) return -errno;
    if (f->reading>=0) close(f->reading);
    f->reading=fd;
    return 0;
}
static long table_read_snapshot(struct md_mount_table_file *f,void *out,size_t size,int64_t offset) {
    long result=pread(f->reading,out,size,offset);
    return result<0 ? -errno : result;
}
/* Held under the table lock. A lost edge must wake watchers too. Leave
 * the current partial snapshot readable, then report the persistent error. */
static void table_failed(struct md_mount_table_file *f,int error) {
    f->error=error;
    if (f->writer>=0) { close(f->writer); f->writer=-1; }
}
static int table_acknowledge(struct md_mount_table_file *f) {
    if (f->reader<0) return 0;
    unsigned char byte;
    ssize_t n;
    do n=f->packet ? read(f->reader,&byte,1)
        : recv(f->reader,&byte,1,MSG_DONTWAIT|MSG_OOB);
    while (n<0 && errno==EINTR);
    if (n<0) return -errno;
    return n==1 && (f->packet ? (byte&TIOCPKT_FLUSHREAD) : byte=='m') ? 0 : -EIO;
}
struct table_refresh {
    struct md_control_pending pending;
    struct md_control_pending *work;
    struct md_mount_table_file *file;
    atomic_uint references;
    uint64_t generation;
    int64_t offset;
    int snapshot;
};
static void table_refresh_release(void *data) {
    struct table_refresh *p=data;
    if (atomic_fetch_sub_explicit(&p->references,1,memory_order_acq_rel)!=1) return;
    if (p->snapshot>=0) close(p->snapshot);
    table_release(p->file); free(p);
}
static long table_refresh_run(void *data,struct md_fs_context *context,struct md_fs_continuation **pending) {
    (void)pending;
    struct table_refresh *p=data;
    struct md_mount_table_file *f=p->file;
    struct md_filesystem *fs=context->filesystem,selected=*fs;
    selected.mounts=f->view;
    const char *old_root=fs->store->root_id;
    const struct md_identity *old_identity=fs->store->identity;
    fs->store->identity=f->has_identity ? &f->identity : NULL;
    int error=md_mount_graph_sync(selected.mounts);
    if (!error) error=md_fs_root_select(&selected,&f->root);
    int fd=error ? error : md_fs_mount_table(&selected,f->info,0);
    fs->store->root_id=old_root;
    fs->store->identity=old_identity;
    if (fd<0) return fd;
    p->snapshot=fd;
    pthread_mutex_lock(&f->lock);
    p->generation=f->generation;
    pthread_mutex_unlock(&f->lock); return 0;
}
static long table_refresh_resume(struct md_control_pending *base,void *out,size_t size) {
    struct table_refresh *p=(void *)base;
    long result=p->work->resume(p->work,NULL,0);
    if (result) return result;
    struct md_mount_table_file *f=p->file;
    int fd=fcntl(p->snapshot,F_DUPFD_CLOEXEC,3);
    if (fd<0) return -errno;
    pthread_mutex_lock(&f->lock);
    if (!f->error && f->dirty && f->generation==p->generation) {
        int error=table_acknowledge(f);
        if (error) table_failed(f,error);
        else {
            f->dirty=0;
            close(f->latest); f->latest=p->snapshot; p->snapshot=-1;
        }
    }
    if (f->error) { close(fd); result=f->error; }
    else {
        if (f->reading>=0) close(f->reading);
        f->reading=fd;
        result=table_read_snapshot(f,out,size,p->offset);
    }
    pthread_mutex_unlock(&f->lock); return result;
}
static void table_refresh_dispose(struct md_control_pending *base) {
    struct table_refresh *p=(void *)base;
    if (p->work) p->work->dispose(p->work);
    table_refresh_release(p);
}
static long table_io(void *data,const struct md_control_actor *actor,unsigned operation,void *out,
        size_t size,int64_t offset,struct md_control_pending **pending) {
    if (operation!=MD_CONTROL_READ) return -EBADF;
    if (offset<0) return -EINVAL;
    if (!size) return 0;
    struct md_mount_table_file *f=data;
    pthread_mutex_lock(&f->lock);
    int start=!offset || f->reading<0;
    int error=start ? f->error : 0;
    int refresh=start && !error && f->dirty;
    if (start && !refresh && !error) error=table_snapshot(f);
    long result=error;
    if (!refresh && !error) result=table_read_snapshot(f,out,size,offset);
    pthread_mutex_unlock(&f->lock);
    if (!refresh) return result;
    if (!actor || !actor->submit) return -EOPNOTSUPP;
    struct table_refresh *p=calloc(1,sizeof(*p));
    if (!p) return -ENOMEM;
    atomic_init(&p->references,2);
    p->file=table_retain(f); p->offset=offset; p->snapshot=-1;
    p->pending=(struct md_control_pending){.resume=table_refresh_resume,.dispose=table_refresh_dispose,
        .deadline=INT64_MAX,.interruption=MD_CONTROL_PREPARATION};
    struct md_control_fs_operation work={.run=table_refresh_run,.destroy=table_refresh_release,.context=p};
    result=actor->submit(actor->filesystem,actor,work,&p->work);
    if (result==MD_OPERATION_PENDING) { *pending=&p->pending; return result; }
    table_refresh_release(p);
    table_refresh_dispose(&p->pending);
    return result ? result : -EPROTO;
}
static const struct md_control_file_ops table_ops={.retain=table_retain,.release=table_release,
    .stat=table_stat,.access=table_access,.io=table_io,.filesystem=PROC_SUPER_MAGIC,
    .descriptor=table_descriptor,.proc_path=table_path};

static int table_socket(struct md_mount_table_file *f) {
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)) return -errno;
    char byte;
    ssize_t n=send(pair[1],"m",1,MSG_OOB|MSG_NOSIGNAL);
    int error=n==1 ? 0 : n<0 ? -errno : -EIO;
    if (!error) {
        n=recv(pair[0],&byte,1,MSG_OOB);
        if (n!=1) error=n<0 ? -errno : -EIO;
    }
    if (!error) {
        n=send(pair[1],"r",1,MSG_NOSIGNAL);
        if (n!=1) error=n<0 ? -errno : -EIO;
    }
    if (error) { close(pair[0]); close(pair[1]); return error; }
    f->reader=pair[0]; f->writer=pair[1]; return 0;
}
/* Without UNIX urgent data, a private packet-mode PTY supplies the same
 * native readiness: one permanent readable byte and an independent priority
 * packet. Flushing the peer's empty input queue wakes edge watchers even
 * while a previous change is pending. No table data travels over the pair. */
static int table_packet(struct md_mount_table_file *f) {
    int flags=O_RDWR|O_CLOEXEC|O_NOCTTY|O_NONBLOCK;
    int reader=open("/dev/ptmx",flags);
    if (reader<0) return -errno;
    int off=0,on=1,writer=-1;
    int error=0;
    if (ioctl(reader,TIOCSPTLCK,&off)
            || (writer=ioctl(reader,TIOCGPTPEER,(unsigned long)flags))<0
            || ioctl(reader,TIOCSPTLCK,&on) || ioctl(reader,TIOCPKT,&on)) error=-errno;
    if (!error) {
        ssize_t n=write(writer,"r",1);
        if (n!=1) error=n<0 ? -errno : -EIO;
    }
    if (!error) {
        /* EVENT_WAIT: publish only after delivery of the seed byte. */
        struct pollfd p={.fd=reader,.events=POLLIN};
        int ready;
        do ready=poll(&p,1,1000); while (ready<0 && errno==EINTR);
        if (ready<0 || !(p.revents&POLLIN)) error=ready<0 ? -errno : -EIO;
    }
    if (error) {
        close(reader);
        if (writer>=0) close(writer);
        return error;
    }
    f->reader=reader; f->writer=writer; f->packet=1; return 0;
}
static int table_signal(struct md_mount_table_file *f) {
    if (f->packet) return ioctl(f->writer,TCFLSH,(unsigned long)TCIFLUSH) ? -errno : 0;
    if (f->reader<0) return 0;
    char bytes[64];
    ssize_t n;
    while ((n=recv(f->reader,bytes,sizeof(bytes),MSG_DONTWAIT))>0);
    if (n<0 && errno!=EAGAIN) return -errno;
    if (recv(f->reader,bytes,1,MSG_DONTWAIT|MSG_OOB)<0 && errno!=EINVAL && errno!=EAGAIN)
        return -errno;
    n=send(f->writer,"rm",2,MSG_OOB|MSG_DONTWAIT|MSG_NOSIGNAL);
    return n==2 ? 0 : n<0 ? -errno : -EIO;
}

static int table_carrier(struct md_filesystem *fs,struct md_mount_table_file *f,int flags) {
    if (flags&O_PATH) return table_descriptor(f,flags);
    int snapshot=md_fs_mount_table(fs,f->info,flags&O_CLOEXEC);
    if (snapshot<0) return snapshot;
    f->latest=snapshot;
    if (fs->store->identity) { f->identity=md_identity_copy(fs->store->identity); f->has_identity=1; }
    int root=md_view_root_fd(fs);
    if (root<0) return root;
    int error=md_view_anchor_duplicate(fs,fs->mounts,md_view_root_mount(fs),root,&f->root_anchor);
    if (!error) error=md_fs_root_capture(fs,root,f->root_anchor,&f->root);
    close(root);
    if (error) return error;
    do error=table_socket(f); while (error==-EINTR);
    if (error==-EOPNOTSUPP) {
        do error=table_packet(f); while (error==-EINTR);
        /* A missing, restricted or exhausted devpts must not prevent
         * reading mount tables. A regular descriptor rejects epoll. */
        if (error==-ENOENT || error==-ENODEV || error==-ENXIO || error==-EACCES
                || error==-EPERM || error==-ENOSPC || error==-ENOTTY || error==-EOPNOTSUPP) error=0;
    }
    if (error) return error;
    /* Only a live subscription owns the view. A path pin can outlive both
     * the reader and its namespace without retaining either. */
    f->view=md_mount_namespace_retain(fs->mounts);
    pthread_mutex_lock(&f->view->tables_lock);
    f->next=f->view->tables; f->view->tables=f;
    pthread_mutex_unlock(&f->view->tables_lock);
    return table_descriptor(f,flags);
}

static void table_open(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output,const struct stat *metadata,
        pid_t process,pid_t group) {
    if (!output || !output->control) {
        int fd=md_fs_mount_table(fs,q->mode,q->flags&(O_PATH|O_CLOEXEC));
        if (fd<0) { out->error=fd; return; }
        out->fd=fd; md_view_capture_open(fs,fs->mounts,fs->inode_mount,out,output,q->flags); return;
    }
    struct md_mount_table_file *f=calloc(1,sizeof(*f));
    if (!f) { out->error=-ENOMEM; return; }
    int error=-pthread_mutex_init(&f->lock,NULL);
    if (error) { free(f); out->error=error; return; }
    atomic_init(&f->references,1);
    f->latest=f->proc_leaf=f->reading=f->reader=f->writer=-1; f->info=q->mode;
    const struct md_mount_table_file *source=q->control.ops==&table_ops ? q->control.context : NULL;
    if (source) memcpy(f->path,source->path,sizeof(f->path));
    else error=md_proc_file_mount_path(f->path,sizeof(f->path),q->offset,process,group,f->info);
    /* The snapshot and readiness descriptors do not pin the proc inode.
     * Keep the selected leaf alive across refresh, dup and dcache reclaim. */
    if (!error && metadata) {
        f->proc_leaf=fcntl(q->directory[0],F_DUPFD_CLOEXEC,0);
        if (f->proc_leaf<0) error=-errno;
        else f->metadata=*metadata;
    } else if (!error) {
        char path[64];
        snprintf(path,sizeof(path),"/proc/%d/%s",process,q->mode ? "mountinfo" : "mounts");
        f->proc_leaf=open(path,O_PATH|O_CLOEXEC);
        if (f->proc_leaf<0 || fstat(f->proc_leaf,&f->metadata)) error=-errno;
    }
    if (!error) error=md_fs_control_publish(table_carrier(fs,f,(int)q->flags),
        (struct md_control_file){&table_ops,f},NULL,fs->store->identity,(int)q->flags,out,output);
    table_release(f); if (error) out->error=error;
}
int md_fs_mount_table_reopen(struct md_control_file file,unsigned flags,struct md_fs_request *out) {
    if (file.ops!=&table_ops) return 0;
    const struct md_mount_table_file *f=file.context;
    *out=(struct md_fs_request){.operation=MD_FS_MOUNT_TABLE,.control=file,.directory={f->proc_leaf,-1},
        .mode=f->info,.flags=flags&MD_PROC_MOUNT_FLAGS(flags)};
    return 1;
}
void md_fs_mount_table_open(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    if (q->control.ops==&table_ops && (q->flags&O_PATH)) {
        const struct md_mount_table_file *source=q->control.context;
        table_open(fs,q,out,output,&source->metadata,0,0);
        return;
    }
    if (q->directory[0]<0) {
        table_open(fs,q,out,output,NULL,fs->actor ? fs->actor->tgid : getpid(),0);
        return;
    }
    /* The caller opens this proc inode before delegation. Never substitute
     * the caller's mount view for another task, or read Android's mount table. */
    char path[PATH_MAX];
    int error=md_host_fd_name(q->directory[0],path,sizeof(path));
    struct md_proc_path proc=md_proc_path_for(error ? "" : path,0,0);
    if (!error && (proc.kind!=MD_PROC_FOREIGN || *proc.tail
            || proc.foreign_kind!=(q->mode ? MD_PROC_MOUNTINFO : MD_PROC_MOUNTS))) error=-EINVAL;
    struct stat captured,current;
    if (!error && fstat(q->directory[0],&captured)) error=-errno;
    struct md_task_snapshot target={0};
    if (!error) error=md_task_registry_probe(fs->tasks,proc.process,0,&target);
    if (!error && stat(path,&current)) error=-errno;
    if (!error && (captured.st_dev!=current.st_dev || captured.st_ino!=current.st_ino)) error=-ESTALE;
    struct md_filesystem selected=*fs;
    const char *root=fs->store->root_id;
    if (!error) {
        selected.mounts=target.mounts;
        error=md_mount_graph_sync(selected.mounts);
        if (!error) error=md_fs_root_select(&selected,&target.root);
        if (!error) table_open(&selected,q,out,output,&captured,proc.process,
            strstr(path,"/task/") ? target.tgid : 0);
    }
    fs->store->root_id=root;
    md_task_snapshot_release(&target);
    if (error) out->error=error;
}
void md_fs_mount_table_changed(struct md_filesystem *fs) {
    struct md_mount_namespace *view=fs->mounts;
    if (!view) return;
    pthread_mutex_lock(&view->tables_lock);
    struct md_mount_table_file *f=view->tables;
    if (f) table_retain(f);
    pthread_mutex_unlock(&view->tables_lock);
    while (f) {
        /* Notify immediately, but render only when a reader starts a snapshot.
         * Mount churn must not rebuild unopened/unread consumers' tables. The
         * same filesystem worker serializes rendering against mount changes. */
        pthread_mutex_lock(&f->lock);
        f->dirty=1; ++f->generation;
        if (!f->error) {
            int changed;
            do changed=table_signal(f); while (changed==-EINTR);
            if (changed) table_failed(f,changed);
        }
        pthread_mutex_unlock(&f->lock);
        pthread_mutex_lock(&view->tables_lock);
        struct md_mount_table_file *next=f->next;
        if (next) table_retain(next);
        pthread_mutex_unlock(&view->tables_lock);
        table_release(f); f=next;
    }
}
