#define _GNU_SOURCE
#include "render_device.h"
#include "control_ioctl.h"
#include "drm_abi.h"
#include "fs_wire.h"
#include "received_fds.h"
#include "../include/shroot_render.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef DMA_BUF_IOCTL_EXPORT_SYNC_FILE
struct dma_buf_export_sync_file { __u32 flags; __s32 fd; };
struct dma_buf_import_sync_file { __u32 flags; __s32 fd; };
#define DMA_BUF_IOCTL_EXPORT_SYNC_FILE _IOWR(DMA_BUF_BASE,2,struct dma_buf_export_sync_file)
#define DMA_BUF_IOCTL_IMPORT_SYNC_FILE _IOW(DMA_BUF_BASE,3,struct dma_buf_import_sync_file)
#endif

struct device {
    atomic_uint refs;
    int heap;
    unsigned minor;
    dev_t dma_device;
    char endpoint[];
};
static const struct md_control_file_ops operations;
static void *retain(void *context) {
    struct device *d=context; atomic_fetch_add_explicit(&d->refs,1,memory_order_relaxed); return d;
}
static void release(void *context) {
    struct device *d=context;
    if (atomic_fetch_sub_explicit(&d->refs,1,memory_order_acq_rel)!=1) return;
    close(d->heap);
    free(d);
}
int md_render_provider_valid(const char *endpoint) {
    return endpoint && *endpoint && strlen(endpoint)<sizeof(((struct sockaddr_un *)0)->sun_path);
}
int md_render_device_has_queue(struct md_control_file f) {
    struct device *d=f.context;
    return f.ops==&operations && *d->endpoint;
}
struct queue {
    atomic_uint refs;
    int channel, memory;
    dev_t dma_device;
};
static void *queue_retain(void *context) {
    struct queue *q=context; atomic_fetch_add_explicit(&q->refs,1,memory_order_relaxed); return q;
}
static void queue_release(void *context) {
    struct queue *q=context;
    if (atomic_fetch_sub_explicit(&q->refs,1,memory_order_acq_rel)!=1) return;
    close(q->memory);
    close(q->channel);
    free(q);
}
static int connect_queue(const char *endpoint) {
    struct sockaddr_un address={.sun_family=AF_UNIX};
    size_t len=strlen(endpoint);
    memcpy(address.sun_path+1,endpoint,len);
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) return -errno;
    struct ucred peer;
    socklen_t size=sizeof(peer);
    int error=0;
    if (connect(fd,(void *)&address,offsetof(struct sockaddr_un,sun_path)+1+len)
            || getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size)) error=-errno;
    else if (size!=sizeof(peer) || peer.uid!=geteuid()) error=-EACCES;
    if (error) close(fd);
    return error ? error : fd;
}
static int notify(int channel,struct shroot_render_request r,int fd) {
    long n;
    do n=md_fs_send_fds(channel,&r,sizeof(r),&fd,fd>=0); while (n==-EINTR);
    return n<0 ? (int)n : n==(long)sizeof(r) ? 0 : -EIO;
}
static const struct md_control_file_ops queue_operations;
static int render_allocate(void *context,const struct md_control_actor *actor,unsigned command,
        const void *data,size_t size,struct md_control_file *out) {
    (void)actor;
    struct device *d=context;
    struct shroot_render_request r;
    if (!*d->endpoint || command!=SHROOT_RENDER_ALLOC) return -ENOTTY;
    if (size!=sizeof(r)) return -EINVAL;
    memcpy(&r,data,sizeof(r));
    if (r.slot || r.reserved || !r.bytes) return -EINVAL;
    if (r.kind==SHROOT_RENDER_SURFACE) {
        if (r.bytes>64*1024*1024) return -EINVAL;
        struct dma_heap_allocation_data a={.len=r.bytes,.fd_flags=O_RDWR|O_CLOEXEC};
        return ioctl(d->heap,DMA_HEAP_IOCTL_ALLOC,&a) ? -errno : (int)a.fd;
    }
    if (r.kind!=SHROOT_RENDER_COMMANDS || r.bytes>16*1024*1024) return -EINVAL;
    int memory=memfd_create("render-commands",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    if (memory<0) return -errno;
    if (ftruncate(memory,r.bytes) || fcntl(memory,F_ADD_SEALS,F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)) {
        int error=-errno; close(memory); return error;
    }
    struct queue *q=calloc(1,sizeof(*q));
    if (!q) { close(memory); return -ENOMEM; }
    int channel=connect_queue(d->endpoint);
    if (channel<0) { close(memory); free(q); return channel; }
    atomic_init(&q->refs,1); q->memory=memory; q->channel=channel;
    q->dma_device=d->dma_device;
    int error=notify(channel,r,memory);
    if (error) { queue_release(q); return error; }
    *out=(struct md_control_file){&queue_operations,q};
    return 0;
}
static int queue_metadata(void *context,struct stat *st) {
    struct queue *q=context;
    return fstat(q->memory,st) ? -errno : 0;
}
static int queue_descriptor(void *context,int flags) {
    struct queue *q=context;
    if (flags&O_PATH) return -EBADF;
    int fd=fcntl(q->memory,F_DUPFD_CLOEXEC,3);
    return fd<0 ? -errno : fd;
}
static int queue_spec(void *context,unsigned command,struct md_control_ioctl *out) {
    (void)context;
    if (command==SHROOT_RENDER_SUBMIT_QUEUE) *out=(struct md_control_ioctl){0};
    else if (command==SHROOT_RENDER_ATTACH)
        *out=(struct md_control_ioctl){.size=sizeof(struct shroot_render_attachment),
            .direction=MD_CONTROL_IN|MD_CONTROL_FD,.descriptor=offsetof(struct shroot_render_attachment,fd)};
    else return -ENOTTY;
    return 0;
}
static long queue_ioctl(void *context,const struct md_control_actor *actor,unsigned command,
        unsigned long argument,void *data,size_t size) {
    (void)argument;
    struct queue *q=context;
    if (command==SHROOT_RENDER_SUBMIT_QUEUE)
        return notify(q->channel,(struct shroot_render_request){.kind=SHROOT_RENDER_SUBMIT},-1);
    if (command!=SHROOT_RENDER_ATTACH) return -ENOTTY;
    struct shroot_render_attachment a;
    if (size!=sizeof(a)) return -EINVAL;
    memcpy(&a,data,sizeof(a));
    if (a.slot>=64 || !a.bytes || a.bytes>64*1024*1024) return -EINVAL;
    if (!actor || !actor->descriptor || actor->descriptor->count!=1 ||
            actor->descriptor_number!=a.fd) return -EBADF;
    /* Only a native DMA-BUF can cross this boundary, never the carrier of
     * an unrelated control file. Validate the captured OFD, not the slot. */
    int fd=actor->descriptor->fds[0];
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    if (st.st_dev!=q->dma_device || (st.st_mode&S_IFMT) || st.st_size<a.bytes) return -EINVAL;
    return notify(q->channel,(struct shroot_render_request){SHROOT_RENDER_SURFACE,a.slot,a.bytes,0},fd);
}
static int create(int heap,unsigned minor,dev_t dma_device,const char *provider,struct md_control_file *out) {
    size_t len=provider ? strlen(provider) : 0;
    struct device *d=calloc(1,sizeof(*d)+len+1);
    if (!d) { close(heap); return -ENOMEM; }
    atomic_init(&d->refs,1); d->heap=heap; d->minor=minor;
    d->dma_device=dma_device;
    if (provider) memcpy(d->endpoint,provider,len);
    *out=(struct md_control_file){&operations,d}; return 0;
}
int md_render_device_restore(unsigned minor,struct md_control_file *out) {
    if (minor<128 || minor>=192) return -EINVAL;
    int fd=open("/dev/dma_heap/system",O_RDONLY|O_CLOEXEC);
    return fd<0 ? -errno : create(fd,minor,0,NULL,out);
}
static int available_minor(void) {
    struct stat st; unsigned number; int denied=0;
    for (number=128;number<192;++number) {
        char path[64]; snprintf(path,sizeof(path),"/dev/dri/renderD%u",number);
        if (!stat(path,&st)) continue;
        /* An inaccessible native node is occupied, not proof that every
         * later minor is unavailable. Only ENOENT/ENOTDIR admits a new node. */
        if (errno==EACCES || errno==EPERM) { denied=errno; continue; }
        if (errno!=ENOENT && errno!=ENOTDIR) return -errno;
        break;
    }
    return number<192 ? (int)number : denied ? -denied : -ENOSPC;
}
static int probe_sync(int buffer,enum md_render_sync sync) {
    struct dma_buf_export_sync_file exported={.flags=DMA_BUF_SYNC_RW,.fd=-1};
    if (ioctl(buffer,DMA_BUF_IOCTL_EXPORT_SYNC_FILE,&exported)) {
        int error=-errno;
        /* Only a producer that finishes before handoff and a consumer that
         * holds through completion can operate without the sync-file bridge. */
        if (sync!=MD_RENDER_COMPLETION || (error!=-ENOTTY && error!=-ENOSYS)) return error;
        struct dma_buf_sync invalid={.flags=UINT64_MAX};
        if (ioctl(buffer,DMA_BUF_IOCTL_SYNC,&invalid)!=-1) return -EIO;
        if (errno!=EINVAL) return -errno;
        struct pollfd ready={.fd=buffer,.events=POLLOUT};
        int r=poll(&ready,1,0);
        return r<0 ? -errno : r==1 && (ready.revents&POLLOUT)
            && !(ready.revents&(POLLERR|POLLHUP|POLLNVAL)) ? 0 : -EIO;
    }
    struct pollfd ready={.fd=exported.fd,.events=POLLIN};
    int r=poll(&ready,1,0);
    int error=r<0 ? -errno : r==1 && ready.revents==POLLIN ? 0 : -EIO;
    struct dma_buf_import_sync_file imported={.flags=DMA_BUF_SYNC_WRITE,.fd=exported.fd};
    if (!error && ioctl(buffer,DMA_BUF_IOCTL_IMPORT_SYNC_FILE,&imported)) error=-errno;
    close(exported.fd);
    return error;
}
int md_render_device_admit(struct md_control_file *out,enum md_render_sync sync,const char *provider) {
    int number=available_minor();
    if (number<0) return number;
    int heap=open("/dev/dma_heap/system",O_RDONLY|O_CLOEXEC);
    if (heap<0) return -errno;
    struct dma_heap_allocation_data allocation={.len=4096,.fd_flags=O_RDWR|O_CLOEXEC};
    if (ioctl(heap,DMA_HEAP_IOCTL_ALLOC,&allocation)) {
        int error=-errno; close(heap); return error;
    }
    int buffer=(int)allocation.fd;
    int error=probe_sync(buffer,sync);
    /* Only queue attachments need the live DMA-BUF filesystem identity.
     * Failure to establish it must not disable independent DRM discovery. */
    dev_t dma_device=0;
    if (!error && provider) {
        struct stat st;
        if (!fstat(buffer,&st)) dma_device=st.st_dev;
        if (!dma_device) provider=NULL;
    }
    close(buffer);
    if (error) { close(heap); return error; }
    return create(heap,number,dma_device,provider,out);
}
int md_render_device_is_node(struct md_control_file file) { return file.ops==&operations; }
unsigned md_render_device_minor(struct md_control_file file) {
    return md_render_device_is_node(file) ? ((struct device *)file.context)->minor : 0;
}
static int metadata(void *context,struct stat *st) {
    struct device *d=context;
    *st=(struct stat){.st_mode=S_IFCHR|0666,.st_nlink=1,.st_ino=d->minor,
        .st_dev=makedev(0,99),.st_rdev=makedev(226,d->minor),.st_blksize=getpagesize()}; return 0;
}
static int access_device(void *context,const struct md_identity *identity,unsigned mode) {
    (void)context; (void)identity; return mode&X_OK ? -EACCES : 0;
}
static int descriptor(void *context,int flags) {
    struct device *d=context;
    int fd=flags&O_PATH ? open("/dev/dma_heap/system",O_PATH|O_CLOEXEC)
        : fcntl(d->heap,F_DUPFD_CLOEXEC,3);
    return fd<0 ? -errno : fd;
}
static long io(void *context,const struct md_control_actor *actor,unsigned operation,
        void *data,size_t size,int64_t offset,struct md_control_pending **pending) {
    (void)context; (void)actor; (void)operation; (void)data; (void)size; (void)offset; (void)pending;
    return -EINVAL;
}
static const char name[]="shroot",date[]="20261019",desc[]="Shroot DMA-BUF discovery";
static const char *const version_strings[]={name,date,desc};
#define VERSION_FIELD(member) {offsetof(struct drm_version,member), \
    offsetof(struct drm_version,member##_len),sizeof(member)-1,MD_CONTROL_OUT}
static const struct md_control_ioctl version_layout={
    .size=sizeof(struct drm_version),
    .direction=MD_CONTROL_IN|MD_CONTROL_OUT|MD_CONTROL_INDIRECT,
    .fields=sizeof(version_strings)/sizeof(*version_strings),
    .field={VERSION_FIELD(name),VERSION_FIELD(date),VERSION_FIELD(desc)}
};
#undef VERSION_FIELD
static int ioctl_spec(void *context,unsigned command,struct md_control_ioctl *out) {
    struct device *d=context;
    if (*d->endpoint && command==SHROOT_RENDER_ALLOC) {
        *out=(struct md_control_ioctl){.size=sizeof(struct shroot_render_request),
            .direction=MD_CONTROL_IN|MD_CONTROL_RETURN_FD};
        return 0;
    }
    if (command!=DRM_IOCTL_VERSION) return -ENOTTY;
    *out=version_layout;
    return 0;
}
static long ioctl_device(void *context,const struct md_control_actor *actor,unsigned command,
        unsigned long argument,void *data,size_t size) {
    (void)actor; (void)argument;
    struct device *d=context;
    if (command!=DRM_IOCTL_VERSION) return -ENOTTY;
    if (size!=(size_t)md_control_ioctl_size(&version_layout)) return -EINVAL;
    struct drm_version *v=data;
    v->version_major=1; v->version_minor=*d->endpoint ? 1 : 0; v->version_patchlevel=0;
    size_t offset=version_layout.size;
    for (unsigned i=0;i<version_layout.fields;++i) {
        size_t length=version_layout.field[i].capacity;
        memcpy((char *)data+offset,version_strings[i],length);
        memcpy((char *)data+version_layout.field[i].length,&length,sizeof(length));
        offset+=length;
    }
    return 0;
}
static const struct md_control_file_ops operations={.retain=retain,.release=release,
    .stat=metadata,.access=access_device,.descriptor=descriptor,.io=io,.nonseekable=1,
    .filesystem=TMPFS_MAGIC,.ioctl_spec=ioctl_spec,.ioctl=ioctl_device,.ioctl_open=render_allocate};
static const struct md_control_file_ops queue_operations={.retain=queue_retain,.release=queue_release,
    .stat=queue_metadata,.access=access_device,.descriptor=queue_descriptor,.io=io,.nonseekable=1,
    .filesystem=TMPFS_MAGIC,.no_reopen=1,.mappable=1,.ioctl_spec=queue_spec,.ioctl=queue_ioctl};
