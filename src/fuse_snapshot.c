#define _GNU_SOURCE
#include "fuse_view_internal.h"
#include "fuse_image.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

enum { IMAGE_COUNT=64 };
static const uint64_t image_bytes=256ULL*1024*1024;
struct fuse_snapshot {
    struct fuse_snapshot *previous,*next;
    struct fuse_node *node;
    struct fuse_attr attr;
    int fd,shared;
};
/* The view lock protects this bounded inode cache, shared by exec and mmap.
 * Opening and authorizing a file still goes through its daemon. */
static void unlink_image(struct fuse_view *v,struct fuse_snapshot *p) {
    if (p->previous) p->previous->next=p->next; else v->images_first=p->next;
    if (p->next) p->next->previous=p->previous; else v->images_last=p->previous;
}
static void recent(struct fuse_view *v,struct fuse_snapshot *p) {
    p->previous=NULL; p->next=v->images_first;
    if (p->next) p->next->previous=p; else v->images_last=p;
    v->images_first=p;
}
static void discard(struct fuse_view *v,struct fuse_snapshot *p) {
    unlink_image(v,p); p->node->snapshot=NULL;
    v->images_bytes-=p->attr.size; --v->images_count;
    close(p->fd); free(p);
}
void md_fuse_snapshot_clear(struct fuse_view *v) {
    while (v->images_last) discard(v,v->images_last);
}
void md_fuse_node_changed(struct fuse_view *v,struct fuse_node *n) {
    ++n->changes;
    if (n->snapshot) discard(v,n->snapshot);
}
uint64_t md_fuse_snapshot_open(struct fuse_view *v,struct fuse_node *n,unsigned flags) {
    pthread_mutex_lock(&v->lock);
    if (!(flags&FOPEN_KEEP_CACHE)) md_fuse_node_changed(v,n);
    uint64_t changes=n->changes;
    pthread_mutex_unlock(&v->lock); return changes;
}
/* The proof belongs to this cache entry, not to an FD number or to a
 * timestamp. A new snapshot can never inherit a previous copy's proof. */
static int shared_reader(struct fuse_view *v,struct fuse_snapshot *p) {
    if (p->shared) return md_fuse_mapping_reader(p->node->mapping);
    int fd=md_fuse_mapping_publish(&p->node->mapping,v->root,p->fd);
    if (fd>=0) p->shared=1;
    return fd;
}
int md_fuse_snapshot_get(struct fuse_view *v,struct fuse_node *n,const struct fuse_attr *attr,uint64_t changes,
        enum md_fuse_image_use use) {
    if (use==MD_FUSE_UNCACHED) return -ENOENT;
    pthread_mutex_lock(&v->lock);
    int result=-ENOENT;
    struct fuse_snapshot *p=n->snapshot;
    if (changes!=n->changes) result=-EAGAIN;
    else if (p) {
        if (!md_fuse_image_same(attr,&p->attr)) discard(v,p);
        else {
            if (use==MD_FUSE_SHARED) result=shared_reader(v,p);
            else {
                result=fcntl(p->fd,F_DUPFD_CLOEXEC,3);
                if (result<0) result=-errno;
            }
            if (result>=0 && p!=v->images_first) { unlink_image(v,p); recent(v,p); }
        }
    }
    pthread_mutex_unlock(&v->lock); return result;
}
static void remember(struct fuse_view *v,struct fuse_node *n,const struct fuse_attr *attr,int image,int shared) {
    /* A shared reader has its own backing: the cache may take the image FD.
     * A private reader owns the image FD and only lends it for duplication. */
    if (attr->size>image_bytes) { if (shared) close(image); return; }
    struct fuse_snapshot *p=malloc(sizeof(*p));
    if (!p) { if (shared) close(image); return; }
    p->fd=shared ? image : fcntl(image,F_DUPFD_CLOEXEC,3);
    if (p->fd<0) { free(p); return; }
    while (v->images_count>=IMAGE_COUNT || v->images_bytes>image_bytes-attr->size)
        discard(v,v->images_last);
    p->node=n; p->attr=*attr; p->shared=shared; n->snapshot=p;
    v->images_bytes+=attr->size; ++v->images_count; recent(v,p);
}
int md_fuse_snapshot_commit(struct fuse_view *v,struct fuse_node *n,const struct fuse_attr *attr,uint64_t changes,
        enum md_fuse_image_use use,int fd) {
    pthread_mutex_lock(&v->lock);
    int result=changes==n->changes ? fd : -EAGAIN;
    if (result>=0 && use!=MD_FUSE_UNCACHED) {
        if (n->snapshot) discard(v,n->snapshot);
        int shared=use==MD_FUSE_SHARED;
        if (shared) result=md_fuse_mapping_publish(&n->mapping,v->root,fd);
        if (result>=0) remember(v,n,attr,fd,shared);
    }
    pthread_mutex_unlock(&v->lock);
    if (result<0) close(fd);
    return result;
}
