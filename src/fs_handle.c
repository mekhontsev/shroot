#define _GNU_SOURCE
#include "fs_control.h"
#include "sealed_manifest.h"
#include "guest_identity.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>

struct handle {
    atomic_uint refs;
    const struct md_fs_handle_type *type;
    void *object;
    struct stat stat;
};
static void *retain(void *data) {
    struct handle *h=data;
    atomic_fetch_add_explicit(&h->refs,1,memory_order_relaxed);
    return h;
}
static void release(void *data) {
    struct handle *h=data;
    if (atomic_fetch_sub_explicit(&h->refs,1,memory_order_acq_rel)==1) {
        h->type->release(h->object); free(h);
    }
}
static int stat_handle(void *data,struct stat *st) { *st=((struct handle *)data)->stat; return 0; }
static int access_handle(void *data,const struct md_identity *id,unsigned mode) {
    const struct stat *st=&((struct handle *)data)->stat;
    if (mode&X_OK) return -EACCES;
    return !mode || id->uid.fs==st->st_uid
        || md_identity_file_capable(id,st->st_uid,st->st_gid,CAP_DAC_OVERRIDE) ? 0 : -EACCES;
}
static long read_handle(void *data,const struct md_control_actor *actor,void *out,size_t size,int64_t off) {
    (void)data; (void)actor; (void)out; (void)size; (void)off; return -EINVAL;
}
static long write_handle(void *data,const struct md_control_actor *actor,const void *in,size_t size,int64_t off) {
    (void)data; (void)actor; (void)in; (void)size; (void)off; return -EINVAL;
}
static const struct md_control_file_ops ops={.retain=retain,.release=release,
    .access=access_handle,.stat=stat_handle,.read=read_handle,.write=write_handle,
    .filesystem=ANON_INODE_FS_MAGIC,.nonseekable=1};
void *md_fs_handle_object(struct md_control_file file,const struct md_fs_handle_type *type) {
    if (file.ops!=&ops) return NULL;
    struct handle *h=file.context;
    return h->type==type ? h->object : NULL;
}
int md_fs_handle_publish(const struct md_fs_handle_type *type,void *object,const struct md_identity *id,
        struct md_fs_result *result,const struct md_fs_output *out) {
    if (!out || !out->control) { type->release(object); return -EOPNOTSUPP; }
    struct handle *h=malloc(sizeof(*h));
    if (!h) { type->release(object); return -ENOMEM; }
    atomic_init(&h->refs,1); h->type=type; h->object=object;
    int fd=md_sealed_carrier(type->name,&h->stat);
    if (fd<0) { release(h); return fd; }
    h->stat.st_mode=type->kind|0600; h->stat.st_uid=id->uid.fs; h->stat.st_gid=id->gid.fs;
    int r=md_fs_control_publish(fd,(struct md_control_file){&ops,h},NULL,id,O_RDWR|O_CLOEXEC,result,out);
    release(h);
    return r;
}
