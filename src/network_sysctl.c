#include "network_namespace.h"
#include "procfs_view.h"
#include "guest_identity.h"
#include "fs_mounts.h"
#include "mount_policy.h"
#include "sysctl_value.h"
#include <errno.h>
#include <limits.h>
#include <linux/magic.h>
#include <stdlib.h>
#include <unistd.h>

struct network_sysctl {
    atomic_uint references;
    struct md_network_namespace *network;
    enum md_network_parameter parameter;
    uint64_t scope;
    struct md_fs_anchor *origin;
};
static unsigned value_count(enum md_network_parameter p) {
    return p==MD_NET_PING_GROUPS || p==MD_NET_LOCAL_PORTS ? 2 : 1;
}
static void *retain(void *context) {
    struct network_sysctl *f=context;
    atomic_fetch_add_explicit(&f->references,1,memory_order_relaxed); return f;
}
static void release(void *context) {
    struct network_sysctl *f=context;
    if (atomic_fetch_sub_explicit(&f->references,1,memory_order_acq_rel)!=1) return;
    md_fs_anchor_release(f->origin); md_network_namespace_release(f->network); free(f);
}
static struct md_fs_anchor *origin(void *context) {
    return ((struct network_sysctl *)context)->origin;
}
static int metadata(void *context,struct stat *out) {
    struct network_sysctl *f=context;
    const struct md_user_namespace *owner=md_network_namespace_owner(f->network);
    *out=(struct stat){.st_dev=UINT32_C(0xfffd0000)+(unsigned)f->parameter,
        .st_ino=md_network_namespace_inode(f->network)^f->scope,.st_mode=S_IFREG|0644,
        .st_nlink=1,.st_blksize=MD_PROC_INODE_BLKSIZE,
        .st_uid=md_user_namespace_into(owner,0,0),.st_gid=md_user_namespace_into(owner,1,0)};
    return 0;
}
static int file_access(void *context,const struct md_identity *id,unsigned mode) {
    struct network_sysctl *f=context;
    if (mode&~7U) return -EINVAL;
    if (mode&X_OK) return -EACCES;
    if ((mode&W_OK) && (md_fs_anchor_policy(f->origin)&MD_MOUNT_READONLY)) return -EROFS;
    if ((mode&W_OK) && !md_identity_capable_in(id,md_network_namespace_owner(f->network),CAP_NET_ADMIN))
        return -EACCES;
    return 0;
}
static long read_value(void *context,const struct md_control_actor *actor,void *out,size_t size,int64_t offset) {
    struct network_sysctl *f=context;
    if (offset<0) return -EINVAL;
    uint32_t value[2];
    int error=md_network_parameter_read(f->network,f->parameter,f->scope,value);
    if (error) return error;
    if (f->parameter==MD_NET_PING_GROUPS) for (unsigned i=0;i<2;++i)
        value[i]=md_identity_visible_id(actor->identity,1,value[i]);
    return md_sysctl_read_uints(value,value_count(f->parameter),out,size,offset);
}
static long write_value(void *context,const struct md_control_actor *actor,const void *data,size_t size,int64_t offset) {
    struct network_sysctl *f=context;
    int error=file_access(f,actor->identity,W_OK);
    if (error || !size) return error;
    /* Numeric proc sysctls consume nonzero-offset writes without replacing
     * the value, as with Linux's default sysctl_writes_strict policy. */
    if (offset<0) return -EINVAL;
    if (offset) return (long)size;
    uint32_t value[2]={0};
    error=md_sysctl_parse_uints(data,size,value,value_count(f->parameter),
        f->parameter==MD_NET_PING_GROUPS ? INT_MAX : UINT32_MAX);
    if (error) return error;
    if (f->parameter==MD_NET_PING_GROUPS) for (unsigned i=0;i<2;++i) {
        value[i]=md_user_namespace_into(actor->identity->user_namespace,1,value[i]);
    }
    error=md_network_parameter_write(f->network,f->parameter,f->scope,value);
    return error ? error : (long)size;
}
static const struct md_control_file_ops ops={.retain=retain,.release=release,.stat=metadata,
    .access=file_access,.read=read_value,.write=write_value,.origin=origin,.filesystem=PROC_SUPER_MAGIC};
struct md_control_file md_network_sysctl_new(struct md_network_namespace *network,enum md_network_parameter parameter,
        const char *name,struct md_fs_anchor *origin) {
    uint32_t values[2];
    uint64_t scope;
    int error=md_network_parameter_scope(network,parameter,name,&scope);
    if (!error) error=md_network_parameter_read(network,parameter,scope,values);
    if (error) { errno=-error; return (struct md_control_file){0}; }
    struct network_sysctl *f=calloc(1,sizeof(*f));
    if (!f) return (struct md_control_file){0};
    atomic_init(&f->references,1); f->network=md_network_namespace_retain(network); f->parameter=parameter;
    f->scope=scope;
    f->origin=md_fs_anchor_retain(origin);
    return (struct md_control_file){&ops,f};
}
