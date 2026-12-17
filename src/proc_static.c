#include "proc_static.h"
#include "procfs_view.h"
#include "user_namespace.h"
#include "network_namespace.h"
#include "fs_mounts.h"
#include "cgroup.h"
#include <errno.h>
#include <inttypes.h>
#include <linux/magic.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Guest driver families, not Android's hardware inventory. Registration does
 * not grant access to a device: each open still uses its existing provider. */
static const char devices[]=
    "Character devices:\n"
    "  1 mem\n"
    "  5 /dev/tty\n"
    "  5 /dev/ptmx\n"
    " 10 misc\n"
    " 13 input\n"
    "136 pts\n"
    "226 drm\n"
    "\nBlock devices:\n";
static const char filesystems[]=
    "nodev\ttmpfs\nnodev\tramfs\nnodev\tproc\nnodev\tsysfs\nnodev\tdevpts\n"
    "nodev\tcgroup\nnodev\tcgroup2\nnodev\tmqueue\nnodev\tbinfmt_misc\n"
    "nodev\toverlay\nnodev\tfuse\n";
/* No guest owns or activates Android swap devices. Host swapping can still
 * affect native allocations; this is not a claim that the phone has no swap. */
static const char swaps[]="Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
/* Compatibility providers in the selected managed network, not loadable
 * Android modules. Zero sizes/addresses avoid inventing host allocations. */
static const char network_modules[]=
    "nf_tables 0 0 - Live 0x0000000000000000\n"
    "nf_conntrack 0 0 - Live 0x0000000000000000\n"
    "ip_set 0 0 - Live 0x0000000000000000\n"
    "br_netfilter 0 0 - Live 0x0000000000000000\n";
struct static_file {
    atomic_uint references;
    struct md_user_namespace *owner;
    struct md_fs_anchor *origin;
    enum md_proc_kind kind;
    const char *text;
    size_t size;
    dev_t device;
    ino_t inode;
    struct md_cgroup_member *cgroup;
    long ticks,cpus;
    char sample[];
};
enum { SAMPLE_CAPACITY=192 };
static int sampled(enum md_proc_kind kind) {
    return kind==MD_PROC_CGROUPS || md_proc_host_sample(kind);
}
static void *retain(void *context) {
    struct static_file *c=context;
    atomic_fetch_add_explicit(&c->references,1,memory_order_relaxed); return c;
}
static void release(void *context) {
    struct static_file *c=context;
    if (atomic_fetch_sub_explicit(&c->references,1,memory_order_acq_rel)!=1) return;
    md_fs_anchor_release(c->origin); md_user_namespace_release(c->owner);
    md_cgroup_member_release(c->cgroup); free(c);
}
static struct md_fs_anchor *origin(void *context) { return ((struct static_file *)context)->origin; }
static int metadata(void *context,struct stat *st) {
    struct static_file *c=context;
    *st=(struct stat){.st_dev=c->device,.st_ino=c->inode,.st_mode=S_IFREG|0444,
        .st_nlink=1,.st_blksize=MD_PROC_INODE_BLKSIZE,.st_uid=md_user_namespace_into(c->owner,0,0),
        .st_gid=md_user_namespace_into(c->owner,1,0)};
    return 0;
}
static int access_mode(void *context,const struct md_identity *id,unsigned mode) {
    (void)context; (void)id;
    return mode&~7U ? -EINVAL : mode&(W_OK|X_OK) ? -EACCES : 0;
}
static long sample_text(struct static_file *file) {
    if (file->kind==MD_PROC_CGROUPS)
        return md_cgroup_controllers_text(file->cgroup,file->sample,SAMPLE_CAPACITY);
    struct timespec boot;
    if (file->kind==MD_PROC_UPTIME) {
        if (clock_gettime(CLOCK_BOOTTIME,&boot)) return -errno;
        /* Host-wide CPU idle accounting is not exposed by an app's clock.
         * Keep that field zero, not an invented load or elapsed-time estimate. */
        return snprintf(file->sample,SAMPLE_CAPACITY,"%lld.%02ld 0.00\n",
            (long long)boot.tv_sec,boot.tv_nsec/10000000);
    }
    uint64_t user,system;
    int error=md_cgroup_cpu_usage(file->cgroup,&user,&system);
    if (error) return error;
    /* Sampling may take time; use clocks after the task snapshot. */
    if (clock_gettime(CLOCK_BOOTTIME,&boot)) return -errno;
    struct timespec wall;
    if (clock_gettime(CLOCK_REALTIME,&wall)) return -errno;
    /* Capacity unused by this launch, not Android's physical idle time.
     * Other host workloads are outside this accounting domain. */
    uint64_t capacity=((uint64_t)boot.tv_sec*file->ticks
        +(uint64_t)boot.tv_nsec*file->ticks/1000000000)*file->cpus;
    uint64_t idle=capacity>user+system ? capacity-user-system : 0;
    long long epoch=(long long)wall.tv_sec-boot.tv_sec-(wall.tv_nsec<boot.tv_nsec);
    return snprintf(file->sample,SAMPLE_CAPACITY,"cpu %" PRIu64 " 0 %" PRIu64 " %" PRIu64
        " 0 0 0 0 0 0\nbtime %lld\n",user,system,idle,epoch);
}
static long read_value(void *context,const struct md_control_actor *actor,void *out,size_t size,int64_t offset) {
    struct static_file *file=context;
    (void)actor;
    if (offset<0) return -EINVAL;
    if (!size) return 0;
    if (sampled(file->kind) && (!offset || !file->size)) {
        file->size=0;
        long n=sample_text(file);
        if (n<0) return n;
        if (n>=SAMPLE_CAPACITY) return -EOVERFLOW;
        file->text=file->sample; file->size=(size_t)n;
    }
    if ((uint64_t)offset>=file->size) return 0;
    size_t count=file->size-(size_t)offset;
    if (count>size) count=size;
    memcpy(out,file->text+offset,count); return (long)count;
}
static const struct md_control_file_ops ops;
static struct md_control_file new_file(enum md_proc_kind kind,struct md_user_namespace *owner,struct md_fs_anchor *anchor) {
    struct static_file *c=calloc(1,sizeof(*c)+(sampled(kind) ? SAMPLE_CAPACITY : 0));
    if (!c) return (struct md_control_file){0};
    atomic_init(&c->references,1);
    c->owner=md_user_namespace_retain(owner); c->origin=md_fs_anchor_retain(anchor);
    c->kind=kind;
    return (struct md_control_file){&ops,c};
}
static void *open_value(void *context,const struct md_control_opener *opener,int flags) {
    const struct static_file *source=context;
    (void)opener; (void)flags;
    if (!sampled(source->kind)) return retain(context);
    /* Only dup/fork share a sequence. Reopen copies immutable inputs, never
     * the bytes being read through the source open description. */
    struct static_file *file=new_file(source->kind,source->owner,source->origin).context;
    if (!file) return NULL;
    file->device=source->device; file->inode=source->inode;
    file->cgroup=md_cgroup_member_retain(source->cgroup);
    file->ticks=source->ticks; file->cpus=source->cpus;
    return file;
}
static const struct md_control_file_ops ops={.retain=retain,.release=release,.stat=metadata,
    .access=access_mode,.open=open_value,.read=read_value,.origin=origin,.filesystem=PROC_SUPER_MAGIC};
struct md_control_file md_proc_catalogue_new(enum md_proc_kind kind,struct md_user_namespace *owner,struct md_fs_anchor *anchor,
        struct md_network_namespace *network,struct md_cgroup_member *member) {
    if (!md_proc_catalogue(kind)) { errno=EINVAL; return (struct md_control_file){0}; }
    struct md_control_file file=new_file(kind,owner,anchor);
    if (!file.ops) return file;
    struct static_file *c=file.context;
    c->device=UINT32_C(0xfffa0000); c->inode=(ino_t)(kind-MD_PROC_DEVICES)+1;
    switch (kind) {
    case MD_PROC_DEVICES: c->text=devices; c->size=sizeof(devices)-1; break;
    case MD_PROC_FILESYSTEMS: c->text=filesystems; c->size=sizeof(filesystems)-1; break;
    case MD_PROC_SWAPS: c->text=swaps; c->size=sizeof(swaps)-1; break;
    /* A userspace guest does not boot its own kernel or expose block devices. */
    case MD_PROC_KERNEL_CMDLINE: c->text="\n"; c->size=1; break;
    case MD_PROC_DISKSTATS: break;
    case MD_PROC_MODULES:
        if (md_network_namespace_managed(network)) {
            c->text=network_modules; c->size=sizeof(network_modules)-1;
        }
        break;
    case MD_PROC_CGROUPS: c->cgroup=md_cgroup_member_retain(member); break;
    default: break;
    }
    return file;
}
struct md_control_file md_proc_host_sample_new(enum md_proc_kind kind,struct md_user_namespace *owner,struct md_fs_anchor *anchor,int fd,
        struct md_cgroup_member *member) {
    if (!md_proc_host_sample(kind)) { errno=EINVAL; return (struct md_control_file){0}; }
    if (kind==MD_PROC_SYSTEM_STAT && !member) { errno=EINVAL; return (struct md_control_file){0}; }
    struct md_control_file file=new_file(kind,owner,anchor);
    if (file.ops && kind==MD_PROC_SYSTEM_STAT) {
        struct static_file *c=file.context;
        c->cgroup=md_cgroup_member_retain(member);
        c->ticks=sysconf(_SC_CLK_TCK); c->cpus=sysconf(_SC_NPROCESSORS_CONF);
        if (c->ticks<=0 || c->cpus<=0) { md_control_file_release(file); errno=EIO; return (struct md_control_file){0}; }
    }
    if (file.ops) {
        struct stat node;
        if (fstat(fd,&node)) {
            int error=errno;
            md_control_file_release(file); errno=error; return (struct md_control_file){0};
        }
        struct static_file *c=file.context;
        c->device=node.st_dev; c->inode=node.st_ino;
    }
    return file;
}
