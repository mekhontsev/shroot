#define _GNU_SOURCE
#include "host_open.h"
#include "linux_abi.h"
#include "devpts_view.h"
#include "pty_device.h"
#include "directory_record.h"
#include "file_permissions.h"
#include "file_open.h"
#include "temporary_directory.h"
#include <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The leased directory carries guest metadata across namespace transfers.
 * Terminal IO and job control use kernel PTYs; no data FD is kept alive. */
struct attributes { uid_t uid; gid_t gid; mode_t mode; };
struct entry { dev_t device; ino_t inode; struct attributes attributes; };
struct options {
    mode_t mode,ptmxmode;
    uid_t uid; gid_t gid;
    int fixed_uid,fixed_gid;
    unsigned maximum;
};
struct settings {
    struct options options;
    struct attributes directory,ptmx;
};
struct md_devpts {
    atomic_uint references;
    struct md_user_namespace *owner;
    struct md_mount_policy super_policy;
    int root,settings;
};
static int record(int fd,void *data,size_t size,int write_data) {
    ssize_t n;
    do { n=write_data ? pwrite(fd,data,size,0) : pread(fd,data,size,0); } while (n<0 && errno==EINTR);
    return n<0 ? -errno : (size_t)n==size ? 0 : -EIO;
}
/* One worker serializes its own calls. Separate imports have independently
 * opened settings FDs; lock only configuration/ownership changes. */
static int lock(struct md_devpts *p) { return flock(p->settings,LOCK_EX) ? -errno : 0; }
static int unlock(struct md_devpts *p,int r) { return flock(p->settings,LOCK_UN) && !r ? -errno : r; }
static int parse(const char *options,const struct md_identity *id,struct options *p) {
    *p=(struct options){.mode=0600,.maximum=1U<<20};
    for (const char *at=options;at && *at;) {
        const char *end=strchr(at,','); if (!end) end=at+strlen(at);
        size_t n=(size_t)(end-at);
        if (!n) { at=*end ? end+1 : end; continue; }
        if (n==11 && !memcmp(at,"newinstance",11)) { at=*end ? end+1 : end; continue; }
        const char *equal=memchr(at,'=',n);
        if (!equal || equal+1==end) return -EINVAL;
        unsigned key=(unsigned)(equal-at),base=10,value=0;
        int mode=key==4 && !memcmp(at,"mode",4),ptmx=key==8 && !memcmp(at,"ptmxmode",8);
        int uid=key==3 && !memcmp(at,"uid",3),gid=key==3 && !memcmp(at,"gid",3);
        int maximum=key==3 && !memcmp(at,"max",3);
        if (!mode && !ptmx && !uid && !gid && !maximum) return -EINVAL;
        if (mode || ptmx) base=8;
        for (const char *digit=equal+1;digit<end;++digit) {
            unsigned d=(unsigned char)*digit-'0';
            if (d>=base || value>(UINT32_MAX-d)/base) return -EINVAL;
            value=value*base+d;
        }
        if (mode || ptmx) {
            if (value&~0777U) return -EINVAL;
            if (mode) p->mode=value; else p->ptmxmode=value;
        } else if (maximum) {
            if (value>(1U<<20)) return -EINVAL;
            p->maximum=value;
        } else {
            value=md_user_namespace_into(id->user_namespace,gid,value);
            if (value==UINT32_MAX) return -EINVAL;
            if (uid) { p->uid=value; p->fixed_uid=1; } else { p->gid=value; p->fixed_gid=1; }
        }
        at=*end ? end+1 : end;
    }
    return 0;
}
int md_devpts_reconfigure(struct md_devpts *p,const char *options,const struct md_identity *id) {
    if (!id || !md_identity_capable_in(id,p->owner,CAP_SYS_ADMIN)) return -EPERM;
    struct options next;
    int r=md_mount_policy_check(&p->super_policy,md_mount_policy_flags(&p->super_policy));
    if (!r) r=parse(options,id,&next);
    if (r) return r;
    /* Remount changes future slaves and the existing ptmx mode, not the
     * attributes of already allocated slave terminals. */
    struct settings s;
    if ((r=lock(p))) return r;
    if (!(r=record(p->settings,&s,sizeof(s),0))) {
        s.options=next; s.ptmx.mode=next.ptmxmode; r=record(p->settings,&s,sizeof(s),1);
    }
    return unlock(p,r);
}
struct md_user_namespace *md_devpts_owner(struct md_devpts *p) { return p->owner; }
struct md_mount_policy *md_devpts_super_policy(struct md_devpts *p) { return &p->super_policy; }
struct md_devpts *md_devpts_new(int parent,const char *options,const struct md_identity *id) {
    if (!id) { errno=EPERM; return NULL; }
    struct md_devpts *p=calloc(1,sizeof(*p)); if (!p) return NULL;
    atomic_init(&p->references,1);
    p->settings=p->root=-1;
    struct settings s={0};
    int r=parse(options,id,&s.options);
    if (r) { errno=-r; goto failed; }
    s.directory=(struct attributes){id->uid.fs,id->gid.fs,0755};
    s.ptmx=(struct attributes){id->uid.fs,id->gid.fs,s.options.ptmxmode};
    p->root=md_temporary_directory_new(parent);
    if (p->root<0) { errno=-p->root; goto failed; }
    p->settings=openat(p->root,"ptmx",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    if (p->settings<0) goto failed;
    r=record(p->settings,&s,sizeof(s),1);
    if (r) { errno=-r; goto failed; }
    p->owner=md_user_namespace_retain(id->user_namespace); return p;
failed:
    { int error=errno;
      if (p->settings>=0) close(p->settings);
      if (p->root>=0) md_temporary_directory_release(p->root);
      free(p); errno=error; return NULL; }
}
struct md_devpts *md_devpts_import(int root) {
    int r=md_temporary_directory_check(root);
    if (r) { errno=-r; return NULL; }
    struct md_devpts *p=calloc(1,sizeof(*p));
    if (!p) return NULL;
    atomic_init(&p->references,1);
    p->root=fcntl(root,F_DUPFD_CLOEXEC,3);
    p->settings=p->root<0 ? -1 : openat(root,"ptmx",O_RDWR|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    struct stat st;
    if (p->settings<0 || fstat(p->settings,&st)) r=-errno;
    else if (!S_ISREG(st.st_mode) || st.st_size!=(off_t)sizeof(struct settings)) r=-EPROTO;
    if (r) { md_devpts_release(p); errno=-r; return NULL; }
    return p;
}
int md_devpts_root(struct md_devpts *p) { return p->root; }
struct md_devpts *md_devpts_retain(struct md_devpts *p) {
    if (p) atomic_fetch_add_explicit(&p->references,1,memory_order_relaxed);
    return p;
}
void md_devpts_release(struct md_devpts *p) {
    if (!p || atomic_fetch_sub_explicit(&p->references,1,memory_order_acq_rel)!=1) return;
    md_user_namespace_release(p->owner); md_mount_policy_close(&p->super_policy);
    if (p->settings>=0) close(p->settings);
    if (p->root>=0) md_temporary_directory_release(p->root);
    free(p);
}
static int attributes(struct md_devpts *p,const struct stat *st,struct attributes *a,int set) {
    if (S_ISDIR(st->st_mode) || md_pty_master(st)) {
        struct settings s;
        int r=record(p->settings,&s,sizeof(s),0);
        if (r) return r;
        struct attributes *target=S_ISDIR(st->st_mode) ? &s.directory : &s.ptmx;
        if (!set) { *a=*target; return 0; }
        *target=*a; return record(p->settings,&s,sizeof(s),1);
    }
    unsigned number;
    if (!md_pty_slave(st,&number)) return -ENOENT;
    char name[32]; snprintf(name,sizeof(name),"%u",number);
    int fd=openat(p->root,name,(set ? O_RDWR : O_RDONLY)|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -errno;
    struct entry e;
    int r=record(fd,&e,sizeof(e),0);
    if (!r && (e.device!=st->st_dev || e.inode!=st->st_ino)) r=-ENOENT;
    if (!r && set) { e.attributes=*a; r=record(fd,&e,sizeof(e),1); }
    if (!r && !set) *a=e.attributes;
    close(fd); return r;
}
int md_devpts_name(struct md_devpts *p,int fd,char *name,size_t size) {
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    struct attributes a; unsigned number;
    int n=S_ISDIR(st.st_mode) ? snprintf(name,size,".") : md_pty_master(&st) ? snprintf(name,size,"ptmx")
        : md_pty_slave(&st,&number) && !attributes(p,&st,&a,0) ? snprintf(name,size,"%u",number) : -1;
    return n<0 ? -ENOENT : (size_t)n>=size ? -ENAMETOOLONG : 0;
}
int md_devpts_project(struct md_devpts *p,struct stat *st) {
    if (!p) return -EINVAL;
    struct attributes a; int r=attributes(p,st,&a,0); if (r) return r;
    st->st_mode=(st->st_mode&S_IFMT)|a.mode; st->st_uid=a.uid; st->st_gid=a.gid; return 0;
}
static int terminal_stat(struct md_devpts *p,int fd,struct stat *st) {
    return fstat(fd,st) ? -errno : md_devpts_project(p,st);
}
int md_devpts_access(struct md_devpts *p,int fd,int mode,const struct md_identity *id) {
    struct stat st; int r=terminal_stat(p,fd,&st); return r ? r : md_file_permissions(&st,mode,id);
}
/* Directory enumeration observes a name; traversal must stat the actual
 * pin. In both cases an index alone never proves slave membership. */
static int lookup(struct md_devpts *p,const char *name,struct stat *st,int *pin) {
    int directory=!strcmp(name,".") || !strcmp(name,"..");
    int slave=!directory && strcmp(name,"ptmx");
    char path[64];
    if (slave) {
        size_t n=strspn(name,"0123456789");
        if (!n || n>10 || name[n] || (n>1 && name[0]=='0')) return -ENOENT;
        snprintf(path,sizeof(path),"/dev/pts/%s",name);
    }
    int dir=directory ? p->root : AT_FDCWD;
    const char *target=directory ? "." : slave ? path : "/dev/ptmx";
    if (pin) {
        int flags=directory ? O_DIRECTORY : slave ? O_NOFOLLOW : 0;
        *pin=openat(dir,target,O_PATH|O_CLOEXEC|flags);
        if (*pin<0) return -errno;
        if (fstat(*pin,st)) return -errno;
    } else if (fstatat(dir,target,st,slave ? AT_SYMLINK_NOFOLLOW : 0)) return -errno;
    struct attributes a;
    return slave ? attributes(p,st,&a,0) : 0;
}
int md_devpts_step(struct md_devpts *p,const char *name,struct stat *st) {
    int fd=-1;
    int r=lookup(p,name,st,&fd);
    if (r && fd>=0) close(fd);
    return r ? r : fd;
}
static int publish_slave(struct md_devpts *p,unsigned number,const struct stat *st,struct attributes a) {
    char name[32]; snprintf(name,sizeof(name),"%u",number);
    int r=lock(p); if (r) return r;
    /* Directory readers never see a partially initialized membership record.
     * The private staging slot can be reused even after a writer exits. */
    int fd=openat(p->root,".pending",O_CREAT|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return unlock(p,-errno);
    struct entry e={st->st_dev,st->st_ino,a};
    r=record(fd,&e,sizeof(e),1);
    if (!r && renameat(p->root,".pending",p->root,name)) r=-errno;
    close(fd); return unlock(p,r);
}
int md_devpts_inherit_terminal(struct md_devpts *p,int fd,uid_t uid,gid_t gid) {
    struct stat st,named;
    unsigned number;
    if (fstat(fd,&st)) return errno==EBADF ? 0 : -errno;
    if (!md_pty_slave(&st,&number)) return 0;
    char path[64]; snprintf(path,sizeof(path),"/dev/pts/%u",number);
    if (stat(path,&named)) return errno==ENOENT ? 0 : -errno;
    if (st.st_dev!=named.st_dev || st.st_ino!=named.st_ino) return 0;
    return publish_slave(p,number,&st,(struct attributes){uid,gid,st.st_mode&0777});
}
int md_devpts_open(struct md_devpts *p,int fd,const struct stat *physical,int flags,
        const struct md_identity *id,int native_plan,struct md_open_completion *completion) {
    /* A slave already has a stable endpoint. Master allocation must publish
     * membership, and append may require more than a single caller open. */
    if (native_plan && ((flags&(O_PATH|O_APPEND)) || !md_pty_slave(physical,NULL))) return MD_OPEN_PLAN_DECLINED;
    struct stat st=*physical;
    int r=md_devpts_project(p,&st); if (r) return r;
    if (!(flags&O_PATH)) {
        r=md_file_permissions(&st,(flags&MD_O_ACCMODE)==O_RDWR ? R_OK|W_OK : (flags&MD_O_ACCMODE)==O_WRONLY ? W_OK : R_OK,id);
        if (r) return r;
        if (native_plan) return md_open_plan_pin(fd,physical,completion);
        if (md_pty_slave(&st,NULL) && md_open_pty_in_caller(flags))
            return md_open_caller_pin(fd,st.st_mode,completion);
    }
    char path[64]; md_descriptor_path(path,0,fd);
    int opened=open(path,md_open_endpoint_flags(flags)|O_CLOEXEC);
    if (opened<0) return -errno;
    if (!(flags&O_PATH) && md_pty_master(&st)) {
        unsigned number;
        if (ioctl(opened,TIOCGPTN,&number)) { r=-errno; goto failed; }
        /* devpts max bounds the allocated index. Native numbering deliberately
         * remains shared with the host; never publish an out-of-range PTY. */
        struct settings s;
        if ((r=record(p->settings,&s,sizeof(s),0))) goto failed;
        if (number>=s.options.maximum) { r=-ENOSPC; goto failed; }
        snprintf(path,sizeof(path),"/dev/pts/%u",number);
        struct stat slave;
        if (stat(path,&slave)) { r=-errno; goto failed; }
        r=publish_slave(p,number,&slave,(struct attributes){s.options.fixed_uid ? s.options.uid : id->uid.fs,
            s.options.fixed_gid ? s.options.gid : id->gid.fs,s.options.mode});
        if (r) goto failed;
    }
    return opened;
failed:
    close(opened); return r;
}
static int chmod_locked(struct md_devpts *p,int fd,mode_t mode,const struct md_identity *id) {
    struct stat st; int r=terminal_stat(p,fd,&st); if (r) return r;
    if (id->uid.fs!=st.st_uid && !md_identity_file_capable(id,st.st_uid,st.st_gid,CAP_FOWNER)) return -EPERM;
    if (!md_identity_in_group(id,st.st_gid)
            && !md_identity_file_capable(id,st.st_uid,st.st_gid,CAP_FSETID)) mode&=~S_ISGID;
    return attributes(p,&st,&(struct attributes){st.st_uid,st.st_gid,mode&07777},1);
}
static int chown_locked(struct md_devpts *p,int fd,uint32_t uid,uint32_t gid,const struct md_identity *id) {
    struct stat st; int r=terminal_stat(p,fd,&st); if (r) return r;
    if (uid==UINT32_MAX) uid=st.st_uid;
    if (gid==UINT32_MAX) gid=st.st_gid;
    if (!md_identity_file_capable(id,st.st_uid,st.st_gid,CAP_CHOWN)
            && !(id->uid.fs==st.st_uid && uid==st.st_uid && (gid==st.st_gid || md_identity_in_group(id,gid)))) return -EPERM;
    return attributes(p,&st,&(struct attributes){uid,gid,st.st_mode&07777},1);
}
int md_devpts_chmod(struct md_devpts *p,int fd,mode_t mode,const struct md_identity *id) {
    if (!id) return -EINVAL;
    int r=lock(p); return r ? r : unlock(p,chmod_locked(p,fd,mode,id));
}
int md_devpts_chown(struct md_devpts *p,int fd,uint32_t uid,uint32_t gid,const struct md_identity *id) {
    if (!id) return -EINVAL;
    int r=lock(p); return r ? r : unlock(p,chown_locked(p,fd,uid,gid,id));
}
ssize_t md_devpts_getdents(struct md_devpts *p,int fd,void *data,size_t capacity) {
    for (;;) {
        ssize_t n=syscall(SYS_getdents64,fd,data,capacity); if (n<=0) return n<0 ? -errno : 0;
        size_t read=0,written=0;
        while (read<(size_t)n) {
            struct md_directory_entry entry;
            if (!md_directory_record_read((char *)data+read,(size_t)n-read,&entry)) return -EIO;
            size_t size=entry.size;
            struct stat st;
            int r=lookup(p,(char *)data+read+offsetof(struct md_directory_entry,name),&st,NULL);
            if (!r) {
                entry.inode=st.st_ino; entry.type=md_directory_record_type(st.st_mode);
                memcpy((char *)data+read,&entry,offsetof(struct md_directory_entry,name));
                if (written!=read) memmove((char *)data+written,(char *)data+read,size);
                written+=size;
            }
            else if (r!=-ENOENT) return r;
            read+=size;
        }
        if (written) return (ssize_t)written;
    }
}
