#define _GNU_SOURCE
#include "host_open.h"
#include "linux_abi.h"
#include "inode_native.h"
#include "private_tree.h"
#include "hex_id.h"
#include "posix_acl.h"
#include "file_capability.h"
#include <endian.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

enum { METADATA_MAGIC=0x32464c53, METADATA_MODE=01700 };
/* The second payload is the file capability on disk. A removed directory
 * exists only through its live FDs and can have a default ACL instead. */
struct metadata { uint32_t magic,uid,gid,mode,acl,extra; unsigned char data[]; };
static unsigned extra_type(const struct stat *st) {
    return S_ISDIR(st->st_mode) ? MD_ACL_DEFAULT : MDI_FILE_CAPABILITY;
}
static int attribute_valid(unsigned type,const void *data,size_t size) {
    return type==MDI_FILE_CAPABILITY ? size<=MD_FILE_CAPABILITY_MAX && md_file_capability_valid(data,size)
        : size<=MD_ACL_MAX && md_acl_valid(data,size);
}
_Static_assert(sizeof(struct metadata)==24,"native leaf metadata layout");
int mdi_native_private_attribute(const char *name) { return !strncmp(name,"user.shroot.",12); }
int mdi_native_eligible(uint64_t owner,uint32_t uid,uint32_t gid,mode_t mode) {
    if ((mode&~0777) || (mode&0600)!=0600) return 0;
    if (!uid && !gid) return 1;
    return mdi_owner_pair(uid,gid)==owner && (mode|S_ISVTX)!=METADATA_MODE;
}
static int record_mode(const struct stat *st) {
    return S_ISDIR(st->st_mode) || (st->st_mode&07777)==METADATA_MODE;
}
static mode_t direct_mode(uint32_t uid,uint32_t gid,mode_t mode) {
    return mode|((uid || gid) ? S_ISVTX : 0);
}
int mdi_native_direct(uint64_t owner,uint32_t uid,uint32_t gid,mode_t mode,mode_t physical) {
    return mdi_native_eligible(owner,uid,gid,mode) && direct_mode(uid,gid,mode)==(physical&07777);
}
static int valid_name(const char *name) {
    return name && *name && strcmp(name,".") && strcmp(name,"..") && !strchr(name,'/');
}
int mdi_native_backing_valid(const char *backing) {
    if (!md_hex_id_field(backing)) return 0;
    const char *p=backing+32;
    while (*p) {
        if (*p++!='/') return 0;
        size_t n=strcspn(p,"/");
        if (!n || (size_t)(p-backing)+n>NAME_MAX+33 ||
                (p[0]=='.' && (n==1 || (n==2 && p[1]=='.')))) return 0;
        p+=n;
    }
    return 1;
}
int mdi_native_child(char *out,size_t capacity,const char *parent,const char *name) {
    size_t prefix=strlen(parent),length=strlen(name);
    if (prefix+length+1>=capacity) return -ENAMETOOLONG;
    memcpy(out,parent,prefix); out[prefix]='/'; memcpy(out+prefix+1,name,length+1);
    return 0;
}
static int native_path(char path[NAME_MAX+34],const char *parent,const char **name) {
    if (!valid_name(*name)) return -EINVAL;
    if (!parent) return 0;
    if (!mdi_native_backing_valid(parent)) return -EINVAL;
    int r=mdi_native_child(path,NAME_MAX+34,parent,*name);
    if (!r) *name=path;
    return r;
}
int mdi_native_mknod_in(uint64_t owner,int directory,const char *parent,const char *name,uint32_t uid,uint32_t gid,mode_t mode) {
    if (!mdi_native_eligible(owner,uid,gid,mode)) return -EOPNOTSUPP;
    char path[NAME_MAX+34];
    int r=native_path(path,parent,&name);
    if (r) return r;
    if (mknodat(directory,name,S_IFREG|direct_mode(uid,gid,mode),0)) {
        int error=errno;
        return error==EPERM || error==EACCES || error==ENOSYS || error==EOPNOTSUPP
            ? -EOPNOTSUPP : -error;
    }
    return 0;
}
int mdi_native_pin_create(uint64_t owner,int directory,const char *name,uint32_t uid,uint32_t gid,mode_t mode) {
    int r=mdi_native_mknod_in(owner,directory,NULL,name,uid,gid,mode);
    if (r) return r;
    int pin=openat(directory,name,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin>=0) return pin;
    int error=errno;
    if (unlinkat(directory,name,0)) return -errno;
    return -error;
}
int mdi_native_create_in(uint64_t owner,int directory,const char *parent,const char *name,int flags,uint32_t uid,uint32_t gid,mode_t mode) {
    if (!mdi_native_eligible(owner,uid,gid,mode)) return -EOPNOTSUPP;
    if (flags&~(MD_O_ACCMODE|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|O_APPEND|O_SYNC|O_DSYNC|O_DIRECT|O_NOATIME|MD_O_LARGEFILE)
            || (flags&MD_O_ACCMODE)==MD_O_ACCMODE) return -EINVAL;
    char path[NAME_MAX+34];
    int r=native_path(path,parent,&name);
    if (r) return r;
    /* Exclusive creation already rejects a final symlink. NOFOLLOW is
     * observable through F_GETFL and belongs to the caller. */
    int fd=openat(directory,name,flags|O_CREAT|O_EXCL|O_CLOEXEC,direct_mode(uid,gid,mode));
    return fd<0 ? -errno : fd;
}
int mdi_native_create(uint64_t owner,int directory,const char *name,int flags,uint32_t uid,uint32_t gid,mode_t mode) {
    return mdi_native_create_in(owner,directory,NULL,name,flags,uid,gid,mode);
}

static int change_mode(int fd,mode_t mode) {
    if (!fchmod(fd,mode)) return 0;
    if (errno!=EBADF) return -errno;
    char path[64]; md_descriptor_path(path,0,fd);
    return chmod(path,mode) ? -errno : 0;
}
struct metadata_path { const char *name; bool proc_slot; };
static ssize_t get(int fd,const struct metadata_path *path,void *record,size_t size) {
    ssize_t n;
    if (path && path->proc_slot) {
        /* Only the authenticated, turn-held proc link names the live slot.
         * Follow it with the kernel's access checks, never its readlink text. */
        if (!path->name || !*path->name) return -EXDEV;
        n=getxattr(path->name,MDI_NATIVE_METADATA,record,size);
        if (n<0 && (errno==ENOSYS || errno==EOPNOTSUPP || errno==ENODATA)) return -EXDEV;
    } else if (path) n=lgetxattr(path->name,MDI_NATIVE_METADATA,record,size);
    else {
        n=fgetxattr(fd,MDI_NATIVE_METADATA,record,size);
        if (n<0 && errno==EBADF) {
            char proc[64]; md_descriptor_path(proc,0,fd); n=getxattr(proc,MDI_NATIVE_METADATA,record,size);
        }
    }
    return n<0 ? -errno : n;
}
static size_t bytes(const struct metadata *record) {
    return sizeof(*record)+(size_t)le32toh(record->acl)+le32toh(record->extra);
}
static int set(int fd,const struct metadata *record) {
    int r=fsetxattr(fd,MDI_NATIVE_METADATA,record,bytes(record),0);
    if (r && errno==EBADF) {
        char path[64]; md_descriptor_path(path,0,fd); r=setxattr(path,MDI_NATIVE_METADATA,record,bytes(record),0);
    }
    return r ? -errno : 0;
}
static int sync_metadata(int fd) {
    if (!fsync(fd)) return 0;
    if (errno!=EBADF) return -errno;
    char path[64]; md_descriptor_path(path,0,fd);
    int copy=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (copy<0) return -errno;
    int r=fsync(copy) ? -errno : 0;
    close(copy); return r;
}
struct metadata_buffer {
    struct metadata *record;
    _Alignas(struct metadata) unsigned char local[256];
};
static void release(struct metadata_buffer *buffer) {
    if ((void *)buffer->record!=buffer->local) free(buffer->record);
}
int mdi_native_prepare(int objects,const char *name,int flags,uint32_t uid,uint32_t gid,mode_t mode,
        const void *access,size_t size,bool persistent) {
    if (uid==UINT32_MAX || gid==UINT32_MAX || (mode&~07777)
            || (size && !attribute_valid(MD_ACL_ACCESS,access,size))) return -EINVAL;
    if (size>65536-sizeof(struct metadata)) return -E2BIG;
    int fd=mdi_native_create(0,objects,name,flags,0,0,0600);
    if (fd<0) return fd;
    struct metadata_buffer buffer;
    size_t length=sizeof(struct metadata)+size;
    buffer.record=length<=sizeof(buffer.local) ? (void *)buffer.local : malloc(length);
    int r=buffer.record ? change_mode(fd,METADATA_MODE) : -ENOMEM;
    if (!r) {
        *buffer.record=(struct metadata){.magic=htole32(METADATA_MAGIC),.uid=htole32(uid),
            .gid=htole32(gid),.mode=htole32(mode),.acl=htole32(size)};
        if (size) memcpy(buffer.record->data,access,size);
        r=set(fd,buffer.record);
    }
    release(&buffer);
    /* A crash before publication leaves only an untracked staging backing.
     * After publication, both selector and complete metadata are durable. */
    if (!r && persistent) r=sync_metadata(fd);
    if (r) md_discard_open_file(objects,name,fd);
    return r ? r : fd;
}
int mdi_native_import_file(uint64_t owner,int directory,const char *name,
        uint32_t uid,uint32_t gid,mode_t mode,bool masked) {
    if (!mdi_native_eligible(owner,uid,gid,mode))
        return mdi_native_prepare(directory,name,O_RDWR,uid,gid,mode,NULL,0,false);
    int fd=mdi_native_create(owner,directory,name,O_RDWR,uid,gid,mode);
    if (fd<0 || !masked) return fd;
    int r=change_mode(fd,direct_mode(uid,gid,mode));
    if (r) md_discard_open_file(directory,name,fd);
    return r ? r : fd;
}
int mdi_native_import_directory(int directory,const char *name,mode_t mode) {
    return mkdirat(directory,name,0700) || fchmodat(directory,name,mode,0) ? -errno : 0;
}
static int valid_physical(const struct stat *st) {
    if (S_ISDIR(st->st_mode) && !st->st_nlink) return 0;
    if (!S_ISREG(st->st_mode) || st->st_nlink>1) return -EINVAL;
    mode_t mode=st->st_mode&07777;
    return mode==METADATA_MODE || mdi_native_eligible(0,0,0,mode&~S_ISVTX) ? 0 : -EIO;
}
static int physical(int fd,struct stat *st) {
    return fstat(fd,st) ? -errno : valid_physical(st);
}
static int load(uint64_t owner,int fd,const struct metadata_path *path,const struct stat *st,struct metadata_buffer *buffer) {
    buffer->record=(void *)buffer->local;
    struct metadata *p=buffer->record;
    if (!record_mode(st)) {
        uint64_t id=st->st_mode&S_ISVTX ? owner : 0;
        if (!id && (st->st_mode&S_ISVTX)) return -EIO;
        *p=(struct metadata){.magic=htole32(METADATA_MAGIC),.uid=htole32(id>>32),
            .gid=htole32((uint32_t)id),.mode=htole32(st->st_mode&0777)};
        return 0;
    }
    /* The complete xattr is one atomic observation. Common ownership/mode and
     * small ACL records need neither a size query nor a heap allocation. */
    ssize_t size=get(fd,path,p,sizeof(buffer->local));
    /* A removed directory has no name to promote. Only this live inode
     * can retain later changes; until then the tree's original owner applies. */
    if (size==-ENODATA && S_ISDIR(st->st_mode)) {
        *p=(struct metadata){.magic=htole32(METADATA_MAGIC),.uid=htole32(owner>>32),
            .gid=htole32((uint32_t)owner),.mode=htole32(st->st_mode&0777)};
        return 0;
    }
    if (size==-ERANGE) {
        size=get(fd,path,NULL,0);
        if (size>0 && size<=65536) {
            p=malloc((size_t)size);
            if (!p) return -ENOMEM;
            buffer->record=p;
            size=get(fd,path,p,(size_t)size);
        }
    }
    int r=0;
    if (size<(ssize_t)sizeof(*p) || size>65536)
        r=size<0 && size!=-ENODATA ? (int)size : -EIO;
    if (!r) {
        uint32_t acl=le32toh(p->acl),extra=le32toh(p->extra);
        if (le32toh(p->magic)!=METADATA_MAGIC || le32toh(p->uid)==UINT32_MAX
                || le32toh(p->gid)==UINT32_MAX || (le32toh(p->mode)&~07777)
                || bytes(p)!=(size_t)size) r=-EIO;
        if (!r && acl && !attribute_valid(MD_ACL_ACCESS,p->data,acl)) r=-EIO;
        if (!r && extra && !attribute_valid(extra_type(st),p->data+acl,extra)) r=-EIO;
    }
    if (r) release(buffer);
    return r;
}
static int publish(uint64_t owner,int fd,const struct stat *st,const struct metadata *old,const struct metadata *next,bool persistent) {
    if (S_ISDIR(st->st_mode)) return set(fd,next);
    mode_t mode=le32toh(next->mode);
    if (!next->acl && !next->extra && mdi_native_eligible(owner,le32toh(next->uid),le32toh(next->gid),mode))
        return change_mode(fd,direct_mode(le32toh(next->uid),le32toh(next->gid),mode));
    int r=0;
    if (!record_mode(st)) {
        /* Persist the old complete state before its selector can reach disk.
         * The final xattr replacement atomically publishes mode, ACL and caps. */
        r=set(fd,old);
        if (!r && persistent) r=sync_metadata(fd);
        if (!r) r=change_mode(fd,METADATA_MODE);
    }
    return r ? r : set(fd,next);
}
static int project(uint64_t owner,int fd,const struct metadata_path *path,struct stat *st,unsigned *acl) {
    if (acl) *acl=0;
    int r=valid_physical(st);
    if (r) return r;
    if (!record_mode(st)) {
        if (!owner && (st->st_mode&S_ISVTX)) return -EIO;
        mdi_owner_project(st->st_mode&S_ISVTX ? owner : 0,st);
        st->st_mode&=~S_ISVTX;
        return 0;
    }
    struct metadata_buffer buffer;
    r=load(owner,fd,path,st,&buffer);
    if (!r) {
        const struct metadata *p=buffer.record;
        st->st_uid=le32toh(p->uid); st->st_gid=le32toh(p->gid);
        st->st_mode=(st->st_mode&S_IFMT)|le32toh(p->mode);
        if (acl && p->acl) *acl=MD_ACL_ACCESS;
        if (acl && p->extra && S_ISDIR(st->st_mode)) *acl|=MD_ACL_DEFAULT;
        release(&buffer);
    }
    return r;
}
int mdi_native_project(uint64_t owner,int fd,struct stat *st,unsigned *acl) {
    return project(owner,fd,NULL,st,acl);
}
int mdi_native_project_proc(uint64_t owner,const char *proc_path,struct stat *st) {
    const struct metadata_path path={.name=proc_path,.proc_slot=true};
    return project(owner,-1,&path,st,NULL);
}
static int named_check(int objects,const char *backing,const struct stat *st) {
    struct stat check;
    if (fstatat(objects,backing,&check,AT_SYMLINK_NOFOLLOW)) return -errno;
    return check.st_dev!=st->st_dev || check.st_ino!=st->st_ino
        || check.st_mode!=st->st_mode || check.st_nlink!=st->st_nlink ? -ESTALE : 0;
}
int mdi_native_project_named(uint64_t owner,int objects,const char *backing,struct stat *st,unsigned *acl) {
    if (!record_mode(st)) return project(owner,-1,NULL,st,acl);
    /* A metadata lookup must not open the watched leaf, even with O_PATH. */
    char path[NAME_MAX+96]; struct stat logical=*st;
    int r=md_descriptor_at(path,sizeof(path),0,objects,backing);
    if (!r) r=project(owner,-1,&(struct metadata_path){.name=path},&logical,acl);
    if (!r) r=named_check(objects,backing,st);
    if (!r) *st=logical;
    return r;
}
int mdi_native_stat(uint64_t owner,int fd,struct stat *st) {
    return fstat(fd,st) ? -errno : mdi_native_project(owner,fd,st,NULL);
}
int mdi_native_setattr(uint64_t owner,int fd,const struct stat *st,uint32_t uid,uint32_t gid,mode_t mode,
        bool clear_capability,bool persistent) {
    if (uid==UINT32_MAX || gid==UINT32_MAX || (mode&~07777)) return -EINVAL;
    if (S_ISDIR(st->st_mode) && st->st_nlink)
        return mdi_native_tree_eligible(owner,S_IFDIR,uid,gid,mode) ? change_mode(fd,mode) : -EOPNOTSUPP;
    int r=valid_physical(st);
    if (r) return r;
    if (!record_mode(st) && mdi_native_eligible(owner,uid,gid,mode)) {
        mode_t physical=direct_mode(uid,gid,mode);
        return physical==(st->st_mode&07777) ? 0 : change_mode(fd,physical);
    }
    struct metadata_buffer buffer;
    r=load(owner,fd,NULL,st,&buffer);
    if (r) return r;
    const struct metadata *old=buffer.record;
    bool drop=clear_capability && old->extra && S_ISREG(st->st_mode);
    if (le32toh(old->uid)==uid && le32toh(old->gid)==gid && le32toh(old->mode)==mode
            && !drop) { release(&buffer); return 0; }
    struct metadata *next=malloc(bytes(old));
    if (!next) { release(&buffer); return -ENOMEM; }
    memcpy(next,old,bytes(old)); next->uid=htole32(uid); next->gid=htole32(gid); next->mode=htole32(mode);
    if (drop) next->extra=0;
    if (next->acl) md_acl_chmod((struct md_acl *)next->data,le32toh(next->acl),mode,0);
    r=publish(owner,fd,st,old,next,persistent); free(next); release(&buffer); return r;
}
int mdi_native_metadata(uint64_t owner,int fd,uint32_t uid,uint32_t gid,mode_t mode,bool persistent) {
    struct stat st;
    return fstat(fd,&st) ? -errno : mdi_native_setattr(owner,fd,&st,uid,gid,mode,false,persistent);
}
static ssize_t attribute(int fd,const struct metadata_path *path,const struct stat *st,unsigned type,void *out,size_t capacity) {
    if (!record_mode(st) || (type!=MD_ACL_ACCESS && type!=extra_type(st))) return -ENODATA;
    struct metadata_buffer buffer;
    int r=load(0,fd,path,st,&buffer);
    if (r) return r;
    const struct metadata *p=buffer.record;
    size_t size=le32toh(type==MD_ACL_ACCESS ? p->acl : p->extra),offset=type==MD_ACL_ACCESS ? 0 : le32toh(p->acl);
    if (!size) r=-ENODATA;
    else if (capacity && (!out || capacity<size)) r=-ERANGE;
    else if (capacity) memcpy(out,p->data+offset,size);
    release(&buffer); return r ? r : (ssize_t)size;
}
ssize_t mdi_native_attribute(int fd,unsigned type,void *out,size_t capacity) {
    struct stat st;
    int r=physical(fd,&st);
    return r ? r : attribute(fd,NULL,&st,type,out,capacity);
}
int mdi_native_attributes(int fd,const struct stat *st,mdi_attribute_sink sink,void *context) {
    int r=valid_physical(st);
    if (r || !record_mode(st)) return r;
    struct metadata_buffer buffer;
    r=load(0,fd,NULL,st,&buffer);
    if (r) return r;
    const struct metadata *p=buffer.record;
    size_t acl=le32toh(p->acl),extra=le32toh(p->extra);
    if (acl) r=sink(context,MD_ACL_ACCESS,p->data,acl);
    if (!r && extra) r=sink(context,extra_type(st),p->data+acl,extra);
    release(&buffer);
    return r;
}
ssize_t mdi_native_attribute_named(int objects,const char *backing,const struct stat *st,
        unsigned type,void *out,size_t capacity) {
    int r=valid_physical(st);
    if (r || !record_mode(st)) return r ? r : -ENODATA;
    char path[NAME_MAX+96];
    r=md_descriptor_at(path,sizeof(path),0,objects,backing);
    if (r) return r;
    ssize_t n=attribute(-1,&(struct metadata_path){.name=path},st,type,out,capacity);
    r=named_check(objects,backing,st);
    return r ? r : n;
}
int mdi_native_attribute_set(uint64_t owner,int fd,const struct stat *st,unsigned type,const void *value,size_t size,mode_t mode,bool persistent) {
    if ((!value && size) || (mode&~07777)) return -EINVAL;
    bool access=type==MD_ACL_ACCESS;
    if (!access && type!=extra_type(st)) return -EINVAL;
    if (value && !attribute_valid(type,value,size)) return -EINVAL;
    int r=valid_physical(st);
    if (r) return r;
    struct metadata_buffer buffer;
    r=load(owner,fd,NULL,st,&buffer);
    if (r) return r;
    const struct metadata *old=buffer.record;
    size_t acl=access ? size : le32toh(old->acl),extra=access ? le32toh(old->extra) : size;
    if (acl+extra>65536-sizeof(*old)) { release(&buffer); return -E2BIG; }
    struct metadata *next=malloc(sizeof(*next)+acl+extra);
    if (!next) { release(&buffer); return -ENOMEM; }
    *next=*old; next->acl=htole32(acl); next->extra=htole32(extra); next->mode=htole32(mode);
    if (acl) memcpy(next->data,access ? value : old->data,acl);
    if (extra) memcpy(next->data+acl,access ? old->data+le32toh(old->acl) : value,extra);
    r=bytes(old)==bytes(next) && !memcmp(old,next,bytes(old)) ? 0 : publish(owner,fd,st,old,next,persistent);
    free(next); release(&buffer); return r;
}
