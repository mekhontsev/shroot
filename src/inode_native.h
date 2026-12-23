#ifndef MD_INODE_NATIVE_H
#define MD_INODE_NATIVE_H
#include "inode_xattr.h"
#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Native leaves belong to an admitted private directory, never an arbitrary
 * host bind. Callers own namespace locking, permissions and watch publication.
 * Regular domain-owned files use their native mode without an attribute lookup.
 * The physical sticky bit selects another implicit owner, except that 01700
 * selects explicit metadata. Guest sticky and set-ID bits are never granted
 * to the underlying file. */
#define MDI_NATIVE_METADATA "user.shroot.metadata"
/* Catalogue permissions are logical. Keep only the access needed to use
 * the physical file, never granting host set-ID or group/other access. */
static inline mode_t mdi_catalogue_file_mode(mode_t mode) {
    return 0600 | ((mode&0111) ? 0100 : 0);
}
/* An implicit owner is a complete pair. Neither field alone identifies it. */
static inline uint64_t mdi_owner_pair(uint32_t uid,uint32_t gid) {
    return (uint64_t)uid<<32 | gid;
}
static inline void mdi_owner_project(uint64_t owner,struct stat *st) {
    st->st_uid=(uint32_t)(owner>>32);
    st->st_gid=(uint32_t)owner;
}
static inline int mdi_native_kind(mode_t kind) {
    return kind==S_IFREG || kind==S_IFDIR || kind==S_IFLNK;
}
static inline int mdi_native_tree_mode(mode_t kind,mode_t mode) {
    return kind==S_IFDIR ? (mode&0700)==0700 && !(mode&~0777) : kind==S_IFLNK && mode==0777;
}
static inline int mdi_native_tree_eligible(uint64_t owner,mode_t kind,uint32_t uid,uint32_t gid,mode_t mode) {
    return mdi_owner_pair(uid,gid)==owner && mdi_native_tree_mode(kind,mode);
}
int mdi_native_private_attribute(const char *);
/* A backing is one object ID and zero or more validated native components. */
int mdi_native_backing_valid(const char *backing);
int mdi_native_child(char *out,size_t capacity,const char *backing,const char *name);
int mdi_native_eligible(uint64_t owner,uint32_t uid, uint32_t gid, mode_t mode);
/* No previously stored metadata record may become authoritative again. */
int mdi_native_direct(uint64_t owner,uint32_t uid,uint32_t gid,mode_t mode,mode_t physical);
/* The process umask is zero; mode already includes the guest creation mask.
 * Ineligible requests have no side effects and use the catalogue allocator. */
int mdi_native_create(uint64_t owner,int directory, const char *name, int flags,
        uint32_t uid, uint32_t gid, mode_t mode);
int mdi_native_create_in(uint64_t owner,int objects,const char *parent,const char *name,int flags,
        uint32_t uid,uint32_t gid,mode_t mode);
/* Unpublished ordinary regular file, without a data-open effect. Returns an
 * owned O_PATH pin; EOPNOTSUPP leaves no name and permits prepare/open fallback. */
int mdi_native_pin_create(uint64_t owner,int directory,const char *name,uint32_t uid,uint32_t gid,mode_t mode);
int mdi_native_mknod_in(uint64_t owner,int directory,const char *parent,const char *name,uint32_t uid,uint32_t gid,mode_t mode);
/* Prepare exceptional metadata under a private, unpublished staging name.
 * The caller publishes by rename only after this succeeds. Persistent storage
 * requires ordered disk publication; temporary stores retain live ordering
 * without flushing their disposable backing filesystem. */
int mdi_native_prepare(int objects,const char *name,int flags,
        uint32_t uid,uint32_t gid,mode_t mode,const void *access,size_t size,bool persistent);
/* Importers publish only after filling and syncing the entire staged tree.
 * The offline directory importer may inherit a nonzero process umask. */
int mdi_native_import_file(uint64_t owner,int directory,const char *name,
        uint32_t uid,uint32_t gid,mode_t mode,bool masked);
int mdi_native_import_directory(int directory,const char *name,mode_t mode);
/* Borrow a validated leaf FD, including O_PATH and unlinked descriptions. */
int mdi_native_stat(uint64_t owner,int fd, struct stat *);
/* Fresh fstat observation of the same retained FD, under the store owner.
 * Reads mutable metadata without a second fstat or pathname resolution. */
int mdi_native_project(uint64_t owner,int fd, struct stat *, unsigned *acl);
/* Authenticated kernel proc link, not its target spelling. Caller holds the
 * file-table turn through the last metadata read. */
int mdi_native_project_proc(uint64_t owner,const char *proc_path,struct stat *);
int mdi_native_project_named(uint64_t owner,int objects,const char *backing,struct stat *,unsigned *acl);
int mdi_native_metadata(uint64_t owner,int fd, uint32_t uid, uint32_t gid, mode_t mode,bool persistent);
/* Mutations below consume the physical fstat from selecting this exact FD,
 * not the mode projected into the guest. The caller retains the pin. */
int mdi_native_setattr(uint64_t owner,int fd,const struct stat *,uint32_t uid,uint32_t gid,mode_t mode,
        bool clear_capability,bool persistent);
ssize_t mdi_native_attribute(int fd,unsigned type,void *,size_t);
int mdi_native_attributes(int fd,const struct stat *,mdi_attribute_sink,void *);
ssize_t mdi_native_attribute_named(int objects,const char *backing,const struct stat *,unsigned type,void *,size_t);
int mdi_native_attribute_set(uint64_t owner,int fd,const struct stat *,unsigned type,const void *,size_t,mode_t,bool persistent);
#endif
