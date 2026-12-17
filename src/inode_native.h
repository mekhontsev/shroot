#ifndef MD_INODE_NATIVE_H
#define MD_INODE_NATIVE_H
#include "inode_xattr.h"
#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Native leaves belong to an admitted private directory, never an arbitrary
 * host bind. Callers own namespace locking, permissions and watch publication.
 * Regular root-owned files use their native mode without an attribute lookup.
 * A sticky physical mode selects the private metadata record; guest sticky and
 * set-ID bits are values in that record, never kernel privileges. */
#define MDI_NATIVE_METADATA "user.shroot.metadata"
int mdi_native_private_attribute(const char *);
int mdi_native_eligible(uint32_t uid, uint32_t gid, mode_t mode);
/* The process umask is zero; mode already includes the guest creation mask.
 * Ineligible requests have no side effects and use the catalogue allocator. */
int mdi_native_create(int directory, const char *name, int flags,
        uint32_t uid, uint32_t gid, mode_t mode);
int mdi_native_create_in(int objects,const char *parent,const char *name,int flags,
        uint32_t uid,uint32_t gid,mode_t mode);
/* Unpublished ordinary regular file, without a data-open effect. Returns an
 * owned O_PATH pin; EOPNOTSUPP leaves no name and permits prepare/open fallback. */
int mdi_native_pin_create(int directory,const char *name,uint32_t uid,uint32_t gid,mode_t mode);
int mdi_native_mknod_in(int directory,const char *parent,const char *name,uint32_t uid,uint32_t gid,mode_t mode);
/* Prepare exceptional metadata under a private, unpublished staging name.
 * The caller publishes by rename only after this succeeds. Persistent storage
 * requires ordered disk publication; temporary stores retain live ordering
 * without flushing their disposable backing filesystem. */
int mdi_native_prepare(int objects,const char *name,int flags,
        uint32_t uid,uint32_t gid,mode_t mode,bool persistent);
/* Borrow a validated leaf FD, including O_PATH and unlinked descriptions. */
int mdi_native_stat(int fd, struct stat *);
/* Fresh fstat observation of the same retained FD, under the store owner.
 * Reads mutable metadata without a second fstat or pathname resolution. */
int mdi_native_project(int fd, struct stat *, unsigned *acl);
/* Authenticated kernel proc link, not its target spelling. Caller holds the
 * file-table turn through the last metadata read. */
int mdi_native_project_proc(const char *proc_path,struct stat *);
int mdi_native_project_named(int objects,const char *backing,struct stat *,unsigned *acl);
int mdi_native_metadata(int fd, uint32_t uid, uint32_t gid, mode_t mode,bool persistent);
/* Mutations below consume the physical fstat from selecting this exact FD,
 * not the mode projected into the guest. The caller retains the pin. */
int mdi_native_setattr(int fd,const struct stat *,uint32_t uid,uint32_t gid,mode_t mode,
        bool clear_capability,bool persistent);
ssize_t mdi_native_attribute(int fd, int capability, void *, size_t);
int mdi_native_attributes(int fd,const struct stat *,mdi_attribute_sink,void *);
ssize_t mdi_native_attribute_named(int objects,const char *backing,const struct stat *,int capability,void *,size_t);
int mdi_native_attribute_set(int fd,const struct stat *,int capability,const void *,size_t,mode_t,bool persistent);
#endif
