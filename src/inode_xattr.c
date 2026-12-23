#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_xattr.h"
#include "inode_native.h"
#include "inode_leaf.h"
#include "inode_overlay.h"
#include "fs_operation.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/xattr.h>
#include <unistd.h>

static const char *const controls[]={"user.overlay.whiteout","user.overlay.opaque",
    "trusted.overlay.whiteout","trusted.overlay.opaque"};
int mdi_overlay_attribute(const char *name) {
    for (unsigned i=0;i<sizeof(controls)/sizeof(*controls);++i)
        if (!strcmp(name,controls[i])) return (int)i+1;
    return 0;
}
int mdi_overlay_private_attribute(const char *name) {
    return !strncmp(name,"user.overlay.",13) || !strncmp(name,"trusted.overlay.",16);
}
static void native_control(int key,char name[32]) {
    snprintf(name,32,"user.shroot.overlay.%d",key);
}
/* Only regular leaves carry overlay controls through native publication.
 * A directory with virtual metadata is itself a catalogue anchor. */
static int native_controls(const struct mdi_node *node) {
    return node->native && node->kind==S_IFREG;
}
int mdi_xattr_virtual(const char *name) {
    return mdi_overlay_attribute(name) || !strncmp(name,"trusted.",8)
        || mdi_native_private_attribute(name);
}
static int detached_key(struct md_inode_store *s,const struct mdi_node *node,char key[33],int create) {
    if (!node->native || node->attached || !node->descriptor) return -ENODATA;
    char path[NAME_MAX+96];
    int error=mdi_backing_path(s,node,path,sizeof(path));
    if (error) return error;
    const char *attribute="user.shroot.detached-xattrs";
    ssize_t size=getxattr(path,attribute,key,32);
    if (size<0 && errno==ENODATA && create) {
        error=mdi_random_id(key);
        if (error) return error;
        if (!setxattr(path,attribute,key,32,XATTR_CREATE)) return 0;
        if (errno!=EEXIST) return -errno;
        size=getxattr(path,attribute,key,32);
    }
    if (size<0) return -errno;
    key[32]=0;
    return size==32 && md_hex_id_field(key) ? 0 : -EIO;
}
static ssize_t virtual_get(struct md_inode_store *s,const struct mdi_node *node,const char *attribute,void *out,size_t capacity) {
    char identity[33];
    int key=native_controls(node) ? mdi_overlay_attribute(attribute) : 0;
    if (key) {
        char name[32],path[NAME_MAX+96]; native_control(key,name);
        int r=mdi_backing_path(s,node,path,sizeof(path));
        if (r) return r;
        ssize_t n=node->descriptor ? getxattr(path,name,out,capacity) : lgetxattr(path,name,out,capacity);
        return n<0 ? -errno : n;
    }
    int r=node->native ? detached_key(s,node,identity,0) : 0;
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_query_acquire(s,node->native ? MDI_DETACHED_XATTR_GET : MDI_XATTR_GET,&q);
    if (!r) r=mdi_bind_id(q,1,node->native ? identity : node->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_text(q,2,attribute,-1,SQLITE_STATIC));
    ssize_t size=0;
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) r=-ENOENT;
        else if (next!=SQLITE_ROW) r=mdi_sql_failure(next);
        else if (sqlite3_column_type(q,0)==SQLITE_NULL) r=-ENODATA;
        else {
            size=sqlite3_column_bytes(q,0);
            if (capacity && capacity<(size_t)size) r=-ERANGE;
            else if (capacity && size) memcpy(out,sqlite3_column_blob(q,0),(size_t)size);
        }
    }
    r=mdi_query_release(q,r); return r ? r : size;
}
int mdi_xattr_virtual_set(struct md_inode_store *s,const struct mdi_node *node,
        const char *name,const void *value,size_t size) {
    int key=mdi_overlay_attribute(name);
    if (!mdi_xattr_virtual(name) || strlen(name)>255 || size>MD_FS_VALUE_MAX || (!value && size)) return -EINVAL;
    if (native_controls(node) && key) {
        char attribute[32],path[NAME_MAX+96]; native_control(key,attribute);
        int r=mdi_backing_path(s,node,path,sizeof(path));
        if (r) return r;
        r=node->descriptor ? (value ? setxattr(path,attribute,value,size,0) : removexattr(path,attribute))
            : (value ? lsetxattr(path,attribute,value,size,0) : lremovexattr(path,attribute));
        return r ? -errno : 0;
    }
    char identity[33];
    int r=node->native ? detached_key(s,node,identity,1) : 0;
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_query_acquire(s,node->native ? MDI_DETACHED_XATTR_SET : MDI_XATTR_SET,&q);
    if (!r) r=mdi_bind_id(q,1,node->native ? identity : node->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_text(q,2,name,-1,SQLITE_STATIC));
    if (!r && value) r=mdi_sql_error(sqlite3_bind_blob(q,3,value,(int)size,SQLITE_STATIC));
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    return mdi_query_release(q,r);
}
int mdi_xattr_host_private(const char *name) {
    return !strcmp(name,"security.selinux") || mdi_native_private_attribute(name);
}
ssize_t mdi_xattr_native_names(const char *path,int follow,char **out) {
    *out=NULL;
    ssize_t size=follow ? listxattr(path,NULL,0) : llistxattr(path,NULL,0);
    if (size<0) return -errno;
    if (size>MD_FS_VALUE_MAX) return -E2BIG;
    if (!size) return 0;
    char *names=malloc((size_t)size);
    if (!names) return -ENOMEM;
    size=follow ? listxattr(path,names,(size_t)size) : llistxattr(path,names,(size_t)size);
    int error=size<0 ? -errno : 0;
    size_t length=0;
    for (size_t at=0;!error && at<(size_t)size;) {
        size_t n=strnlen(names+at,(size_t)size-at);
        if (n==(size_t)size-at) { error=-EIO; break; }
        if (!mdi_xattr_host_private(names+at)) {
            memmove(names+length,names+at,n+1); length+=n+1;
        }
        at+=n+1;
    }
    if (error) { free(names); return error; }
    *out=names; return (ssize_t)length;
}
ssize_t mdi_xattr_get(struct md_inode_store *s,const struct mdi_node *node,
        const char *name,void *out,size_t capacity) {
    /* Physical labels/markers never become guest values. A same-named guest
     * attribute has independent catalogue custody, including across nesting. */
    if (mdi_xattr_virtual(name)) {
        ssize_t r=virtual_get(s,node,name,out,capacity);
        if (r!=-ENOENT) return r;
        if (!mdi_overlay_attribute(name)) return -ENODATA;
    }
    if (mdi_xattr_host_private(name)) return -ENODATA;
    char target[NAME_MAX+96]; int r=mdi_backing_path(s,node,target,sizeof(target));
    if (r) return r;
    ssize_t size=node->descriptor ? getxattr(target,name,out,capacity) : lgetxattr(target,name,out,capacity);
    return size<0 ? -errno : size;
}
int mdi_xattr_virtual_copy(struct md_inode_store *target,const struct mdi_node *to,
        struct md_inode_store *source,const struct mdi_node *from,enum mdi_xattr_copy mode) {
    if (from->native) {
        if (mode!=MDI_XATTR_NEW) return -EINVAL;
        if (!native_controls(from)) return 0;
        for (int key=1;key<=4;++key) {
            ssize_t n=virtual_get(source,from,controls[key-1],NULL,0);
            if (n==-ENODATA) continue;
            if (n<0) return (int)n;
            void *value=malloc(n ? (size_t)n : 1);
            if (!value) return -ENOMEM;
            ssize_t got=virtual_get(source,from,controls[key-1],value,n ? (size_t)n : 1);
            int r=got!=n ? (got<0 ? (int)got : -ESTALE)
                : mdi_xattr_virtual_set(target,to,controls[key-1],value,(size_t)n);
            free(value); if (r) return r;
        }
        return 0;
    }
    sqlite3_stmt *q=NULL;
    int r=0;
    if (mode==MDI_XATTR_REPLACE) {
        r=mdi_query_acquire(target,MDI_XATTR_CLEAR,&q);
        if (!r) r=mdi_bind_id(q,1,to->id);
        if (!r) r=mdi_sql_error(mdi_step(target,q));
        r=mdi_query_release(q,r); q=NULL;
    }
    if (!r) r=mdi_query_acquire(source,MDI_XATTR_VALUES,&q);
    if (!r) r=mdi_bind_id(q,1,from->id);
    while (!r) {
        int next=mdi_step(source,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        const char *name=(const char *)sqlite3_column_text(q,0);
        int size=sqlite3_column_bytes(q,1);
        if (!name || !mdi_xattr_virtual(name)) { r=-EIO; break; }
        /* The writer owns the upper's whiteouts and opacity, independently
         * of the visible attributes inherited from a lower object. */
        if (mode==MDI_XATTR_COPY_UP && mdi_overlay_private_attribute(name)) continue;
        const void *value=sqlite3_column_type(q,1)==SQLITE_NULL ? NULL : size ? sqlite3_column_blob(q,1) : "";
        r=mdi_xattr_virtual_set(target,to,name,value,(size_t)size);
    }
    return mdi_query_release(q,r);
}
static int set_virtual(struct md_inode_store *s,const struct mdi_node *node,const char *name,
        const void *value,size_t size) {
    int r=mdi_xattr_virtual_set(s,node,name,value,size);
    if (r || !s->overlay || node->native) return r;
    /* Update a mapped upper in the same transaction. First copy-up instead
     * publishes the complete guest attribute set, including this change. */
    struct md_inode_store *upper;
    struct mdi_node target;
    int mapped=mdi_overlay_upper(s,node,&upper,&target);
    if (mapped<0) return mapped;
    return mapped ? mdi_xattr_virtual_set(upper,&target,name,value,size) : mdi_overlay_touch(s,node);
}
static int visible(struct md_inode_store *s,const char *name,int internal) {
    if (!strcmp(name,"security.selinux") || !strcmp(name,MD_FILE_CAPABILITY_NAME) || md_acl_kind(name)) return 0;
    if (internal) return 1;
    if (s->lifetime->filesystem_kind==MD_FILESYSTEM_OVERLAY && mdi_overlay_private_attribute(name)) return 0;
    return strncmp(name,"trusted.",8) || !s->identity || md_identity_capable_in(s->identity,NULL,CAP_SYS_ADMIN);
}
static int append(void *out,size_t capacity,size_t *length,const char *name) {
    size_t n=strlen(name)+1;
    if (*length>MD_FS_VALUE_MAX-n) return -E2BIG;
    if (out) {
        if (*length>capacity || n>capacity-*length) return -ERANGE;
        memcpy((char *)out+*length,name,n);
    }
    *length+=n; return 0;
}
ssize_t mdi_xattr_names(struct md_inode_store *s,const struct mdi_node *node,
        void *out,size_t capacity,int internal) {
    sqlite3_stmt *q=NULL;
    char identity[33];
    int detached=node->native ? detached_key(s,node,identity,0) : -ENODATA;
    int r=detached && detached!=-ENODATA ? detached : 0;
    if (!r && (!node->native || !detached))
        r=mdi_query_acquire(s,node->native ? MDI_DETACHED_XATTR_NAMES : MDI_XATTR_NAMES,&q);
    if (!r && q) r=mdi_bind_id(q,1,node->native ? identity : node->id);
    unsigned replaced=0,present=0;
    size_t length=0;
    while (!r && q) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        const char *name=(const char *)sqlite3_column_text(q,0);
        if (!name || !mdi_xattr_virtual(name)) { r=-EIO; break; }
        int key=mdi_overlay_attribute(name);
        if (key) replaced|=1U<<(key-1);
        if (sqlite3_column_int(q,1) && visible(s,name,internal)) r=append(out,capacity,&length,name);
    }
    r=mdi_query_release(q,r);
    if (!r && native_controls(node)) for (int key=1;key<=4;++key) {
        ssize_t n=virtual_get(s,node,controls[key-1],NULL,0);
        if (n>=0) present|=1U<<(key-1);
        else if (n!=-ENODATA) { r=(int)n; break; }
    }
    char target[NAME_MAX+96]; if (!r) r=mdi_backing_path(s,node,target,sizeof(target));
    char *names=NULL;
    ssize_t bytes=r ? 0 : mdi_xattr_native_names(target,!!node->descriptor,&names);
    if (bytes<0) r=(int)bytes;
    for (size_t at=0;!r && at<(size_t)bytes;) {
        const char *name=names+at; size_t n=strnlen(name,(size_t)bytes-at);
        if (n==(size_t)bytes-at) { r=-EIO; break; }
        at+=n+1;
        int key=mdi_overlay_attribute(name);
        if ((!key || !(replaced&(1U<<(key-1)))) && strncmp(name,"trusted.",8)
                && visible(s,name,internal)) r=append(out,capacity,&length,name);
    }
    free(names);
    for (unsigned i=0;!r && i<4;++i)
        if ((present&(1U<<i)) && visible(s,controls[i],internal)) r=append(out,capacity,&length,controls[i]);
    return r ? r : (ssize_t)length;
}
void md_inode_xattr_origin(struct md_inode_store *s,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output,int native_leaf) {
    int set=q->mode==MD_FS_XATTR_SET,remove=q->mode==MD_FS_XATTR_REMOVE;
    int write=set || remove,list=q->mode==MD_FS_XATTR_LIST;
    const char *name=q->path[1] ? q->path[1] : "";
    int named=q->operation==MD_FS_XATTR;
    unsigned flags=named ? q->flags&~AT_SYMLINK_NOFOLLOW : q->flags;
    int r=mdi_begin(s,0);
    if (r) { out->error=r; return; }
    struct mdi_node node;
    if (write && !named) r=mdi_mutation(s);
    if (!r && named) {
        r=mdi_walk_node(s,q->directory[0],q->path[0],
            q->flags&AT_SYMLINK_NOFOLLOW ? MDI_NOFOLLOW : MDI_FOLLOW,&node,NULL);
    } else if (!write && s->identity && !s->overlay && native_leaf) {
        struct stat st;
        /* Membership belongs to the retained pin; metadata and promotion are
         * still read in this operation. Mutations need their dentry identity. */
        r=mdi_fstat_origin(s,q->directory[0],&node,&st,1);
    } else if (!r) r=mdi_fd(s,q->directory[0],&node);
    int control=!r && write && mdi_xattr_virtual(name);
    if (!r && write) r=control ? mdi_write(s) : mdi_backing_write(s,&node);
    if (!r && !list && s->lifetime->filesystem_kind==MD_FILESYSTEM_OVERLAY && mdi_overlay_private_attribute(name))
        r=write ? -EPERM : -ENODATA;
    if (!r) r=mdi_xattr_permission(s,&node,name,list ? F_OK : write ? W_OK : R_OK);
    if (!r && !list && !strcmp(name,"security.selinux")) r=set ? -EOPNOTSUPP : -ENODATA;
    if (!r && !write && q->capacity && (!output || !output->data || output->capacity<q->capacity)) r=-ERANGE;
    void *data=q->capacity && output ? output->data : NULL;
    ssize_t result=0;
    if (!r && list) {
        char security[128]; int count=mdi_attributes(s,&node,security,sizeof(security));
        if (count<0) r=count;
        else if (q->capacity && q->capacity<(unsigned)count) r=-ERANGE;
        else {
            result=mdi_xattr_names(s,&node,data,q->capacity ? q->capacity-(unsigned)count : 0,0);
            if (result<0) r=(int)result;
            else if (result>MD_FS_VALUE_MAX-count) r=-E2BIG;
            else {
                if (data) memcpy((char *)data+result,security,(size_t)count);
                result+=count;
            }
        }
    } else if (!r && !write) {
        result=mdi_xattr_get(s,&node,name,data,q->capacity);
        if (result<0) r=(int)result;
    } else if (!r) {
        if (flags&~(XATTR_CREATE|XATTR_REPLACE)) r=-EINVAL;
        if (!r && control) {
            ssize_t size=mdi_xattr_get(s,&node,name,NULL,0);
            if (size<0 && size!=-ENODATA) r=(int)size;
            else if (size>=0 && set && (flags&XATTR_CREATE)) r=-EEXIST;
            else if (size==-ENODATA && (remove || (flags&XATTR_REPLACE))) r=-ENODATA;
            if (!r && node.native && node.attached && !(native_controls(&node) && mdi_overlay_attribute(name)))
                r=mdi_leaf_promote(s,&node);
            if (!r) r=set_virtual(s,&node,name,remove ? NULL : q->value_size ? q->value : "",q->value_size);
        } else if (!r) {
            r=mdi_copy_up(s,&node);
            char target[NAME_MAX+96]; if (!r) r=mdi_backing_path(s,&node,target,sizeof(target));
            if (!r && (node.descriptor ? (set ? setxattr(target,name,q->value,q->value_size,flags)
                    : removexattr(target,name)) : (set ? lsetxattr(target,name,q->value,q->value_size,flags)
                    : lremovexattr(target,name)))) r=-errno;
        }
        if (!r) r=mdi_event(s,NULL,&node,NULL,IN_ATTRIB,NULL);
    }
    r=mdi_commit(s,r);
    out->error=r;
    if (!r && !write) { out->position=result; out->size=q->capacity ? (size_t)result : 0; }
    else out->size=out->position=0;
}
void md_inode_xattr(struct md_inode_store *s,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    md_inode_xattr_origin(s,q,out,output,0);
}
