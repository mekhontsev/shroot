#define _GNU_SOURCE
#include "file_calls.h"
#include "namespace.h"
#include "proc_paths.h"
#include "proc_control.h"
#include "descriptor_calls.h"
#include "fd_client.h"
#include "fs_buffer.h"
#include "host_open.h"
#include "adapter_buffer.h"
#include "native_identity.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include "statx_abi.h"
#include <sys/inotify.h>
#include "namespace_internal.h"
#include "open_request.h"
#include "owner_ids.h"
#include "fs_path_call.h"

long md_file_link_result(void *out,int capacity,const void *data,size_t size) {
    if (capacity<=0) return -EINVAL;
    unsigned count=md_fs_output_capacity((unsigned)capacity,size);
    long error=md_write_memory(out,data,count);
    return error<0 ? error : (long)count;
}

static long open_extended(const struct md_fs *fs, const char *exe, const unsigned long *a) {
    struct open_how how;
    long r = md_read_struct(&how, sizeof(how), (void *)a[2], a[3]);
    if (r < 0) return r;
    r=md_open_how_validate(&how);
    if (r) return r;
    if (!how.resolve) {
        unsigned long args[6] = {a[0], a[1], how.flags, how.mode};
        return md_file_call(fs, exe, SYS_openat, args);
    }
    char path[PATH_MAX];
    r = md_read_string(path, sizeof(path), (const char *)a[1]);
    if (r < 0) return r;
    if (!*path) return -ENOENT;
    if (*path == '/' && (how.resolve & RESOLVE_BENEATH)) return -EXDEV;
    if (how.resolve & RESOLVE_CACHED) return -EAGAIN;
    /* Host mount paths keep the kernel's walk. Never apply IN_ROOT against
     * Android's root when the supplied descriptor belongs to the guest. */
    char mounted[PATH_MAX];
    md_copy(mounted, sizeof(mounted), path);
    r = md_namespace_relative_mount(fs, (int)a[0], mounted);
    if (r < 0) return r;
    if (md_fs_host_path(fs, mounted) && !(how.resolve & RESOLVE_IN_ROOT))
        return md_namespace_host_open_resolved(fs,(int)a[0],path,mounted,&how,0);
    return !fs->endpoint[0] ? -ENOTSUP : md_namespace_open_resolved(fs, (int)a[0], path, &how);
}

static long resolve_local(const struct md_fs *fs, const char *exe, int fd,
        const char *path, int mode, int empty, char *out) {
    if (!path[0] && empty) { out[0] = 0; return 0; }
    if (!fs->image && (mode&MD_PATH_FOLLOW)) {
        struct md_proc_path ref=md_proc_path(path);
        if (ref.kind==MD_PROC_EXE) {
            if (*ref.tail) return -ENOTDIR;
            path=exe;
        }
    }
    return md_fs_resolve(fs,fd,path,mode,out);
}

static long path_at(const struct md_fs *fs, const char *exe, int fd,
        uintptr_t pointer, int follow, int empty, char *out) {
    char path[PATH_MAX];
    long r = md_read_string(path, sizeof(path), (const char *)pointer);
    return r<0 ? r : resolve_local(fs,exe,fd,path,follow|MD_PATH_AT,empty,out);
}

/* Only kernel metadata needs projection. Proc and tracked descriptor owners
 * already return the observer's view. Never expose a partial native record. */
static long projected_metadata(long nr,const unsigned long *a) {
    if (nr==SYS_fchown || nr==SYS_fchownat) {
        unsigned i=nr==SYS_fchown ? 1 : 2;
        uint32_t uid=a[i],gid=a[i+1];
        long error=md_owner_ids(MD_OWNER_CANONICAL,&uid,&gid);
        if (error) return error;
        return nr==SYS_fchown ? RAW3(fchown,a[0],uid,gid) : RAW5(fchownat,a[0],a[1],uid,gid,a[4]);
    }
    if (nr==SYS_statx) {
        struct md_statx st;
        long error=RAW5(statx,a[0],a[1],a[2],a[3],&st);
        if (!error) error=md_owner_ids(MD_OWNER_VISIBLE,&st.stx_uid,&st.stx_gid);
        return error ? error : md_write_memory((void *)a[4],&st,sizeof(st));
    }
    struct stat st;
    long error=nr==SYS_fstat ? RAW2(fstat,a[0],&st) : RAW4(newfstatat,a[0],a[1],&st,a[3]);
    if (!error) error=md_owner_ids(MD_OWNER_VISIBLE,&st.st_uid,&st.st_gid);
    return error ? error : md_write_memory((void *)a[nr==SYS_fstat ? 1 : 2],&st,sizeof(st));
}

static long native_effect(const struct md_fs *fs,long nr,const unsigned long a[6]) {
    if (fs->project_ids && md_file_owner_call(nr)) return projected_metadata(nr,a);
    return md_raw(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
}

/* The supervisor holds the actual image across this one native operation.
 * No pathname replay and no temporary FD in the caller's table. */
static long executable_effect(const struct md_fs *fs,const struct md_proc_path *ref,long nr,unsigned long args[6],unsigned index) {
    if (*ref->tail) return -ENOTDIR;
#ifdef MD_USE_LIBC
    (void)fs; (void)nr; (void)args; (void)index; return -ENOTSUP;
#else
    long address=md_adapter_buffer_take();
    if (address<0) return address;
    const struct md_fs_buffer_frame *frame=(const void *)address;
    long r=md_guest_buffer_control(MD_FS_BUFFER_PROC_LINK,ref->process,MD_PROC_LINK_ANCHOR);
    if (r) {
        long released=md_adapter_buffer_release();
        /* Only an untracked process has a real host proc entry. An error
         * from the following syscall, including EXDEV, is final. */
        if (r!=MD_FS_HOST_PATH) return r;
        return released<0 ? released : native_effect(fs,nr,args);
    }
    if (!md_prefix(frame->source,"/proc/") || frame->source[sizeof(frame->source)-1]) r=-EPROTO;
    else if (nr==SYS_truncate) r=-ETXTBSY;
    else {
        args[index]=(uintptr_t)frame->source;
        r=native_effect(fs,nr,args);
    }
    /* A completed operation cannot be retracted on buffer cleanup. */
    md_adapter_buffer_release();
    return r;
#endif
}

static long local_effect(const struct md_fs *fs,long nr,unsigned long args[6],unsigned index,int follow) {
    if (fs->image && follow) {
        struct md_proc_path ref=md_proc_path((const char *)args[index]);
        if (md_proc_target_kind(&ref)==MD_PROC_EXE) return executable_effect(fs,&ref,nr,args,index);
    }
    return native_effect(fs,nr,args);
}

static long open_direct(const struct md_fs *fs, const char *exe, int base, const char *path,
        int flags, unsigned mode, int resolution, char resolved[PATH_MAX]) {
    int follow=(flags & O_CREAT) && (flags & O_EXCL) ? MD_PATH_ENTRY : !(flags & O_NOFOLLOW);
    long r=resolve_local(fs,exe,base,path,follow|resolution,0,resolved);
    if (r<0) return r;
    struct md_proc_path image=md_proc_path(resolved);
    enum md_proc_kind control=md_proc_target_kind(&image);
    if (control==MD_PROC_EXE && fs->image && follow==MD_PATH_FOLLOW) {
        if (*image.tail) return -ENOTDIR;
        long fd=md_proc_control_open(&image,flags,0);
        if (fd==MD_FS_HOST_PATH) return RAW4(openat,base,resolved,flags,mode);
        if (fd>=0 && !(resolution&MD_PATH_AT)) {
            int error=md_host_fd_name((int)fd,resolved,PATH_MAX);
            if (error) { RAW1(close,fd); return error; }
        }
        return fd;
    }
    if (control==MD_PROC_MEMORY) {
        unsigned long args[6]={(unsigned long)AT_FDCWD,(uintptr_t)resolved,(unsigned)flags,mode};
        return md_namespace_memory_open(image.process,SYS_openat,args);
    }
    if (md_proc_control_kind(control)) {
        long result=*image.tail ? -ENOTDIR : md_proc_control_open(&image,flags,0);
        if (result!=-EXDEV) return result;
    }
    if (image.kind==MD_PROC_CMDLINE || image.kind==MD_PROC_AUXV)
        return *image.tail ? -ENOTDIR : md_proc_image_open(fs,image.kind,flags);
    if (image.kind==MD_PROC_FOREIGN && (control==MD_PROC_CMDLINE || control==MD_PROC_AUXV)
            && !(flags&O_PATH))
        return *image.tail ? -ENOTDIR : md_proc_image_capture(image.process,control,flags);
    return RAW4(openat,base,resolved,flags,mode);
}

long md_file_open_direct(const struct md_fs *fs, const char *exe, int base, const char *path,
        int flags, unsigned mode, char resolved[PATH_MAX]) {
    return open_direct(fs,exe,base,path,flags,mode,0,resolved);
}

static long xattr_extended(const struct md_fs *fs, const char *exe, long nr, const unsigned long *a) {
    unsigned flags=(unsigned)a[2];
    struct md_xattr_args value={0};
    if (nr==SYS_setxattrat || nr==SYS_getxattrat) {
        long error=md_read_struct(&value,sizeof(value),(void *)a[4],a[5]);
        if (error<0) return error;
        if (nr==SYS_getxattrat && value.flags) return -EINVAL;
    }
    if (flags&~(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)) return -EINVAL;
    char path[PATH_MAX]="";
    if (a[1] || !(flags&AT_EMPTY_PATH)) {
        long error=md_read_string(path,sizeof(path),(const char *)a[1]);
        if (error<0) return error;
    }
    int descriptor=!*path;
    if (descriptor && !(flags&AT_EMPTY_PATH)) return -ENOENT;
    int nofollow=flags&AT_SYMLINK_NOFOLLOW;
    long legacy;
    switch (nr) {
    case SYS_setxattrat: legacy=descriptor ? SYS_fsetxattr : nofollow ? SYS_lsetxattr : SYS_setxattr; break;
    case SYS_getxattrat: legacy=descriptor ? SYS_fgetxattr : nofollow ? SYS_lgetxattr : SYS_getxattr; break;
    case SYS_listxattrat: legacy=descriptor ? SYS_flistxattr : nofollow ? SYS_llistxattr : SYS_listxattr; break;
    default: legacy=descriptor ? SYS_fremovexattr : nofollow ? SYS_lremovexattr : SYS_removexattr; break;
    }
    unsigned long args[6]={descriptor ? a[0] : (uintptr_t)path, a[3], value.value, value.size, value.flags};
    if (nr==SYS_listxattrat) args[2]=a[4];
    if (descriptor) return md_file_call(fs,exe,legacy,args);
    /* Preserve the caller's dirfd; the existing provider owns permission,
     * symlink, mount and metadata semantics for both syscall generations. */
    if (fs->endpoint[0]) {
        long error=md_namespace_relative_mount(fs,(int)a[0],path);
        if (error<0) return error;
        if (md_fs_host_path(fs,path)) return md_namespace_host_call(fs,exe,legacy,args,0,path,0);
        return md_namespace_xattr(fs,legacy,md_namespace_descriptor((int)a[0]),path,args);
    }
    char resolved[PATH_MAX];
    long error=resolve_local(fs,exe,(int)a[0],path,!nofollow,0,resolved);
    args[0]=(uintptr_t)resolved;
    return error<0 ? error : local_effect(fs,legacy,args,0,!nofollow);
}

static long native_metadata_fallback(const struct md_fs *fs,long nr,const unsigned long *a,long error) {
    if ((error!=-EMFILE && error!=-EACCES && error!=-EPERM)
            || (nr!=SYS_fstat && nr!=SYS_newfstatat && nr!=SYS_statx)) return error;
    /* A protected caller can still inspect its native proc/dev FD when an
     * export channel cannot be admitted. Hold its table across classification
     * and the native operation; managed files retain the namespace result. */
    long locked=md_fd_control(MD_FD_USE,0,0,0);
    if (locked<0) return locked;
    long native=md_namespace_native_descriptor((int)a[0]);
    struct md_statx st;
    if (native>0) error=nr==SYS_statx
        ? RAW5(statx,a[0],a[1],a[2],(a[3]&~(unsigned long)STATX_MNT_ID_UNIQUE)|STATX_MNT_ID,&st)
        : md_raw(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
    long released=md_fd_control(MD_FD_RELEASE,0,0,0);
    if (released<0) return released;
    return !error && nr==SYS_statx ? md_namespace_native_statx_result(fs,a,&st) : error;
}

long md_file_call(const struct md_fs *fs, const char *exe, long nr, const unsigned long *a) {
    if (!md_fs_name_flags_valid(nr,a[2],a[4])) return -EINVAL;
    if (nr==SYS_readlinkat && (int)a[3]<=0) return -EINVAL;
    if (nr==SYS_pipe2) return md_descriptor_pair(nr,a,MD_PAIR_ORIGINS);
    if (nr==SYS_fsync || nr==SYS_fdatasync || nr==SYS_syncfs)
        return fs->endpoint[0] ? md_namespace_call(fs,exe,nr,a) : md_raw(nr,a[0],0,0,0,0,0);
    if (nr == SYS_openat2) return open_extended(fs, exe, a);
    if (nr==SYS_setxattrat || nr==SYS_getxattrat || nr==SYS_listxattrat || nr==SYS_removexattrat)
        return xattr_extended(fs,exe,nr,a);
    int descriptor=nr==SYS_fstat || nr==SYS_fstatfs || nr==SYS_fchown || nr==SYS_fchmod
        || nr==SYS_getdents64 || nr==SYS_fchdir || (nr==SYS_utimensat && !a[1]);
    if (md_fs_empty_descriptor(nr,a[2],a[3],a[4])) {
        char first;
        long error=md_read_memory(&first,(void *)a[1],1);
        if (error<0) return error;
        descriptor=!first;
    }
    if (descriptor) {
        long known=md_descriptor_kind((int)a[0]);
        if (known<0) return known;
        if (known==MD_DESCRIPTOR_ANONYMOUS)
            return nr==SYS_readlinkat ? -ENOENT : md_descriptor_metadata(fs,(int)a[0],nr,a);
        if (known && (known!=MD_DESCRIPTOR_FILESYSTEM || nr==SYS_getdents64)) {
            long result=md_proc_control_metadata(&(struct md_proc_path){.process=md_native_tid(),.descriptor=(int)a[0]},nr,a);
            if (result!=-EXDEV) return result;
        }
    }
    if (fs->endpoint[0]) {
        long result=md_namespace_call(fs,exe,nr,a);
        return descriptor ? native_metadata_fallback(fs,nr,a,result) : result;
    }
    char first[PATH_MAX], second[PATH_MAX];
    long r;
    int flags;
    switch (nr) {
    case SYS_fstat: case SYS_fstatfs: case SYS_getdents64: case SYS_lseek: case SYS_fsetxattr:
    case SYS_fchmod: case SYS_fchown: case SYS_fremovexattr: case SYS_fchdir:
    case SYS_fgetxattr: case SYS_flistxattr:
        return native_effect(fs,nr,a);
    case SYS_openat:
        r=md_read_string(second,sizeof(second),(const char *)a[1]);
        return r<0 ? r : open_direct(fs,exe,(int)a[0],second,(int)a[2],(unsigned)a[3],MD_PATH_AT,first);
    case SYS_newfstatat:
    case SYS_statx:
    case SYS_faccessat:
    case SYS_faccessat2:
    case SYS_fchmodat2:
        flags = nr == SYS_statx ? (int)a[2] : nr == SYS_faccessat ? 0 : (int)a[3];
        r=path_at(fs,exe,(int)a[0],a[1],!(flags&AT_SYMLINK_NOFOLLOW),flags&AT_EMPTY_PATH,first);
        if (r>=0) {
            struct md_proc_path ref=md_proc_path(first);
            enum md_proc_kind kind=md_proc_target_kind(&ref);
            if (fs->image && kind==MD_PROC_EXE && !(flags&AT_SYMLINK_NOFOLLOW))
                return executable_effect(fs,&ref,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2],a[3],a[4]},1);
            if (md_proc_control_kind(kind)) {
                long result=*ref.tail ? -ENOTDIR : md_proc_control_metadata(&ref,nr,a);
                if (result!=-EXDEV) return result;
            }
        }
        return r<0 ? r : native_effect(fs,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2],a[3],a[4]});
    case SYS_mkdirat:
    case SYS_unlinkat:
    case SYS_mknodat:
        r = path_at(fs, exe, (int)a[0], a[1], MD_PATH_ENTRY, 0, first);
        return r < 0 ? r : md_raw(nr, a[0], (long)first, a[2], a[3], 0, 0);
    case SYS_fchmodat:
        r = path_at(fs, exe, (int)a[0], a[1], 1, 0, first);
        return r<0 ? r : local_effect(fs,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2]},1,1);
    case SYS_fchownat:
        flags = (int)a[4];
        r = path_at(fs, exe, (int)a[0], a[1], !(flags & AT_SYMLINK_NOFOLLOW), flags & AT_EMPTY_PATH, first);
        return r<0 ? r : local_effect(fs,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2],a[3],a[4]},
            1,!(flags&AT_SYMLINK_NOFOLLOW));
    case SYS_utimensat:
        // Linux uses a null pathname for futimens on the existing descriptor.
        if (!a[1]) return RAW4(utimensat, a[0], 0, a[2], a[3]);
        flags = (int)a[3];
        r = path_at(fs, exe, (int)a[0], a[1], !(flags & AT_SYMLINK_NOFOLLOW), flags & AT_EMPTY_PATH, first);
        return r<0 ? r : local_effect(fs,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2],a[3]},
            1,!(flags&AT_SYMLINK_NOFOLLOW));
    case SYS_symlinkat:
        r = path_at(fs, exe, (int)a[1], a[2], MD_PATH_ENTRY, 0, first);
        return r < 0 ? r : RAW3(symlinkat, a[0], a[1], first);
    case SYS_renameat:
    case SYS_renameat2:
    case SYS_linkat:
        r = path_at(fs, exe, (int)a[0], a[1], nr == SYS_linkat && (a[4] & AT_SYMLINK_FOLLOW)
                ? MD_PATH_FOLLOW : MD_PATH_ENTRY,
                nr == SYS_linkat && (a[4] & AT_EMPTY_PATH), first);
        if (r < 0) return r;
        r = path_at(fs, exe, (int)a[2], a[3], MD_PATH_ENTRY, 0, second);
        return r<0 ? r : local_effect(fs,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2],(uintptr_t)second,a[4]},
            1,nr==SYS_linkat && (a[4]&AT_SYMLINK_FOLLOW));
    case SYS_chdir:
    case SYS_truncate:
    case SYS_statfs:
    case SYS_setxattr: case SYS_lsetxattr:
    case SYS_getxattr: case SYS_lgetxattr:
    case SYS_listxattr: case SYS_llistxattr:
    case SYS_removexattr: case SYS_lremovexattr:
        flags=nr!=SYS_lsetxattr && nr!=SYS_lgetxattr && nr!=SYS_llistxattr && nr!=SYS_lremovexattr;
        r=path_at(fs,exe,AT_FDCWD,a[0],flags,0,first);
        return r<0 ? r : local_effect(fs,nr,(unsigned long[6]){(uintptr_t)first,a[1],a[2],a[3],a[4]},0,flags);
    case SYS_inotify_add_watch:
        r = path_at(fs, exe, AT_FDCWD, a[1], !(a[2] & IN_DONT_FOLLOW), 0, first);
        return r<0 ? r : local_effect(fs,nr,(unsigned long[6]){a[0],(uintptr_t)first,a[2]},1,!(a[2]&IN_DONT_FOLLOW));
    case SYS_getcwd: {
        r = RAW2(getcwd, first, sizeof(first));
        if (r < 0) return r;
        r = md_fs_guest(fs, first, second);
        if (r < 0) return r;
        size_t n = md_length(second) + 1;
        if (n > a[1]) return -ERANGE;
        r = md_write_memory((void *)a[0], second, n);
        return r < 0 ? r : (long)n;
    }
    case SYS_readlinkat:
        r = md_read_string(first, sizeof(first), (const char *)a[1]);
        if (r < 0) return r;
        struct md_proc_path ref = md_proc_path(first);
        if (((ref.kind == MD_PROC_EXE && !fs->image) || ref.kind == MD_PROC_ROOT) && !*ref.tail) {
            const char *text = ref.kind == MD_PROC_ROOT ? "/" : exe;
            return md_file_link_result((void *)a[2],a[3],text,md_length(text));
        }
        r=resolve_local(fs,exe,(int)a[0],first,MD_PATH_NOFOLLOW|MD_PATH_AT,1,second);
        if (r<0) return r;
        ref=md_proc_path(second);
        if (fs->image && md_proc_target_kind(&ref)==MD_PROC_EXE && !*ref.tail)
            r=executable_effect(fs,&ref,nr,(unsigned long[6]){a[0],(uintptr_t)second,(uintptr_t)first,sizeof(first)},1);
        else if ((ref.kind==MD_PROC_FD || ref.kind==MD_PROC_CWD) && !*ref.tail && !ref.ordinary_link)
            r=RAW4(readlinkat,a[0],second,first,sizeof(first));
        else return RAW4(readlinkat,a[0],second,a[2],a[3]);
        if (r<0) return r;
        if (r>=(long)sizeof(first)) return -ENAMETOOLONG;
        first[r]=0;
        r=md_fs_guest(fs,first,second);
        if (r<0 && r!=-EXDEV) return r;
        const char *text=r==-EXDEV ? first : second;
        return md_file_link_result((void *)a[2],a[3],text,md_length(text));
    default: return -ENOSYS;
    }
}
