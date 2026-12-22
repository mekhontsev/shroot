#define _GNU_SOURCE
#include "fs_native.h"
#include "fs_control.h"
#include "readonly_file.h"
#include "directory_cursor.h"
#include "host_open.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "inode_lifetime.h"
#include "proc_paths.h"
#include "path_cursor.h"
#include "operation_result.h"
#include "procfs_view.h"
#include "linux_abi.h"
#include <linux/magic.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdlib.h>
#include "pinned_mount.h"
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

void md_fs_directory_seek(const struct md_fs_request *q,struct md_fs_result *out) {
    off_t pos=lseek(q->directory[0],q->offset,(int)q->flags);
    out->error=pos<0 ? -errno : 0;
    if (pos>=0) out->position=pos;
}
void md_fs_directory_read(const struct md_fs_request *q, struct md_fs_result *out,
        const struct md_fs_output *output, md_fs_directory_reader reader, void *context) {
    out->size=0;
    if (!output || !output->data || !output->capacity) { out->error=-EINVAL; return; }
    int fd=q->directory[0];
    off_t before=lseek(fd,0,SEEK_CUR);
    if (before<0) { out->error=-errno; return; }
    size_t count=q->capacity<output->capacity ? q->capacity : output->capacity;
    ssize_t n=reader ? reader(context,fd,output->data,count)
        : syscall(SYS_getdents64,fd,output->data,count);
    int error=n<0 ? (reader ? (int)n : -errno) : 0;
    off_t next=before;
    if (!error && (output->directory_position || output->deliver)) {
        next=lseek(fd,0,SEEK_CUR);
        if (next<0) error=-errno;
    }
    if (error || next!=before) {
        int restore=md_directory_seek_exact(fd,before);
        if (restore) error=restore;
    }
    if (!error && !output->directory_position && output->deliver) {
        error=output->deliver(output->context,output->data,(size_t)n);
        if (!error && next!=before) error=md_directory_seek_exact(fd,next);
    }
    out->error=error;
    if (!error) {
        if (output->directory_position) *output->directory_position=next;
        out->size=(size_t)n;
    }
}

static ssize_t native_directory(void *context,int fd,void *data,size_t size) {
    struct statfs type;
    if (fstatfs(fd,&type)) return -errno;
    if (type.f_type==PROC_SUPER_MAGIC) {
        /* An implicit proc directory retains the native PID view, but its
         * entries still belong to the selected guest network namespace. */
        const struct md_view_mount proc={.backing=MD_MOUNT_PROC};
        return md_procfs_getdents(context,&proc,fd,data,size);
    }
    ssize_t n=syscall(SYS_getdents64,fd,data,size);
    return n<0 ? -errno : n;
}
static int native_mount_info(struct md_filesystem *fs,int fd,unsigned mode,struct md_fs_info *info) {
    /* A guest root-attribute probe must not require native fdinfo. */
    if (!(mode&MD_FS_STAT_MOUNT_ID)) return 0;
    struct md_statx native;
    if (syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_MNT_ID,&native)) return -errno;
    uint64_t id=0;
    int error=md_pinned_mount_id(fd,&native,&id);
    if (error || !id) return error;
    error=md_fs_native_mount(fs,id,&info->mount_id);
    /* fdinfo identifies the mount, not whether this object is its root. */
    if (!error && (native.stx_attributes_mask&STATX_ATTR_MOUNT_ROOT))
        md_fs_info_mount(info,info->mount_id,!!(native.stx_attributes&STATX_ATTR_MOUNT_ROOT));
    return error;
}
void md_fs_native_reopen(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    int fd=q->directory[0];
    struct stat st;
    *out=(struct md_fs_result){.fd=-1};
    out->error=q->origin[0] ? md_view_anchor_check_stat(fs,fd,q->origin[0],&st)
        : fstat(fd,&st) ? -errno : 0;
    if (out->error) return;
    if (!(q->mode&MD_FS_REOPEN_NATIVE) || (output && output->native_open_plan)) {
        out->error=-EXDEV; return;
    }
    if (fs->store->landlock) {
        out->error=md_fs_landlock_native(fs,q,NULL,fd,st.st_mode);
        if (out->error) return;
    }
    /* A retained native proc pin has no mount provider to enforce guest
     * credentials. Recheck access, then keep the result outside guest mounts. */
    char path[PATH_MAX];
    struct stat projected=st;
    int r=md_procfs_native_metadata(fs,fd,&projected,path,sizeof(path));
    if (r>0) r=md_procfs_open_access(fs,path,&projected,q->flags);
    if (r<0) { out->error=r; return; }
    r=md_reopen_file(fd,(int)q->flags,&st,&out->open_completion);
    if ((r==-EACCES || r==-EPERM) && !(q->flags&(MD_O_ACCMODE|O_PATH|O_TRUNC|O_DIRECTORY
            |O_DIRECT|O_ASYNC|O_NOFOLLOW|O_CREAT|O_EXCL))) {
        struct md_control_file file=md_readonly_file_new(fd);
        if (file.ops) {
            int carrier=file.ops->descriptor(file.context,(int)q->flags);
            out->error=md_fs_control_publish(carrier,file,NULL,fs->store->identity,(int)q->flags,out,output);
            md_control_file_release(file); return;
        }
    }
    if (r<0) { out->error=r; return; }
    out->fd=r;
    md_view_capture_open_from(fs,NULL,NULL,out,output,q->flags,q->origin[0]);
}
static int native_descriptor_info(struct md_filesystem *fs,int fd,struct md_fs_info *info) {
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    char path[PATH_MAX];
    int result=md_procfs_native_metadata(fs,fd,&st,path,sizeof(path));
    if (result<0) return result;
    md_fs_stat_info(&st,info);
    return 0;
}
void md_fs_native_descriptor(struct md_filesystem *fs,const struct md_fs_request *q, struct md_fs_result *out,
        const struct md_fs_output *output) {
    out->host_fd=0;
    if (q->operation==MD_FS_FSTAT) {
        out->error=native_descriptor_info(fs,q->directory[0],&out->info);
        if (!out->error) out->error=native_mount_info(fs,q->directory[0],q->mode,&out->info);
    } else if (q->operation==MD_FS_ACCESS) {
        struct stat st;
        if (fstat(q->directory[0],&st)) { out->error=-errno; return; }
        char path[PATH_MAX];
        int result=md_procfs_native_metadata(fs,q->directory[0],&st,path,sizeof(path));
        if (result<0) out->error=result;
        else if (result) out->error=q->flags&~(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW|MD_AT_EACCESS) ? -EINVAL
            : md_procfs_task_access(fs,path,&st,q->mode);
        else out->host_fd=1;
    } else if (q->operation==MD_FS_STATFS) {
        out->error=0;
        md_fs_statfs_result(q->directory[0],0,NULL,out,output);
    } else if (q->operation==MD_FS_GETDENTS) md_fs_directory_read(q,out,output,native_directory,fs);
    else if (q->operation==MD_FS_SEEKDIR) md_fs_directory_seek(q,out);
    else if (q->operation==MD_FS_READLINK) {
        struct statfs type;
        if (fstatfs(q->directory[0],&type)) { out->error=-errno; return; }
        if (type.f_type!=PROC_SUPER_MAGIC) { out->host_fd=1; return; }
        if (!output || !output->data || !output->capacity) { out->error=-EINVAL; return; }
        /* A pinned proc link has the same target semantics with or without
         * an explicit guest proc mount. Never expose its storage backing. */
        const struct md_view_mount proc={.backing=MD_MOUNT_PROC};
        ssize_t n=md_procfs_readlink(fs,&proc,q->directory[0],output->data,output->capacity,MD_PROC_LINK_TEXT);
        out->error=n<0 ? (int)n : 0;
        if (n>=0) out->size=(size_t)n;
    } else out->host_fd=1;
}

/* Only a busy descriptor table suspends a proc lookup. Keep the resolved
 * link, not the original pathname: its parent can be renamed while queued. */
struct md_socket_path_wait {
    struct md_fd_order files;
    uint64_t generation;
    char path[];
};
int md_fs_socket_ready(const struct md_socket_path_wait *wait) {
    return md_fd_order_state(&wait->files)==MD_RESOURCE_ORDER_READY;
}
void md_fs_socket_cancel(struct md_socket_path_wait *wait) {
    if (!wait) return;
    md_fd_order_release(&wait->files);
    free(wait);
}
static int socket_slot(const struct md_task_snapshot *target,struct md_resource_wakeup *wake,
        const char *path,struct md_socket_path_wait **pending,struct md_fd_order *turn) {
    if (*pending) {
        if (target->generation!=(*pending)->generation || target->files!=(*pending)->files.table) return -ESTALE;
        int error=md_fd_order_move(&(*pending)->files,turn);
        return error ? error : md_fd_order_start(turn);
    }
    int ready=md_fd_order_begin(target->files,turn,wake);
    if (ready) return ready<0 ? ready : md_fd_order_start(turn);
    size_t bytes=strlen(path)+1;
    struct md_socket_path_wait *wait=calloc(1,sizeof(*wait)+bytes);
    if (!wait) return -ENOMEM;
    int error=md_fd_order_move(turn,&wait->files);
    if (error) { free(wait); return error; }
    wait->generation=target->generation;
    memcpy(wait->path,path,bytes);
    *pending=wait;
    return MD_OPERATION_PENDING;
}

static int socket_operand(struct md_fs_context *context,const struct md_task_snapshot *target,
        const struct md_proc_path *ref,char *path,struct md_fs_anchor **origin,int *pin,
        struct md_socket_path_wait **pending) {
    const struct md_task_snapshot *actor=&context->task;
    enum md_proc_kind kind=md_proc_target_kind(ref);
    int local=target->tgid==actor->tgid && (ref->kind==kind ||
        md_proc_path_for(path,target->tid,target->tgid).kind==kind);
    int error=0;
    struct md_fd_order turn={0};
    if (md_domain_restricted(target->fs)) error=md_domain_path_error(target->fs);
    else if (target->tgid!=actor->tgid
            && !md_process_may_inspect(&actor->identity,&target->identity,1,target->access)) error=-EACCES;
    else if (kind==MD_PROC_FD && (target->files || *pending)) {
        error=socket_slot(target,context->filesystem->wakeup,path,pending,&turn);
        if (!error) {
            struct md_fd_native slot;
            if (md_fd_origins_native(&turn,ref->descriptor,&slot)) *origin=md_fs_anchor_retain(slot.origin);
            else { *origin=md_fd_origins_get(target->files,ref->descriptor,NULL); local=0; }
        }
    }
    /* A foreign proc lookup still requires kernel access. Validate the pin
     * against the captured mount under the same descriptor-table turn. */
    if (!error && (!local || (kind==MD_PROC_FD && md_fs_anchor_fd(*origin)<0)
            || (kind==MD_PROC_CWD && !target->cwd))) {
        path[ref->anchor_length]=0;
        *pin=open(path,O_PATH|O_CLOEXEC);
        if (*pin<0) error=-errno;
        else if (*origin) error=md_fs_anchor_check_fd(*origin,*pin);
    }
    int released=md_fd_order_release(&turn);
    if (!error && kind!=MD_PROC_FD) {
        if (kind==MD_PROC_ROOT) error=md_fs_context_root(context,target,origin);
        else *origin=md_fs_anchor_retain(target->cwd);
    }
    return error ? error : released;
}

static __attribute__((noinline)) void socket_link(struct md_fs_context *context,struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output,struct md_socket_path_wait **pending) {
    const struct md_task_snapshot *actor=&context->task;
    char *path=*pending ? (*pending)->path : output->data;
    struct md_proc_path ref=md_proc_path_for(path,actor->tid,actor->tgid);
    enum md_proc_kind kind=md_proc_target_kind(&ref);
    *out=(struct md_fs_result){.fd=-1};
    if (!md_proc_path_anchor(kind)) goto native;
    /* Resolve only the suffix in the selected mount. Walking a physical
     * directory or using an inode-store carrier as a socket loses its name. */
    const char *tail=md_path_relative_tail(ref.tail);
    char suffix[PATH_MAX];
    size_t n=strnlen(tail,sizeof(suffix));
    if (n==sizeof(suffix)) { out->error=-ENAMETOOLONG; return; }
    struct md_task_snapshot peer;
    const struct md_task_snapshot *target=actor;
    if (ref.process!=actor->tid) {
        out->error=md_task_registry_probe(context->filesystem->tasks,ref.process,0,&peer);
        /* Only an initial lookup outside the registry may select a native
         * task. Never fall back after waiting for a particular file table. */
        if (out->error==-ESRCH && !*pending) goto native;
        if (out->error) return;
        target=&peer;
    }
    int pin=-1;
    struct md_fs_anchor *origin=NULL;
    memcpy(suffix,tail,n+1);
    out->error=socket_operand(context,target,&ref,path,&origin,&pin,pending);
    if (target==&peer) md_task_snapshot_release(&peer);
    if (!out->error) {
        q->origin[0]=origin;
        q->directory[0]=md_fs_anchor_fd(origin);
        if (q->directory[0]<0) q->directory[0]=pin;
        q->path[0]=*suffix ? suffix : NULL;
        md_fs_context_execute(context,q,out,output);
        if (out->host_path) out->error=-ELOOP;
        else if (out->error==-EXDEV && pin>=0 && !origin) {
            out->fd=*suffix ? openat(pin,suffix,O_PATH|O_CLOEXEC) : pin;
            if (!*suffix) pin=-1;
            out->error=out->fd<0 ? -errno : 0;
        }
    }
    if (pin>=0) close(pin);
    md_fs_anchor_release(origin);
    return;
native:
    out->fd=open(path,O_PATH|O_CLOEXEC);
    out->error=out->fd<0 ? -errno : 0;
}

void md_fs_socket_destination(struct md_fs_context *context,const char *path,
        struct md_fs_result *out,char *resolved,size_t capacity,struct md_socket_path_wait **pending) {
    const struct md_task_snapshot *actor=&context->task;
    struct md_fs_request q={.operation=MD_FS_SOCKET_ADDRESS,.flags=MD_FS_SOCKET_PIN,
        .actor=context->actor,.peer=context->peer,.path={path,NULL},.origin={actor->cwd,NULL},
        .directory={actor->cwd ? md_fs_anchor_fd(actor->cwd) : AT_FDCWD,-1}};
    struct md_fs_output output={.data=resolved,.capacity=capacity};
    if (!*pending) {
        md_fs_context_execute(context,&q,out,&output);
        if (out->error || !out->host_path) return;
    }
    socket_link(context,&q,out,&output,pending);
    if (*pending && out->error!=MD_OPERATION_PENDING) {
        md_fs_socket_cancel(*pending); *pending=NULL;
    }
}

struct proc_target {
    struct md_fs_anchor *origin;
    int reuse, fd, caller_slot, object_link, native_link;
};

static int proc_target_select(struct md_filesystem *fs,struct md_proc_path ref,
        unsigned operation,struct md_fd_order *order,struct proc_target *target) {
    if (!ref.process) return ref.kind!=MD_PROC_NONE;
    struct md_task_snapshot task;
    int error=md_task_registry_probe(fs->tasks,ref.process,0,&task);
    int relative=error!=-ESRCH;
    /* Native service owners are registered for authenticated worker requests,
     * not as guest processes. They have no guest file table or typed carriers;
     * proc inspection retains kernel access checks, as for external owners. */
    if (!error && !task.files) {
        /* Looking at ourselves would bypass the kernel's remote dumpability
         * check. Protected owners retain observation from the caller. */
        relative=task.tgid==getpid() && prctl(PR_GET_DUMPABLE)!=1;
    }
    enum md_proc_kind kind=md_proc_target_kind(&ref);
    target->object_link=md_proc_object_link(kind) && ref.tail && !*ref.tail;
    if (!error && task.files && kind==MD_PROC_FD && ref.tail && !*ref.tail
            && (operation==MD_FS_STAT || operation==MD_FS_READLINK)
        && (task.tgid==fs->actor->tgid || (!md_domain_restricted(fs->actor->fs)
                && md_process_may_inspect(&fs->actor->identity,&task.identity,1,task.access)))) {
        /* Capture metadata and the kernel target under the same table turn.
         * Never wait in the worker: an occupied table uses task-affine admission.
         * Typed proc/control carriers must still go through their provider. */
        if (md_fd_order_begin(task.files,order,NULL)==1 && !md_fd_order_start(order)) {
            struct md_fd_native slot;
            if (!md_domain_restricted(task.fs) && !md_domain_restricted(fs->actor->fs)
                    && md_fd_origins_native(order,ref.descriptor,&slot)) {
                target->origin=md_fs_anchor_retain(slot.origin);
                relative=md_fs_anchor_virtual(slot.origin);
                unsigned type=md_fs_anchor_carrier_kind(md_fs_anchor_object(slot.origin));
                const struct md_view_mount *mount=slot.origin->mount;
                /* The admitted target's turn protects its placement even
                 * when the caller owns a different table. */
                target->reuse=mount && (md_view_inode(mount) || mount->backing==MD_MOUNT_NATIVE)
                    && (type==S_IFDIR || type==S_IFREG || type==S_IFIFO);
                target->caller_slot=ref.kind==MD_PROC_FD && ref.process==fs->actor->tid;
            } else {
                struct md_fd_object *object=md_fd_origins_object(task.files,ref.descriptor,NULL);
                target->origin=md_fs_anchor_retain(md_fs_anchor_from_object(object));
                relative=object && (object!=md_fs_anchor_object(target->origin) || md_fs_anchor_virtual(target->origin));
                target->native_link=operation==MD_FS_READLINK && !target->origin
                    && (!object || object->type->native_link)
                    && !md_domain_restricted(task.fs) && !md_domain_restricted(fs->actor->fs);
                md_fd_object_release(object);
            }
        }
    }
    md_task_snapshot_release(&task);
    return relative;
}

static int task_relative(struct md_filesystem *fs, const char *path,
        const struct md_fs_request *q, struct md_fd_order *order, struct proc_target *target) {
    /* Boundary suffixes have not been walked by the guest resolver. Never
     * reinterpret parent traversal or a self alias in the worker's context. */
    for (const char *p=path; *p;) {
        while (*p=='/') ++p;
        const char *end=strchr(p,'/');
        size_t n=end ? (size_t)(end-p) : strlen(p);
        if ((n==2 && !memcmp(p,"..",2)) || (n==4 && !memcmp(p,"self",4))
                || (n==11 && !memcmp(p,"thread-self",11))) return 1;
        p+=n;
    }
    struct md_proc_path ref=md_proc_path_for(path,fs->actor->tid,fs->actor->tgid);
    return proc_target_select(fs,ref,q->operation,order,target);
}

/* Keep any untranslated storage path out of the caller's buffer, including
 * when it only requested the first byte. */
static ssize_t anonymous_link(int fd,void *data,size_t capacity) {
    char name[128];
    ssize_t n=readlinkat(fd,"",name,sizeof(name));
    if (n<=0 || name[0]=='/' || ((size_t)n==sizeof(name) && capacity>sizeof(name))) return MD_FS_HOST_PATH;
    size_t size=(size_t)n<capacity ? (size_t)n : capacity;
    memcpy(data,name,size);
    return (ssize_t)size;
}

/* The mounted proc walker has already translated the PID and pinned the
 * link inode. Its slot can still be replaced. Observe only a non-path name
 * under the target table turn, without ever opening the target itself. */
ssize_t md_fs_native_pinned_link(struct md_filesystem *fs,const struct md_proc_path *ref,
        int fd,void *data,size_t capacity) {
    if (!fs->actor || fs->store->landlock || !capacity) return MD_FS_HOST_PATH;
    struct md_fd_order order={0};
    struct proc_target target={.fd=-1};
    proc_target_select(fs,*ref,MD_FS_READLINK,&order,&target);
    ssize_t result=target.native_link ? anonymous_link(fd,data,capacity) : MD_FS_HOST_PATH;
    md_fs_anchor_release(target.origin);
    int error=md_fd_order_release(&order);
    return error ? error : result;
}

static int follow_target(struct md_filesystem *fs,struct proc_target *target,const char *path,
        struct stat *metadata) {
    const struct md_fs_anchor *origin=target->origin;
    if (!target->reuse) {
        if (origin && md_fs_anchor_fd(origin)<0) return MD_FS_HOST_PATH;
        target->fd=open(path,O_PATH|O_CLOEXEC);
        return target->fd<0 ? -errno : 0;
    }
    /* Follow the actual proc link under kernel access checks. The table turn
     * supplies the mount and dentry; stat verifies the carrier without opening
     * a second description visible to directory and file watches. */
    struct stat st;
    if (stat(path,&st)) return -errno;
    if (st.st_dev!=origin->device || st.st_ino!=origin->inode) return -ESTALE;
    target->fd=md_fs_anchor_fd(origin);
    if (target->fd>=0) return 0;
    if (!md_inode_lifetime_same(md_inode_store_lifetime(fs->store),origin->lifetime)) return -ESTALE;
    *metadata=st;
    return 0;
}

static void native_link(struct md_filesystem *fs, const char *path, int fd,
        struct proc_target *target, struct md_fs_result *out, const struct md_fs_output *output) {
    if (!output || !output->data || !output->capacity) { out->error=-EINVAL; return; }
    char text[PATH_MAX];
    ssize_t n=readlinkat(fd,"",text,sizeof(text));
    if (n<0) {
        out->error=-errno;
        /* This pin represents a nonempty pathname. Only an empty-path
         * ENOENT needs a type check to distinguish a non-link. */
        if (out->error==-ENOENT) {
            struct stat st;
            if (fstat(fd,&st)) out->error=-errno;
            else if (!S_ISLNK(st.st_mode)) out->error=-EINVAL;
        }
        return;
    }
    if (target->object_link && ((target->origin && target->origin->view) || (n && text[0]=='/'))) {
        /* A retained guest name takes precedence even when the carrier is
         * anonymous (e.g. a named FIFO). Unannotated native paths can still
         * belong to a bind/store; ordinary pipe and socket names need no walk. */
        struct stat st;
        out->error=follow_target(fs,target,path,&st);
        if (out->error) return;
        if (target->fd<0) {
            if ((size_t)n==sizeof(text)) { out->error=-ENAMETOOLONG; return; }
            text[n]=0;
            out->error=md_view_native_link(fs,target->origin,&st,text,output->data,output->capacity);
            if (!out->error) out->size=strlen(output->data);
            return;
        }
        struct md_fs_request query={.operation=MD_FS_PATH,.mode=MD_FS_PATH_DISPLAY,
            .directory={target->fd,-1},.origin={target->origin,NULL}};
        struct md_fs_output name={.data=output->data,.capacity=output->capacity};
        md_fs_view_execute(fs,&query,out,&name);
        if (!out->error) { if (out->size) --out->size; return; }
        if (!out->host_fd) return;
        out->host_fd=0;
    }
    out->error=0;
    out->size=(size_t)n<output->capacity ? (size_t)n : output->capacity;
    memcpy(output->data,text,out->size);
}

void md_fs_native_boundary(struct md_filesystem *fs, const struct md_inode_boundary *boundary,
        const struct md_fs_request *q, struct md_fs_result *out, const struct md_fs_output *output) {
    if (output && output->native_open_plan) return;
    /* A mounted native PID view has an explicit namespace inode too. Only
     * private PID views need task-affine number translation after the walk. */
    int private_pid=boundary->proc_namespace
        && boundary->proc_namespace!=md_pid_namespace_inode(NULL);
    if (!fs->actor || private_pid || boundary->operand || !boundary->path
            || q->resolve) return;
    if (q->operation!=MD_FS_STAT && q->operation!=MD_FS_READLINK && q->operation!=MD_FS_OPEN) return;
    if (q->operation==MD_FS_OPEN && (q->flags&(MD_O_ACCMODE|O_CREAT|O_TRUNC|MD_O_TMPFILE_BIT))) return;
    struct md_fd_order order={0};
    struct proc_target target={.fd=-1};
    int mount_error=0;
    int relative=task_relative(fs,boundary->path,q,&order,&target);
    if (relative && !target.native_link) goto finished;
    /* Pin a non-symlink prefix in one kernel walk. In particular /proc/net and
     * /dev/fd must not resolve through this worker's self links. NO_SYMLINKS
     * still permits the final O_PATH|O_NOFOLLOW link for readlink/lstat. */
    struct open_how how={.flags=O_PATH|O_NOFOLLOW|O_CLOEXEC,.resolve=RESOLVE_NO_SYMLINKS};
    int fd=(int)md_host_open_resolved(AT_FDCWD,boundary->path,&how);
    if (fd<0) {
        if (fd!=-ELOOP && fd!=-ENOSYS && fd!=-EINVAL && fd!=-EPERM) out->error=fd;
        goto finished;
    }
    struct stat st;
    if (q->operation==MD_FS_READLINK) {
        if (!relative) native_link(fs,boundary->path,fd,&target,out,output);
        else if (output && output->data && output->capacity) {
            ssize_t n=anonymous_link(fd,output->data,output->capacity);
            if (n>=0) { out->size=(size_t)n; out->error=0; }
        }
    } else if (fstat(fd,&st)) {
        out->error=-errno;
    } else if (q->operation==MD_FS_STAT) {
        if (!S_ISLNK(st.st_mode) || (q->flags&AT_SYMLINK_NOFOLLOW)) {
            out->error=0; md_fs_stat_info(&st,&out->info);
            if (q->mode&MD_FS_STAT_MOUNT) {
                /* An explicit proc view owns its links, not the backing procfs. */
                if (boundary->proc_link_mount) md_fs_info_mount(&out->info,boundary->proc_link_mount,0);
                else if (!boundary->proc_namespace) mount_error=native_mount_info(fs,fd,q->mode,&out->info);
            }
        } else if (target.object_link) {
            out->error=follow_target(fs,&target,boundary->path,&st);
            if (!out->error && target.fd<0) {
                /* If exceptional metadata needs the live descriptor, the
                 * caller owns this slot. Its normal FSTAT reads that OFD. */
                out->error=md_fs_slot_stat(fs,target.origin,&st,target.caller_slot ? NULL : boundary->path);
                if (!out->error) {
                    md_fs_stat_info(&st,&out->info);
                    out->info.mount_id=target.origin->mount->id;
                    if (q->mode&MD_FS_STAT_MOUNT) md_fs_anchor_mount_info(target.origin,&out->info);
                }
            } else if (!out->error) {
                struct md_fs_request query={.operation=MD_FS_FSTAT,.directory={target.fd,-1},.origin={target.origin,NULL},
                    .mode=q->mode&MD_FS_STAT_MOUNT};
                md_fs_view_execute(fs,&query,out,output);
                if (out->host_fd) {
                    out->host_fd=0;
                    out->error=native_descriptor_info(fs,target.fd,&out->info);
                    if (!out->error) mount_error=native_mount_info(fs,target.fd,query.mode,&out->info);
                }
            }
        }
    } else if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) {
        /* Devices, FIFOs and magic links can have task-affine open semantics.
         * They retain their provider; regular observations cannot block it. */
        int result=output && output->caller_open
            ? md_open_caller_pin(fd,st.st_mode,&out->open_completion)
            : md_reopen_file(fd,q->flags|O_CLOEXEC,&st,&out->open_completion);
        out->error=result<0 ? result : 0;
        if (result>=0) { out->fd=result; md_view_capture_open(fs,NULL,NULL,out,output,q->flags); }
    }
    close(fd);
finished:
    /* Proc access is caller-affine: a protected task can inspect itself even
     * when this worker cannot. Retry under that task's unchanged credentials. */
    if (out->error==-EACCES || out->error==-EPERM || out->error==-ENOENT) out->error=MD_FS_HOST_PATH;
    /* A failed probe on an admitted pin must not restart pathname resolution. */
    if (mount_error) out->error=mount_error;
    if (!target.reuse && target.fd>=0) close(target.fd);
    md_fs_anchor_release(target.origin);
    if (order.table) {
        int error=md_fd_order_release(&order);
        if (error) out->error=error;
    }
}
