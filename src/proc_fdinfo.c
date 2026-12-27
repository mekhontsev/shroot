#define _GNU_SOURCE
#include "host_open.h"
#include <limits.h>
#include "proc_fdinfo.h"
#include "proc_file.h"
#include "fs_engine.h"
#include "fs_control.h"
#include "fs_mounts.h"
#include "pid_namespace.h"
#include "task_registry.h"
#include "task_descriptor.h"
#include "fd_origins.h"
#include "fd_weak.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/magic.h>
#include "pinned_mount.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

struct fdinfo {
    atomic_uint references;
    int fd;
    struct stat stat;
    struct md_pid_namespace *view;
    char *text;
    size_t size;
    uint64_t mount_id, inode;
    uint64_t native_mount, native_inode;
    struct md_task_registry *tasks;
    struct md_fs_anchor *origin;
    struct md_fd_weak *subject;
    int task, number, ordered;
};
static void *retain(void *context) {
    struct fdinfo *f=context;
    atomic_fetch_add_explicit(&f->references,1,memory_order_relaxed); return f;
}
static void release(void *context) {
    struct fdinfo *f=context;
    if (atomic_fetch_sub_explicit(&f->references,1,memory_order_acq_rel)!=1) return;
    close(f->fd); md_pid_namespace_release(f->view); md_fs_anchor_release(f->origin);
    md_fd_weak_release(f->subject);
    free(f->text); free(f);
}
static int stat_info(void *context,struct stat *st) {
    *st=((struct fdinfo *)context)->stat; return 0;
}
static int access_info(void *context,const struct md_identity *identity,unsigned mode) {
    (void)context; (void)identity; return mode&(W_OK|X_OK) ? -EACCES : 0;
}
static int write_subject(FILE *out,const struct fdinfo *f,const struct md_fd_order *turn,int cloexec) {
    struct md_fd_object *object=md_fd_origins_object(turn->table,f->number,NULL);
    struct md_proc_file *file=md_proc_file_from_object(object);
    int error=-ESTALE;
    if (file && atomic_load_explicit(&object->weak,memory_order_acquire)==f->subject) {
        long status;
        error=md_proc_file_fcntl(file,F_GETFL,0,&status) ? 0 : -EIO;
        /* No carrier-specific fields belong to this regular proc file. */
        if (!error) fprintf(out,"pos:\t%" PRId64 "\nflags:\t0%lo\nmnt_id:\t%" PRIu64 "\nino:\t%" PRIu64 "\n",
            md_proc_file_position(file),(unsigned long)status|cloexec,f->mount_id,f->inode);
    }
    md_fd_object_release(object);
    return error;
}
static void write_pid(FILE *out,const char *name,long pid,struct md_pid_namespace *view,int nested) {
    struct md_pid_identity *id=pid>0 ? md_pid_namespace_find(view,(pid_t)pid) : NULL;
    pid_t visible=pid>0 ? md_pid_identity_number(id,view) : (pid_t)pid;
    fprintf(out,"%s\t%d",name,visible);
    if (nested && visible>0) {
        struct md_pid_namespace *views[33],*space=md_pid_identity_namespace(id);
        unsigned count=0;
        while (space && space!=view && count<32) {
            views[count++]=space; space=md_pid_namespace_parent(space);
        }
        while (count) fprintf(out,"\t%d",md_pid_identity_number(id,views[--count]));
    }
    fputc('\n',out); md_pid_identity_release(id);
}
static int refresh(struct fdinfo *f,const struct md_fd_order *turn) {
    if (lseek(f->fd,0,SEEK_SET)<0) return -errno;
    int copy=fcntl(f->fd,F_DUPFD_CLOEXEC,0);
    if (copy<0) return -errno;
    FILE *in=fdopen(copy,"r");
    if (!in) { int error=-errno; close(copy); return error; }
    char *text=NULL,*line=NULL; size_t size=0,capacity=0;
    FILE *out=open_memstream(&text,&size);
    if (!out) { int error=-errno; fclose(in); return error; }
    int error=0,has_pid=0,has_nested=0,has_mount=0,has_inode=0;
    int cloexec=-1;
    long target=0;
    errno=0;
    while (getline(&line,&capacity,in)>=0) {
        size_t prefix=!strncmp(line,"Pid:",4) ? 4 : !strncmp(line,"NSpid:",6) ? 6 : 0;
        if (!f->subject && prefix && f->view) {
            char *end; long pid=strtol(line+prefix,&end,10);
            if (end==line+prefix || pid>INT_MAX || pid<-1) { error=-EPROTO; break; }
            if (prefix==4) { has_pid=1; target=pid; }
            else has_nested=1;
            write_pid(out,prefix==4 ? "Pid:" : "NSpid:",pid,f->view,prefix==6);
        } else if (turn && !strncmp(line,"flags:",6)) {
            int marked=md_fd_mark_read(turn,f->number)==1;
            unsigned difference=md_fs_anchor_status_difference(f->origin);
            if (!marked && !f->subject && !difference) { fputs(line,out); continue; }
            /* Only CLOEXEC belongs to this particular slot. A pending
             * physical setter may not yet be visible in the kernel record. */
            char *end;
            unsigned long flags=strtoul(line+6,&end,8);
            if (end==line+6 || (*end && *end!='\n') || flags>UINT_MAX) { error=-EPROTO; break; }
            if (marked) flags|=O_CLOEXEC;
            if (f->subject) cloexec=(int)(flags&O_CLOEXEC);
            else fprintf(out,"flags:\t0%lo\n",flags^difference);
        } else if (f->subject) {
            /* Only the slot's CLOEXEC comes from this record. The mount
             * and inode of a projected proc file need not describe its
             * carrier. write_subject checks the exact OFD under the turn. */
            continue;
        } else if (f->mount_id && !strncmp(line,"mnt_id:",7)) {
            uint64_t current;
            if (md_fdinfo_mount_value(line+7,&current)) { error=-ESTALE; break; }
            if (turn && f->origin && md_fs_anchor_fd(f->origin)<0 && !f->native_mount)
                f->native_mount=current;
            if (current!=f->native_mount) {
                if (!f->origin) { error=-ESTALE; break; }
                /* A host proc view may report a logical mount ID. Recheck
                 * the exact anchored slot under its table turn instead. */
                f->ordered=1;
            }
            has_mount=1;
            fprintf(out,"mnt_id:\t%" PRIu64 "\n",f->mount_id);
            if (turn) fprintf(out,"ino:\t%" PRIu64 "\n",f->inode);
        } else if (f->mount_id && !strncmp(line,"ino:",4)) {
            uint64_t current;
            if (sscanf(line+4,"%" SCNu64,&current)!=1) { error=-ESTALE; break; }
            if (current!=f->native_inode) {
                if (!f->origin) { error=-ESTALE; break; }
                f->ordered=1;
            }
            has_inode=1;
            if (!turn) fprintf(out,"ino:\t%" PRIu64 "\n",f->inode);
        } else fputs(line,out);
    }
    /* Native kernels without CONFIG_PID_NS omit NSpid. A logical proc mount
     * still exposes the namespace chain owned by the runtime. */
    if (has_pid && !has_nested) write_pid(out,"NSpid:",target,f->view,1);
    if (ferror(in)) error=errno ? -errno : -EIO;
    if (!error && has_mount && !has_inode && f->task) {
        f->ordered=1;
        if (turn && !f->origin) {
            /* The native record supplies flags and mount, but not inode.
             * Typed subjects are checked by exact OFD under this same turn. */
            struct stat st;
            error=md_task_descriptor_stat(f->task,f->number,&st);
            if (!error && (uint64_t)st.st_ino!=f->native_inode) error=-ESTALE;
        }
    }
    if (!error && turn && f->subject)
        error=cloexec<0 ? -EPROTO : write_subject(out,f,turn,cloexec);
    if (ferror(out) && !error) error=errno ? -errno : -EIO;
    free(line); fclose(in);
    if (fclose(out) && !error) error=-errno;
    if (!error && (turn || f->origin)) {
        /* Two guest bind mounts can share BOTH native IDs. Do not publish a
         * cached guest mount after a peer replaced or unshared its FD slot. */
        struct md_fd_origins *files=NULL;
        if (md_task_registry_files(f->tasks,f->task,0,&files) || (turn && files!=turn->table)
                || (f->origin && !md_fd_origins_matches_native(files,f->number,f->origin))) error=-ESTALE;
        md_fd_origins_unpin(files);
    }
    if (error || (f->ordered && !turn)) free(text);
    else { free(f->text); f->text=text; f->size=size; }
    return error;
}
static long copy_text(struct fdinfo *f,void *out,size_t size,int64_t offset) {
    if ((uint64_t)offset>=f->size) return 0;
    if (size>f->size-(size_t)offset) size=f->size-(size_t)offset;
    memcpy(out,f->text+offset,size); return (long)size;
}
struct ordered_read {
    struct md_control_pending pending;
    struct md_fd_order turn;
    struct fdinfo *file;
    int64_t offset;
    size_t size;
};
static long ordered_resume(struct md_control_pending *p,void *out,size_t capacity) {
    struct ordered_read *read=(struct ordered_read *)p;
    if (md_fd_order_state(&read->turn)==MD_RESOURCE_ORDER_QUEUED) return MD_OPERATION_PENDING;
    int error=md_fd_order_start(&read->turn);
    if (error) return error;
    error=refresh(read->file,&read->turn);
    int released=md_fd_order_complete(&read->turn);
    if (error || released) return error ? error : released;
    size_t size=read->size<capacity ? read->size : capacity;
    return copy_text(read->file,out,size,read->offset);
}
static void ordered_dispose(struct md_control_pending *p) {
    struct ordered_read *read=(struct ordered_read *)p;
    if (read->turn.table) md_fd_order_cancel(&read->turn);
    release(read->file); free(read);
}
static long read_info(void *context,const struct md_control_actor *actor,unsigned operation,
        void *out,size_t size,int64_t offset,struct md_control_pending **pending) {
    struct fdinfo *f=context;
    if (operation!=MD_CONTROL_READ) return operation==MD_CONTROL_GETDENTS ? -ENOTDIR : -EBADF;
    if (offset<0) return -EINVAL;
    if (!size) return 0;
    if (offset && f->text) return copy_text(f,out,size,offset);
    free(f->text); f->text=NULL; f->size=0;
    if (!f->ordered) {
        int error=refresh(f,NULL);
        if (error || !f->ordered) return error ? error : copy_text(f,out,size,offset);
    }
    struct md_fd_origins *table=NULL;
    int error=md_task_registry_files(f->tasks,f->task,0,&table);
    if (error) {
        if (error!=-ESRCH) return error;
        /* Task death and a live, unmanaged table are different. The retained
         * kernel entry reports its own error and cannot follow a reused PID. */
        error=refresh(f,NULL);
        return error ? error : -EOPNOTSUPP;
    }
    struct ordered_read local={.file=f,.size=size,.offset=offset};
    int ready=md_fd_order_begin(table,&local.turn,actor->wakeup);
    md_fd_origins_unpin(table);
    if (ready<0) return ready;
    if (ready) {
        long result=ordered_resume(&local.pending,out,size);
        if (local.turn.table) md_fd_order_cancel(&local.turn);
        return result;
    }
    struct ordered_read *read=calloc(1,sizeof(*read));
    if (!read) { md_fd_order_cancel(&local.turn); return -ENOMEM; }
    error=md_fd_order_move(&local.turn,&read->turn);
    if (error) { md_fd_order_cancel(&local.turn); free(read); return error; }
    read->file=retain(f); read->size=size; read->offset=offset;
    read->pending=(struct md_control_pending){.resume=ordered_resume,.dispose=ordered_dispose,
        .deadline=INT64_MAX,.interruption=MD_CONTROL_PREPARATION};
    *pending=&read->pending;
    /* EVENT_WAIT: a preceding FD mutation publishes its result or the read is cancelled. */
    return MD_OPERATION_PENDING;
}
static const struct md_control_file_ops ops={.retain=retain,.release=release,.stat=stat_info,
    .access=access_info,.io=read_info,.filesystem=PROC_SUPER_MAGIC};
static int proc_mount(struct md_filesystem *fs,uint64_t *id) {
    struct md_statx proc;
    if (syscall(SYS_statx,AT_FDCWD,"/proc",0,STATX_MNT_ID,&proc)) return -errno;
    if (proc.stx_mask&STATX_MNT_ID) return md_fs_native_mount(fs,proc.stx_mnt_id,id);
    /* A proc control's carrier need not itself reside on the proc mount. */
    int fd=open("/proc",O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -errno;
    uint64_t native=0;
    int error=md_fdinfo_mount_id(fd,&native);
    close(fd);
    return error ? error : md_fs_native_mount(fs,native,id);
}
void md_fs_fdinfo(struct md_filesystem *fs,const struct md_fs_request *q,
        struct md_fs_result *result,const struct md_fs_output *output) {
    *result=(struct md_fs_result){.fd=-1};
    if (!fs->actor || !output || !output->control) { result->error=-EOPNOTSUPP; return; }
    struct fdinfo *f=calloc(1,sizeof(*f));
    if (!f) { result->error=-ENOMEM; return; }
    atomic_init(&f->references,1); f->fd=-1;
    if (q->fdinfo_slot.task) {
        f->tasks=fs->tasks; f->task=q->fdinfo_slot.task; f->number=q->fdinfo_slot.number;
        f->ordered=!!(q->mode&MD_FS_FDINFO_ORDERED_FLAGS);
        if (q->fdinfo_slot.native_origin) f->origin=md_fs_anchor_retain((struct md_fs_anchor *)q->origin[1]);
        if (md_fs_anchor_status_difference(f->origin)) f->ordered=1;
    }
    f->view=q->offset ? md_pid_namespace_by_inode((uint64_t)q->offset) : NULL;
    if (q->offset && !f->view && (uint64_t)q->offset!=md_pid_namespace_inode(NULL)) result->error=-ENOENT;
    if (!result->error && q->directory[1]<0 && f->origin) {
        /* The caller opened the real proc record. A plain native slot
         * supplies its inode and guest mount without opening the subject.
         * Validate the exact annotation under the same turn as each read. */
        struct md_fs_info info={0};
        result->error=md_fs_slot_info(fs,f->origin,&info,&f->native_inode);
        if (!result->error) {
            f->ordered=1; f->inode=info.inode; f->mount_id=info.mount_id;
        }
    } else if (!result->error && q->directory[1]>=0) {
        struct md_control_file control=q->control;
        struct md_proc_file *file=md_proc_file_from_control(control);
        struct md_control_file provider=md_proc_file_control(file);
        if (provider.ops && provider.ops->proc_path) {
            /* A held fdinfo must not keep the observed OFD or carrier alive. */
            f->subject=md_fd_weak_observe(md_proc_file_object(file));
            if (!f->subject) { result->error=-errno; release(f); return; }
            f->ordered=1;
        }
        const struct md_fs_anchor *origin=control.ops && control.ops->origin
            ? control.ops->origin(control.context) : q->origin[1];
        int pin=md_fs_anchor_fd(origin);
        struct md_fs_request metadata={.operation=MD_FS_FSTAT,
            .directory={pin>=0 ? pin : q->directory[1],-1},
            .origin={origin,NULL},.mode=MD_FS_STAT_MOUNT};
        struct md_fs_result info={.error=-EXDEV};
        if (control.ops) {
            struct stat st;
            info.error=control.ops->stat(control.context,&st);
            if (!info.error) {
                md_fs_stat_info(&st,&info.info);
                md_fs_anchor_mount_info(origin,&info.info);
            }
        } else md_fs_view_execute(fs,&metadata,&info,NULL);
        int retained_id=0;
        if (info.error==-ENOENT && !control.ops && !f->subject) {
            int r=md_fs_anchor_proc_directory_id(origin,q->directory[1],&f->native_mount,&f->native_inode);
            if (!r) {
                retained_id=1; info.error=0; info.info.inode=f->native_inode;
                md_fs_anchor_mount_info(origin,&info.info);
            } else if (r==-ESTALE) info.error=r;
        }
        if (info.error && (control.ops || info.error!=-EXDEV)) result->error=info.error;
        if (!info.error) { f->mount_id=info.info.mount_id; f->inode=info.info.inode; }
        struct md_statx native;
        if (!result->error && !f->subject && !retained_id) {
            if (syscall(SYS_statx,q->directory[1],"",AT_EMPTY_PATH,STATX_MNT_ID|STATX_INO,&native))
                result->error=-errno;
            else if (!(native.stx_mask&STATX_INO)) result->error=-EOPNOTSUPP;
            else {
                f->native_inode=native.stx_ino;
                result->error=md_pinned_mount_id(q->directory[1],&native,&f->native_mount);
            }
            if (!result->error && !f->mount_id && f->native_mount) {
                result->error=md_fs_native_mount(fs,f->native_mount,&f->mount_id);
                if (!control.ops) f->inode=native.stx_ino;
            }
        }
        if (!result->error && !origin && control.ops && control.ops->filesystem==PROC_SUPER_MAGIC)
            result->error=proc_mount(fs,&f->mount_id);
    }
    if (!result->error) {
        f->fd=fcntl(q->directory[0],F_DUPFD_CLOEXEC,0);
        if (f->fd<0) result->error=-errno;
    }
    int fd=-1;
    if (!result->error) {
        if (q->flags&O_PATH) {
            char path[64]; md_descriptor_path(path,0,f->fd);
            fd=open(path,O_CLOEXEC|O_PATH);
        } else fd=fcntl(f->fd,F_DUPFD_CLOEXEC,0);
        if (fd<0 || fstat(fd,&f->stat)) result->error=-errno;
    }
    if (!result->error) {
        f->stat.st_uid=fs->actor->identity.uid.effective;
        f->stat.st_gid=fs->actor->identity.gid.effective;
        result->error=md_fs_control_publish(fd,(struct md_control_file){&ops,f},NULL,
            &fs->actor->identity,(int)q->flags,result,output);
        fd=-1;
    }
    release(f);
    if (fd>=0) close(fd);
}
