#define _GNU_SOURCE
#include "descriptor_calls.h"
#include "namespace.h"
#include "file_metadata.h"
#include "adapter_buffer.h"
#include "fd_client.h"
#include "guest_execution.h"
#include "fd_filter.h"
#include "pair_receipt.h"
#include "fs_buffer.h"
#include "fs_path_call.h"
#include "watch_calls.h"
#include "interception.h"
#include "proc_control.h"
#include "pid_calls.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include "statx_abi.h"
#include <sys/sysmacros.h>

long md_descriptor_kind(int fd) {
    return md_fd_control(MD_FD_KIND,0,fd,0);
}
long md_descriptor_duplicate(const struct md_fs *fs, long nr, const unsigned long *a) {
    unsigned command=(unsigned)a[1];
    if (nr==SYS_fcntl && command!=F_DUPFD && command!=F_DUPFD_CLOEXEC)
        return md_raw(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
    unsigned required;
    void *buffer=NULL;
    if (nr==SYS_pidfd_getfd) {
        long prepared=md_pidfd_copy_begin(a,&buffer);
        if (prepared<0) return prepared;
        required=(unsigned)prepared;
    } else for (;;) {
        struct md_fd_observation view=md_fd_observe((int)a[0]);
        if (view.selectors<0) return view.selectors;
        long watched=view.selectors ? 0 : md_watch_contains(fs,(int)a[0]);
        /* Provider discovery captures its own FD inputs. Do not nest it under
         * the mutation turn. A changed table retries discovery before any
         * duplicate/filter side effect; once admitted, the turn spans both. */
        long current=md_fd_control(MD_FD_DUPLICATE_BEGIN,view.generation,0,0);
        if (current==-EAGAIN) continue;
        if (current<0) return current;
        if (watched<0) {
            md_fd_control(MD_FD_DUPLICATE_END,0,0,0); return watched;
        }
        required=(unsigned)current|(watched>0 ? 1U<<MD_FD_SELECTOR_WATCH : 0);
        break;
    }
    long result=0;
    if (nr==SYS_dup3 && (int)a[1]>=0 && (int)a[0]!=(int)a[1] && !((unsigned)a[2]&~O_CLOEXEC)) {
        /* Admission failure must not replace the caller's destination. */
        result=md_fd_filter_arm_mask(required,(int)a[1]);
    } else if (nr!=SYS_dup3) result=md_fd_filter_before_allocation(required);
    if (!result) result=md_guest_native_call(nr,a);
    if (buffer && result==-ENOSYS) {
        result=md_guest_buffer_control(MD_BUFFER_PIDFD_EXPORT,0,0);
        if (result==MD_PIDFD_LOCAL_DUP) {
            unsigned long args[6]={a[1],F_DUPFD_CLOEXEC,0};
            result=md_guest_native_call(SYS_fcntl,args);
        } else if (!result) {
            /* The source description and its origin are now independent of
             * both tables. Delivery owns its own ordered destination turn. */
            result=md_fd_control(MD_FD_DUPLICATE_END,0,0,0);
            if (!result) result=md_adapter_receive_fd(buffer,O_CLOEXEC,MD_FS_BUFFER_RIGHTS_BEGIN);
            if (result>=0) {
                long error=md_fd_filter_arm_mask(required,(int)result);
                if (error) { RAW1(close,result); result=error; }
            }
            md_adapter_buffer_release();
            return result;
        }
    }
    if (result>=0 && nr!=SYS_dup3) {
        long activation=md_fd_filter_arm_mask(required,(int)result);
        if (activation) {
            md_guest_native_call(SYS_close,(unsigned long[6]){(unsigned long)result});
            result=activation;
        }
    }
    long released=md_fd_control(MD_FD_DUPLICATE_END,0,0,0);
    if (buffer) md_adapter_buffer_release();
    return result<0 ? result : released<0 ? released : result;
}
static long pair_identity(const struct md_pair_receipt *shared) {
    /* A task-local query is cheaper unless each call needs a checkpoint.
     * Request local cookies only if capture failed before registration. */
    if (shared->capture_cookies) {
        long result=md_fd_control(MD_FD_PAIR_IDENTITY,0,0,0);
        if (result!=MD_PAIR_NEED_COOKIES) return result;
    }
    uint64_t cookies[2];
    for (unsigned i=0;i<2;++i) {
        unsigned length=sizeof(cookies[i]);
        long result=RAW5(getsockopt,shared->ends[i],SOL_SOCKET,SO_COOKIE,&cookies[i],&length);
        if (result<0) return result;
        if (length!=sizeof(cookies[i]) || !cookies[i]) return -EPROTO;
    }
    return md_fd_control(MD_FD_PAIR_IDENTITY,0,cookies[0],cookies[1]);
}
long md_pair_create(long nr,const unsigned long *a,struct md_pair_result *pair) {
    int *output=(int *)a[nr==SYS_pipe2 ? 0 : 3];
    struct md_pair_receipt *shared=pair->receipt;
    int *ends=shared ? shared->ends : pair->ends;
    ends[0]=ends[1]=-1;
    struct md_entry_native local={0};
    struct md_entry_native *create=shared ? &shared->create : &local;
    create->number=nr;
    create->args[0]=nr==SYS_pipe2 ? (uintptr_t)ends : a[0];
    create->args[1]=a[1];
    if (nr==SYS_socketpair) {
        create->args[2]=a[2];
        create->args[3]=(uintptr_t)ends;
    }
    long result=md_guest_native_record(create);
    if (result<0) {
        /* socketpair can put reserved numbers before creation fails. They
         * are output, not installed FDs. Preserve the kernel's write and
         * its earlier copy fault without acquiring rollback custody. */
        if (ends[0]>=0) {
            long copied=md_write_memory(output,ends,ends[1]>=0 ? sizeof(pair->ends) : sizeof(int));
            if (copied<0) result=copied;
        }
        pair->ends[0]=pair->ends[1]=-1;
        return result;
    }
    if (!shared) return md_write_memory(output,ends,sizeof(pair->ends));
    memcpy(pair->ends,ends,sizeof(pair->ends));
    if (pair->identify) {
        result=pair_identity(shared);
        if (result<0) return result;
    }
    return md_pair_store(output,ends,&shared->delivered);
}
void md_pair_cancel(struct md_pair_result *pair) {
    /* close is itself ordered. Only a sole owner can use its authenticated
     * kernel result after releasing the creation turn. */
    if (!pair->receipt && pair->ends[0]>=0) {
        RAW1(close,pair->ends[0]); RAW1(close,pair->ends[1]);
        pair->ends[0]=pair->ends[1]=-1;
    }
}
long md_descriptor_pair(long nr,const unsigned long *a,struct md_pair_result *pair) {
    pair->ends[0]=pair->ends[1]=-1;
    long result=md_fd_pair_begin(&pair->receipt);
    if (result<0) return result;
    if (result) result=md_fd_filter_prepare_all((unsigned)result);
    if (!result) result=md_pair_create(nr,a,pair);
    if (result<0 && pair->receipt && pair->ends[0]>=0) {
        long rollback=md_fd_control(MD_FD_PAIR_ABORT,0,0,0);
        return rollback<0 ? rollback : result;
    }
    long published=md_fd_control(MD_FD_PAIR_END,0,result<0 ? -1 : pair->ends[0],result<0 ? -1 : pair->ends[1]);
    if (!result) result=published;
    if (result<0) md_pair_cancel(pair);
    return result;
}
long md_descriptor_metadata(const struct md_fs *fs,int fd, long nr, const unsigned long *a) {
    long flags=RAW2(fcntl,fd,F_GETFL);
    if (flags<0) return flags;
    if ((flags&O_PATH) && (nr==SYS_fchown || nr==SYS_fchmod)) return -EBADF;
    if (nr==SYS_getdents64 || nr==SYS_fchdir) return -ENOTDIR;
    if (nr==SYS_fstatfs || nr==SYS_statfs) {
        long result=RAW2(fstatfs,fd,a[1]);
        return result==-EACCES || result==-EPERM ? md_namespace_fstatfs(fs,fd,(void *)a[1]) : result;
    }
    if (nr!=SYS_fstat && nr!=SYS_newfstatat && nr!=SYS_statx && nr!=SYS_fchown && nr!=SYS_fchownat
            && nr!=SYS_fchmod && nr!=SYS_fchmodat && nr!=SYS_fchmodat2) return -EOPNOTSUPP;
    if ((nr==SYS_fchownat || nr==SYS_fchmodat2)
            && ((unsigned)a[nr==SYS_fchownat ? 4 : 3]&~(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW))) return -EINVAL;
    if ((nr==SYS_newfstatat || nr==SYS_statx) && md_fs_stat_flags(nr,a[2],a[3])<0) return -EINVAL;
    long memory=md_adapter_buffer_take();
    if (memory<0) return memory;
    struct stat *st=(void *)memory;
    long result=RAW2(fstat,fd,st);
    if (!result) result=md_guest_buffer_control(MD_BUFFER_DESCRIPTOR_META,(unsigned)fd,nr);
    if (!result && (nr==SYS_fstat || nr==SYS_newfstatat))
        result=md_write_memory((void *)a[nr==SYS_fstat ? 1 : 2],st,sizeof(*st));
    else if (!result && nr==SYS_statx) {
        struct md_statx value;
        md_stat_statx(st,&value);
        result=md_write_memory((void *)a[4],&value,sizeof(value));
    }
    long released=md_adapter_buffer_release();
    return result ? result : released;
}
