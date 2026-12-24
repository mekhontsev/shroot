#define _GNU_SOURCE
#include <linux/netlink.h>
#include "adapter_buffer.h"
#include "clone_call.h"
#include "device_events.h"
#include "fd_inbox.h"
#include "fd_object.h"
#include "fd_origins.h"
#include "filesystem_ioctl.h"
#include "fs_path_call.h"
#include "fs_syscall_strings.h"
#include "fs_worker.h"
#include "guest_domain.h"
#include "guest_execution.h"
#include "guest_identity.h"
#include "identity_call.h"
#include "interception.h"
#include "interception_buffers.h"
#include "ipc_pid.h"
#include "linux_abi.h"
#include "mount_copy_service.h"
#include "namespace_broker.h"
#include "network_endpoint.h"
#include "network_namespace.h"
#include "owner_ids.h"
#include "proc_paths.h"
#include "pid_calls.h"
#include "pid_namespace.h"
#include "resource_order.h"
#include "seccomp_install.h"
#include "socket_calls.h"
#include "supervisor_actors.h"
#include "supervisor_descriptors.h"
#include "supervisor_domain.h"
#include "descriptor_calls.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_internal.h"
#include "supervisor_proc.h"
#include "supervisor_seccomp.h"
#include "supervisor_task.h"
#include "supervisor_transfer.h"
#include "task_resources.h"
#include "terminal_calls.h"
#include "uts_namespace.h"
static int guest_root_path(struct thread *t, long nr);
static int domain_path_apply(struct thread *t, long nr, const char *path);
static void domain_path_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r);

int plain_host_view(const struct thread *t) {
    return abi.files==MD_FILES_HOST && !(t->process_op.selectors&MD_ROUTE_HOST_VIEW);
}

/* While direct, the task owns a private, unchanged native view. Arm the
 * group before making that view mutable by a peer or a guest policy. For
 * clone3 the application arguments are only authoritative after capture. */
int host_view_change(const struct thread *t,const struct seccomp_data *call) {
    if (!plain_host_view(t) || t->phase!=IDLE || !t->entered || !t->ready
            || call->instruction_pointer==RAW_GATE || call->instruction_pointer==abi.task_return) return 0;
    unsigned long flags=call->args[0];
    switch (call->nr) {
    case SYS_clone: return md_clone_needs_view(flags);
    case SYS_unshare: return !!(flags&CLONE_NEWUSER);
    case SYS_setns: case SYS_chroot: case SYS_landlock_restrict_self: return 1;
    default: return md_identity_scalar_update(call->nr)
            || md_seccomp_filter_call(call->nr,flags,call->args[1]);
    }
}

/* Both notification and trace admission may leave a host operation at
 * its original syscall. Never infer that from an absent worker: directory
 * roots also have none, and a shared root can change between calls. */
int host_file_request(const struct thread *t,const struct seccomp_data *call) {
    if (abi.files!=MD_FILES_HOST || md_domain_restricted(t->resources.fs)
            || md_domain_scoped(t->resources.fs) || t->resources.landlock) return 0;
    if (t->identity.user_namespace && md_file_owner_call(call->nr)) return 0;
    if (!md_fs_name_flags_valid(call->nr,call->args[2],call->args[4])) return 0;
    switch (call->nr) {
    /* Directory entries themselves never follow the final image link.
     * The kernel reads both names and performs the mutation exactly once. */
#define ENTRY(name) case SYS_##name:
    MD_FILE_ENTRY_CALLS(ENTRY)
#undef ENTRY
        return 1;
    case SYS_linkat:
        if (!(call->args[4]&AT_SYMLINK_FOLLOW)) return 1;
        break;
    case SYS_fstat: case SYS_fstatfs: case SYS_fgetxattr: case SYS_flistxattr: case SYS_getdents64:
    case SYS_fsetxattr: case SYS_fremovexattr: case SYS_fchmod: case SYS_fchown:
    case SYS_fsync: case SYS_fdatasync: case SYS_syncfs: case SYS_lseek:
        return md_fd_origins_untracked(t->resources.files,(int)call->args[0]);
    case SYS_utimensat:
        if (!call->args[1]) return md_fd_origins_untracked(t->resources.files,(int)call->args[0]);
        break;
    case SYS_openat: case SYS_newfstatat: case SYS_statx: case SYS_readlinkat:
    case SYS_faccessat: case SYS_faccessat2: case SYS_statfs:
    case SYS_getxattr: case SYS_lgetxattr: case SYS_listxattr: case SYS_llistxattr:
    case SYS_setxattr: case SYS_removexattr: case SYS_fchmodat: case SYS_fchownat:
    case SYS_truncate:
        break;
    default: return 0;
    }
    /* A descriptor operand needs the same ownership proof as fstat.
     * Following a proc link may instead need the retained image. */
    unsigned path_arg=md_fs_syscall_strings(call->nr)&7;
    char path[PATH_MAX];
    if (!path_arg || read_string(t->pid,call->args[path_arg-1],path,sizeof(path))) return 0;
    if (!*path) {
        if ((call->nr==SYS_newfstatat || call->nr==SYS_statx)
                && md_fs_stat_flags(call->nr,call->args[2],call->args[3])<0) return 0;
        return md_fs_empty_descriptor(call->nr,call->args[2],call->args[3],call->args[4])
            && md_fd_origins_untracked(t->resources.files,(int)call->args[0]);
    }
    struct md_proc_path ref=md_proc_path_for(path,t->pid,t->tgid);
    if (ref.kind==MD_PROC_NONE) return 1;
    if (proc_native_view(ref.process,md_proc_target_kind(&ref))) return 1;
    /* These local links need no guest-root translation. A foreign table,
     * a controlled descriptor or a lookup through the link is different. */
    if (call->nr!=SYS_readlinkat || !ref.tail || *ref.tail) return 0;
    return ref.kind==MD_PROC_CWD || (ref.kind==MD_PROC_FD
        && md_fd_origins_untracked(t->resources.files,ref.descriptor));
}

static int guest_root_path(struct thread *t, long nr) {
    return nr == SYS_chroot && t->endpoint[0] && !md_domain_restricted(t->resources.fs);
}

static int domain_path_apply(struct thread *t, long nr, const char *path) {
    if (nr == SYS_chdir)
        return !strcmp(path, "/") ? md_domain_chdir_root(t->resources.fs) : -ENOTSUP;
    int error = md_domain_restrict(t->resources.fs, t->pid, path);
    if (!error) {
        root_changes++;
        /* CLONE_FS members may run without another ptrace stop. Revoke their
         * published eligibility before acknowledging the shared restriction. */
        if (broker) for (struct thread *member = threads; member; member = member->next)
            if (member->pid && member->resources.fs == t->resources.fs)
                CHECK(!md_broker_task(broker, member->pid, 0, RAW_GATE, abi.watch_return,NULL,0));
    }
    SUPERVISOR_TRACE("PROBE root-change pid=%d result=%d\n", t->pid, error);
    return error;
}

void domain_path_finish(struct thread *t, int error) {
    long nr=t->execution.request.nr;
    if (!error) error = domain_path_apply(t,nr,t->path_buffer);
    if (entry_pending(t)) { entry_complete(t,error); return; }
    struct user_pt_regs r = t->execution.registers;
    r.regs[0] = (uint64_t)error;
    if (!set_registers(t->pid, &r) || !restore_mask(t)) return;
    t->phase = IDLE; resume(t->pid, 0);
}

static void domain_path_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r) {
    if (guest_root_path(t,call->nr)) {
        execution_begin(t,call,r,"root-path-mask"); return;
    }
    int error=read_string(t->pid,call->args[0],t->path_buffer,sizeof(t->path_buffer));
    if (!transfer_denied(error)) {
        if (!error) error=domain_path_apply(t,call->nr,t->path_buffer);
        return_value(t, r, error); return;
    }
    CHECK(t->ready && t->phase == IDLE);
    execution_retain(t,call,r);
    const struct user_pt_regs *saved=NULL;
    if (!entry_pending(t)) {
        if (!save_signal_mask(t,&t->execution.mask,"get-mask")
                || !shield(t) || !skip(t->pid)) return;
        saved=&t->execution.registers;
    }
    transfer_via_task(t,saved,t->execution.request.args[0],t->path_buffer,
        sizeof(t->path_buffer),MD_TRANSFER_STRING,domain_path_finish);
}

static int uts_write_access(const struct thread *t) {
    return md_identity_capable_in(&t->identity,md_uts_namespace_owner(t->resources.uts),CAP_SYS_ADMIN)
        ? 0 : -EPERM;
}

void domain_buffer_control(struct thread *t,const struct supervisor_control_request *control) {
    long result=-EINVAL;
    switch (control->command) {
    case MD_BUFFER_UTS: {
        if (!t->fs.buffer.pool || t->fs.open.fd>=0 || t->phase!=DISPATCHING || control->args[0] || control->args[1]) break;
        long nr=t->execution.request.nr;
        if (nr!=SYS_uname && nr!=SYS_sethostname && nr!=SYS_setdomainname) break;
        struct md_buffer_span span;
        result=md_buffer_span(&t->fs.buffer,&span);
        if (!result && !t->resources.uts) result=-ENOTSUP;
        if (!result && nr==SYS_uname) md_uts_namespace_read(t->resources.uts,span.data);
        else if (!result) {
            result=uts_write_access(t);
            if (!result) result=md_uts_namespace_set(t->resources.uts,nr==SYS_setdomainname,
                span.data,(unsigned)t->execution.request.args[1]);
        }
        break;
    }
    }
    buffer_reply(t,result); adapter_progress();
}

void setns_complete(struct thread *t,int error) {
    CHECK(!md_resources_unshare_finish(&t->resources,&t->identity,&t->resource_change,error));
    struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span));
    ((struct md_pidfd_frame *)span.data)->result=error;
    buffer_reply(t,MD_PIDFD_DONE);
}

static void setns_filter_begin(struct thread *t) {
    if (entry_require_stop(t,MD_CONTEXT_POLICY,0,setns_filter_begin)) return;
    struct user_pt_regs continuation;
    if (registers(t->pid,&continuation)) process_filter_begin(t,MD_ROUTE_PID,&continuation,setns_prepared);
}

void setns_prepared(struct thread *t,long error) {
    if (!error && t->resource_change.pid_children_pending && !(t->process_op.selectors&MD_ROUTE_PID)) {
        setns_filter_begin(t);
        return;
    }
    if (!error && t->resource_change.join_mounts) {
        error=md_mount_join_submit(mount_copy_service,t->pid,t->resource_change.join_mounts,&t->descriptors.mount_copy);
        /* EVENT_WAIT: selected namespace root/cwd resolution. Cancellation
         * discards the entire unpublished namespace/credential candidate. */
        if (!error) return;
    }
    setns_complete(t,error);
}

struct md_device_events *domain_socket_events(const struct seccomp_data *call) {
    if (call->nr!=SYS_socket || (int)call->args[0]!=AF_NETLINK
            || (int)call->args[2]!=NETLINK_KOBJECT_UEVENT) return NULL;
    return md_fs_worker_device_events(filesystem);
}

/* Decode only the adapter's copy. Policy, debugger and restart state retain
 * the original registers. Output lengths are pointers, unlike input lengths. */
void domain_network_arguments(const struct seccomp_data *call,unsigned long a[6]) {
    memcpy(a,call->args,sizeof(call->args));
    a[0]=(unsigned)a[0];
    switch (call->nr) {
    case SYS_socket:
    case SYS_setsockopt:
    case SYS_getsockopt:
        a[1]=(unsigned)a[1]; a[2]=(unsigned)a[2];
        if (call->nr==SYS_setsockopt) a[4]=(unsigned)a[4];
        break;
    case SYS_ioctl:
    case SYS_listen:
        a[1]=(unsigned)a[1]; break;
    case SYS_bind:
    case SYS_connect:
    case SYS_sendmsg:
    case SYS_recvmsg:
        a[2]=(unsigned)a[2]; break;
    case SYS_sendto:
    case SYS_recvfrom:
    case SYS_accept4:
        a[3]=(unsigned)a[3];
        if (call->nr==SYS_sendto) a[5]=(unsigned)a[5];
        break;
    case SYS_sendmmsg:
    case SYS_recvmmsg:
        a[2]=(unsigned)a[2]; a[3]=(unsigned)a[3]; break;
    }
}

static int network_descriptor_call(long nr) {
    return nr==SYS_bind || nr==SYS_connect || nr==SYS_listen || nr==SYS_accept || nr==SYS_accept4
        || nr==SYS_setsockopt || nr==SYS_getsockopt || nr==SYS_getsockname || nr==SYS_getpeername
        || nr==SYS_ioctl || nr==SYS_read || nr==SYS_readv || nr==SYS_write || nr==SYS_writev
        || nr==SYS_sendto || nr==SYS_sendmsg || nr==SYS_sendmmsg
        || nr==SYS_recvfrom || nr==SYS_recvmsg || nr==SYS_recvmmsg;
}

unsigned domain_descriptor_policy(struct thread *t,const struct seccomp_data *call) {
    if (call->nr==SYS_socket) return domain_socket_events(call) ? MD_DISPATCH_DEVICE_EVENTS : 0;
    if (!network_descriptor_call(call->nr)) return 0;
    struct md_fd_object *object=md_fd_origins_object(t->resources.files,(int)call->args[0],NULL);
    unsigned policy=0;
    int interface=call->nr==SYS_ioctl && md_network_interface_ioctl(call->args[1])
        && md_network_socket_namespace(object);
    if (md_network_socket_offline(object)) policy|=MD_DISPATCH_OFFLINE_SOCKET;
    if (md_network_socket_control(object) || interface) policy|=MD_DISPATCH_NETWORK_CONTROL;
    if (md_network_endpoint_is(object) && !interface) {
        policy|=MD_DISPATCH_NETWORK_DATA;
        if ((call->nr==SYS_getsockopt || call->nr==SYS_setsockopt) && md_network_endpoint_local_carrier(object))
            policy|=MD_DISPATCH_LOCAL_INET_OPTION;
    }
    if (md_device_events_is(object)) policy|=MD_DISPATCH_DEVICE_EVENTS;
    md_fd_object_release(object);
    return policy;
}
int domain_ioctl(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r,unsigned policy) {
    if (policy&MD_DISPATCH_NETWORK_ADAPTER) { execution_begin(t,call,r,"network-call-mask"); return 1; }
    if (policy&MD_DISPATCH_OFFLINE_SOCKET) { return_value(t,r,-ENOTTY); return 1; }
    unsigned command=(unsigned)call->args[1];
    if (md_terminal_identity_command(command) || md_terminal_attributes_command(command)
            || md_pidfd_namespace_command(command)
            || md_filesystem_ioctl_command(command)) {
        execution_begin(t,call,r,"descriptor-ioctl-mask"); return 1;
    }
    return 0;
}
/* Both private bootstrap delivery and metadata export receive an already
 * open description. Autobind takes a family only, never a filesystem name. */
static int inbox_receiver_call(const struct seccomp_data *call,int channel) {
    switch (call->nr) {
    case SYS_socket:
        return call->args[0]==AF_UNIX && call->args[1]==MD_INBOX_TYPE && !call->args[2];
    case SYS_bind: return call->args[2]==sizeof(sa_family_t);
    case SYS_listen: return call->args[1]==1;
    case SYS_accept4: return !call->args[1] && !call->args[2] && call->args[3]==MD_INBOX_FLAGS;
    case SYS_getsockopt:
        return call->args[1]==SOL_SOCKET && (call->args[2]==SO_PEERCRED || (channel && call->args[2]==SO_COOKIE));
    default: return 0;
    }
}
int domain_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r, unsigned long cookie) {
    long nr = call->nr;
    /* Descriptor-table ioctls retain native validation and FD bookkeeping;
     * a managed/offline socket does not give them network semantics. */
    if (nr==SYS_ioctl && (cookie==MD_INTERCEPT_FD || cookie==MD_INTERCEPT_PROC)) return 0;
    if (nr==SYS_fcntl && (unsigned)call->args[1]==F_GETFD && cookie==MD_INTERCEPT_FD) return 0;
    if (nr==SYS_pidfd_getfd && t->ready && t->phase==IDLE) {
        execution_begin(t,call,r,"descriptor-copy-mask"); return 1;
    }
    if (nr==SYS_reboot && t->phase==IDLE) {
        if (entry_context(t,MD_CONTEXT_PROCESS)) return 1;
        struct md_pid_namespace *space=md_pid_identity_namespace(t->resources.pid);
        int error=md_pid_namespace_reboot(space,&t->identity,call->args[0],call->args[1],call->args[2]);
        if (error<0) { return_value(t,r,error); return 1; }
        struct md_pid_identity *init=md_pid_namespace_lookup(space,1);
        pid_t target=md_pid_identity_native(init);
        md_pid_identity_release(init);
        if (target<=0) { return_value(t,r,-ESRCH); return 1; }
        /* Never issue a host reboot. PID 1 death uses the existing namespace
         * descendant owner; parent wait translation retains the Linux reason. */
        if (kill(target,SIGKILL)) {
            return_value(t,r,-errno); return 1;
        }
        md_pid_namespace_reboot_started(space,error);
        if (t->tgid==target) { resume(t->pid,0); return 1; }
        int number=SYS_exit;
        struct iovec call={&number,sizeof(number)};
        r->regs[8]=number; r->regs[0]=0;
        if (set_registers(t->pid,r) && tracee_request(t,PTRACE_SETREGSET,(void *)NT_ARM_SYSTEM_CALL,&call,"namespace-reboot-exit"))
            resume(t->pid,0);
        return 1;
    }
    if (t->ready && t->entered && t->phase==IDLE && cookie==MD_INTERCEPT_OBSERVE && call->instruction_pointer!=RAW_GATE
            && md_seccomp_filter_call(nr,call->args[0],call->args[1])) {
        if (entry_context(t,MD_CONTEXT_POLICY)) return 1;
        /* Revoke existing entries before filter commit, including TSYNC. The
         * guest preflight revokes new registration in its own address space;
         * a protected fork need not grant the supervisor memory-write access. */
        if (!filter_revoke_entry(t,call)) return 1;
        filter_install_begin(t,call,r); return 1;
    }
    if (t->phase==PROCESS_INIT_EXIT && nr==SYS_prctl && call->instruction_pointer==RAW_GATE
            && call->args[0]==PR_SET_CHILD_SUBREAPER && call->args[1]==1
            && !call->args[2] && !call->args[3] && !call->args[4] && !call->args[5]) {
        /* This is the namespace owner's pending birth operation, not a guest
         * request against its restricted root. Kernel filters still apply. */
        resume(t->pid,0); return 1;
    }
    if (abi.files!=MD_FILES_NATIVE && t->phase==IDLE && !(t->process_op.selectors&MD_ROUTE_PID)
            && ((nr==SYS_clone || nr==SYS_unshare) && (call->args[0]&CLONE_NEWPID))) {
        if (entry_context(t,MD_CONTEXT_BIRTH)) return 1;
        t->process_op.preflight=MD_ROUTE_PID;
        execution_begin(t,call,r,"pid-filter-mask");
        return 1;
    }
    if (nr == SYS_socket) {
        int error = md_domain_socket_error((int)call->args[0], (int)call->args[2]);
        if (error) { return_value(t, r, error); return 1; }
    }
    if (t->ready && t->phase==IDLE) {
        /* Exec owns a private table from buffer preparation through image
         * entry. Its receiver cannot use the network adapter to obtain the
         * adapter's own buffer. Leave the actual call to the host kernel. */
        if (!t->entered && cookie==MD_INTERCEPT_NATIVE && call->instruction_pointer==RAW_GATE
                && fd_inbox_required() && md_memory_buffers(t->memory) && inbox_receiver_call(call,0))
            return 0;
        unsigned policy=domain_descriptor_policy(t,call);
        int native_payload=md_socket_payload_native(nr,call->args[4])
            && !(policy&(MD_DISPATCH_NETWORK_CONTROL|MD_DISPATCH_DEVICE_EVENTS));
        /* No pathname, peer address or ancillary result needs adaptation.
         * Keep blocking IO at its original PC/mask so signals and a debugger
         * interrupt do not wait for an internal adapter to finish reading. */
        if (native_payload) { native_continue(t); return 1; }
        if (nr==SYS_ioctl) {
            if (domain_ioctl(t,call,r,policy)) return 1;
        } else if ((policy&MD_DISPATCH_NETWORK_ADAPTER) || (nr==SYS_socket && md_network_namespace_managed(t->resources.network))) {
            execution_begin(t,call,r,"network-call-mask");
            return 1;
        }
        if ((policy&MD_DISPATCH_OFFLINE_SOCKET) && (nr==SYS_bind || nr==SYS_connect || nr==SYS_listen
                || (nr==SYS_setsockopt && (int)call->args[1]==SOL_SOCKET && (int)call->args[2]==SO_PASSCRED))) {
            return_value(t,r,-EOPNOTSUPP); return 1;
        }
    }
    if (nr == SYS_unshare) {
        if (t->phase==DISPATCHING && t->execution.request.nr==SYS_close_range
                && call->instruction_pointer==RAW_GATE && call->args[0]==CLONE_FILES) {
            fd_begin(t,call,r,MD_INTERCEPT_FD); return 1;
        }
        CHECK(t->phase == IDLE);
        if (!(call->args[0]&CLONE_NEWUSER) && md_resources_namespace_flags(call->args[0])
                && !md_identity_capable(&t->identity,CAP_SYS_ADMIN)) {
            return_value(t,r,-EPERM); return 1;
        }
        fd_begin(t,call,r,0);
        return 1;
    }
    if (nr == SYS_setns) {
        execution_begin(t,call,r,"namespace-entry-mask");
        return 1;
    }
    if (nr==SYS_clone3 && !t->process_op.clone_prepared) {
        if (entry_context(t,MD_CONTEXT_BIRTH)) return 1;
        CHECK(t->phase==IDLE);
        t->process_op.legacy_birth=0;
        execution_begin(t,call,r,"clone-arguments-mask");
        return 1;
    }
    if (md_clone_call(nr)) {
        if (entry_context(t,MD_CONTEXT_BIRTH)) return 1;
        unsigned long flags=(uint32_t)call->args[0];
        if (nr==SYS_clone3) {
            struct md_buffer_span span; CHECK(!md_buffer_span(&t->fs.buffer,&span));
            flags=((struct clone_args *)span.data)->flags;
        }
        if (abi.files==MD_FILES_NATIVE && md_resources_namespace_flags(flags)) {
            return_value(t,r,-EOPNOTSUPP); return 1;
        }
        if (plain_host_view(t) && md_clone_needs_view(flags)) {
            return_value(t,r,-EPROTO); return 1;
        }
        if ((flags&CLONE_PARENT) && md_pid_identity_number(t->resources.pid_group,
                md_pid_identity_namespace(t->resources.pid))==1) {
            return_value(t,r,-EINVAL); return 1;
        }
        if (!md_resources_clone_supported(flags)) {
            return_value(t, r, -EINVAL); return 1;
        }
        if (!(flags&CLONE_NEWUSER) && md_resources_namespace_flags(flags)
                && !md_identity_capable(&t->identity,CAP_SYS_ADMIN)) {
            return_value(t,r,-EPERM); return 1;
        }
        t->process_op.cloning=flags; return 0;
    }
    if (nr == SYS_chroot) {
        if ((admitted_path || virtual_identity) && !md_identity_may_chroot(&t->identity)) return_value(t, r, -EPERM);
        else domain_path_call(t,call,r);
        return 1;
    }
    if (nr==SYS_sethostname || nr==SYS_setdomainname) {
        int error=uts_write_access(t);
        if (error) {
            return_value(t,r,error); return 1;
        }
        if (cookie==MD_INTERCEPT_DISPATCH) return 0;
    }
    if (!md_domain_restricted(t->resources.fs)) return 0;
    if (cookie==MD_INTERCEPT_NATIVE && call->instruction_pointer==RAW_GATE
            && fd_inbox_required() && export_admitting(t) && inbox_receiver_call(call,1)) {
        resume(t->pid,0); return 1;
    }
    /* FD selectors require adapter admission for the new slot as well as the
     * kernel table mutation. A restricted root does not turn that dispatch
     * into an unobserved native dup, losing the retained object's identity. */
    if (cookie==MD_INTERCEPT_DISPATCH && md_descriptor_duplicate_call(nr,(unsigned)call->args[1])) return 0;
    /* These selectors operate on retained descriptions, not paths. Their
     * owners validate typed IO and recheck reused slots before native IO;
     * a restricted root must not revoke an already opened pipe or proc file. */
    if (cookie==MD_INTERCEPT_PROC || cookie==MD_INTERCEPT_WATCH) return 0;
    if (t->phase==PROC_OPENING && t->metadata.step==METADATA_PROC_OPEN && cookie==MD_INTERCEPT_NATIVE
            && nr==SYS_openat && (int)call->args[0]==t->metadata.proc_directory
            && call->args[1]==abi.proc_open_path && call->args[2]==t->notification.data.args[2]
            && !call->args[3]
            && md_fd_order_state(&t->metadata.files)==MD_RESOURCE_ORDER_RUNNING) {
        resume(t->pid,0); return 1;
    }
    /* UTS identity is independent of the restricted filesystem. */
    if (nr == SYS_uname && cookie == MD_INTERCEPT_DISPATCH) return 0;
    if (cookie==MD_INTERCEPT_DISPATCH && (md_domain_ipc_call(nr) || nr==SYS_pipe2)) return 0;
    if (nr == SYS_kill || nr == SYS_tgkill || nr == SYS_tkill) {
        long target = (long)call->args[nr == SYS_tgkill ? 1 : 0];
        struct thread *destination = target > 0 ? find_thread(target) : NULL;
        if (destination && destination->born) {
            native_continue(t); return 1;
        }
        return_value(t, r, -EPERM); return 1;
    }
    if (md_domain_native_call(call)) {
        if (cookie == MD_INTERCEPT_OBSERVE || cookie == MD_INTERCEPT_WATCH
                || cookie==MD_INTERCEPT_FD || cookie==MD_INTERCEPT_PROC || cookie==MD_INTERCEPT_MEMORY) return 0;
        native_continue(t); return 1;
    }
    int error = cookie == MD_INTERCEPT_DISPATCH ? md_domain_path_error(t->resources.fs) : -EPERM;
    if (nr == SYS_chdir) {
        domain_path_call(t,call,r);
        return 1;
    }
    if (error && ++restricted_denials <= 32)
        SUPERVISOR_TRACE("PROBE restricted pid=%d nr=%ld result=%d\n", t->pid, nr, error);
    return_value(t, r, error); return 1;
}
