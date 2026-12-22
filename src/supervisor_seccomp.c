#define _GNU_SOURCE
#include <sys/ioctl.h>
#include "classic_filter.h"
#include "control_file.h"
#include "event_signal.h"
#include "cooperative_native.h"
#include "fd_filter.h"
#include "fd_object.h"
#include "fd_origins.h"
#include "fd_selector.h"
#include "guest_debugger.h"
#include "interception.h"
#include "interception_buffers.h"
#include "interception_memory.h"
#include "interception_route.h"
#include "linux_abi.h"
#include "namespace_broker.h"
#include "proc_file.h"
#include "process_owner.h"
#include "resource_order.h"
#include "seccomp_capture.h"
#include "seccomp_install.h"
#include "seccomp_listener.h"
#include "seccomp_notify.h"
#include "seccomp_policy.h"
#include "seccomp_program.h"
#include "signal_actions.h"
#include "signal_delivery.h"
#include "signal_pending.h"
#include "signal_view.h"
#include "supervisor_actors.h"
#include "supervisor_debug.h"
#include "fd_mutation.h"
#include "supervisor_descriptors.h"
#include "supervisor_domain.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_identity.h"
#include "supervisor_internal.h"
#include "supervisor_memory.h"
#include "supervisor_notifications.h"
#include "supervisor_robust.h"
#include "supervisor_seccomp.h"
#include "supervisor_signals.h"
#include "supervisor_task.h"
#include "svc_frame.h"
#include "svc_payload.h"
#include "svc_registry.h"
#include "svc_runtime.h"
#include "syscall_catalog.h"
#include "syscall_result.h"
#include "task_call.h"
#include "task_checkpoint.h"
#include "task_copy.h"
#include "task_helper.h"
#include "task_pending.h"
#include "task_quiesce.h"
#include "task_status.h"
#include "task_stop.h"

static int guest_policy_boundary(const struct thread *t,const struct seccomp_data *call);
static int filter_listener_prepare(struct thread *t);
static void policy_admission_retain(struct thread *t,int pending);
static const struct md_interception_routes *interception_routes(void);
static int guest_notification_publish(struct thread *t,const struct seccomp_notif *q);
static int host_policy_deliver(struct thread *t,struct user_pt_regs *regs,const siginfo_t *info,int deferred);
static int host_policy_dispatch(struct thread *t,struct user_pt_regs *regs,const struct seccomp_data *call);
static void filter_install_retired(struct thread *t,long result);
static int filter_listener_admit(struct thread *t);
static int policy_pending_visit(void *context,const siginfo_t *info);
static int policy_sync_begin(struct thread *t);
static void policy_sync_release(struct thread *t);

struct md_task_quiesce *policy_barrier;

struct thread *policy_installer;

static int policy_barrier_ready;

void filter_service_gates(struct md_seccomp_gate gates[FILTER_SERVICE_GATES]) {
    /* The base filter already owns every bootstrap carrier and its cookie or
     * listener. A later guest filter only admits this service code; duplicating
     * its dispatch would add permanent instructions to every policy layer. */
    gates[0]=(struct md_seccomp_gate){abi.code_begin,abi.code_end,-1,SECCOMP_RET_ALLOW};
}

int guest_service_gates_bound(const struct thread *t) {
    /* A portable entry view alone does not establish this image's service
     * gates. Host policy independently checks the actual carrier syscall. */
    if (!t->seccomp.policy) return 0;
    struct md_seccomp_gate gates[FILTER_SERVICE_GATES];
    filter_service_gates(gates);
    return md_seccomp_policy_internal_gates(t->seccomp.policy,gates,FILTER_SERVICE_GATES);
}

static struct md_seccomp_route filter_service_route(const struct md_seccomp_gate *gates,size_t count,uint64_t image) {
    /* Size fallback removes resident ranges, never admission before guest BPF:
     * an implicit BPF exit cannot be intercepted by a return epilogue. */
    return (struct md_seccomp_route){.notify_cookie=MD_INTERCEPT_NOTIFY,
        .gates=gates,.gate_count=count,.entry_first=1,.entry_image=image,
        .internal_gate_count=FILTER_SERVICE_GATES};
}

struct md_seccomp_policy *admission_policy(const struct thread *t) {
    return t->seccomp.admission_policy_valid ? t->seccomp.admission_policy : t->seccomp.policy;
}

static int guest_policy_boundary(const struct thread *t,const struct seccomp_data *call) {
    /* Helpers execute an already admitted original call. Their scratch
     * arguments and service PC are not another application policy request. */
    uintptr_t pc=call->instruction_pointer;
    return t->entered && t->phase==IDLE && pc!=RAW_GATE && pc!=abi.task_return
        && !(pc>=abi.code_begin && pc<abi.code_end);
}

static uint32_t guest_trace_decision(struct thread *t,const struct seccomp_data *call) {
    if (!guest_policy_boundary(t,call) || !md_seccomp_policy_may_trace(admission_policy(t)))
        return SECCOMP_RET_ALLOW;
    uint32_t decision;
    CHECK(!md_seccomp_policy_eval(admission_policy(t),call,&decision));
    /* Guest TRACE cookies are not service selectors. USER_NOTIF also outranks
     * TRACE, so both interception channels need this original-call decision. */
    return decision;
}

static int guest_trace_stop(struct thread *t,const struct user_pt_regs *regs,
        enum md_task_call_boundary boundary) {
    SUPERVISOR_TRACE("PROBE guest-trace-stop pid=%d nr=%d pc=%llx cookie=%u boundary=%u args=%llx,%llx,%llx\n",
        t->pid,t->seccomp.trace.call.nr,(unsigned long long)regs->pc,t->seccomp.trace.data,boundary,
        (unsigned long long)t->seccomp.trace.call.args[0],
        (unsigned long long)t->seccomp.trace.call.args[1],
        (unsigned long long)t->seccomp.trace.call.args[2]);
    t->seccomp.trace.boundary=boundary;
    t->seccomp.trace.number=t->seccomp.trace.call.nr;
    t->seccomp.trace.stage=GUEST_TRACE_STOPPED;
    struct user_pt_regs result=*regs;
    /* ARM64 initializes the skipped-call result before seccomp admission.
     * A promoted notification or host TRAP retains arguments instead of that
     * kernel boundary. Preserve orig_x0 in call, but publish the entry result. */
    if (boundary!=MD_TASK_CALL_SECCOMP && t->seccomp.trace.call.nr==-1) result.regs[0]=-ENOSYS;
    if (!set_registers(t->pid,&result)) return 1;
    if (md_debugger_seccomp(debugger,t->pid,&t->seccomp.trace.call,result.sp,t->seccomp.trace.data)) return 1;
    t->seccomp.trace.stage=GUEST_TRACE_NONE;
    return_task_value(t,&result,-ENOSYS,boundary); return 1;
}

int guest_trace_begin(struct thread *t,const struct seccomp_data *call,const struct user_pt_regs *regs,
        const struct seccomp_notif *notification,enum md_task_call_boundary boundary) {
    uint32_t decision=guest_trace_decision(t,call);
    if ((decision&SECCOMP_RET_ACTION_FULL)!=SECCOMP_RET_TRACE) return 0;
    if (notification && !(t->debug.options&PTRACE_O_TRACESECCOMP)) {
        struct seccomp_notif_resp reply={.id=notification->id,.error=-ENOSYS};
        CHECK(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply) || errno==ENOENT);
        return 1;
    }
    if (t->seccomp.trace.stage!=GUEST_TRACE_NONE)
        fprintf(stderr,"Shroot: overlapping policy admission pid=%d stage=%d old=%d/%#llx new=%d/%#llx boundary=%u\n",
            t->pid,t->seccomp.trace.stage,t->seccomp.trace.call.nr,
            (unsigned long long)t->seccomp.trace.call.instruction_pointer,call->nr,
            (unsigned long long)call->instruction_pointer,boundary);
    CHECK(t->seccomp.trace.stage==GUEST_TRACE_NONE);
    t->seccomp.trace.data=decision&SECCOMP_RET_DATA;
    t->seccomp.trace.call=*call;
    if (notification) {
        t->seccomp.trace.stage=GUEST_TRACE_PROMOTING;
        delegate_begin(t,notification); return 1;
    }
    return guest_trace_stop(t,regs,boundary);
}

void guest_trace_promoted(struct thread *t,const struct user_pt_regs *regs) {
    CHECK(t->seccomp.trace.stage==GUEST_TRACE_PROMOTING);
    guest_trace_stop(t,regs,MD_TASK_CALL_USER);
}

int guest_trace_recheck(struct thread *t,const struct seccomp_data *call) {
    if (t->seccomp.trace.stage!=GUEST_TRACE_ADMISSION && t->seccomp.trace.stage!=GUEST_TRACE_HOST) return 0;
    int matches=!memcmp(call,&t->seccomp.trace.call,sizeof(*call));
    t->seccomp.trace.stage=matches ? GUEST_TRACE_DISPATCH : GUEST_TRACE_NONE;
    return matches;
}

static int trace_decision_complete(struct thread *t,const struct seccomp_data *call) {
    /* TRACE has already been delivered. Only ALLOW likewise needs no
     * further action; even LOG must go through ordinary admission. */
    uint32_t action=guest_trace_decision(t,call)&SECCOMP_RET_ACTION_FULL;
    return action==SECCOMP_RET_TRACE || action==SECCOMP_RET_ALLOW;
}

static int guest_trace_can_continue(struct thread *t,const struct seccomp_data *execution) {
    if (t->seccomp.trace.boundary!=MD_TASK_CALL_SECCOMP) return 0;
    const struct seccomp_data *entry=&t->seccomp.trace.call;
    if (execution->nr!=entry->nr || execution->arch!=entry->arch
            || execution->instruction_pointer!=entry->instruction_pointer) return 0;
    if (!memcmp(execution->args,entry->args,sizeof(entry->args))) return 1;
    if (!trace_decision_complete(t,execution)) return 0;
    /* A fresh SVC can lose orig_x0 on restart. Kernels retaining it recheck
     * orig_x0 with live x1..x5. Only mixed edits can make this a third
     * policy input, different from both the entry and execution. */
    if (execution->args[0]==entry->args[0]) return 1;
    struct seccomp_data policy=*execution;
    policy.args[0]=entry->args[0];
    return !memcmp(policy.args,entry->args,sizeof(entry->args)) || trace_decision_complete(t,&policy);
}

int guest_trace_resume(struct thread *t,int signal) {
    if (t->seccomp.trace.stage!=GUEST_TRACE_STOPPED) return 0;
    struct user_pt_regs regs;
    if (!registers(t->pid,&regs)) return 1;
    int number=t->seccomp.trace.number;
    SUPERVISOR_TRACE("PROBE guest-trace-resume pid=%d nr=%d pc=%llx x0=%llx boundary=%u\n",
        t->pid,number,(unsigned long long)regs.pc,(unsigned long long)regs.regs[0],t->seccomp.trace.boundary);
    t->debug.call_active=1;
    if (number<0) {
        t->seccomp.trace.stage=t->seccomp.trace.boundary==MD_TASK_CALL_SECCOMP
            ? GUEST_TRACE_DRAIN : GUEST_TRACE_NONE;
        return_task_value(t,&regs,(long)regs.regs[0],t->seccomp.trace.boundary); return 1;
    }
    struct seccomp_data call=syscall_description(&regs);
    call.nr=number;
    /* Policy must check the operands that the resumed guest will execute. */
    if (guest_trace_can_continue(t,&call)) {
        /* Dispatch the validated execution operands, not another observation
         * of the policy stop (which can still report orig_x0). */
        t->seccomp.trace.call=call;
        t->seccomp.trace.stage=GUEST_TRACE_DISPATCH;
        execution_admitted(t,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f,&t->usage,
            guest_notification_route(t,&call),&call,&regs);
        return 1;
    }
    /* The borrowed instruction is not an application signal boundary. Restore
     * the mask at its entry, before the kernel executes the selected call. */
    if (!save_signal_mask(t,&t->execution.mask,"trace-replay-mask") || !shield(t)) return 1;
    t->seccomp.trace.call=call;
    t->seccomp.trace.visible_number=regs.regs[8];
    regs.regs[8]=number;
    t->seccomp.trace.stage=GUEST_TRACE_REPLAY;
    regs.pc=abi.task_return-4;
    /* Borrow an owned SVC, then restore the tracer-selected PC at syscall
     * entry, before policy runs. The tracer may change or unmap the original
     * instruction. Stronger actions still pass through ordinary admission;
     * only TRACE's second notification is suppressed. */
    if (t->seccomp.trace.boundary==MD_TASK_CALL_SECCOMP) {
        int error=md_svc_machine_redirect(native_trace,&t->machine,t->pid,&regs);
        if (error<0) { CHECK(error==-ESRCH); t->resume_lost=1; return 1; }
    } else if (!set_registers(t->pid,&regs)) return 1;
    /* A seccomp event is not a signal-delivery stop. */
    (void)signal;
    resume(t->pid,0); return 1;
}

static int guest_trace_host_pending(void *context,const siginfo_t *info) {
    const struct seccomp_data *call=context;
    return info->si_signo==SIGSYS && info->si_code==SYS_SECCOMP
        && info->si_syscall==call->nr && info->si_arch==call->arch
        && (uintptr_t)info->si_call_addr==call->instruction_pointer;
}

int guest_trace_execution_begin(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *regs) {
    /* Native-cacheable calls bypass address selectors. A fixed-number TRACE
     * carrier guarantees custody without broadening the base filter. */
    int number=SYS_getpid;
    struct iovec io={&number,sizeof(number)};
    regs->pc=abi.adapter_native_return;
    if (!set_registers(t->pid,regs)
            || !tracee_request(t,PTRACE_SETREGSET,(void *)NT_ARM_SYSTEM_CALL,&io,"debugger-execution-entry")) return 0;
    t->seccomp.trace.call=*call;
    t->seccomp.trace.stage=GUEST_TRACE_EXECUTION;
    return 1;
}

int guest_trace_execution(struct thread *t,struct ptrace_syscall_info *info,struct user_pt_regs *regs) {
    if (t->seccomp.trace.stage!=GUEST_TRACE_EXECUTION) return 0;
    CHECK(info->op==PTRACE_SYSCALL_INFO_SECCOMP && info->instruction_pointer==abi.adapter_native_return
        && info->seccomp.nr==SYS_getpid);
    if (!registers(t->pid,regs)) return -ESRCH;
    regs->pc=t->seccomp.trace.call.instruction_pointer;
    int number=t->seccomp.trace.call.nr;
    struct iovec io={&number,sizeof(number)};
    if (!set_registers(t->pid,regs)
            || !tracee_request(t,PTRACE_SETREGSET,(void *)NT_ARM_SYSTEM_CALL,&io,"debugger-execution-admission")) return -ESRCH;
    info->instruction_pointer=regs->pc;
    info->seccomp.nr=number;
    t->seccomp.trace.stage=GUEST_TRACE_ADMISSION;
    return 1;
}

int guest_trace_syscall(struct thread *t,const struct ptrace_syscall_info *info,struct user_pt_regs *regs) {
    if (t->seccomp.trace.stage)
        SUPERVISOR_TRACE("PROBE guest-trace-syscall pid=%d stage=%d op=%d pc=%llx\n",
            t->pid,t->seccomp.trace.stage,info->op,(unsigned long long)info->instruction_pointer);
    if (t->seccomp.trace.stage==GUEST_TRACE_REPLAY && info->op==PTRACE_SYSCALL_INFO_ENTRY) {
        struct seccomp_data call={.nr=info->entry.nr,.arch=info->arch,
            .instruction_pointer=t->seccomp.trace.call.instruction_pointer};
        memcpy(call.args,info->entry.args,sizeof(call.args));
        int matches=info->instruction_pointer==abi.task_return
            && !memcmp(&call,&t->seccomp.trace.call,sizeof(call));
        if (!restore_mask(t)) return 1;
        t->seccomp.trace.stage=matches ? GUEST_TRACE_ADMISSION : GUEST_TRACE_NONE;
        if (matches) {
            /* The kernel latched the syscall number on entry. x8 remains an
             * independent application register, including tracer mutations. */
            regs->regs[8]=t->seccomp.trace.visible_number;
            regs->pc=call.instruction_pointer;
            if (!set_registers(t->pid,regs)) return 1;
            t->debug.call_active=1;
            resume(t->pid,0); return 1;
        }
    }
    if (t->seccomp.trace.stage==GUEST_TRACE_ADMISSION && info->op==PTRACE_SYSCALL_INFO_EXIT) {
        int pending=t->signals.host ? md_task_pending_scan(native_trace,t->pid,
            guest_trace_host_pending,&t->seccomp.trace.call) : 0;
        if (pending<0) { CHECK(pending==-ESRCH); t->resume_lost=1; return 1; }
        t->seccomp.trace.stage=pending ? GUEST_TRACE_HOST : GUEST_TRACE_NONE;
        if (pending) { resume(t->pid,0); return 1; }
    }
    return 0;
}

const struct seccomp_data *guest_trace_drain_exit(struct thread *t) {
    if (t->seccomp.trace.stage!=GUEST_TRACE_DRAIN) return NULL;
    t->seccomp.trace.stage=GUEST_TRACE_NONE;
    return &t->seccomp.trace.call;
}

static void guest_notification_release(struct guest_notification *n) {
    md_task_call_discard(&n->call);
    if (n->stage==NOTIFY_IMPORT) md_task_inbox_dispose(&n->inbox);
    if (n->stage==NOTIFY_REARM) md_seccomp_notification_rearm(n->message,n->inbox.result,0);
    md_seccomp_notification_release(n->message);
    md_seccomp_notify_release(n->queue);
    free(n);
}

void guest_notification_discard(struct thread *t) {
    struct guest_notification *n=t->seccomp.notification;
    if (!n) return;
    t->seccomp.notification=NULL;
    if (n->checkpoint_suspended) md_task_checkpoint_restore(&checkpoints,t->pid);
    /* A shared-table peer can survive the target. Keep the table turn and
     * the notification until the publisher's final receipt is known. */
    if (n->stage==NOTIFY_PUBLISH) CHECK(!md_task_helper_detach(helpers,t->pid));
    else guest_notification_release(n);
}

static void guest_notification_wake_checked(void *wait,int descriptor,uint64_t id,int fd) {
    if (md_notification_retire(descriptor,id,fd)>=0) return;
    struct thread *t=wait;
    int error=md_task_call_interrupt(&t->seccomp.notification->call);
    CHECK(!error || error==-ESRCH);
}

static int notification_fd_covered(void *wait,unsigned selectors,int number) {
    struct thread *t=wait;
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) if (selectors&(1U<<kind)) {
        int ready=selector_table_has(t,kind,number);
        if (!ready) t->seccomp.notification->check_transfer=1;
        if (ready<=0) return ready;
    }
    return 1;
}
static void notification_fd_installed(void *wait,unsigned selectors,int number) {
    struct thread *t=wait;
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) if (selectors&(1U<<kind)) {
        int ready=md_fd_selector_has(t->descriptors.selector,kind,number);
        if (!ready) ready=selector_defer(t,kind,number);
        /* Installation is irreversible. Report failure at the owned return,
         * outside the listener lock, before any guest instruction can run. */
        if (ready<0) { t->seccomp.notification->publication_error=ready; return; }
    }
}

static int guest_notification_publish(struct thread *t,const struct seccomp_notif *q) {
    struct guest_notification *n=t->seccomp.notification;
    struct md_seccomp_notification_kernel kernel={.listener=listener,.id=q->id,.borrowed=1,
        .receiver_installs=fd_inbox_required(),
        .files=t->resources.files,.identity=&t->identity,
        .wake_checked=split_fd_delivery ? guest_notification_wake_checked : NULL,
        .covered=notification_fd_covered,.installed=notification_fd_installed,.wait=t};
    int error=md_seccomp_notify_begin_kernel(n->queue,t->pid,t->resources.pid,&n->original,&kernel,&n->message);
    SUPERVISOR_TRACE("PROBE guest-notification pid=%d nr=%d result=%d\n",t->pid,n->original.nr,error);
    md_seccomp_notify_release(n->queue); n->queue=NULL;
    if (error) {
        struct seccomp_notif_resp reply={.id=q->id,.error=error};
        CHECK(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply) || errno==ENOENT);
    }
    return error;
}

int guest_notification_begin(struct thread *t,const struct seccomp_data *data,
        const struct user_pt_regs *regs,const struct seccomp_notif *kernel,const siginfo_t *host_signal) {
    if (!guest_policy_boundary(t,data) || !md_seccomp_policy_may_notify(admission_policy(t))) return 0;
    uint32_t decision; const struct md_seccomp_policy *winner=NULL;
    CHECK(!md_seccomp_policy_decide(admission_policy(t),data,&decision,&winner));
    if ((decision&SECCOMP_RET_ACTION_FULL)!=SECCOMP_RET_USER_NOTIF) return 0;
    CHECK(!t->seccomp.notification);
    struct md_fd_object *object=md_seccomp_policy_listener(winner);
    struct md_seccomp_notify *queue=md_seccomp_notify_retain(md_seccomp_listener_notifications(object));
    md_fd_object_release(object);
    struct guest_notification *n=queue ? calloc(1,sizeof(*n)) : NULL;
    int error=queue ? n ? 0 : -ENOMEM : -ENOSYS;
    if (error) SUPERVISOR_TRACE("PROBE guest-notification-unavailable pid=%d nr=%d pc=%llx error=%d\n",
        t->pid,data->nr,(unsigned long long)data->instruction_pointer,error);
    if (!error) {
        t->seccomp.notification=n; n->queue=queue; n->original=*data;
        SUPERVISOR_TRACE("PROBE guest-notification-start pid=%d nr=%d pc=%llx host=%d\n",
            t->pid,data->nr,(unsigned long long)data->instruction_pointer,!!host_signal);
        if (host_signal) n->host_signal=*host_signal;
        if (kernel) {
            /* Cancel only the private transport before publishing any
             * public ID. The same owned carrier then serves both TRACE
             * and USER_NOTIF entries, including concurrent TSYNC. */
            n->promoting=1;
            delegate_begin(t,kernel);
            return 1;
        }
        struct seccomp_data execution=*data;
        execution.args[0]=regs->regs[0];
        t->phase=GUEST_NOTIFICATION; execution_retain(t,&execution,regs);
        error=md_task_checkpoint_suspend(&checkpoints,t->pid);
        if (error>=0) { CHECK(!error); n->checkpoint_suspended=1; }
        if (!error) {
            struct md_task_call_arguments args={.number=SYS_gettid,.value={MD_GUEST_SECCOMP_LISTENER,1},
                .flags=MD_TASK_CALL_INTERRUPTIBLE};
            error=md_task_call_begin(&n->call,native_trace,t->pid,
                host_signal ? MD_TASK_CALL_USER : MD_TASK_CALL_SECCOMP,regs,
                abi.task_call,abi.task_return,&args);
            if (error && n->call.stage) { CHECK(error==-ESRCH); t->resume_lost=1; return 1; }
            if (!error) { t->kernel_stopped=0; return 1; }
        }
        guest_notification_discard(t); t->phase=IDLE;
    } else md_seccomp_notify_release(queue);
    if (kernel) {
        struct seccomp_notif_resp reply={.id=kernel->id,.error=error};
        CHECK(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply) || errno==ENOENT);
    } else { struct user_pt_regs returned=*regs; return_value(t,&returned,error); }
    return 1;
}

int guest_notification_kernel(struct thread *t,const struct seccomp_notif *q) {
    struct guest_notification *n=t->seccomp.notification;
    if (!n || !md_task_call_notification(&n->call,q)) return 0;
    /* A listener may itself be waiting for this task's debugger stop. The
     * borrowed carrier reaches its wait without going through resume(). */
    if (!task_wait_rearm(t)) return 1;
    if (n->continuation) {
        struct seccomp_notif_resp reply={.id=q->id,.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE};
        if (!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply) || errno==ENOENT) return 1;
        /* Without CONTINUE, only an admitted gettid can use the caller's
         * identity. The same gate also carries cancellation of other calls. */
        CHECK(errno==EINVAL && n->original.nr==SYS_gettid && q->data.nr==SYS_gettid);
        reply.flags=0;
        reply.val=process_self(t,SYS_gettid);
        CHECK(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply) || errno==ENOENT);
        return 1;
    }
    if (n->stage==NOTIFY_REARM) {
        n->stage=NOTIFY_WAIT;
        int error=md_seccomp_notification_rearm(n->message,n->inbox.result,q->id);
        CHECK(!error || error==-ENOENT);
        return 1;
    }
    CHECK(!n->message);
    guest_notification_publish(t,q); return 1;
}

static void notification_rearm(struct thread *t) {
    struct guest_notification *n=t->seccomp.notification;
    n->stage=NOTIFY_REARM;
    struct md_task_call_arguments args={.number=SYS_gettid,.value={MD_GUEST_SECCOMP_LISTENER,1},
        .flags=MD_TASK_CALL_INTERRUPTIBLE};
    int error=md_task_call_again(&n->call,&args);
    if (error) { CHECK(error==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
}

int guest_notification_parked(const struct thread *t) {
    const struct guest_notification *n=t->seccomp.notification;
    /* A reply can release this private wait, but the carrier cannot run
     * guest code until its syscall exit is dispatched by the supervisor. */
    return t->phase==GUEST_NOTIFICATION && n && n->message && !n->continuation
        && n->stage==NOTIFY_WAIT;
}

int guest_notification_native_wait(const struct thread *t) {
    /* CONTINUE consumed the listener reply. The actual syscall can block
     * until a peer obtains one of our FDs. Its exit is still traced. */
    const struct guest_notification *n=t->seccomp.notification;
    return t->phase==GUEST_NOTIFICATION && n && n->continuation==NOTIFY_NATIVE
        && n->call.effect==MD_EFFECT_UNCERTAIN;
}

int guest_notification_borrow(struct thread *t,struct task_action *owner) {
    struct guest_notification *n=t->seccomp.notification;
    if (!n || !n->message || n->continuation) return 0;
    if (n->borrower==owner) return n->stage==NOTIFY_HELD;
    if (n->stage!=NOTIFY_WAIT) return 0;
    int error=md_seccomp_notification_lend(n->message);
    if (error) return error==-ENOENT || error==-EBUSY ? 0 : error;
    owner->notification_actor=t->pid;
    n->borrower=owner;
    n->stage=NOTIFY_LENDING;
    return 0;
}

void guest_notification_return(struct thread *t,struct task_action *owner) {
    struct guest_notification *n=t->seccomp.notification;
    if (!n || n->borrower!=owner) return;
    n->borrower=NULL;
    if (n->stage==NOTIFY_HELD && !t->terminal_stop && !t->resume_lost) notification_rearm(t);
}

static void notification_admit(struct thread *t,long result) {
    struct guest_notification *n=t->seccomp.notification;
    unsigned selectors; int number;
    const struct md_fd_order *turn=md_seccomp_notification_admission(n->message,&selectors,&number);
    if (!result && turn) {
        struct user_pt_regs saved;
        if (!registers(t->pid,&saved)) return;
        result=selector_prepare_publication(t,turn,selectors,number,MD_TASK_CALL_EXIT,&saved,notification_admit);
        if (result>0) return;
    }
    struct seccomp_notif_addfd add;
    if (!result && md_seccomp_notification_transfer(n->message,&add)) {
        n->stage=NOTIFY_IMPORT;
        result=md_task_inbox_begin(&n->inbox,t->tgid,t->memory,t->resources.files,&add,&n->call);
        if (!result) { t->kernel_stopped=0; return; }
        if (result<0) { CHECK(result==-ESRCH); t->resume_lost=1; return; }
    } else n->inbox.result=(int)result;
    notification_rearm(t);
}

static void notification_published(void *context,struct md_task_helper_result result) {
    struct guest_notification *n=context;
    struct thread *t=find_thread(n->call.actor);
    n->inbox.result=(int)result.value;
    if (!t || t->seccomp.notification!=n) {
        n->stage=NOTIFY_REARM;
        guest_notification_release(n);
        return;
    }
    t->kernel_stopped=1;
    int error=md_task_checkpoint_suspend(&checkpoints,t->pid);
    if (error) {
        CHECK(error==-ESRCH);
        n->stage=NOTIFY_REARM;
        t->resume_lost=1;
        return;
    }
    n->checkpoint_suspended=1;
    notification_rearm(t);
}

static int guest_notification_transfer(struct thread *t,int status) {
    struct guest_notification *n=t->seccomp.notification;
    struct seccomp_notif_addfd add;
    if (n->continuation || n->stage==NOTIFY_REARM || n->stage==NOTIFY_HELD
            || n->stage==NOTIFY_ADMIT || n->stage==NOTIFY_PUBLISH) return 0;
    unsigned selectors; int number;
    int admit=n->stage==NOTIFY_WAIT && n->check_transfer
        && md_seccomp_notification_admission(n->message,&selectors,&number);
    if (n->stage==NOTIFY_WAIT && !admit &&
            (!fd_inbox_required() || !md_seccomp_notification_transfer(n->message,&add))) return 0;
    int ready=md_task_call_collect(&n->call,status);
    if (ready>0 && admit) {
        n->check_transfer=0;
        n->stage=NOTIFY_ADMIT;
        notification_admit(t,0);
        return 1;
    } else if (ready>0 && n->stage==NOTIFY_LENDING) {
        /* This is the carrier's own syscall exit, not an interrupted
         * application operation. Its checkpoint remains suspended. */
        n->stage=NOTIFY_HELD;
        if (!n->borrower) notification_rearm(t);
        else CHECK(!md_event_signal(fd_ready));
        return 1;
    } else if (ready>0) {
        if (n->stage==NOTIFY_WAIT) {
            n->stage=NOTIFY_IMPORT;
            ready=md_task_inbox_begin(&n->inbox,t->tgid,t->memory,t->resources.files,&add,&n->call);
        } else {
            ready=md_task_inbox_advance(&n->inbox,&n->call);
            if (ready==MD_TASK_INBOX_LAST_SLOT) {
                struct user_pt_regs saved;
                if (!registers(t->pid,&saved)) return 1;
                const struct seccomp_notif_addfd *request=&n->inbox.request;
                /* The collected call is parked at its exit. The publisher
                 * owns normal checkpoint decoding until it returns this task. */
                CHECK(n->checkpoint_suspended);
                md_task_checkpoint_restore(&checkpoints,t->pid);
                n->checkpoint_suspended=0;
                n->stage=NOTIFY_PUBLISH;
                int error=fd_publish_slot(t,&saved,request->srcfd,request->newfd_flags,
                    notification_published,n);
                if (error) notification_published(n,(struct md_task_helper_result){.value=error});
                return 1;
            }
        }
    }
    if (ready>0) notification_rearm(t);
    else if (ready<0) { CHECK(ready==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
    return 1;
}

static int notification_returned(struct thread *,int replied,struct seccomp_notif_resp response);
static void notification_return_selected(struct thread *t,long result) {
    struct guest_notification *n=t->seccomp.notification;
    if (selector_synchronize(t,n->call.boundary,result,notification_return_selected)) return;
    int status=n->returned_status;
    n->stage=NOTIFY_WAIT;
    if (!notification_returned(t,n->returned_reply,n->returned))
        execution_seccomp_event(t,t->pid,status,&t->usage);
}
int guest_notification_event(struct thread *t,int status) {
    struct guest_notification *n=t->seccomp.notification;
    if (!n || n->promoting) return 0;
    unsigned event=(unsigned)status>>16;
    if (!WIFSTOPPED(status) || event==PTRACE_EVENT_EXIT || event==PTRACE_EVENT_EXEC) return 0;
    if (task_call_signal(t,&n->call,status)) return 1;
    if (event==PTRACE_EVENT_STOP && WSTOPSIG(status)!=SIGTRAP) return 0;
    if (guest_notification_transfer(t,status)) return 1;
    SUPERVISOR_TRACE("PROBE guest-notification-event pid=%d phase=%d status=%x stage=%u\n",
        t->pid,t->phase,status,n->call.stage);
    struct seccomp_notif_resp response={0};
    /* A queued reply belongs to the exit of the rebound wait. Its private
     * entry has not yet reached the kernel notification boundary. */
    int replied=n->message && n->stage!=NOTIFY_REARM
        ? md_seccomp_notification_result(n->message,&response) : 0;
    int continuing=replied>0 && (response.flags&SECCOMP_USER_NOTIF_FLAG_CONTINUE);
    if (replied>0 && (!continuing || n->continuation)) CHECK(!md_task_call_retire_entry(&n->call));
    else if (continuing && !n->host_signal.si_signo)
        CHECK(!md_task_call_preserve_admission(&n->call,&n->original));
    int ready=md_task_call_event(&n->call,status);
    if (ready<0) {
        if (ready!=-ESRCH) {
            struct user_pt_regs observed={0}; registers(t->pid,&observed);
            fprintf(stderr,"Shroot: notification call failed pid=%d error=%d status=%x stage=%u boundary=%d pc=%llx nr=%llu value=%lld\n",
                t->pid,ready,status,n->call.stage,n->call.boundary,observed.pc,observed.regs[8],(long long)observed.regs[0]);
        }
        CHECK(ready==-ESRCH); t->resume_lost=1; return 1;
    }
    if (!ready) { t->kernel_stopped=0; return 1; }
    if (t->descriptors.deferred_selector || n->publication_error) {
        n->returned_status=status; n->returned_reply=replied; n->returned=response;
        n->stage=NOTIFY_ADMIT;
        notification_return_selected(t,n->publication_error);
        return 1;
    }
    return notification_returned(t,replied,response);
}
void guest_notification_continue_native(struct thread *t) {
    struct guest_notification *n=t->seccomp.notification;
    struct md_task_call_arguments args={.number=n->original.nr,.flags=MD_TASK_CALL_INTERRUPTIBLE};
    memcpy(args.value,n->original.args,sizeof(args.value));
    args.value[0]=t->execution.registers.regs[0];
    /* Restoring the original entry after CONTINUE may have consumed
     * the interrupt as well. This call can now block in the kernel. */
    if (!task_wait_rearm(t)) return;
    int error=md_task_call_again(&n->call,&args);
    if (!error) error=md_task_call_retire_entry(&n->call);
    if (error) { CHECK(error==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
}
static int notification_returned(struct thread *t,int replied,struct seccomp_notif_resp response) {
    struct guest_notification *n=t->seccomp.notification;
    int continuing=replied>0 && (response.flags&SECCOMP_USER_NOTIF_FLAG_CONTINUE);
    if (continuing && !n->continuation && !n->host_signal.si_signo) {
        unsigned long route=guest_notification_route(t,&t->execution.request);
        if (route==MD_INTERCEPT_NATIVE) {
            n->continuation=NOTIFY_NATIVE;
            guest_notification_continue_native(t); return 1;
        }
        /* Retain the original admission through the file-table turn. The
         * wait is no longer lendable, even while the turn is queued. */
        if (route==MD_INTERCEPT_FD && t->resources.files &&
                md_fd_flags_operation(n->original.nr,n->original.args[1])) {
            n->continuation=NOTIFY_FD;
            fd_begin(t,&t->execution.request,&t->execution.registers,route);
            return 1;
        }
    }
    long result=n->continuation ? n->call.result
        : replied>0 ? response.error ? response.error : response.val : n->call.result;
    int continued_native=n->continuation;
    if (n->continuation==NOTIFY_FD) fd_finish(t,result);
    if (continued_native) continuing=0;
    siginfo_t host_signal=n->host_signal;
    struct seccomp_data call=n->original;
    call.args[0]=t->execution.registers.regs[0];
    uint64_t mask=n->call.mask;
    enum md_task_call_boundary boundary=n->call.boundary;
    guest_notification_discard(t); t->phase=IDLE;
    struct user_pt_regs original=t->execution.registers;
    if ((replied<=0 || continued_native) && md_syscall_restarting(result)) {
        restart_boundary(t,&original,mask,RESTART_SIGNAL,boundary);
        return 1;
    }
    if (continuing) {
        if (host_signal.si_signo) {
            if (!host_policy_dispatch(t,&original,&call)) host_policy_deliver(t,&original,&host_signal,1);
            return 1;
        }
        t->seccomp.notification_continued=1; return 0;
    }
    return_task_value(t,&original,result,boundary); return 1;
}

unsigned long guest_notification_route(struct thread *t,const struct seccomp_data *call) {
    uint32_t decision=interception_decision(t,call);
    switch (decision&SECCOMP_RET_ACTION_FULL) {
    case SECCOMP_RET_ALLOW: return MD_INTERCEPT_NATIVE;
    case SECCOMP_RET_TRACE: return decision&SECCOMP_RET_DATA;
    case SECCOMP_RET_USER_NOTIF: return MD_INTERCEPT_DISPATCH;
    default: CHECK(0); return MD_INTERCEPT_NATIVE;
    }
}

static int host_policy_deliver(struct thread *t,struct user_pt_regs *regs,const siginfo_t *info,int deferred) {
    struct md_kernel_action current;
    CHECK(!md_signal_actions_read(t->signals.actions,SIGSYS,&current));
    if (t->signals.host_blocked || current.handler==(uintptr_t)SIG_IGN) {
        signal_control_force(t,regs,&current,info);
        return 1;
    }
    if (deferred) {
        CHECK(!md_signal_delivery_seccomp(&t->signals.delivery,info));
        if (set_registers(t->pid,regs)) resume(t->pid,0);
        return 1;
    }
    return 0;
}

uint32_t host_policy_interception(const struct seccomp_data *call) {
    if (call->arch!=AUDIT_ARCH_AARCH64) return SECCOMP_RET_ALLOW;
    if (call->nr<0) return SECCOMP_RET_ERRNO|ENOSYS;
    if (call->nr==SYS_set_robust_list || call->nr==SYS_get_robust_list)
        return SECCOMP_RET_TRACE|MD_INTERCEPT_OBSERVE;
    /* These optional native facilities have no userspace implementation.
     * Report absence only after a host denial, never fake successful
     * registrations, NUMA placement or clock discipline. Guest policy
     * takes precedence; permitted native calls do not enter this path. */
    switch (call->nr) {
#define OPTIONAL(n) case SYS_##n:
        MD_HOST_OPTIONAL_CALLS(OPTIONAL)
#undef OPTIONAL
            return SECCOMP_RET_ERRNO|ENOSYS;
    }
    /* Inherited TRAP outranks our ERRNO/TRACE/USER_NOTIF. Reuse the original
     * interception policy, not a second list of adapter-supported syscalls.
     * Native calls remain denied; guest policy was evaluated before entry. */
    const struct md_interception_routes *routes=interception_routes();
    if (md_seccomp_cache_allows(&routes->base_allow,call)) return SECCOMP_RET_ALLOW;
    struct sock_fprog program={routes->base.count,(struct sock_filter *)routes->base.code}; uint32_t decision;
    CHECK(!md_seccomp_program_eval(&program,call,&decision));
    unsigned action=decision&SECCOMP_RET_ACTION_FULL;
    unsigned cookie=decision&SECCOMP_RET_DATA;
    /* Only the timespec ABI has a complete implementation using older
     * waits. A denial of the scalar operation itself remains a denial. */
    if (decision==(SECCOMP_RET_TRACE|MD_INTERCEPT_READINESS) && call->nr==SYS_epoll_pwait2)
        return SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH;
    if (action==SECCOMP_RET_ERRNO || action==SECCOMP_RET_USER_NOTIF
            || (action==SECCOMP_RET_TRACE && (cookie==MD_INTERCEPT_IDENTITY
                || cookie==MD_INTERCEPT_OBSERVE || cookie==MD_INTERCEPT_DISPATCH))) return decision;
    return SECCOMP_RET_ALLOW;
}

static int host_policy_dispatch(struct thread *t,struct user_pt_regs *regs,const struct seccomp_data *call) {
    uint32_t decision=host_policy_interception(call);
    unsigned action=decision&SECCOMP_RET_ACTION_FULL;
    if (action==SECCOMP_RET_ALLOW) return 0;
    /* The kernel syscall exit preceded this SIGSYS. Publish the logical exit
     * only after its result or asynchronous adapter has completed. */
    if (t->debug.call_active) t->debug.adapter=1;
    if (action==SECCOMP_RET_ERRNO) {
        regs->regs[0]=md_seccomp_policy_error(decision);
        if (set_registers(t->pid,regs)) resume(t->pid,0);
        return 1;
    }
    unsigned long cookie=action==SECCOMP_RET_USER_NOTIF ? MD_INTERCEPT_DISPATCH : decision&SECCOMP_RET_DATA;
    regs->pc=call->instruction_pointer;
    if (call->nr==SYS_epoll_pwait2) machine_observe(t,regs->pc,call->nr);
    execution_retain(t,call,regs); ++calls; ++t->calls;
    if (robust_call(t,call,regs,MD_TASK_CALL_USER)) return 1;
    if (identity_call(t,call,regs,cookie) || domain_call(t,call,regs,cookie)) return 1;
    if (cookie!=MD_INTERCEPT_DISPATCH) return 0;
    if (call->nr==SYS_shmdt) { memory_begin(t,call,regs,MEMORY_DETACH); return 1; }
    if (save_signal_mask(t,&t->execution.mask,"host-policy-dispatch-mask") && shield(t)) dispatch_with_stack(t);
    return 1;
}

int host_policy_signal(struct thread *t,struct md_task_signal_stop *stop) {
    if (!t->signals.host || !t->entered) return 0;
    if (!signal_observe(t,stop,0)) return 1;
    siginfo_t info=stop->info;
    if (debug_host_policy_completed(t,&info)) { resume(t->pid,0); return 1; }
    if (info.si_code!=SYS_SECCOMP) return 0;
    if (t->phase!=IDLE) return 0;
    if (!signal_observe(t,stop,1)) return 1;
    struct user_pt_regs regs=stop->regs;
    struct seccomp_data call={.nr=info.si_syscall,.arch=info.si_arch,
        .instruction_pointer=(uintptr_t)info.si_call_addr};
    memcpy(call.args,regs.regs,sizeof(call.args));
    if (t->seccomp.trace.stage==GUEST_TRACE_HOST)
        call.args[0]=t->seccomp.trace.call.args[0];
    uint32_t decision;
    CHECK(!md_seccomp_policy_eval(admission_policy(t),&call,&decision));
    t->seccomp.admission_policy_pending=0;
    unsigned action=decision&SECCOMP_RET_ACTION_FULL;
    int trace_recheck=guest_trace_recheck(t,&call);
    if (action==SECCOMP_RET_TRACE) {
        if (trace_recheck) action=SECCOMP_RET_ALLOW;
        else return guest_trace_begin(t,&call,&regs,NULL,MD_TASK_CALL_USER);
    }
    if (action==SECCOMP_RET_TRAP) {
        info.si_errno=decision&SECCOMP_RET_DATA;
        if (!signal_replace_info(t,stop,&info)) return 1;
        return host_policy_deliver(t,&regs,&info,0);
    }
    if (action==SECCOMP_RET_ERRNO) {
        if (t->debug.call_active) t->debug.adapter=1;
        regs.regs[0]=md_seccomp_policy_error(decision);
        if (set_registers(t->pid,&regs)) resume(t->pid,0);
        return 1;
    }
    if (action==SECCOMP_RET_USER_NOTIF) {
        if (t->debug.call_active) t->debug.adapter=1;
        return guest_notification_begin(t,&call,&regs,NULL,&info);
    }
    if (action==SECCOMP_RET_KILL_THREAD || action==SECCOMP_RET_KILL_PROCESS)
        signal_host_fatal(t);
    if (action!=SECCOMP_RET_ALLOW && action!=SECCOMP_RET_LOG) return 0;
    call.args[0]=regs.regs[0];
    return host_policy_dispatch(t,&regs,&call);
}

int filter_revoke_entry(struct thread *t,const struct seccomp_data *call) {
    int group=md_seccomp_filter_flags(call->nr,call->args[1])&SECCOMP_FILTER_FLAG_TSYNC;
    int error=md_svc_registry_pause(md_memory_svc(t->memory),t->pid,MD_SVC_PAUSE_FILTER);
    if (error==-ESRCH) { t->resume_lost=1; return 0; }
    CHECK(!error);
    for (struct thread *peer=threads;peer;peer=peer->next) if (peer->pid
            && (peer==t || (group && peer->tgid==t->tgid))) {
        peer->entry.blocked=1;
        md_broker_cooperative_revoke(broker,peer->pid);
    }
    return 1;
}

int filter_entry_eligible(const struct thread *t) {
    if (!entry_needs_policy(t)) return 1;
    if (!machine_entry_admitted()) return 0;
    const struct md_svc_registry *registry=md_memory_svc(t->memory);
    return registry && md_seccomp_policy_entry_compatible(t->seccomp.policy,registry->image)
        && md_memory_snapshot_address(t->memory,md_seccomp_policy_identity(t->seccomp.policy));
}

static int filter_entry_shared_policy(struct thread *t,int *filtered) {
    *filtered=0;
    for (struct thread *p=threads;p;p=p->next) if (p->pid && p->memory==t->memory) {
        /* A queued install may still revoke the process-wide registration in
         * its preflight. Only the last installer can publish a stable view. */
        if (p!=t && (p->seccomp.install || p->entry.fence_waiting)) return 0;
        if (!filter_entry_eligible(p) || p->debug.options || md_debugger_traced(debugger,p->pid)) return 0;
        *filtered|=p->seccomp.guest_filter_count!=0;
    }
    return 1;
}

void filter_entry_rearm(struct thread *t) {
    struct md_svc_registry *registry=md_memory_svc(t->memory);
    if (!machine_entry_admitted() || !registry || !(registry->pause_reasons&MD_SVC_PAUSE_FILTER) || !registry->entry_fence_drained
            || md_memory_exposed(t->memory) || !md_memory_snapshots_valid(t->memory)) return;
    int filtered;
    if (!filter_entry_shared_policy(t,&filtered)) return;
    if (filtered && statistics && !registry->filter_statistics) {
        uintptr_t counter=registry->frames+MD_SVC_POOL_SIZE+offsetof(struct md_svc_payload_state,completed);
        uint64_t completed;
        if (!md_svc_registry_peek(t->pid,-1,counter,&completed,sizeof(completed))) {
            registry->filter_completed_start=completed;
            registry->filter_statistics=1;
        }
    }
    uintptr_t mode=filtered ? 2 : 1;
    int error=md_svc_registry_write(t->pid,abi.cooperative_registration,&mode,sizeof(mode));
    if (!error) error=md_svc_registry_rearm(registry,t->pid,MD_SVC_PAUSE_FILTER);
    if (error) { SUPERVISOR_TRACE("PROBE filter-entry-rearm pid=%d error=%d\n",t->pid,error); return; }
    for (struct thread *p=threads;p;p=p->next) if (p->pid && p->memory==t->memory) {
        p->entry.blocked=0; p->entry.registration_revoked=0;
        cooperative_memory_publish(p,0);
        /* Paused sites contain their original SVC until observed again. */
        md_broker_resample(broker,p->pid,0);
    }
    SUPERVISOR_TRACE("PROBE filter-entry-ready pid=%d\n",t->pid);
}

void filter_entry_complete(struct thread *t) {
    filter_entry_rearm(t);
    filter_install_discard(t); t->phase=IDLE;
}

static void filter_install_resume(struct thread *t,const struct user_pt_regs *regs) {
    struct user_pt_regs continuation=*regs;
    if (set_registers(t->pid,&continuation)) resume(t->pid,0);
}

int filter_entry_map(struct thread *t,const struct user_pt_regs *regs,
        void (*complete)(struct thread *,const struct user_pt_regs *)) {
    if (!machine_entry_admitted()) return 0;
    struct md_svc_registry *registry=md_memory_svc(t->memory);
    if (!registry || !(registry->pause_reasons&MD_SVC_PAUSE_FILTER) || !t->seccomp.policy
            || !md_seccomp_policy_entry_compatible(t->seccomp.policy,registry->image)
            || !md_memory_snapshots_valid(t->memory)) return 0;
    struct buffer_mapping *owner=calloc(1,sizeof(*owner));
    if (!owner) return 0;
    /* Mapping completion returns to its owner: installing a filter and
     * entering a new ELF image have different debugger boundaries. */
    owner->policy_resume=complete;
    for (const struct md_seccomp_policy *p=md_seccomp_policy_parent(t->seccomp.policy);p;p=md_seccomp_policy_parent(p)) {
        owner->parent_view=md_memory_snapshot_address(t->memory,md_seccomp_policy_identity(p));
        if (owner->parent_view) { owner->ancestor=md_seccomp_policy_identity(p); break; }
    }
    size_t size=0;
    int error=md_seccomp_policy_view_size(t->seccomp.policy,owner->ancestor,&size);
    if (!error) error=md_buffers_create_readonly(1,size,&owner->buffers);
    if (error) { free(owner); return 0; }
    owner->policy=md_seccomp_policy_retain(t->seccomp.policy);
    return !buffer_mapping_start(t,regs,owner);
}

void filter_install_discard(struct thread *t) {
    retry_clear(t,RETRY_FILTER);
    struct filter_install *install=t->seccomp.install;
    if (!install) return;
    policy_sync_release(t);
    if (install->checkpoint_suspended) md_task_checkpoint_restore(&checkpoints,t->pid);
    md_task_call_discard(&install->copy.call);
    md_task_call_discard(&install->admission);
    md_seccomp_capture_discard(&install->capture);
    if (install->virtual_listener && install->source>=0) close(install->source);
    loan_discard_custody(&install->listener,&install->loan);
    md_fd_origins_abandon(&install->listener);
    CHECK(!md_fd_order_release(&install->files));
    md_buffer_release(&install->scratch);
    CHECK(!md_resource_order_release(&install->memory));
    free(install); t->seccomp.install=NULL;
}

static void filter_install_retired(struct thread *t,long result) {
    CHECK(!result);
    long error=t->seccomp.install->error;
    int completed=t->seccomp.install->native_completed;
    filter_entry_complete(t);
    struct user_pt_regs original=t->execution.registers;
    if (completed) {
        original.regs[0]=error;
        if (set_registers(t->pid,&original)) resume(t->pid,0);
    } else return_value(t,&original,error);
}

static void filter_install_fail(struct thread *t,int error) {
    struct filter_install *install=t->seccomp.install;
    SUPERVISOR_TRACE("PROBE filter-install-failed pid=%d stage=%u admission=%u error=%d\n",
        t->pid,install->stage,install->admission.stage,error);
    install->error=error;
    if (install->checkpoint_suspended) {
        md_task_checkpoint_restore(&checkpoints,t->pid); install->checkpoint_suspended=0;
    }
    if (install->loan && install->loan->number>=0) {
        struct task_action *loan=install->loan; install->loan=NULL;
        md_fd_origins_finish(&install->listener,loan->number);
        install->retiring=1;
        loan_retire(loan,t,&install->files,filter_install_retired);
    } else filter_install_retired(t,0);
}

static void filter_copy_failed(struct thread *t,int error) {
    const struct seccomp_data *request=&t->execution.request;
    if (error!=-EFAULT || !md_seccomp_filter_flags(request->nr,request->args[1])) {
        filter_install_fail(t,error);
        return;
    }
    /* Linux validates flags before reading the program. Finish the probe in
     * the caller, without retrying a guest pointer that could now be valid. */
    struct user_pt_regs probe=t->execution.registers;
    probe.regs[2]=UINTPTR_MAX;
    t->phase=OBSERVING;
    if (set_registers(t->pid,&probe)) resume(t->pid,0);
}

int filter_install_return(struct thread *t,struct user_pt_regs *regs) {
    struct filter_install *install=t->seccomp.install;
    if (!install->capture.program || install->virtual_listener) {
        install->native_completed=1;
        if ((long)regs->regs[0]!=0) {
            filter_install_fail(t,(int)regs->regs[0]);
            return 0;
        }
        /* An inaccessible program cannot commit. Only a listener installation
         * can turn a successful native result into a reserved guest FD. */
        CHECK(install->loan && install->loan->number>=0);
        regs->regs[0]=install->loan->number;
    }
    regs->regs[1]=t->execution.request.args[1];
    regs->regs[2]=t->execution.request.args[2];
    return set_registers(t->pid,regs);
}

static int filter_listener_prepare(struct thread *t) {
    struct filter_install *install=t->seccomp.install;
    if (!install->virtual_listener || install->listener.table) return 0;
    if (!install->files.table) {
        int error=md_fd_order_begin(t->resources.files,&install->files,fd_wakeup);
        if (error<0) return error;
    }
    if (md_fd_order_state(&install->files)==MD_RESOURCE_ORDER_QUEUED) return -EAGAIN;
    if (md_fd_order_state(&install->files)==MD_RESOURCE_ORDER_READY) CHECK(!md_fd_order_start(&install->files));
    struct md_fd_object *object=md_seccomp_listener_virtual(install->capture.policy,
        &(struct md_control_opener){.identity=&t->identity,.network=t->resources.network},fd_wakeup);
    if (!object) return -errno;
    int error=md_fd_origins_prepare_object(t->resources.files,object,FD_CLOEXEC,&install->listener);
    if (!error) {
        install->selectors=md_fd_object_selectors(object);
        if (!fd_inbox_required()) {
            install->source=md_proc_file_descriptor(md_proc_file_from_object(object));
            if (install->source<0) error=install->source;
        }
    }
    md_fd_object_release(object);
    if (!error) error=loan_prepare_custody(&install->listener,&install->files,&install->loan);
    return error;
}

static int filter_listener_admit(struct thread *t) {
    struct filter_install *install=t->seccomp.install;
    if (!install->virtual_listener || install->admitted) return 0;
    int error=md_task_checkpoint_suspend(&checkpoints,t->pid);
    if (error>=0) { CHECK(!error); install->checkpoint_suspended=1; }
    if (!error) {
        /* This carrier is inert: the control object owns both notifications
         * and readiness. No existing application OFD needs to be copied. */
        struct md_task_call_arguments args=install->source<0
            ? (struct md_task_call_arguments){.number=SYS_eventfd2,.value={0,MD_LISTENER_CARRIER_FLAGS}}
            : (struct md_task_call_arguments){.number=SYS_gettid,.value={MD_GUEST_SECCOMP_LISTENER}};
        error=md_task_call_begin(&install->admission,native_trace,t->pid,MD_TASK_CALL_SECCOMP,
            &t->execution.registers,abi.task_call,abi.task_return,&args);
        if (error && install->admission.stage) { CHECK(error==-ESRCH); t->resume_lost=1; return 1; }
        if (!error) { t->kernel_stopped=0; return 1; }
    }
    return error;
}

int filter_listener_notification(struct thread *t,const struct seccomp_notif *q) {
    struct filter_install *install=t->seccomp.install;
    if (install) SUPERVISOR_TRACE("PROBE filter-listener-admission pid=%d stage=%u nr=%d pc=%llx expected=%lx args=%llx,%llx,%llx,%llx,%llx,%llx\n",
        t->pid,install->admission.stage,q->data.nr,(unsigned long long)q->data.instruction_pointer,
        (unsigned long)install->admission.returned,(unsigned long long)q->data.args[0],
        (unsigned long long)q->data.args[1],(unsigned long long)q->data.args[2],
        (unsigned long long)q->data.args[3],(unsigned long long)q->data.args[4],(unsigned long long)q->data.args[5]);
    if (!install || install->source<0 || !md_task_call_notification(&install->admission,q)) return 0;
    loan_publish(install->loan,&install->files,install->source,q->id,NULL);
    return 1;
}

static int policy_pending_visit(void *context,const siginfo_t *info) {
    (void)context;
    return info->si_signo==SIGSYS && info->si_code==SYS_SECCOMP;
}

static void policy_admission_retain(struct thread *t,int pending) {
    if (!t->seccomp.admission_policy_valid) {
        t->seccomp.admission_policy=md_seccomp_policy_retain(t->seccomp.policy);
        t->seccomp.admission_guest_filter_count=t->seccomp.guest_filter_count;
        t->seccomp.admission_policy_valid=1;
    }
    t->seccomp.admission_policy_pending|=pending;
}

static int policy_native_sleeper(const struct thread *p) {
    if (p->phase!=IDLE || !p->entered || p->kernel_stopped || p->listening
            || p->interrupt_pending || (p->kernel_resume!=PTRACE_CONT && p->kernel_resume!=PTRACE_SYSCALL)
            || !entry_fence_drained(p)) return 0;
    /* A direct syscall has no adapter journal. INTERRUPT can restart it
     * under the new filter. Leave its admission to kernel TSYNC; the group
     * barrier already holds the next supervised event if the caller wakes.
     * Observing syscall exit does not change this: a sleeping tracee has
     * passed its entry stop and an interrupt would expose a false restart.
     * A tracing stop or pending forced denial still needs old-policy capture.
     * A missing observation cannot justify an interrupt. */
    return md_task_sleep_unless_pending(p->pid,MD_SIGNAL_SYS_BIT);
}

static int policy_sync_begin(struct thread *t) {
    if (!(md_seccomp_filter_flags(t->execution.request.nr,t->execution.request.args[1])
            &SECCOMP_FILTER_FLAG_TSYNC)) return 0;
    if (policy_installer==t) return !policy_barrier_ready;
    if (policy_barrier || quiescence_busy(NULL) || md_task_helpers_group_busy(helpers,t->tgid)) return 1;
    struct md_task_quiesce *barrier=md_task_quiesce_new(quiesce_trace);
    if (!barrier) return -ENOMEM;
    for (struct thread *p=threads;p;p=p->next) if (p->pid && p!=t && p->tgid==t->tgid) {
        /* These admitted waits cannot return to application code without an
         * owned syscall/checkpoint stop. Interrupting them would invalidate a
         * notification ID or replay a socket effect against the new policy.
         * Hold their next event instead of cancelling the native request. */
        if (task_exit_resumed(p) || (p->seccomp.notification && !p->seccomp.notification->promoting)
                || signal_control_parked(p) || task_native_wait_admitted(p)
                || ((entry_native_journal(p) || p->entry.wait_complete || p->phase==SOCKET_WAITING)
                    && entry_fence_drained(p))) continue;
        int state=policy_native_sleeper(p);
        if (state>0) continue;
        int error=state<0 ? state : quiesce_task_add(barrier,p,0);
        if (error) { md_task_quiesce_destroy(barrier); return error; }
    }
    policy_barrier=barrier; policy_installer=t; policy_barrier_ready=0;
    CHECK(!md_task_quiesce_stop(policy_barrier));
    return 1;
}

void policy_sync_progress(void) {
    if (!policy_installer || policy_barrier_ready || !md_task_quiesce_ready(policy_barrier)) return;
    /* Kernel admission precedes signal/ptrace observation. Retain the old
     * immutable head for a collected entry or queued forced signal, including
     * a fork whose child has not yet been published by the coordinator. */
    for (struct thread *p=threads;p;p=p->next) if (p->pid && p!=policy_installer
            && md_task_quiesce_contains(policy_barrier,p->pid)) {
        struct md_task_quiesce_stop stop;
        int error=md_task_quiesce_borrow(policy_barrier,p->pid,&stop);
        if (error==-ESRCH) continue;
        CHECK(!error);
        unsigned event=(unsigned)stop.status>>16;
        int admitted=stop.kind==MD_TASK_QUIESCE_EVENT
            && (event==PTRACE_EVENT_SECCOMP || event==PTRACE_EVENT_CLONE
                || event==PTRACE_EVENT_FORK || event==PTRACE_EVENT_VFORK);
        if (stop.kind==MD_TASK_QUIESCE_EVENT && !event && WSTOPSIG(stop.status)==SIGSYS) {
            siginfo_t info;
            if (native_trace(PTRACE_GETSIGINFO,p->pid,NULL,&info)>=0) admitted=info.si_code==SYS_SECCOMP;
            else CHECK(errno==ESRCH);
        }
        int pending=p->signals.host ? md_task_pending_scan(native_trace,p->pid,policy_pending_visit,NULL) : 0;
        if (pending<0) CHECK(pending==-ESRCH);
        if (admitted || pending>0) policy_admission_retain(p,pending>0);
        CHECK(!md_task_quiesce_return(policy_barrier,p->pid));
    }
    policy_barrier_ready=1;
    filter_install_progress(policy_installer);
}

static void policy_sync_release(struct thread *t) {
    if (policy_installer!=t) return;
    policy_installer=NULL; policy_barrier_ready=0;
    CHECK(!md_task_quiesce_release(policy_barrier));
    task_action_unpark();
}

int filter_selectors_required(const struct thread *t) {
    const struct seccomp_data *call=&t->execution.request;
    if (!md_seccomp_filter_call(call->nr,call->args[0],call->args[1])
            || (md_seccomp_filter_flags(call->nr,call->args[1])&SECCOMP_FILTER_FLAG_TSYNC)) return 0;
    /* Service gates permit later selector installation. Prepare all numbers
     * only before thread-local policy can split a live group's filter chain:
     * later TSYNC must neither fail nor spread that policy to its peers. */
    for (const struct thread *peer=threads;peer;peer=peer->next)
        if (peer!=t && peer->pid && peer->tgid==t->tgid) return 1;
    return 0;
}

static void filter_listener_selected(struct thread *t,long error) {
    if (error) filter_install_fail(t,error<0 ? (int)error : -EAGAIN);
    else filter_install_progress(t);
}

static int filter_capture_prepare(struct thread *t,uintptr_t base) {
    struct filter_install *install=t->seccomp.install;
    const struct md_svc_registry *registry=md_memory_svc(t->memory);
    size_t pools=registry ? registry->pool_count : 0;
    struct md_seccomp_gate service[FILTER_SERVICE_GATES];
    size_t count=FILTER_SERVICE_GATES+pools;
    struct md_seccomp_gate *gates=pools ? malloc(count*sizeof(*gates)) : service;
    if (!gates) return -ENOMEM;
    filter_service_gates(gates);
    for (size_t i=0;i<pools;++i) {
        uintptr_t address=registry->pools[i].address;
        gates[FILTER_SERVICE_GATES+i]=(struct md_seccomp_gate){address,
            address+MD_SVC_CODE_BYTES,-1,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK};
    }
    const struct md_seccomp_route route=filter_service_route(gates,count,registry ? registry->image : 0);
    const struct sock_fprog program={install->program.len,install->code};
    int error=md_seccomp_capture_prepare(&install->capture,md_memory_readonly_buffers(t->memory),
        base,t->seccomp.policy,&program,NULL,0,MD_INTERCEPT_TASK,&route);
    if (pools) free(gates);
    return error;
}

void filter_install_progress(struct thread *t) {
    retry_clear(t,RETRY_FILTER);
    struct filter_install *install=t->seccomp.install;
    CHECK(install && t->phase==FILTER_CAPTURE && !install->copy.scratch);
    enum md_resource_order_state state=md_resource_order_state(&install->memory);
    if (state==MD_RESOURCE_ORDER_READY) CHECK(!md_resource_order_start(&install->memory));
    else if (state!=MD_RESOURCE_ORDER_RUNNING) { retry_wait(t,RETRY_FILTER); return; }
    uintptr_t base=md_memory_readonly_base(t->memory);
    if (!base || !t->entry.registration_revoked
            || (filter_selectors_required(t)
                && md_fd_selector_has_mask(t->descriptors.selector,MD_FD_SANDBOX_SELECTORS,-1)!=1)) {
        t->seccomp.preflight=1;
        if (save_signal_mask(t,&t->execution.mask,"filter-admission-mask")
                && shield(t) && skip(t->pid)) dispatch_with_stack(t);
        return;
    }
    while (install->stage<2) {
        void *data=install->stage ? (void *)install->code : (void *)&install->program;
        uintptr_t address=install->stage ? (uintptr_t)install->program.filter : t->execution.request.args[2];
        size_t size=install->stage ? install->program.len*sizeof(*install->code) : sizeof(install->program);
        if (install->stage && !md_classic_filter_has_code(&install->program)) {
            filter_install_fail(t,-EINVAL); return;
        }
        ssize_t copied=md_task_copy_direct(t->pid,address,data,size,0);
        if (copied==-EPERM || copied==-EACCES) {
            int error=install->scratch.pool ? 0 : md_buffers_take(md_memory_buffers(t->memory),&install->scratch);
            if (error==-EAGAIN) { retry_buffer_slot(t,RETRY_FILTER,md_memory_buffers(t->memory),MD_BUFFER_ORDINARY); return; }
            struct md_buffer_span span;
            if (!error) error=md_buffer_span(&install->scratch,&span);
            if (!error) {
                int boundary=md_task_checkpoint_suspend(&checkpoints,t->pid);
                if (boundary<0) error=boundary;
                else { CHECK(!boundary); install->checkpoint_suspended=1; }
            }
            if (!error) error=md_task_copy_begin(&install->copy,native_trace,t->pid,MD_TASK_CALL_SECCOMP,
                &t->execution.registers,abi.task_call,abi.task_return,address,data,size,0,span.data,
                md_memory_buffer_address(t->memory,&install->scratch),span.size);
            if (error && install->copy.call.stage) { CHECK(error==-ESRCH); t->resume_lost=1; return; }
            if (error) filter_install_fail(t,error);
            else t->kernel_stopped=0;
            return;
        }
        if (copied!=(ssize_t)size) { filter_copy_failed(t,copied<0 ? (int)copied : -EFAULT); return; }
        ++install->stage;
    }
    if (install->stage==2) {
        int error=filter_capture_prepare(t,base);
        if (error==-EAGAIN) { retry_buffer_slot(t,RETRY_FILTER,md_memory_readonly_buffers(t->memory),MD_BUFFER_ORDINARY); return; }
        if (error) { filter_install_fail(t,error); return; }
        ++install->stage;
    }
    int error=filter_listener_prepare(t);
    if (error==-EAGAIN) { retry_wait(t,RETRY_FILTER); return; }
    if (error) { filter_install_fail(t,error); return; }
    error=filter_listener_admit(t);
    if (error>0) return;
    if (error) { filter_install_fail(t,error); return; }
    if (install->virtual_listener) {
        error=selector_prepare(t,install->selectors,install->loan->number,MD_TASK_CALL_SECCOMP,
            &t->execution.registers,filter_listener_selected);
        if (error>0) return;
        if (error) { filter_install_fail(t,error); return; }
    }
    error=policy_sync_begin(t);
    if (error>0) { retry_wait(t,RETRY_FILTER); return; }
    if (error) { filter_install_fail(t,error); return; }
    struct user_pt_regs call=t->execution.registers;
    call.regs[2]=install->capture.program;
    if (install->virtual_listener)
        call.regs[1]&=~(SECCOMP_FILTER_FLAG_NEW_LISTENER|SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV);
    t->phase=OBSERVING;
    if (set_registers(t->pid,&call)) resume(t->pid,0);
}

int filter_install_event(struct thread *t,int status) {
    struct filter_install *install=t->seccomp.install;
    if (!install || install->retiring || !WIFSTOPPED(status)
            || (unsigned)status>>16==PTRACE_EVENT_EXIT || (unsigned)status>>16==PTRACE_EVENT_EXEC) return 0;
    if (install->admission.stage && !install->admitted) {
        if (task_call_signal(t,&install->admission,status)) return 1;
        int local=install->source<0;
        int ready=local ? md_task_call_collect(&install->admission,status)
            : md_task_call_event(&install->admission,status);
        if (local && ready>0 && install->loan->number<0 && install->admission.result>=0)
            install->loan->number=(int)install->admission.result;
        if (local && ready>0) ready=md_task_call_finish(&install->admission);
        if (ready<0) { CHECK(ready==-ESRCH); t->resume_lost=1; return 1; }
        if (!ready) { t->kernel_stopped=0; return 1; }
        md_task_checkpoint_restore(&checkpoints,t->pid); install->checkpoint_suspended=0;
        if (install->admission.result<0) filter_install_fail(t,(int)install->admission.result);
        else {
            CHECK(install->loan->number==install->admission.result);
            install->admitted=1; filter_install_progress(t);
        }
        return 1;
    }
    if (!install->copy.scratch) return 0;
    if (task_call_signal(t,&install->copy.call,status)) return 1;
    int ready=md_task_copy_event(&install->copy,status);
    if (ready<0) { CHECK(ready==-ESRCH); t->resume_lost=1; return 1; }
    if (!ready) { t->kernel_stopped=0; return 1; }
    long copied=install->copy.result;
    size_t size=install->copy.size;
    install->copy=(struct md_task_copy){0};
    md_task_checkpoint_restore(&checkpoints,t->pid); install->checkpoint_suspended=0;
    if (copied!=(long)size) { filter_copy_failed(t,copied<0 ? (int)copied : -EFAULT); return 1; }
    ++install->stage; filter_install_progress(t); return 1;
}

void filter_install_begin(struct thread *t,const struct seccomp_data *call,const struct user_pt_regs *r) {
    CHECK(!t->seccomp.install);
    unsigned flags=md_seccomp_filter_flags(call->nr,call->args[1]);
    if (flags&SECCOMP_FILTER_FLAG_NEW_LISTENER) {
        int error=md_seccomp_listener_flags(flags);
        if (error) { filter_entry_rearm(t); struct user_pt_regs call=*r; return_value(t,&call,error); return; }
    }
    struct filter_install *install=calloc(1,sizeof(*install));
    if (!install) { filter_entry_rearm(t); struct user_pt_regs call=*r; return_value(t,&call,-ENOMEM); return; }
    install->source=-1; install->virtual_listener=!!(flags&SECCOMP_FILTER_FLAG_NEW_LISTENER);
    t->seccomp.install=install; execution_retain(t,call,r); t->phase=FILTER_CAPTURE;
    int error=md_memory_order_begin(t->memory,&install->memory,fd_wakeup);
    if (error<0) filter_install_fail(t,error);
    else filter_install_progress(t);
}

int filter_observed(struct thread *t,const struct user_pt_regs *regs) {
    long result=(long)regs->regs[0];
    const struct seccomp_data *call=&t->execution.request;
    if (!t->entered || !md_seccomp_filter_call(call->nr,call->args[0],call->args[1])) return 0;
    unsigned flags=md_seccomp_filter_flags(call->nr,call->args[1]);
    unsigned length=t->seccomp.install ? t->seccomp.install->program.len : (unsigned)t->seccomp.length;
    struct md_seccomp_policy *published=NULL;
    if (t->seccomp.install) {
        struct filter_install *install=t->seccomp.install;
        if (install->virtual_listener && install->loan) {
            CHECK(install->admitted && result==install->loan->number);
            md_fd_origins_release_custody(&install->listener);
            loan_release_reserved(&install->loan);
        }
        int complete=md_seccomp_capture_complete(&t->seccomp.install->capture,flags,result,&published);
        CHECK(complete>=0);
        md_fd_origins_finish(&t->seccomp.install->listener,complete ? (int)result : -1);
    }
    if (!md_seccomp_filter_committed(flags,result)) {
        filter_entry_rearm(t); filter_install_discard(t); return 0;
    }
    int count=++t->seccomp.guest_filter_count;
    if (published) md_seccomp_policy_replace(&t->seccomp.policy,published);
    if (flags&SECCOMP_FILTER_FLAG_TSYNC) {
        if (statistics) ++statistics->tsync_commits;
        for (struct thread *peer=threads;peer;peer=peer->next)
            if (peer->pid && peer!=t && peer->tgid==t->tgid) {
                peer->seccomp.guest_filter_count=count;
                if (published) md_seccomp_policy_replace(&peer->seccomp.policy,published);
            }
    }
    if (published) md_seccomp_policy_release(published);
    SUPERVISOR_TRACE("PROBE installed-filter pid=%d instructions=%u\n",t->pid,length);
    if (filter_entry_map(t,regs,filter_install_resume)) return 1;
    filter_install_discard(t);
    return 0;
}

int describe_filter(pid_t pid,const struct seccomp_data *call) {
    if (!diagnostics) return -1;
    if (!md_seccomp_filter_call(call->nr,call->args[0],call->args[1])) return -1;
    struct sock_fprog program;
    struct iovec local = {&program, sizeof(program)}, remote = {(void *)call->args[2], sizeof(program)};
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    SUPERVISOR_TRACE("PROBE filter pid=%d instructions=%d readError=%d\n", pid,
        n == sizeof(program) ? program.len : -1, n < 0 ? errno : 0);
    return n == sizeof(program) ? program.len : -1;
}

static const struct md_interception_routes *interception_routes(void) {
    /* Immutable programs belong to this supervisor's bootstrap ABI. Reuse
     * them for channel ingress and USER_NOTIF CONTINUE alike. */
    static struct md_interception_routes routes;
    if (!routes.base.count) CHECK(!md_interception_routes_init(&routes,&abi));
    return &routes;
}

uint32_t interception_decision(struct thread *t,const struct seccomp_data *call) {
    struct md_fd_selector_view view;
    md_fd_selector_export(t->descriptors.selector,&view);
    unsigned flags=(t->process_op.filter ? MD_ROUTE_PID : 0)|(t->signals.host ? MD_ROUTE_SIGNALS : 0);
    uint32_t decision;
    CHECK(!md_interception_routes_eval(interception_routes(),&view,flags,call,&decision));
    return decision;
}
