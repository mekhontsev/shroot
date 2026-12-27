#define _GNU_SOURCE
#include "supervisor_io.h"
#include "clone_call.h"
#include "cooperative_channel.h"
#include "event_signal.h"
#include "fd_client.h"
#include "fd_filter_program.h"
#include "fd_mutation.h"
#include "fd_origins.h"
#include "fd_selector.h"
#include "fs_buffer_service.h"
#include "fs_continuation.h"
#include "guest_debugger.h"
#include "guest_domain.h"
#include "interception_buffers.h"
#include "interception_memory.h"
#include "linux_abi.h"
#include "namespace_broker.h"
#include "notification_addfd.h"
#include "notification_result.h"
#include "operation_result.h"
#include "pending.h"
#include "process_filter_program.h"
#include "proc_paths.h"
#include "process_limits.h"
#include "queue_signal.h"
#include "received_fds.h"
#include "resource_order.h"
#include "signal_delivery.h"
#include "signal_protocol.h"
#include "socket_abi.h"
#include "supervisor_actors.h"
#include "supervisor_debug.h"
#include "supervisor_descriptors.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_internal.h"
#include "supervisor_memory.h"
#include "supervisor_notifications.h"
#include "supervisor_readiness.h"
#include "supervisor_robust.h"
#include "supervisor_seccomp.h"
#include "task_status.h"
#include "supervisor_signals.h"
#include "supervisor_task.h"
#include "task_birth.h"
#include "task_call.h"
#include "task_checkpoint.h"
#include "task_descriptor.h"
#include "task_filter.h"
#include "task_helper.h"
#include "task_quiesce.h"
#include "task_registry.h"
#include "task_signal_control.h"
#include <linux/close_range.h>
#include <stdlib.h>
#ifndef PTRACE_SYSEMU
#define PTRACE_SYSEMU 31
#endif
struct thread *broker_events;
static unsigned task_action_calls;
static struct md_pending_queue task_action_queue;
static struct md_pending_queue task_continuations;
static int task_continuations_ready;
struct task_action *task_action_execution;
struct task_action *loan_retirements;
struct md_task_quiesce *task_action_barrier;
static int task_action_releasing;

static void task_action_release(struct task_action *owner);
static void task_action_finish(struct task_action *owner,long result);
static void loan_failed(struct task_action *owner,long result,const char *stage);
static long loan_close_finish(struct task_action *owner,long result);
static void loan_close_lost(struct task_action *owner,enum md_task_call_effect effect,long result);
static void task_action_call_complete(long result,int retry);
static void capture_borrowed_complete(void *context,struct md_task_helper_result result);
static void task_action_call_start(struct task_action *owner);
static int selector_peer_ready(struct thread *peer,unsigned kind,int number);
static int task_files_queued(const struct thread *p);
static int task_action_native_borrow(struct task_action *owner,struct thread *actor,int *stopped);
static void task_action_progress(struct md_pending_node *node,void *context);
static int loan_borrow(struct task_action *owner,struct thread *p,int *alive,int *stopped);
static void loan_start(struct task_action *owner);
static void fd_loan_closed(struct thread *t,long result);

struct md_task_call *task_action_call(struct task_action *action) {
    return action->loan || action->capture ? &action->native : &action->filter.task;
}

/* Cold transactions share stop ownership. Only retirement of a mapping's own
 * temporary FD may nest inside its barrier; unrelated guest work stays runnable. */
struct md_task_quiesce **quiescence_barrier(const struct mapping_owner *parent) {
    if (retained_creation || retained_retirement) return &retained_barrier;
    if (policy_installer) return &policy_barrier;
    if (memory_execution) return &memory_barrier;
    if (mapping_execution && mapping_execution!=parent) return &mapping_barrier;
    if (task_action_execution || task_action_releasing) return &task_action_barrier;
    return NULL;
}

int quiescence_busy(const struct mapping_owner *parent) {
    return quiescence_barrier(parent)!=NULL;
}

static struct md_task_quiesce *quiescence_event_owner(pid_t pid,int replayable,int *status) {
    struct md_task_quiesce *barriers[]={
        replayable && (retained_creation || retained_retirement) ? NULL : retained_barrier,
        replayable && policy_installer ? NULL : policy_barrier,
        replayable && memory_execution ? NULL : memory_barrier,
        replayable && mapping_execution ? NULL : mapping_barrier,
        replayable && (task_action_execution || task_action_releasing) ? NULL : task_action_barrier};
    for (unsigned i=0;i<sizeof(barriers)/sizeof(*barriers);++i)
        if (md_task_quiesce_pending(barriers[i],pid,status)) return barriers[i];
    return NULL;
}

struct md_task_quiesce *quiescence_pending(pid_t pid) {
    return quiescence_event_owner(pid,1,NULL);
}

pid_t quiesce_take_event(struct md_task_quiesce *barrier,int *status,struct rusage *usage) {
    pid_t pid=md_task_quiesce_take(barrier,status,usage);
    /* Replay owns this event until the dispatcher returns. Runnable resource
     * continuations are serviced on the next event-loop turn, not here. */
    if (pid) task_action_unpark();
    return pid;
}

int buffer_admission_quiescing(pid_t pid) {
    return md_task_quiesce_interrupting(retained_barrier,pid)
        || md_task_quiesce_interrupting(policy_barrier,pid)
        || md_task_quiesce_interrupting(memory_barrier,pid)
        || md_task_quiesce_interrupting(mapping_barrier,pid)
        || md_task_quiesce_interrupting(task_action_barrier,pid);
}

long quiesce_trace(int request,pid_t pid,void *address,void *data) {
    if (trace_continues(request)) {
        struct thread *t=find_thread(pid);
        /* Cancellation relinquishes the old stop, not a newer terminal stop.
         * Its event must reach normal lifecycle processing before any resume. */
        if (t && t->resume_lost) return 0;
        if (t) t->interrupt_pending=0;
        /* A barrier and guest debugger can share one INTERRUPT stop. Release
         * through normal admission so the debugger receives its pending stop
         * before guest execution, after the barrier has relinquished ownership. */
        if (t && md_debugger_traced(debugger,pid)) {
            CHECK(!data);
            t->memory_op.resume=1; t->kernel_stopped=1;
            task_continuation_defer(t);
            return 0;
        }
    }
    long result=trace_continues(request)
        ? md_task_checkpoint_continue(&checkpoints,request,pid)
        : native_trace(request,pid,address,data);
    if (result>=0 && request==PTRACE_INTERRUPT) {
        if (statistics) ++statistics->quiesce_interrupts;
        struct thread *t=find_thread(pid);
        buffer_admission_yield(t);
        SUPERVISOR_TRACE("PROBE quiesce-interrupt pid=%d phase=%d\n",pid,t ? (int)t->phase : -1);
        /* Quiescence can race an internal poll's entry stop and interrupt the
         * poll after the barrier releases. Retain the service wake through
         * both entry and wait; it must not become application EINTR.
         * Ordinary guest syscalls keep kernel restart semantics. */
        if (t && (t->phase==IPC_WAIT_ENTRY || t->phase==IPC_WAITING)) t->io.waking=1;
        if (t && t->phase==WATCH_READ) t->watch_waking=1;
        if (t && (t->phase==SOCKET_WAIT_ENTRY || t->phase==SOCKET_WAITING
                || t->phase==EPOLL_CALL || readiness_waiting(t))) t->io.socket_waking=1;
        if (t && (t->phase==DEBUG_PARK_ENTRY || t->phase==DEBUG_PARK_EXIT)) t->debug.wait_waking=1;
        if (t && t->signals.control) signal_control_quiesced(t);
        if (t && guest_notification_native_wait(t))
            t->seccomp.notification->call.service_interrupt=1;
    }
    /* Only barrier release restores this unchanged guest continuation.
     * Injected helper execution must retain the broker's stopped state. */
    if (result>=0 && trace_continues(request))
        md_broker_resumed(broker,pid);
    return result;
}

int quiesce_event(struct md_task_quiesce *barrier,pid_t pid,int status,const struct rusage *usage) {
    struct thread *interrupted=find_thread(pid);
    /* A barrier's INTERRUPT may finish a traced syscall with an internal
     * restart result. Preserve that stop, but not as a guest debugger exit. */
    if (interrupted && interrupted->debug.call_active && md_task_quiesce_interrupting(barrier,pid)
            && WIFSTOPPED(status) && WSTOPSIG(status)==(SIGTRAP|0x80))
        interrupted->debug.quiesce_restart=1;
    /* A service wake belongs to its wait continuation even when a barrier
     * collected it. Transparent resume can restart the kernel wait while its
     * owner still believes a wake is outstanding. Replay the existing stop. */
    int retain=interrupted && (interrupted->io.waking || interrupted->io.socket_waking
        || interrupted->debug.wait_waking || signal_control_parked(interrupted)
        || entry_native_journal(interrupted));
    int child=md_task_quiesce_event(barrier,retain,pid,status,usage);
    if (child<=0) return child;
    struct thread *t=find_thread((pid_t)child);
    /* The dispatcher can own the child's initial stop before this barrier
     * exists. Until the parent event is replayed, its memory/files membership
     * is unknown, so participant selection cannot discover it by those owners.
     * Retain that existing stop, without replaying it or resuming the child. */
    if (!t || t->born || !(t->listening || (t->initial_stop && t->kernel_stopped))) return 0;
    SUPERVISOR_TRACE("PROBE quiesce-newborn parent=%d child=%d observed=dispatcher\n",pid,t->pid);
    return md_task_quiesce_add(barrier,t->pid,1,0);
}

int quiesce_task_add(struct md_task_quiesce *barrier,struct thread *t,int stopped) {
    /* A continued EXIT needs reaping, not quiescence. INTERRUPT can succeed
     * on a zombie leader without a stop until its live peers have exited. */
    if (task_exit_resumed(t)) return 0;
    /* A vfork parent is kernel-suspended until its child releases the mm;
     * TRACEVFORKDONE then stops it before any userspace continuation.
     * Waiting for another INTERRUPT can deadlock the child's own continuation.
     * Existing interrupt/birth owners supply their event without another request. */
    return md_task_quiesce_add(barrier,t->pid,
        stopped || t->kernel_stopped || t->listening || t->process_op.vfork_child,
        t->interrupt_pending || birth_stop_pending(t) ? 0 : t->kernel_resume);
}

struct task_action *task_action_new(struct thread *t) {
    CHECK(!t->action);
    struct task_action *owner=calloc(1,sizeof(*owner));
    if (!owner) return NULL;
    owner->requester=t; t->action=owner; ++task_action_calls;
    md_pending_add(&task_action_queue,&owner->pending);
    return owner;
}

static void export_release(struct task_action *owner) {
    if (!owner->export_memory.queue) return;
    md_fd_channel_capture_cancel(&owner->export_packet);
    md_received_fds_release(owner->export_received);
    owner->export_received=NULL;
    CHECK(!md_resource_order_complete(&owner->export_memory));
}

static void task_action_release(struct task_action *owner) {
    CHECK(owner!=task_action_execution);
    md_task_call_discard(task_action_call(owner));
    export_release(owner);
    if (owner->notification_actor) {
        struct thread *actor=find_thread(owner->notification_actor);
        if (actor) guest_notification_return(actor,owner);
    }
    md_pending_cancel(&owner->pending);
    CHECK(!md_buffer_release(&owner->buffer));
    md_fd_selector_release(owner->group);
    md_fd_selector_release(owner->selected_group);
    md_process_member_release(owner->capture_capacity);
    CHECK(!md_fd_order_release(&owner->files));
    if (owner->loan) {
        struct task_action **link=&loan_retirements;
        while (*link && *link!=owner) link=&(*link)->next;
        CHECK(*link==owner); *link=owner->next;
        md_fd_loan_release(owner->loan);
        md_fd_origins_unpin(owner->loan_table);
    }
    if (owner->retired) owner->retired(owner->retired_context,-ECANCELED);
    if (owner->capture) {
        owner->capture->result.value=-ECANCELED;
        capture_complete(owner->capture,owner->capture->result);
    }
    CHECK(task_action_calls); --task_action_calls; free(owner);
}

void task_action_cleanup(void) {
    /* Tracees have been reaped; only metadata pins and borrowed spans remain. */
    struct task_action *active=task_action_execution;
    if (active) {
        if (active->checkpoint_suspended) md_task_checkpoint_restore(&checkpoints,active->actor->pid);
        if (active->requester) active->requester->action=NULL;
        if (active->borrowed) CHECK(!md_task_quiesce_return(
            active->outer_barrier ? active->outer_barrier : task_action_barrier,active->actor->pid));
        if (active->broker_borrowed) {
            md_broker_native_return(broker,active->actor->pid); active->broker_borrowed=0;
        }
        if (task_action_barrier) CHECK(!md_task_quiesce_release(task_action_barrier));
        task_action_execution=NULL;
        task_action_release(active);
    }
    while (loan_retirements) {
        if (loan_retirements->requester) loan_retirements->requester->action=NULL;
        task_action_release(loan_retirements);
    }
}

static void task_action_finish(struct task_action *owner,long result) {
    struct thread *t=owner->requester;
    void (*complete)(struct thread *,long)=owner->complete;
    struct user_pt_regs r=owner->continuation;
    struct thread *waiter=owner->loan_waiter;
    struct md_broker_retirement retirement=owner->retirement;
    void (*retired)(void *,long)=owner->retired;
    void *retired_context=owner->retired_context;
    struct capture_owner *capture=owner->capture; owner->capture=NULL;
    owner->retired=NULL;
    if (t) { retry_clear(t,RETRY_TASK_ACTION); t->action=NULL; }
    task_action_release(owner);
    if (waiter) readiness_loan_closed(waiter,result);
    if (retirement.complete) retirement.complete(retirement.context,(int)result);
    if (retired) retired(retired_context,result);
    if (capture) {
        if (result<0) capture->result.value=result;
        capture_complete(capture,capture->result);
    }
    if (t && !retired && !capture) {
        if (complete) complete(t,result);
        else {
            r.regs[0]=result;
            if (set_registers(t->pid,&r)) resume(t->pid,0);
        }
    }
    adapter_progress();
}

void task_action_discard(struct thread *t) {
    struct task_action *owner=t->action;
    if (!owner) return;
    if (owner->resident) {
        struct md_entry_native *native=&t->entry.control->native;
        unsigned state=entry_effect_reconcile(t);
        loan_close_lost(owner,state==MD_NATIVE_DONE ? MD_EFFECT_RETURNED :
            state==MD_NATIVE_CANCELLED ? MD_EFFECT_UNSTARTED : MD_EFFECT_UNCERTAIN,
            state==MD_NATIVE_DONE ? native->result : 0);
        t->entry.effect=NULL; t->entry.waiting=0; owner->resident=0;
    }
    t->action=NULL; owner->requester=NULL;
    if (owner->loan) {
        if (!owner->retired && owner->loan_turn) {
            /* An interrupted wait can still be using the slot. Keep the
             * turn through the wait's exit and any in-flight close. */
            if (owner==task_action_execution || owner->loan_waiter)
                CHECK(!md_fd_order_move(owner->loan_turn,&owner->files));
            owner->loan_turn=NULL;
        }
        return;
    }
    /* A running action keeps its capture through helper detachment and exact
     * retirement. Queued release completes synchronously during teardown. */
    if (owner==task_action_execution) return;
    if (owner->capture) {
        owner->capture->caller=0;
        if (t->capture==owner->capture) t->capture=NULL;
    }
    task_action_release(owner);
}

void task_continuation_defer(struct thread *t) {
    md_pending_add(&task_continuations,&t->memory_op.continuation);
}

void task_continuation_discard(struct thread *t) {
    md_pending_cancel(&t->memory_op.continuation);
    free(t->memory_op.notification); t->memory_op.notification=NULL;
    t->memory_op.resume=t->memory_op.signal=0;
}

static void task_continuation_run(struct md_pending_node *node,void *context) {
    (void)context;
    struct thread *t=(void *)((char *)node - offsetof(struct thread,memory_op.continuation));
    CHECK(t->pid);
    if (t->memory_op.notification) {
        struct seccomp_notif *n=t->memory_op.notification; t->memory_op.notification=NULL;
        handle_notification(n); free(n);
    }
    if (t->memory_op.resume) {
        int signal=t->memory_op.signal; t->memory_op.resume=t->memory_op.signal=0;
        resume(t->pid,signal);
    }
}

void task_continuations_progress(void) {
    if (!task_continuations_ready || task_continuations.running) return;
    task_continuations_ready=0;
    /* Each retained continuation runs once. A still-owned barrier requeues it;
     * a recursive barrier release is serviced by the next event-loop turn. */
    CHECK(!md_pending_dispatch(&task_continuations,task_continuation_run,NULL));
}

void task_action_unpark(void) {
    task_continuations_ready=1;
    /* A resource can become ready while a barrier prevents its continuation.
     * Its eventfd was already acknowledged then; releasing the barrier is the
     * new readiness event, even when no resource owner has anything left to signal. */
    if (filesystem) memory_completions_pending=1;
    CHECK(!md_event_signal(fd_ready));
}

static void loan_failed(struct task_action *owner,long result,const char *stage) {
    /* Retain custody until kernel teardown when retirement cannot be verified. */
    if (cancelling) return;
    fprintf(stderr,"Shroot: cannot retire temporary FD %d at %s: %s (requester=%d waiter=%d broker=%d mapping=%d)\n",
        owner->number,stage,strerror((int)-result),owner->requester ? owner->requester->pid : 0,
        owner->loan_waiter ? owner->loan_waiter->pid : 0,owner->retirement.task,owner->retired_context!=NULL);
    unsigned count=0;
    for (struct thread *p=threads;p;p=p->next) if (p->pid && p->resources.files==owner->loan_table) {
        if (++count>8) continue;
        struct stat st;
        int status=0,probe=md_task_descriptor_stat(p->pid,owner->number,&st);
        quiescence_event_owner(p->pid,0,&status);
        fprintf(stderr,"Shroot: FD holder tid=%d tgid=%d phase=%d terminal=%d lost=%d robust=%d pending=%#x fd=%d type=%o\n",
            p->pid,p->tgid,p->phase,p->terminal_stop,p->resume_lost,retained_terminal_held(p) ? p->robust.status : 0,
            (unsigned)status,probe,probe ? 0u : (unsigned)(st.st_mode&S_IFMT));
    }
    fprintf(stderr,"Shroot: FD table holders=%u\n",count);
    cancel_tree(125);
}

static int loan_close_denied(long number,long result) {
    return number==SYS_close && (result==-EPERM || result==-EACCES || result==-ENOSYS);
}

static struct md_task_call_arguments loan_close_call(int number,long nr) {
    return (struct md_task_call_arguments){.number=nr,.flags=MD_TASK_CALL_TRACED,
        .value={(unsigned long)number,nr==SYS_close_range ? (unsigned long)number : 0}};
}

static struct md_fd_mutation loan_close_mutation(const struct task_action *owner) {
    return (struct md_fd_mutation){.nr=owner->native.arguments.number,
        .args={owner->native.arguments.value[0],owner->native.arguments.value[1],owner->native.arguments.value[2]}};
}
static long loan_close_finish(struct task_action *owner,long result) {
    struct md_fd_mutation close=loan_close_mutation(owner);
    CHECK(!md_fd_mutation_finish(&close,owner->loan_table,result));
    struct md_fd_order *turn=owner->loan_turn ? owner->loan_turn : &owner->files;
    int remaining=md_fd_origins_loan_matches(turn,owner->number,owner->loan);
    if (remaining<0) return remaining;
    if (!remaining) return 0;
    if (result==-EBADF) return md_fd_origins_close_range(owner->loan_table,owner->number,owner->number,0);
    return result;
}
static int loan_verify_absence(struct task_action *owner,const struct thread *actor) {
    struct md_fd_order *turn=owner->loan_turn ? owner->loan_turn : &owner->files;
    if (actor->resources.files!=turn->table) return -ESTALE;
    int match=md_fd_origins_loan_matches(turn,owner->number,owner->loan);
    if (match!=-ESTALE) return match>0 ? -ESTALE : match;
    int present=md_task_descriptor_present(actor->pid,owner->number);
    if (present) return present>0 ? -ESTALE : present;
    /* The ordered slot still names this loan. Only its metadata remains;
     * never close an uncertain number, even when a replacement looks alike. */
    return md_fd_origins_close_range(turn->table,owner->number,owner->number,0);
}
static void loan_close_lost(struct task_action *owner,enum md_task_call_effect effect,long result) {
    if (effect==MD_EFFECT_UNSTARTED) return;
    if (effect==MD_EFFECT_RETURNED && (!loan_close_finish(owner,result)
            || loan_close_denied(owner->native.arguments.number,result))) return;
    struct md_fd_mutation close=loan_close_mutation(owner);
    CHECK(!md_fd_mutation_abandon(&close,owner->loan_table));
}

static void loan_entry_complete(struct thread *t,long result) {
    struct task_action *owner=t->action;
    CHECK(owner && owner->resident && owner->loan);
    owner->resident=0;
    if (t->entry.effect_cancelled) { loan_start(owner); return; }
    if (loan_close_denied(owner->native.arguments.number,result)) {
        owner->native.arguments=loan_close_call(owner->number,SYS_close_range);
        owner->resident=1;
        entry_task_effect(t,&owner->native.arguments,loan_entry_complete); return;
    }
    result=loan_close_finish(owner,result);
    if (result<0) { loan_failed(owner,result,"resident close"); return; }
    task_action_finish(owner,result);
}

static void task_action_call_complete(long result,int retry) {
    struct task_action *owner=task_action_execution;
    struct thread *actor=owner->actor;
    export_release(owner);
    if (owner->capture_capacity) {
        int error=md_process_nofile_release(owner->capture_capacity,actor->pid);
        if (error==-ESRCH) {
            for (struct thread *peer=threads;peer;peer=peer->next)
                if (peer!=actor && peer->pid && peer->tgid==actor->tgid && !peer->terminal_stop) {
                    error=md_process_nofile_release(owner->capture_capacity,peer->pid);
                    if (error!=-ESRCH) break;
                }
        }
        CHECK(!error || error==-ESRCH);
        md_process_member_release(owner->capture_capacity); owner->capture_capacity=NULL;
    }
    if (owner->checkpoint_suspended) {
        md_task_checkpoint_restore(&checkpoints,actor->pid); owner->checkpoint_suspended=0;
    }
    if (owner->loan) {
        if (!owner->verify_loan) {
            if (result==-ESRCH) loan_close_lost(owner,owner->native.effect,owner->native.result);
            else if (!retry) result=loan_close_finish(owner,result);
        }
    } else if (!owner->capture && !result && !retry) {
        if (owner->process_filter) {
            for (struct thread *peer=threads;peer;peer=peer->next)
                if (peer->pid && peer->tgid==actor->tgid) peer->process_op.selectors|=owner->process_filter;
        } else result=md_fd_selector_installed_window(owner->group,owner->kind,
            owner->selector_number,owner->selector_width,owner->selector_instructions);
        if (!result) for (struct thread *peer=threads;peer;peer=peer->next)
            if (peer->pid && peer->tgid==actor->tgid) cooperative_routes_publish(peer);
    }
    struct md_task_quiesce *barrier=owner->outer_barrier ? owner->outer_barrier : task_action_barrier;
    if (owner->borrowed) CHECK(!md_task_quiesce_return(barrier,actor->pid));
    if (owner->broker_borrowed) {
        md_broker_native_return(broker,actor->pid); owner->broker_borrowed=0;
    }
    if (task_action_barrier) CHECK(!md_task_quiesce_release(task_action_barrier));
    if (owner->synthetic && !owner->outer_barrier) actor->kernel_stopped=0;
    CHECK(!md_buffer_release(&owner->buffer));
    md_fd_selector_release(owner->group); owner->group=NULL;
    md_task_call_discard(task_action_call(owner));
    owner->actor=NULL; owner->borrowed=owner->synthetic=0; owner->filter=(struct md_task_filter){0};
    task_action_releasing=1;
    task_action_execution=NULL;
    task_action_unpark();
    task_action_releasing=0;
    if (owner->abandoned_stop) {
        owner->abandoned_stop=0;
        /* A helper can return ESRCH on a live actor, or ECANCELED after
         * exit/exec replaced the debugger stop with a deferred event. */
        if (!actor->resume_lost && !actor->terminal_stop
                && !md_task_quiesce_pending(barrier,actor->pid,NULL))
            resume_signal(actor->pid,0,NULL,0);
    }
    if (owner->loan) {
        if (retry || result==-ESRCH) return;
        if (result<0) {
            loan_failed(owner,result,owner->verify_loan ? "slot verification" : "borrowed close");
            return;
        }
        task_action_finish(owner,result); return;
    }
    if (owner->capture && !retry) { task_action_finish(owner,result); return; }
    if (!owner->requester || (result<0 && !retry)) task_action_finish(owner,result);
    else if (result>0) {
        if (!owner->remote && !owner->selected_group && !owner->process_filter) task_action_finish(owner,result);
        else {
            owner->rejected_group=actor->tgid; owner->rejected_task=(pid_t)result;
            retry_wait(owner->requester,RETRY_TASK_ACTION);
        }
    } else if ((owner->selected_group || owner->process_filter) && !retry) task_action_finish(owner,0);
    else retry_wait(owner->requester,RETRY_TASK_ACTION);
}

int task_capture_begin(struct thread *t,struct thread *actor,struct capture_owner *capture,
        struct md_fd_order *source) {
    if (!capture->authorize || !capture->complete || !actor || t->capture) return -EINVAL;
    if (source && (source->table!=actor->resources.files ||
            md_fd_order_state(source)!=MD_RESOURCE_ORDER_RUNNING)) return -ESTALE;
    struct md_task_credentials credentials;
    int error=md_task_registry_credentials(tasks,actor->pid,&credentials);
    if (error) return error;
    capture->subject=(struct md_fs_task_subject){actor->pid,credentials.generation};
    md_task_credentials_release(&credentials);
    struct task_action *action=task_action_new(t);
    if (!action) return -ENOMEM;
    if (source) CHECK(!md_fd_order_move(source,&capture->source));
    capture->caller=t->pid; capture->foreign=1; capture->result.descriptor=-1;
    t->capture=capture; action->capture=capture;
    CHECK(!md_event_signal(fd_ready));
    return MD_OPERATION_PENDING;
}

static int same_actor(struct thread *caller,struct thread *actor) {
    return caller==actor ? 0 : -ESRCH;
}

int task_export_from(struct thread *t,struct thread *actor,struct md_fd_order *turn,
        const int *numbers,unsigned count,int (*authorize)(struct thread *,struct thread *),
        void (*complete)(struct thread *,struct md_task_helper_result)) {
    if (!turn || !numbers || !count || count>2) return -EINVAL;
    struct capture_owner *capture=calloc(1,sizeof(*capture));
    if (!capture) return -ENOMEM;
    capture->authorize=authorize;
    capture->complete=complete;
    capture->export_count=count;
    memcpy(capture->export_numbers,numbers,count*sizeof(*numbers));
    int result=task_capture_begin(t,actor,capture,turn);
    if (result!=MD_OPERATION_PENDING) free(capture);
    return result;
}

int task_export_private(struct thread *t,struct md_fd_order *turn,const int *numbers,unsigned count,
        void (*complete)(struct thread *,struct md_task_helper_result)) {
    return task_export_from(t,t,turn,numbers,count,same_actor,complete);
}

int task_export_retry(struct thread *t,struct md_fd_order *turn,const int *numbers,unsigned count,
        void (*complete)(struct thread *,struct md_task_helper_result)) {
    /* Only a prior ETOOMANYREFS on the internal channel establishes that
     * the private snapshot needs transfer capacity from the outset. */
    int error=task_export_private(t,turn,numbers,count,complete);
    if (error==MD_OPERATION_PENDING) t->capture->reserve_transfer=1;
    return error;
}

int task_export_retry_held(struct thread *t,struct md_fd_order *turn,int number,
        void (*complete)(struct thread *,struct md_task_helper_result)) {
    /* This is an internal reference, not a caller's SCM_RIGHTS send. Keep
     * the original turn through the private snapshot and its continuation. */
    int error=task_export_retry(t,turn,&number,1,complete);
    if (error==MD_OPERATION_PENDING) t->capture->resume_turn=turn;
    return error;
}

int task_capture_input_sent(struct thread *t,struct md_fd_capture *capture,long sent,
        struct md_fd_order *turn,int number,void (*complete)(struct thread *,struct md_task_helper_result)) {
    int error=md_fd_capture_sent(capture,sent);
    if (error!=-ETOOMANYREFS || !capture->packet.channel || capture->count!=1) return error;
    error=task_export_retry_held(t,turn,number,complete);
    if (error==MD_OPERATION_PENDING) md_fd_capture_cancel(capture);
    return error;
}

static void capture_snapshot_taken(void *context) {
    struct task_action *owner=context;
    if (owner->capture->resume_turn) return;
    /* Only a nonblocking, private export can be retried. Keep the very same
     * slots and origins until its first send if there is quota headroom. */
    if (!owner->capture->reserve_transfer && md_process_nofile_can_reserve(owner->actor->resources.process)) return;
    CHECK(!md_fd_order_complete(&owner->capture->source));
}

static void capture_borrowed_complete(void *context,struct md_task_helper_result result) {
    struct task_action *owner=context;
    CHECK(owner==task_action_execution && owner->capture);
    owner->actor->kernel_stopped=1;
    if (result.value==-ETOOMANYREFS && owner->capture->source.table
            && !owner->capture->reserve_transfer && owner->requester) {
        owner->capture->reserve_transfer=1;
        owner->capture->started=0;
        task_action_call_complete(result.value,1);
        return;
    }
    owner->capture->result=result;
    task_action_call_complete(result.value,0);
}

static int capture_authorized(struct thread *t,struct thread *actor,struct capture_owner *capture) {
    if (!t || t->capture!=capture || t->pid!=capture->caller) return -ECANCELED;
    struct md_task_credentials credentials;
    int error=md_task_registry_credentials(tasks,capture->subject.task,&credentials);
    if (error) return error;
    if (credentials.retired || credentials.generation!=capture->subject.generation) error=-ENOENT;
    md_task_credentials_release(&credentials);
    if (error) return error;
    if (!actor || actor->pid!=capture->subject.task || !actor->born || actor->terminal_stop) return -ENOENT;
    if (capture->authorize) {
        error=capture->authorize(t,actor);
        if (!error && capture->export_count && (capture->source.table!=actor->resources.files
                || md_fd_order_state(&capture->source)!=MD_RESOURCE_ORDER_RUNNING)) return -ESTALE;
        return error;
    }
    struct md_proc_path path=md_proc_path_for(capture->target.path,0,0);
    int public_dentry=(capture->target.flags&(O_PATH|O_NOFOLLOW))==(O_PATH|O_NOFOLLOW)
        && md_proc_public_task_dentry(path)
        && path.process==actor->pid && !md_domain_restricted(t->resources.fs);
    return public_dentry || proc_allowed(t->pid,actor->pid) ? 0 : -EACCES;
}

struct export_message {
    struct md_msghdr message;
    struct iovec vector;
    uint64_t token;
    struct md_cmsghdr header;
    int number;
    int padding;
};

/* A confirmed input endpoint needs no new slot. Never wait for the mapping
 * turn while borrowing the actor or expose the source number in writable
 * scratch. A cold table or unavailable immutable view keeps the clone path. */
static int export_prepare(struct task_action *owner,struct md_task_call_arguments *args) {
    struct capture_owner *capture=owner->capture;
    struct thread *actor=owner->actor;
    /* Machine entry and guest gate admission do not describe an inherited
     * host filter. Its sendmsg could trap or kill the borrowed application
     * thread before an errno can be checked. Keep that send on the helper. */
    if (capture->export_count!=1 || owner->capture_capacity_needed || actor==owner->requester
            || !capture->authorize || capture->source.table==owner->requester->resources.files
            || launch_entry.kernel_filtered || task_checkpoint_restricted(actor)
            || !md_memory_readonly_base(actor->memory)) return 0;
    int error=capture_authorized(owner->requester,actor,capture);
    if (error) return error;
    struct md_fd_channel *channel=NULL;
    int endpoint=-1;
    error=md_fd_origins_channel(capture->source.table,&endpoint,&channel);
    if (error==-ESTALE || (!error && !channel)) return 0;
    if (error) return error;
    int ready=md_memory_order_begin(actor->memory,&owner->export_memory,NULL);
    if (ready<=0) {
        if (!ready) CHECK(!md_resource_order_cancel(&owner->export_memory));
        md_fd_channel_release(channel);
        return ready;
    }
    CHECK(!md_resource_order_start(&owner->export_memory));
    error=md_buffers_take(md_memory_readonly_buffers(actor->memory),&owner->buffer);
    if (error) {
        md_fd_channel_release(channel);
        export_release(owner);
        return error==-EAGAIN ? 0 : error;
    }
    struct md_buffer_span span;
    error=md_buffer_span(&owner->buffer,&span);
    uintptr_t address=md_memory_buffer_address(actor->memory,&owner->buffer);
    if (!error && (!address || span.size<sizeof(struct export_message))) error=-EFAULT;
    if (!error) error=md_received_fds_reserve(&owner->export_received,1);
    if (!error) error=md_fd_channel_capture_vector_begin(channel,actor->tgid,1,
        owner->export_received,MD_FD_CAPTURE_EXACT,&owner->export_packet);
    md_fd_channel_release(channel);
    if (error) return error;
    struct export_message *p=span.data;
    *p=(struct export_message){
        .message={.msg_iov=(void *)(address+offsetof(struct export_message,vector)),.msg_iovlen=1,
            .msg_control=(void *)(address+offsetof(struct export_message,header)),
            .msg_controllen=MD_CMSG_SPACE(sizeof(int))},
        .vector={(void *)(address+offsetof(struct export_message,token)),sizeof(p->token)},
        .token=owner->export_packet.request,
        .header={.cmsg_len=MD_CMSG_LEN(sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS},
        .number=capture->export_numbers[0]};
    *args=(struct md_task_call_arguments){.number=SYS_sendmsg,.value={endpoint,address,MSG_DONTWAIT|MSG_NOSIGNAL}};
    SUPERVISOR_TRACE("PROBE export-warm requester=%d actor=%d fd=%d endpoint=%d\n",
        capture->caller,actor->pid,p->number,endpoint);
    return 1;
}

static void export_returned(struct task_action *owner) {
    struct capture_owner *capture=owner->capture;
    long sent=owner->native.effect==MD_EFFECT_RETURNED ? owner->native.result : -EPROTO;
    /* Only a rejected send can be retried. A missing receipt after success
     * or loss of the actor never authorizes another transfer. */
    if (sent==-ETOOMANYREFS && owner->requester && md_process_nofile_can_reserve(owner->actor->resources.process)) {
        capture->reserve_transfer=1;
        task_action_call_complete(sent,1); return;
    }
    long result=sent<0 ? sent : sent!=sizeof(uint64_t) ? -EPROTO
        : md_fd_channel_capture_vector_finish(&owner->export_packet);
    if (!result) {
        result=capture_authorized(owner->requester,owner->actor,capture);
        if (!result) {
            capture->result.received=owner->export_received;
            owner->export_received=NULL;
        }
    }
    task_action_call_complete(result,0);
}

int task_checkpoint_borrow(struct thread *actor,int *owned) {
    if (actor->seccomp.notification && actor->seccomp.notification->checkpoint_suspended
            && (actor->seccomp.notification->stage==NOTIFY_ADMIT || guest_notification_native_wait(actor))) return 0;
    const struct signal_control *control=actor->signals.control;
    if (actor->phase==SIGNAL_CONTROL && control && control->checkpoint_suspended) {
        /* FD admission retains the original stopped boundary. The preceding
         * table owner can borrow it without taking over the signal decoder. */
        if (actor->kernel_stopped && control->descriptor_admission) return 0;
        /* A parked native wait may instead be restoring a SYSEMU entry.
         * The suspended snapshot predates that call; the live resume owns skip. */
        if (signal_control_parked(actor)) return actor->kernel_resume==PTRACE_SYSEMU;
    }
    int boundary=md_task_checkpoint_suspend(&checkpoints,actor->pid);
    if (boundary>=0) *owned=1;
    return boundary;
}

static void task_action_boundary_failed(long error,int retry) {
    if (error==-ESRCH) task_action_execution->actor->resume_lost=1;
    task_action_call_complete(error,retry);
}

static void task_action_call_start(struct task_action *owner) {
    struct thread *actor=owner->actor;
    struct user_pt_regs saved=owner->continuation;
    enum md_task_call_boundary boundary=owner->boundary;
    if (owner->remote) {
        /* An exiting leader may acknowledge INTERRUPT only after its peers
         * finish robust cleanup. Before borrowing or changing registers, yield
         * this barrier to that lifecycle owner and retain the exact request. */
        if (!owner->outer_barrier && retained_cleanup_pending(actor)) {
            task_action_call_complete(0,1); return;
        }
        struct md_task_quiesce *barrier=owner->outer_barrier ? owner->outer_barrier : task_action_barrier;
        if (!md_task_quiesce_ready(barrier)) return;
        struct md_task_quiesce_stop stop;
        int error=md_task_quiesce_borrow(barrier,actor->pid,&stop);
        if (error) { task_action_boundary_failed(error,error==-ESRCH); return; }
        owner->borrowed=1;
        owner->synthetic=stop.kind==MD_TASK_QUIESCE_SYNTHETIC;
        if (stop.kind==MD_TASK_QUIESCE_EVENT) {
            unsigned event=(unsigned)stop.status>>16;
            /* Lifecycle and signal delivery belong to the normal dispatcher.
             * Replay them before selecting another exact task boundary. */
            if (event!=PTRACE_EVENT_SECCOMP && (event || WSTOPSIG(stop.status)!=(SIGTRAP|0x80))) {
                task_action_call_complete(0,1); return;
            }
        }
        if (owner->verify_loan) {
            task_action_call_complete(loan_verify_absence(owner,actor),0);
            return;
        }
        struct ptrace_syscall_info info={0};
        if (!registers(actor->pid,&saved)) { task_action_call_complete(-ESRCH,1); return; }
        if (!tracee_request(actor,PTRACE_GET_SYSCALL_INFO,(void *)sizeof(info),&info,"borrowed-boundary")) {
            task_action_call_complete(-ESRCH,1); return;
        }
        boundary=(enum md_task_call_boundary)info.op;
    }
    if (owner->capture && !owner->requester) { task_action_call_complete(-ECANCELED,0); return; }
    int checkpoint=owner->notification_actor ? 0 : task_checkpoint_borrow(actor,&owner->checkpoint_suspended);
    if (checkpoint<0) { task_action_boundary_failed(checkpoint,0); return; }
    if (checkpoint && boundary==MD_TASK_CALL_ENTRY) boundary=MD_TASK_CALL_EMULATED_ENTRY;
    SUPERVISOR_TRACE("PROBE selector-start requester=%d actor=%d remote=%d synthetic=%d kind=%u fd=%d boundary=%d pc=%llx nr=%llu value=%lld\n",
        owner->requester ? owner->requester->pid : 0,actor->pid,owner->remote,owner->synthetic,
        (unsigned)owner->kind,owner->number,boundary,
        (unsigned long long)saved.pc,(unsigned long long)saved.regs[8],(long long)saved.regs[0]);
    struct md_task_call_arguments args;
    int direct=owner->capture ? export_prepare(owner,&args) : 0;
    if (direct<0) { task_action_call_complete(direct,0); return; }
    if (owner->loan || direct) {
        if (owner->loan) args=loan_close_call(owner->number,SYS_close);
        int error=direct ? task_observe_exit(actor) : 0;
        if (!error) error=md_task_call_begin(&owner->native,native_trace,actor->pid,boundary,
            &saved,abi.task_call,abi.task_return,&args);
        if (error && owner->native.stage) { CHECK(error==-ESRCH); actor->resume_lost=1; return; }
        if (error) { task_action_boundary_failed(error,error==-EAGAIN); return; }
        actor->kernel_stopped=0; return;
    }
    if (owner->capture) {
        struct capture_owner *capture=owner->capture;
        int error=md_buffers_take_reserved(md_memory_buffers(actor->memory),&owner->buffer);
        if (!error && owner->capture_capacity_needed) {
            error=capture->reserve_transfer
                ? md_process_nofile_reserve_transfer(actor->resources.process,actor->pid)
                : md_process_nofile_reserve(actor->resources.process,actor->pid,2);
            if (!error) owner->capture_capacity=md_process_member_retain(actor->resources.process);
        }
        if (!error) error=task_observe_exit(actor);
        if (!error) {
            struct md_task_helper_request request=capture_helper_request(capture);
            if (capture->source.table)
                request=(struct md_task_helper_request){.kind=MD_TASK_HELPER_EXPORT,
                    .descriptors=capture->export_numbers,.descriptor_count=capture->export_count,
                    .captured=capture_snapshot_taken};
            error=md_task_helper_borrow(helpers,actor->pid,actor->tgid,boundary,&saved,&abi,
                actor->memory,&owner->buffer,&request,capture_borrowed_complete,owner);
        }
        if (error) { task_action_boundary_failed(error,error==-EAGAIN); return; }
        capture->started=1; actor->kernel_stopped=0; return;
    }
    int error=md_memory_readonly_base(actor->memory)
        ? md_buffers_take(md_memory_readonly_buffers(actor->memory),&owner->buffer) : -EAGAIN;
    if (error==-EAGAIN) error=md_buffers_take_reserved(md_memory_buffers(actor->memory),&owner->buffer);
    struct md_buffer_span span;
    if (!error) error=md_buffer_span(&owner->buffer,&span);
    uintptr_t address=error ? 0 : md_memory_buffer_address(actor->memory,&owner->buffer);
    if (!error && (!address || span.size<sizeof(struct md_task_filter_image))) error=-EINVAL;
    if (!error) {
        /* seccomp reports the PC after SVC, not the address used to enter it. */
        struct md_fd_filter_gates gates=md_fd_filter_runtime_gates(&abi);
        struct md_task_filter_image *image=span.data;
        if (owner->process_filter) {
            struct md_process_filter_program program;
            if (owner->process_filter==MD_ROUTE_PID) md_pid_filter_build(&abi,&program);
            else {
                CHECK(owner->process_filter==MD_ROUTE_HOST_VIEW && abi.files==MD_FILES_HOST);
                md_view_filter_build(&abi,&program);
            }
            _Static_assert(MD_PROCESS_FILTER_INSTRUCTIONS<=MD_FD_FILTER_INSTRUCTIONS,"task filter capacity");
            image->code.count=program.count;
            memcpy(image->code.code,program.code,program.count*sizeof(*program.code));
            error=md_task_filter_begin_program(&owner->filter,native_trace,actor->pid,boundary,
                &saved,abi.task_call,abi.task_return,image,address);
        } else {
            owner->selector_width=md_fd_selector_width(owner->group,owner->kind,owner->number);
            error=md_fd_filter_build_window(owner->kind,owner->number,owner->selector_width,&gates,&image->code);
            if (!error) {
                owner->selector_instructions=md_fd_filter_instructions(&image->code);
                owner->selector_number=md_fd_selector_target(owner->group,owner->number,owner->selector_instructions);
                if (owner->selector_number< -1) error=owner->selector_number;
                else if (owner->selector_number!=owner->number) {
                    owner->selector_width=1;
                    error=md_fd_filter_build(owner->kind,-1,&gates,&image->code);
                    if (!error) owner->selector_instructions=md_fd_filter_instructions(&image->code);
                }
            }
            if (!error) {
                error=md_task_filter_begin_program(&owner->filter,native_trace,actor->pid,boundary,
                    &saved,abi.task_call,abi.task_return,image,address);
            }
        }
    }
    if (error && owner->filter.task.stage) {
        CHECK(error==-ESRCH); actor->resume_lost=1; return;
    }
    if (error) { task_action_boundary_failed(error,error==-EAGAIN); return; }
    actor->kernel_stopped=0;
}

static int selector_peer_ready(struct thread *peer,unsigned kind,int number) {
    int ready=md_fd_selector_has(peer->descriptors.selector,kind,number);
    if (ready) return ready;
    if (!peer->process_op.vfork_child && peer->phase!=ADAPTER_NATIVE
            && !fs_publication_exit(peer) && !guest_notification_parked(peer) && !entry_has_guest_receipt(peer)) return 0;
    /* Each path owns a return before this task can run guest code.
     * Leave the in-flight effect (including any reserved FD) undisturbed;
     * the exit consumes this bounded requirement before resuming the task. */
    return selector_defer(peer,kind,number);
}
int selector_defer(struct thread *peer,unsigned kind,int number) {
    if (!peer->descriptors.deferred_selector) peer->descriptors.deferred_selector=md_fd_selector_new();
    if (!peer->descriptors.deferred_selector) return -ENOMEM;
    int ready=md_fd_selector_has(peer->descriptors.deferred_selector,kind,number);
    if (ready<0) return ready;
    if (!ready) {
        int error=md_fd_selector_mark(peer->descriptors.deferred_selector,kind,number);
        if (error) return error;
    }
    return 1;
}

static int selector_table_request(unsigned kind,int number) {
    /* Global sandbox preflight covers one thread group. Driver preflight
     * protects publication into the shared table before a number exists. */
    return number>=0 || kind==MD_FD_SELECTOR_IOCTL;
}
static int selector_covered(struct thread *t,unsigned kind,int number,int table) {
    /* Plain-directory launches already refer every driver command to its
     * domain owner, including after a restricted proc-root transition. */
    if (kind==MD_FD_SELECTOR_IOCTL && !t->endpoint[0]) return 1;
    int ready=md_fd_selector_has(t->descriptors.selector,kind,number);
    if (ready<=0 || !table || md_fd_origins_sole_owner(t->resources.files)) return ready;
    for (struct thread *peer=threads;peer;peer=peer->next)
        if (peer->pid && peer->born && peer->resources.files==t->resources.files
                && peer->descriptors.selector!=t->descriptors.selector) {
            ready=selector_peer_ready(peer,kind,number);
            if (ready<=0) return ready;
        }
    return 1;
}
int selector_table_has(struct thread *t,unsigned kind,int number) {
    return selector_covered(t,kind,number,1);
}
int selector_has(struct thread *t,unsigned kind,int number) {
    return selector_covered(t,kind,number,selector_table_request(kind,number));
}

int selector_prepare(struct thread *t,unsigned required,int number,
        enum md_task_call_boundary boundary,const struct user_pt_regs *continuation,
        void (*complete)(struct thread *,long)) {
    return selector_prepare_publication(t,NULL,required,number,boundary,continuation,complete);
}
int selector_prepare_publication(struct thread *t,const struct md_fd_order *turn,unsigned required,int number,
        enum md_task_call_boundary boundary,const struct user_pt_regs *continuation,
        void (*complete)(struct thread *,long)) {
    if (turn && (turn->table!=t->resources.files || md_fd_order_state(turn)!=MD_RESOURCE_ORDER_RUNNING))
        return -EINVAL;
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) {
        if (!(required&(1U<<kind))) continue;
        int ready=turn ? selector_table_has(t,kind,number) : selector_has(t,kind,number);
        if (ready<0) return ready;
        if (ready) continue;
        struct task_action *action=task_action_new(t);
        if (!action) return -ENOMEM;
        action->continuation=*continuation; action->boundary=boundary;
        action->kind=(enum md_fd_selector_kind)kind; action->number=number;
        action->publication=turn; action->complete=complete;
        task_action_start(t); return 1;
    }
    return 0;
}

static int task_files_queued(const struct thread *p) {
    /* The table turn has not begun, so none of these owners may execute
     * task-affine work yet. Keep eligibility tied to resource state, not to
     * a syscall family or a scheduler's retry bit. */
    const struct md_fd_order *turns[]={&p->descriptors.order,&p->proc.lookup,&p->memory_op.files,
        &p->metadata.files,&p->fs.descriptor_order,&p->fs.returned.files,
        &p->proc.delivery.install.files,p->readiness ? &p->readiness->files : NULL,
        p->readiness ? &p->readiness->loans[p->readiness->lending].delivery.files : NULL,
        p->io.outgoing ? &p->io.outgoing->files : NULL,p->io.receive ? &p->io.receive->files : NULL,
        p->memory_op.mapping ? &p->memory_op.mapping->files : NULL,p->signals.control ? &p->signals.control->files : NULL,
        p->seccomp.install ? &p->seccomp.install->files : NULL};
    for (unsigned i=0;i<sizeof(turns)/sizeof(*turns);++i)
        if (md_fd_order_state(turns[i])==MD_RESOURCE_ORDER_QUEUED) return 1;
    return md_fs_buffer_waiting_files(p->fs.call)
        || md_fs_buffer_waiting_files(p->metadata.stat_call);
}

int task_parked(const struct thread *t) {
    return t->phase==WATCH_READ || t->phase==IPC_WAITING || t->phase==SOCKET_WAITING || t->phase==FILE_WAITING
        || t->phase==CONTROL_WAITING || t->phase==CLOSE_WAITING || t->phase==EPOLL_WAIT;
}

int task_continuation_available(const struct thread *t) {
    return !retained_task_held(t) && memory_available(t->pid);
}

int task_completion_available(pid_t pid) {
    struct thread *t=find_thread(pid);
    return t && task_continuation_available(t);
}

struct task_action *task_remote_action(const struct thread *target) {
    struct task_action *owner=task_action_execution;
    return owner && owner->remote && owner->actor==target ? owner : NULL;
}

int task_action_borrowable(struct thread *p,struct thread *requester) {
    if (retained_task_held(p) || (!p->kernel_stopped && retained_cleanup_pending(p))
            || quiescence_pending(p->pid)) return 0;
    /* A queued table user is parked before its operation, through either
     * transport. Other candidates retain their exact kernel continuation.
     * Never borrow an active worker,
     * mutation or newborn awaiting its first stop. */
    int continuation=p->kernel_stopped || (p->entry.control && !p->entry.effect && !p->entry.stop.resume);
    int waiter=continuation && (p->process_op.child_notice_wait.list || task_files_queued(p)
        || (p->action && !task_action_call(p->action)->stage));
    int mapping_active=p->memory_op.mapping
        && md_fd_order_state(&p->memory_op.mapping->files)!=MD_RESOURCE_ORDER_QUEUED;
    /* A running inferior is like any other task. The debugger owns the
     * transition to a stop, but a published stop is a stable continuation.
     * Access is checked separately; task_access_defer protects its registers. */
    enum md_debugger_stop_state stop=md_debugger_stop_state(debugger,p->pid);
    if (stop==MD_DEBUG_STOP_REQUESTED) return 0;
    int debug_held=stop==MD_DEBUG_STOP_HELD;
    if (debug_held && (!requester || !p->kernel_stopped || !debugger_at_boundary(p))) return 0;
    return p->ready && !birth_stop_pending(p) && !p->resume_lost && !p->terminal_stop
        && !p->listening && !p->process_op.vfork_child && !p->interrupt_pending && !p->signals.return_pending
        && !mapping_active && !p->memory_op.capture && !p->memory_op.svc_pool
        && !p->descriptors.running
        && !md_task_helper_owns(helpers,p->pid,p->pid)
        && (waiter || debug_held || (p->freezer_resume && debugger_at_boundary(p))
            /* A provider owns the pending operation, not this native wait.
             * Borrow and restore its exact boundary without cancelling it. */
            || (!p->kernel_stopped && (p->phase==IDLE || p->phase==DISPATCHING || p->phase==NATIVE_WAIT
            || task_parked(p) || signal_control_parked(p) || guest_notification_native_wait(p)
            || p->phase==PROCESS_OBSERVING)));
}

static int task_action_native_borrow(struct task_action *owner,struct thread *actor,int *stopped) {
    if (retained_task_held(actor) || (!actor->kernel_stopped && retained_cleanup_pending(actor))
            || quiescence_pending(actor->pid)) return -EBUSY;
    *stopped=actor->kernel_stopped;
    int borrowed=md_broker_native_borrow(broker,actor->pid,stopped);
    if (borrowed<0) return borrowed;
    owner->broker_borrowed=borrowed;
    return 0;
}

static struct thread *selector_actor(struct thread *holder,struct thread *requester) {
    int available=task_action_borrowable(holder,requester);
    if (available && !entry_native_journal(holder)) return holder;
    /* A table identifies the groups needing coverage, not the actor for
     * TSYNC. A sibling with private files can install the same group's
     * selector without interrupting the holder's pending kernel effect. */
    for (struct thread *p=threads;p;p=p->next)
        if (p!=holder && p->pid && p->born && p->tgid==holder->tgid
                && p->descriptors.selector==holder->descriptors.selector
                && p->seccomp.policy==holder->seccomp.policy
                && task_action_borrowable(p,requester) && !entry_native_journal(p)) return p;
    return available ? holder : NULL;
}

static const struct md_fd_order *selector_table_turn(const struct thread *t) {
    if (t->action->publication) return t->action->publication;
    const struct md_fd_order *turns[]={&t->descriptors.order,&t->fs.returned.files,&t->fs.activation.files,
        t->signals.control ? &t->signals.control->files : NULL,
        t->seccomp.install ? &t->seccomp.install->files : NULL,
        t->readiness ? &t->readiness->files : NULL};
    for (unsigned i=0;i<sizeof(turns)/sizeof(*turns);++i)
        if (turns[i] && md_fd_order_state(turns[i])==MD_RESOURCE_ORDER_RUNNING) return turns[i];
    return &t->action->files;
}

void selector_describe_pending(const struct thread *t) {
    const struct task_action *a=t->action;
    if (!a || a->loan || a->process_filter || a->capture) return;
    const struct md_fd_order *turn=selector_table_turn(t);
    fprintf(stderr,"Shroot: fd coverage requester=%d class=%u fd=%d tableTurn=%s owner=%s actor=%d\n",
        t->pid,(unsigned)a->kind,a->number,
        (const char *[]){"idle","queued","ready","running","cancelling"}[md_fd_order_state(turn)],
        turn==&a->files ? "coverage" : "operation",a->actor ? a->actor->pid : 0);
}

void task_action_start(struct thread *t) {
    retry_clear(t,RETRY_TASK_ACTION);
    struct task_action *owner=t->action;
    CHECK(owner && !task_action_call(owner)->stage);
    if (owner->loan) { loan_start(owner); return; }
    if (quiescence_busy(NULL) || !task_continuation_available(t)) { retry_wait(t,RETRY_TASK_ACTION); return; }
    if (owner->process_filter) {
        if (t->process_op.selectors&owner->process_filter) { task_action_finish(owner,0); return; }
        owner->actor=t; task_action_execution=owner;
        task_action_call_start(owner); return;
    }
    if (owner->capture) {
        if (owner->capture->export_count && owner->capture->subject.task==t->pid && (t->entry.stop.resume
                || entry_require_stop(t,MD_CONTEXT_DESCRIPTOR,0,task_action_start))) return;
        struct thread *actor=find_thread(owner->capture->subject.task);
        int error=capture_authorized(t,actor,owner->capture);
        if (error) { task_action_finish(owner,error); return; }
        if (actor->phase==GUEST_NOTIFICATION && !guest_notification_native_wait(actor)) {
            /* A listener may need the blocked task's OFD before it can
             * answer. Borrow only a stop collected by that notification. */
            int held=guest_notification_borrow(actor,owner);
            if (held<0) { task_action_finish(owner,held); return; }
            if (!held) { retry_wait(t,RETRY_TASK_ACTION); return; }
        } else if (!task_action_borrowable(actor,t)) { retry_wait(t,RETRY_TASK_ACTION); return; }
        int need_slots=md_process_native_nofile(actor->resources.process)<2;
        if (owner->capture->export_count && need_slots) owner->capture->reserve_transfer=1;
        owner->capture_capacity_needed=owner->capture->reserve_transfer || need_slots;
        if (owner->capture_capacity_needed) {
            /* A private table may need slots, or its internal export may
             * have exhausted the sender's in-flight budget. No application
             * task runs with the helper's temporary reservation. */
            if (md_task_helpers_group_busy(helpers,actor->tgid)) {
                /* A blocking helper may need this caller to make progress.
                 * Decline the quota fallback without changing the group limit. */
                if (owner->capture->export_count) task_action_finish(owner,-ETOOMANYREFS);
                else retry_wait(t,RETRY_TASK_ACTION);
                return;
            }
            for (struct thread *peer=threads;peer;peer=peer->next)
                if (peer->pid && peer!=actor && peer->tgid==actor->tgid && !task_exit_resumed(peer)
                        && !guest_notification_parked(peer)
                        && !task_action_borrowable(peer,t)) { retry_wait(t,RETRY_TASK_ACTION); return; }
        }
        int stopped=0;
        error=task_action_native_borrow(owner,actor,&stopped);
        if (error==-EBUSY) { retry_wait(t,RETRY_TASK_ACTION); return; }
        if (error) { task_action_finish(owner,error); return; }
        owner->actor=actor; owner->remote=1; task_action_execution=owner;
        if (!task_action_barrier) { task_action_barrier=md_task_quiesce_new(quiesce_trace); CHECK(task_action_barrier); }
        CHECK(!quiesce_task_add(task_action_barrier,actor,stopped));
        if (owner->capture_capacity_needed) for (struct thread *peer=threads;peer;peer=peer->next)
            if (peer->pid && peer!=actor && peer->tgid==actor->tgid)
                CHECK(!quiesce_task_add(task_action_barrier,peer,guest_notification_parked(peer)));
        CHECK(!md_task_quiesce_stop(task_action_barrier));
        task_action_call_start(owner); return;
    }
    if (owner->rejected_task) {
        if (md_task_helper_retiring(helpers,owner->rejected_group,owner->rejected_task)) {
            retry_wait(t,RETRY_TASK_ACTION); return;
        }
        if (!syscall(SYS_tgkill,owner->rejected_group,owner->rejected_task,0) || errno!=ESRCH) {
            task_action_finish(owner,-ENOTSUP); return;
        }
        owner->rejected_task=0;
    }
    /* The request may already own this turn for dup or received publication.
     * Otherwise acquire it before freezing the set of CLONE_FILES holders.
     * A copied table inherits only filters captured before its kernel clone. */
    int table_request=owner->publication || selector_table_request(owner->kind,owner->number);
    if (!owner->selected_group && table_request && selector_table_turn(t)==&owner->files) {
        if (!owner->files.table) {
            int ready=md_fd_order_begin(t->resources.files,&owner->files,fd_wakeup);
            if (ready<0) { task_action_finish(owner,ready); return; }
        }
        if (md_fd_order_state(&owner->files)==MD_RESOURCE_ORDER_QUEUED) {
            retry_wait(t,RETRY_TASK_ACTION); return;
        }
        if (md_fd_order_state(&owner->files)==MD_RESOURCE_ORDER_READY)
            CHECK(!md_fd_order_start(&owner->files));
    }
    struct thread *candidate=NULL;
    int ready=md_fd_selector_has(owner->selected_group ? owner->selected_group : t->descriptors.selector,owner->kind,owner->number);
    if (ready<0) { task_action_finish(owner,ready); return; }
    if (ready && owner->selected_group) { task_action_finish(owner,0); return; }
    if (!ready && (!owner->selected_group || owner->selected_group==t->descriptors.selector)) candidate=t;
    int pending=0,covered=0;
    int check_peers=table_request && (owner->selected_group || !md_fd_origins_sole_owner(t->resources.files));
    for (struct thread *peer=threads;!candidate && check_peers && peer;peer=peer->next)
        if (peer->pid && peer->born && (owner->selected_group
                ? peer->descriptors.selector==owner->selected_group : peer->resources.files==t->resources.files)) {
            ready=selector_peer_ready(peer,owner->kind,owner->number);
            if (ready<0) { task_action_finish(owner,ready); return; }
            if (ready) { covered=1; continue; }
            pending=1;
            candidate=selector_actor(peer,t);
        }
    if (!candidate) {
        if (pending) retry_wait(t,RETRY_TASK_ACTION);
        /* All live members can be protected by their own return barriers.
         * Only an empty group disappeared. Retrying covered members while
         * holding their table prevents the very return we need. */
        else task_action_finish(owner,owner->selected_group && !covered ? -ESRCH : 0);
        return;
    }
    int stopped=candidate->kernel_stopped;
    if (candidate!=t) {
        int error=task_action_native_borrow(owner,candidate,&stopped);
        if (error==-EBUSY || error==-ESRCH) { retry_wait(t,RETRY_TASK_ACTION); return; }
        if (error) { task_action_finish(owner,error); return; }
    }
    owner->actor=candidate; owner->remote=candidate!=t;
    owner->group=md_fd_selector_fork(candidate->descriptors.selector,1);
    task_action_execution=owner;
    if (owner->remote) {
        if (!task_action_barrier) { task_action_barrier=md_task_quiesce_new(quiesce_trace); CHECK(task_action_barrier); }
        CHECK(!quiesce_task_add(task_action_barrier,candidate,stopped));
        CHECK(!md_task_quiesce_stop(task_action_barrier));
    }
    task_action_call_start(owner);
}

void process_filter_begin(struct thread *t,enum md_process_selector selector,const struct user_pt_regs *continuation,
        void (*complete)(struct thread *,long)) {
    struct task_action *owner=task_action_new(t);
    if (!owner) {
        if (complete) complete(t,-ENOMEM);
        else { struct user_pt_regs returned=*continuation; return_value(t,&returned,-ENOMEM); }
        return;
    }
    owner->process_filter=selector; owner->number=-1;
    owner->continuation=*continuation; owner->complete=complete;
    task_action_start(t);
}

static int selector_return_failed(const struct thread *t,int error) {
    fprintf(stderr,"Shroot: cannot resume pid=%d after FD publication: %s\n",t->pid,strerror(-error));
    cancel_tree(125);
    return 1;
}

int selector_synchronize(struct thread *t,enum md_task_call_boundary boundary,long result,
        void (*retry)(struct thread *,long)) {
    if (result<0) return selector_return_failed(t,(int)result);
    enum md_fd_selector_kind kind; int number;
    int missing=md_fd_selector_missing(t->descriptors.deferred_selector,t->descriptors.selector,&kind,&number);
    if (missing<0) return selector_return_failed(t,missing);
    if (!missing) {
        md_fd_selector_release(t->descriptors.deferred_selector); t->descriptors.deferred_selector=NULL;
        return 0;
    }
    struct user_pt_regs saved;
    if (!registers(t->pid,&saved)) return 1;
    struct task_action *owner=task_action_new(t);
    if (!owner) return selector_return_failed(t,-ENOMEM);
    owner->continuation=saved; owner->boundary=boundary;
    owner->kind=kind; owner->number=number;
    owner->selected_group=md_fd_selector_fork(t->descriptors.selector,1);
    owner->complete=retry;
    task_action_start(t);
    return 1;
}

static void selector_deferred_complete(struct thread *t,long result) {
    if (!selector_synchronize(t,t->descriptors.deferred_boundary,result,selector_deferred_complete))
        resume(t->pid,0);
}

void selector_resume(struct thread *t,enum phase next,enum md_task_call_boundary boundary) {
    t->phase=next;
    if (t->descriptors.deferred_selector) {
        t->descriptors.deferred_boundary=boundary;
        selector_deferred_complete(t,0);
    }
    else resume(t->pid,0);
}

static void task_action_progress(struct md_pending_node *node,void *context) {
    (void)context;
    struct task_action *owner=(struct task_action *)node;
    /* Retain blocked work before dispatch: completion may free this owner or
     * cancel another queued action. New actions wait for the next pass. */
    md_pending_add(&task_action_queue,node);
    if (!task_action_execution && owner->requester && owner->requester->pid)
        task_action_start(owner->requester);
}

void task_action_schedule(void) {
    if (!task_action_calls || memory_execution) return;
    if (task_action_execution) {
        if (!task_action_call(task_action_execution)->stage
                && !(task_action_execution->capture && task_action_execution->capture->started))
            task_action_call_start(task_action_execution);
        return;
    }
    for (struct task_action *s=loan_retirements,*next;s;s=next) {
        next=s->next; loan_start(s);
        if (task_action_execution) return;
    }
    CHECK(!md_pending_dispatch(&task_action_queue,task_action_progress,NULL));
}

static int loan_holder(const struct task_action *owner,const struct thread *p) {
    return p && p->pid && p->resources.files==owner->loan_table && !p->terminal_stop && !p->resume_lost;
}
static int loan_surviving_holder(const struct task_action *owner,const struct thread *p) {
    if (!loan_holder(owner,p)) return 0;
    /* Inspect, but do not consume, the lifecycle owner's exact event.
     * Robust cleanup can hold either exit or exec; only exit drops custody. */
    int status;
    if (retained_terminal_held(p)) status=p->robust.status;
    else if (!quiescence_event_owner(p->pid,0,&status)) return 1;
    return !(WIFEXITED(status) || WIFSIGNALED(status)
        || (WIFSTOPPED(status) && ((unsigned)status>>16)==PTRACE_EVENT_EXIT));
}
static int loan_close_needed(const struct task_action *owner,const struct md_fd_order *turn) {
    int match=md_fd_origins_loan_matches(turn,owner->number,owner->loan);
    if (match!=-ESTALE || loan_surviving_holder(owner,owner->requester)) return match;
    for (const struct thread *p=threads;p;p=p->next) if (loan_surviving_holder(owner,p)) return match;
    return 0; /* No close or guess is needed after the last holder is gone. */
}
static int loan_borrow(struct task_action *owner,struct thread *p,int *alive,int *stopped) {
    if (!loan_holder(owner,p)) return 0;
    if (owner->verify_loan && !loan_surviving_holder(owner,p)) return 0;
    if (retained_task_held(p) || p->signals.return_pending || (p!=owner->requester && p->pid!=owner->retirement.task
            && !task_action_borrowable(p,owner->requester))) {
        *alive=1; return 0;
    }
    int borrowed=task_action_native_borrow(owner,p,stopped);
    if (borrowed==-ESRCH) return 0;
    *alive=1;
    if (borrowed<0) return 0;
    return 1;
}

static void loan_start(struct task_action *owner) {
    if (owner->resident || cancelling || quiescence_busy(owner->retired_context)) return;
    if (owner->loan_waiter && !owner->loan_waiter->readiness->parked) return;
    struct md_fd_order *turn=owner->loan_turn ? owner->loan_turn : &owner->files;
    if (!turn->table) {
        int error=md_fd_order_begin(owner->loan_table,turn,fd_wakeup);
        if (error<0) { loan_failed(owner,error,"table admission"); return; }
    }
    if (md_fd_order_state(turn)==MD_RESOURCE_ORDER_QUEUED) return;
    if (md_fd_order_state(turn)==MD_RESOURCE_ORDER_READY) CHECK(!md_fd_order_start(turn));
    int exists=loan_close_needed(owner,turn);
    owner->verify_loan=exists==-ESTALE;
    if (exists<0 && !owner->verify_loan) { loan_failed(owner,exists,"ownership check"); return; }
    if (!exists) { task_action_finish(owner,0); return; }
    struct thread *t=owner->requester;
    if (!owner->verify_loan && t && t->pid && !t->kernel_stopped && !t->listening && !t->terminal_stop && !t->resume_lost
            && t->resources.files==owner->loan_table
            && t->entry.control && !t->entry.effect && !t->entry.stop.resume && task_continuation_available(t)) {
        owner->native.arguments=loan_close_call(owner->number,SYS_close);
        owner->resident=1;
        entry_task_effect(t,&owner->native.arguments,loan_entry_complete); return;
    }
    struct thread *candidate=NULL;
    int alive=0,stopped=0;
    /* The requester already owns an exact stopped continuation. A peer can
     * instead have a deferred signal/lifecycle event which must not be replayed
     * while an outer mapping barrier still protects the borrowed descriptor. */
    if (loan_borrow(owner,owner->requester,&alive,&stopped)) candidate=owner->requester;
    for (struct thread *p=threads;!candidate && p;p=p->next) {
        if (p!=owner->requester && loan_borrow(owner,p,&alive,&stopped)) candidate=p;
    }
    if (!candidate) {
        /* No task can retain the kernel table. A metadata pin is not an owner. */
        if (!alive) task_action_finish(owner,0);
        return;
    }
    owner->actor=candidate; owner->remote=1;
    task_action_execution=owner;
    owner->outer_barrier=mapping_execution ? mapping_barrier : NULL;
    if (!owner->outer_barrier) {
        if (!task_action_barrier) { task_action_barrier=md_task_quiesce_new(quiesce_trace); CHECK(task_action_barrier); }
        CHECK(!quiesce_task_add(task_action_barrier,candidate,stopped));
        CHECK(!md_task_quiesce_stop(task_action_barrier));
    }
    task_action_call_start(owner);
}

int loan_reserve(struct md_fd_origins *table,struct task_action **slot) {
    CHECK(table && !*slot);
    struct task_action *owner=calloc(1,sizeof(*owner));
    if (!owner) return -ENOMEM;
    owner->loan=md_fd_loan_new(table);
    if (!owner->loan) { free(owner); return -ENOMEM; }
    owner->loan_table=md_fd_origins_pin(table);
    owner->number=-1; *slot=owner;
    return 0;
}

void loan_release_reserved(struct task_action **slot) {
    struct task_action *owner=*slot;
    if (!owner) return;
    *slot=NULL;
    md_fd_loan_end(owner->loan);
    md_fd_loan_release(owner->loan);
    md_fd_origins_unpin(owner->loan_table);
    free(owner);
}

int loan_prepare_custody(struct md_fd_origin_update *update,struct md_fd_order *turn,struct task_action **slot) {
    int error=loan_reserve(turn->table,slot);
    if (!error) {
        error=md_fd_origins_prepare_custody(update,(*slot)->loan,turn);
        if (error) loan_release_reserved(slot);
    }
    return error;
}

void loan_discard_custody(struct md_fd_origin_update *update,struct task_action **slot) {
    struct task_action *owner=*slot;
    if (owner && owner->number>=0 && !cancelling) {
        *slot=NULL;
        md_fd_origins_finish(update,owner->number);
        loan_retire(owner,NULL,NULL,NULL);
    } else loan_release_reserved(slot);
}

/* Both gates observe syscall exit and retire custody on owner death. Keep
 * the slot (including zero) across cancellation; replay only its reply. */
void loan_publish(struct task_action *owner,const struct md_fd_order *turn,int source,uint64_t id,
        struct md_fd_origin_update *publish) {
    CHECK(owner && owner->loan && owner->loan_table==turn->table && md_fd_order_state(turn)==MD_RESOURCE_ORDER_RUNNING);
    if (owner->number<0) {
        int split=split_fd_delivery;
        struct seccomp_notif_addfd add={.id=id,.flags=SECCOMP_ADDFD_FLAG_SEND,.srcfd=source,.newfd_flags=O_CLOEXEC};
        int number=md_owned_addfd(listener,add,&split_fd_delivery);
        if (number<0) {
            if (number!=-ENOENT) {
                struct seccomp_notif_resp reply={.id=id,.error=number};
                int sent;
                do { sent=ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply); } while (sent<0 && errno==EINTR);
                CHECK(!sent || errno==ENOENT);
            }
            return;
        }
        owner->number=number;
        if (publish) md_fd_origins_finish(publish,number);
        if (!split_fd_delivery) return;
        if (!split) md_broker_require_fd_checkpoint(broker);
    }
    CHECK(split_fd_delivery && md_notification_retire(listener,id,owner->number)>=0);
}

void loan_retire(struct task_action *owner,struct thread *requester,
        struct md_fd_order *turn,void (*complete)(struct thread *,long)) {
    if (md_fd_loan_active_in(owner->loan,owner->loan_table)) md_fd_loan_end(owner->loan);
    owner->requester=requester; owner->loan_turn=turn; owner->complete=complete;
    owner->next=loan_retirements; loan_retirements=owner; ++task_action_calls;
    if (requester) { CHECK(!requester->action); requester->action=owner; }
    if (!turn) CHECK(md_fd_order_begin(owner->loan_table,&owner->files,fd_wakeup)>=0);
    CHECK(!md_event_signal(fd_ready));
}

int broker_retire(const struct md_broker_retirement *request) {
    struct task_action *owner=calloc(1,sizeof(*owner));
    if (!owner) return -ENOMEM;
    int number=-1;
    int error=md_fd_origins_loan_range(request->turn,request->number,request->number,&number,&owner->loan);
    if (error!=1 || number!=request->number || owner->loan!=request->loan) {
        md_fd_loan_release(owner->loan); free(owner); return error<0 ? error : -ESTALE;
    }
    owner->loan_table=md_fd_origins_pin(request->turn->table);
    owner->number=number; owner->retirement=*request;
    loan_retire(owner,NULL,request->turn,NULL);
    return 0;
}

void task_call_resume(struct thread *t,struct md_task_call *call,int signal) {
    int error=md_task_call_resume(call,signal);
    if (error) { CHECK(error==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
}

struct md_task_call *task_call_continuation(struct thread *t) {
    if (t->descriptors.copied && t->descriptors.copied->call.stage) return &t->descriptors.copied->call;
    if (t->memory_op.svc_pool) return &t->memory_op.svc_pool->call;
    if (t->signals.control && !t->signals.control->resident && t->signals.control->started && !t->signals.control->retiring)
        return md_task_signal_control_call(&t->signals.control->control);
    if (t->seccomp.notification && !t->seccomp.notification->promoting) return &t->seccomp.notification->call;
    struct filter_install *install=t->seccomp.install;
    if (install && !install->retiring) {
        if (install->admission.stage && !install->admitted) return &install->admission;
        if (install->copy.scratch) return &install->copy.call;
    }
    return NULL;
}

int task_group_listen(struct thread *t) {
    /* EVENT_WAIT: preserve the exact operation until kernel SIGCONT or exit.
     * A group stop is not a completion/error of a borrowed syscall. */
    if (native_trace(PTRACE_LISTEN,t->pid,NULL,NULL)) return -errno;
    t->listening=1; group_stops++;
    t->kernel_stopped=0;
    /* A freeze request may have been observed before the group-stop
     * acknowledgement. LISTEN is now quiescent without another cgroup
     * generation change; publish it through the common member owner. */
    freezer_park(t);
    md_debugger_child_changed(debugger,t->pid);
    return 0;
}

void task_group_stop(struct thread *t) {
    int error=task_group_listen(t);
    if (error) { CHECK(error==-ESRCH); t->resume_lost=1; }
}

int task_call_signal(struct thread *t,struct md_task_call *call,int status) {
    if (WIFSTOPPED(status) && !((unsigned)status>>16) && WSTOPSIG(status)==SIGSTOP) {
        if (md_debugger_traced(debugger,t->pid)) {
            siginfo_t info;
            if (!tracee_request(t,PTRACE_GETSIGINFO,NULL,&info,"task-call-debugger-stop")) return 1;
            CHECK(!md_signal_delivery_defer_stop(&t->signals.delivery,&info));
            /* Restore the application boundary before exposing this stop.
             * Injecting it would group-stop peers that GDB needs to collect. */
            if (call->arguments.flags&MD_TASK_CALL_INTERRUPTIBLE) {
                int error=md_task_call_interrupt(call);
                if (error) { CHECK(error==-ESRCH); t->resume_lost=1; return 1; }
            }
            task_call_resume(t,call,0); return 1;
        }
        task_call_resume(t,call,SIGSTOP); return 1;
    }
    if (WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)!=SIGTRAP) {
        task_group_stop(t); return 1;
    }
    if (WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP) {
        t->interrupt_pending=0;
        if (t->listening) {
            t->listening=0; group_wakes++;
            md_debugger_child_changed(debugger,t->pid);
        }
        /* A coordinator wake may arrive after another owner borrowed this
         * task. Preserve that owner's exact continuation; only its own wake
         * completes a call boundary. */
        if (!md_task_call_expects_interrupt(call)) {
            if (statistics) ++statistics->stops;
            task_call_resume(t,call,0); return 1;
        }
    }
    if (!WIFSTOPPED(status) || (unsigned)status>>16 || WSTOPSIG(status)==(SIGTRAP|0x80)) return 0;
    if (signal_native_terminal_stop(t,WSTOPSIG(status))) {
        task_call_resume(t,call,WSTOPSIG(status)); return 1;
    }
    siginfo_t info;
    if (!tracee_request(t,PTRACE_GETSIGINFO,NULL,&info,"task-call-signal")) return 1;
    if (md_signal_synchronous(&info)) return 0;
    int retained=signal_retain_stopped(t,&info);
    if (retained>=0) task_call_resume(t,call,retained);
    return 1;
}

int task_action_event(pid_t pid,int status,const struct rusage *usage) {
    struct task_action *owner=task_action_execution;
    if (!owner) return 0;
    struct thread *t=find_thread(pid);
    unsigned event=(unsigned)status>>16;
    if (t!=owner->actor) {
        if (!md_task_quiesce_contains(task_action_barrier,pid)) return 0;
        CHECK(!quiesce_event(task_action_barrier,pid,status,usage)); return 1;
    }
    int helper=owner->capture && owner->capture->started;
    struct md_task_call *call=helper ? md_task_helper_call(helpers,pid) : task_action_call(owner);
    if ((helper || (call && call->stage))
            && (!WIFSTOPPED(status) || event==PTRACE_EVENT_EXIT || event==PTRACE_EVENT_EXEC)) {
        int remote=owner->remote;
        /* Fatal delivery can withdraw a close even after TRACE resumed.
         * Neither close operation returns a positive FD. Zero, however,
         * is indistinguishable from success: retain the uncertain slot. */
        if (owner->loan && owner->number>0 && md_task_call_exit_input(call,status))
            call->effect=MD_EFFECT_UNSTARTED;
        if (remote) {
            /* A terminal event replaces the borrowed synthetic stop. Revoke
             * its resume before releasing the action; the barrier retains the
             * exact event until ordinary lifecycle processing can consume it. */
            struct md_task_quiesce *barrier=owner->outer_barrier ? owner->outer_barrier : task_action_barrier;
            CHECK(!md_task_quiesce_terminal(barrier,pid,status,usage));
            owner->borrowed=owner->synthetic=0;
            if (owner->notification_actor) {
                guest_notification_discard(t);
                owner->notification_actor=0;
            }
        }
        if (helper) {
            /* Adopt an unreported clone before detaching its parent. Keep
             * the terminal event and actor alive until exact helper reaping
             * completes the capture, even after its parent call finished. */
            CHECK(remote && md_task_helper_event(helpers,pid,status)>=0);
            CHECK(!md_task_helper_detach(helpers,pid));
            return 1;
        }
        if (!owner->remote) { t->action=NULL; owner->requester=NULL; }
        task_action_call_complete(-ESRCH,0); return remote;
    }
    if (!call) return 0;
    if (!call->stage) {
        SUPERVISOR_TRACE("PROBE selector-stop pid=%d status=%x\n",pid,status);
        CHECK(owner->remote && !quiesce_event(task_action_barrier,pid,status,usage)); return 1;
    }
    if (task_call_signal(t,call,status)) return 1;
    int owned_interrupt=md_task_call_expects_interrupt(call);
    if (helper) return 0;
    if (event!=PTRACE_EVENT_SECCOMP && !(event==PTRACE_EVENT_STOP && owned_interrupt)
            && (event || WSTOPSIG(status)!=(SIGTRAP|0x80))) return 0;
    if (statistics) ++statistics->stops;
    int result=md_task_call_event(call,status);
    SUPERVISOR_TRACE("PROBE task-action pid=%d status=%x stage=%u boundary=%d loan=%d ready=%d result=%ld\n",
        pid,status,call->stage,call->boundary,owner->loan!=NULL,result,call->result);
    if (result==-EPROTO) {
        struct ptrace_syscall_info info={0};
        struct user_pt_regs actual={0};
        registers(pid,&actual);
        native_trace(PTRACE_GET_SYSCALL_INFO,pid,(void *)sizeof(info),&info);
        fprintf(stderr,"guest-runtime: task-action mismatch pid=%d status=%x phase=%d stage=%u boundary=%d loan=%d active=%ld op=%u pc=%llx/%llx nr=%llu/%llu x0=%llu/%llu x7=%llu/%llu\n",
            pid,status,t->phase,call->stage,call->boundary,owner->loan!=NULL,call->active_number,
            info.op,(unsigned long long)actual.pc,(unsigned long long)call->entry.pc,
            (unsigned long long)actual.regs[8],(unsigned long long)call->entry.regs[8],
            (unsigned long long)actual.regs[0],(unsigned long long)call->entry.regs[0],
            (unsigned long long)actual.regs[7],(unsigned long long)call->entry.regs[7]);
    }
    if (result<0) { CHECK(result==-ESRCH); t->resume_lost=1; return 1; }
    if (result) {
        t->kernel_stopped=1;
        if (owner->capture) { export_returned(owner); return 1; }
        if (owner->loan && loan_close_denied(call->arguments.number,call->result)) {
            struct md_task_call_arguments args=loan_close_call(owner->number,SYS_close_range);
            result=md_task_call_again(call,&args);
            if (result) { CHECK(result==-ESRCH); t->resume_lost=1; }
            else t->kernel_stopped=0;
            return 1;
        }
        if (!owner->loan && !owner->process_filter && owner->selector_number>=0 && call->result==-ENOMEM) {
            struct md_buffer_span span;
            CHECK(!md_buffer_span(&owner->buffer,&span));
            struct md_task_filter_image *image=span.data;
            struct md_fd_filter_gates gates=md_fd_filter_runtime_gates(&abi);
            result=md_task_filter_retry_all(&owner->filter,image,owner->kind,&gates);
            if (result!=-ENOMEM) {
                owner->selector_number=-1;
                owner->selector_width=1;
                owner->selector_instructions=md_fd_filter_instructions(&image->code);
                if (result) { CHECK(result==-ESRCH); t->resume_lost=1; }
                else t->kernel_stopped=0;
                return 1;
            }
        }
        int single=!md_task_helpers_group_busy(helpers,t->tgid);
        for (struct thread *peer=threads;single && peer;peer=peer->next)
            if (peer!=t && peer->pid && peer->tgid==t->tgid) single=0;
        if (!owner->loan && call->result==-EPERM && !owner->filter.thread_only && single) {
            SUPERVISOR_TRACE("PROBE selector-thread-retry pid=%d boundary=%d\n",pid,call->boundary);
            result=md_task_filter_retry_thread(&owner->filter);
            if (result) { CHECK(result==-ESRCH); t->resume_lost=1; }
            else t->kernel_stopped=0;
            return 1;
        }
        task_action_call_complete(call->result,0);
    }
    return 1;
}

static void fd_loan_closed(struct thread *t,long result) {
    if (!result) { fd_start(t); return; }
    int control=t->descriptors.job!=0;
    fd_discard(t);
    if (control) control_return(t,&t->descriptors.registers,result,0);
    else fd_return(t,&t->descriptors.registers,result);
}

static void loan_revoke(struct thread *mutator,struct thread *waiter,struct readiness_loan *slot) {
    /* Commit before requesting the wake. The turn survives the mutator;
     * the wait releases use of the FD at park. */
    loan_retire(slot->retirement,mutator,&mutator->descriptors.order,fd_loan_closed);
    readiness_revoke(waiter,slot);
}

static void loan_queue_exported(struct thread *mutator,struct md_task_helper_result result) {
    /* The TID only locates a candidate. The same turn has excluded any
     * replacement of this table slot since the start of the export. */
    struct md_fd_order *turn=&mutator->descriptors.order;
    int number=mutator->descriptors.eviction.number;
    struct thread *waiter=find_thread(mutator->descriptors.eviction.waiter);
    struct readiness_owner *o=waiter ? waiter->readiness : NULL;
    struct readiness_loan *slot=o ? &o->loans[READINESS_NATIVE_QUEUE] : NULL;
    struct task_action *owner=slot ? slot->retirement : NULL;
    CHECK(md_fd_order_state(turn)==MD_RESOURCE_ORDER_RUNNING);
    if (!owner || owner->number!=number || owner->loan_table!=turn->table) {
        /* Completion or exit queued its own retirement. No snapshot needed. */
        md_received_fds_release(result.received);
        fd_start(mutator); return;
    }
    CHECK(!o->received && md_fd_origins_loan_matches(turn,number,owner->loan)==1);
    if (result.value) {
        md_received_fds_release(result.received);
        fd_loan_closed(mutator,result.value); return;
    }
    o->received=result.received;
    loan_revoke(mutator,waiter,slot);
}

static int loan_preserve_queue(struct thread *mutator,struct thread *waiter,int number) {
    /* Resident waits normally own only a local duplicate. On revocation
     * that slot, not the original application number, names the queue. */
    struct md_fd_order *turn=&mutator->descriptors.order;
    int result=fd_capture_ordered(mutator,turn,&number,1,&waiter->readiness->received);
    if (result>0) return 1;
    if (!result) {
        /* An admission has no C checkpoint to resume. No guest mutation
         * has started: let the stopped caller take the turn for export. */
        if (entry_pending(mutator)) {
            CHECK(!mutator->descriptors.job && !mutator->descriptors.running);
            CHECK(!md_fd_order_complete(turn));
            CHECK(entry_context(mutator,MD_CONTEXT_DESCRIPTOR));
            return 0;
        }
        result=task_export_private(mutator,turn,&number,1,loan_queue_exported);
        if (result==MD_OPERATION_PENDING) {
            mutator->descriptors.eviction.waiter=waiter->pid;
            mutator->descriptors.eviction.number=number;
            mutator->capture->resume_turn=turn;
            return 0;
        }
    }
    fd_loan_closed(mutator,result);
    return 0;
}

static void revoke_active_loan(struct thread *mutator,const struct md_fd_loan *loan,int number) {
    for (struct thread *p=threads;p;p=p->next) {
        struct readiness_owner *o=p->readiness;
        if (!p->pid || !o) continue;
        struct readiness_loan *owned=NULL;
        for (unsigned n=0;n<READINESS_QUEUES;++n)
            if (o->loans[n].retirement && o->loans[n].retirement->loan==loan) owned=&o->loans[n];
        if (!owned) continue;
        CHECK(owned->retirement->number==number);
        if (owned==&o->loans[READINESS_NATIVE_QUEUE] && o->native_caller && !o->received
                && !loan_preserve_queue(mutator,p,number)) return;
        loan_revoke(mutator,p,owned);
        return;
    }
    CHECK(0);
}

int fd_loans_ready(struct thread *t) {
    if (!md_fd_origins_has_loans(t->resources.files)) return 1;
    const struct seccomp_data *call=t->descriptors.job==MD_FD_DUPLICATE_BEGIN ? &t->execution.request : &t->descriptors.call;
    unsigned long a[6]; for (unsigned i=0;i<6;++i) a[i]=call->args[i];
    long nr=call->nr;
    int copying=(md_clone_call(nr) && !(t->process_op.cloning&CLONE_FILES))
        || (nr==SYS_unshare && (a[0]&CLONE_FILES))
        || (nr==SYS_close_range && (a[2]&CLOSE_RANGE_UNSHARE));
    struct md_fd_loan *loan=NULL;
    int number=-1;
    int result=copying ? md_fd_origins_loan_range(&t->descriptors.order,0,UINT_MAX,&number,&loan)
        : md_fd_mutation_loan(&t->descriptors.order,nr,a,&number,&loan);
    if (result<0) { fd_loan_closed(t,result); return 0; }
    if (!result) return 1;
    if (md_fd_loan_active_in(loan,t->resources.files)) {
        revoke_active_loan(t,loan,number);
        md_fd_loan_release(loan);
        return 0;
    }
    /* A completed wait can already have its own close queued behind us.
     * Yield the unstarted mutation to that exact table, slot and loan. */
    for (struct task_action *s=loan_retirements;s;s=s->next)
        if (s->loan==loan && s->loan_table==t->resources.files && s->number==number) {
            md_fd_loan_release(loan);
            CHECK(!md_fd_order_complete(&t->descriptors.order));
            CHECK(md_fd_order_begin(t->resources.files,&t->descriptors.order,fd_wakeup)>=0);
            retry_wait(t,RETRY_FD); return 0;
        }
    /* A fork copy closes independently. Transfer the reference selected
     * under this turn; no second lookup or parent revocation is needed. */
    struct task_action *retirement=calloc(1,sizeof(*retirement));
    if (!retirement) {
        md_fd_loan_release(loan);
        fd_loan_closed(t,-ENOMEM); return 0;
    }
    retirement->loan=loan; retirement->number=number;
    retirement->loan_table=md_fd_origins_pin(t->resources.files);
    loan_retire(retirement,t,&t->descriptors.order,fd_loan_closed);
    return 0;
}

void selector_progress(struct thread *t) {
    retry_clear(t,RETRY_TASK_ACTION);
    if (t->action) { task_action_start(t); return; }
    if (md_task_helper_retiring(helpers,t->tgid,t->descriptors.selector_exit)) { retry_wait(t,RETRY_TASK_ACTION); return; }
    struct user_pt_regs r;
    t->descriptors.selector_exit=0;
    if (registers(t->pid,&r)) {
        r.regs[0]=0;
        if (set_registers(t->pid,&r)) resume(t->pid,0);
    }
}

int helper_newborn(pid_t pid) {
    int held=md_task_quiesce_newborn(memory_barrier,pid);
    if (held<0) return held;
    struct thread *t=find_thread(pid);
    if (!t) return held;
    CHECK(!t->born && (t->initial_stop || t->listening));
    /* The first stop can already be a group stop, consumed with LISTEN before
     * the parent's birth event. Transfer ownership without resuming that child;
     * the helper starts at its subsequent CONT acknowledgement. */
    /* A barrier may have collected the wake or exit after our LISTEN. */
    int ready=held ? held : t->terminal_stop ? MD_TASK_BIRTH_EXIT
        : t->listening ? MD_TASK_BIRTH_PENDING : MD_TASK_BIRTH_READY;
    release_thread(t);
    return ready;
}
