#define _GNU_SOURCE
#include "host_policy.h"
#include "event_signal.h"
#include "guest_execution.h"
#include "interception_buffers.h"
#include "interception_memory.h"
#include "ipc_pid.h"
#include "linux_abi.h"
#include "namespace_broker.h"
#include "pid_namespace.h"
#include "pid_calls.h"
#include "queue_signal.h"
#include "resource_order.h"
#include "robust_futex.h"
#include "supervisor_actors.h"
#include "supervisor_debug.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_internal.h"
#include "supervisor_memory.h"
#include "supervisor_robust.h"
#include "supervisor_task.h"
#include "task_birth.h"
#include "task_call.h"
#include "task_checkpoint.h"
#include "task_child_reap.h"
#include "task_helper.h"
#include "task_quiesce.h"
#include "task_retained.h"
#include "task_robust.h"
#include "task_status.h"
#include "task_wait.h"
#include <stdlib.h>
struct retained_memory *retained_memories,*retained_creation;
static struct retained_memory *retained_work;
static struct retained_memory *retained_actors[RETAINED_ACTOR_BUCKETS];
static struct md_pending_list robust_replays;
static uint64_t retirement_pass;
static struct md_pending_queue child_sends;
static struct retained_memory *notice_owners;
static int child_sends_released;
struct retained_retirement *retained_retirement;
struct md_task_quiesce *retained_barrier;

static void retained_schedule(struct retained_memory *m);
static void retained_unschedule(struct retained_memory *m);
static int robust_managed(const struct thread *t);
static void robust_register_complete(struct thread *t,long error);
static void robust_registration_cancel(struct thread *t);
static void retained_creation_finish(struct retained_memory *m,long error);
static void retained_track_actor(struct retained_memory *m);
static void robust_cleanup_complete(struct retained_memory *m,int state);
static void retained_memory_release(struct retained_memory *m);
static void retained_retirement_finish(int completed);
static int retained_retirement_member(const struct thread *t,pid_t parent);
static int retained_retirement_group_ready(pid_t parent,uint64_t pass);
static void retained_retirement_progress(void);
static void retained_retire_child(struct retained_memory *m);

/* Each membership has its own lifetime. Its incoming pointer is also the
 * membership test, including when this is the only node in the list. */
static void retained_insert(struct retained_memory **head,struct retained_memory *m,enum retained_list list) {
    struct retained_link *link=&m->links[list];
    CHECK(!link->previous);
    link->previous=head; link->next=*head;
    if (*head) (*head)->links[list].previous=&link->next;
    *head=m;
}

static void retained_remove(struct retained_memory *m,enum retained_list list) {
    struct retained_link *link=&m->links[list];
    CHECK(link->previous && *link->previous==m);
    *link->previous=link->next;
    if (link->next) link->next->links[list].previous=link->previous;
    *link=(struct retained_link){0};
}

static void retained_parent(struct retained_memory *m,struct thread *parent,int signal) {
    if (m->parent) retained_remove(m,RETAINED_CHILDREN);
    m->parent=parent; m->parent_exit_signal=signal;
    if (parent) retained_insert(&parent->robust.children,m,RETAINED_CHILDREN);
}

int retained_task_held(const struct thread *t) {
    /* Registration and terminal cleanup own the exact stopped continuation,
     * including the interval before their deferred event is replayed. */
    return t->robust.stage!=ROBUST_IDLE || t->robust.departing;
}

int retained_terminal_held(const struct thread *t) {
    return t->robust.stage==ROBUST_CLEANUP || t->robust.stage==ROBUST_COMPLETED || t->robust.stage==ROBUST_REPLAY;
}

int retained_cleanup_pending(const struct thread *t) {
    return t->memory_actor && (t->memory_actor->pending.first || t->memory_actor->cleaning);
}

/* A terminal event supersedes an unsubmitted registration. Its continuation
 * then belongs to exactly one mm, a running cleanup, or the replay list. */
static void robust_enqueue(struct md_pending_list *list,struct thread *t,enum robust_stage stage) {
    CHECK(!t->robust.wait.list);
    t->robust.stage=stage;
    md_pending_append(list,&t->robust.wait);
}

static struct thread *robust_front(const struct md_pending_list *list) {
    return list->first ? (void *)((char *)list->first - offsetof(struct thread,robust.wait)) : NULL;
}

struct retained_memory *retained_actor(pid_t pid) {
    for (struct retained_memory *m=retained_actors[(unsigned)pid%RETAINED_ACTOR_BUCKETS];m;m=m->links[RETAINED_INDEX].next)
        if (m->retained.actor==pid) return m;
    return NULL;
}

int retained_child_identity(const struct retained_memory *m,pid_t *parent,pid_t *group,int *signal) {
    /* A ready private actor completed setsid. Its traced parent cannot
     * reparent it before the terminal boundary; adoption refreshes exit_signal.
     * Detach clears this borrowed pointer before the thread slot can be reused. */
    if (!m || !m->ready || !m->parent || !m->parent->pid
            || m->parent->terminal_stop || m->parent->resume_lost) return 0;
    *parent=m->parent->tgid; *group=m->retained.actor; *signal=m->parent_exit_signal;
    return 1;
}

static void retained_schedule(struct retained_memory *m) {
    if (!m->links[RETAINED_WORK].previous) retained_insert(&retained_work,m,RETAINED_WORK);
}

static void retained_unschedule(struct retained_memory *m) {
    if (m->links[RETAINED_WORK].previous) retained_remove(m,RETAINED_WORK);
}

static int robust_managed(const struct thread *t) {
    return md_app_uid_active || md_pid_namespace_depth(md_pid_identity_namespace(t->resources.pid));
}

struct retained_memory *retained_memory_get(struct thread *t) {
    struct retained_memory *old=t->memory_actor;
    if (old && (!old->exit_held || old->cleaning)) return old;
    if (old && old->replacement) return old->replacement;
    struct retained_memory *m=calloc(1,sizeof(*m));
    if (!m) return NULL;
    m->memory=t->memory;
    retained_insert(&retained_memories,m,RETAINED_ALL);
    if (old) {
        /* Keep the old mm readable and its child indexed until the new
         * actor is actually ready. A failed birth cannot erase registration. */
        old->replacement=m; m->previous=old;
    } else {
        for (struct thread *p=threads;p;p=p->next) if (p->pid && p->born && p->memory==t->memory) {
            CHECK(!p->memory_actor); p->memory_actor=m; ++m->members;
        }
        CHECK(t->memory_actor==m);
    }
    retained_schedule(m);
    return m;
}

static void retained_drop_member(struct thread *t) {
    struct retained_memory *m=t->memory_actor;
    if (t->robust.stage==ROBUST_REGISTERING) robust_registration_cancel(t);
    CHECK(!t->robust.wait.list);
    t->memory_actor=NULL; t->robust.head=0; t->robust.tid=0;
    if (!m) return;
    CHECK(m->members && m->terminal!=t && m->creator!=t);
    if (!--m->members) { m->memory=NULL; m->retiring=1; retained_schedule(m); }
}

static void retained_end_departure(struct retained_memory *m) {
    CHECK(m->departing && m->departing->robust.departing==m);
    m->departing->robust.departing=NULL;
    m->departing=NULL; m->departure=0;
}

void retained_detach(struct thread *t) {
    /* A parent may have adopted several actors unrelated to its current mm.
     * The old-mm wait can likewise outlive membership in that mm. */
    while (t->robust.children) retained_parent(t->robust.children,NULL,0);
    if (t->robust.departing) retained_end_departure(t->robust.departing);
    retained_drop_member(t);
}

int retained_depart(struct thread *t,enum retained_departure departure) {
    struct retained_memory *m=t->memory_actor;
    int exposed=md_memory_exposed(t->memory);
    /* A proc memory open reserves exposure before the FD can escape. An
     * unexposed mm needs no extra wait at exit; exec still drops membership. */
    if (departure==RETAINED_EXEC) retained_detach(t);
    else if (m && (m->members>1 || exposed)) retained_drop_member(t);
    if (!m || !exposed) return 0;
    if (m->members || !m->ready || m->dead) return 0;
    /* The actor is infrastructure, not a surviving CLONE_VM guest. Its
     * final native status proves exit_mm has finished, but consuming that
     * status belongs to retirement under the actual parent's signal barrier. */
    CHECK(!t->robust.departing && !m->departing && !m->cleaning && !m->pending.first && m->wait.pid);
    m->departing=t; m->departure=departure; t->robust.departing=m;
    SUPERVISOR_TRACE("PROBE mm-departure pid=%d actor=%d kind=%d\n",t->pid,m->wait.pid,departure);
    md_task_wait_guard_exit(&task_wait,&m->wait);
    retained_retire_child(m);
    return 1;
}

static void robust_register(struct thread *t,uintptr_t head) {
    t->robust.head=head;
    t->robust.tid=(uint32_t)visible_pid(t,t->pid);
}

static void robust_register_complete(struct thread *t,long error) {
    struct user_pt_regs regs=t->robust.registers;
    if (!error) robust_register(t,t->robust.registering_head);
    t->robust.registering_head=0;
    return_task_value(t,&regs,error,t->robust.boundary);
}

long robust_query(struct thread *t,pid_t target,struct md_process_query *query) {
    if (!robust_managed(t)) return -EINVAL;
    struct thread *subject=target ? find_thread(native_pid(t,target)) : t;
    if (!subject || !subject->born || subject->terminal_stop) return -ESRCH;
    if (subject!=t && !inspect_allowed(t->pid,subject->pid,0)) return -EPERM;
    *query=(struct md_process_query){{subject->robust.head,sizeof(struct md_robust_head)}};
    return 0;
}

int robust_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *regs,enum md_task_call_boundary boundary) {
    long nr=call->nr;
    if ((nr!=SYS_set_robust_list && nr!=SYS_get_robust_list) || !robust_managed(t)) return 0;
    if (nr==SYS_get_robust_list) {
        execution_begin(t,call,regs,"robust-query-mask"); return 1;
    }
    if (call->args[1]!=sizeof(struct md_robust_head)) {
        return_task_value(t,regs,-EINVAL,boundary); return 1;
    }
    if (t->memory_actor && t->memory_actor->core_exit) {
        return_task_value(t,regs,-ESRCH,boundary); return 1;
    }
    if (!call->args[0] || (t->terminal_observation && t->memory_actor && t->memory_actor->ready
            && !t->memory_actor->exit_held)) {
        robust_register(t,call->args[0]);
        return_task_value(t,regs,0,boundary); return 1;
    }
    /* Only creating the retained executor and arming terminal observation
     * needs a real stop; later registrations merely replace an owned value. */
    if (entry_context(t,MD_CONTEXT_BIRTH)) return 1;
    t->robust.registers=*regs; t->robust.boundary=boundary;
    t->robust.registering_head=call->args[0];
    int error=task_observe_exit(t);
    if (error) { robust_register_complete(t,error); return 1; }
    struct retained_memory *m=retained_memory_get(t);
    if (!m) { robust_register_complete(t,-ENOMEM); return 1; }
    if (m->ready) { robust_register_complete(t,0); return 1; }
    robust_enqueue(&m->registrations,t,ROBUST_REGISTERING);
    retained_schedule(m);
    /* EVENT_WAIT: one mm's first registration creates its private executor;
     * other registrations wait for the same birth, never another actor. */
    CHECK(!md_event_signal(fd_ready));
    return 1;
}

static void retained_replace_finish(struct retained_memory *m,int commit) {
    struct retained_memory *old=m->previous;
    if (!old) return;
    CHECK(old->replacement==m && !old->cleaning);
    old->replacement=NULL; m->previous=NULL;
    if (commit) {
        for (struct thread *p=threads;p;p=p->next)
            if (p->memory_actor==old) p->memory_actor=m;
        m->members=old->members;
        while (old->pending.first) {
            struct md_pending_node *node=old->pending.first;
            md_pending_cancel(node);
            md_pending_append(&m->pending,node);
        }
        old->members=0; old->retiring=1; old->memory=NULL;
    }
    retained_schedule(old);
}

static void robust_registration_cancel(struct thread *t) {
    struct md_pending_list *list=t->robust.wait.list;
    CHECK(list && t->robust.stage==ROBUST_REGISTERING);
    struct retained_memory *m=(void *)((char *)list - offsetof(struct retained_memory,registrations));
    md_pending_cancel(&t->robust.wait);
    t->robust.stage=ROBUST_IDLE;
    t->robust.registering_head=0;
    /* A submitted birth owns its turn until completion, independently of
     * the waiters. An unstarted turn must not outlive its last applicant. */
    if (list->first || m->creator) return;
    if (m->order.queue) CHECK(!md_resource_order_cancel(&m->order));
    if (m->previous) {
        retained_replace_finish(m,0);
        m->retiring=1; m->memory=NULL;
    } else retained_unschedule(m);
}

static void retained_creation_finish(struct retained_memory *m,long error) {
    struct thread *t=m->creator;
    if (error) md_task_retained_discard(&m->retained);
    if (m->checkpoint_suspended) md_task_checkpoint_restore(&checkpoints,t->pid);
    m->checkpoint_suspended=0; m->creator=NULL; retained_creation=NULL;
    CHECK(!md_resource_order_release(&m->order));
    if (retained_barrier) CHECK(!md_task_quiesce_release(retained_barrier));
    m->error=error; m->ready=!error;
    retained_replace_finish(m,!error);
    if (t && !m->retained.parent_terminal) {
        t->kernel_stopped=1;
        if (m->retained.parent.actor) t->robust.boundary=m->retained.parent.boundary;
    }
    if (error) {
        /* A cancelled birth can still own a native child. Keep its exact PID
         * until the retirement owner has removed both wait and signal state. */
        m->retiring=1;
        for (struct thread *p=threads;p;p=p->next) if (p->memory_actor==m) {
            p->memory_actor=NULL; CHECK(m->members); --m->members;
        }
        m->memory=NULL;
    }
    struct thread *p;
    while ((p=robust_front(&m->registrations))) {
        md_pending_cancel(&p->robust.wait);
        p->robust.stage=ROBUST_IDLE;
        if (p==t && m->retained.parent_terminal) p->robust.registering_head=0;
        else robust_register_complete(p,error);
    }
    task_action_unpark();
}

void retained_creation_begin(struct retained_memory *m,struct thread *t,
        const struct user_pt_regs *regs,enum md_task_call_boundary call) {
    CHECK(!retained_creation && !m->ready && !m->creator && !m->retiring);
    retained_schedule(m);
    m->creator=t; retained_parent(m,t,0); retained_creation=m;
    int error=task_observe_exit(t);
    if (error) { retained_creation_finish(m,error); return; }
    int boundary=md_task_checkpoint_suspend(&checkpoints,t->pid);
    if (boundary<0) { retained_creation_finish(m,boundary); return; }
    m->checkpoint_suspended=1;
    if (boundary && call==MD_TASK_CALL_ENTRY) call=MD_TASK_CALL_EMULATED_ENTRY;
    error=md_task_retained_begin(&m->retained,native_trace,t->pid,call,regs,&abi);
    if (error && !m->retained.parent.stage) retained_creation_finish(m,error);
    else if (error) { CHECK(error==-ESRCH); t->resume_lost=1; }
    else t->kernel_stopped=0;
}

static void retained_track_actor(struct retained_memory *m) {
    if (!m->retained.actor || m->wait.pid) return;
    unsigned bucket=(unsigned)m->retained.actor%RETAINED_ACTOR_BUCKETS;
    retained_insert(&retained_actors[bucket],m,RETAINED_INDEX);
    md_task_wait_track(&task_wait,&m->wait,m->retained.actor);
    int initial=helper_newborn(m->retained.actor);
    if (initial==MD_TASK_BIRTH_PENDING) return;
    CHECK(initial==MD_TASK_BIRTH_READY || initial==MD_TASK_BIRTH_EXIT);
    m->exit_held=initial==MD_TASK_BIRTH_EXIT;
    if (m->retained.parent_terminal) return;
    int event=m->exit_held ? PTRACE_EVENT_EXIT : PTRACE_EVENT_STOP;
    CHECK(!md_task_retained_event(&m->retained,m->retained.actor,(event<<16)|(SIGTRAP<<8)|0x7f));
}

static void robust_cleanup_complete(struct retained_memory *m,int state) {
    if (state<0) {
        fprintf(stderr,"Shroot: robust cleanup actor=%d error=%d\n",m->retained.actor,state);
        /* The held terminal event cannot complete. The guardian owns tree
         * cleanup after a fatal error; graceful cancellation needs this exit. */
        exit(125);
    }
    if (state!=1) { m->cleaning=state==2 ? 2 : 1; return; }
    struct thread *t=m->terminal;
    t->robust.subject->robust.head=0;
    t->robust.subject=NULL;
    robust_enqueue(&robust_replays,t,ROBUST_COMPLETED);
    m->terminal=NULL; m->cleaning=0;
    m->cleanup=(struct md_task_robust){0};
}

static pid_t retained_terminal_reader(const struct thread *t) {
    /* An exit stop still owns the old mm. An exec stop already names the new
     * image, and a final wait status no longer owns a task at all. */
    return t && WIFSTOPPED(t->robust.status) && (unsigned)t->robust.status>>16==PTRACE_EVENT_EXIT
        ? t->pid : 0;
}

void retained_progress(void) {
    if (!retained_work) return;
    if (task_wait.guarded) {
        for (struct retained_memory *m=retained_work;m;m=m->links[RETAINED_WORK].next) {
            struct thread *t=m->departing;
            if (!t || (m->wait.exit_state!=MD_EXIT_OBSERVED && !m->dead)) continue;
            enum retained_departure departure=m->departure;
            retained_end_departure(m);
            SUPERVISOR_TRACE("PROBE mm-released pid=%d actor=%d kind=%d\n",t->pid,m->wait.pid,departure);
            if (departure==RETAINED_EXEC) task_exec_layout(t);
            else { CHECK(departure==RETAINED_EXIT); resume(t->pid,0); }
        }
    }
    retained_retirement_progress();
    for (struct retained_memory *m=retained_work,*next;m;m=next) {
        next=m->links[RETAINED_WORK].next;
        if (m->ready && !m->cleaning && !m->pending.first && !m->retiring) {
            retained_unschedule(m); continue;
        }
        if (m->cleaning==2) robust_cleanup_complete(m,md_task_robust_progress(&m->cleanup));
        if (m->pending.first && m->ready && !m->cleaning && !m->retiring && !m->replacement && !quiescence_busy(NULL)) {
            struct thread *t=robust_front(&m->pending);
            CHECK(t->memory_actor==m && t->robust.stage==ROBUST_CLEANUP);
            md_pending_cancel(&t->robust.wait);
            m->terminal=t;
            pid_t reader=m->core_exit ? retained_terminal_reader(t) : m->retained.actor;
            robust_cleanup_complete(m,reader ? md_task_robust_begin(&m->cleanup,
                m->exit_held || m->core_exit ? NULL : native_trace,reader,&abi,
                t->robust.subject->robust.head,t->robust.subject->robust.tid) : -EOWNERDEAD);
        }
        if (m->ready || m->retiring || m->creator || retained_barrier || quiescence_busy(NULL)) continue;
        struct thread *t=robust_front(&m->registrations);
        if (!t) continue;
        if (!m->order.queue) CHECK(md_memory_order_begin(t->memory,&m->order,fd_wakeup)>=0);
        if (md_resource_order_state(&m->order)!=MD_RESOURCE_ORDER_READY) continue;
        CHECK(!md_resource_order_start(&m->order));
        retained_creation_begin(m,t,&t->robust.registers,t->robust.boundary);
    }
}

static void private_notice_begin(struct retained_memory *m,pid_t group) {
    if (m->notice_group) { CHECK(m->notice_group==group); return; }
    m->notice_group=group;
    retained_insert(&notice_owners,m,RETAINED_NOTICES);
}

static void private_notice_end(struct retained_memory *m,int publish) {
    if (!m->notice_group) return;
    pid_t group=m->notice_group;
    retained_remove(m,RETAINED_NOTICES);
    m->notice_group=0; m->notice_committed=0;
    if (publish && m->child_notice) retained_publish_child_notice(group);
    m->child_notice=0;
    if (child_sends.lists[child_sends.current].first) child_sends_released=1;
}

static void retained_unregister(struct retained_memory *m,int publish) {
    while (m->registrations.first) md_pending_cancel(m->registrations.first);
    while (m->pending.first) md_pending_cancel(m->pending.first);
    if (m->departing) retained_end_departure(m);
    retained_parent(m,NULL,0);
    retained_remove(m,RETAINED_ALL);
    retained_unschedule(m);
    if (m->wait.pid) retained_remove(m,RETAINED_INDEX);
    md_task_wait_untrack(&task_wait,&m->wait);
    private_notice_end(m,publish);
}

static void retained_memory_release(struct retained_memory *m) {
    CHECK(!m->members && !m->creator && !m->cleaning && !m->previous && !m->replacement && !m->departing);
    CHECK(!m->registrations.first && !m->pending.first && !m->order.queue);
    retained_unregister(m,1);
    free(m);
}

void retained_publish_child_notice(pid_t recipient) {
    if (notice_owners) {
        struct thread *target=find_thread(recipient);
        for (struct retained_memory *m=notice_owners;target && m;m=m->links[RETAINED_NOTICES].next) {
            if (!m->notice_committed || target->tgid!=m->notice_group) continue;
            /* The private child's native SIGCHLD may be the one the kernel
             * kept. Coalesce real notices separately until its exact reap. */
            m->child_notice=1; return;
        }
    }
    kill(recipient,SIGCHLD);
}

/* A negative target covers an unresolved pidfd or a group/broadcast send.
 * Keep the original sender and syscall; do not reconstruct siginfo after
 * the kernel has coalesced a shared or directed SIGCHLD. */
static int child_send_overlaps(pid_t target,pid_t parent) {
    return target && (target==parent || target<0);
}

int retained_child_send_begin(struct thread *t,pid_t group) {
    CHECK(group && !t->process_op.child_notice_target);
    for (struct retained_memory *m=notice_owners;m;m=m->links[RETAINED_NOTICES].next) if (child_send_overlaps(group,m->notice_group)) {
        md_pending_add(&child_sends,&t->process_op.child_notice_wait);
        return 0;
    }
    t->process_op.child_notice_target=group;
    return 1;
}

static void retained_child_send_retry(struct md_pending_node *node,void *context) {
    (void)context;
    struct thread *t=(void *)((char *)node - offsetof(struct thread,process_op.child_notice_wait));
    process_retry(t);
}

static void retained_retirement_finish(int completed) {
    struct retained_retirement *r=retained_retirement;
    struct thread *t=r->actor;
    if (r->checkpoint_suspended) md_task_checkpoint_restore(&checkpoints,t->pid);
    if (r->borrowed) CHECK(!md_task_quiesce_return(retained_barrier,t->pid));
    if (r->broker_borrowed) md_broker_native_return(broker,t->pid);
    CHECK(!md_buffer_release(&r->buffer));
    CHECK(!md_resource_order_release(&r->order));
    if (r->memory && (completed || !r->memory->notice_committed)) private_notice_end(r->memory,1);
    CHECK(!md_task_quiesce_release(retained_barrier));
    if (r->synthetic) t->kernel_stopped=0;
    if (completed) retained_memory_release(r->memory);
    md_task_call_discard(&r->reap.call);
    free(r); retained_retirement=NULL;
    task_action_unpark();
}

static int retained_retirement_member(const struct thread *t,pid_t parent) {
    return t->pid && t->born && (t->tgid==parent
        || (!t->kernel_stopped && child_send_overlaps(t->process_op.child_notice_continued,parent))
        || md_task_parent(t->pid)==parent);
}

static int retained_retirement_group_ready(pid_t parent,uint64_t pass) {
    struct thread *leader=find_thread(parent);
    if (pass && leader && leader->robust.retirement_blocked==pass) return 0;
    for (struct thread *t=threads;t;t=t->next) {
        if (statistics) ++statistics->retirement_group_scans;
        if (!t->pid || !t->born) continue;
        if (child_send_overlaps(t->process_op.child_notice_target,parent)
            || ((t->terminal_stop || retained_task_held(t) || md_task_helpers_group_busy(helpers,t->tgid)
                || md_broker_task_active(broker,t->pid)) && retained_retirement_member(t,parent))) {
            if (leader) leader->robust.retirement_blocked=pass;
            return 0;
        }
    }
    return 1;
}

static void retained_retire_child(struct retained_memory *m) {
    if (m->killed) return;
    m->killed=1;
    if (m->dead) return;
    if (m->exit_held) CHECK(!native_trace(PTRACE_CONT,m->retained.actor,NULL,NULL) || errno==ESRCH);
    else CHECK(!kill(m->retained.actor,SIGKILL) || errno==ESRCH);
}

void retained_barrier_blocked(pid_t pid) {
    struct retained_retirement *r=retained_retirement;
    if (!r || r->stage || !md_task_quiesce_contains(retained_barrier,pid)) return;
    /* The broker owns the actual stop until its operation retires. Before
     * killing the private child, release its possible guest providers rather
     * than waiting for a response from a task held by this same barrier. */
    retained_retirement_finish(0);
}

static void retained_retirement_begin(void) {
    if (quiescence_busy(NULL) || retained_barrier) return;
    /* One event-loop turn cannot release a blocked parent group midway
     * through this scan. Many adopted actors therefore share one check. */
    if (!++retirement_pass) {
        for (struct thread *t=threads;t;t=t->next) t->robust.retirement_blocked=0;
        ++retirement_pass;
    }
    for (struct retained_memory *m=retained_work,*next;m;m=next) {
        next=m->links[RETAINED_WORK].next;
        if (!m->retiring || m->members || m->cleaning || m->creator || m->replacement || m->departing) continue;
        if (!m->retained.actor) { retained_memory_release(m); continue; }
        pid_t stable_parent,group; int signal;
        long parent=retained_child_identity(m,&stable_parent,&group,&signal)
            ? stable_parent : md_task_parent(m->retained.actor);
        /* The borrower may die after its wait4 but before signal cleanup.
         * A missing child then means ECHILD on retry, not a cleared queue. */
        if (m->notice_group && parent!=m->notice_group) {
            if (parent==-ENOENT && m->dead) {
                for (struct thread *p=threads;p;p=p->next)
                    if (p->pid && p->born && !p->terminal_stop && !p->resume_lost && p->tgid==m->notice_group) {
                        parent=m->notice_group; break;
                    }
            }
            if ((parent>0 || parent==-ENOENT) && parent!=m->notice_group) private_notice_end(m,0);
        }
        if (!m->parent && parent>0) {
            struct thread *owner=find_thread((pid_t)parent);
            if (owner && owner->born && !owner->terminal_stop && !owner->resume_lost
                    && !md_task_child_class(m->retained.actor,&group,&signal)
                    && group==m->retained.actor) {
                retained_parent(m,owner,signal);
            }
        }
        if (parent==getpid() || (m->dead && parent==-ENOENT)) {
            if (m->dead) { retained_memory_release(m); continue; }
            md_task_wait_release_exit(&task_wait,&m->wait);
            if (!m->killed) retained_retire_child(m);
            continue;
        }
        /* Existing helper/exit owners finish before the parent/children
         * barrier. A resumed exit cannot acknowledge INTERRUPT; in particular
         * a zombie leader is not waitable until its remaining threads exit.
         * Holding those threads here would prevent the event we await. */
        if (!retained_retirement_group_ready((pid_t)parent,retirement_pass)) continue;
        struct thread *actor=find_thread((pid_t)parent);
        if (!actor || !actor->entered || !task_action_borrowable(actor,NULL)) {
            for (actor=threads;actor;actor=actor->next) {
                if (statistics) ++statistics->retirement_actor_scans;
                if (actor->pid && actor->tgid==parent && actor->entered && task_action_borrowable(actor,NULL)) break;
            }
        }
        if (!actor) continue;
        int stopped=actor->kernel_stopped;
        int borrowed=md_broker_native_borrow(broker,actor->pid,&stopped);
        if (borrowed<0) continue;
        struct retained_retirement *r=calloc(1,sizeof(*r)); CHECK(r);
        r->memory=m; r->actor=actor; r->broker_borrowed=borrowed;
        /* Never stop writers while waiting behind their memory transaction.
         * Retirement can retry at the next owner completion; no private child
         * has been killed or exposed to the parent's wait/signal state yet. */
        CHECK(md_memory_order_begin(actor->memory,&r->order,fd_wakeup)>=0);
        if (md_resource_order_state(&r->order)!=MD_RESOURCE_ORDER_READY) {
            CHECK(!md_resource_order_cancel(&r->order));
            if (borrowed) md_broker_native_return(broker,actor->pid);
            free(r); continue;
        }
        CHECK(!md_resource_order_start(&r->order));
        private_notice_begin(m,actor->tgid);
        retained_retirement=r;
        retained_barrier=md_task_quiesce_new(quiesce_trace); CHECK(retained_barrier);
        CHECK(!quiesce_task_add(retained_barrier,actor,stopped));
        for (struct thread *t=threads;t;t=t->next) if (t!=actor && retained_retirement_member(t,(pid_t)parent))
            CHECK(!quiesce_task_add(retained_barrier,t,0));
        CHECK(!md_task_quiesce_stop(retained_barrier));
        return;
    }
}

static void retained_retirement_progress(void) {
    /* A stopped parent and its peers may already satisfy the barrier.
     * In that case no interrupt will bring us back to start retirement. */
    if (!retained_retirement) retained_retirement_begin();
    struct retained_retirement *r=retained_retirement;
    if (!r) return;
    if (!r->borrowed && !md_task_quiesce_ready(retained_barrier)) return;
    struct retained_memory *m=r->memory;
    struct thread *t=r->actor;
    if (!r->borrowed) {
        struct md_task_quiesce_stop stop;
        CHECK(!md_task_quiesce_borrow(retained_barrier,t->pid,&stop));
        r->borrowed=1; r->synthetic=stop.kind==MD_TASK_QUIESCE_SYNTHETIC;
        if (stop.kind==MD_TASK_QUIESCE_EVENT) {
            unsigned event=(unsigned)stop.status>>16;
            if (event!=PTRACE_EVENT_SECCOMP && (event || WSTOPSIG(stop.status)!=(SIGTRAP|0x80))) {
                /* No child has been killed yet. Replay a real signal or
                 * lifecycle event before borrowing the next boundary. */
                retained_retirement_finish(0); return;
            }
        }
    }
    if (!r->stage) {
        CHECK(md_resource_order_state(&r->order)==MD_RESOURCE_ORDER_RUNNING);
        CHECK(!md_buffers_take_reserved(md_memory_buffers(t->memory),&r->buffer));
        r->peer=md_memory_buffer_address(t->memory,&r->buffer);
        m->notice_committed=1;
        md_task_wait_release_exit(&task_wait,&m->wait);
        retained_retire_child(m);
        r->stage=1;
    }
    if (!m->dead || r->stage!=1) return;
    struct user_pt_regs saved;
    struct ptrace_syscall_info info={0};
    if (!registers(t->pid,&saved)
            || !tracee_request(t,PTRACE_GET_SYSCALL_INFO,(void *)sizeof(info),&info,"retirement-boundary")) {
        retained_retirement_finish(0); return;
    }
    int checkpoint=task_checkpoint_borrow(t,&r->checkpoint_suspended);
    CHECK(checkpoint>=0);
    enum md_task_call_boundary boundary=(enum md_task_call_boundary)info.op;
    if (checkpoint && boundary==MD_TASK_CALL_ENTRY) boundary=MD_TASK_CALL_EMULATED_ENTRY;
    SUPERVISOR_TRACE("PROBE retirement-borrow pid=%d boundary=%d pc=%#lx\n",
        t->pid,boundary,(unsigned long)saved.pc);
    /* Direct children are held with the parent group: a private notice
     * cannot coalesce a new real terminal notice during exact reaping. */
    int error=md_task_child_reap_begin(&r->reap,native_trace,t->pid,t->tgid,m->retained.actor,
        boundary,&saved,abi.task_call,abi.task_return,&r->scratch,r->peer,NULL);
    if (error) {
        CHECK(error==-ESRCH); t->resume_lost=1;
        if (!r->reap.call.stage) retained_retirement_finish(0);
        return;
    }
    r->stage=2; t->kernel_stopped=0;
}

int retained_barrier_event(pid_t pid,int status,const struct rusage *usage) {
    struct retained_retirement *r=retained_retirement;
    if ((!retained_creation && !r) || !md_task_quiesce_contains(retained_barrier,pid)) return 0;
    unsigned event=(unsigned)status>>16;
    if (!WIFSTOPPED(status) || event==PTRACE_EVENT_EXIT || event==PTRACE_EVENT_EXEC) {
        CHECK(!md_task_quiesce_terminal(retained_barrier,pid,status,usage));
        if (r && (!r->stage || pid==r->actor->pid)) {
            if (pid==r->actor->pid) { r->borrowed=0; r->synthetic=0; }
            /* Before killing the private child, yield every terminal event.
             * exec may be waiting in de_thread for a sibling held here; its
             * INTERRUPT cannot complete until that sibling's exit is replayed.
             * A dying actor's child can be reparented: retain its exact PID for
             * the next real parent, without restoring dead registers. */
            retained_retirement_finish(0);
        }
        return 1;
    }
    if (r && pid==r->actor->pid && r->stage==2) {
        if (task_call_signal(r->actor,&r->reap.call,status)) return 1;
        int state=md_task_child_reap_event(&r->reap,status);
        CHECK(state>=0);
        if (state==1) { r->actor->kernel_stopped=1; retained_retirement_finish(1); }
    } else CHECK(!quiesce_event(retained_barrier,pid,status,usage));
    return 1;
}

int retained_runnable(void) {
    for (struct retained_memory *m=retained_work;m;m=m->links[RETAINED_WORK].next) if (m->cleaning==2) return 1;
    return 0;
}

pid_t retained_take(int *status,struct rusage *usage) {
    if (retained_creation && retained_creation->retained.parent_terminal
            && !retained_creation->retained.scan) {
        /* Replay through the original owner (including mapping repair), not
         * through the actor's final scratch checkpoint. */
        struct thread *t=retained_creation->creator;
        *status=t->robust.status;
        if (usage) *usage=t->robust.usage;
        retained_creation->retained.parent_terminal=0;
        return t->pid;
    }
    if (retained_barrier && !retained_creation && !retained_retirement) {
        pid_t pid=quiesce_take_event(retained_barrier,status,usage);
        if (pid) return pid;
        md_task_quiesce_destroy(retained_barrier); retained_barrier=NULL;
        CHECK(!md_event_signal(fd_ready));
    }
    if (child_sends_released && !retained_barrier) {
        child_sends_released=0;
        CHECK(!md_pending_dispatch(&child_sends,retained_child_send_retry,NULL));
    }
    struct thread *t=robust_front(&robust_replays);
    if (t) {
        CHECK(t->pid && t->robust.stage==ROBUST_COMPLETED);
        md_pending_cancel(&t->robust.wait);
        *status=t->robust.status; if (usage) *usage=t->robust.usage;
        if (filesystem) memory_completions_pending=1;
        t->robust.stage=ROBUST_REPLAY; return t->pid;
    }
    return 0;
}

/* Exit custody precedes borrowed-actor dispatch: an exit is not an
 * acknowledgement of a mapping change or robust-list operation. */
int retained_actor_exit(pid_t pid,int status) {
    struct retained_memory *m=retained_actor(pid);
    if (!m || !m->ready || m->retiring) return 0;
    int held=WIFSTOPPED(status);
    if (m->core_exit && !held) { m->dead=1; return 1; }
    unsigned long reason=0;
    int known=!held || !native_trace(PTRACE_GETEVENTMSG,pid,NULL,&reason);
    int wait_status=held ? (int)reason : status;
    int busy=m->cleanup.running || (memory_execution && memory_execution->executor==m);
    long dumping=held && !busy ? md_task_core_dumping(pid) : 0;
    fprintf(stderr,"Shroot: retained memory executor %d: signal=%d exit=%d members=%u state=%s\n",
        pid,known && WIFSIGNALED(wait_status) ? WTERMSIG(wait_status) : -1,
        known && WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : -1,m->members,
        !held ? "exited" : busy ? "in-flight" : dumping<0 ? "core-state-unavailable"
            : dumping ? "core-dump" : "read-only");
    if (!held || busy || dumping<0) exit(125);
    m->cleanup.trace=NULL;
    if (dumping==1) {
        /* Some kernels wait for every CLONE_VM peer, including private
         * children in other thread groups, before the dumper can exit. */
        if (m->cleaning && !(m->cleanup.actor=retained_terminal_reader(m->terminal))) exit(125);
        m->core_exit=1; m->killed=1;
        CHECK(!native_trace(PTRACE_CONT,pid,NULL,NULL) || errno==ESRCH);
        return 1;
    }
    m->exit_held=1;
    return 1;
}

int retained_event(pid_t pid,int status,const struct rusage *usage) {
    unsigned event=(unsigned)status>>16;
    struct retained_memory *m=retained_actor(pid);
    struct retained_memory *birth=retained_creation;
    if (birth && (pid==birth->retained.parent.actor || m==birth)) {
        struct thread *t=birth->creator;
        if (!m && task_call_signal(t,&birth->retained.parent,status)) return 1;
        /* An early actor exit still belongs to private retirement. Do not
         * release its exit stop or finish the borrowed caller here. */
        if (m && !WIFSTOPPED(status)) m->dead=1;
        else if (m && event==PTRACE_EVENT_EXIT) m->exit_held=1;
        int state=md_task_retained_event(&birth->retained,pid,status);
        retained_track_actor(birth);
        if (!m && birth->retained.parent_terminal) {
            if (!state) {
                CHECK(!retained_terminal_held(t) && birth->retained.scan);
                t->robust.status=status;
                t->robust.usage=usage ? *usage : (struct rusage){0};
                return 1;
            }
            retained_creation_finish(birth,birth->retained.error ? birth->retained.error : -ESRCH);
            /* EXIT can replace a collected CLONE before GETEVENTMSG. The
             * private child was just adopted; only the subsequent terminal
             * wait, not this stale birth, belongs to the application task. */
            if (event==PTRACE_EVENT_CLONE) { t->resume_lost=1; return 1; }
            return 0;
        } else if (state==-EAGAIN) {
            if (!m && task_call_signal(t,&birth->retained.parent,status)) return 1;
            if (!m) return 0;
            CHECK(!native_trace(PTRACE_CONT,pid,NULL,NULL)); return 1;
        } else if (state<0) {
            if (state==-ESRCH) { if (!m) t->resume_lost=1; return 1; }
            retained_creation_finish(birth,state); return 1;
        } else {
            if (state==1) retained_creation_finish(birth,birth->retained.error);
            return 1;
        }
    }
    if (m) {
        if (!WIFSTOPPED(status)) { m->dead=1; return 1; }
        if (event==PTRACE_EVENT_EXIT) {
            /* The real parent's wait/signalfd must be held before ptrace
             * releases a private child to its final exit and SIGCHLD. */
            m->exit_held=1;
            CHECK(m->retiring);
            if (m->killed) CHECK(!native_trace(PTRACE_CONT,pid,NULL,NULL) || errno==ESRCH);
            return 1;
        }
        if (m->cleaning) {
            int state=md_task_robust_event(&m->cleanup,status);
            if (state!=-EAGAIN) { robust_cleanup_complete(m,state); return 1; }
        }
        /* No guest signal handler runs in the stack/TLS-free private actor. */
        if (m->retiring && m->killed) { kill(pid,SIGKILL); native_trace(PTRACE_CONT,pid,NULL,NULL); }
        else if (m->cleaning) CHECK(!native_trace(PTRACE_CONT,pid,NULL,NULL));
        return 1;
    }
    struct thread *t=find_thread(pid);
    if (!t) return 0;
    if (t->robust.stage==ROBUST_REPLAY) { t->robust.stage=ROBUST_IDLE; return 0; }
    if ((WIFEXITED(status) || WIFSIGNALED(status)) && retained_terminal_held(t)) {
        /* A final wait can overtake an exit stop. It supersedes the
         * continuation, not the old mm's queued or in-flight cleanup.
         * Replay the final receipt once, without resuming the dead task. */
        t->robust.status=status;
        t->robust.usage=usage ? *usage : (struct rusage){0};
        return 1;
    }
    if (t->robust.stage==ROBUST_REGISTERING && (!WIFSTOPPED(status) || event==PTRACE_EVENT_EXIT || event==PTRACE_EVENT_EXEC))
        robust_registration_cancel(t);
    if (!WIFSTOPPED(status) || (event!=PTRACE_EVENT_EXIT && event!=PTRACE_EVENT_EXEC)) return 0;
    struct thread *subject=t;
    if (event==PTRACE_EVENT_EXEC) {
        unsigned long old;
        if (native_trace(PTRACE_GETEVENTMSG,pid,NULL,&old)<0) { CHECK(errno==ESRCH); return 1; }
        if (old && old!=(unsigned)pid) subject=find_thread((pid_t)old);
        /* A nonleader exec inherits the leader's PID after the old leader
         * passed its exit stop. Its old-mm membership still belongs to the
         * executing thread until robust cleanup and exec rekey complete. */
        if (subject && subject!=t && subject->memory_actor && !t->memory_actor) {
            CHECK(subject->memory==t->memory);
            t->memory_actor=subject->memory_actor; ++t->memory_actor->members;
        }
    }
    if (!subject || !subject->robust.head) return 0;
    CHECK(subject->memory_actor && subject->memory_actor->ready && t->memory_actor==subject->memory_actor);
    CHECK(t->robust.stage==ROBUST_IDLE);
    robust_enqueue(&subject->memory_actor->pending,t,ROBUST_CLEANUP);
    retained_schedule(subject->memory_actor);
    t->kernel_stopped=1; t->robust.subject=subject;
    t->robust.status=status;
    t->robust.usage=usage ? *usage : (struct rusage){0};
    return 1;
}

void retained_cancel(void) {
    for (struct retained_memory *m=retained_memories;m;m=m->links[RETAINED_ALL].next)
        if (m->retained.actor && !m->dead) kill(m->retained.actor,SIGKILL);
}

void retained_destroy(void) {
    if (retained_retirement) {
        struct retained_retirement *r=retained_retirement;
        if (r->borrowed) md_task_quiesce_return(retained_barrier,r->actor->pid);
        md_buffer_release(&r->buffer);
        md_resource_order_release(&r->order);
        md_task_call_discard(&r->reap.call);
        free(r); retained_retirement=NULL;
    }
    md_task_quiesce_destroy(retained_barrier); retained_barrier=NULL;
    while (retained_memories) {
        struct retained_memory *m=retained_memories;
        md_task_retained_discard(&m->retained);
        retained_unregister(m,0);
        md_resource_order_release(&m->order);
        free(m);
    }
    while (robust_replays.first) md_pending_cancel(robust_replays.first);
    retained_creation=NULL; child_sends_released=0;
}
