#ifndef MD_SUPERVISOR_TASK_H
#define MD_SUPERVISOR_TASK_H

#include "supervisor_thread.h"
#include "cgroup.h"

enum { THREAD_BUCKETS = 257 };

extern struct thread *threads;
extern int pid_collection_pending;
extern struct md_cgroup_member *freezer;
extern int freezer_enabled;

static inline int freezer_requested(const struct thread *t) {
    return freezer_enabled && md_cgroup_member_freezing(t->resources.cgroup);
}

static inline void freezer_park(const struct thread *t) {
    if (freezer_requested(t)) md_cgroup_member_frozen(t->resources.cgroup,1);
}

void exec_images_release(struct thread *t);
void exec_images_activate(struct thread *t);
int exec_images_retain(struct thread *t);
void release_operation(struct thread *t);
struct thread *find_thread(pid_t pid);
struct thread *thread_for_event(pid_t pid);
struct thread *initial_thread(pid_t pid);
void pid_birth_release(struct thread *child);
void pid_store_add(struct thread *t, uintptr_t address, pid_t value);
int task_clone_replay(struct thread *t);
int task_clone_restore(struct thread *t,struct user_pt_regs *regs);
void release_thread(struct thread *t);
void thread_records_destroy(void);
int image_enter(struct thread *t,uintptr_t image,uintptr_t address,size_t count,unsigned long machine);
void image_entry_complete(struct thread *t,const struct user_pt_regs *regs);
void image_request(struct thread *t, const struct seccomp_notif *q);
int birth_stop_pending(const struct thread *t);
void task_buffer_control(struct thread *t,const struct supervisor_control_request *control);
pid_t visible_pid(struct thread *t, pid_t native);
pid_t wait_visible_pid(struct thread *t,pid_t native);
pid_t native_pid(struct thread *t,pid_t visible);
pid_t process_self(const struct thread *t,long number);
int process_wait_target(struct thread *,const struct seccomp_data *,pid_t *target);
void process_reboot_info(pid_t pid,int *code,int *status);
int process_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r,unsigned long *cookie);
void process_retry(struct thread *t);
int freezer_parked(const struct thread *t);
void freezer_progress(void);
int private_wait_children(pid_t pid,const struct seccomp_data *call,pid_t **candidates,size_t *count);
int pid_gone(pid_t pid);
void pid_collect(void);
unsigned long task_exit_option(const struct thread *t);
int task_trace_options(struct thread *t);
/* Applied by the next resume. The native task keeps this requirement
 * across exec and independently of a guest debugger's current options. */
static inline void task_require_exit(struct thread *t) {
    if (!t->terminal_observation) {
        t->terminal_observation=1;
        t->trace_options_dirty=1;
    }
}
int task_observe_exit(struct thread *t);
void task_terminal_event(struct thread *t,pid_t pid,int status);
void task_exit_event(struct thread *t,pid_t pid);
void task_vfork_done_event(struct thread *t,pid_t pid,unsigned event);
void task_exec_event(struct thread *t,pid_t pid,unsigned event);
void task_exec_ready(struct thread *t);
void task_exec_layout(struct thread *t);
void task_birth_event(struct thread *t,pid_t pid,unsigned event);
void task_stop_event(struct thread *t,pid_t pid,int status,int sig);
int task_clone_exit(struct thread *t,pid_t pid);
int task_process_exit(struct thread *t,pid_t pid);
void task_wait_complete(struct thread *t,long result);
void pid_store_begin(struct thread *t);

#endif
