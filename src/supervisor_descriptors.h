#ifndef MD_SUPERVISOR_DESCRIPTORS_H
#define MD_SUPERVISOR_DESCRIPTORS_H

#include "supervisor_thread.h"
#include "task_helper.h"

struct fd_copied_flags {
    struct md_task_call call;
    size_t count;
    int exec;
    int signal;
    int number[];
};
void fd_copy_begin(struct thread *,enum md_task_call_boundary);
int fd_copy_event(struct thread *,int status);
void fd_discard(struct thread *t);
void fd_pair_terminal(struct thread *);
int fd_copy_ordered(struct thread *,const struct md_fd_order *,int);
int fd_capture_ordered(struct thread *,const struct md_fd_order *,const int *,unsigned,struct md_received_fds **);
/* The caller holds the destination table turn through the final receipt. */
int fd_publish_slot(struct thread *,const struct user_pt_regs *,int source,unsigned flags,
    md_task_helper_complete,void *);
void fd_return(struct thread *t,struct user_pt_regs *regs,long result);
void fd_finish(struct thread *t, long result);
void mount_copy_complete(struct md_mount_copy_request *request, int actor, int error);
void fd_start(struct thread *t);
void fd_begin(struct thread *t,const struct seccomp_data *call,const struct user_pt_regs *r,unsigned operation);
int fd_close_compact(struct thread *t,unsigned long cookie,const struct ptrace_syscall_info *info);
int fd_duplicate_begin(struct thread *t,const struct seccomp_data *call,const struct user_pt_regs *r,unsigned long cookie);
int fd_notification_continue(struct thread *t,unsigned long route);
int fd_native_io(struct thread *t,const struct ptrace_syscall_info *info);
/* 0 needs its adapter, 1 native, 2 native epoll probe before owned waiting. */
int fd_native_classify(struct thread *,const struct seccomp_data *,unsigned cookie);
void fd_control(struct thread *t,const struct supervisor_control_request *control,struct user_pt_regs *r);
void close_detach(struct thread *t);
void close_progress(struct thread *t);
void close_event_begin(struct thread *t,unsigned event,unsigned long message);
void close_wait_complete(struct thread *t);
void control_input_discard(struct thread *t);
void buffer_descriptor_start(struct thread *t);
void buffer_descriptor_begin(struct thread *t,const struct supervisor_control_request *control);
void descriptors_buffer_control(struct thread *t,const struct supervisor_control_request *control);
int descriptor_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r, unsigned long cookie);
int fd_capture_valid(const struct thread *t,const struct seccomp_data *call);
int descriptors_native_exit(struct thread *t);
int descriptors_close_exit(struct thread *t,pid_t pid);

#endif
