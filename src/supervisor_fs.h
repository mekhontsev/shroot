#ifndef MD_SUPERVISOR_FS_H
#define MD_SUPERVISOR_FS_H

#include "supervisor_thread.h"
#include "fs_continuation.h"
#include "task_helper.h"

struct capture_owner {
    pid_t caller;
    struct md_fs_buffer_request *request;
    struct md_fs_task_capture target;
    struct md_fs_task_subject subject;
    struct md_task_helper_result result;
    /* A descriptor capture holds the ordered source through the snapshot
     * and any retryable, nonblocking export. Path requests leave it empty. */
    struct md_fd_order source;
    /* A suspended single-input operation still owns its table turn after
     * capture. Only a live caller may take it back. */
    struct md_fd_order *resume_turn;
    int reserve_transfer;
    unsigned export_count;
    int export_numbers[2];
    int (*authorize)(struct thread *,struct thread *);
    void (*complete)(struct thread *,struct md_task_helper_result);
    int metadata, started, foreign;
    size_t directory_limit;
};
struct md_task_helper_request capture_helper_request(const struct capture_owner *);
int task_capture_begin(struct thread *,struct thread *,struct capture_owner *,struct md_fd_order *);
int task_export_from(struct thread *,struct thread *,struct md_fd_order *,const int *,unsigned,
    int (*)(struct thread *,struct thread *),void (*)(struct thread *,struct md_task_helper_result));
int task_export_private(struct thread *,struct md_fd_order *,const int *,unsigned,
    void (*)(struct thread *,struct md_task_helper_result));
int task_export_retry(struct thread *,struct md_fd_order *,const int *,unsigned,
    void (*)(struct thread *,struct md_task_helper_result));
int task_export_retry_held(struct thread *,struct md_fd_order *,int,
    void (*)(struct thread *,struct md_task_helper_result));
int task_capture_input_sent(struct thread *,struct md_fd_capture *,long,struct md_fd_order *,int,
    void (*)(struct thread *,struct md_task_helper_result));

int buffer_release(struct thread *t);
int buffer_install_right(struct thread *,const struct md_fd_channel_gate *);
void adapter_discard(struct thread *t);
int duplicate_fd(pid_t pid, int descriptor);
void export_begin(struct thread *t, const struct seccomp_notif *q);
void export_start(struct thread *t,const struct user_pt_regs *observed);
void replay(struct thread *t);
void export_progress(struct thread *t);
int export_admitting(const struct thread *t);
void export_control(struct thread *t, const struct user_pt_regs *regs);
void store_next(struct thread *t);
void retained_result(struct thread *t, const struct seccomp_notif *q);
void retained_start(struct thread *t);
int bootstrap_publish(struct thread *,const struct seccomp_notif *,unsigned step,struct seccomp_notif_addfd);
int bootstrap_arguments(const struct seccomp_notif *);
int fd_inbox_required(void);
void buffer_setup(struct thread *t, const struct seccomp_notif *q);
void external_stat(void);
void buffer_reply_signal(struct thread *t, long result, const siginfo_t *signal);
void buffer_reply(struct thread *t, long result);
void capture_complete(void *context, struct md_task_helper_result result);
int direct_addfd(const struct thread *t, const struct md_fs_buffer_frame *frame);
void buffer_complete(struct md_fs_buffer_request *request, pid_t pid, int error);
int buffer_cleanup(struct thread *t);
int buffer_result_take(struct thread *,long *value);
long buffer_result_finish(struct thread *t,long copied,long result);
/* Consumes the provider's open result, including on failure. */
int buffer_stage_rights(struct thread *t,struct md_fs_buffer_open opened);
void buffer_return_progress(struct thread *t);
void fs_buffer_control(struct thread *t,const struct supervisor_control_request *control);
int direct_begin(struct thread *t);
void file_wait_complete(struct thread *t);
/* Both ways of publishing a completed open own a syscall-exit stop. */
static inline int fs_publication_exit(const struct thread *t) {
    return t->phase==RESULT_REPLAY_EXIT || t->fs.direct==DIRECT_ADMIT;
}
void fs_result_event(struct thread *t);
int fs_wait_exit(struct thread *t,pid_t pid);
int fs_export_exit(struct thread *t,pid_t pid);
int fs_checkpoint(struct thread *t,uintptr_t checkpoint);

#endif
