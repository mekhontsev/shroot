#ifndef MD_SUPERVISOR_DOMAIN_H
#define MD_SUPERVISOR_DOMAIN_H

#include "supervisor_thread.h"

void domain_path_finish(struct thread *t, int error);
int host_file_request(const struct thread *,const struct seccomp_data *);
int plain_host_view(const struct thread *);
int host_view_change(const struct thread *,const struct seccomp_data *);
void domain_buffer_control(struct thread *t,const struct supervisor_control_request *control);
void setns_complete(struct thread *t,int error);
void setns_prepared(struct thread *t,long error);
int domain_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r, unsigned long cookie);
struct md_device_events *domain_socket_events(const struct seccomp_data *);
void domain_network_arguments(const struct seccomp_data *,unsigned long [6]);
unsigned domain_descriptor_policy(struct thread *,const struct seccomp_data *);
int domain_ioctl(struct thread *,const struct seccomp_data *,struct user_pt_regs *,unsigned policy);

#endif
