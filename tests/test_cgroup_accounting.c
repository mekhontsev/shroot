#define _GNU_SOURCE
#include "cgroup.h"
#include "cgroup_resources.h"
#include "guest_identity.h"
#include "task_resources.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static time_t clock_second;
static unsigned reads[3];
static pid_t unavailable;
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t id,struct timespec *out) {
    if (!clock_second || id!=CLOCK_MONOTONIC) return __real_clock_gettime(id,out);
    *out=(struct timespec){.tv_sec=clock_second}; return 0;
}
int __real_md_cgroup_task_sample(pid_t,pid_t,struct md_cgroup_task_usage *);
int __wrap_md_cgroup_task_sample(pid_t group,pid_t tid,struct md_cgroup_task_usage *out) {
    if (!clock_second) return __real_md_cgroup_task_sample(group,tid,out);
    assert((group==tid && (tid==101 || tid==102)) || (group==101 && tid==103));
    if (tid==unavailable) return -EIO;
    *out=(struct md_cgroup_task_usage){.user=++reads[tid-101]*10};
    return 0;
}

static long write_control(struct md_cgroup_view *view,int root,const struct md_control_actor *actor,
        const char *path,const char *text) {
    int fd=openat(root,path,O_PATH|O_CLOEXEC); assert(fd>=0);
    struct md_control_file file;
    assert(!md_cgroup_open(view,fd,O_WRONLY,actor->identity,actor->resources->cgroup_namespace,
        NULL,&file.ops,&file.context));
    close(fd);
    long result=file.ops->write(file.context,actor,text,strlen(text),0);
    md_control_file_release(file);
    return result;
}

void test_cgroup_cpu_sampling(const char *base) {
    int parent=open(base,O_DIRECTORY|O_RDONLY|O_CLOEXEC); assert(parent>=0);
    struct md_cgroup_member *reader=md_cgroup_member_new(); assert(reader);
    struct md_cgroup_namespace *ns=md_cgroup_namespace_new(reader,NULL); assert(ns);
    struct md_identity id=md_identity_new(0,0);
    struct md_cgroup_view *view=md_cgroup_mount(reader,parent,0,&id,ns,NULL); assert(view);
    md_cgroup_member_publish(reader,101,101,NULL,NULL);
    uint64_t user,system;
    clock_second=1;
    assert(!md_cgroup_cpu_usage(reader,&user,&system) && user==10 && !system);
    struct md_cgroup_member *child=md_cgroup_member_fork(reader); assert(child);
    md_cgroup_member_publish(child,102,102,NULL,NULL);
    assert(!md_cgroup_cpu_usage(reader,&user,&system) && reads[0]==1 && !reads[1]);
    md_cgroup_member_account_exit(child);
    md_cgroup_member_depart(child,102);
    md_cgroup_member_release(child);
    assert(!md_cgroup_cpu_usage(reader,&user,&system) && user==20 && !system);
    assert(reads[0]==1 && reads[1]==1);
    ++clock_second;
    assert(!md_cgroup_cpu_usage(reader,&user,&system) && user==30 && !system);
    assert(reads[0]==2 && reads[1]==1);

    struct md_task_resources resources={.cgroup=reader,.cgroup_namespace=ns};
    struct md_control_actor actor={.pid=101,.resources=&resources,.identity=&id};
    int root=md_cgroup_open_root(view,ns); assert(root>=0);
    struct md_cgroup_member *thread=md_cgroup_member_fork(reader); assert(thread);
    md_cgroup_member_publish(thread,103,101,NULL,NULL);
    assert(!md_cgroup_mkdir(view,root,"threads",&id));
    assert(write_control(view,root,&actor,"threads/cgroup.type","threaded")==8);
    assert(write_control(view,root,&actor,"threads/cgroup.threads","103")==3);
    assert(reads[0]==2 && reads[2]==1);
    /* A failed settlement must leave the thread in its old group. */
    unavailable=103;
    assert(write_control(view,root,&actor,"cgroup.procs","0")==-EIO);
    assert(md_cgroup_rmdir(view,root,"threads",&id)==-EBUSY);
    /* Only the displaced thread needs settlement, never its stationary
     * leader. A repeated attachment has no CPU delta to transfer. */
    unavailable=101;
    assert(write_control(view,root,&actor,"cgroup.procs","0")==1);
    assert(!md_cgroup_rmdir(view,root,"threads",&id));
    unavailable=0;
    assert(write_control(view,root,&actor,"cgroup.procs","101")==3);
    assert(write_control(view,root,&actor,"cgroup.threads","0")==1);
    assert(!md_cgroup_cpu_usage(reader,&user,&system) && user==50 && !system);
    assert(reads[0]==2 && reads[2]==2);
    md_cgroup_member_depart(thread,103);
    md_cgroup_member_release(thread);
    close(root);
    clock_second=0;
    md_cgroup_release(view); md_cgroup_namespace_release(ns);
    md_cgroup_member_release(reader); md_identity_release(&id); close(parent);
}
