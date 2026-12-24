#define _GNU_SOURCE
#include "event_signal.h"
#include "fs_continuation.h"
#include "guest_execution.h"
#include "guest_identity.h"
#include "identity_call.h"
#include "identity_transfer.h"
#include "adapter_buffer.h"
#include "interception_buffers.h"
#include "interception.h"
#include "linux_abi.h"
#include "owner_ids.h"
#include "process_access.h"
#include "process_image_view.h"
#include "process_limits.h"
#include "queue_signal.h"
#include "supervisor_actors.h"
#include "supervisor_execution.h"
#include "supervisor_fs.h"
#include "supervisor_identity.h"
#include "supervisor_internal.h"
#include "supervisor_task.h"
#include "task_helper.h"
#include "task_registry.h"
#include "task_status.h"
#include "user_namespace.h"
#include <stdlib.h>
#include <sys/uio.h>
#include <sys/prctl.h>

static int process_limit_capture(struct thread *t,struct thread *target);

void identity_discard(struct thread *t) {
    if (!t->identity_transfer.groups) return;
    free(t->identity_transfer.groups);
    memset(&t->identity_transfer,0,sizeof(t->identity_transfer));
}

struct identity_subject {
    pid_t pid;
    struct thread *live;
    const struct md_identity *identity;
    struct md_process_member *process;
};

/* Borrow only for this supervisor turn. A native wait may already have
 * reaped a child whose sender identity is retained for SIGCHLD. */
static struct identity_subject identity_subject(struct thread *t,pid_t visible) {
    pid_t pid=visible ? native_pid(t,visible) : t->pid;
    struct thread *live=pid==t->pid ? t : find_thread(pid);
    if (live) {
        if (!live->born) return (struct identity_subject){0};
        return (struct identity_subject){pid,live,&live->identity,live->resources.process};
    }
    struct md_task_retired_view retired=md_task_registry_retired(tasks,pid);
    if (!retired.identity || pid_gone(pid)) return (struct identity_subject){0};
    return (struct identity_subject){pid,NULL,retired.identity,retired.process};
}

static unsigned limit_resource(const struct seccomp_data *call) {
    return call->args[call->nr==SYS_prlimit64 ? 1 : 0];
}

static int process_limit_apply(struct thread *t,const struct rlimit *next,struct rlimit *old) {
    const struct seccomp_data *call=&t->execution.request;
    struct identity_subject subject=identity_subject(t,call->nr==SYS_prlimit64 ? (pid_t)call->args[0] : 0);
    if (!subject.identity) return -ESRCH;
    struct thread *target=subject.live;
    unsigned resource=limit_resource(call);
    int error=md_process_limit(subject.process,&t->identity,subject.identity,
        target && target->tgid==t->tgid,resource,next,old,subject.pid);
    if (target && !next && resource<RLIM_NLIMITS && resource!=RLIMIT_NOFILE && resource!=RLIMIT_NPROC
            && (error==-EACCES || error==-EPERM)
            && !md_process_limit_access(&t->identity,subject.identity,target->tgid==t->tgid))
        error=process_limit_capture(t,target);
    return error;
}

static long identity_groups(struct thread *t,int query,unsigned long offset,union md_identity_transfer *p) {
    const struct seccomp_data *call=&t->execution.request;
    int setting=call->nr==SYS_setgroups;
    unsigned count=setting ? (unsigned)call->args[0] : md_identity_group_count(&t->identity);
    int initial_read=!setting && !offset;
    if (offset>=count || query!=initial_read) return -EINVAL;
    unsigned n=md_identity_group_chunk(count-(unsigned)offset);
    if (!setting) {
        const uint32_t *ids=md_identity_group_data(&t->identity)+offset;
        md_identity_visible_groups(&t->identity,p->words,ids,n);
        return query ? (long)count : 0;
    }
    if (count==n) return md_identity_setgroups(&t->identity,p->words,count);
    /* Only a list spanning several transfers needs intermediate storage.
     * A failed copy releases the prefix without changing the task's groups. */
    struct supervisor_identity_transfer *transfer=&t->identity_transfer;
    if (offset!=transfer->copied || count>MD_IDENTITY_GROUPS_MAX) return -EINVAL;
    if (!offset) {
        transfer->groups=malloc((size_t)count*sizeof(uint32_t));
        if (!transfer->groups) return -ENOMEM;
    }
    memcpy(transfer->groups+offset,p->words,n*sizeof(uint32_t));
    transfer->copied+=n;
    return transfer->copied==count ? md_identity_setgroups(&t->identity,transfer->groups,count) : 0;
}

static long identity_capabilities(struct thread *t,int query,uint32_t version,int pid,
        union md_identity_transfer *p) {
    unsigned words=md_identity_cap_words(version);
    if (!words) return -EINVAL;
    if (t->execution.request.nr==SYS_capset) {
        if (pid && pid!=process_self(t,SYS_gettid)) return -EPERM;
        if (query) return 0;
        struct __user_cap_data_struct lo=p->caps[0],hi={0};
        if (words==2) hi=p->caps[1];
        return md_identity_capset(&t->identity,lo.permitted|((uint64_t)hi.permitted<<32),
            lo.effective|((uint64_t)hi.effective<<32),lo.inheritable|((uint64_t)hi.inheritable<<32));
    }
    if (!query || pid<0) return -EINVAL;
    struct identity_subject subject=identity_subject(t,pid);
    if (!subject.identity) return -ESRCH;
    const struct md_capabilities *caps=&subject.identity->caps;
    for (unsigned i=0;i<words;++i) {
        p->caps[i].effective=caps->effective>>(32*i);
        p->caps[i].permitted=caps->permitted>>(32*i);
        p->caps[i].inheritable=caps->inheritable>>(32*i);
    }
    return 0;
}

static long owner_ids(const struct md_identity *identity,unsigned long pair,unsigned long direction) {
    uint32_t uid=(uint32_t)pair,gid=(uint32_t)(pair>>32);
    if (direction==MD_OWNER_VISIBLE)
        return (long)md_owner_pair(md_identity_visible_id(identity,0,uid),md_identity_visible_id(identity,1,gid));
    if (direction!=MD_OWNER_CANONICAL) return -EINVAL;
    uid=uid==UINT32_MAX ? 0 : md_user_namespace_into(identity->user_namespace,0,uid);
    gid=gid==UINT32_MAX ? 0 : md_user_namespace_into(identity->user_namespace,1,gid);
    if (uid==UINT32_MAX || gid==UINT32_MAX) return -EINVAL;
    return (long)md_owner_pair(uid,gid);
}

void identity_buffer_control(struct thread *t,const struct supervisor_control_request *control) {
    long result=-EINVAL;
    struct md_buffer_span span;
    const struct seccomp_data *call=&t->execution.request;
    if (t->phase==DISPATCHING && control->command==MD_BUFFER_OWNER_IDS)
        result=owner_ids(&t->identity,control->args[0],control->args[1]);
    else if (t->phase==DISPATCHING && control->command==MD_BUFFER_OWNER_GROUPS) {
        unsigned long count=control->args[0];
        if (call->nr==SYS_getsockopt && !control->args[1] && count<=MD_IDENTITY_GROUPS_MAX
                && t->fs.buffer.pool && !md_buffer_span(&t->fs.buffer,&span)
                && count<=span.size/sizeof(uint32_t)) {
            md_identity_visible_groups(&t->identity,span.data,span.data,(unsigned)count);
            result=0;
        }
    } else if (t->phase==DISPATCHING && t->fs.buffer.pool && t->fs.open.fd<0
            && md_identity_transfer_call(call->nr) && !md_buffer_span(&t->fs.buffer,&span)
            && span.size>=sizeof(union md_identity_transfer)) {
        union md_identity_transfer *p=span.data;
        int query=control->command==MD_BUFFER_IDENTITY_QUERY;
        long nr=call->nr;
        if (nr==SYS_capget || nr==SYS_capset)
            result=identity_capabilities(t,query,control->args[0],(int)control->args[1],p);
        else if (control->args[1]) result=-EINVAL;
        else if (nr==SYS_getgroups || nr==SYS_setgroups)
            result=identity_groups(t,query,control->args[0],p);
        else if (control->args[0]) result=-EINVAL;
        else if ((nr==SYS_getresuid || nr==SYS_getresgid) && query) {
            int group=nr==SYS_getresgid;
            const struct md_identity_ids *ids=group ? &t->identity.gid : &t->identity.uid;
            p->words[0]=md_identity_visible_id(&t->identity,group,ids->real);
            p->words[1]=md_identity_visible_id(&t->identity,group,ids->effective);
            p->words[2]=md_identity_visible_id(&t->identity,group,ids->saved);
            result=0;
        } else if (md_identity_limit_call(nr)) {
            int writing=md_identity_limit_write(nr,call->args[2]);
            if (writing!=query) {
                struct rlimit next,old;
                if (writing) next=p->limit;
                result=process_limit_apply(t,writing ? &next : NULL,&old);
                if (result==MD_OPERATION_PENDING) return;
                if (!result) p->limit=old;
            }
        }
    }
    buffer_reply(t,result); adapter_progress();
}

int process_limit_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r) {
    if (!md_identity_limit_call(call->nr) || call->instruction_pointer==RAW_GATE
            || t->phase!=IDLE || !t->ready) return 0;
    unsigned resource=limit_resource(call);
    if (resource==RLIMIT_NPROC || resource==RLIMIT_NOFILE
            || (call->nr==SYS_prlimit64 && (pid_t)call->args[0] && !call->args[2])) {
        execution_begin(t,call,r,"process-limit-transfer"); return 1;
    }
    return 0;
}

/* Linux saved the bootstrap's vector at exec. The guest observes the vector its
 * image entered with, the same snapshot /proc/self/auxv publishes. */
static long guest_auxv(const struct thread *t,const struct seccomp_data *call) {
    if (call->args[3] || call->args[4]) return -EINVAL;
    void *bytes=NULL;
    ssize_t size=md_process_image_prctl_auxv(t->pid,t->image.process_image,call->args[2],&bytes);
    if (size<0) return size;
    size_t count=call->args[2]<(size_t)size ? (size_t)call->args[2] : (size_t)size;
    long result=size;
    if (count) {
        struct iovec local={bytes,count},remote={(void *)(uintptr_t)call->args[1],count};
        if (process_vm_writev(t->pid,&local,1,&remote,1,0)!=(ssize_t)count) result=-EFAULT;
    }
    free(bytes);
    return result;
}

int identity_call(struct thread *t,const struct seccomp_data *call,struct user_pt_regs *r, unsigned long cookie) {
    if (call->instruction_pointer == RAW_GATE) return 0;
    long nr = call->nr, value;
    if (nr==SYS_prctl) {
        int op=(int)call->args[0];
        switch (op) {
        case MD_PR_GET_AUXV:
            if (!t->entered || !t->image.process_image) return 0;
            value=guest_auxv(t,call); break;
        case PR_GET_SECCOMP:
            if (!t->entered) return 0;
            value=t->seccomp.guest_filter_count ? SECCOMP_MODE_FILTER : 0; break;
        case PR_GET_DUMPABLE: value=md_process_dumpable(t->resources.access); break;
        case PR_SET_DUMPABLE: value=md_process_set_dumpable(t->resources.access,call->args[1]); break;
        case PR_GET_NO_NEW_PRIVS: case PR_SET_NO_NEW_PRIVS:
            CHECK(t->phase==IDLE && t->ready);
            if (call->args[2] || call->args[3] || call->args[4]) value=-EINVAL;
            else if (op==PR_GET_NO_NEW_PRIVS) value=call->args[1] ? -EINVAL : (long)t->identity.no_new_privs;
            else value=md_identity_no_new_privs(&t->identity,call->args[1]);
            break;
        default: {
            unsigned long args[4]={call->args[1],call->args[2],call->args[3],call->args[4]};
            value=md_identity_cap_prctl(&t->identity,op,args);
            if (value==-ENOTSUP) return 0;
            break;
        }
        }
        return_value(t,r,value); return 1;
    }
    if (cookie != MD_INTERCEPT_IDENTITY) return 0;
    CHECK(t->ready && t->phase == IDLE);
    if (nr==SYS_getgroups) {
        int size=(int)call->args[0];
        int count=(int)md_identity_group_count(&t->identity);
        if (size && size<count) { return_value(t,r,-EINVAL); return 1; }
        if (!size || !count) { return_value(t,r,count); return 1; }
    } else if (nr==SYS_setgroups) {
        unsigned count=(unsigned)call->args[0];
        int error=count ? md_identity_setgroups_allowed(&t->identity,count)
            : md_identity_setgroups(&t->identity,NULL,0);
        if (error || !count) { return_value(t,r,error); return 1; }
    }
    if (md_identity_transfer_call(nr)) { execution_begin(t,call,r,"identity-transfer"); return 1; }
    switch (nr) {
    case SYS_getuid: case SYS_geteuid: case SYS_getgid: case SYS_getegid:
        value=md_identity_scalar_result(&t->identity,nr); break;
    case SYS_setresuid:
        value = md_identity_setresuid(&t->identity, call->args[0], call->args[1], call->args[2]); break;
    case SYS_setresgid:
        value = md_identity_setresgid(&t->identity, call->args[0], call->args[1], call->args[2]); break;
    case SYS_setuid: value = md_identity_setuid(&t->identity, call->args[0]); break;
    case SYS_setgid: value = md_identity_setgid(&t->identity, call->args[0]); break;
    case SYS_setreuid: value = md_identity_setreuid(&t->identity, call->args[0], call->args[1]); break;
    case SYS_setregid: value = md_identity_setregid(&t->identity, call->args[0], call->args[1]); break;
    case SYS_setfsuid: value = md_identity_setfsuid(&t->identity, call->args[0]); break;
    case SYS_setfsgid: value = md_identity_setfsgid(&t->identity, call->args[0]); break;
    default: value = -ENOTSUP; break;
    }
    if ((nr == SYS_setresuid || nr == SYS_setresgid) && !value) {
        identity_changes++;
        SUPERVISOR_TRACE("PROBE identity-change pid=%d uid=%u euid=%u suid=%u gid=%u egid=%u\n",
            t->pid, t->identity.uid.real, t->identity.uid.effective, t->identity.uid.saved,
            t->identity.gid.real, t->identity.gid.effective);
    }
    return_value(t, r, value); return 1;
}

static int process_limit_capture_allowed(struct thread *caller,struct thread *target) {
    return md_process_limit_access(&caller->identity,&target->identity,caller->tgid==target->tgid);
}

static void process_limit_captured(struct thread *t,struct md_task_helper_result result) {
    struct rlimit value;
    unsigned resource=limit_resource(&t->execution.request);
    int error=(int)result.value;
    if (!error) error=(int)md_task_limit_fd(result.descriptor,resource,&value);
    if (result.descriptor>=0) close(result.descriptor);
    if (!error) {
        struct md_buffer_span span;
        error=md_buffer_span(&t->fs.buffer,&span);
        if (!error) ((union md_identity_transfer *)span.data)->limit=value;
    }
    buffer_reply(t,error); adapter_progress();
}

static int process_limit_capture(struct thread *t,struct thread *target) {
    struct capture_owner *owner=calloc(1,sizeof(*owner)+64);
    if (!owner) return -ENOMEM;
    char *path=(char *)(owner+1);
    snprintf(path,64,"/proc/%d/limits",target->pid);
    *owner=(struct capture_owner){.target={path,O_RDONLY|O_CLOEXEC},
        .authorize=process_limit_capture_allowed,.complete=process_limit_captured};
    int result=task_capture_begin(t,target,owner,NULL);
    if (result!=MD_OPERATION_PENDING) free(owner);
    return result;
}
