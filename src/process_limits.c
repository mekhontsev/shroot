#define _GNU_SOURCE
#include "process_limits.h"
#include "process_oom.h"
#include "task_status.h"
#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <unistd.h>

enum { BUCKETS=127 };
struct account {
    struct account *next, *parent;
    struct md_user_namespace_key key;
    uint64_t ceiling, count;
    uint32_t uid;
};
struct accounting {
    unsigned members;
    struct account *accounts[BUCKETS];
};
struct limits {
    unsigned references;
    unsigned native_execs;
    struct md_process_limits value;
    rlim_t native_nofile_max;
    rlim_t reserved_nofile;
    struct md_process_oom oom;
};
struct md_process_member {
    unsigned references;
    struct accounting *owner;
    struct account *account;
    struct limits *limits;
    int exec_check;
};
static unsigned bucket(struct md_user_namespace_key key,uint32_t uid) {
    return (unsigned)((uid ^ key.generation)%BUCKETS);
}
static int matches(const struct account *a,struct md_user_namespace_key key,uint32_t uid) {
    return a->uid==uid && md_user_namespace_key_equal(a->key,key);
}
/* Build missing accounts leaf first. Once the parent succeeds, publishing a
 * child cannot fail. An empty namespace retains its ceiling, not an account. */
static int account_get(struct accounting *owner,const struct md_user_namespace *space,
        uint32_t uid,struct account **out) {
    struct md_user_namespace_key key=md_user_namespace_key(space);
    struct account **head=owner->accounts+bucket(key,uid);
    for (struct account *a=*head;a;a=a->next)
        if (matches(a,key,uid)) { *out=a; return 0; }
    struct account *a=calloc(1,sizeof(*a));
    if (!a) return -ENOMEM;
    int error=md_user_namespace_creator_nproc(space,&a->ceiling);
    if (!error && space)
        error=account_get(owner,md_user_namespace_parent(space),md_user_namespace_creator(space),&a->parent);
    if (error) { free(a); return error; }
    a->key=key; a->uid=uid; a->next=*head; *head=a;
    *out=a;
    return 0;
}
static void charge(struct account *a) {
    for (;a;a=a->parent) ++a->count;
}
static void uncharge(struct accounting *owner,struct account *a) {
    while (a) {
        struct account *parent=a->parent;
        assert(a->count);
        if (!--a->count) {
            struct account **link=owner->accounts+bucket(a->key,a->uid);
            while (*link!=a) link=&(*link)->next;
            *link=a->next;
            free(a);
        }
        a=parent;
    }
}
static int overlimit(const struct account *a,uint64_t limit,unsigned adding) {
    for (;a;a=a->parent) {
        if (a->count>limit || adding>limit-a->count) return 1;
        limit=a->ceiling;
    }
    return 0;
}

int md_process_limits_read(struct md_process_limits *limits) {
    if (getrlimit(RLIMIT_NPROC,&limits->nproc) || getrlimit(RLIMIT_NOFILE,&limits->nofile)) return -errno;
    return 0;
}
struct md_process_member *md_process_member_new(const struct md_identity *identity,const struct md_process_limits *limit) {
    struct md_process_member *m=calloc(1,sizeof(*m));
    if (!m) return NULL;
    m->references=1;
    m->owner=calloc(1,sizeof(*m->owner));
    m->limits=calloc(1,sizeof(*m->limits));
    if (m->owner) m->owner->members=1;
    if (m->limits) *m->limits=(struct limits){.references=1,.value=*limit,.native_nofile_max=limit->nofile.rlim_max};
    int error=m->owner && m->limits ? md_process_member_identity(m,identity) : -ENOMEM;
    if (error) { md_process_member_release(m); errno=-error; return NULL; }
    return m;
}
struct md_process_member *md_process_member_retain(struct md_process_member *m) {
    if (m) ++m->references;
    return m;
}
void md_process_member_release(struct md_process_member *m) {
    if (!m || --m->references) return;
    uncharge(m->owner,m->account);
    if (m->limits && !--m->limits->references) free(m->limits);
    if (m->owner && !--m->owner->members) free(m->owner);
    free(m);
}
int md_process_member_identity(struct md_process_member *m,const struct md_identity *identity) {
    if (!m || (m->account && matches(m->account,md_user_namespace_key(identity->user_namespace),identity->uid.real)))
        return 0;
    struct account *next;
    int error=account_get(m->owner,identity->user_namespace,identity->uid.real,&next);
    if (error) return error;
    int changed=m->account && m->account->uid!=identity->uid.real;
    charge(next); uncharge(m->owner,m->account); m->account=next;
    if (changed) m->exec_check=identity->uid.real && overlimit(next,m->limits->value.nproc.rlim_cur,0);
    return 0;
}
int md_process_member_fork(struct md_process_member *parent,const struct md_identity *identity,
        unsigned long flags,struct md_process_member **out) {
    *out=NULL;
    if (!parent) return -EINVAL;
    if (overlimit(parent->account,parent->limits->value.nproc.rlim_cur,1)
            && identity->uid.real && !md_identity_capable_in(identity,NULL,CAP_SYS_RESOURCE)
            && !md_identity_capable_in(identity,NULL,CAP_SYS_ADMIN)) return -EAGAIN;
    struct md_process_member *m=calloc(1,sizeof(*m));
    if (!m) return -ENOMEM;
    m->references=1; m->owner=parent->owner; ++m->owner->members;
    if (flags&CLONE_THREAD) { m->limits=parent->limits; ++m->limits->references; }
    else {
        m->limits=malloc(sizeof(*m->limits));
        if (m->limits) {
            *m->limits=*parent->limits; m->limits->references=1;
            m->limits->native_execs=0;
            m->limits->reserved_nofile=0;
        }
    }
    if (!m->limits) { md_process_member_release(m); return -ENOMEM; }
    m->account=parent->account; charge(m->account);
    *out=m; return 0;
}
void md_process_member_forked(struct md_process_member *m) { if (m) m->exec_check=0; }
int md_process_member_exec(struct md_process_member *m) {
    if (!m || !m->exec_check) return 0;
    if (overlimit(m->account,m->limits->value.nproc.rlim_cur,0)) return -EAGAIN;
    m->exec_check=0; return 0;
}
void md_process_exec_begin(struct md_process_member *m) {
    ++m->limits->native_execs;
}
void md_process_exec_end(struct md_process_member *m) {
    assert(m->limits->native_execs);
    --m->limits->native_execs;
}
int md_process_exec_pending(const struct md_process_member *m) {
    return m && m->limits->native_execs;
}
struct md_process_limits md_process_limits_value(const struct md_process_member *m) { return m->limits->value; }
struct md_process_oom *md_process_member_oom(struct md_process_member *m) { return m ? &m->limits->oom : NULL; }
rlim_t md_process_native_nofile(const struct md_process_member *m) {
    rlim_t soft=m->limits->value.nofile.rlim_cur, ceiling=m->limits->native_nofile_max;
    return soft<ceiling ? soft : ceiling;
}
static int native_nofile(struct limits *limits,pid_t pid,rlim_t soft,rlim_t reserve) {
    struct rlimit native={.rlim_max=limits->native_nofile_max};
    if (reserve>native.rlim_max) return -EMFILE;
    native.rlim_cur=soft<native.rlim_max ? soft : native.rlim_max;
    if (native.rlim_cur<reserve) native.rlim_cur=reserve;
    return prlimit(pid,RLIMIT_NOFILE,&native,NULL) ? -errno : 0;
}
int md_process_nofile_reserve(struct md_process_member *m,pid_t pid,rlim_t minimum) {
    if (!m || !minimum) return -EINVAL;
    if (m->limits->reserved_nofile) return -EBUSY;
    int error=native_nofile(m->limits,pid,m->limits->value.nofile.rlim_cur,minimum);
    if (!error) m->limits->reserved_nofile=minimum;
    return error;
}
int md_process_nofile_can_reserve(const struct md_process_member *m) {
    return md_process_native_nofile(m)<m->limits->native_nofile_max;
}
int md_process_nofile_reserve_transfer(struct md_process_member *m,pid_t pid) {
    /* SCM_RIGHTS charges the sender against the whole UID's in-flight
     * count, not the number of free slots in the private file table. */
    if (!md_process_nofile_can_reserve(m)) return -ETOOMANYREFS;
    return md_process_nofile_reserve(m,pid,m->limits->native_nofile_max);
}
int md_process_nofile_release(struct md_process_member *m,pid_t pid) {
    if (!m || !m->limits->reserved_nofile) return -EINVAL;
    int error=native_nofile(m->limits,pid,m->limits->value.nofile.rlim_cur,0);
    if (!error) m->limits->reserved_nofile=0;
    return error;
}
int md_process_limit_access(const struct md_identity *actor,const struct md_identity *target,int same_group) {
    return same_group || md_identity_capable_in(actor,target->user_namespace,CAP_SYS_RESOURCE)
        || (actor->uid.real==target->uid.real && actor->uid.real==target->uid.effective
            && actor->uid.real==target->uid.saved && actor->gid.real==target->gid.real
            && actor->gid.real==target->gid.effective && actor->gid.real==target->gid.saved) ? 0 : -EPERM;
}
int md_process_limit(struct md_process_member *m,const struct md_identity *actor,
        const struct md_identity *target,int same_group,unsigned resource,
        const struct rlimit *next,struct rlimit *old,pid_t native_pid) {
    if (!m) return -ESRCH;
    struct rlimit *value=resource==RLIMIT_NPROC ? &m->limits->value.nproc
        : resource==RLIMIT_NOFILE ? &m->limits->value.nofile : NULL;
    if (resource>=RLIM_NLIMITS || (!value && next)) return -EINVAL;
    if (next && next->rlim_cur>next->rlim_max) return -EINVAL;
    int access=md_process_limit_access(actor,target,same_group);
    if (access) return access;
    if (!value) {
        struct rlimit native;
        int error=(int)md_task_limit(native_pid ? native_pid : getpid(),resource,&native);
        if (!error && old) *old=native;
        return error;
    }
    if (next && resource==RLIMIT_NOFILE && next->rlim_max>MD_PROCESS_NOFILE_MAX) return -EPERM;
    if (next && next->rlim_max>value->rlim_max
            && !md_identity_capable_in(actor,NULL,CAP_SYS_RESOURCE)) return -EPERM;
    if (next && resource==RLIMIT_NOFILE) {
        /* Retain the executor's hard ceiling so a guest hard-limit reduction
         * remains reversible. The kernel still enforces every FD allocation. */
        int error=native_nofile(m->limits,native_pid,next->rlim_cur,m->limits->reserved_nofile);
        if (error) return error;
    }
    if (old) *old=*value;
    if (next) *value=*next;
    return 0;
}
