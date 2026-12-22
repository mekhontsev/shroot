#define _GNU_SOURCE
#include "procfs_view.h"
#include "provider_tree.h"
#include "task_registry.h"
#include "process_access.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static const struct md_provider_tree_ops tree_ops={.filesystem=PROC_SUPER_MAGIC,.release=free};
int md_procfs_inspect_task(struct md_procfs_reader caller,pid_t native,int native_policy) {
    const struct md_identity *from=caller.identity;
    if (!from) return 0;
    if (native==caller.tid || native==caller.tgid) return 1;
    struct md_task_credentials task;
    int r=md_task_registry_credentials(caller.tasks,native,&task);
    if (r) return r==-ESRCH ? !native_policy : r;
    int same=task.group==caller.tgid;
    int privileged=md_identity_capable_in(from,task.identity.user_namespace,CAP_SYS_PTRACE);
    int allowed=same || md_process_may_inspect(from,&task.identity,1,task.access);
    int retired=task.retired;
    md_task_credentials_release(&task);
    if (!native_policy || !allowed || same || privileged || retired) return allowed;
    /* proc io performs READ_FSCREDS at read time, including dumpability and
     * LSM checks, even for zombies whose namespace links are already gone. */
    char path[64],byte;
    snprintf(path,sizeof(path),"/proc/%d/io",native);
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    int error=fd<0 ? errno : 0;
    if (fd>=0) { if (read(fd,&byte,1)<0) error=errno; close(fd); }
    return !error ? 1 : error==EACCES || error==EPERM || error==ENOENT || error==ESRCH ? 0 : -error;
}
int md_procfs_check_pid(struct md_procfs_reader caller,const struct md_procfs_policy *p,pid_t native,unsigned minimum) {
    if (!p || !p->hidepid || (p->hidepid!=4 && (p->hidepid<minimum
            || (caller.identity && p->gid!=UINT32_MAX && md_identity_in_group(caller.identity,p->gid))))) return 0;
    int allowed=md_procfs_inspect_task(caller,native,1);
    return allowed<0 ? allowed : allowed ? 0 : p->hidepid==1 ? -EPERM : -ENOENT;
}
const struct md_procfs_policy *md_procfs_tree_policy(const struct md_provider_tree *tree) {
    return md_provider_tree_context((struct md_provider_tree *)tree,&tree_ops);
}
int md_procfs_policy_valid(const struct md_procfs_policy *p) {
    return p && (p->hidepid<=2 || p->hidepid==4) && p->pidonly<=1
        && p->gid!=UINT32_MAX && p->pressure<=1;
}
int md_procfs_export(const struct md_provider_tree *tree,struct md_procfs_policy *out) {
    const struct md_procfs_policy *p=md_procfs_tree_policy(tree);
    if (!p) return 0;
    if (out) *out=*p;
    return 1;
}
static struct md_provider_tree *create(int directory,int lower,const struct md_procfs_policy *saved,int import) {
    if (!md_procfs_policy_valid(saved)) { errno=EPROTO; return NULL; }
    struct md_procfs_policy *p=malloc(sizeof(*p));
    if (!p) return NULL;
    *p=*saved;
    struct md_provider_tree *tree=import
        ? md_provider_tree_import_context(directory,lower,&tree_ops,p)
        : md_provider_tree_new(directory,lower,NULL,0,&tree_ops,p);
    int error=errno;
    if (!tree) free(p);
    errno=error; return tree;
}
struct md_provider_tree *md_procfs_tree_new(int parent,int lower,const struct md_procfs_policy *saved) {
    return create(parent,lower,saved,0);
}
struct md_provider_tree *md_procfs_import(int upper,const struct md_procfs_policy *saved) {
    if (!md_procfs_policy_valid(saved)) { errno=EPROTO; return NULL; }
    int lower=open("/proc",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (lower<0) return NULL;
    struct md_provider_tree *tree=create(upper,lower,saved,1);
    int error=errno;
    close(lower);
    errno=error; return tree;
}
