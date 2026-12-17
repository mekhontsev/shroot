#include "ipc_received.h"
#include "ipc_capsule.h"
#include "fs_engine.h"
#include "fd_selector.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static int unrecognized(int error) {
    return error==-ENODATA || error==-ENOTSUP || error==-EAFNOSUPPORT || error==-EPROTOTYPE;
}
static int selectors(struct md_fs_context *context, const struct md_received_fds *source,
        unsigned index, unsigned *out) {
    struct md_fd_object *origin=source->origins ? source->origins[index] : NULL;
    unsigned mask=md_fd_object_selectors(origin);
    if (mask) { *out=mask; return 0; }
    struct md_fs_request q={.actor=context->actor,.peer=context->peer,
        .operation=MD_FS_WATCH_CONTAINS,.directory={source->fds[index],-1}};
    struct md_fs_result result;
    md_fs_context_execute(context,&q,&result,NULL);
    if (!result.error && result.position) *out|=1U<<MD_FD_SELECTOR_WATCH;
    return result.error;
}
static int append_fd(struct md_received_fds **data,struct md_received_info *entry,
        int fd,struct md_fd_object *origin) {
    if (fd<0) return -EPROTO;
    entry->index=*data ? (int)(*data)->count : 0;
    int error=md_received_fds_append(data,fd,origin);
    if (error) close(fd);
    return error;
}
int md_ipc_received_message(struct md_ipc_capsules **cache, struct md_fs_context *context,
        const struct md_received_fds *source, const int *indices, unsigned count,
        struct md_received_message *out, struct md_received_fds **expanded) {
    if (!cache || !context || !source || !source->count || !indices || !count || count>MD_FD_RECEIPT_MAX
            || !out || !expanded || *expanded) return -EINVAL;
    for (unsigned i=0;i<count;++i)
        if (indices[i]<1 || (unsigned)indices[i]>=source->count) return -EBADF;
    struct md_ipc_credentials *authority=NULL;
    struct md_ipc_binding binding={0};
    int error=md_fs_ipc_authority(context->filesystem,&authority);
    if (!error) error=md_ipc_credentials_bind(authority,source->fds[0],&binding);
    int framed=!error && binding.transport==MD_IPC_TRANSPORT_ORIGINS_V1;
    int adapted=!error;
    if (unrecognized(error)) error=0;
    if (!error && !adapted) {
        int fds[MD_FD_RECEIPT_MAX];
        for (unsigned i=0;i<count;++i) fds[i]=source->fds[indices[i]];
        error=md_ipc_credentials_native(authority,fds,count);
    }
    struct md_received_message plan={0};
    struct md_received_fds *data=NULL;
    unsigned native[MD_FD_RECEIPT_MAX],borrowed=0;
    int have_capsule=0;
    for (unsigned i=0;i<count && !error;++i) {
        unsigned index=(unsigned)indices[i];
        int fd=source->fds[index];
        plan.first[i]=plan.count;
        if (plan.count>=MD_RECEIVED_ENTRIES) { error=-EOVERFLOW; break; }
        if (adapted) {
            struct md_fs_request q={.actor=context->actor,.peer=context->peer,
                .operation=MD_FS_IPC,.flags=MD_IPC_MESSAGE_READ,.directory={source->fds[0],fd}};
            struct md_fs_result result;
            int credential=md_ipc_credentials_message(authority,&binding,&context->task.identity,
                context->task.pid_group,&q,&result);
            if (!credential) {
                struct md_received_info *entry=&plan.entries[plan.count++];
                entry->flags=MD_RECEIVED_CREDENTIALS;
                entry->credentials=(struct ucred){(pid_t)result.position,result.info.uid,result.info.gid};
                error=append_fd(&data,entry,result.fd,NULL);
                continue;
            }
            if (!unrecognized(credential)) { error=credential; break; }
        }
        if (framed) {
            if (!*cache) error=md_ipc_capsules_new(&binding,cache);
            if (error) break;
            struct md_received_fds *payload=NULL;
            error=md_ipc_capsules_receive(*cache,&binding,fd,&payload);
            if (!error) {
                if (have_capsule || count>2) error=-EPROTO;
                if (!error && payload->count>MD_RECEIVED_ENTRIES-plan.count) error=-EOVERFLOW;
                unsigned offset=data ? data->count : 0;
                for (unsigned j=0;!error && j<payload->count;++j) {
                    struct md_received_info *entry=&plan.entries[plan.count++];
                    entry->index=(int)(offset+j);
                    error=selectors(context,payload,j,&entry->selectors);
                }
                if (!error) error=md_received_fds_join(&data,&payload);
                md_received_fds_release(payload); have_capsule=1;
                continue;
            }
            if (error!=-ENODATA || !binding.receive_only) break;
        }
        if (adapted) native[borrowed++]=plan.count;
        struct md_received_info *entry=&plan.entries[plan.count++];
        entry->index=(int)index;
        error=selectors(context,source,index,&entry->selectors);
    }
    /* A registered receiver can still receive an entirely native message.
     * Only a mixed message needs native rights in the expanded index space. */
    for (unsigned i=0;data && !error && i<borrowed;++i) {
        struct md_received_info *entry=&plan.entries[native[i]];
        unsigned index=(unsigned)entry->index;
        int copy=fcntl(source->fds[index],F_DUPFD_CLOEXEC,0);
        error=copy<0 ? -errno : append_fd(&data,entry,copy,source->origins ? source->origins[index] : NULL);
    }
    md_ipc_binding_release(&binding);
    if (error) { md_received_fds_release(data); return error; }
    plan.first[count]=plan.count;
    *out=plan; *expanded=data; return 0;
}
