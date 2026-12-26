#define _GNU_SOURCE
#include "fs_control.h"
#include "fs_mount_internal.h"
#include "fs_storage.h"
#include "inode_internal.h"
#include "sealed_manifest.h"
#include "bpf_request.h"
#include "task_registry.h"
#include "cgroup.h"
#include "kmsg_device.h"
#include "test_fd_count.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <unistd.h>

struct oob_fault { int error,hit; };
static _Thread_local struct oob_fault *oob_fault;
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *data,size_t size,int flags) {
    if (oob_fault && (flags&MSG_OOB)) {
        oob_fault->hit=1;
        errno=oob_fault->error;
        if (oob_fault->error!=EOPNOTSUPP) oob_fault=NULL;
        return -1;
    }
    return __real_send(fd,data,size,flags);
}

struct provider { unsigned refs,calls; int error,prepare_error,untyped,require_origin; };
static void *retain(void *context) { struct provider *p=context; ++p->refs; return p; }
static void release(void *context) { struct provider *p=context; assert(p->refs); --p->refs; }
static const struct md_control_file_ops ops={.retain=retain,.release=release};
static int publish(void *context,const struct md_control_file_ops *operations,void *file,
        const struct md_identity *id,int flags,struct md_fs_anchor *origin) {
    (void)id; (void)flags;
    struct provider *p=context;
    assert(!!origin==p->require_origin);
    if (origin) assert(md_fs_anchor_fd(origin)>=0);
    assert(file==p && operations==&ops && p->refs);
    ++p->calls; return p->error;
}
static int prepare(void *context,int fd,int flags,const struct md_identity *id,
        struct md_fs_anchor *origin,struct md_control_file *file) {
    (void)fd; (void)flags; (void)id;
    struct provider *p=context;
    assert(origin && md_fs_anchor_fd(origin)>=0);
    if (!p->untyped) *file=(struct md_control_file){&ops,retain(p)};
    return p->prepare_error;
}
static int metadata(void *context,int fd,struct stat *st) {
    (void)context; return fstat(fd,st) ? -errno : 0;
}
struct capture { struct md_control_file file; int error; };
static int handle_capture(void *context,const struct md_control_file_ops *operations,void *object,
        const struct md_identity *id,int flags,struct md_fs_anchor *origin) {
    struct capture *capture=context;
    assert(!origin && id && flags==(O_RDWR|O_CLOEXEC));
    if (capture->error) return capture->error;
    capture->file=md_control_file_retain((struct md_control_file){operations,object});
    return 0;
}
static void anonymous_handles(void) {
    static const struct md_fs_handle_type types[]={
        {"opaque",S_IFREG,release},{"opaque",S_IFREG,release},{"opaque",0,release},{NULL,0,release}
    };
    struct md_identity id=md_identity_new(123,456);
    unsigned before=md_test_open_fds();
    struct provider object={0};
    struct capture capture={0};
    struct md_fs_output output={.control=handle_capture,.control_context=&capture};
    struct md_fs_result result={.fd=-1};
    assert(md_fs_handle_publish(types,retain(&object),&id,&result,NULL)==-EOPNOTSUPP);
    assert(!object.refs && !capture.file.ops && result.fd==-1);
    assert(md_fs_handle_publish(&types[3],retain(&object),&id,&result,&output)==-EINVAL);
    assert(!object.refs && !capture.file.ops && result.fd==-1);
    capture.error=-ENOSPC;
    assert(md_fs_handle_publish(types,retain(&object),&id,&result,&output)==-ENOSPC);
    assert(!object.refs && !capture.file.ops && result.fd==-1 && md_test_open_fds()==before);
    capture.error=0;
    for (unsigned i=0;i<3;++i) {
        assert(!md_fs_handle_publish(&types[i],retain(&object),&id,&result,&output));
        int fd=result.fd;
        assert(fd>=0 && fcntl(fd,F_GETFD)==FD_CLOEXEC && md_test_open_fds()==before+1);
        int seals=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
        int flags=fcntl(fd,F_GET_SEALS); assert(flags>=0 && (flags&seals)==seals);
        size_t size; char byte;
        assert(md_sealed_manifest_read(fd,&byte,sizeof(byte),&size,NULL)==-EPROTO);
        struct md_control_file file=md_control_file_retain(capture.file);
        md_control_file_release(capture.file);
        assert(!close(fd) && object.refs==1);
        for (unsigned j=0;j<3;++j)
            assert(md_fs_handle_object(file,&types[j])==(i==j ? &object : NULL));
        assert(!md_fs_handle_object((struct md_control_file){&ops,&object},types));
        struct stat st;
        assert(!file.ops->stat(file.context,&st) && st.st_mode==(types[i].kind|0600));
        assert(st.st_uid==123 && st.st_gid==456 && !st.st_size && file.ops->nonseekable);
        assert(!file.ops->access(file.context,&id,R_OK|W_OK));
        assert(file.ops->access(file.context,&id,X_OK)==-EACCES);
        assert(file.ops->read(file.context,NULL,&byte,1,0)==-EINVAL);
        assert(file.ops->write(file.context,NULL,&byte,1,0)==-EINVAL);
        md_control_file_release(file);
        assert(!object.refs && md_test_open_fds()==before);
    }
    md_identity_release(&id);
}
static void journal_wakeups(void) {
    struct md_control_file node;
    assert(!md_kmsg_device_node(&node));
    const struct md_control_file_ops *ops=node.ops;
    void *reader=ops->open(node.context,NULL,O_RDONLY);
    void *writer=ops->open(node.context,NULL,O_WRONLY);
    assert(reader && writer);
    md_control_file_release(node);

    int wake=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    struct md_control_actor actor={.status_flags=O_NONBLOCK};
    assert(wake>=0 && !md_resource_wakeup_create(wake,&actor.wakeup));
    uint64_t count;
    char data[128];
    assert(ops->read(reader,&actor,data,sizeof(data),0)==-EAGAIN);
    assert(ops->write(writer,NULL,"a",1,0)==1);
    assert(read(wake,&count,sizeof(count))==-1 && errno==EAGAIN);
    /* A first poll after publication must see the backlog. */
    int event=-1;
    assert(!ops->poll_descriptor(reader,&event) && event>=0);
    struct pollfd fd={.fd=event,.events=POLLIN};
    assert(poll(&fd,1,0)==1 && fd.revents==POLLIN);
    assert(ops->read(reader,&actor,data,sizeof(data),0)>0 && !poll(&fd,1,0));

    actor.status_flags=0;
    assert(ops->read(reader,&actor,data,sizeof(data),0)==-EAGAIN);
    assert(ops->write(writer,NULL,"b",1,0)==1 && ops->write(writer,NULL,"c",1,0)==1);
    assert(read(wake,&count,sizeof(count))==sizeof(count) && count==1);
    assert(ops->read(reader,&actor,data,sizeof(data),0)>0 && poll(&fd,1,0)==1);
    assert(ops->read(reader,&actor,data,sizeof(data),0)>0 && !poll(&fd,1,0));
    assert(ops->read(reader,&actor,data,sizeof(data),0)==-EAGAIN);
    assert(!ops->seek(reader,NULL,0,SEEK_SET,NULL));
    assert(read(wake,&count,sizeof(count))==sizeof(count) && count==1);
    assert(poll(&fd,1,0)==1 && !ops->seek(reader,NULL,0,SEEK_END,NULL) && !poll(&fd,1,0));
    md_resource_wakeup_release(actor.wakeup);
    ops->release(reader);
    assert(ops->write(writer,NULL,"d",1,0)==1 && !close(wake));
    ops->release(writer);
}
static void bpf_handles(struct md_filesystem *fs) {
    struct md_task_snapshot task={.identity=md_identity_new(0,0),.cgroup=md_cgroup_member_new()};
    assert(task.cgroup);
    const struct md_identity *saved=fs->store->identity;
    fs->actor=&task; fs->store->identity=&task.identity;
    struct capture capture={0};
    struct md_bpf_info info;
    struct md_fs_output output={.control=handle_capture,.control_context=&capture,
        .data=&info,.capacity=sizeof(info)};
    struct md_fs_result result;
    struct md_bpf_request map={.type=BPF_MAP_TYPE_HASH,.key_size=4,.value_size=8,.count=1};
    struct md_fs_request open={.operation=MD_FS_BPF,.flags=O_RDWR|O_CLOEXEC,
        .mode=BPF_MAP_CREATE,.value=&map,.value_size=sizeof(map)};
    md_fs_bpf(fs,&open,&result,&output);
    assert(!result.error && result.fd>=0 && !close(result.fd));
    struct md_bpf_request empty={0};
    struct md_fs_request query={.operation=MD_FS_BPF,.mode=BPF_OBJ_GET_INFO_BY_FD,
        .control=capture.file,.value=&empty,.value_size=sizeof(empty),.capacity=sizeof(info)};
    md_fs_bpf(fs,&query,&result,&output);
    assert(!result.error && info.kind==MD_BPF_INFO_MAP && info.value.map.id);
    uint32_t id=info.value.map.id;
    struct { struct md_bpf_request request; struct bpf_insn code[5]; } load={
        .request={.type=BPF_PROG_TYPE_CGROUP_DEVICE,.count=2},
        .code={{.code=BPF_LD|BPF_IMM|BPF_DW,.src_reg=BPF_PSEUDO_MAP_FD,.imm=(int)id},
            {0},{.code=BPF_LD|BPF_IMM|BPF_DW,.src_reg=BPF_PSEUDO_MAP_FD,.imm=(int)id+1},
            {0},{.code=BPF_JMP|BPF_EXIT}}};
    open.mode=BPF_PROG_LOAD; open.value=&load; open.value_size=sizeof(load.request)+2*sizeof(*load.code);
    md_fs_bpf(fs,&open,&result,&output);
    assert(result.error==-EINVAL && result.fd==-1);
    load.request.count=5; open.value_size=sizeof(load);
    md_fs_bpf(fs,&open,&result,&output);
    assert(result.error==-EBADF && result.fd==-1);
    load.code[2].imm=(int)id;
    capture.error=-ENOSPC;
    md_fs_bpf(fs,&open,&result,&output);
    assert(result.error==-ENOSPC && result.fd==-1);
    capture.error=0;
    md_fs_bpf(fs,&open,&result,&output);
    assert(!result.error && result.fd>=0 && !close(result.fd));
    md_control_file_release(query.control);
    query.control=capture.file;
    md_fs_bpf(fs,&query,&result,&output);
    assert(!result.error && info.kind==MD_BPF_INFO_PROGRAM
        && info.value.program.nr_map_ids==1 && info.maps[0]==id);
    map=(struct md_bpf_request){.id=id};
    open.mode=BPF_MAP_GET_FD_BY_ID; open.value=&map; open.value_size=sizeof(map);
    md_fs_bpf(fs,&open,&result,&output);
    assert(!result.error && result.fd>=0 && !close(result.fd));
    md_control_file_release(capture.file);
    md_control_file_release(query.control);
    md_fs_bpf(fs,&open,&result,&output);
    assert(result.error==-ENOENT && result.fd==-1);
    fs->actor=NULL; fs->store->identity=saved;
    md_identity_release(&task.identity); md_cgroup_member_release(task.cgroup);
}
struct table_work {
    struct md_control_pending pending;
    struct md_control_fs_operation operation;
    struct md_filesystem *fs;
    long result;
    int done, disposed;
};
static long table_work_resume(struct md_control_pending *pending,void *out,size_t size) {
    (void)out; (void)size;
    struct table_work *w=(void *)pending;
    return w->done ? w->result : MD_OPERATION_PENDING;
}
static void table_work_dispose(struct md_control_pending *pending) {
    struct table_work *w=(void *)pending;
    assert(!w->disposed); w->disposed=1;
    w->operation.destroy(w->operation.context);
}
static long table_submit(void *context,const struct md_control_actor *actor,
        struct md_control_fs_operation operation,struct md_control_pending **pending) {
    (void)actor;
    struct table_work *w=context;
    assert(!w->operation.run || w->disposed);
    w->operation=operation; w->done=w->disposed=0;
    w->pending=(struct md_control_pending){.resume=table_work_resume,.dispose=table_work_dispose};
    *pending=&w->pending; return MD_OPERATION_PENDING;
}
static void table_work_run(struct table_work *w) {
    struct md_fs_context context={.filesystem=w->fs};
    struct md_fs_continuation *pending=NULL;
    w->result=w->operation.run(w->operation.context,&context,&pending);
    assert(!pending); w->done=1;
}
static int table_capture(void *out,const struct md_control_file_ops *ops,void *data,
        const struct md_identity *identity,int flags,struct md_fs_anchor *origin) {
    (void)identity; (void)flags; (void)origin;
    *(struct md_control_file *)out=(struct md_control_file){ops,ops->retain(data)}; return 0;
}
static int table_watch(int fd,unsigned events) {
    int ep=epoll_create1(EPOLL_CLOEXEC); assert(ep>=0);
    struct epoll_event event={.events=events,.data.fd=fd};
    assert(!epoll_ctl(ep,EPOLL_CTL_ADD,fd,&event));
    return ep;
}
static void table_event(int ep,int fd,unsigned events) {
    struct epoll_event event;
    assert(epoll_wait(ep,&event,1,0)==!!events);
    if (events) assert(event.data.fd==fd && event.events==events);
}
static void table_edge(int outer,int inner,int fd) {
    table_event(outer,inner,EPOLLIN);
    table_event(inner,fd,EPOLLIN);
    table_event(outer,inner,0);
    table_event(inner,fd,0);
}
static void table_priority(int fd,int priority,int ready) {
    struct pollfd events[]={{fd,POLLIN,0},{fd,POLLPRI,0}};
    assert(poll(events,2,0)==1+ready);
    assert(events[0].revents==POLLIN && events[1].revents==(ready ? POLLPRI : 0));
    table_event(priority,fd,ready ? EPOLLPRI : 0);
}
static int table_read_open(struct md_filesystem *fs,int without_oob,struct md_control_file *file) {
    struct md_fs_request q={.operation=MD_FS_MOUNT_TABLE,.directory={-1,-1},.flags=O_RDONLY,.mode=1};
    struct md_fs_result r;
    struct oob_fault fault={.error=EOPNOTSUPP};
    oob_fault=without_oob ? &fault : NULL;
    md_fs_execute(fs,&q,&r,&(struct md_fs_output){.control=table_capture,.control_context=file});
    oob_fault=NULL;
    assert(fault.hit==without_oob);
    assert(!r.error && r.fd>=0 && file->ops);
    return r.fd;
}
static int table_notify_error(struct md_filesystem *fs,int error) {
    struct oob_fault fault={.error=error};
    oob_fault=&fault;
    md_fs_mount_table_changed(fs);
    oob_fault=NULL;
    return fault.hit;
}
static void mount_table_errors(struct md_filesystem *fs) {
    unsigned before=md_test_open_fds();
    struct md_control_file file={0};
    int fd=table_read_open(fs,0,&file);
    int priority=table_watch(fd,EPOLLPRI);
    struct table_work work={.fs=fs};
    struct md_control_actor actor={.filesystem=&work,.submit=table_submit};
    struct md_control_pending *pending=NULL;
    char byte;
    table_priority(fd,priority,0);
    /* A packet carrier sends no OOB notification, even if open probed OOB. */
    int oob=table_notify_error(fs,EINTR);
    table_priority(fd,priority,1);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,&byte,1,0,&pending)==MD_OPERATION_PENDING);
    table_work_run(&work);
    assert(pending->resume(pending,&byte,1)==1);
    pending->dispose(pending); pending=NULL;
    table_priority(fd,priority,0);
    if (oob) {
        assert(table_notify_error(fs,EIO));
        for (unsigned i=0;i<3;++i) {
            /* A terminal carrier need not attempt another send. */
            if (i==1) table_notify_error(fs,EIO);
            if (i==2) md_fs_mount_table_changed(fs);
            struct epoll_event event;
            assert(epoll_wait(priority,&event,1,0)==1 && event.data.fd==fd && (event.events&EPOLLHUP));
            assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,&byte,1,0,&pending)==-EIO && !pending);
        }
    }
    close(priority); close(fd); md_control_file_release(file);
    assert(md_test_open_fds()==before);
    if (oob) puts("PASS mount table OOB notifications: EINTR retry, persistent HUP/EIO and FD cleanup");
    else puts("PASS mount table notification and FD cleanup without OOB sends");
}
static void mount_table_round(struct md_filesystem *fs,int without_oob) {
    struct md_control_file file={0};
    int fd=table_read_open(fs,without_oob,&file);
    /* libmount drains the initial edge before the outer loop watches it. */
    int inner=table_watch(fd,EPOLLIN|EPOLLET);
    table_event(inner,fd,EPOLLIN);
    table_event(inner,fd,0);
    int outer=table_watch(inner,EPOLLIN);
    int priority=table_watch(fd,EPOLLPRI);
    table_event(outer,inner,0);
    table_priority(fd,priority,0);
    char before[65536],after[65536];
    struct md_control_pending *pending=NULL;
    struct table_work work={.fs=fs};
    struct md_control_actor actor={.filesystem=&work,.submit=table_submit};
    long size=file.ops->io(file.context,&actor,MD_CONTROL_READ,before,sizeof(before)-1,0,&pending);
    assert(size>1 && !pending); before[size]=0;
    assert(!strstr(before," /table-alias "));
    struct md_fs_result r;
    struct md_fs_request q={.operation=MD_FS_MOUNT,.directory={-1,-1},
        .path={"/table-alias","/file"},.mode=MD_FS_MOUNT_BIND,.flags=MS_BIND};
    md_fs_execute(fs,&q,&r,NULL);
    if (r.error) fprintf(stderr,"table fixture bind: %d\n",r.error);
    assert(!r.error);
    table_edge(outer,inner,fd);
    table_priority(fd,priority,1);
    struct md_inode_statistics statistics={0}; md_inode_measure(fs->store,&statistics);
    for (unsigned i=0;i<64;++i) md_fs_mount_table_changed(fs);
    assert(!statistics.prepare.calls && !statistics.step.calls);
    md_inode_measure(fs->store,NULL);
    table_edge(outer,inner,fd);
    table_priority(fd,priority,1);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),1,&pending)==size-1);
    assert(!pending && !memcmp(after,before+1,(size_t)size-1));
    table_priority(fd,priority,1);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),0,&pending)==MD_OPERATION_PENDING);
    assert(pending && pending->interruption==MD_CONTROL_PREPARATION && !work.done);
    assert(pending->resume(pending,after,sizeof(after))==MD_OPERATION_PENDING);
    table_work_run(&work);
    table_priority(fd,priority,1);
    size=pending->resume(pending,after,sizeof(after)-1);
    assert(size>0); after[size]=0;
    assert(strstr(after," /table-alias "));
    pending->dispose(pending); pending=NULL;
    table_priority(fd,priority,0);
    table_event(outer,inner,0);
    q=(struct md_fs_request){.operation=MD_FS_MOUNT,.mode=MD_FS_MOUNT_UMOUNT,
        .directory={-1,-1},.path={"/table-alias",NULL}};
    md_fs_execute(fs,&q,&r,NULL); assert(!r.error);
    table_edge(outer,inner,fd);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),0,&pending)==MD_OPERATION_PENDING);
    pending->dispose(pending); pending=NULL;
    table_priority(fd,priority,1);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),0,&pending)==MD_OPERATION_PENDING);
    table_work_run(&work);
    pending->dispose(pending); pending=NULL;
    table_priority(fd,priority,1);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),0,&pending)==MD_OPERATION_PENDING);
    table_work_run(&work);
    /* A later change stays signalled even when an older read completes. */
    md_fs_mount_table_changed(fs);
    size=pending->resume(pending,after,sizeof(after)-1);
    assert(size>0); after[size]=0; assert(!strstr(after," /table-alias "));
    pending->dispose(pending); pending=NULL;
    table_edge(outer,inner,fd);
    table_priority(fd,priority,1);
    /* Only the fresh retry can acknowledge the outstanding change. */
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),0,&pending)==MD_OPERATION_PENDING);
    table_work_run(&work);
    assert(pending->resume(pending,after,sizeof(after))>0);
    pending->dispose(pending); pending=NULL;
    table_priority(fd,priority,0);
    table_event(outer,inner,0);
    md_fs_mount_table_changed(fs);
    table_edge(outer,inner,fd);
    table_priority(fd,priority,1);
    close(priority); close(outer); close(inner);
    assert(file.ops->io(file.context,&actor,MD_CONTROL_READ,after,sizeof(after),0,&pending)==MD_OPERATION_PENDING);
    md_control_file_release(file); close(fd);
    table_work_run(&work);
    assert(pending->resume(pending,after,sizeof(after))>0);
    pending->dispose(pending);
}
static void mount_table_reads(struct md_filesystem *fs) {
    struct md_identity root=md_identity_new(0,0);
    const struct md_identity *identity=fs->store->identity; fs->store->identity=&root;
    struct md_fs_storage_cache cache={0}; fs->storage=&cache;
    assert(!md_fs_mounts_open(fs,NULL,0));
    int target=md_inode_open(fs->store,-1,"/table-alias",O_CREAT|O_RDWR,0600); assert(target>=0); close(target);
    mount_table_round(fs,0);
    mount_table_round(fs,1);
    mount_table_errors(fs);
    md_fs_mounts_close(fs); md_fs_storage_close(&cache); fs->storage=NULL;
    fs->store->identity=identity; md_identity_release(&root);
    puts("PASS mount table reads: lazy refresh, no notification queries, stable partial snapshot, cancellation and retained OFD");
    puts("PASS mount table readiness: nested edges and persistent priority with default and forced no-OOB opens");
}
void test_fs_control(const char *base) {
    anonymous_handles();
    char path[PATH_MAX]; snprintf(path,sizeof(path),"%s/control-store",base);
    struct md_inode_store *store=NULL; assert(!md_inode_store_open(path,1,&store));
    struct md_filesystem fs={.store=store};
    int fd=md_inode_open(store,-1,"/file",O_CREAT|O_RDWR,0600); assert(fd>=0);
    assert(write(fd,"preserved",9)==9);
    struct provider provider={.refs=1};
    const struct md_fs_control_source source={&provider,metadata,prepare,0x1234};
    struct md_fs_anchor *origin=NULL;
    struct md_fs_output output={.origin=&origin,.control=publish,.control_context=&provider};
    unsigned before=md_test_open_fds();
    for (unsigned i=0;i<24;++i) {
        for (unsigned mode=0;mode<6;++mode) {
            provider.require_origin=1;
            struct md_fs_result out={.fd=-1};
            provider.error=mode==1 ? -EACCES : 0;
            provider.prepare_error=mode==2 ? -EIO : 0;
            provider.untyped=mode==5;
            unsigned calls=provider.calls;
            int flags=O_RDWR|O_TRUNC|(mode==4 ? O_DIRECTORY : 0);
            struct md_fs_request q={.operation=MD_FS_OPEN,.flags=(unsigned)flags};
            assert(md_fs_control_operation(&fs,NULL,NULL,fd,&source,&q,&out,mode==3 ? NULL : &output));
            int error=out.error;
            if (mode>=1 && mode<=4) {
                assert(error==(mode==1 ? -EACCES : mode==2 ? -EIO : mode==3 ? -EOPNOTSUPP : -ENOTDIR));
                assert(out.fd==-1 && !origin);
                assert(out.requires_control==(mode==3));
            } else {
                assert(!error && out.fd>=0 && origin);
                char contents[16]={0}; assert(read(out.fd,contents,sizeof(contents))==9);
                assert(!strcmp(contents,"preserved"));
                assert(fcntl(out.fd,F_GETFD)==FD_CLOEXEC);
                close(out.fd); md_fs_anchor_release(origin); origin=NULL;
            }
            assert(provider.refs==1 && provider.calls==calls+(mode==0 || mode==1));
            assert(md_test_open_fds()==before);
        }
        struct md_fs_result out={.fd=-1};
        provider.require_origin=0;
        unsigned calls=provider.calls;
        assert(md_fs_control_publish(-EMFILE,(struct md_control_file){&ops,&provider},NULL,
            NULL,O_RDONLY,&out,&output)==-EMFILE);
        assert(provider.calls==calls && out.fd==-1 && !origin);
        int carrier=fcntl(fd,F_DUPFD_CLOEXEC,3); assert(carrier>=0);
        assert(md_fs_control_publish(carrier,(struct md_control_file){&ops,&provider},NULL,
            NULL,O_RDONLY,&out,NULL)==-EOPNOTSUPP);
        assert(fcntl(carrier,F_GETFD)==-1 && errno==EBADF);
        assert(md_test_open_fds()==before);
        for (unsigned fail=0;fail<2;++fail) {
            out=(struct md_fs_result){.fd=-1};
            provider.error=fail ? -ENOSPC : 0;
            carrier=fcntl(fd,F_DUPFD_CLOEXEC,3); assert(carrier>=0);
            assert(md_fs_control_publish(carrier,(struct md_control_file){&ops,&provider},NULL,
                NULL,O_RDWR,&out,&output)==provider.error);
            assert(!origin && provider.refs==1);
            if (fail) assert(out.fd==-1 && fcntl(carrier,F_GETFD)==-1 && errno==EBADF);
            else { assert(out.fd==carrier); close(out.fd); }
            assert(md_test_open_fds()==before);
        }
    }
    struct md_view_mount mount={.id=37};
    struct md_fs_request q={.operation=MD_FS_STAT};
    struct md_fs_result out={.fd=-1};
    assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL));
    assert(!out.error && out.info.mount_id==37 && out.info.size==9);
    q.operation=MD_FS_ACCESS; q.flags=~0U;
    assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL) && out.error==-EINVAL);
    mount.policy.local|=MD_MOUNT_READONLY; q.flags=0; q.mode=W_OK;
    assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL) && out.error==-EROFS);
    /* A mount can deny a write by itself. Without an actor no DAC check
     * or typed callback can authorize access, even with AT_EACCESS. */
    assert(!store->identity);
    for (unsigned i=0;i<2;++i) {
        q.flags=i ? MD_AT_EACCESS : 0;
        q.mode=R_OK;
        out=(struct md_fs_result){.fd=-1};
        assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL) && out.error==-EINVAL);
        assert(md_fs_control_access((struct md_control_file){&ops,&provider},&mount,NULL,&q)==-EINVAL);
        q.mode=W_OK|8;
        out=(struct md_fs_result){.fd=-1};
        assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL) && out.error==-EINVAL);
    }
    struct stat attr={.st_mode=S_IFREG|0600,.st_uid=123,.st_gid=456};
    struct md_identity actor=md_identity_new(1000,1000);
    q.mode=W_OK;
    assert(md_view_access_attributes(&mount,&attr,&actor,&q)==-EACCES);
    attr.st_uid=actor.uid.fs;
    assert(md_view_access_attributes(&mount,&attr,&actor,&q)==-EROFS);
    attr.st_mode=S_IFIFO|0600;
    assert(!md_view_access_attributes(&mount,&attr,&actor,&q));
    assert(md_view_access_attributes(&mount,&attr,NULL,&q)==-EINVAL);
    md_identity_release(&actor);
    q.operation=MD_FS_OPEN; q.flags=O_RDWR;
    assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL) && out.error==-EROFS);
    q.flags=O_CREAT|O_EXCL;
    assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL) && out.error==-EEXIST);
    q.operation=MD_FS_STATFS;
    struct md_fs_statfs statfs={0}; struct md_fs_output stats={.data=&statfs,.capacity=sizeof(statfs)};
    out=(struct md_fs_result){.fd=-1};
    assert(md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,&stats));
    assert(!out.error && statfs.type==source.filesystem && !statfs.blocks && !statfs.files);
    q.operation=MD_FS_UNLINK;
    assert(!md_fs_control_operation(&fs,NULL,&mount,fd,&source,&q,&out,NULL));
    assert(md_test_open_fds()==before);
    journal_wakeups();
    assert(md_test_open_fds()==before);
    bpf_handles(&fs);
    assert(md_test_open_fds()==before);
    mount_table_reads(&fs);
    close(fd); md_inode_store_close(store);
    puts("PASS virtual file publication: prepare/reopen/host failures, carrier ownership and exact FD cleanup");
}
