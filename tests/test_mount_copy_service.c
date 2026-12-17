#define _GNU_SOURCE
#include "mount_copy_service.h"
#include "fs_worker.h"
#include "event_wait.h"
#include "test_fd_count.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void unexpected_completion(struct md_mount_copy_request *request,int actor,int error) {
    (void)request; (void)actor; (void)error;
    assert(!"stopped worker must not dispatch completions");
}
static unsigned delivered;
static void pause_worker(struct md_fs_worker *worker,struct md_fs_worker_pause *pause) {
    assert(!md_fs_worker_pause_begin(worker,pause));
    /* EVENT_WAIT: submit only after pause acknowledgement. Timeout fails the fixture. */
    int64_t deadline=md_event_now()+5000000000LL;
    while (!md_fs_worker_pause_state(pause)) {
        assert(!md_event_wait_fd(md_fs_worker_fd(worker),POLLIN,deadline));
        assert(!md_fs_worker_dispatch(worker));
    }
    assert(md_fs_worker_pause_state(pause)==1);
}
static void check_completion(struct md_mount_copy_request *request,int actor,int error) {
    struct md_mount_namespace *view=NULL;
    struct md_guest_domain *fs=NULL;
    assert(!error && actor==getpid());
    assert(!md_mount_copy_take(request,&view,&fs) && fs && !view);
    md_domain_release(fs);
    fs=NULL;
    assert(md_mount_copy_take(request,&view,&fs)==-EINVAL && !view && !fs);
    ++delivered;
}
static void root_check(struct md_fs_worker *worker) {
    struct md_fs_worker_pause pause={0};
    pause_worker(worker,&pause);
    struct md_mount_copy_service *service=NULL;
    assert(!md_mount_copy_service_create(worker,check_completion,&service));
    struct md_guest_domain *domain=md_domain_new(); assert(domain);
    struct md_mount_copy_request *request=NULL;
    struct md_mount_namespace *source=md_fs_worker_mounts(worker);
    assert(!md_mount_copy_submit(service,getpid(),source,domain,NULL,0,1,&request));
    md_domain_release(domain);
    struct md_mount_namespace *view=NULL;
    struct md_guest_domain *fs=NULL;
    assert(md_mount_copy_take(request,&view,&fs)==-EINVAL && !view && !fs);
    assert(!md_fs_worker_pause_end(&pause));
    /* EVENT_WAIT: only dispatch transfers the candidate; timeout fails the fixture. */
    int64_t deadline=md_event_now()+5000000000LL;
    delivered=0;
    while (!delivered) {
        assert(!md_event_wait_fd(md_fs_worker_fd(worker),POLLIN,deadline));
        assert(!md_fs_worker_dispatch(worker));
    }
    assert(delivered==1);
    md_mount_copy_service_destroy(service);
}
void md_test_mount_copy_service(const char *store) {
    unsigned before=md_test_open_fds();
    for (unsigned cancel=0;cancel<2;++cancel) {
        char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-mount-copy-%d-%u",getpid(),cancel);
        struct md_fs_worker *worker=NULL;
        assert(!md_fs_worker_start(store,endpoint,NULL,NULL,NULL,NULL,&worker));
        if (!cancel) root_check(worker);
        struct md_fs_worker_pause pause={0};
        pause_worker(worker,&pause);
        struct md_mount_copy_service *service=NULL;
        assert(!md_mount_copy_service_create(worker,unexpected_completion,&service));
        struct md_guest_domain *domain=md_domain_new(); assert(domain);
        struct md_mount_copy_request *requests[8]={0};
        struct md_mount_namespace *source=md_fs_worker_mounts(worker); assert(source);
        for (unsigned i=0;i<8;++i) {
            assert(!(i&1 ? md_mount_join_submit(service,getpid(),source,&requests[i])
                : md_mount_copy_submit(service,getpid(),source,domain,NULL,1,1,&requests[i])));
            if (cancel) md_mount_copy_cancel(&requests[i]);
        }
        assert(!md_fs_worker_stop(worker) && !pause.owner);
        md_mount_copy_service_destroy(service); md_domain_release(domain);
        assert(md_test_open_fds()==before);
    }
    puts("PASS mount work shutdown: copy/join, cancelled and pending requests, no callback or FD leak");
}
