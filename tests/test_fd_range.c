#define _GNU_SOURCE
#include "adapter_buffer.h"
#include "fd_range.h"
#include "fd_client.h"
#include "fd_table_observation.h"
#include "kernel_clone.h"
#include "raw.h"
#include "task_descriptor.h"
#include "task_status.h"
#include "test_fd_capacity.h"
#include "test_private_files.h"
#include "test_range_peer.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static struct md_fd_range_page page;
static unsigned first,last,pages,leases,error_page=2;
static int denied=-1,command,read_error,deny_detach,deny_allocation,deny_select;
static int take_error,close_error,late_close;
static unsigned close_calls,range_splits,file_splits;
static unsigned allocations;
static unsigned interrupt_probes;
static int interrupt_restore=-1;
static int observed_fd=-1;
static int reuse_closed=-1;
static unsigned observations;
static int only_poll=-1;
static int shared;
static int grant_turn,turn,turns,fill=-1;
static int split_slot=-1,split_done,split_retry;
static int observer_reply;
static unsigned observed_slots,capacity_queries;
static struct md_fd_range_archive *archive;
static unsigned archived_pages,archive_reads,deny_page,deny_load;
static int interrupt_reload;
static struct range_peer *resolving;
static int pending_fd,pending_client,pending_receipt[2];
static int resolving_stage;
static unsigned set_attempts;

struct split_probe { int go[2],done[2],kept,drop; };
static void exchange_byte(int fd,int send) {
    char token='x';
    ssize_t n;
    do n=send ? write(fd,&token,1) : read(fd,&token,1); while (n<0 && errno==EINTR);
    assert(n==1 && token=='x');
}
static int split_files(void *arg) {
    struct split_probe *p=arg;
    exchange_byte(p->go[0],0);
    assert(!md_test_private_fd_table());
    assert(!close(p->drop));
    exchange_byte(p->done[1],1);
    exchange_byte(p->go[0],0);
    assert(fcntl(p->kept,F_GETFD)==FD_CLOEXEC);
    assert(fcntl(p->drop,F_GETFD)==-1 && errno==EBADF);
    return 0;
}
static void observe_split(int first_fd,int last_fd) {
    struct split_probe p;
    int kept=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,last_fd+1);
    assert(kept>last_fd);
    p.kept=kept;
    p.drop=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,kept+1);
    assert(p.drop>kept && !pipe2(p.go,O_CLOEXEC) && !pipe2(p.done,O_CLOEXEC));
    void *stack=malloc(65536); assert(stack);
    pid_t child=md_test_clone(split_files,(char *)stack+65536,CLONE_FILES|SIGCHLD,&p);
    assert(child>0);
    struct md_fd_range_page out;
    struct md_fd_range_reader reader={0};
    assert(!md_fd_range_reader_read(&reader,child,first_fd,p.drop,0,&out) && out.next && out.count);
    int observed=reader.directory;
    int previous=out.numbers[out.count-1];
    int64_t cursor=out.next;
    /* EVENT_WAIT: the target has detached and removed its marker; its old
     * table remains live in this process. The fixture runner bounds the wait. */
    exchange_byte(p.go[1],1); exchange_byte(p.done[0],0);
    assert(!close(kept) && fcntl(p.drop,F_GETFD)==FD_CLOEXEC);
    /* Hold one real right in flight. The directory cursor already exists:
     * continuing it must not require the reader to send another right. */
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))]={0};
    struct iovec byte={(void *)"x",1};
    struct msghdr message={.msg_iov=&byte,.msg_iovlen=1,
        .msg_control=control,.msg_controllen=sizeof(control)};
    struct cmsghdr *right=CMSG_FIRSTHDR(&message);
    *right=(struct cmsghdr){.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS,.cmsg_len=CMSG_LEN(sizeof(int))};
    memcpy(CMSG_DATA(right),&p.drop,sizeof(p.drop));
    assert(sendmsg(pair[0],&message,MSG_NOSIGNAL)==1);
    struct rlimit original,full;
    assert(!getrlimit(RLIMIT_NOFILE,&original)); full=original; full.rlim_cur=0;
    assert(!setrlimit(RLIMIT_NOFILE,&full));
    out=(struct md_fd_range_page){0};
    int result=md_fd_range_reader_read(&reader,child,first_fd,p.drop,cursor,&out);
    assert(!reader.actor && fcntl(observed,F_GETFD)<0 && errno==EBADF);
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    assert(!close(pair[0]) && !close(pair[1]));
    if (result || out.next || !out.count || out.numbers[out.count-1]!=kept) {
        /* Compare a fresh view of just the markers while the child still
         * holds its private table. It cannot replace the original result. */
        struct md_fd_range_page fresh={0};
        int check=md_fd_range_reader_read(&reader,child,kept,p.drop,0,&fresh);
        md_fd_range_reader_close(&reader);
        fprintf(stderr,"continued FD range after split: pid=%d dir=%d previous=%d cursor=%lld "
            "kept=%d drop=%d result=%d next=%lld count=%u last=%d fresh=%d count=%u last=%d\n",
            child,observed,previous,(long long)cursor,kept,p.drop,result,(long long)out.next,
            out.count,out.count ? out.numbers[out.count-1] : -1,
            check,fresh.count,fresh.count ? fresh.numbers[fresh.count-1] : -1);
    }
    exchange_byte(p.go[1],1);
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    free(stack);
    assert(!close(p.drop) && !close(p.go[0]) && !close(p.go[1]) && !close(p.done[0]) && !close(p.done[1]));
    assert(!result && !out.next && out.count && out.numbers[out.count-1]==kept);
}

static struct md_fd_range_reader range;
static void protected_directory(unsigned low,unsigned high) {
    struct { int result; unsigned slots; } observation;
    int ready[2],done[2]; assert(!pipe(ready) && !pipe(done));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!prctl(PR_SET_DUMPABLE,0));
        assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){0,0}));
        exchange_byte(ready[1],1);
        assert(read(done[0],&observation,sizeof(observation))==(ssize_t)sizeof(observation));
        observer_reply=observation.result;
        observed_slots=observation.slots;
        if (observer_reply==MD_FD_RANGE_NO_DIRECTORY) {
            assert(!fcntl((int)low,F_GETFD) && !fcntl((int)high,F_GETFD));
            if (observed_slots) { assert(observed_slots>high); deny_select=EACCES; }
            assert(!md_guest_range_mark(low,high,0) && !leases);
            assert(fcntl((int)low,F_GETFD)==FD_CLOEXEC && fcntl((int)high,F_GETFD)==FD_CLOEXEC);
        }
        _exit(0);
    }
    /* EVENT_WAIT: the child changed dumpability and keeps its table alive. */
    exchange_byte(ready[0],0);
    int control=md_task_descriptor_directory(child,O_RDONLY);
    if (control>=0) {
        char bytes[512];
        long n=syscall(SYS_getdents64,control,bytes,sizeof(bytes));
        int error=n<0 ? -errno : 0;
        assert(!close(control)); control=error;
    }
    struct md_fd_range_reader reader={0};
    struct md_fd_range_page out;
    int result=md_fd_range_reader_read(&reader,child,low,high,0,&out);
    md_fd_range_reader_close(&reader);
    long capacity=md_task_fd_capacity(child);
    observation.result=result; observation.slots=capacity>0 ? (unsigned)capacity : 0;
    assert(write(done[1],&observation,sizeof(observation))==(ssize_t)sizeof(observation));
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!close(ready[0]) && !close(ready[1]) && !close(done[0]) && !close(done[1]));
    fprintf(stderr,"OBS live private FD directory: native=%d range=%d capacity=%ld\n",control,result,capacity);
    assert(control==0 || control==-EACCES || control==-EPERM || control==-ENOENT);
    assert(result==(control ? MD_FD_RANGE_NO_DIRECTORY : 0));
    assert(!fcntl((int)low,F_GETFD) && !fcntl((int)high,F_GETFD));
}
static void cancel_pages(unsigned low,unsigned high) {
    struct md_fd_range_reader reader={0};
    struct md_fd_range_page out;
    pid_t actor=getpid();
    for (unsigned i=0;i<3;++i) {
        assert(!md_fd_range_reader_read(&reader,actor,low,high,0,&out) && out.next>0);
        int held=reader.directory;
        if (!i) md_fd_range_reader_close(&reader);
        else assert(md_fd_range_reader_read(&reader,actor+(i==1),low,high,i==1 ? out.next : 0,&out)==-EPROTO);
        assert(!reader.actor && fcntl(held,F_GETFD)<0 && errno==EBADF);
        md_fd_range_reader_close(&reader);
    }
}
long md_fd_control(unsigned op,uint64_t id,long a,long b) {
    assert(!id && !b);
    if (op==MD_FD_MARK_PENDING) {
        assert(turn && a>=first && a<=last);
        if (resolving && resolving_stage) {
            assert(a==pending_fd);
            range_peer_finish(resolving,pending_client,pending_receipt);
            resolving=NULL;
            if (resolving_stage==2) return 0; /* Another attempt is still live. */
        }
        return -EOPNOTSUPP; /* The fixture's raw accept has no receipt. */
    }
    assert(!a || (op==MD_FD_RELEASE && a==1));
    if (op==MD_FD_USE) {
        assert(!turn && leases);
        if (!grant_turn) return -EOPNOTSUPP;
        turn=1; ++turns;
    } else {
        assert(op==MD_FD_RELEASE && turn && (split_slot>=0 || !leases));
        turn=0;
    }
    return 0;
}
long md_adapter_buffer_release(void) {
    assert(leases--==1);
    md_fd_range_archive_release(&archive);
    md_fd_range_reader_close(&range);
    return 0;
}
long md_guest_buffer_control(unsigned op,unsigned long cursor,unsigned long extra) {
    if (op==MD_BUFFER_FD_CAPACITY) {
        assert(!cursor && !extra && leases<=1); ++capacity_queries;
        return observed_slots ? (long)observed_slots : -EACCES;
    }
    assert(leases==1 && op==MD_BUFFER_FD_RANGE);
    if (extra==MD_RANGE_APPEND || extra==MD_RANGE_LOAD) {
        if (extra==MD_RANGE_APPEND && ++archived_pages==deny_page) return -ENOMEM;
        if (extra==MD_RANGE_LOAD && ++archive_reads==deny_load) {
            memset(page.numbers,0xff,sizeof(page.numbers));
            interrupt_reload=1;
            return -EIO;
        }
        if (extra==MD_RANGE_LOAD && interrupt_reload) {
            interrupt_reload=0;
            return -EINTR;
        }
        return md_fd_range_archive_page(&archive,(unsigned)extra,cursor,first,last,&page);
    }
    assert(!extra);
    page.slots=observed_slots;
    if (observer_reply) return observer_reply;
    if (shared && !(turn && split_slot>=0)) return MD_FD_RANGE_SHARED;
    if (++pages==error_page && read_error) {
        if (reuse_closed>=0) {
            assert(fcntl(reuse_closed,F_GETFD)==-1 && errno==EBADF);
            assert(dup3(STDERR_FILENO,reuse_closed,0)==reuse_closed);
        }
        return read_error;
    }
    return md_fd_range_reader_read(&range,getpid(),first,last,(int64_t)cursor,&page);
}
long md_adapter_buffer_take(void) {
    assert(!leases);
    if (take_error) return -take_error;
    leases=1; pages=0;
    return (long)&page;
}
struct md_adapter_input md_adapter_buffer_begin(unsigned op,unsigned long cursor,unsigned long second) {
    assert(!cursor && !second);
    long address=md_adapter_buffer_take();
    if (address<0) return (struct md_adapter_input){.value=address};
    return (struct md_adapter_input){md_guest_buffer_control(op,cursor,0),&page};
}
long __real_md_raw(long,long,long,long,long,long,long);
long __wrap_md_raw(long nr,long a,long b,long c,long d,long e,long f) {
    if (grant_turn && nr==SYS_fcntl) {
        assert(turn || split_done);
        if (fill>=0 && a==last && b==F_GETFD) {
            assert(dup3(STDERR_FILENO,fill,0)==fill);
            fill=-1;
        }
    }
    if (resolving && !resolving_stage && nr==SYS_fcntl && a==pending_fd && b==F_SETFD && ++set_attempts==2) {
        /* The mark observed the real reservation. Finish accept before its
         * next F_SETFD so both possible transitions are deterministic. */
        range_peer_finish(resolving,pending_client,pending_receipt);
        resolving=NULL;
    }
    if (nr==SYS_fcntl && a==observed_fd && b==F_GETFD) ++observations;
    if (nr==SYS_fcntl && a==interrupt_restore && b==F_SETFD && !c) {
        assert(fcntl((int)a,F_GETFD)==FD_CLOEXEC);
        interrupt_restore=-1;
        return -EINTR;
    }
    if (nr==SYS_fcntl && a==denied && b==command) return -EACCES;
    if (nr==SYS_close && a==denied && close_error) {
        assert(!close_calls++);
        if (late_close) {
            assert(!__real_md_raw(nr,a,b,c,d,e,f));
            assert(dup3(STDERR_FILENO,(int)a,0)==a);
        }
        return -close_error;
    }
    if (deny_detach && (nr==SYS_close_range || nr==SYS_unshare)) {
        if (nr==SYS_close_range) ++range_splits;
        else { assert(a==CLONE_FILES); ++file_splits; }
        return -EPERM;
    }
    if (split_slot>=0 && (nr==SYS_close_range || nr==SYS_unshare)) {
        assert(turn && !split_done);
        if (nr==SYS_close_range) {
            assert(!split_retry && a==UINT_MAX && b==UINT_MAX && c==CLOSE_RANGE_UNSHARE);
            /* Publish once between enumeration and copy, including when
             * ENOSYS sends the actual split through unshare(CLONE_FILES). */
            assert(dup3(STDERR_FILENO,split_slot,0)==split_slot);
        } else assert(split_retry && a==CLONE_FILES);
        long result=__real_md_raw(nr,a,b,c,d,e,f);
        split_retry=nr==SYS_close_range && result==-ENOSYS;
        if (!result) { split_done=1; shared=0; }
        return result;
    }
    if (nr==SYS_pselect6 && interrupt_probes) {
        --interrupt_probes;
        return -EINTR;
    }
    if (nr==SYS_pselect6 && deny_select) return -deny_select;
    if (nr==SYS_pselect6 && only_poll>=0) {
        assert(!b && !c && d);
        const unsigned long *set=(const unsigned long *)d;
        size_t bits=sizeof(*set)*CHAR_BIT;
        for (long i=0;i<a;++i) if (set[i/bits]&(1UL<<(i%bits))) assert(i==only_poll);
    }
    if (nr==SYS_mmap) {
        ++allocations;
        if (deny_allocation) return -ENOMEM;
    }
    return __real_md_raw(nr,a,b,c,d,e,f);
}
static void resolving_reservation(int publish,int stage) {
    struct range_peer p={0};
    range_peer_prepare(&p,(unsigned)publish);
    pending_client=publish ? socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0) : -1;
    assert(!publish || pending_client>=0);
    pending_fd=range_peer_start(&p,publish ? RANGE_PUBLISH : RANGE_CANCEL);
    resolving=&p; set_attempts=0; resolving_stage=stage;
    first=last=(unsigned)pending_fd;
    if (stage) { first=(unsigned)p.listener; grant_turn=shared=1; }
    int prior=turns;
    long result=md_guest_range_mark(first,last,0);
    assert(!resolving && !leases && !turn);
    if (result) fprintf(stderr,"range mark across accept: publish=%d stage=%d result=%ld\n",publish,stage,result);
    assert(!result);
    if (stage) {
        assert(turns==prior+2);
        grant_turn=shared=resolving_stage=0;
    } else assert(set_attempts==2);
    if (publish) {
        assert(pending_receipt[0]==pending_fd && pending_receipt[1]==0);
        assert(fcntl(pending_fd,F_GETFD)==FD_CLOEXEC && !close(pending_client));
    } else {
        assert(pending_receipt[0]==-1 && pending_receipt[1]==-EINTR);
        assert(fcntl(pending_fd,F_GETFD)==-1 && errno==EBADF);
        assert(fcntl(p.listener,F_DUPFD,pending_fd)==pending_fd && !fcntl(pending_fd,F_GETFD));
    }
    assert(!close(pending_fd)); range_peer_close(&p);
}
static void shared_journal(void) {
    int lo=fcntl(STDERR_FILENO,F_DUPFD,16); assert(lo>=16);
    int hole=fcntl(lo,F_DUPFD,lo+1);
    int marked=fcntl(lo,F_DUPFD_CLOEXEC,hole+1),hi=fcntl(lo,F_DUPFD,marked+1);
    assert(hole>lo && marked>hole && hi>marked && !close(hole));
    first=lo; last=hi;
    shared=grant_turn=1;
    denied=hi; command=F_SETFD;
    assert(md_guest_range_mark(first,last,0)==-EACCES);
    assert(!turn && !leases && turns==1);
    assert(!fcntl(lo,F_GETFD) && !fcntl(hi,F_GETFD) && fcntl(marked,F_GETFD)==FD_CLOEXEC);
    denied=-1;
    /* A native producer publishes in a slot already passed by the scan.
     * The old journal must be discarded before any mark becomes visible. */
    fill=hole;
    assert(!md_guest_range_mark(first,last,0));
    assert(fill==-1 && !turn && !leases && turns==3);
    assert(fcntl(lo,F_GETFD)==FD_CLOEXEC && fcntl(hi,F_GETFD)==FD_CLOEXEC
        && fcntl(marked,F_GETFD)==FD_CLOEXEC && fcntl(hole,F_GETFD)==FD_CLOEXEC);
    assert(!close(lo) && !close(hole) && !close(marked) && !close(hi));
    struct range_peer p={0};
    range_peer_prepare(&p,0);
    int fd=dup(p.listener); assert(fd>=0);
    int reserved=range_peer_start(&p,RANGE_CANCEL);
    assert(fd<reserved);
    first=fd; last=reserved;
    assert(md_guest_range_mark(first,last,0)==-EOPNOTSUPP);
    assert(!turn && !leases && !fcntl(fd,F_GETFD));
    int receipt[2];
    range_peer_finish(&p,-1,receipt);
    assert(receipt[0]==-1 && receipt[1]==-EINTR && !close(fd));
    range_peer_close(&p);
    grant_turn=shared=0;
    puts("PASS ordered mark: rollback, concurrent allocation and unresolved reservation");
}
static int split_attempt(void *arg) {
    int test=*(int *)arg;
    shared=grant_turn=deny_allocation=1;
    denied=test==0 ? (int)last : -1; command=F_SETFD;
    deny_detach=test==1;
    /* A broken second directory read must not turn a committed detach
     * into a failed operation. The private walk can use local slots. */
    read_error=test>=3 ? -EIO : 0;
    deny_select=test==4 ? ENOMEM : 0;
    if (test==5) {
        /* Two admission pages, then lose the second private page. */
        error_page=4; observed_fd=(int)first; observations=0;
    }
    long result=md_guest_range_mark(first,last,MD_RANGE_SPLIT_NATIVE);
    assert(!leases && !turn && !range.actor && !split_retry);
    assert(result==(test==0 ? -EACCES : test==1 ? -EPERM : 0));
    assert(split_done==(test>=2));
    if (test==5) assert(pages==4 && observations==2);
    int flags=split_done ? FD_CLOEXEC : 0;
    assert(fcntl(first,F_GETFD)==flags && fcntl(last,F_GETFD)==flags);
    if (split_done) assert(fcntl(split_slot,F_GETFD)==FD_CLOEXEC);
    else assert(fcntl(split_slot,F_GETFD)<0 && errno==EBADF);
    assert(!close(last));
    return 0;
}
static void shared_split_journal(void) {
    void *stack=malloc(65536); assert(stack);
    int lo=fcntl(STDERR_FILENO,F_DUPFD,32); assert(lo>=32);
    first=lo;
    split_slot=fcntl(lo,F_DUPFD,lo+1); assert(split_slot>lo && !close(split_slot));
    for (int test=0;test<6;++test) {
        int extra[sizeof(page.numbers)/sizeof(*page.numbers)];
        if (test==5) for (unsigned i=0;i<sizeof(extra)/sizeof(*extra);++i) {
            extra[i]=fcntl(lo,F_DUPFD,split_slot+1); assert(extra[i]>split_slot);
        }
        /* Cross an empty scan block with neither a directory, FDSize nor
         * probe storage after the copy. A high file still needs its flag. */
        int hi=fcntl(lo,F_DUPFD,test==4 ? split_slot+512 : split_slot+1); assert(hi>split_slot);
        last=hi;
        pid_t child=md_test_clone(split_attempt,(char *)stack+65536,CLONE_FILES|SIGCHLD,&test);
        int status;
        assert(child>0 && waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
        assert(!fcntl(lo,F_GETFD));
        if (test<2) {
            assert(fcntl(hi,F_GETFD)<0 && errno==EBADF);
            assert(fcntl(split_slot,F_GETFD)<0 && errno==EBADF);
        } else {
            assert(!fcntl(hi,F_GETFD) && !fcntl(split_slot,F_GETFD));
            assert(!close(hi) && !close(split_slot));
        }
        if (test==5) for (unsigned i=0;i<sizeof(extra)/sizeof(*extra);++i)
            assert(!fcntl(extra[i],F_GETFD) && !close(extra[i]));
    }
    split_slot=-1;
    assert(!close(lo)); free(stack);
    puts("PASS shared split: denial preserves ownership, copied slots include a late publication");
}
static void shared_probe_storage(void) {
    struct md_test_fd_capacity capacity=md_test_fd_reserve(2048);
    int lo=fcntl(STDERR_FILENO,F_DUPFD,1024),hi=fcntl(STDERR_FILENO,F_DUPFD,1536);
    assert(lo>=1024 && hi>lo+1);
    first=lo; last=hi;
    observed_slots=md_task_fd_capacity((pid_t)syscall(SYS_gettid));
    assert(observed_slots>last && observed_slots<=INT_MAX);
    shared=grant_turn=deny_allocation=1;
    allocations=0;
    long result=md_guest_range_mark(first,last,0);
    if (result) fprintf(stderr,"shared scan under memory pressure: %ld mappings=%u\n",result,allocations);
    assert(!result && !turn && !leases && !allocations);
    assert(fcntl(lo,F_GETFD)==FD_CLOEXEC && fcntl(hi,F_GETFD)==FD_CLOEXEC);
    assert(!close(lo) && !close(hi));
    md_test_fd_restore(capacity);
    shared=grant_turn=deny_allocation=observed_slots=0;
    puts("PASS shared sparse mark: allocation checks reuse the leased window");
}
static void *private_thread_capacity(void *arg) {
    int self=(int)syscall(SYS_gettid),leader=*(int *)arg;
    long shared_slots=md_task_fd_capacity(leader);
    assert(self!=leader && shared_slots>0 && md_task_fd_capacity(self)==shared_slots);
    assert(!md_test_private_fd_table());
    int high=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,(int)shared_slots);
    assert(high>=shared_slots && md_task_fd_capacity(self)>high);
    assert(md_task_fd_capacity(leader)==shared_slots && !close(high));
    return NULL;
}
static void journal_pressure(int ordered) {
    enum { COUNT=320 };
    int fds[COUNT];
    for (unsigned i=0;i<COUNT;i++)
        assert((fds[i]=fcntl(STDERR_FILENO,i%3 ? F_DUPFD : F_DUPFD_CLOEXEC,16))>=16);
    first=(unsigned)fds[1]; last=(unsigned)fds[COUNT-2]; deny_allocation=1;
    shared=grant_turn=ordered;
    const int expected[]={-ENOMEM,-EACCES,-EPERM,-EIO,0};
    for (unsigned trial=0;trial<sizeof(expected)/sizeof(*expected);trial++) {
        /* Shared detach has its own admission and no rollback journal. */
        if (ordered && trial==2) continue;
        archived_pages=archive_reads=0; deny_page=trial==0 ? 2 : 0;
        deny_load=trial==3 ? 2 : 0;
        denied=trial==1 ? fds[COUNT-3] : -1; command=F_SETFD; deny_detach=trial==2;
        /* Fail a late setter, then interrupt restoration of the first slot.
         * Neither the original error nor a flag may be lost on rollback. */
        interrupt_restore=trial==1 ? fds[1] : -1;
        long result=md_guest_range_mark(first,last,deny_detach ? MD_RANGE_SPLIT_NATIVE : MD_RANGE_KEEP);
        assert(interrupt_restore==-1 && !interrupt_reload);
        assert(!leases && !archive && !turn && archived_pages>=2 && (trial ? archive_reads>=2 : !archive_reads));
        for (unsigned i=0;i<COUNT;i++) {
            int marked=!(i%3) || (!expected[trial] && i>0 && i<COUNT-1);
            assert(fcntl(fds[i],F_GETFD)==(marked ? FD_CLOEXEC : 0));
        }
        assert(result==expected[trial]);
    }
    for (unsigned i=0;i<COUNT;i++) assert(!close(fds[i]));
    shared=grant_turn=0;
    printf("PASS %s range journal: memory pressure, multi-page apply, allocation failure and rollback\n",
        ordered ? "shared" : "private");
}
static void observed_capacity(void) {
    int leader=(int)syscall(SYS_gettid);
    pthread_t peer; assert(!pthread_create(&peer,NULL,private_thread_capacity,&leader));
    assert(!pthread_join(peer,NULL));
    int lo=fcntl(STDERR_FILENO,F_DUPFD,512),hi=fcntl(STDERR_FILENO,F_DUPFD,640);
    assert(lo>=512 && hi>lo+1 && fcntl(lo+1,F_GETFD)==-1 && errno==EBADF);
    long slots=md_task_fd_capacity((int)syscall(SYS_gettid)); assert(slots>hi && slots<=INT_MAX);
    struct rlimit saved; assert(!getrlimit(RLIMIT_NOFILE,&saved));
    assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){0,saved.rlim_max}));
    observer_reply=MD_FD_RANGE_NO_DIRECTORY; deny_select=EACCES;
    assert(md_guest_range_mark((unsigned)lo+1,UINT_MAX,0)==-EACCES);
    assert(!fcntl(lo,F_GETFD) && !fcntl(hi,F_GETFD) && !leases);
    observed_slots=(unsigned)slots;
    assert(!md_guest_range_mark((unsigned)lo+1,UINT_MAX,0));
    assert(!fcntl(lo,F_GETFD) && fcntl(hi,F_GETFD)==FD_CLOEXEC);
    observer_reply=MD_FD_RANGE_SHARED;
    assert(!md_guest_range_mark(observed_slots,UINT_MAX,0));
    assert(capacity_queries==1);
    assert(md_guest_range_mark(observed_slots-1,UINT_MAX,0)==-EOPNOTSUPP);
    assert(md_guest_range_mark(observed_slots,UINT_MAX,MD_RANGE_SPLIT_NATIVE)==-EOPNOTSUPP);
    assert(capacity_queries==2);
    assert(!md_guest_range_mark(observed_slots,observed_slots,0));
    assert(md_guest_range_mark((unsigned)lo+1,(unsigned)lo+1,0)==-EACCES);
    assert(capacity_queries==4 && !leases);
    deny_select=0;
    assert(!md_guest_range_mark(observed_slots,UINT_MAX,0) && capacity_queries==4);
    assert(!setrlimit(RLIMIT_NOFILE,&saved));
    observed_slots=0; observer_reply=deny_select=0;
    assert(!leases && !close(lo) && !close(hi));
    puts("PASS FD table capacity: bounded private scan above NOFILE and shared no-op without detaching");
}
static void close_failures(int second) {
    deny_detach=1; range_splits=file_splits=0;
    take_error=ENOMEM;
    assert(md_guest_range_close(first,last,1)==-ENOMEM && !leases && !file_splits && !range_splits);
    take_error=0;
    assert(md_guest_range_close(first,last,1)==-EPERM && !leases && !pages);
    assert(file_splits==1 && !range_splits);
    assert(md_guest_range_mark(first,last,MD_RANGE_SPLIT_FILES)==-EPERM && !leases);
    assert(file_splits==2 && !range_splits);
    assert(md_guest_range_mark(first,last,MD_RANGE_SPLIT_NATIVE)==-EPERM && !leases);
    assert(file_splits==2 && range_splits==1);
    deny_detach=0;

    int fd=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,(int)last+1); assert(fd>(int)last);
    denied=fd;
    const int errors[]={ENOSYS,EPERM,EACCES,ENOMEM,EINTR,EIO,ENOSPC,EDQUOT};
    for (unsigned i=0;i<sizeof(errors)/sizeof(*errors);++i) {
        close_calls=0; close_error=errors[i]; late_close=i>=4;
        assert(md_guest_range_close(fd,fd,0)==(late_close ? 0 : -close_error));
        assert(close_calls==1 && fcntl(fd,F_GETFD)==(late_close ? 0 : FD_CLOEXEC));
    }
    assert(!close(fd));
    /* A slot failure after a successful close is not an observer failure. */
    denied=second; close_calls=late_close=0; close_error=ENOMEM;
    assert(md_guest_range_close(first,last,0)==-ENOMEM && close_calls==1 && !leases);
    assert(fcntl(first,F_GETFD)==-1 && errno==EBADF && fcntl(second,F_GETFD)>=0);
    assert(dup3(STDERR_FILENO,(int)first,O_CLOEXEC)==(int)first);
    denied=-1; close_error=0;
}
static void close_suffix(const int *fds,unsigned count,int error) {
    /* Lose directory access after page one, with a new file in a consumed
     * slot and a hole in the unvisited suffix. Only the suffix may be scanned. */
    assert(!close(fds[count-3]));
    reuse_closed=fds[1]; read_error=error;
    assert(!md_guest_range_close(first,last,0) && pages==2 && !leases && !range.actor);
    assert(!fcntl(reuse_closed,F_GETFD));
    for (unsigned i=2;i<count-1;++i) assert(fcntl(fds[i],F_GETFD)==-1 && errno==EBADF);
    assert(!close(fds[0]) && !close(reuse_closed) && !close(fds[count-1]));
}
int main(void) {
    enum { SLOTS=150 };
    long page_size=sysconf(_SC_PAGESIZE); assert(page_size>0); md_page_size=(size_t)page_size;
    /* Closing high FDs does not shrink the kernel's table. Keep this table
     * independent of the later small-table allocation controls. */
    pid_t capacity_child=fork(); assert(capacity_child>=0);
    if (!capacity_child) {
        observed_capacity(); shared_probe_storage(); journal_pressure(0); journal_pressure(1);
        fflush(stdout); _exit(0);
    }
    int capacity_status;
    assert(waitpid(capacity_child,&capacity_status,0)==capacity_child
        && WIFEXITED(capacity_status) && !WEXITSTATUS(capacity_status));
    shared_journal();
    for (int stage=0;stage<=2;++stage) {
        resolving_reservation(1,stage);
        resolving_reservation(0,stage);
    }
    shared_split_journal();
    int fds[SLOTS];
    for (unsigned i=0;i<SLOTS;++i) {
        fds[i]=fcntl(STDERR_FILENO,i%3 ? F_DUPFD : F_DUPFD_CLOEXEC,16+(int)i);
        assert(fds[i]>=16 && (!i || fds[i]>fds[i-1]));
    }
    first=(unsigned)fds[1]; last=(unsigned)fds[SLOTS-2];
    protected_directory(first,last);
    cancel_pages(first,last);
    observe_split(fds[0],fds[SLOTS-1]);
    for (int stage=0;stage<5;++stage) {
        read_error=stage==0 ? -EIO : 0;
        denied=stage==1 || stage==2 ? fds[SLOTS-2] : -1;
        command=stage==1 ? F_GETFD : F_SETFD;
        deny_detach=stage==3;
        long result=md_guest_range_mark(first,last,deny_detach ? MD_RANGE_SPLIT_NATIVE : MD_RANGE_KEEP);
        long expected=stage==0 ? -EIO : stage<3 ? -EACCES : deny_detach ? -EPERM : 0;
        if (result!=expected) fprintf(stderr,"range stage %d result %ld expected %ld pages %u\n",stage,result,expected,pages);
        assert(result==expected);
        assert(!leases && pages>=2);
        for (unsigned i=0;i<SLOTS;++i) {
            unsigned fd=(unsigned)fds[i];
            int marked=!(i%3) || (stage==4 && fd>=first && fd<=last);
            assert(fcntl(fds[i],F_GETFD)==(marked ? FD_CLOEXEC : 0));
        }
    }
    unsigned end=last;
    last=(unsigned)fds[sizeof(page.numbers)/sizeof(*page.numbers)];
    read_error=-EIO;
    /* The inclusive upper bound fills this page. No later read can add a
     * descriptor, so its injected error must not fail the operation. */
    assert(!md_guest_range_mark(first,last,0) && pages==1 && !leases);
    read_error=0; last=end;
    assert(!fcntl(fds[1],F_SETFD,0) && !fcntl(fds[SLOTS-2],F_SETFD,0));
    observed_fd=fds[1]; observations=0; read_error=MD_FD_RANGE_NO_DIRECTORY;
    assert(!md_guest_range_mark(first,last,0) && observations==1 && !leases && pages==2);
    assert(fcntl(fds[1],F_GETFD)==FD_CLOEXEC && fcntl(fds[SLOTS-2],F_GETFD)==FD_CLOEXEC);
    observed_fd=-1; read_error=0;
    /* A live FD proves that this part of the private table exists, even
     * when proc enumeration and the optional capacity probe are unavailable. */
    int start=fcntl(STDERR_FILENO,F_DUPFD,256);
    int endfd=fcntl(STDERR_FILENO,F_DUPFD,start+96);
    assert(start>=256 && endfd>=start+96);
    observer_reply=MD_FD_RANGE_NO_DIRECTORY; deny_select=EACCES;
    long exact=md_guest_range_mark((unsigned)start,(unsigned)endfd,0);
    if (exact) fprintf(stderr,"private mark from live FD without capacity probe: %ld\n",exact);
    assert(!exact && !leases && fcntl(start,F_GETFD)==FD_CLOEXEC && fcntl(endfd,F_GETFD)==FD_CLOEXEC);
    assert(!close(start) && !close(endfd));
    observer_reply=deny_select=0;
    /* A no-op or one changed slot must not need a range-sized allocation. */
    deny_allocation=1; allocations=0;
    assert(!md_guest_range_mark(first,last,0) && !allocations);
    assert(!fcntl(fds[3],F_SETFD,0) && !md_guest_range_mark(first,last,0) && !allocations);
    assert(fcntl(fds[3],F_GETFD)==FD_CLOEXEC);
    deny_allocation=0;
    /* A full observer and a caller with a zero FD limit must not need a
     * spare descriptor to mark their private table. Keep the high endpoint
     * open above the limit, and verify rollback as well as success. */
    struct rlimit original,full;
    assert(!getrlimit(RLIMIT_NOFILE,&original)); full=original; full.rlim_cur=0;
    assert(!fcntl(fds[3],F_SETFD,0) && !fcntl(fds[SLOTS-2],F_SETFD,0));
    assert(!setrlimit(RLIMIT_NOFILE,&full));
    last=UINT_MAX;
    denied=fds[SLOTS-2]; command=F_SETFD;
    long full_error=md_guest_range_mark(first,last,0);
    int preserved=fcntl(fds[3],F_GETFD);
    denied=-1;
    long full_mark=md_guest_range_mark(first,last,MD_RANGE_SPLIT_NATIVE);
    assert(!setrlimit(RLIMIT_NOFILE,&original));
    if (full_error!=-EACCES || full_mark)
        fprintf(stderr,"private mark with full observer: rollback=%ld mark=%ld\n",full_error,full_mark);
    assert(full_error==-EACCES && !preserved && !full_mark && !leases);
    assert(fcntl(fds[3],F_GETFD)==FD_CLOEXEC && fcntl(fds[SLOTS-2],F_GETFD)==FD_CLOEXEC);
    last=end;
    int hole=fds[4]; assert(!close(hole));
    interrupt_probes=1;
    assert(!md_guest_range_mark(hole,hole,0));
    assert(!interrupt_probes);
    only_poll=1U<<30; assert(!md_guest_range_mark(only_poll,only_poll,0)); only_poll=-1;
    deny_select=EACCES;
    assert(md_guest_range_mark(hole,hole,0)==-EACCES);
    assert(!md_guest_range_mark(fds[3],fds[3],0));
    shared=1;
    assert(md_guest_range_mark(1U<<30,UINT_MAX,0)==-EACCES);
    deny_select=EBADF;
    assert(md_guest_range_mark(1U<<30,UINT_MAX,0)==-EBADF);
    deny_select=0; deny_allocation=1; allocations=0;
    only_poll=INT_MAX;
    interrupt_probes=1;
    assert(!md_guest_range_mark(1U<<30,UINT_MAX,0) && !allocations);
    assert(!interrupt_probes);
    assert(md_guest_range_mark(fds[3],UINT_MAX,0)==-EOPNOTSUPP);
    assert(md_guest_range_mark(1U<<30,UINT_MAX,MD_RANGE_SPLIT_NATIVE)==-EOPNOTSUPP);
    assert(!leases);
    assert(dup3(STDERR_FILENO,hole,0)==hole);
    puts("PASS private range: multiple pages, unchanged edges, exact rollback and allocation by changed slots");

    shared=deny_allocation=0; only_poll=-1;
    close_failures(fds[2]);
    for (unsigned i=0;i<SLOTS;++i) assert(fcntl(fds[i],F_GETFD)>=0);
    pid_t child=fork(); assert(child>=0);
    if (!child) { close_suffix(fds,SLOTS,-EIO); _exit(0); }
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close_suffix(fds,SLOTS,MD_FD_RANGE_NO_DIRECTORY);
    puts("PASS plain close_range: denied split preserves files, fallback never recloses a reused slot");
}
