#define _GNU_SOURCE
#include "task_helper.h"
#include "directory_record.h"
#include "task_checkpoint.h"
#include "task_quiesce.h"
#include "task_stack.h"
#include "task_wait.h"
#include "adapter_frame.h"
#include "fd_cleanup.h"
#include "fd_table_observation.h"
#include "raw.h"
#include "received_fds.h"
#include "fd_messages.h"
#include "fs_mount_internal.h"
#include "test_fd_count.h"
#include "test_fd_flags.h"
#include "test_fd_rights.h"
#include <assert.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "test_seized_child.h"
#include <unistd.h>

extern char helper_call[],helper_return[],helper_abort[],helper_inbox[],helper_clear[],caller_ready[];
extern char md_guest_buffer_admitted[];
extern void caller_stop(void);
__asm__(".text\n.global helper_call\nhelper_call:\nsvc #0\n"
    ".global helper_return\nhelper_return:\nsvc #0\n"
    ".global helper_abort\nhelper_abort:\nmov x0,#0\nmov x8,#93\nsvc #0\nbrk #0\n"
    /* Enter inside the fixture's checkpoint region. Its marker reads x8
     * directly, unlike the production marker which loads a fixed number. */
    ".global helper_inbox\nhelper_inbox:\nstp x8,x30,[sp,#-16]!\nbl md_private_fd_receive\n"
    "ldp x8,x30,[sp],#16\nret\n"
    ".global helper_clear\nhelper_clear:\nstp x8,x30,[sp,#-16]!\nbl md_close_fd_mask\n"
    "ldp x8,x30,[sp],#16\nret\n"
    ".global caller_stop\ncaller_stop:\nmov x8,#178\nsvc #0\nmov x1,#19\nmov x8,#130\nsvc #0\n"
    ".global caller_ready\ncaller_ready:\nret\n");
enum scenario { NORMAL, FULL, DENIED, KILLED_OPEN, CANCEL_CHANNEL, CANCEL_EXPORT,
    CANCEL_SECOND, NO_SLOT, INVALID_INPUT, REPLACE_CAPTURED, CLONE_TRAPPED, CLONE_DENIED,
    ONE_SLOT, CANCEL_RIGHT, FILTER_EPIPE, PEER_CLOSED, SIGNAL_PIPE, CANCEL_IMPORT, PREFIX_SLOTS,
    EXACT_SLOTS, IMPORT_DENIED, CLOSE_DENIED, CONTROL_FAULT, ANCHOR_REJECT, ANCHOR_CANCEL, ANCHOR_DELIVER,
    CANCEL_CAPTURE, REPLACE_PATH, INTERRUPT_OWNER, QUIESCE_NEWBORN, BORROWED, STOP_HELPER, CLEAR_DENIED,
    CLEAR_FULL, CLEAR_EMPTY, CLEAR_HIGH_DENIED, CANCEL_CLEAR,
    SLOT_DISTINCT, SLOT_CANCEL, SLOT_DENIED, SLOT_SPARE,
    KILLED_BIRTH, KILLED_BIRTH_EARLY, KILLED_BIRTH_STALE, KILLED_BIRTH_BORROWED,
    CLEAR_LOCAL, CLEAR_BOUND_DENIED, CANCEL_BOUND,
    PUBLISH, PUBLISH_CANCEL, PUBLISH_COMMITTED,
    PUBLISH_SPARE, PUBLISH_SPARE_CANCEL, PUBLISH_SPARE_INTERRUPT, PUBLISH_SPARE_COMMITTED, PUBLISH_DUP_DENIED,
    PUBLISH_SINGLE_RIGHT, PUBLISH_VECTOR, PUBLISH_PREFIX,
    PUBLISH_VECTOR_CANCEL, PUBLISH_VECTOR_DENIED, PUBLISH_VECTOR_COMMITTED,
    REAP_BEFORE_RETURN, REAP_BEFORE_RESTORE };
static int publication(enum scenario scenario) {
    return scenario>=PUBLISH && scenario<=PUBLISH_VECTOR_COMMITTED;
}
static int spare_publication(enum scenario scenario) {
    return scenario>=PUBLISH_SPARE && scenario<=PUBLISH_SINGLE_RIGHT;
}
static int local_bound(enum scenario scenario) {
    return scenario==CLEAR_LOCAL || scenario==CLEAR_BOUND_DENIED || scenario==CANCEL_BOUND;
}
enum { HIGH_SLOT=511, SOCKET_SLOT=127 };
struct snapshot {
    unsigned char present[HIGH_SLOT+1];
    _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(2*sizeof(int))];
};
struct completed {
    int called, captured, mutate, socket, source;
    struct md_task_helper_result result;
    struct md_fd_origins *files;
    struct md_fd_order turn, mutation;
};
static pid_t early_child;
static int early_terminal;
static const char *directory_path;
static long native_trace(int request, pid_t pid, void *address, void *data) {
    return ptrace(request,pid,address,data);
}
static int restricted(pid_t pid) { (void)pid; return 1; }
static int marker(uintptr_t pc) {
    return pc==(uintptr_t)helper_return+4;
}
static struct md_task_checkpoints checkpoints={.trace=native_trace,.restricted=restricted,.marker=marker};
static long trace(int request,pid_t pid,void *address,void *data) {
    return md_task_checkpoint_trace(&checkpoints,request,pid,address,data);
}
/* The owner's group-stop may precede the helper's LISTEN and SIGCONT.
 * The helper manager handles its own child, not caller job control. */
static int group_event(pid_t pid,int status,int *listening) {
    if (!WIFSTOPPED(status) || (unsigned)status>>16!=PTRACE_EVENT_STOP) return 0;
    if (WSTOPSIG(status)==SIGSTOP) {
        assert(!*listening && !trace(PTRACE_LISTEN,pid,0,0)); *listening=1;
    } else if (WSTOPSIG(status)==SIGTRAP && *listening) {
        *listening=0; assert(!trace(PTRACE_CONT,pid,0,0));
    } else return 0;
    return 1;
}
static int newborn(pid_t pid) {
    if (!early_child) return 0;
    assert(early_child==pid); early_child=0;
    int stop=early_terminal ? MD_TASK_BIRTH_EXIT : MD_TASK_BIRTH_READY;
    early_terminal=0; return stop;
}
static void completed(void *context, struct md_task_helper_result result) {
    struct completed *c=context; assert(!c->called++); c->result=result;
}
static void captured(void *context) {
    struct completed *c=context; assert(!c->called && !c->captured++);
    assert(!md_fd_order_complete(&c->turn));
    if (c->mutate) {
        assert(md_fd_order_state(&c->mutation)==MD_RESOURCE_ORDER_READY
            && !md_fd_order_start(&c->mutation));
        assert(send(c->socket,"m",1,MSG_NOSIGNAL)==1); char byte;
        /* EVENT_WAIT: the CLONE_FILES sibling confirms same-inode replacement
         * after helper clone, before any export; alarm fails a missing reply. */
        assert(recv(c->socket,&byte,1,0)==1 && byte=='m');
        assert(!md_fd_origins_close_range(c->files,(unsigned)c->source,(unsigned)c->source,0));
        assert(!md_fd_order_complete(&c->mutation));
    }
    md_fd_origins_release(c->files); c->files=NULL;
}
static void native_control_fault(void) {
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    unsigned before=md_test_open_fds();
    md_test_send_fd(pair[0],pair[0],0);
    char byte; struct iovec io={&byte,1};
    struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=(void *)4096,
        .msg_controllen=CMSG_SPACE(sizeof(int))};
    /* Linux reports failed SCM_RIGHTS publication as truncation, including
     * invalid control memory. It does not expose the underlying EFAULT. */
    assert(recvmsg(pair[1],&msg,MSG_CMSG_CLOEXEC|MSG_DONTWAIT)==1
        && (msg.msg_flags&MSG_CTRUNC) && !msg.msg_controllen);
    assert(md_test_open_fds()==before);
    assert(!close(pair[0]) && !close(pair[1]) && md_test_open_fds()==before-2);
}
struct mutation { int socket, file, replacement; pid_t parent; int drop_high; };
static int mutate(void *context) {
    struct mutation *m=context;
    assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==m->parent);
    char byte;
    /* EVENT_WAIT: the exact private-table clone releases this fixture action;
     * parent death and the outer alarm bound cancellation. */
    assert(recv(m->socket,&byte,1,0)==1 && byte=='m');
    assert(dup3(m->replacement,m->file,O_CLOEXEC)==m->file);
    if (m->drop_high) assert(!close(HIGH_SLOT));
    assert(send(m->socket,"m",1,MSG_NOSIGNAL)==1);
    return 0;
}
static void actor(int socket, int writer, int file, int path, int replacement, int protected,
        enum scenario scenario, struct snapshot *snapshot, int sending) {
    pid_t sibling=-1;
    void *sibling_stack=NULL;
    if (replacement>=0) {
        sibling_stack=mmap(NULL,65536,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        assert(sibling_stack!=MAP_FAILED);
        struct mutation m={socket,file,replacement,getpid(),scenario==CLEAR_HIGH_DENIED};
        sibling=clone(mutate,(char *)sibling_stack+65536,CLONE_FILES|SIGCHLD,&m);
        assert(sibling>0);
    }
    if (protected) assert(!prctl(PR_SET_DUMPABLE,0));
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_gettid,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MD_GUEST_TASK_HELPER,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    int listener=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
    assert(listener>=0); md_test_send_fd(socket,listener,0);
    /* Capture may retain only its requested inputs, not install caller slots.
     * The pipe also checks that helper teardown releases inherited writers. */
    int keep[]={STDERR_FILENO,writer,socket,file,path,replacement};
    unsigned kept=file<0 ? 2 : replacement<0 ? 5 : 6;
    assert(!md_close_fds_except(0,keep,kept,MD_FD_CLEANUP_RANGES));
    int missing=(scenario>=CLEAR_FULL && scenario<=CANCEL_CLEAR) || local_bound(scenario);
    if (missing) {
        assert(fcntl(writer,F_DUPFD_CLOEXEC,HIGH_SLOT)==HIGH_SLOT);
        /* The sibling drops this slot in the original table at capture.
         * Only a scan of the helper's private copy reaches the denial. */
        struct sock_filter rules[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_close_range,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_pselect6,0,1),
            BPF_STMT(BPF_RET|BPF_K,scenario==CLEAR_BOUND_DENIED ? SECCOMP_RET_ERRNO|EPERM
                : local_bound(scenario) ? SECCOMP_RET_TRACE : SECCOMP_RET_ALLOW),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_close,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,HIGH_SLOT,0,1),
            BPF_STMT(BPF_RET|BPF_K,scenario==CLEAR_HIGH_DENIED ? SECCOMP_RET_ERRNO|EACCES : SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        };
        struct sock_fprog filter={sizeof(rules)/sizeof(*rules),rules};
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&filter));
        /* More than one enumeration page, with no free slot below NOFILE. */
        unsigned limit=scenario==CLEAR_EMPTY ? 0 : 256;
        assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){limit,limit}));
        if (limit) {
            while (fcntl(writer,F_DUPFD_CLOEXEC,0)>=0) {}
            assert(errno==EMFILE);
        }
    }
    if (publication(scenario)) {
        assert(fcntl(0,F_GETFD)<0 && errno==EBADF);
        unsigned limit=scenario>=PUBLISH_SPARE && scenario!=PUBLISH_PREFIX ? 2 : 1;
        assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){limit,limit}));
    }
    if (scenario==PUBLISH_DUP_DENIED) {
        struct sock_filter rules[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fcntl,0,2),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,F_DUPFD_CLOEXEC,1,0),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES)
        };
        struct sock_fprog filter={sizeof(rules)/sizeof(*rules),rules};
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&filter));
    }
    if (scenario==FULL) {
        struct rlimit limit; assert(!getrlimit(RLIMIT_NOFILE,&limit));
        limit.rlim_cur=sending>1 ? 512 : 64; assert(!setrlimit(RLIMIT_NOFILE,&limit));
        while (fcntl(writer,F_DUPFD_CLOEXEC,0)>=0) {}
        assert(errno==EMFILE);
    }
    if (scenario==NO_SLOT || scenario==ONE_SLOT || scenario==PREFIX_SLOTS || scenario==EXACT_SLOTS) {
        struct rlimit limit; assert(!getrlimit(RLIMIT_NOFILE,&limit));
        limit.rlim_cur=scenario==EXACT_SLOTS ? sending+1 : scenario==PREFIX_SLOTS ? sending : scenario==ONE_SLOT ? 1 : 0;
        assert(!setrlimit(RLIMIT_NOFILE,&limit));
    }
    if (scenario>=SLOT_DISTINCT && scenario<=SLOT_SPARE) {
        unsigned slots=sending+1+(scenario==SLOT_SPARE);
        assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){slots,slots}));
        if (scenario==SLOT_DENIED) {
            struct sock_filter rules[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_close,0,2),
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SOCKET_SLOT,1,0),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES),
            };
            struct sock_fprog filter={sizeof(rules)/sizeof(*rules),rules};
            assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&filter));
        }
    }
    int deny_clone=scenario==CLONE_DENIED || scenario==PUBLISH_VECTOR_DENIED;
    if (scenario==DENIED || scenario==KILLED_OPEN || deny_clone || scenario==CLONE_TRAPPED || scenario==FILTER_EPIPE
            || scenario==IMPORT_DENIED || scenario==CLOSE_DENIED || scenario==CLEAR_DENIED) {
        struct sock_filter denied[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,deny_clone || scenario==CLONE_TRAPPED ? SYS_clone
                : scenario==IMPORT_DENIED ? SYS_recvmsg : scenario==CLOSE_DENIED ? SYS_close
                : scenario==CLEAR_DENIED ? SYS_close_range
                : file<0 && !sending ? SYS_openat : SYS_sendmsg,0,1),
            BPF_STMT(BPF_RET|BPF_K,scenario==CLONE_TRAPPED ? SECCOMP_RET_TRAP : scenario==KILLED_OPEN ? SECCOMP_RET_KILL_THREAD
                : SECCOMP_RET_ERRNO|(deny_clone ? EPERM : scenario==FILTER_EPIPE ? EPIPE : EACCES)),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog deny={sizeof(denied)/sizeof(*denied),denied};
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&deny));
    }
    for (unsigned i=0;i<sizeof(snapshot->present);++i) snapshot->present[i]=fcntl((int)i,F_GETFD)>=0;
    struct sigaction trap={.sa_handler=SIG_IGN},observed;
    sigemptyset(&trap.sa_mask); assert(!sigaction(SIGTRAP,&trap,NULL));
    caller_stop();
    assert(!sigaction(SIGTRAP,NULL,&observed) && observed.sa_handler==SIG_IGN);
    if (scenario==PUBLISH || scenario==PUBLISH_SPARE || scenario==PUBLISH_SPARE_COMMITTED
            || scenario==PUBLISH_SINGLE_RIGHT || scenario==PUBLISH_VECTOR || scenario==PUBLISH_PREFIX) {
        struct stat st,peer;
        assert(fcntl(0,F_GETFD)==FD_CLOEXEC && !fstat(0,&st) && !fstat(writer,&peer));
        assert(st.st_ino==peer.st_ino && st.st_dev==peer.st_dev && !close(0));
        if (scenario==PUBLISH_VECTOR) {
            assert(fcntl(1,F_GETFD)==FD_CLOEXEC && !fstat(1,&st));
            assert(st.st_ino==peer.st_ino && st.st_dev==peer.st_dev && !close(1));
        }
    }
    if (scenario==CLEAR_HIGH_DENIED) snapshot->present[HIGH_SLOT]=0;
    for (unsigned i=0;i<sizeof(snapshot->present);++i) assert(snapshot->present[i]==(fcntl((int)i,F_GETFD)>=0));
    if (sibling>0) {
        /* EVENT_WAIT: the exact mutation sibling must exit before fixture
         * teardown; the parent fixture alarm bounds failure. */
        int status; assert(waitpid(sibling,&status,0)==sibling && WIFEXITED(status) && !WEXITSTATUS(status));
        assert(lseek(file,0,SEEK_CUR)==4 && !munmap(sibling_stack,65536));
    }
    _exit(0);
}
static struct user_pt_regs registers(pid_t pid) {
    struct user_pt_regs r; struct iovec io={&r,sizeof(r)};
    assert(!ptrace(PTRACE_GETREGSET,pid,(void *)NT_PRSTATUS,&io)); return r;
}
static int wait_child(pid_t pid) {
    /* EVENT_WAIT: exact stop/exit, with fixture alarm as the failure bound. */
    int status; pid_t got;
    for (;;) {
        do { got=waitpid(pid,&status,__WALL); } while (got<0 && errno==EINTR);
        assert(got==pid);
        int owned=md_task_checkpoint_event(&checkpoints,pid,&status); assert(owned>=0);
        if (!owned) break;
    }
    assert(got==pid); return status;
}
static void check_directory(int fd, const struct snapshot *snapshot) {
    struct stat st; assert(!fstat(fd,&st) && S_ISDIR(st.st_mode));
    assert((fcntl(fd,F_GETFL)&(O_PATH|O_ACCMODE))==O_RDONLY);
    assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
    DIR *directory=fdopendir(dup(fd)); assert(directory);
    rewinddir(directory); struct dirent *e; unsigned char present[sizeof(snapshot->present)]={0}; errno=0;
    while ((e=readdir(directory))) {
        if (e->d_name[0]=='.') continue;
        char *end; unsigned long i=strtoul(e->d_name,&end,10);
        assert(!*end && i<sizeof(present)); present[i]=1;
    }
    assert(!errno && !memcmp(present,snapshot->present,sizeof(present)));
    assert(!closedir(directory));
    struct md_fd_table_observation o={0}; int output[3]={-1,-1,-1};
    assert(!md_fd_table_observation_begin(&o,fd,3));
    assert(!md_fd_table_observation_read(&o,output) && output[0]==-1);
}
static struct md_fd_message *capture_message(struct completed *c, const int *inputs, unsigned count,
        struct md_fs_anchor *origin, int path) {
    c->files=md_fd_origins_new(); assert(c->files);
    struct md_fd_origin_update update;
    assert(md_fd_order_begin(c->files,&c->turn,NULL)==1 && !md_fd_order_start(&c->turn));
    assert(!md_fd_origins_prepare(c->files,origin,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,c->source);
    assert(!md_fd_origins_prepare(c->files,origin,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,path);
    struct md_fd_message *message=NULL;
    assert(!md_fd_message_capture(c->files,inputs,count,&message));
    if (c->mutate) assert(!md_fd_order_begin(c->files,&c->mutation,NULL)
        && md_fd_order_state(&c->mutation)==MD_RESOURCE_ORDER_QUEUED);
    return message;
}
static int participant(void *context,pid_t pid,int stopped,int request) {
    return md_task_quiesce_add(context,pid,stopped,request);
}
static void quiesce_newborn(struct md_task_helpers *helpers,pid_t owner) {
    /* Select the parent first: the helper's initial stop is still unclaimed
     * when an unrelated executable-memory repair pauses all writers. */
    int status=wait_child(owner);
    assert(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_CLONE);
    unsigned long child; assert(!ptrace(PTRACE_GETEVENTMSG,owner,NULL,&child));
    assert(md_task_helper_event(helpers,owner,status)==1);
    struct md_task_quiesce *q=md_task_quiesce_new(trace); assert(q);
    assert(!md_task_helpers_visit(helpers,NULL,participant,q));
    assert(!md_task_quiesce_stop(q));
    while (!md_task_quiesce_ready(q)) {
        /* EVENT_WAIT: both writers must stop; the fixture alarm bounds failure. */
        pid_t pid=waitpid(-1,&status,__WALL); assert(pid>0);
        int checkpoint=md_task_checkpoint_event(&checkpoints,pid,&status); assert(checkpoint>=0);
        if (checkpoint) continue;
        assert(!md_task_quiesce_event(q,0,pid,status,NULL));
    }
    assert(!md_task_quiesce_release(q));
    int initial=0; pid_t pid;
    while ((pid=md_task_quiesce_take(q,&status,NULL))) {
        if (pid==(pid_t)child) {
            assert(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_STOP);
            ++initial;
        }
        assert(md_task_helper_event(helpers,pid,status)==1);
    }
    assert(initial==1);
    md_task_quiesce_destroy(q);
}
static int cancel_birth(struct md_task_helpers *helpers,pid_t owner,enum scenario scenario) {
    int birth;
    for (;;) {
        birth=wait_child(owner);
        assert(WIFSTOPPED(birth));
        if ((unsigned)birth>>16==PTRACE_EVENT_CLONE) break;
        assert(md_task_helper_event(helpers,owner,birth)==1);
    }
    unsigned long id; assert(!ptrace(PTRACE_GETEVENTMSG,owner,NULL,&id));
    pid_t child=(pid_t)id;
    int initial=wait_child(child);
    assert(WIFSTOPPED(initial) && (unsigned)initial>>16==PTRACE_EVENT_STOP);
    assert(!kill(owner,SIGKILL));
    /* EVENT_WAIT: group death replaces both unresumed stops. Select each exact
     * EXIT so the race is deterministic, bounded by the fixture alarm. */
    int parent_exit=wait_child(owner),child_exit=wait_child(child);
    assert(WIFSTOPPED(parent_exit) && (unsigned)parent_exit>>16==PTRACE_EVENT_EXIT);
    assert(WIFSTOPPED(child_exit) && (unsigned)child_exit>>16==PTRACE_EVENT_EXIT);
    if (scenario==KILLED_BIRTH_EARLY || scenario==KILLED_BIRTH_STALE) {
        early_child=child; early_terminal=1;
    }
    if (scenario==KILLED_BIRTH_STALE)
        assert(md_task_helper_event(helpers,owner,birth)==1);
    assert(!md_task_helper_event(helpers,owner,parent_exit));
    assert(md_task_helper_owns(helpers,owner,child));
    assert(!md_task_helper_detach(helpers,owner));
    if (scenario!=KILLED_BIRTH_EARLY && scenario!=KILLED_BIRTH_STALE)
        assert(md_task_helper_event(helpers,child,child_exit)==1);
    int done=wait_child(child);
    assert(WIFSIGNALED(done) && WTERMSIG(done)==SIGKILL);
    assert(md_task_helper_event(helpers,child,done)==1);
    return parent_exit;
}
struct send_frame {
    struct msghdr message;
    struct iovec vector;
    struct { _Alignas(struct cmsghdr) char bytes[CMSG_SPACE(253*sizeof(int))]; } control;
    char byte;
    struct md_task_receive_frame import;
    struct sockaddr_un address;
};
_Static_assert(sizeof(struct send_frame)<=sizeof(union md_adapter_frame),"send fixture scratch");
static void exercise_request(int protected, enum scenario scenario, unsigned exported, int sending,
        const struct md_task_helper_request *capture) {
    unsigned before=md_test_open_fds(),continued=0; early_child=0;
    int owner_listening=0;
    checkpoints.begin=(uintptr_t)helper_call; checkpoints.end=(uintptr_t)caller_stop;
    int reference=capture ? open(capture->path,capture->flags|O_CLOEXEC) : -1;
    assert(!capture || reference>=0);
    sigset_t signals,previous; sigemptyset(&signals); sigaddset(&signals,SIGCHLD);
    assert(!sigprocmask(SIG_BLOCK,&signals,&previous));
    int signal_fd=signalfd(-1,&signals,SFD_CLOEXEC|SFD_NONBLOCK); assert(signal_fd>=0);
    int sockets[2],pipes[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,sockets));
    assert(!pipe2(pipes,O_CLOEXEC|O_NONBLOCK));
    int file=-1,path=-1,replacement=-1,inputs[254];
    if (exported || sending>1) {
        char name[4096];
        assert(snprintf(name,sizeof(name),"%s/capture-XXXXXX",directory_path)<(int)sizeof(name));
        file=mkostemp(name,O_CLOEXEC); assert(file>=0);
        assert(write(file,"hello",5)==5 && lseek(file,1,SEEK_SET)==1);
        path=open(name,O_PATH|O_CLOEXEC); assert(path>=0);
        if (scenario==REPLACE_CAPTURED || scenario==CLEAR_HIGH_DENIED) {
            replacement=open(name,O_RDWR|O_CLOEXEC); assert(replacement>=0);
            assert(lseek(replacement,4,SEEK_SET)==4);
        }
        assert(!unlink(name));
        for (unsigned i=0;i<exported;++i) inputs[i]=i==exported-1 ? pipes[1]
            : !i ? sockets[1] : i==2 ? path : file;
        if (scenario==INVALID_INPUT) inputs[exported-1]=127;
    }
    struct md_interception_memory *memory=md_memory_new(); assert(memory);
    assert(!md_memory_buffers_prepare(memory,1,sizeof(union md_adapter_frame),0,0));
    struct md_interception_buffers *pool=md_memory_buffers(memory);
    size_t size=md_buffers_size(pool);
    void *mapping=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_SHARED,md_buffers_fd(pool),0);
    void *stack=mmap(NULL,MD_TASK_STACK_SIZE,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    struct snapshot *snapshot=mmap(NULL,sizeof(*snapshot),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(mapping!=MAP_FAILED && stack!=MAP_FAILED && snapshot!=MAP_FAILED);
    uintptr_t top=(uintptr_t)stack+MD_TASK_STACK_SIZE;
    assert(!md_memory_buffers_mapped(memory,(uintptr_t)mapping,size));
    assert(!md_memory_stack_add(memory,top)); md_memory_stack_return(memory,top);
    struct md_interception_buffer buffer={0}; assert(!md_buffers_take(pool,&buffer));
    pid_t child=md_test_fork_seized(PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXIT|PTRACE_O_TRACESYSGOOD
        |PTRACE_O_TRACESECCOMP,MD_TEST_TRACE_RUNNING);
    if (!child) actor(sockets[1],pipes[1],file,path,replacement,protected,scenario,snapshot,sending);
    int status=wait_child(child); assert(WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP && !(status>>16));
    /* The actor publishes before its stop. Keep the peer as an identity reference. */
    int listener=md_test_receive_fd(sockets[0],MSG_CMSG_CLOEXEC|MSG_DONTWAIT);
    struct user_pt_regs saved=registers(child); assert(saved.pc==(uintptr_t)caller_ready);
    struct md_task_wait wait={0};
    int socket_events=-1;
    struct md_task_helper_callbacks callbacks={.trace=trace,.newborn=newborn,.wait=&wait,.socket_events=&socket_events};
    struct md_task_helpers *helpers=md_task_helpers_new(&callbacks); assert(helpers);
    struct md_interception_abi abi={.task_call=(uintptr_t)helper_call,.task_return=(uintptr_t)helper_return,
        .task_completed=(uintptr_t)helper_return,
        .task_clear=(uintptr_t)helper_clear,.raw_gate=(uintptr_t)md_raw_return,
        .task_inbox=(uintptr_t)helper_inbox,.buffer_admit=(uintptr_t)md_guest_buffer_admitted,
        .task_abort=(uintptr_t)helper_abort};
    struct md_task_helper_request request={.kind=MD_TASK_HELPER_FD_TABLE,.path="/proc/self/fd"};
    struct completed c={0};
    assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&request,completed,&c)==-EINVAL);
    request.path=NULL; request.flags=O_DIRECTORY;
    assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&request,completed,&c)==-EINVAL);
    request.flags=0;
    struct md_task_publication vector={.fds=pipes,.count=scenario==PUBLISH_SINGLE_RIGHT ? 1 : 2,
        .scratch=sizeof(union md_adapter_frame),
        .control=(uintptr_t)snapshot->control,.capacity=sizeof(snapshot->control)};
    if (publication(scenario))
        request=(struct md_task_helper_request){.kind=MD_TASK_HELPER_PUBLISH,
            .publication_fd=pipes[0],.flags=O_CLOEXEC,
            /* PUBLISH_CANCEL deliberately overestimates: the kernel, not
             * this hint, decides whether the duplicate actually fits. */
            .publication_limit=scenario==PUBLISH ? 1 : 2,
            .publication=scenario>=PUBLISH_SINGLE_RIGHT ? &vector : NULL};
    if (capture) request=*capture;
    if (exported) {
        request=(struct md_task_helper_request){.kind=MD_TASK_HELPER_EXPORT,
            .descriptors=inputs,.descriptor_count=exported,.captured=captured};
        struct md_task_helper_request invalid=request; invalid.descriptor_count=255;
        assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
        invalid=request; invalid.captured=NULL;
        assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
        int bad=-1; invalid=request; invalid.descriptors=&bad; invalid.descriptor_count=1;
        assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EBADF);
    }
    int directory=-1,cancelled=0,parent_exit=0; unsigned sent=0,admissions=0;
    struct md_received_fds *retained=NULL;
    struct md_mount_namespace *view=NULL; struct md_fs_anchor *origin=NULL;
    if (exported) {
        view=md_mount_namespace_new(); assert(view);
        struct md_filesystem fs={.mounts=view};
        struct md_fs_result result={.fd=file};
        struct md_fs_output output={.origin=&origin};
        md_view_capture(&fs,view,NULL,&result,&output); assert(!result.error && origin);
    }
    unsigned rounds=scenario==NORMAL || scenario==FULL ? 2 : 1;
    int slot_case=(scenario>=SLOT_DISTINCT && scenario<=SLOT_SPARE) || publication(scenario);
    int reap_first=scenario==REAP_BEFORE_RETURN || scenario==REAP_BEFORE_RESTORE;
    int borrowed=scenario==BORROWED || scenario==REAP_BEFORE_RESTORE;
    for (unsigned round=0;round<rounds;++round) {
        unsigned closers=0,wakes=0,cleanup_stops=0,duplicate_attempts=0;
        c=(struct completed){.mutate=replacement>=0,.socket=sockets[0],.source=file};
        int offered[254];
        struct md_fd_message *message=NULL;
        unsigned skip=exported==254 ? 1 : 0;
        if (exported) message=capture_message(&c,inputs+skip,exported-skip,origin,path);
        if (exported) { memcpy(offered,inputs,exported*sizeof(int)); request.descriptors=offered; }
        int destination=-1,native_anchor=-1;
        struct sockaddr_un native_name={.sun_family=AF_UNIX};
        struct md_received_fds *send_inputs=NULL;
        if (sending) {
            /* Created after fork: the source vector cannot be obtained from
             * the caller's FD numbers. Admission retains its exact inputs. */
            int connection[2]; assert(!socketpair(AF_UNIX,
                (scenario==ANCHOR_DELIVER ? SOCK_DGRAM : SOCK_STREAM)|SOCK_CLOEXEC,0,connection));
            if (scenario==ANCHOR_DELIVER) {
                int n=snprintf(native_name.sun_path,sizeof(native_name.sun_path),"%s/addressed-%d",directory_path,getpid());
                assert(n>0 && (unsigned)n<sizeof(native_name.sun_path));
                assert(!bind(connection[1],(void *)&native_name,offsetof(struct sockaddr_un,sun_path)+n+1));
                native_anchor=open(native_name.sun_path,O_PATH|O_CLOEXEC); assert(native_anchor>=0);
            }
            assert(!md_received_fds_reserve(&send_inputs,(unsigned)sending+1));
            send_inputs->fds[send_inputs->count++]=connection[0];
            for (int i=0;i<sending;++i) {
                int source=i%3==0 ? pipes[1] : i%3==1 ? file : path;
                int right=slot_case ? eventfd(i+1,EFD_NONBLOCK|EFD_CLOEXEC) : fcntl(source,F_DUPFD_CLOEXEC,0);
                assert(right>=0);
                send_inputs->fds[send_inputs->count++]=right;
            }
            destination=connection[1];
            if (scenario==PEER_CLOSED || scenario==SIGNAL_PIPE) { close(destination); destination=-1; }
            struct md_buffer_span span; assert(!md_buffer_span(&buffer,&span));
            struct send_frame *p=span.data; memset(p,0,sizeof(*p)); p->byte='s';
            uintptr_t address=md_memory_buffer_address(memory,&buffer); assert(address);
            p->vector=(struct iovec){(void *)(address+offsetof(struct send_frame,byte)),1};
            p->message=(struct msghdr){.msg_iov=(void *)(address+offsetof(struct send_frame,vector)),.msg_iovlen=1,
                .msg_control=(void *)(address+offsetof(struct send_frame,control)),.msg_controllen=CMSG_SPACE(sending*sizeof(int))};
            *(struct cmsghdr *)p->control.bytes=(struct cmsghdr){.cmsg_len=CMSG_LEN(sending*sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
            request=(struct md_task_helper_request){.kind=MD_TASK_HELPER_SEND_CAPTURED,.send_inputs=send_inputs,
                .send_import=address+offsetof(struct send_frame,import),
                .send={.message=address,.token_slot=address+offsetof(struct send_frame,control)+CMSG_LEN(0),
                    .socket=slot_case ? SOCKET_SLOT : 0,.flags=scenario==SIGNAL_PIPE ? 0 : MSG_NOSIGNAL}};
            struct md_task_helper_request invalid=request; invalid.send_inputs=NULL;
            assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
            invalid=request; invalid.send.count=1;
            assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
            invalid=request; invalid.send.token_slot=UINTPTR_MAX-1;
            assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
            invalid=request; invalid.send_import=address+span.size;
            assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
            invalid=request; invalid.send.token_slot=4097+CMSG_LEN(0);
            assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
            invalid=request; invalid.send_import=address+offsetof(struct send_frame,control);
            assert(md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&invalid,completed,&c)==-EINVAL);
            if (scenario==CONTROL_FAULT) request.send.token_slot=4096+CMSG_LEN(0);
            if (scenario==ANCHOR_REJECT || scenario==ANCHOR_CANCEL || scenario==ANCHOR_DELIVER) {
                request.send_address=address+offsetof(struct send_frame,address);
                request.send_anchor=scenario==ANCHOR_DELIVER ? native_anchor : path;
            }
        }
        /* The ordinary stop won a race with a writer-barrier interrupt. Its
         * delayed acknowledgement must not complete or cancel the helper. */
        if (scenario==INTERRUPT_OWNER || scenario==BORROWED) assert(!ptrace(PTRACE_INTERRUPT,child,0,0));
        int owner_interrupted=0,held_return=0;
        unsigned close_stops=0,bounds=0;
        int local=local_bound(scenario);
        int stop_sent=0,stop_delivered=0,stop_listened=0;
        if (borrowed || scenario==KILLED_BIRTH_BORROWED) {
            assert(md_task_checkpoint_suspend(&checkpoints,child)>=0);
            assert(!md_task_helper_borrow(helpers,child,child,MD_TASK_CALL_USER,&saved,&abi,
                memory,&buffer,&request,completed,&c));
        } else assert(!md_task_helper_begin(helpers,child,child,&saved,&abi,memory,&buffer,&request,completed,&c));
        assert(md_task_helper_owns(helpers,child,child));
        assert(!md_task_helper_owns(helpers,child+1,child));
        if (scenario==QUIESCE_NEWBORN) quiesce_newborn(helpers,child);
        if (scenario>=KILLED_BIRTH && scenario<=KILLED_BIRTH_BORROWED) {
            parent_exit=cancel_birth(helpers,child,scenario); cancelled=1;
        }
        if (native_anchor>=0) close(native_anchor);
        md_received_fds_release(send_inputs); request.send_inputs=NULL;
        if (exported) memset(offered,0xff,exported*sizeof(int));
        while (!c.called) {
            pid_t pid;
            while ((pid=waitpid(-1,&status,__WALL|WNOHANG))>0) {
                int checkpoint=md_task_checkpoint_event(&checkpoints,pid,&status); assert(checkpoint>=0);
                if (checkpoint) continue;
                unsigned event=(unsigned)status>>16;
                if ((scenario==PUBLISH || scenario==PUBLISH_CANCEL) && pid!=child
                        && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    if (r.regs[8]==SYS_fcntl && r.regs[1]==F_DUPFD_CLOEXEC) {
                        assert((long)r.regs[0]==-EMFILE);
                        ++duplicate_attempts;
                    }
                }
                if (scenario==CANCEL_BOUND && !cancelled && pid!=child && event==PTRACE_EVENT_SECCOMP
                        && registers(pid).regs[8]==SYS_pselect6) {
                    assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                }
                int hide_proc=0;
                if (((scenario==CANCEL_CLEAR && !cancelled) || scenario==CLEAR_FULL || local)
                        && pid!=child && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    hide_proc=local && r.regs[8]==SYS_close_range && (long)r.regs[0]==-ENOSYS;
                    if (local && r.regs[8]==SYS_pselect6) {
                        assert(!bounds++);
                        if (scenario==CLEAR_BOUND_DENIED) assert((long)r.regs[0]==-EPERM);
                        else assert((long)r.regs[0]>HIGH_SLOT);
                    }
                    if (r.regs[8]==SYS_close && !r.regs[0]) {
                        ++close_stops;
                        if (scenario==CANCEL_CLEAR) {
                            assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                        }
                    }
                }
                if (scenario==STOP_HELPER && pid!=child && WIFSTOPPED(status)) {
                    if (!stop_sent && event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP) {
                        assert(!syscall(SYS_tgkill,child,pid,SIGSTOP)); stop_sent=1;
                    }
                    if (!event && WSTOPSIG(status)==SIGSTOP) ++stop_delivered;
                }
                if (pid==child && event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP)
                    ++owner_interrupted;
                struct md_task_call *call=md_task_helper_call(helpers,pid);
                if (call && event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP
                        && !md_task_call_expects_interrupt(call)) {
                    assert(!md_task_call_resume(call,0));
                    continue;
                }
                if (capture && (scenario==CANCEL_CAPTURE || scenario==REPLACE_PATH)
                        && pid!=child && WIFSTOPPED(status) && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    if (r.pc==(uintptr_t)helper_return+4 && r.regs[8]==SYS_openat && (long)r.regs[0]>=0) {
                        if (scenario==CANCEL_CAPTURE) {
                            assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                        } else {
                            assert(!unlink(capture->path));
                            int replacement=open(capture->path,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
                            assert(replacement>=0); close(replacement);
                        }
                    }
                }
                if ((scenario==CANCEL_EXPORT || scenario==CANCEL_SECOND) && !cancelled && pid!=child && WIFSTOPPED(status)
                        && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    if (r.pc==(uintptr_t)helper_return+4 && r.regs[8]==SYS_sendmsg) {
                        ++sent;
                        if (scenario==CANCEL_EXPORT || sent==2) {
                            assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                        }
                    }
                }
                if ((scenario==PUBLISH_SPARE_CANCEL || scenario==PUBLISH_SPARE_INTERRUPT)
                        && pid!=child && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    if (!cancelled && r.regs[8]==SYS_fcntl && r.regs[0]==1) {
                        assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                    }
                    /* A delayed barrier can stop either cleanup call before
                     * it runs. The shared table must lose both endpoints. */
                    if (scenario==PUBLISH_SPARE_INTERRUPT && cancelled && cleanup_stops<2)
                        assert(!ptrace(PTRACE_INTERRUPT,pid,0,0));
                }
                if (scenario==PUBLISH_SPARE_INTERRUPT && cancelled && pid!=child
                        && event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP) {
                    struct user_pt_regs r=registers(pid);
                    assert(r.regs[8]==SYS_close && r.regs[0]==cleanup_stops);
                    ++cleanup_stops;
                }
                if ((scenario==PUBLISH_COMMITTED || scenario==PUBLISH_SPARE_COMMITTED || scenario==PUBLISH_VECTOR_COMMITTED)
                        && !cancelled && pid!=child && WIFSTOPPED(status)
                        && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    if (r.pc==(uintptr_t)helper_return+4 && r.regs[8]==SYS_recvmmsg) {
                        assert(r.regs[0]==(scenario==PUBLISH_SPARE_COMMITTED ? 1 : 2));
                        assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                    }
                }
                if ((scenario==CANCEL_IMPORT || scenario==ANCHOR_CANCEL) && !cancelled && pid!=child && WIFSTOPPED(status)
                        && event==MD_TASK_CHECKPOINT_EVENT) {
                    struct user_pt_regs r=registers(pid);
                    if (r.pc==(uintptr_t)helper_return+4 && r.regs[8]==SYS_recvmsg) {
                        assert((long)r.regs[0]==sizeof(uint64_t));
                        assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                    }
                }
                if (scenario==NORMAL && pid!=child && event==PTRACE_EVENT_EXIT) {
                    assert(md_task_helper_retiring(helpers,child,pid));
                    assert(!md_task_helper_retiring(helpers,child+1,pid));
                    assert(!md_task_helper_retiring(helpers,child,child));
                }
                /* Block both proc opens only for the observer's lookup.
                 * The clone still owns slot 511 above its lowered hard limit. */
                struct rlimit saved_limit;
                if (hide_proc) {
                    assert(!getrlimit(RLIMIT_NOFILE,&saved_limit));
                    assert(!setrlimit(RLIMIT_NOFILE,&(struct rlimit){0,saved_limit.rlim_max}));
                }
                int handled=md_task_helper_event(helpers,pid,status);
                if (hide_proc) assert(!setrlimit(RLIMIT_NOFILE,&saved_limit));
                if (scenario==STOP_HELPER && pid!=child && WIFSTOPPED(status)
                        && event==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGSTOP) {
                    assert(handled==1 && !c.called && !stop_listened++);
                    assert(!kill(child,SIGCONT));
                }
                if (pid==child && event==PTRACE_EVENT_CLONE) {
                    assert(wait.members==1 && wait.cursor && wait.cursor->pid!=child);
                    if (reap_first) {
                        assert(md_task_helper_owns(helpers,child,wait.cursor->pid));
                        assert(md_task_helper_memory(helpers,wait.cursor->pid)==memory);
                        held_return=wait_child(child);
                        if (borrowed) {
                            assert(WIFSTOPPED(held_return) && WSTOPSIG(held_return)==(SIGTRAP|0x80));
                            assert(md_task_helper_event(helpers,child,held_return)==1);
                            held_return=wait_child(child);
                            assert((unsigned)held_return>>16==PTRACE_EVENT_STOP && WSTOPSIG(held_return)==SIGTRAP);
                        } else assert((unsigned)held_return>>16==MD_TASK_CHECKPOINT_EVENT);
                    }
                }
                if (pid!=child && event==PTRACE_EVENT_CLONE) {
                    assert((scenario==EXACT_SLOTS || slot_case) && !closers++);
                    assert(wait.members==2 && wait.cursor);
                }
                if (WIFEXITED(status) || WIFSIGNALED(status)) {
                    assert(!md_task_helper_retiring(helpers,child,pid));
                    if (closers && !c.called && wait.members) assert(wait.members==1 && wait.cursor);
                    else assert(!wait.members && !wait.cursor);
                    if (reap_first) {
                        /* The clone result still names the child, but a new
                         * occupant of its TID belongs to a different task. */
                        assert(held_return && pid!=child && handled==1 && !c.called);
                        assert(md_task_helper_owns(helpers,child,child));
                        assert(!md_task_helper_owns(helpers,child,pid));
                        assert(!md_task_helper_memory(helpers,pid));
                        assert(!md_task_helper_event(helpers,pid,0));
                        struct seccomp_notif other={.pid=pid};
                        assert(!md_task_helper_notification(helpers,-1,&other));
                        assert(md_task_helper_event(helpers,child,held_return)==1 && c.called==1);
                    }
                }
                if (handled<0) fprintf(stderr,"helper event pid=%d owner=%d status=%x error=%d\n",pid,child,status,handled);
                assert(handled>=0);
                if (!handled) {
                    if (scenario==STOP_HELPER && pid==child && group_event(pid,status,&owner_listening)) continue;
                    if (scenario==STOP_HELPER && pid==child && !event && WSTOPSIG(status)==SIGCONT) {
                        assert(!continued++);
                        assert(!trace(PTRACE_CONT,child,0,(void *)(uintptr_t)SIGCONT));
                    } else if (cancelled && pid==child) assert(WIFSTOPPED(status));
                    else {
                        if (!(pid!=child && WIFSTOPPED(status) && event==PTRACE_EVENT_STOP && !early_child))
                            fprintf(stderr,"unhandled helper event scenario=%d protected=%d pid=%d owner=%d status=%#x early=%d called=%d\n",
                                scenario,protected,pid,child,status,early_child,c.called);
                        assert(pid!=child && WIFSTOPPED(status) && event==PTRACE_EVENT_STOP && !early_child);
                        early_child=pid;
                    }
                }
            }
            assert(pid==0 || (pid<0 && errno==ECHILD));
            if (c.called) break;
            struct pollfd fds[]={{signal_fd,POLLIN,0},{listener,POLLIN,0},{socket_events,POLLIN,0}};
            /* EVENT_WAIT: ptrace SIGCHLD, admission or channel dequeue;
             * alarm fails missing completion/reaping. */
            int ready; do { ready=poll(fds,3,-1); } while (ready<0 && errno==EINTR);
            assert(ready>0);
            if (fds[0].revents&POLLIN) {
                struct signalfd_siginfo signal;
                while (read(signal_fd,&signal,sizeof(signal))==(ssize_t)sizeof(signal)) {}
                assert(errno==EAGAIN);
            }
            if (fds[1].revents&POLLIN) {
                struct seccomp_notif q={0}; assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&q));
                ++admissions;
                if (!cancelled && (scenario==CANCEL_CHANNEL || (scenario==CANCEL_RIGHT && admissions==2))) {
                    assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                } else assert(md_task_helper_notification(helpers,listener,&q)==1);
            }
            if (fds[2].revents&POLLIN) {
                struct epoll_event event;
                assert(epoll_wait(socket_events,&event,1,0)==1 && (event.data.u64&MD_TASK_HELPER_EVENT_BIT));
                assert(!wakes++ && closers==1);
                if (scenario==SLOT_CANCEL || scenario==PUBLISH_CANCEL || scenario==PUBLISH_VECTOR_CANCEL) {
                    assert(!md_task_helper_detach(helpers,child)); cancelled=1;
                }
                assert(!md_task_helper_socket_ready(helpers,event.data.u64));
            }
        }
        assert(c.called==1 && !md_task_helpers_count(helpers) && !early_child);
        if (slot_case) assert(closers==(scenario!=SLOT_SPARE && scenario!=PUBLISH_VECTOR_DENIED
            && !spare_publication(scenario)) && wakes==closers);
        if (spare_publication(scenario))
            assert(cancelled==(scenario==PUBLISH_SPARE_CANCEL || scenario==PUBLISH_SPARE_INTERRUPT
                || scenario==PUBLISH_SPARE_COMMITTED));
        if (scenario==PUBLISH_SPARE_INTERRUPT) assert(cleanup_stops==2);
        if (scenario==PUBLISH || scenario==PUBLISH_CANCEL)
            assert(duplicate_attempts==(scenario==PUBLISH_CANCEL));
        if (scenario==SLOT_CANCEL || scenario==PUBLISH_CANCEL || scenario==PUBLISH_COMMITTED
                || scenario==PUBLISH_VECTOR_CANCEL || scenario==PUBLISH_VECTOR_COMMITTED) assert(cancelled);
        if (scenario==CANCEL_CLEAR || scenario==CANCEL_BOUND) assert(cancelled && !admissions);
        /* 256 occupied slots and a sparse high writer. Cleanup must not
         * synchronize with the supervisor once per discarded descriptor. */
        if (scenario==CLEAR_FULL || local) assert(close_stops<32);
        if (local) assert(bounds==1);
        if (scenario==CLEAR_BOUND_DENIED || scenario==CANCEL_BOUND) assert(!admissions && !close_stops);
        if (scenario==CLEAR_HIGH_DENIED || scenario==CLEAR_DENIED) assert(!admissions);
        if (scenario==CLEAR_EMPTY) assert(admissions);
        if (scenario==STOP_HELPER) assert(stop_sent==1 && stop_delivered==1 && stop_listened==1);
        assert(!md_task_helper_owns(helpers,child,child));
        if (borrowed) {
            struct user_pt_regs restored=registers(child);
            assert(!memcmp(&restored,&saved,sizeof(saved)));
            md_task_checkpoint_restore(&checkpoints,child);
        }
        assert(!wait.members && !wait.cursor);
        assert(scenario!=INTERRUPT_OWNER || owner_interrupted==1);
        assert(c.captured==(exported && scenario!=CLONE_DENIED && scenario!=CLONE_TRAPPED ? 1 : 0));
        if (c.files) {
            assert((scenario==CLONE_DENIED || scenario==CLONE_TRAPPED) && md_fd_order_cancel(&c.turn)==1
                && !md_fd_order_complete(&c.turn));
            md_fd_origins_release(c.files); c.files=NULL;
        }
        assert(!c.turn.table && !c.mutation.table);
        assert(md_memory_stack_take(memory)==top); md_memory_stack_return(memory,top);
        /* A completed send cannot be rolled back by detaching its caller;
         * preserving the committed byte count prevents accidental replay. */
        if (scenario==PUBLISH_VECTOR_CANCEL || scenario==PUBLISH_VECTOR_DENIED) {
            assert(c.result.value==(scenario==PUBLISH_VECTOR_DENIED ? -EPERM : -ECANCELED));
            assert(c.result.descriptor==-1 && !vector.used && !vector.flags && !c.result.signal.si_signo);
        } else if (request.publication) {
            assert(c.result.value==0 && c.result.descriptor==-1);
            unsigned count=scenario==PUBLISH_PREFIX ? 1 : vector.count;
            assert(vector.used==CMSG_SPACE(count*sizeof(int)));
            assert(!!(vector.flags&MSG_CTRUNC)==(scenario==PUBLISH_PREFIX));
            const struct cmsghdr *h=(const void *)snapshot->control;
            assert(h->cmsg_level==SOL_SOCKET && h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(count*sizeof(int)));
            int fds[2]; memcpy(fds,CMSG_DATA(h),count*sizeof(int));
            assert(fds[0]==0 && (count==1 || fds[1]==1));
        } else if (scenario==PUBLISH || scenario==PUBLISH_COMMITTED || scenario==PUBLISH_SPARE
                || scenario==PUBLISH_SPARE_COMMITTED)
            assert(c.result.value==0 && c.result.descriptor==-1);
        else if (sending && cancelled && scenario==CANCEL_EXPORT) assert(c.result.value==1 && c.result.descriptor==-1);
        else if (cancelled || scenario==KILLED_OPEN) assert(c.result.value==-ECANCELED && c.result.descriptor==-1);
        else if (scenario==DENIED || scenario==IMPORT_DENIED || scenario==CLOSE_DENIED || scenario==CLEAR_DENIED
                || scenario==CLEAR_HIGH_DENIED || scenario==SLOT_DENIED || scenario==PUBLISH_DUP_DENIED)
            assert(c.result.value==-EACCES && c.result.descriptor==-1);
        else if (scenario==NO_SLOT || scenario==ONE_SLOT || scenario==PREFIX_SLOTS || scenario==CLEAR_EMPTY)
            assert(c.result.value==-EMFILE && c.result.descriptor==-1);
        else if (scenario==INVALID_INPUT) assert(c.result.value==-EBADF && c.result.descriptor==-1);
        else if (scenario==CONTROL_FAULT) assert(c.result.value==-EMFILE && c.result.descriptor==-1);
        else if (scenario==ANCHOR_REJECT) assert(c.result.value==-EISCONN && c.result.descriptor==-1);
        else if (scenario==CLONE_DENIED || scenario==CLEAR_BOUND_DENIED)
            assert(c.result.value==-EPERM && c.result.descriptor==-1);
        else if (scenario==CLONE_TRAPPED) assert(c.result.value==-EOPNOTSUPP && c.result.descriptor==-1);
        else if (scenario==FILTER_EPIPE || scenario==PEER_CLOSED || scenario==SIGNAL_PIPE)
            assert(c.result.value==-EPIPE && c.result.descriptor==-1);
        else if (sending) {
            if (c.result.value!=1) fprintf(stderr,"captured send protected=%d scenario=%d rights=%d round=%u result=%ld admissions=%u\n",
                protected,scenario,sending,round,c.result.value,admissions);
            assert(c.result.value==1 && c.result.descriptor==-1 && !c.result.received);
        }
        else if (exported) {
            if (c.result.value || c.result.descriptor!=-1 || !c.result.received
                    || c.result.received->count!=exported || c.result.received->origins)
                fprintf(stderr,"export protected=%d scenario=%d round=%u value=%ld fd=%d count=%u expected=%u origins=%p\n",
                    protected,scenario,round,c.result.value,c.result.descriptor,
                    c.result.received ? c.result.received->count : 0,exported,
                    (void *)(c.result.received ? c.result.received->origins : NULL));
            assert(!c.result.value && c.result.descriptor==-1 && c.result.received
                && c.result.received->count==exported && !c.result.received->origins);
            for (unsigned i=0;i<exported;++i) {
                struct stat original,actual;
                assert(!fstat(inputs[i],&original) && !fstat(c.result.received->fds[i],&actual)
                    && original.st_dev==actual.st_dev && original.st_ino==actual.st_ino);
                assert(fcntl(c.result.received->fds[i],F_GETFD)==FD_CLOEXEC);
                assert(md_test_status_flags(c.result.received->fds[i])==md_test_status_flags(inputs[i]));
            }
            struct md_fd_object *annotations[254]={0};
            memcpy(annotations+skip,md_fd_message_origins(message),(exported-skip)*sizeof(*annotations));
            for (unsigned i=0;i<exported;++i)
                if (annotations[i]) assert(!md_fs_anchor_check_fd(md_fs_anchor_from_object(annotations[i]),c.result.received->fds[i]));
            assert(!md_received_fds_annotate(c.result.received,annotations,exported));
            md_received_fds_release(retained); retained=c.result.received;
        }
        else {
            if (c.result.value) fprintf(stderr,"capture=%s protected=%d scenario=%d result=%ld\n",
                capture ? capture->path : "fd-table",protected,scenario,c.result.value);
            assert(!c.result.value && c.result.descriptor>=0);
            if (capture) {
                struct stat expected,actual;
                assert(!fstat(reference,&expected) && !fstat(c.result.descriptor,&actual));
                assert(expected.st_dev==actual.st_dev && expected.st_ino==actual.st_ino
                    && expected.st_mode==actual.st_mode && expected.st_rdev==actual.st_rdev);
                int flags=fcntl(c.result.descriptor,F_GETFL),original=fcntl(reference,F_GETFL);
                assert(flags>=0 && original>=0 && (flags==original
                    || (capture->dentry_only && flags==(original&~O_NOFOLLOW))));
                assert(fcntl(c.result.descriptor,F_GETFD)==FD_CLOEXEC);
                if (capture->directory_limit) {
                    assert(c.result.directory && c.result.directory_size && c.result.directory_size<=capture->directory_limit);
                    size_t at=0;
                    while (at<c.result.directory_size) {
                        struct md_directory_entry entry;
                        assert(md_directory_record_read((char *)c.result.directory+at,c.result.directory_size-at,&entry));
                        at+=entry.size;
                    }
                    assert(c.result.metadata.st_ino==expected.st_ino);
                }
            } else check_directory(c.result.descriptor,snapshot);
            if (directory>=0) close(directory);
            directory=c.result.descriptor;
        }
        if (!exported || c.result.value) assert(!c.result.received);
        if (sending) {
            assert(c.result.signal.si_signo==(scenario==SIGNAL_PIPE ? SIGPIPE : 0));
            if (destination>=0) {
                int delivered=scenario==NORMAL || scenario==FULL || scenario==CLEAR_FULL || scenario==CANCEL_EXPORT || scenario==EXACT_SLOTS
                    || scenario==SLOT_DISTINCT || scenario==SLOT_SPARE
                    || scenario==ANCHOR_DELIVER || scenario==INTERRUPT_OWNER || scenario==QUIESCE_NEWBORN;
                if (delivered) {
                    char byte; struct iovec io={&byte,1};
                    union { struct cmsghdr align; char bytes[CMSG_SPACE(253*sizeof(int))]; } control={0};
                    struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
                    assert(recvmsg(destination,&msg,MSG_CMSG_CLOEXEC|MSG_DONTWAIT)==1 && byte=='s'
                        && !(msg.msg_flags&(MSG_CTRUNC|MSG_TRUNC)));
                    struct cmsghdr *h=CMSG_FIRSTHDR(&msg);
                    assert(h && h->cmsg_type==SCM_RIGHTS && h->cmsg_level==SOL_SOCKET
                        && h->cmsg_len==CMSG_LEN(sending*sizeof(int)) && !CMSG_NXTHDR(&msg,h));
                    int rights[253]; memcpy(rights,CMSG_DATA(h),sending*sizeof(int));
                    for (int i=0;i<sending;++i) {
                        if (slot_case) {
                            uint64_t value=0;
                            assert(fcntl(rights[i],F_GETFD)==FD_CLOEXEC);
                            assert(read(rights[i],&value,sizeof(value))==sizeof(value) && value==(unsigned)i+1);
                            assert(!close(rights[i]));
                            continue;
                        }
                        int source=i%3==0 ? pipes[1] : i%3==1 ? file : path;
                        struct stat a,b;
                        assert(!fstat(rights[i],&a) && !fstat(source,&b) && a.st_dev==b.st_dev && a.st_ino==b.st_ino);
                        assert(fcntl(rights[i],F_GETFD)==FD_CLOEXEC && md_test_status_flags(rights[i])==md_test_status_flags(source));
                        if (i%3==1) assert(lseek(rights[i],0,SEEK_CUR)==1);
                        close(rights[i]);
                    }
                }
                char byte;
                if (scenario==ANCHOR_DELIVER) assert(recv(destination,&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
                else assert(!recv(destination,&byte,1,MSG_DONTWAIT));
                close(destination);
            }
        }
        free(c.result.directory);
        if (scenario==ANCHOR_DELIVER) assert(!unlink(native_name.sun_path));
        md_fd_message_release(message);
    }
    /* For the spare-slot cases resume the detached actor as a surviving
     * table observer: verify cleanup both before and after the receipt. */
    int terminate=cancelled && !spare_publication(scenario);
    if (terminate) { if (!parent_exit) assert(!kill(child,SIGKILL)); }
    else {
        struct iovec io={&saved,sizeof(saved)}; assert(!trace(PTRACE_SETREGSET,child,(void *)NT_PRSTATUS,&io));
        assert(!trace(PTRACE_CONT,child,0,0));
    }
    status=parent_exit ? parent_exit : wait_child(child);
    unsigned wakeups=0;
    while (!terminate && (scenario==QUIESCE_NEWBORN || scenario==STOP_HELPER)
            && WIFSTOPPED(status)) {
        unsigned event=(unsigned)status>>16;
        int signal=WSTOPSIG(status),deliver=0;
        if (scenario==STOP_HELPER && group_event(child,status,&owner_listening)) { status=wait_child(child); continue; }
        if (event==PTRACE_EVENT_STOP && signal==SIGTRAP) assert(!wakeups++);
        else if (scenario==STOP_HELPER && !event && signal==SIGCONT) {
            assert(!continued++); deliver=SIGCONT;
        } else break;
        /* Barrier and CONT wake acknowledgements can arrive after helper
         * completion. Resume the restored caller without replaying its work. */
        assert(!ptrace(PTRACE_CONT,child,0,(void *)(uintptr_t)deliver)); status=wait_child(child);
    }
    if (!WIFSTOPPED(status) || (unsigned)status>>16!=PTRACE_EVENT_EXIT)
        fprintf(stderr,"helper owner exit protected=%d scenario=%d exported=%u sending=%d cancelled=%d status=%#x\n",
            protected,scenario,exported,sending,cancelled,status);
    assert(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_EXIT);
    if (scenario==STOP_HELPER) assert(continued==1);
    assert(!ptrace(PTRACE_CONT,child,0,0)); status=wait_child(child);
    assert(terminate ? WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL : WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!close(pipes[1])); char byte;
    if (retained) {
        assert(write(retained->fds[exported-1],"p",1)==1 && read(pipes[0],&byte,1)==1 && byte=='p');
        if (exported>3) {
            assert(read(retained->fds[1],&byte,1)==1 && byte=='e');
            assert(lseek(retained->fds[3],0,SEEK_CUR)==2 && lseek(file,0,SEEK_CUR)==2);
        }
        md_received_fds_release(retained);
    }
    assert(!read(pipes[0],&byte,1));
    if (file>=0) { close(file); close(path); }
    if (replacement>=0) close(replacement);
    md_fs_anchor_release(origin); md_mount_namespace_release(view);
    if (directory>=0) {
        struct md_fd_table_observation o={0};
        if (!capture) assert(md_fd_table_observation_begin(&o,directory,3)==-ENOENT);
        close(directory);
    }
    if (reference>=0) close(reference);
    md_task_helpers_destroy(helpers); assert(!md_buffer_release(&buffer)); md_memory_release(memory);
    assert(!checkpoints.count);
    assert(!munmap(mapping,size) && !munmap(stack,MD_TASK_STACK_SIZE) && !munmap(snapshot,sizeof(*snapshot)));
    if (socket_events>=0) assert(!close(socket_events));
    close(pipes[0]); close(listener); close(sockets[0]); close(sockets[1]); close(signal_fd);
    assert(!sigprocmask(SIG_SETMASK,&previous,NULL));
    assert(md_test_open_fds()==before);
    printf("PASS task helper FD custody protected=%d scenario=%d exported=%u sending=%d capture=%s rounds=%u\n",
        protected,scenario,exported,sending,capture ? capture->path : "none",rounds);
}
static void exercise(int protected, enum scenario scenario, unsigned exported, int sending) {
    exercise_request(protected,scenario,exported,sending,NULL);
}
static void path_captures(void) {
    char name[4096],link[4096];
    assert(snprintf(name,sizeof(name),"%s/path-XXXXXX",directory_path)<(int)sizeof(name));
    int fd=mkstemp(name); assert(fd>=0); close(fd);
    assert(snprintf(link,sizeof(link),"%s.link",name)<(int)sizeof(link));
    assert(!symlink(name,link));
    struct md_task_helper_request request={.kind=MD_TASK_HELPER_CAPTURE,.path=name,.flags=O_PATH};
    for (int protected=0;protected<2;++protected) {
        enum scenario scenarios[]={NORMAL,FULL,DENIED,KILLED_OPEN,CANCEL_CHANNEL,CANCEL_CAPTURE,REPLACE_PATH,
            CLONE_DENIED,CLONE_TRAPPED,CLEAR_DENIED};
        for (unsigned i=0;i<sizeof(scenarios)/sizeof(*scenarios);++i)
            exercise_request(protected,scenarios[i],0,0,&request);
        exercise_request(protected,BORROWED,0,0,&request);
        request.path=link; request.flags=O_PATH|O_NOFOLLOW;
        exercise_request(protected,NORMAL,0,0,&request);
        request.dentry_only=1;
        exercise_request(protected,NORMAL,0,0,&request);
        request.dentry_only=0;
        request.path=directory_path; request.flags=O_PATH|O_DIRECTORY;
        exercise_request(protected,NORMAL,0,0,&request);
        request.flags=O_DIRECTORY|O_NONBLOCK|O_CLOEXEC;
        exercise_request(protected,NORMAL,0,0,&request);
        exercise_request(protected,BORROWED,0,0,&request);
        request.directory_limit=65536; request.capture_metadata=1;
        exercise_request(protected,NORMAL,0,0,&request);
        exercise_request(protected,BORROWED,0,0,&request);
        exercise_request(protected,CANCEL_CAPTURE,0,0,&request);
        request.directory_limit=0; request.capture_metadata=0;
        request.path=name; request.flags=O_PATH;
    }
    assert(!unlink(link) && !unlink(name));
    request.path="/dev/full";
    exercise_request(0,NORMAL,0,0,&request);
}
static void reap_before_return(void) {
    for (int protected=0;protected<2;++protected)
        for (enum scenario s=REAP_BEFORE_RETURN;s<=REAP_BEFORE_RESTORE;++s) {
            exercise(protected,s,0,0);
            exercise(protected,s,254,0);
        }
}
int main(int argc, char **argv) {
    assert(argc==2 || argc==3); directory_path=argv[1];
    setvbuf(stdout,NULL,_IOLBF,0); alarm(90);
    md_test_prepare_fd_export();
    if (argc==3 && !strcmp(argv[2],"--native-anchor")) {
        for (int protected=0;protected<2;++protected) exercise(protected,ANCHOR_DELIVER,0,253);
        puts("PASS captured native pathname delivery and exact release"); return 0;
    }
    assert(argc==2 || !strcmp(argv[2],"--reap"));
    reap_before_return();
    if (argc==3) return 0;
    native_control_fault();
    for (int protected=0;protected<2;++protected) {
        for (enum scenario s=PUBLISH;s<=PUBLISH_VECTOR_COMMITTED;++s) exercise(protected,s,0,0);
        for (enum scenario s=KILLED_BIRTH;s<=KILLED_BIRTH_BORROWED;++s) {
            exercise(protected,s,0,0);
            exercise(protected,s,254,0);
        }
        exercise(protected,STOP_HELPER,0,0);
        exercise(protected,QUIESCE_NEWBORN,0,0);
        exercise(protected,QUIESCE_NEWBORN,254,0);
        exercise(protected,QUIESCE_NEWBORN,0,253);
    }
    path_captures();
    for (int protected=0;protected<2;++protected) {
        exercise(protected,CLEAR_FULL,0,0);
        exercise(protected,CLEAR_FULL,254,0);
        exercise(protected,CLEAR_FULL,0,253);
        exercise(protected,CLEAR_EMPTY,0,1);
        exercise(protected,CLEAR_HIGH_DENIED,254,0);
        exercise(protected,CANCEL_CLEAR,0,0);
        exercise(protected,CLEAR_LOCAL,254,0);
        exercise(protected,CLEAR_BOUND_DENIED,0,0);
        exercise(protected,CANCEL_BOUND,0,0);
    }
    for (int protected=0;protected<2;++protected)
        for (enum scenario s=NORMAL;s<=CANCEL_EXPORT;++s) exercise(protected,s,0,0);
    for (int protected=0;protected<2;++protected) {
        exercise(protected,INTERRUPT_OWNER,0,0);
        exercise(protected,INTERRUPT_OWNER,254,0);
        exercise(protected,INTERRUPT_OWNER,0,253);
        for (enum scenario s=NORMAL;s<=CLONE_DENIED;++s) exercise(protected,s,254,0);
        exercise(protected,NORMAL,1,0);
        for (enum scenario s=NORMAL;s<=SIGNAL_PIPE;++s)
            if (s!=CANCEL_SECOND && s!=INVALID_INPUT && s!=REPLACE_CAPTURED) exercise(protected,s,0,1);
        for (enum scenario s=NORMAL;s<=CLOSE_DENIED;++s)
            if (s!=CANCEL_SECOND && s!=INVALID_INPUT && s!=REPLACE_CAPTURED) exercise(protected,s,0,253);
        for (enum scenario s=CONTROL_FAULT;s<=ANCHOR_CANCEL;++s) exercise(protected,s,0,253);
    }
    /* Force the same missing-ioctl path on hosts that support ADDFD. */
    struct sock_filter rules[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_ioctl,0,2),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_IOCTL_NOTIF_ADDFD,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOTTY),
    };
    struct sock_fprog filter={sizeof(rules)/sizeof(*rules),rules};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&filter));
    for (int protected=0;protected<2;++protected)
        for (enum scenario s=SLOT_DISTINCT;s<=SLOT_SPARE;++s) exercise(protected,s,0,253);
    puts("PASS production FD table helper custody and cancellation"); return 0;
}
