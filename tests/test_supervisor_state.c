/* Compile the actual coordinator; only external admission/accounting boundaries
 * are fault-injected. No duplicate model of its state machine or product hooks. */
#define main supervisor_program_main
#include "../src/supervisor.c"
#undef main
#include <limits.h>
#include "test_capabilities.h"
#include "test_private_files.h"
#include "test_fd_count.h"
#include "fd_inbox.h"
#include "test_fd_flags.h"
#include "test_robust_abi.h"
#include "test_seized_child.h"
#include "notification_id.h"
#include "../src/supervisor_identity.c"
#include "../src/supervisor_signals.c"
#include "../src/supervisor_seccomp.c"
#include "../src/supervisor_readiness.c"
#include "../src/supervisor_task.c"
#include "../src/supervisor_execution.c"
#include "../src/supervisor_transfer.c"
#include "../src/supervisor_domain.c"
#include "../src/supervisor_descriptors.c"
#include "../src/supervisor_actors.c"
#include "../src/supervisor_memory.c"
#include "../src/supervisor_fs.c"
#include "../src/supervisor_proc.c"
#include "../src/supervisor_notifications.c"
#include "../src/supervisor_io.c"
#include "../src/supervisor_debug.c"
#include "../src/supervisor_robust.c"
#include "../src/supervisor_image.c"
#include <assert.h>
#include "fs_mount_internal.h"
#include "seccomp_notify.h"
#include "task_pending.h"
#include "private_tree.h"
#include "full_device.h"
#include "readonly_file.h"
#include <sqlite3.h>

/* Use an unallocatable Linux TID when a simulated task can reach a real
 * kernel lookup. Tests of real process access use an owned task instead. */
enum { MODEL_TID=1000000000 };

static void statistics_record_boundary(void) {
    /* A packet socket exposes each write without a timing race against another writer. */
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    int saved=dup(STDERR_FILENO);
    assert(saved>=0 && dup2(pair[0],STDERR_FILENO)==STDERR_FILENO);
    close(pair[0]);
    supervisor_record("RECORD {\"name\":\"%0256u\"}\n",42u);
    assert(dup2(saved,STDERR_FILENO)==STDERR_FILENO);
    close(saved);
    char expected[320],actual[320];
    int n=snprintf(expected,sizeof(expected),"RECORD {\"name\":\"%0256u\"}\n",42u);
    assert(recv(pair[1],actual,sizeof(actual),MSG_DONTWAIT)==n);
    assert(!memcmp(expected,actual,n));
    close(pair[1]);
}

static void stopped_call_context(void) {
    const unsigned stops[]={PTRACE_SYSCALL_INFO_ENTRY,PTRACE_SYSCALL_INFO_SECCOMP};
    for (unsigned i=0;i<sizeof(stops)/sizeof(*stops);++i) {
        struct user_pt_regs regs={.pc=0x1004,.regs={7,[2]=42,[8]=SYS_getpid}};
        struct ptrace_syscall_info info={.op=stops[i],
            .arch=AUDIT_ARCH_AARCH64,.instruction_pointer=regs.pc};
        info.entry.nr=SYS_getpgid; info.entry.args[0]=23;
        struct seccomp_data execution=syscall_stopped(&regs,&info),policy=syscall_policy(&regs,&info);
        assert(execution.nr==SYS_getpgid && execution.args[0]==7 && execution.args[2]==42);
        assert(policy.nr==SYS_getpgid && policy.args[0]==23 && policy.args[2]==42);
        regs.pc+=4;
        policy=syscall_policy(&regs,&info);
        assert(policy.nr==SYS_getpid && policy.args[0]==7);
        regs.pc=info.instruction_pointer;
        info.op=PTRACE_SYSCALL_INFO_EXIT;
        policy=syscall_policy(&regs,&info);
        assert(policy.nr==SYS_getpid && policy.args[0]==7);
    }
}

static void proc_call_context(void) {
    struct thread t={.execution={.request={.nr=SYS_read,.args={3,0x4000,16},
        .instruction_pointer=0x1004},.registers={.sp=0x8000}}};
    struct md_proc_syscall_view view={0};
    assert(!proc_retained_syscall(NULL,&view));
    const enum phase native[]={IDLE,NATIVE_WAIT,ADAPTER_NATIVE};
    for (unsigned i=0;i<sizeof(native)/sizeof(*native);++i) {
        t.phase=native[i]; assert(!proc_retained_syscall(&t,&view));
    }
    const enum phase retained[]={WATCH_READ,IPC_WAITING,SOCKET_WAITING,FILE_WAITING,
        CONTROL_WAITING,CLOSE_WAITING,EPOLL_WAIT,DEBUG_PARK_EXIT};
    for (unsigned i=0;i<sizeof(retained)/sizeof(*retained);++i) {
        t.phase=retained[i]; assert(proc_retained_syscall(&t,&view));
        assert(view.number==SYS_read && view.args[0]==3 && view.args[1]==0x4000
            && view.args[2]==16 && view.stack==0x8000 && view.instruction==0x1004);
    }
    puts("PASS proc syscall: retained waits publish their call; native waits retain kernel observation");
}

static void filesystem_control_metadata(void) {
    struct md_filesystem fs={0};
    struct md_fs_anchor *origin=NULL;
    struct md_fs_result backing={.fd=memfd_create("control-metadata",MFD_CLOEXEC)};
    assert(backing.fd>=0);
    md_view_capture(&fs,NULL,NULL,&backing,&(struct md_fs_output){.origin=&origin});
    assert(!backing.error && origin);
    struct md_control_file image=md_readonly_file_new(backing.fd);
    assert(image.ops && !close(backing.fd));
    struct stat st={.st_mode=S_IFCHR|0666};
    struct md_control_file control=md_full_device_new(&st,origin); assert(control.ops);
    md_fs_anchor_release(origin);
    struct md_identity identity={0};
    struct md_control_opener opener={.identity=&identity};
    for (unsigned path=0;path<2;++path) {
        struct md_proc_file *file=md_proc_file_open_control(control.ops,control.context,&opener,
            path ? O_PATH : O_RDWR); assert(file);
        assert(md_proc_file_origin(file)==origin);
        struct md_control_file selected=control;
        assert(!control_file_query(md_proc_file_object(file),MD_FS_FSTAT,&selected));
        assert(!selected.ops && !selected.context);
        assert(control_file_query(md_proc_file_object(file),MD_FS_FDINFO,&selected)==1);
        assert(selected.ops==control.ops && selected.context==control.context);
        md_proc_file_release(file);
        /* An anonymous reader of the same backing has no filesystem placement. */
        file=md_proc_file_open_control(image.ops,image.context,&opener,path ? O_PATH : O_RDONLY);
        assert(file && !md_proc_file_origin(file));
        assert(control_file_query(md_proc_file_object(file),MD_FS_FSTAT,&selected)==1);
        assert(selected.ops==image.ops && selected.context==image.context);
        md_proc_file_release(file);
    }
    md_control_file_release(image);
    md_control_file_release(control);
    puts("PASS filesystem device metadata: inode-owned stat, retained IO and descriptor information");
}

static unsigned pending_test_count,pending_test_calls,pending_test_seen;
static unsigned borrowed_resumes;
static void scalar_stopped_transport(void) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
        raise(SIGSTOP);
        _exit(0);
    }
    int status;
    assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
    struct thread t={.pid=child,.kernel_stopped=1};
    struct user_pt_regs expected,actual;
    struct iovec io={&expected,sizeof(expected)};
    assert(!ptrace(PTRACE_GETREGSET,child,(void *)NT_PRSTATUS,&io));
    const long values[]={0,7,-EINTR,-EACCES,RESTART_SIGNAL,LONG_MIN,LONG_MAX};
    for (unsigned i=0;i<sizeof(values)/sizeof(*values);++i) {
        assert(set_stopped_result(&t,values[i]));
        struct { uint64_t before; long result; uint64_t after; } out={0x12345678,0,0x87654321};
        assert(stopped_result(&t,&out.result) && out.result==values[i]);
        assert(out.before==0x12345678 && out.after==0x87654321);
        io=(struct iovec){&actual,sizeof(actual)};
        assert(!ptrace(PTRACE_GETREGSET,child,(void *)NT_PRSTATUS,&io));
        expected.regs[0]=(uint64_t)values[i];
        assert(!memcmp(&actual,&expected,sizeof(actual)));
    }
    assert(!kill(child,SIGKILL));
    assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
    puts("PASS scalar stopped transport: signed results, bounded reads and unchanged arguments, PC, SP and PSTATE");
}
static void signal_stop_after_exit(void) {
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) _exit(0);
    int status; assert(waitpid(pid,&status,0)==pid && WIFEXITED(status));
    struct thread t={.pid=pid};
    siginfo_t info={.si_signo=SIGCONT,.si_code=SI_USER};
    assert(signal_retain_stopped(&t,&info)==-ESRCH && t.resume_lost);
    t.resume_lost=0; info.si_signo=SIGUSR1;
    assert(!md_signal_delivery_hold(&t.signals.delivery,&info));
    t.signals.delivery.active=1;
    int deliver=0;
    int result=md_signal_delivery_event(&t.signals.delivery,pid,SIGUSR1,&deliver);
    assert(result==-ESRCH && !tracee_stop_valid(&t,result,"signal-delivery"));
    assert(t.resume_lost && !deliver && md_signal_delivery_pending(&t.signals.delivery));
    md_signal_delivery_clear(&t.signals.delivery);
    puts("PASS expired signal stop: retire with the task, never resume or abort the supervisor");
}

static void bootstrap_segments(void) {
    /* The entry page is followed by anonymous pages, a hole, a mixed
     * segment and an unaligned, entirely anonymous segment. */
    const size_t page=md_page_size;
    struct { Elf64_Ehdr header; Elf64_Phdr ph[3]; } file={
        .header={
            .e_ident={ELFMAG0,ELFMAG1,ELFMAG2,ELFMAG3,ELFCLASS64,ELFDATA2LSB,EV_CURRENT},
            .e_type=ET_DYN,.e_machine=EM_AARCH64,.e_version=EV_CURRENT,
            .e_ehsize=sizeof(Elf64_Ehdr),.e_phoff=sizeof(Elf64_Ehdr),
            .e_phentsize=sizeof(Elf64_Phdr),.e_phnum=3,.e_entry=page-MD_BOOTSTRAP_ENTRY_BYTES,
        },
        .ph={
            {.p_type=PT_LOAD,.p_flags=PF_R|PF_X,.p_filesz=page,.p_memsz=3*page},
            {.p_type=PT_LOAD,.p_flags=PF_R|PF_W,.p_offset=page+8,.p_vaddr=4*page+8,
                .p_filesz=page,.p_memsz=3*page-8},
            {.p_type=PT_LOAD,.p_flags=PF_R|PF_W,.p_offset=8,.p_vaddr=7*page+8,.p_memsz=page},
        },
    };
    char path[]="bootstrap-plan-XXXXXX";
    int fd=mkstemp(path);
    assert(fd>=0 && !ftruncate(fd,3*page));
    assert(pwrite(fd,&file,sizeof(file),0)==sizeof(file));
    assert(!image_layout_prepare(path));
    assert(bootstrap_layout.size==9*page && bootstrap_layout.count==5);
    /* The SVC used to drive relocation must move last. Check exact
     * coverage independently of the order of the other mappings. */
    assert(bootstrap_layout.segments[4].offset==0);
    unsigned pages[]={1,2,0,0,2,0,1,2};
    for (size_t i=0;i<bootstrap_layout.count;++i) {
        const struct image_segment *s=&bootstrap_layout.segments[i];
        assert(!(s->offset%page));
        size_t first=s->offset/page;
        assert(first<sizeof(pages)/sizeof(*pages) && pages[first] && s->size==pages[first]*page);
        pages[first]=0;
    }
    image_layout_release();
    ++file.header.e_entry;
    assert(pwrite(fd,&file,sizeof(file),0)==sizeof(file));
    assert(image_layout_prepare(path)==-ENOEXEC && !bootstrap_layout.segments);
    assert(!close(fd) && !unlink(path));
}

static void bootstrap_reservation(void) {
    struct md_bootstrap_arguments plan;
    char *args[]={"--cwd","/bin","--socket-abstract","--namespace","--cwd",
        "--namespace","endpoint","/bin/program","--cwd","/unrelated",NULL};
    assert(!md_bootstrap_arguments(&plan,args,0,NULL));
    assert(plan.namespaced && plan.cwd==args[1] && plan.root==args[6] && plan.command==args+7);
    for (unsigned end=0;end<8;++end) {
        char *save=args[end]; args[end]=NULL;
        assert(md_bootstrap_arguments(&plan,args,0,NULL)==-EINVAL);
        args[end]=save;
    }
    char *resume[]={"/root","/program",NULL};
    assert(!md_bootstrap_arguments(&plan,resume,0,NULL));
    assert(md_bootstrap_arguments(&plan,resume,1,NULL)==-EINVAL);
    char *host[]={"--host=full","./program","--namespace","other",NULL};
    assert(!md_bootstrap_arguments(&plan,host,0,NULL));
    assert(plan.host==MD_HOST_FULL);
    assert(!plan.namespaced && !plan.root && !plan.cwd && plan.command==host+1);
    assert(!md_bootstrap_arguments(&plan,host,1,NULL));
    assert(!plan.root && plan.command[1]==host[2]);
    host[0]="--host";
    for (int inherited=0;inherited<=1;++inherited) {
        assert(!md_bootstrap_arguments(&plan,host,inherited,NULL));
        assert(plan.host==MD_HOST_NATIVE && !plan.root && !plan.cwd && plan.command==host+1);
        assert(!strcmp(md_host_option(plan.host),host[0]));
    }
    host[2]=NULL;
    assert(md_bootstrap_arguments(&plan,host,1,NULL)==-EINVAL);
    assert(md_bootstrap_arguments(&plan,host,0,NULL)==-EINVAL);
    host[1]=NULL;
    assert(md_bootstrap_arguments(&plan,host,0,NULL)==-EINVAL);
    bootstrap_segments();
    assert(!bootstrap_layout.segments && !bootstrap_layout.size);
    pid_t child=fork(); assert(child>=0);
    if (!child) { assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL)); raise(SIGSTOP); _exit(0); }
    int status; assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
    struct thread t={.pid=child,.kernel_stopped=1};
    assert(!thread_index[(unsigned)child%THREAD_BUCKETS]);
    thread_index[(unsigned)child%THREAD_BUCKETS]=&t;
    struct bootstrap_move move={.source=0x7934567000}; t.bootstrap_move=&move;
    bootstrap_layout.size=3*md_page_size; bootstrap_layout.count=1;
    bootstrap_layout.base=0x80000000;
    for (size_t alignment=md_page_size;alignment<=2*1024*1024;alignment*=2) {
        bootstrap_layout.alignment=alignment;
        for (int initial=0;initial<2;++initial) {
            move.initial_placement=initial; move.step=0;
            struct user_pt_regs regs={0};
            assert(image_layout_call(&t,&regs));
            assert(regs.regs[8]==SYS_mmap && !(regs.regs[0]&(alignment-1)));
            if (initial) {
                /* A typical 39-bit arm64 PIE heap still has a contiguous
                 * 256 GiB reservation below it, outside the 32-bit range. */
                assert(regs.regs[0]>=UINT64_C(1)<<32);
                assert(regs.regs[0]+regs.regs[1]+(UINT64_C(256)<<30)<UINT64_C(0x5500000000));
            } else assert(regs.regs[0]==bootstrap_layout.base);
            assert(regs.regs[1]==bootstrap_layout.size+(initial ? alignment-md_page_size : 0));
            assert(!!(regs.regs[3]&MAP_FIXED_NOREPLACE)==!initial);
            assert(regs.regs[2]==PROT_NONE);
        }
    }
    move.allocation=bootstrap_layout.base-md_page_size;
    move.prefix=md_page_size; move.suffix=2*md_page_size;
    for (unsigned i=0;i<2;++i) {
        move.step=bootstrap_layout.count+1+i;
        struct user_pt_regs regs={0}; assert(image_layout_call(&t,&regs));
        assert(regs.regs[8]==SYS_munmap);
        assert(regs.regs[0]==(i ? bootstrap_layout.base+bootstrap_layout.size : move.allocation));
        assert(regs.regs[1]==(i ? move.suffix : move.prefix));
    }
    assert(!kill(child,SIGKILL));
    assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
    thread_index[(unsigned)child%THREAD_BUCKETS]=NULL;
    memset(&bootstrap_layout,0,sizeof(bootstrap_layout));
    puts("PASS bootstrap reservation: ELF-aligned first placement, exact exec placement and padding retirement");
}
static void terminal_cleanup_custody(void) {
    assert(!task_wait.cursor);
    for (unsigned terminal=0;terminal<2;++terminal) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
            raise(SIGSTOP);
            for (;;) pause();
        }
        int status;
        assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
        assert(!ptrace(PTRACE_SETOPTIONS,child,NULL,(void *)(uintptr_t)PTRACE_O_TRACEEXIT));
        if (terminal) {
            assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
            assert(!kill(child,SIGKILL));
            pid_t waited=waitpid(child,&status,__WALL);
            if (waited!=child || (unsigned)status>>16!=PTRACE_EVENT_EXIT)
                fprintf(stderr,"cleanup TRACEEXIT: child=%d wait=%d errno=%d status=%#x\n",
                    child,waited,waited<0 ? errno : 0,waited==child ? status : 0);
            assert(waited==child && (unsigned)status>>16==PTRACE_EVENT_EXIT);
            unsigned long message=0;
            assert(!ptrace(PTRACE_GETEVENTMSG,child,NULL,&message) && message==SIGKILL);
        }
        /* Already consumed by a barrier; no guest thread entry is required. */
        struct md_task_wait_member member={0};
        md_task_wait_track(&task_wait,&member,child);
        cleanup_resume_tracees();
        do {
            assert(waitpid(child,&status,__WALL)==child);
            if (WIFSTOPPED(status)) assert(!ptrace(PTRACE_CONT,child,NULL,(void *)(uintptr_t)SIGKILL));
        } while (WIFSTOPPED(status));
        assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        md_task_wait_untrack(&task_wait,&member);
    }
    assert(!task_wait.cursor);
    puts("PASS fatal cleanup custody: held child and consumed TRACEEXIT retire without another kernel stop");
}
static void check_failed_retirement(void) {
    /* A supervisor failure runs atexit. It must not dispose an already
     * consumed space or try to signal a task which was reaped. */
    if (threads || find_thread(MODEL_TID) || task_wait.members || live) _exit(91);
    thread_records_destroy();
}
static void terminal_cleanup_shm(void) {
    assert(!threads && !task_wait.members);
    char root[]="cleanup-shm-XXXXXX",path[128];
    assert(mkdtemp(root));
    snprintf(path,sizeof(path),"%s/ipc/v2/shm/segments.db",root);
    int report[2]; assert(!pipe2(report,O_CLOEXEC));
    pid_t owner=fork(); assert(owner>=0);
    if (!owner) {
        close(report[0]);
        struct thread *t=initial_thread(MODEL_TID);
        struct md_shm *s=NULL;
        assert(!md_shm_open(root,0,NULL,&s));
        unsigned long create[4]={IPC_PRIVATE,md_page_size,IPC_CREAT|0600};
        long id=md_shm_call(s,t->shm_space,NULL,&t->identity,getpid(),NULL,MD_SHM_GET,create,NULL);
        assert(id>0);
        unsigned long segment[4]={id},address[4]={8*md_page_size};
        struct md_shm_mapping *pending=NULL;
        int fd=(int)md_shm_call(s,t->shm_space,&pending,&t->identity,getpid(),NULL,MD_SHM_OPEN,segment,NULL);
        assert(fd>=0 && !close(fd));
        assert(!md_shm_call(NULL,t->shm_space,&pending,NULL,getpid(),NULL,MD_SHM_ATTACHED,address,NULL));
        assert(!md_shm_call(s,t->shm_space,NULL,&t->identity,getpid(),NULL,MD_SHM_REMOVE,segment,NULL));
        md_shm_close(s);
        sqlite3 *db=NULL;
        assert(sqlite3_open(path,&db)==SQLITE_OK);
        assert(sqlite3_exec(db,"CREATE TRIGGER reject_detach BEFORE DELETE ON refs "
            "BEGIN SELECT RAISE(ABORT,'detach'); END",NULL,NULL,NULL)==SQLITE_OK);
        assert(sqlite3_close(db)==SQLITE_OK);
        assert(!atexit(check_failed_retirement));
        assert(dup2(report[1],STDERR_FILENO)==STDERR_FILENO);
        close(report[1]);
        release_thread(t);
        _exit(92);
    }
    close(report[1]);
    int status; assert(waitpid(owner,&status,0)==owner);
    char diagnostic[512]={0};
    ssize_t n=read(report[0],diagnostic,sizeof(diagnostic)-1); close(report[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status)!=125)
        fprintf(stderr,"failed SHM retirement status=%d: %s\n",status,diagnostic);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==125);
    assert(n>0 && strstr(diagnostic,"supervisor failure") && strstr(diagnostic,"task resource disposal"));
    sqlite3 *db=NULL;
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    assert(sqlite3_exec(db,"DROP TRIGGER reject_detach",NULL,NULL,NULL)==SQLITE_OK);
    sqlite3_stmt *rows=NULL;
    assert(sqlite3_prepare_v2(db,"SELECT (SELECT count(*) FROM refs), (SELECT count(*) FROM segments)",
        -1,&rows,NULL)==SQLITE_OK);
    for (int expected=1;expected>=0;--expected) {
        assert(sqlite3_step(rows)==SQLITE_ROW);
        assert(sqlite3_column_int(rows,0)==expected && sqlite3_column_int(rows,1)==expected);
        assert(sqlite3_reset(rows)==SQLITE_OK);
        if (expected) {
            struct md_shm *observer=NULL;
            assert(!md_shm_open(root,0,NULL,&observer));
            md_shm_close(observer);
        }
    }
    assert(sqlite3_finalize(rows)==SQLITE_OK && sqlite3_close(db)==SQLITE_OK);
    assert(!md_private_tree_discard(AT_FDCWD,root));
    puts("PASS failed SHM detach: retire before fatal teardown; next owner reclaims removed segment");
}
static void terminal_cleanup_broker(void) {
    assert(!threads && !filesystem && !broker && !tasks);
    char temporary[]="cleanup-broker-XXXXXX";
    assert(mkdtemp(temporary));
    pid_t owner=fork();
    if (!owner) {
        char store[PATH_MAX]; assert(realpath(temporary,store));
        assert(strlcat(store,"/store",sizeof(store))<sizeof(store));
        struct md_inode_store *inodes=NULL;
        assert(!md_inode_store_open(store,1,&inodes)); md_inode_store_close(inodes);
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
            raise(SIGSTOP);
            for (;;) pause();
        }
        int status;
        assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
        struct thread *t=initial_thread(child);
        tasks=md_task_registry_create(); assert(tasks);
        char endpoint[80]; snprintf(endpoint,sizeof(endpoint),"md-cleanup-broker-%d",getpid());
        assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&filesystem));
        assert(!md_resources_init(&t->resources,md_fs_worker_mounts(filesystem)));
        assert(!md_task_registry_publish(tasks,child,child,&t->identity,&t->resources));
        broker=md_broker_create(filesystem,0,NULL); assert(broker);
        assert(!md_broker_task(broker,child,MD_BROKER_COOPERATIVE,0,0,NULL,1));
        struct md_interception_buffers *pool=NULL;
        assert(!md_buffers_create(1,sizeof(struct md_entry_channel),sizeof(struct md_entry_channel),0,&pool));
        assert(!md_buffers_take(pool,&t->entry.buffer)); md_buffers_release(pool);
        struct md_buffer_span span; assert(!md_buffer_span(&t->entry.buffer,&span));
        struct md_entry_channel *channel=span.data;
        assert(!md_broker_cooperative_bind(broker,child,channel,1));
        struct md_fd_order held={0};
        assert(md_fd_order_begin(t->resources.files,&held,NULL)==1 && !md_fd_order_start(&held));
        channel->sequence=1; channel->call.number=SYS_close; channel->call.args[0]=123;
        atomic_store_explicit(&channel->state,MD_ENTRY_REQUEST,memory_order_release);
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_reboot,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        listener=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
        assert(listener>=0);
        md_broker_listen(broker,listener);
        md_broker_resumed(broker,child);
        /* EVENT_WAIT: the held table turn keeps the request admitted until
         * cleanup; the component runner owns the fixture's hang watchdog. */
        while (atomic_load_explicit(&channel->state,memory_order_acquire)==MD_ENTRY_REQUEST) sched_yield();
        assert(atomic_load(&channel->state)==MD_ENTRY_RUNNING && md_broker_task_active(broker,child));
        cleanup();
        assert(!threads && !filesystem && !broker && !tasks);
        assert(!md_fd_order_complete(&held));
        _exit(0);
    }
    int status=0;
    pid_t reaped;
    do reaped=owner<0 ? -1 : waitpid(owner,&status,0); while (owner>0 && reaped<0 && errno==EINTR);
    assert(!md_private_tree_discard(AT_FDCWD,temporary));
    assert(owner>0 && reaped==owner);
    if (!WIFEXITED(status) || WEXITSTATUS(status))
        fprintf(stderr,"cleanup broker child status=%#x\n",status);
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS fatal cleanup broker: pending worker request outlives tracee, shared channel retained through join");
}
static unsigned observation_updates;
static int observation_error;
static unsigned long observation_extra=PTRACE_O_TRACEEXIT;
static long observation_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETOPTIONS && pid==123 && !address);
    assert((uintptr_t)data==(trace_options|observation_extra));
    ++observation_updates;
    if (observation_error) { errno=observation_error; return -1; }
    return 0;
}
static void terminal_observation_idempotent(void) {
    struct thread task={.pid=123,.kernel_stopped=1};
    assert(!thread_index[task.pid%THREAD_BUCKETS]);
    thread_index[task.pid%THREAD_BUCKETS]=&task;
    checkpoints.trace=observation_trace; observation_updates=0;
    assert(!task_observe_exit(&task) && observation_updates==1);
    for (unsigned i=0;i<16;++i) assert(!task_observe_exit(&task));
    assert(!debugger_options(task.pid,PTRACE_O_TRACEEXIT));
    assert(!debugger_options(task.pid,0) && observation_updates==1);
    task.trace_options_dirty=1;
    assert(!task_observe_exit(&task) && observation_updates==2);
    task.trace_options_dirty=1; observation_error=ESRCH;
    assert(task_observe_exit(&task)==-ESRCH && task.trace_options_dirty);
    observation_error=0;
    assert(!task_observe_exit(&task) && !task.trace_options_dirty && observation_updates==4);
    task.terminal_observation=0; task.debug.options=0;
    for (int dirty=0;dirty<2;++dirty) {
        task.trace_options_dirty=dirty; observation_error=EIO;
        assert(debugger_options(task.pid,PTRACE_O_TRACEEXIT)==-EIO);
        assert(!task.debug.options && task.trace_options_dirty==dirty);
    }
    observation_error=0;
    assert(!debugger_options(task.pid,PTRACE_O_TRACEEXIT));
    assert(task.debug.options==PTRACE_O_TRACEEXIT && !task.trace_options_dirty);
    observation_extra=0; observation_error=EIO;
    assert(debugger_options(task.pid,0)==-EIO);
    assert(task.debug.options==PTRACE_O_TRACEEXIT && !task.trace_options_dirty);
    observation_error=0;
    assert(!debugger_options(task.pid,0) && !task.debug.options);
    struct task_action active={.actor=&task,.remote=1};
    task.debug.options=PTRACE_O_TRACEEXIT;
    task.kernel_stopped=0;
    task_action_execution=&active;
    unsigned updates=observation_updates;
    assert(!debugger_options(task.pid,0) && task.trace_options_dirty && !task.debug.options);
    resume_signal(task.pid,0,NULL,0);
    assert(active.abandoned_stop && observation_updates==updates && !task.interrupt_pending);
    task_action_execution=NULL;
    task.kernel_stopped=1;
    assert(!task_trace_options(&task) && observation_updates==updates+1 && !task.trace_options_dirty);
    observation_extra=PTRACE_O_TRACEEXIT;
    checkpoints.trace=checkpoint_native_trace;
    thread_index[task.pid%THREAD_BUCKETS]=NULL;
    puts("PASS terminal observation: repeated owners and debugger changes reuse observation; pending and failed installs retry");
}
static void terminal_observation_inheritance(void) {
    for (int pending=0;pending<2;++pending) for (int guest=0;guest<2;++guest) {
        pid_t child=fork(); assert(child>=0);
        if (!child) {
            assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
            raise(SIGSTOP);
            _exit(0);
        }
        int status;
        assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
        if (!pending) assert(!ptrace(PTRACE_SETOPTIONS,child,NULL,
            (void *)(uintptr_t)(trace_options|PTRACE_O_TRACEEXIT)));
        struct thread parent={.terminal_observation=!guest,.trace_options_dirty=pending};
        parent.debug.options=guest ? PTRACE_O_TRACEEXIT : 0;
        struct thread task={.pid=child,.kernel_stopped=1,.trace_options_dirty=!pending};
        assert(!thread_index[child%THREAD_BUCKETS]);
        thread_index[child%THREAD_BUCKETS]=&task;
        inherit_trace_options(&task,&parent);
        assert(task.trace_options_dirty==pending && task.terminal_observation==!guest);
        assert(task.debug.options==parent.debug.options);
        assert(!debugger_options(child,task.debug.options) && !task.trace_options_dirty);
        assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
        assert(waitpid(child,&status,__WALL)==child && (unsigned)status>>16==PTRACE_EVENT_EXIT);
        assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
        assert(waitpid(child,&status,__WALL)==child && WIFEXITED(status));
        thread_index[child%THREAD_BUCKETS]=NULL;
    }
    puts("PASS terminal observation inheritance: installed and pending runtime/debugger options retain native EXIT events");
}
static void replace_wait_stop(pid_t child) {
    assert(!kill(child,SIGKILL));
    siginfo_t pending={0};
    /* EVENT_WAIT: EXIT replaces the collected stop; leave it queued. */
    assert(!waitid(P_PID,child,&pending,WSTOPPED|WNOWAIT|__WALL));
    assert(pending.si_code==CLD_TRAPPED && pending.si_status==(SIGTRAP|(PTRACE_EVENT_EXIT<<8)));
}
static void native_wait_custody(int shared,int replace) {
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
        raise(SIGSTOP);
        struct timespec zero={0};
        _exit(syscall(SYS_ppoll,NULL,0,&zero,NULL,sizeof(uint64_t))!=0);
    }
    int status;
    assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
    unsigned long options=PTRACE_O_TRACEEXIT|PTRACE_O_TRACESYSGOOD|PTRACE_O_EXITKILL;
    assert(!ptrace(PTRACE_SETOPTIONS,child,NULL,(void *)options));
    /* EVENT_WAIT: stop at ppoll. libc may restore a mask after SIGSTOP. */
    struct ptrace_syscall_info info={0};
    for (;;) {
        assert(!ptrace(PTRACE_SYSCALL,child,NULL,NULL));
        assert(waitpid(child,&status,__WALL)==child && WIFSTOPPED(status)
            && WSTOPSIG(status)==(SIGTRAP|0x80));
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,child,sizeof(info),&info)>0);
        if (info.op==PTRACE_SYSCALL_INFO_ENTRY && info.entry.nr==SYS_ppoll) break;
    }
    struct thread t={.pid=child,.tgid=child,.born=1,.kernel_stopped=1,
        .memory=md_memory_new(),.resources.files=md_fd_origins_new(),
        .seccomp.guest_filter_count=1,.debug.options=options};
    assert(t.memory && t.resources.files);
    struct md_interception_memory *peer=shared ? md_memory_fork(t.memory,1) : NULL;
    assert(!shared || peer);
    assert(!thread_index[child%THREAD_BUCKETS]); thread_index[child%THREAD_BUCKETS]=&t;
    /* The kernel entry and the native IO admission have the same operands. */
    info.op=PTRACE_SYSCALL_INFO_SECCOMP; info.seccomp.ret_data=MD_INTERCEPT_DISPATCH;
    if (!shared && replace) replace_wait_stop(child);
    assert(fd_native_io(&t,&info));
    if (!shared && replace) assert(t.kernel_stopped && t.resume_lost);
    else assert(!t.kernel_stopped && t.kernel_resume==(shared ? PTRACE_SYSCALL : PTRACE_CONT));
    if (shared) {
        assert(waitpid(child,&status,__WALL)==child && WIFSTOPPED(status)
            && WSTOPSIG(status)==(SIGTRAP|0x80));
        t.kernel_stopped=1;
        if (replace) replace_wait_stop(child);
        execution_syscall_event(&t,child,status,NULL);
        assert(t.kernel_stopped==replace && t.resume_lost==replace);
    }
    assert(waitpid(child,&status,__WALL)==child && (unsigned)status>>16==PTRACE_EVENT_EXIT);
    unsigned long message=0;
    assert(!ptrace(PTRACE_GETEVENTMSG,child,NULL,&message) && message==(replace ? SIGKILL : 0));
    assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
    assert(waitpid(child,&status,__WALL)==child && (unsigned)status==message);
    thread_index[child%THREAD_BUCKETS]=NULL;
    md_memory_release(peer); md_memory_release(t.memory); md_fd_origins_release(t.resources.files);
}
static void borrowed_terminal_replacement(void) {
    int channel[2]; assert(!pipe2(channel,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(channel[1]); char byte;
        ssize_t received=read(channel[0],&byte,1); (void)received; _exit(1);
    }
    close(channel[0]);
    assert(!ptrace(PTRACE_SEIZE,child,NULL,(void *)(uintptr_t)(PTRACE_O_TRACEEXIT|PTRACE_O_EXITKILL)));
    struct thread task={.pid=child,.born=1,.initial_stop=1,.kernel_resume=PTRACE_CONT};
    assert(!thread_index[child%THREAD_BUCKETS]); thread_index[child%THREAD_BUCKETS]=&task;
    struct md_task_quiesce *q=md_task_quiesce_new(quiesce_trace); assert(q);
    assert(!quiesce_task_add(q,&task,0) && !md_task_quiesce_stop(q));
    int status;
    assert(waitpid(child,&status,__WALL)==child && (unsigned)status>>16==PTRACE_EVENT_STOP);
    assert(!quiesce_event(q,child,status,NULL) && md_task_quiesce_ready(q));
    assert(!kill(child,SIGKILL));
    siginfo_t pending={0};
    /* EVENT_WAIT: leave EXIT unconsumed, replacing the barrier's old stop. */
    assert(!waitid(P_PID,child,&pending,WSTOPPED|WNOWAIT|__WALL));
    assert(pending.si_code==CLD_TRAPPED && pending.si_status==(SIGTRAP|(PTRACE_EVENT_EXIT<<8)));
    struct md_task_call call={0};
    struct user_pt_regs regs={.pc=0x1000};
    struct md_task_call_arguments args={.number=SYS_getpid};
    assert(md_task_call_begin(&call,native_trace,child,MD_TASK_CALL_USER,&regs,0x1000,0x1004,&args)==-ESRCH);
    assert(!call.stage);
    task.resume_lost=1;
    assert(!md_task_quiesce_release(q));
    assert(md_task_stop_displaced(native_trace,child)==1);
    assert(waitpid(child,&status,__WALL)==child && (unsigned)status>>16==PTRACE_EVENT_EXIT);
    assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
    assert(waitpid(child,&status,__WALL)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    md_task_quiesce_destroy(q); close(channel[1]);
    thread_index[child%THREAD_BUCKETS]=NULL;
    puts("PASS borrowed terminal replacement: no injection or barrier resume consumes an unreported native EXIT");
}
static void native_child_membership(void) {
    int channel[2]; assert(!pipe(channel));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(channel[0]);
        assert(!prctl(PR_SET_NAME,"name ) with (",0,0,0));
        assert(write(channel[1],"x",1)==1);
        for (;;) pause();
    }
    close(channel[1]); char byte;
    assert(read(channel[0],&byte,1)==1); close(channel[0]);
    assert(md_task_parent(child)==getpid());
    pid_t group=0; int signal=-1;
    assert(!md_task_child_class(child,&group,&signal));
    assert(group==getpgrp() && signal==SIGCHLD);
    struct thread *saved=threads;
    struct thread descendant={.pid=child,.tgid=child,.born=1};
    struct thread parent={.pid=getpid(),.tgid=getpid(),.born=1,.next=&descendant};
    threads=&parent;
    assert(!thread_index[parent.pid%THREAD_BUCKETS]);
    thread_index[parent.pid%THREAD_BUCKETS]=&parent;
    assert(retained_retirement_group_ready(parent.pid,0));
    for (struct thread *t=threads;t;t=t->next) {
        t->terminal_stop=1;
        assert(!retained_retirement_group_ready(parent.pid,0));
        assert(retained_retirement_group_ready(-1,0));
        t->terminal_stop=0; t->robust.stage=ROBUST_CLEANUP;
        assert(!retained_retirement_group_ready(parent.pid,0));
        t->robust.stage=ROBUST_IDLE;
        assert(retained_retirement_group_ready(parent.pid,0));
    }
    descendant.terminal_stop=1;
    assert(!retained_retirement_group_ready(parent.pid,1));
    assert(parent.robust.retirement_blocked==1);
    descendant.terminal_stop=0;
    assert(!retained_retirement_group_ready(parent.pid,1));
    assert(retained_retirement_group_ready(parent.pid,2));
    thread_index[parent.pid%THREAD_BUCKETS]=NULL;
    threads=saved;
    assert(!kill(child,SIGKILL));
    int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
    assert(md_task_parent(child)==-ENOENT);
    puts("PASS native child classification and retirement: parent/child exit ownership, wait class and parenthesized comm");
}
static __attribute__((noinline)) void retained_replacement(void) {
    struct thread *saved=threads,peer={.pid=321,.born=1};
    struct thread caller={.pid=123,.born=1,.next=&peer};
    struct md_interception_abi saved_abi=abi;
    struct md_robust_head empty={.next=(uintptr_t)&empty};
    abi.compare_exchange=1; abi.exchanged=2; abi.task_call=3; abi.task_return=4; abi.task_completed=5;
    assert(!retained_work && !retained_memories);
    threads=&caller;
    struct retained_memory *old=retained_memory_get(&caller);
    assert(old && old->members==2 && peer.memory_actor==old);
    old->ready=1; old->exit_held=1;
    /* Exit delivery order differs from the thread registry's traversal. */
    struct thread *order[]={&peer,&caller};
    int status=(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f;
    for (unsigned i=0;i<2;++i) {
        struct thread *t=order[i];
        assert(!thread_index[t->pid%THREAD_BUCKETS]);
        thread_index[t->pid%THREAD_BUCKETS]=t;
        t->robust.head=(uintptr_t)&empty; t->robust.tid=t->pid;
        struct rusage usage={.ru_minflt=20+i};
        assert(retained_event(t->pid,status,&usage));
    }
    struct retained_memory *next=retained_memory_get(&caller);
    assert(next && next!=old && retained_memory_get(&peer)==next && !next->members);
    retained_replace_finish(next,0);
    assert(caller.memory_actor==old && peer.memory_actor==old && caller.robust.head==(uintptr_t)&empty);
    assert(!old->retiring && !old->replacement && robust_front(&old->pending)==&peer);
    retained_memory_release(next);
    next=retained_memory_get(&peer); assert(next);
    retained_replace_finish(next,1);
    assert(old->retiring && !old->members && !old->pending.first && !next->previous);
    assert(robust_front(&next->pending)==&peer && next->members==2 && caller.memory_actor==next && peer.memory_actor==next);
    assert(caller.robust.head==(uintptr_t)&empty);
    retained_memory_release(old);
    next->ready=next->exit_held=1; next->retained.actor=getpid();
    retained_progress();
    assert(!peer.robust.head && caller.robust.head && robust_front(&next->pending)==&caller);
    retained_progress();
    assert(!caller.robust.head && !next->pending.first);
    for (unsigned i=0;i<2;++i) {
        struct thread *t=order[i];
        struct rusage usage={0}; int replayed=0;
        assert(retained_take(&replayed,&usage)==t->pid && replayed==status && usage.ru_minflt==(long)(20+i));
        assert(retained_terminal_held(t) && !retained_event(t->pid,replayed,&usage));
        assert(!retained_task_held(t));
        thread_index[t->pid%THREAD_BUCKETS]=NULL;
    }
    assert(!retained_take(&status,NULL));
    abi=saved_abi;
    retained_detach(&caller); retained_detach(&peer); retained_memory_release(next);
    assert(!retained_work && !retained_memories); threads=saved;
    puts("PASS retained replacement: shared birth, rollback and exact transfer of registrations and pending exits");
}
static void retained_early_final(void) {
    /* Only the order of the owner's wait receipts is synthetic. The retained
     * actor runs the actual CAS and wake against a survivor's shared page. */
    struct mutex_page { struct md_robust_head head; uint64_t next; uint32_t word; };
    struct mutex_page *page=mmap(NULL,md_page_size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(page!=MAP_FAILED && !threads && !spare_records && !retained_memories);
    unsigned saved_total=total;
    struct md_interception_abi saved=abi;
    struct md_task_checkpoints original=checkpoints;
    abi=retained_abi();
    checkpoints=(struct md_task_checkpoints){.trace=checkpoint_native_trace,.marker=checkpoint_marker,
        .restricted=checkpoint_restricted,.begin=1,.end=UINTPTR_MAX};
    for (unsigned arrival=0;arrival<=3;++arrival) {
        struct thread *peer=initial_thread(MODEL_TID);
        struct thread *t=thread_for_event(MODEL_TID+1);
        t->born=1; t->tgid=peer->tgid; t->memory=md_memory_fork(peer->memory,1);
        struct retained_memory *m=retained_memory_get(t);
        assert(m && m->members==2 && peer->memory_actor==m);
        page->head=(struct md_robust_head){.next=(uintptr_t)&page->next,.offset=sizeof(page->next)};
        page->next=(uintptr_t)&page->head;
        page->word=FUTEX_WAITERS|42;
        t->robust.head=(uintptr_t)&page->head; t->robust.tid=42;
        pid_t actor=md_test_fork_seized(PTRACE_O_TRACESYSGOOD,MD_TEST_TRACE_RUNNING);
        if (!actor) { raise(SIGSTOP); _exit(1); }
        int status;
        assert(waitpid(actor,&status,__WALL)==actor && WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
        m->retained.actor=actor; m->ready=1;
        retained_track_actor(m);
        int stop=(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f;
        assert(retained_event(t->pid,stop,NULL));
        int final=arrival%2 ? SIGKILL : 0;
        struct rusage usage={.ru_minflt=74};
        for (unsigned step=0;step<=3;++step) {
            if (arrival==step) {
                assert(retained_event(t->pid,final,&usage));
                assert(find_thread(t->pid)==t && m->members==2 && retained_terminal_held(t));
            }
            if (!step) {
                retained_progress();
                assert(m->terminal==t && m->cleanup.running);
            } else if (step<3) {
                assert(m->cleanup.cleanup.request.operation==(step==1 ? MD_ROBUST_CMPXCHG : MD_ROBUST_WAKE));
                int progress;
                do {
                    /* EVENT_WAIT: one task checkpoint, bounded by the fixture watchdog. */
                    assert(waitpid(actor,&status,__WALL)==actor && WIFSTOPPED(status));
                    progress=md_task_checkpoint_event(&checkpoints,actor,&status);
                    assert(progress>=0);
                } while (progress);
                assert((unsigned)status>>16==MD_TASK_CHECKPOINT_EVENT && retained_event(actor,status,NULL));
                assert(page->word==(FUTEX_OWNER_DIED|FUTEX_WAITERS));
            }
        }
        assert(!m->terminal && !m->cleaning && !m->pending.first && !t->robust.head);
        struct rusage observed={0};
        assert(retained_take(&status,&observed)==t->pid && status==final && observed.ru_minflt==74);
        assert(!retained_event(t->pid,status,&observed) && !retained_task_held(t));
        task_terminal_event(t,t->pid,status);
        assert(!find_thread(MODEL_TID+1) && m->members==1 && peer->memory_actor==m);
        struct thread *newborn=thread_for_event(MODEL_TID+2);
        assert(newborn==t && !retained_task_held(newborn) && !retained_take(&status,NULL));
        release_thread(newborn);
        assert(!kill(actor,SIGKILL) && waitpid(actor,&status,__WALL)==actor && WIFSIGNALED(status));
        assert(!md_task_checkpoint_event(&checkpoints,actor,&status));
        release_thread(peer); retained_memory_release(m);
    }
    md_task_checkpoints_clear(&checkpoints);
    checkpoints=original; abi=saved;
    assert(!threads && !retained_memories && !live && !task_wait.members);
    thread_records_destroy();
    total=saved_total;
    assert(!munmap(page,md_page_size));
    puts("PASS early final status: retained owner death, one CAS and wake, final usage and deferred slot reuse");
}
static void retained_registration_cancel(void) {
    struct thread *saved=threads;
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (int replace=0;replace<2;++replace) for (int shared=0;shared<2;++shared) {
        struct thread peer={.pid=324,.tgid=324,.born=1,.memory=md_memory_new()};
        struct thread caller={.pid=123,.tgid=123,.born=1,.memory=peer.memory,.next=&peer};
        assert(peer.memory && !retained_work && !retained_memories);
        assert(!find_thread(caller.pid) && !thread_index[caller.pid%THREAD_BUCKETS]);
        threads=&caller; thread_index[caller.pid%THREAD_BUCKETS]=&caller;
        struct retained_memory *old=retained_memory_get(&caller);
        assert(old && old->members==2);
        if (replace) old->ready=old->exit_held=1;
        struct retained_memory *birth=retained_memory_get(&caller);
        assert(birth && (birth!=old)==replace);
        struct md_resource_order before={0},after={0};
        assert(md_memory_order_begin(caller.memory,&before,NULL)==1);
        assert(!md_resource_order_start(&before));
        robust_enqueue(&birth->registrations,&caller,ROBUST_REGISTERING);
        if (shared) robust_enqueue(&birth->registrations,&peer,ROBUST_REGISTERING);
        retained_progress();
        assert(md_resource_order_state(&birth->order)==MD_RESOURCE_ORDER_QUEUED);
        assert(!md_memory_order_begin(caller.memory,&after,NULL));
        int status=(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f;
        assert(!retained_event(caller.pid,status,NULL));
        assert(!retained_task_held(&caller));
        assert(!md_resource_order_complete(&before));
        if (shared) {
            assert(retained_task_held(&peer));
            assert(robust_front(&birth->registrations)==&peer);
            assert(md_resource_order_state(&birth->order)==MD_RESOURCE_ORDER_READY);
            assert(md_resource_order_state(&after)==MD_RESOURCE_ORDER_QUEUED);
            retained_detach(&peer);
        }
        assert(md_resource_order_state(&after)==MD_RESOURCE_ORDER_READY);
        assert(!md_resource_order_cancel(&after));
        if (!shared) {
            assert(peer.memory_actor==old && !old->replacement && !retained_task_held(&peer));
            struct retained_memory *retry=retained_memory_get(&peer);
            assert(retry && (retry==old)==!replace);
            robust_enqueue(&retry->registrations,&peer,ROBUST_REGISTERING);
            retained_schedule(retry);
            assert(md_memory_order_begin(peer.memory,&retry->order,NULL)==1);
            assert(!md_resource_order_start(&retry->order));
            assert(!retained_creation);
            retry->creator=&peer; retained_creation=retry;
            robust_registration_cancel(&peer);
            assert(md_resource_order_state(&retry->order)==MD_RESOURCE_ORDER_RUNNING);
            retry->retained.parent_terminal=1;
            retained_creation_finish(retry,-ESRCH);
        }
        retained_detach(&caller);
        if (!shared) retained_detach(&peer);
        thread_index[caller.pid%THREAD_BUCKETS]=NULL;
        retained_progress();
        assert(!retained_work && !retained_memories);
        md_memory_release(peer.memory);
    }
    /* Reject the loan before a task call exists. Its zero-initialized
     * boundary is not the creator's original syscall boundary. */
    struct md_task_checkpoints saved_checkpoints=checkpoints;
    checkpoints=(struct md_task_checkpoints){0};
    struct thread blocked={.pid=123,.born=1,.terminal_observation=1,.robust.boundary=MD_TASK_CALL_SECCOMP};
    threads=&blocked;
    assert(!md_task_checkpoint_suspend(&checkpoints,blocked.pid));
    struct retained_memory *m=retained_memory_get(&blocked);
    assert(m);
    retained_creation_begin(m,&blocked,&blocked.robust.registers,blocked.robust.boundary);
    assert(m->error==-EBUSY && !m->creator && blocked.robust.boundary==MD_TASK_CALL_SECCOMP);
    assert(md_task_checkpoint_suspend(&checkpoints,blocked.pid)==-EBUSY);
    md_task_checkpoints_clear(&checkpoints); checkpoints=saved_checkpoints;
    retained_progress();
    assert(!retained_memories && !blocked.robust.children && !blocked.memory_actor);
    uint64_t wakes=0;
    assert(read(fd_ready,&wakes,sizeof(wakes))==sizeof(wakes) && wakes==3);
    assert(!close(fd_ready)); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    threads=saved;
    puts("PASS retained birth cancellation: terminal stop drops only its own wait and last cancellation releases the mm turn");
}
static void retained_actor_lifetimes(void) {
    struct thread *saved=threads,owner={.pid=123,.tgid=123,.born=1,.memory=md_memory_new()};
    struct thread adopter={.pid=321,.tgid=321,.born=1};
    struct md_interception_memory *lease=NULL;
    assert(owner.memory && !md_memory_exposure_begin(owner.memory,&lease));
    md_memory_exposure_end(&lease,1);
    assert(!retained_memories && !retained_work && !notice_owners && !task_wait.guarded);
    threads=&owner;
    struct retained_memory *actors[4];
    for (unsigned i=0;i<4;i++) {
        struct retained_memory *m=actors[i]=retained_memory_get(&owner);
        assert(m && m->members==1);
        m->retained.actor=1000+i*RETAINED_ACTOR_BUCKETS;
        retained_track_actor(m);
        retained_parent(m,&adopter,SIGCHLD);
        private_notice_begin(m,adopter.pid);
        m->ready=1;
        if (i<3) retained_drop_member(&owner);
    }
    /* A wait, a parent and an mm participant need not refer to the same task.
     * Remove a middle sibling, then reuse the parent's slot with the same PID. */
    retained_memory_release(actors[1]);
    assert(!retained_actor(1000+RETAINED_ACTOR_BUCKETS));
    retained_detach(&adopter);
    assert(!adopter.robust.children && !actors[0]->parent && !actors[2]->parent && !actors[3]->parent);
    retained_parent(actors[2],&adopter,SIGCHLD);
    actors[3]->killed=1; /* Kill already submitted, no native task in this model. */
    assert(retained_depart(&owner,RETAINED_EXEC));
    assert(retained_task_held(&owner) && !owner.memory_actor && task_wait.guarded==&actors[3]->wait);
    retained_detach(&owner);
    assert(!retained_task_held(&owner) && !actors[3]->departing && actors[2]->parent==&adopter);
    retained_memory_release(actors[0]);
    retained_memory_release(actors[3]);
    assert(!task_wait.guarded && retained_actor(1000+2*RETAINED_ACTOR_BUCKETS)==actors[2]);
    assert(notice_owners==actors[2] && retained_work==actors[2] && retained_memories==actors[2]);
    retained_destroy();
    assert(!adopter.robust.children && !retained_memories && !retained_work && !notice_owners);
    assert(!retained_actor(1000+2*RETAINED_ACTOR_BUCKETS));
    md_memory_release(owner.memory); threads=saved;
    puts("PASS retained actor lifetime: independent adoption, PID collisions, old-mm cancellation and teardown");
}
static void retained_retirement_shared_parent(void) {
    enum { CHILDREN=256, PASSES=8, PARENT=MODEL_TID, FIRST_PEER=PARENT-CHILDREN,
        FIRST_ACTOR=FIRST_PEER-CHILDREN };
    struct retained_memory children[CHILDREN]={0};
    struct thread peers[CHILDREN]={0};
    struct thread parent={.pid=PARENT,.tgid=PARENT,.born=1,.entered=1,.ready=1,.robust.stage=ROBUST_CLEANUP};
    struct interception_statistics counts={0},*previous=statistics;
    struct thread *saved=threads;
    assert(!retained_work && !retained_retirement && !retained_barrier && !quiescence_busy(NULL));
    assert(!thread_index[parent.pid%THREAD_BUCKETS]);
    thread_index[parent.pid%THREAD_BUCKETS]=&parent;
    for (unsigned i=0;i<CHILDREN;++i) {
        peers[i]=(struct thread){.pid=FIRST_PEER+(pid_t)i,.tgid=FIRST_PEER+(pid_t)i,.born=1,
            .next=i+1<CHILDREN ? &peers[i+1] : &parent};
        children[i]=(struct retained_memory){.retained.actor=FIRST_ACTOR+(pid_t)i,.ready=1,.retiring=1};
        retained_parent(&children[i],&parent,0);
        retained_schedule(&children[i]);
    }
    threads=peers; statistics=&counts;
    for (unsigned i=0;i<PASSES;++i) retained_progress();
    assert(counts.retirement_group_scans==PASSES*(CHILDREN+1));
    assert(!counts.retirement_actor_scans && !retained_retirement && !retained_barrier);
    retained_detach(&parent);
    for (unsigned i=0;i<CHILDREN;++i) {
        assert(!children[i].killed && !children[i].dead && !children[i].parent);
        retained_unschedule(&children[i]);
    }
    assert(!retained_work);
    thread_index[parent.pid%THREAD_BUCKETS]=NULL;
    threads=saved; statistics=previous;
    puts("PASS private-child retirement: one blocked-group scan per pass, no repeated actor search for adopted siblings");
}
static void retained_retirement_already_stopped(void) {
    /* A stopped parent awaiting FD coverage is immediately borrowable. No
     * interrupt (and hence no new kernel event) will drive the first step. */
    struct task_action action={0};
    struct thread parent={.pid=MODEL_TID,.tgid=MODEL_TID,.born=1,.ready=1,.entered=1,
        .initial_stop=1,.kernel_stopped=1,.action=&action,.memory=md_memory_new()};
    struct retained_memory child={.retained.actor=MODEL_TID-1,.ready=1,.retiring=1,.killed=1};
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    struct thread *saved=threads;
    assert(!retained_work && !retained_barrier && !retained_retirement && !quiescence_busy(NULL));
    assert(!thread_index[parent.pid%THREAD_BUCKETS] && parent.memory);
    assert(!md_memory_buffers_prepare(parent.memory,1,sizeof(struct md_task_child_reap_scratch),0,1));
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    threads=&parent; thread_index[parent.pid%THREAD_BUCKETS]=&parent;
    retained_parent(&child,&parent,0);
    retained_schedule(&child);
    assert(task_action_borrowable(&parent,NULL));
    md_task_wait_track(&task_wait,&child.wait,child.retained.actor);
    md_task_wait_guard_exit(&task_wait,&child.wait);
    retained_progress();
    struct retained_retirement *r=retained_retirement;
    assert(r && r->actor==&parent && r->borrowed && r->stage==1);
    assert(child.notice_committed && child.wait.exit_state==MD_EXIT_DELIVER);
    retained_progress();
    assert(retained_retirement==r && r->stage==1 && !retained_runnable());
    retained_retirement_finish(0);
    int status;
    assert(!retained_take(&status,NULL) && !retained_barrier && parent.kernel_stopped);
    md_task_wait_untrack(&task_wait,&child.wait);
    private_notice_end(&child,0);
    retained_unschedule(&child);
    retained_detach(&parent);
    md_memory_release(parent.memory);
    thread_index[parent.pid%THREAD_BUCKETS]=NULL; threads=saved;
    close(fd_ready); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    puts("PASS private-child retirement: already stopped parent releases guarded exit without another event");
}
static void retained_retirement_notice(void) {
    pid_t self=getpid();
    struct thread parent={.pid=self,.tgid=self};
    struct retained_memory owner={0};
    struct thread **slot=&thread_index[(unsigned)self%THREAD_BUCKETS];
    assert(!*slot && !retained_retirement);
    sigset_t mask,original; sigemptyset(&mask); sigaddset(&mask,SIGCHLD);
    assert(!sigprocmask(SIG_BLOCK,&mask,&original));
    *slot=&parent; private_notice_begin(&owner,self);
    const struct timespec immediate={0};
    retained_publish_child_notice(self);
    assert(sigtimedwait(&mask,NULL,&immediate)==SIGCHLD && !owner.child_notice);
    owner.notice_committed=1;
    retained_publish_child_notice(self); retained_publish_child_notice(self);
    assert(owner.child_notice && sigtimedwait(&mask,NULL,&immediate)<0 && errno==EAGAIN);
    private_notice_end(&owner,1);
    assert(sigtimedwait(&mask,NULL,&immediate)==SIGCHLD);
    private_notice_begin(&owner,self+1); owner.notice_committed=1;
    retained_publish_child_notice(self);
    assert(sigtimedwait(&mask,NULL,&immediate)==SIGCHLD && !owner.child_notice);
    private_notice_end(&owner,0); *slot=NULL;
    assert(!sigprocmask(SIG_SETMASK,&original,NULL));
    puts("PASS private-child retirement: only the actual parent's debugger notices wait for private SIGCHLD cleanup");
}
/* The peer's ordinary child supplies the exact kernel state normally left by
 * an adopted private actor. Hold the send across that state, not for a delay. */
static void child_notice_peer(int fd,pid_t sender,int queued) {
    sigset_t set; sigemptyset(&set); sigaddset(&set,SIGCHLD);
    assert(!sigprocmask(SIG_BLOCK,&set,NULL));
    pid_t child=fork(); assert(child>=0);
    if (!child) _exit(63);
    siginfo_t info={0}; struct timespec now={0};
    assert(!waitid(P_PID,child,&info,WEXITED|WNOWAIT) && info.si_pid==child);
    char token;
    assert(write(fd,"a",1)==1 && read(fd,&token,1)==1);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==63);
    assert(sigtimedwait(&set,&info,&now)==SIGCHLD && info.si_code==CLD_EXITED && info.si_pid==child);
    assert(write(fd,"b",1)==1 && read(fd,&token,1)==1);
    assert(sigtimedwait(&set,&info,&now)==SIGCHLD && info.si_pid==sender);
    assert(queued ? info.si_code==SI_QUEUE && info.si_value.sival_int==73 : info.si_code==SI_USER);
    assert(sigtimedwait(&set,&info,&now)<0 && errno==EAGAIN);
    _exit(0);
}

static void child_notice_order(void) {
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (int queued=0;queued<=1;++queued) {
        int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
        pid_t self=getpid(),peer=fork(); assert(peer>=0);
        if (!peer) { close(pair[0]); child_notice_peer(pair[1],self,queued); }
        close(pair[1]); char token; assert(read(pair[0],&token,1)==1);
        struct thread recipient={.pid=peer,.tgid=peer,.born=1};
        struct thread **slot=&thread_index[(unsigned)peer%THREAD_BUCKETS];
        assert(!*slot); *slot=&recipient;
        siginfo_t info={.si_signo=SIGCHLD,.si_code=SI_QUEUE};
        info.si_pid=self; info.si_uid=getuid(); info.si_value.sival_int=73;
        struct seccomp_data call={.nr=queued ? SYS_rt_sigqueueinfo : SYS_kill,.instruction_pointer=0x1000,
            .args={peer,SIGCHLD,(uintptr_t)&info}};
        struct md_entry_channel channel={.state=MD_ENTRY_RUNNING,
            .call={.number=call.nr,.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        memcpy(channel.call.args,call.args,sizeof(call.args));
        struct thread from={.pid=self,.tgid=self,.born=1,.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        struct thread *saved=threads; threads=&from;
        struct retained_memory owner={0};
        assert(!retained_retirement && !retained_barrier);
        retained_barrier=md_task_quiesce_new(native_trace); assert(retained_barrier);
        private_notice_begin(&owner,peer); owner.notice_committed=1;
        retained_retirement=calloc(1,sizeof(*retained_retirement)); assert(retained_retirement);
        retained_retirement->actor=&recipient; retained_retirement->memory=&owner;
        unsigned long cookie=MD_INTERCEPT_PROCESS;
        assert(process_call(&from,&call,NULL,&cookie));
        /* Let an early native grant actually collide with the private signal. */
        int early=atomic_load(&channel.state)!=MD_ENTRY_RUNNING;
        if (early) assert(!syscall(call.nr,peer,SIGCHLD,&info));
        int status;
        retained_retirement_finish(0);
        assert(!retained_take(&status,NULL) && !retained_barrier && owner.notice_group==peer);
        if (!early) assert(atomic_load(&channel.state)==MD_ENTRY_RUNNING);
        assert(write(pair[0],"r",1)==1 && read(pair[0],&token,1)==1);
        private_notice_end(&owner,1);
        assert(!retained_take(&status,NULL));
        if (!early) {
            assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==call.nr);
            assert(!memcmp(channel.native.args,call.args,sizeof(call.args)));
            assert(!retained_retirement_group_ready(peer,0));
            long result=syscall(channel.native.number,channel.native.args[0],channel.native.args[1],channel.native.args[2]);
            assert(!process_native_result(&from,result) && retained_retirement_group_ready(peer,0));
        }
        assert(write(pair[0],"s",1)==1); close(pair[0]);
        assert(waitpid(peer,&status,0)==peer && WIFEXITED(status) && !WEXITSTATUS(status));
        *slot=NULL; threads=saved;
    }
    close(fd_ready); fd_ready=saved_fd;
    puts("PASS private-child retirement: native kill/queued SIGCHLD retain sender and value across exact reap");
}

static void child_notice_selectors(void) {
    struct retained_memory owner={0};
    struct thread target={.pid=96,.tgid=87,.born=1};
    struct thread **slot=&thread_index[target.pid%THREAD_BUCKETS];
    assert(!*slot); *slot=&target;
    private_notice_begin(&owner,target.tgid);
    const struct seccomp_data calls[]={
        {.nr=SYS_tkill,.args={96,SIGCHLD}}, {.nr=SYS_tgkill,.args={87,96,SIGCHLD}},
        {.nr=SYS_rt_tgsigqueueinfo,.args={87,96,SIGCHLD,0x8000}},
        {.nr=SYS_kill,.args={0,SIGCHLD}}, {.nr=SYS_kill,.args={(uint64_t)-1,SIGCHLD}},
        {.nr=SYS_pidfd_send_signal,.args={12,SIGCHLD,0,0}}};
    for (size_t i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        struct thread caller={.pid=101,.tgid=101,.born=1};
        struct user_pt_regs regs={0}; unsigned long cookie=MD_INTERCEPT_PROCESS;
        assert(process_call(&caller,&calls[i],&regs,&cookie));
        assert(caller.process_op.child_notice_wait.list && !caller.process_op.child_notice_target);
        assert(!memcmp(&caller.execution.request,&calls[i],sizeof(calls[i])));
        process_notice_discard(&caller);
        assert(!caller.process_op.child_notice_wait.list && retained_child_send_begin(&caller,102));
        process_notice_discard(&caller);
    }
    private_notice_end(&owner,0); *slot=NULL;
    puts("PASS private-child retirement: directed, group and pidfd send admission, unrelated recipient and cancellation");
}
static int wait_test_hidden,wait_test_done,wait_test_admitted=1;
static pid_t wait_test_last;
static long wait_test_result;
static enum md_debugger_wait_action wait_test_action;
static struct seccomp_data wait_test_probe;
static int wait_test_children(pid_t pid,const struct seccomp_data *call,pid_t **candidates,size_t *count) {
    (void)pid; (void)call;
    *candidates=NULL; *count=0;
    if (wait_test_hidden && wait_test_last) {
        *candidates=calloc(wait_test_last,sizeof(**candidates)); assert(*candidates);
        *count=wait_test_last;
        for (pid_t i=0;i<wait_test_last;++i) (*candidates)[i]=i+1;
    }
    return wait_test_hidden;
}
static void wait_test_complete(pid_t pid,long result) {
    (void)pid;
    ++wait_test_done; wait_test_result=result;
}
static int wait_test_admit(pid_t pid) { (void)pid; return wait_test_admitted; }
static void wait_test_run(pid_t pid,const struct seccomp_data *call,enum md_debugger_wait_action action) {
    (void)pid;
    wait_test_probe=*call; wait_test_action=action;
}
int __real_md_debugger_active(struct md_debugger *);
static void private_wait_selection(void) {
    struct md_debugger_host host={.wait_children=wait_test_children,.complete=wait_test_complete,
        .wait=wait_test_run,.wait_admit=wait_test_admit};
    struct md_debugger *d=md_debugger_create(&host); assert(d);
    struct user_pt_regs regs={.regs={[8]=SYS_wait4,[0]=(unsigned long)-1,[2]=WNOHANG|__WALL}};
    struct seccomp_data call=syscall_description(&regs);
    wait_test_hidden=0; wait_test_last=2;
    assert(md_debugger_call(d,123,call)==MD_DEBUG_CALL_NATIVE);
    wait_test_hidden=1; wait_test_last=0;
    assert(md_debugger_call(d,123,call)==MD_DEBUG_CALL_HANDLED && wait_test_result==-ECHILD);
    for (unsigned eligible=0;eligible<2;++eligible) {
        wait_test_last=2; wait_test_done=0;
        wait_test_admitted=0;
        assert(md_debugger_call(d,123,call)==MD_DEBUG_CALL_CONTEXT);
        assert(!wait_test_done && !__real_md_debugger_active(d));
        wait_test_admitted=1;
        assert(md_debugger_call(d,123,call));
        assert(wait_test_action==MD_DEBUG_WAIT_PROBE && wait_test_probe.args[0]==1);
        md_debugger_wait_complete(d,123,-ECHILD,NULL);
        assert(!wait_test_done && wait_test_action==MD_DEBUG_WAIT_REPROBE && wait_test_probe.args[0]==2);
        md_debugger_wait_complete(d,123,eligible ? 0 : -ECHILD,NULL);
        assert(wait_test_done==1 && wait_test_result==(eligible ? 0 : -ECHILD));
    }
    call.args[2]=__WALL; wait_test_last=1; wait_test_done=0;
    assert(md_debugger_call(d,123,call));
    md_debugger_wait_complete(d,123,0,NULL);
    assert(!wait_test_done && wait_test_action==MD_DEBUG_WAIT_PARK);
    md_debugger_wait_resumed(d,123,0);
    assert(wait_test_action==MD_DEBUG_WAIT_REPROBE && wait_test_probe.args[0]==1);
    md_debugger_wait_complete(d,123,1,NULL);
    assert(wait_test_done==1 && wait_test_result==1);
    call=(struct seccomp_data){.nr=SYS_waitid,.args={P_ALL,0,0,WEXITED|WNOWAIT|__WALL}};
    wait_test_done=0;
    assert(md_debugger_call(d,123,call));
    union md_process_wait info={.info={.si_signo=SIGCHLD,.si_pid=1,.si_code=CLD_EXITED}};
    md_debugger_wait_complete(d,123,0,&info);
    assert(wait_test_done==1 && !wait_test_result);
    wait_test_done=0;
    assert(md_debugger_call(d,123,call) && __real_md_debugger_active(d));
    md_debugger_rekey(d,123,456);
    assert(!__real_md_debugger_active(d) && !wait_test_done);
    md_debugger_destroy(d);
    puts("PASS private-child wait selection: native admission, exact candidates, ECHILD and event-driven retry");
}
static unsigned wait_observation_reaped;
static void wait_observation_reap(pid_t observer,pid_t child,int native_wait) {
    assert(observer==getpid() && child==1 && native_wait);
    ++wait_observation_reaped;
}
static void private_wait_observation(void) {
    struct md_debugger_host host={.wait_children=wait_test_children,.complete=wait_test_complete,
        .wait=wait_test_run,.wait_admit=wait_test_admit,.reaped=wait_observation_reap};
    size_t size=(size_t)getpagesize();
    siginfo_t *output=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(output!=MAP_FAILED);
    for (unsigned variant=0;variant<4;++variant) for (unsigned nonblock=0;nonblock<2;++nonblock)
            for (unsigned nowait=0;nowait<2;++nowait) {
        struct md_debugger *d=md_debugger_create(&host); assert(d);
        struct seccomp_data call={.nr=SYS_waitid,.args={P_ALL,0,(uintptr_t)output,
            WEXITED|(nonblock ? WNOHANG : 0)|(nowait ? WNOWAIT : 0)}};
        wait_test_hidden=1; wait_test_last=2; wait_test_done=0;
        wait_observation_reaped=0;
        assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED);
        assert(wait_test_action==MD_DEBUG_WAIT_PROBE && wait_test_probe.args[1]==1);
        union md_process_wait result={.info={.si_signo=SIGCHLD,.si_code=CLD_EXITED}};
        result.info.si_pid=1; result.info.si_status=7;
        *output=result.info;
        /* Native completion has consumed child 1. A peer can revoke the
         * output page before the coordinator reads or translates that result. */
        int protection=variant==3 ? PROT_READ|PROT_WRITE : variant==2 ? PROT_READ : PROT_NONE;
        assert(!mprotect(output,size,protection));
        md_debugger_wait_complete(d,getpid(),0,variant==1 ? &result : NULL);
        long expected=variant==3 ? 0 : -EFAULT;
        assert(wait_test_done==1 && wait_test_result==expected);
        assert(wait_observation_reaped==(!nowait && variant!=0));
        assert(wait_test_action==MD_DEBUG_WAIT_PROBE && wait_test_probe.args[1]==1);
        assert(!__real_md_debugger_active(d));
        md_debugger_wait_resumed(d,getpid(),0);
        assert(wait_test_done==1 && wait_test_result==expected);
        assert(!mprotect(output,size,PROT_READ|PROT_WRITE));
        md_debugger_destroy(d);
    }
    assert(!munmap(output,size));
    puts("PASS waitid result custody: unreadable output and failed translation complete once without probing another child");
}
static unsigned group_listen_wakes;
static pid_t group_listen_group(pid_t pid) { return pid; }
static pid_t group_listen_parent(pid_t pid) { assert(pid==1); return 123; }
static void group_listen_wake(pid_t pid) { assert(pid==123); ++group_listen_wakes; }
static long group_listen_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_LISTEN && pid==1 && !address && !data); return 0;
}
static void group_listen_publication(void) {
    struct md_debugger *saved=debugger;
    struct md_debugger_host host={.wait_children=wait_test_children,.complete=wait_test_complete,
        .wait=wait_test_run,.wait_admit=wait_test_admit,.group=group_listen_group,
        .parent=group_listen_parent,.wait_wake=group_listen_wake};
    for (unsigned traced=0;traced<2;++traced) {
        debugger=md_debugger_create(&host); assert(debugger);
        struct thread child={.pid=1,.kernel_stopped=1};
        assert(!thread_index[1]); thread_index[1]=&child;
        struct seccomp_data call={.nr=SYS_wait4,.args={1,0,WUNTRACED}};
        wait_test_hidden=1; wait_test_last=1; wait_test_done=0; group_listen_wakes=0;
        assert(md_debugger_call(debugger,123,call)==MD_DEBUG_CALL_HANDLED);
        md_debugger_wait_complete(debugger,123,0,NULL);
        assert(wait_test_action==MD_DEBUG_WAIT_PARK && !wait_test_done);
        checkpoints.trace=group_listen_trace;
        if (traced) assert(!debugger_listen(child.pid));
        else task_group_stop(&child);
        assert(child.listening && !child.kernel_stopped && group_listen_wakes==1);
        checkpoints.trace=checkpoint_native_trace; thread_index[1]=NULL;
        md_debugger_destroy(debugger);
    }
    debugger=saved;
    puts("PASS group-stop publication: native and guest-debugger LISTEN wake the real parent after admission");
}
static unsigned birth_resumes;
static long birth_replaced_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==MODEL_TID);
    if (request==PTRACE_GETSIGINFO) {
        *(siginfo_t *)data=(siginfo_t){.si_signo=SIGTRAP,.si_code=SIGTRAP|(PTRACE_EVENT_EXIT<<8)};
    } else {
        struct iovec *io=data;
        assert(request==PTRACE_GETREGSET && (uintptr_t)address==NT_PRSTATUS && io->iov_len==sizeof(long));
        *(long *)io->iov_base=321;
    }
    return 0;
}
static void birth_stop_replacement(void) {
    struct thread t={.pid=MODEL_TID,.kernel_stopped=1};
    checkpoints.trace=birth_replaced_trace;
    for (unsigned collision=0;collision<2;++collision) {
        pid_t child=collision ? 27<<8 : 321;
        t.resume_lost=0; t.process_op.vfork_child=child;
        task_vfork_done_event(&t,t.pid,PTRACE_EVENT_VFORK_DONE);
        assert(t.resume_lost && t.kernel_stopped && t.process_op.vfork_child==child);
    }
    t.resume_lost=0; t.process_op.vfork_child=0;
    struct md_process_limits limits; assert(!md_process_limits_read(&limits));
    struct md_process_member *reservation=md_process_member_new(&t.identity,&limits); assert(reservation);
    t.process_op.reservation=reservation; t.descriptors.running=1;
    t.descriptors.mutation.nr=t.execution.request.nr=SYS_clone;
    assert(descriptors_native_exit(&t) && t.resume_lost && t.kernel_stopped);
    assert(t.descriptors.running && t.process_op.reservation==reservation);
    md_process_member_release(reservation);
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS displaced clone and vfork stops preserve terminal ownership, including PID/status collision");
}
static long newborn_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==MODEL_TID && !address && !data);
    if (request==PTRACE_CONT) ++birth_resumes;
    else assert(request==PTRACE_LISTEN);
    return 0;
}
static void birth_stop(struct thread *t,int signal) {
    t->kernel_stopped=1;
    task_stop_event(t,t->pid,(PTRACE_EVENT_STOP<<16)|(signal<<8)|0x7f,signal);
}
static void newborn_group_wake(void) {
    struct md_debugger *saved=debugger;
    struct md_task_registry *saved_tasks=tasks;
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    tasks=md_task_registry_create(); assert(tasks);
    checkpoints.trace=newborn_trace;
    birth_resumes=0;
    struct md_task_quiesce *saved_barrier=memory_barrier;
    memory_barrier=md_task_quiesce_new(newborn_trace); assert(memory_barrier);
    for (int wake=0;wake<=2;++wake) {
        struct thread *child=thread_for_event(MODEL_TID);
        birth_stop(child,SIGSTOP);
        assert(child->listening && !child->kernel_stopped);
        if (wake==1) {
            birth_stop(child,SIGTRAP);
            assert(!birth_resumes && child->kernel_stopped && !child->listening && child->initial_stop);
        } else if (wake==2) {
            assert(!quiesce_event(memory_barrier,child->pid,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
        }
        assert(helper_newborn(child->pid)==(wake ? MD_TASK_BIRTH_READY : MD_TASK_BIRTH_PENDING));
        assert(!find_thread(MODEL_TID) && !birth_resumes);
        assert(!md_task_quiesce_pending(memory_barrier,MODEL_TID,NULL));
    }
    md_task_quiesce_destroy(memory_barrier); memory_barrier=saved_barrier;
    struct thread *parent=initial_thread(MODEL_TID+1);
    assert(parent->born && parent->memory && parent->shm_space && parent->descriptors.selector);
    struct md_process_limits limits;
    assert(!md_process_limits_read(&limits));
    parent->resources.process=md_process_member_new(&parent->identity,&limits);
    assert(parent->resources.process);
    /* Publish the child before LISTEN, between LISTEN and CONT, or after both. */
    for (int order=0;order<3;order++) {
        birth_resumes=0;
        parent->process_op.cloning=CLONE_THREAD|CLONE_VM|CLONE_SIGHAND|CLONE_FILES;
        assert(!md_process_member_fork(parent->resources.process,&parent->identity,
            parent->process_op.cloning,&parent->process_op.reservation));
        parent->descriptors.fork_selector=md_fd_selector_fork(parent->descriptors.selector,1);
        parent->descriptors.fork_memory=md_memory_birth_prepare(parent->memory,1);
        struct thread *child=thread_for_event(MODEL_TID);
        if (order>0) birth_stop(child,SIGSTOP);
        if (order>1) birth_stop(child,SIGTRAP);
        assert(!birth_resumes);
        assert(!publish_birth(parent,child->pid,PTRACE_EVENT_CLONE));
        if (order==0) birth_stop(child,SIGSTOP);
        if (order<2) {
            assert(!birth_resumes && child->listening);
            birth_stop(child,SIGTRAP);
        }
        assert(birth_resumes==1 && !child->kernel_stopped && !child->listening);
        assert(child->born && child->initial_stop && !birth_stop_pending(child));
        assert(child->memory==parent->memory && child->shm_space==parent->shm_space);
        release_thread(child);
    }
    release_thread(parent);
    checkpoints.trace=checkpoint_native_trace;
    md_task_registry_destroy(tasks); tasks=saved_tasks;
    md_debugger_destroy(debugger); debugger=saved;
    puts("PASS newborn group stop: helper handoff and all birth orders require publication before resume");
}
static void with_buffer_wakeup(void (*test)(void)) {
    int saved=fd_ready;
    assert(!fd_wakeup);
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    assert(fd_ready>=0 && !md_resource_wakeup_create(fd_ready,&fd_wakeup));
    test();
    uint64_t count=0;
    assert(read(fd_ready,&count,sizeof(count))==sizeof(count) && count==1);
    md_resource_wakeup_release(fd_wakeup); fd_wakeup=NULL;
    close(fd_ready); fd_ready=saved;
}
static void private_wait_buffer_cancel(void) {
    struct thread t={.pid=123,.memory=md_memory_new()};
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,sizeof(siginfo_t),0,0));
    struct md_interception_buffer held={0};
    assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
    unsigned bucket=(unsigned)t.pid%THREAD_BUCKETS;
    assert(!thread_index[bucket]); thread_index[bucket]=&t;
    struct user_pt_regs regs={.regs={[8]=SYS_waitid,[0]=P_ALL,[3]=WEXITED|__WALL}};
    const struct seccomp_data call=syscall_description(&regs);
    execution_retain(&t,&call,&regs);
    for (unsigned retry=0;retry<2;++retry) {
        debugger_wait(t.pid,&call,retry ? MD_DEBUG_WAIT_REPROBE : MD_DEBUG_WAIT_PROBE);
        assert(t.phase==DEBUG_WAIT_BUFFER && t.debug.wait_output);
        assert(!t.debug.wait_output->buffer.pool);
        assert(!memcmp(&t.execution.registers,&regs,sizeof(regs)));
        assert(!memcmp(&t.debug.wait_output->call,&call,sizeof(call)));
        assert(t.debug.wait_output->action==(retry ? MD_DEBUG_WAIT_REPROBE : MD_DEBUG_WAIT_PROBE));
        debugger_wait_release(&t);
        assert(!t.debug.wait_output && !t.retries[0].node.list && !t.retries[1].node.list);
    }
    assert(!md_buffer_release(&held));
    assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
    assert(!md_buffer_release(&held));
    md_memory_release(t.memory); thread_index[bucket]=NULL;
    puts("PASS private-child wait output: exhausted shared pool, entry/reprobe cancellation and no leaked lease");
}
static long parked_checkpoint_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==getpid());
    if (request==PTRACE_GET_SYSCALL_INFO)
        *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT};
    else if (request==PTRACE_GETSIGMASK) *(uint64_t *)data=0;
    else assert(request==PTRACE_SETREGSET || request==PTRACE_SETSIGMASK || request==PTRACE_SYSCALL);
    (void)address;
    return 0;
}
static void parked_checkpoint_ownership(void) {
    struct md_task_checkpoints saved=checkpoints;
    checkpoints=(struct md_task_checkpoints){0};
    struct thread t={.pid=getpid()};
    int owned=0;
    assert(!task_checkpoint_borrow(&t,&owned) && owned);
    assert(task_checkpoint_borrow(&t,&owned)==-EBUSY);
    md_task_checkpoint_restore(&checkpoints,t.pid);

    struct signal_control owner={.checkpoint_suspended=1};
    t.phase=SIGNAL_CONTROL; t.signals.control=&owner;
    uint64_t mask=UINT64_C(1)<<(SIGUSR1-1);
    unsigned char scratch[sizeof(struct md_task_copy_scratch)+sizeof(siginfo_t)];
    struct md_signal_wait_exchange page;
    struct user_pt_regs regs={.pc=0x3004,.regs={[8]=SYS_rt_sigtimedwait,[0]=(uintptr_t)&mask,[3]=8}};
    struct seccomp_data request=syscall_description(&regs);
    regs.regs[0]=regs.regs[3]=regs.regs[8]=0;
    assert(md_task_signal_control_begin(&owner.control,parked_checkpoint_trace,t.pid,&regs,&request,
        0x1000,0x1004,NULL,NULL,&t.signals.host_blocked,NULL,NULL,scratch,(uintptr_t)scratch,sizeof(scratch))
        ==MD_SIGNAL_WAIT_RELEASE);
    assert(md_task_signal_wait_park(&owner.control,(uintptr_t)&page)==MD_SIGNAL_WAIT_PARKED);
    owner.control.boundary=MD_TASK_CALL_EXIT;
    assert(!md_task_signal_start_wait(&owner.control,0));
    assert(signal_control_parked(&t));
    assert(!md_task_checkpoint_suspend(&checkpoints,t.pid));
    owned=0;
    assert(!task_checkpoint_borrow(&t,&owned) && !owned);
    t.kernel_resume=PTRACE_SYSEMU;
    assert(task_checkpoint_borrow(&t,&owned)==1 && !owned);
    t.kernel_resume=PTRACE_SYSCALL;
    assert(!task_checkpoint_borrow(&t,&owned) && !owned);
    assert(md_task_checkpoint_suspend(&checkpoints,t.pid)==-EBUSY);
    t.phase=IDLE;
    assert(task_checkpoint_borrow(&t,&owned)==-EBUSY && !owned);
    md_task_checkpoint_restore(&checkpoints,t.pid);
    md_task_signal_control_dispose(&owner.control);

    /* A table owner can need a stopped peer before that peer's signalfd
     * read gets its turn. The read already owns the suspended decoder. */
    struct md_fd_order preceding={0};
    t.resources.files=md_fd_origins_new(); assert(t.resources.files);
    t.phase=SIGNAL_CONTROL; t.ready=t.born=t.initial_stop=t.kernel_stopped=1;
    assert(md_fd_order_begin(t.resources.files,&preceding,NULL)==1 && !md_fd_order_start(&preceding));
    assert(!md_task_checkpoint_suspend(&checkpoints,t.pid));
    request=(struct seccomp_data){.nr=SYS_read,.args={3,(uintptr_t)&page,sizeof(page)}};
    assert(md_task_signal_control_begin(&owner.control,parked_checkpoint_trace,t.pid,&regs,&request,
        0x1000,0x1004,NULL,NULL,&t.signals.host_blocked,NULL,NULL,scratch,(uintptr_t)scratch,sizeof(scratch))
        ==MD_SIGNAL_FD_ACQUIRE);
    owner.started=owner.descriptor_admission=1;
    assert(!md_fd_order_begin(t.resources.files,&owner.files,NULL));
    assert(!signal_control_parked(&t) && task_action_borrowable(&t,NULL));
    assert(!task_checkpoint_borrow(&t,&owned) && !owned);
    assert(md_task_checkpoint_suspend(&checkpoints,t.pid)==-EBUSY);
    assert(!md_fd_order_complete(&preceding) && !md_fd_order_start(&owner.files));
    owner.descriptor_admission=0;
    assert(!task_action_borrowable(&t,NULL));
    assert(task_checkpoint_borrow(&t,&owned)==-EBUSY && !owned);
    assert(md_task_signal_descriptor_admit(&owner.control,NULL)==MD_SIGNAL_FD_RELEASE);
    assert(!md_fd_order_complete(&owner.files));
    md_task_checkpoint_restore(&checkpoints,t.pid);
    md_task_signal_control_dispose(&owner.control);
    md_fd_origins_release(t.resources.files);
    md_task_checkpoints_clear(&checkpoints); checkpoints=saved;
    puts("PASS checkpoint borrowing: parked signal and queued signalfd owners retained, double ownership rejected");
}
static long borrowed_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GET_SYSCALL_INFO) {
        *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT};
    } else if (request==PTRACE_GETSIGMASK) *(uint64_t *)data=0;
    else if (request==PTRACE_SYSCALL) { assert(!address && !data); ++borrowed_resumes; }
    else assert(request==PTRACE_SETREGSET || request==PTRACE_SETSIGMASK);
    return 0;
}
struct cancellation_candidate { int ready[2], release[2]; };
static void *cancellation_thread_candidate(void *opaque) {
    struct cancellation_candidate *candidate=opaque;
    pid_t tid=(pid_t)syscall(SYS_gettid);
    assert(write(candidate->ready[1],&tid,sizeof(tid))==sizeof(tid));
    char release;
    /* EVENT_WAIT: the fixture owns this thread until candidate admission ends. */
    assert(read(candidate->release[0],&release,1)==1);
    return NULL;
}
static void cancellation_nonprocess_candidate(void) {
    assert(md_process_signal_child(0,SIGKILL)==-EINVAL);
    assert(md_process_signal_child(-1,SIGKILL)==-EINVAL);
    struct cancellation_candidate candidate;
    assert(!pipe2(candidate.ready,O_CLOEXEC) && !pipe2(candidate.release,O_CLOEXEC));
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,cancellation_thread_candidate,&candidate));
    pid_t tid;
    /* EVENT_WAIT: use a live nonleader, without relying on PID reuse timing. */
    assert(read(candidate.ready[0],&tid,sizeof(tid))==sizeof(tid));
    assert(tid!=getpid());
    assert(!md_process_signal_child(tid,SIGKILL));
    assert(!md_process_signal_child(getpid(),SIGKILL));
    assert(write(candidate.release[1],"x",1)==1);
    assert(!pthread_join(thread,NULL));
    for (unsigned i=0;i<2;++i) { close(candidate.ready[i]); close(candidate.release[i]); }
    puts("PASS cancellation discovery: nonleader and unrelated process are not child authority");
}
static void cancel_stopped_child(void) {
    int channel[2]; assert(!pipe2(channel,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(channel[1]); char byte;
        /* EVENT_WAIT: parent cancels this exact ptraced child. */
        ssize_t received=read(channel[0],&byte,1); (void)received; _exit(1);
    }
    close(channel[0]);
    assert(!ptrace(PTRACE_SEIZE,child,NULL,(void *)(uintptr_t)PTRACE_O_EXITKILL));
    assert(!ptrace(PTRACE_INTERRUPT,child,NULL,NULL));
    siginfo_t info={0};
    /* EVENT_WAIT: retain the acknowledged stop, including its wait record. */
    assert(!waitid(P_PID,child,&info,WSTOPPED|WNOWAIT|__WALL));
    assert(info.si_pid==child && info.si_code==CLD_TRAPPED);
    int fd=(int)syscall(SYS_pidfd_open,child,0); assert(fd>=0);
    assert(!md_process_signal_child(child,SIGKILL));
    int resumed=(int)ptrace(PTRACE_CONT,child,NULL,NULL);
    assert(!resumed || errno==ESRCH);
    /* EVENT_WAIT: cancellation must terminate the child, not skip its stop. */
    int ready=md_event_wait_fd(fd,POLLIN,md_event_now()+2000000000LL);
    if (ready<0) assert(!kill(child,SIGKILL));
    int status; assert(waitpid(child,&status,__WALL)==child);
    close(fd); close(channel[1]);
    assert(ready>=0 && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    puts("PASS child cancellation: retained ptrace stop does not hide a live owned process");
}
static void cancellation_owner_boundary(void) {
    cancellation_nonprocess_candidate();
    assert(!threads);
    const int signals[]={SIGTERM,SIGKILL};
    for (unsigned i=0;i<sizeof(signals)/sizeof(*signals);++i) {
        int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
        pid_t helper=fork(); assert(helper>=0);
        if (!helper) {
            assert(!prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0));
            close(channel[0]);
            sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGTERM); sigaddset(&mask,SIGCONT);
            assert(!sigprocmask(SIG_BLOCK,&mask,NULL));
            assert(write(channel[1],"r",1)==1);
            char byte;
            /* EVENT_WAIT: guest cancellation completes before inspecting the
             * helper's pending signals; the suite alarm bounds a missing peer. */
            assert(read(channel[1],&byte,1)==1);
            assert(!sigpending(&mask));
            _exit(sigismember(&mask,SIGTERM) || sigismember(&mask,SIGCONT));
        }
        close(channel[1]); char byte;
        assert(read(channel[0],&byte,1)==1);
        pid_t guest=fork(); assert(guest>=0);
        if (!guest) {
            assert(!prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0));
            close(channel[0]);
            for (;;) pause();
        }
        struct thread task={.pid=guest,.tgid=guest,.born=1};
        threads=&task;
        cancel_children(signals[i]);
        threads=NULL;
        int status;
        assert(waitpid(guest,&status,0)==guest && WIFSIGNALED(status) && WTERMSIG(status)==signals[i]);
        assert(send(channel[0],"g",1,MSG_NOSIGNAL)==1);
        assert(waitpid(helper,&status,0)==helper && WIFEXITED(status) && !WEXITSTATUS(status));
        close(channel[0]);
    }
    puts("PASS cancellation ownership: TERM/CONT and KILL target guest membership, not private helpers");
}
static void borrowed_interrupt(void) {
    struct md_task_call call={0};
    struct user_pt_regs original={.pc=0x2004};
    struct md_task_call_arguments args={.number=SYS_gettid};
    assert(!md_task_call_begin(&call,borrowed_trace,123,MD_TASK_CALL_EXIT,&original,0x1000,0x1004,&args));
    struct thread t={.pid=123,.kernel_stopped=1,.interrupt_pending=1,.listening=1};
    unsigned stage=call.stage, wakes=group_wakes;
    borrowed_resumes=0;
    int status=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f;
    assert(task_call_signal(&t,&call,status));
    assert(borrowed_resumes==1 && call.stage==stage && !t.kernel_stopped && !t.interrupt_pending);
    assert(!t.listening && group_wakes==wakes+1);
    call.interrupt_pending=1; t.kernel_stopped=1; t.interrupt_pending=1;
    assert(!task_call_signal(&t,&call,status));
    assert(borrowed_resumes==1 && call.interrupt_pending && t.kernel_stopped && !t.interrupt_pending);
    assert(!task_call_signal(&t,&call,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f));
    call.interrupt_pending=0;
    struct retained_retirement retirement={.actor=&t,.stage=2,.reap={.call=call}};
    assert(!retained_retirement && !retained_barrier);
    retained_retirement=&retirement;
    retained_barrier=md_task_quiesce_new(borrowed_trace); assert(retained_barrier);
    assert(!md_task_quiesce_add(retained_barrier,t.pid,1,0));
    struct md_task_quiesce_stop stop;
    assert(!md_task_quiesce_borrow(retained_barrier,t.pid,&stop));
    assert(retained_barrier_event(t.pid,status,NULL)==1);
    assert(borrowed_resumes==2 && retirement.reap.call.stage==call.stage);
    assert(!md_task_quiesce_return(retained_barrier,t.pid));
    md_task_quiesce_destroy(retained_barrier); retained_barrier=NULL; retained_retirement=NULL;
    group_wakes=wakes;
    puts("PASS borrowed task interrupt: coordinator wake resumes exact owner; owned completion remains untouched");
}
static struct user_pt_regs continuation_registers;
static struct ptrace_syscall_info continuation_info;
static uint64_t continuation_mask;
static int continuation_request;
static long continuation_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GET_SYSCALL_INFO)
        *(struct ptrace_syscall_info *)data=continuation_info;
    else if (request==PTRACE_GETSIGMASK) *(uint64_t *)data=continuation_mask;
    else if (request==PTRACE_SETSIGMASK) continuation_mask=*(uint64_t *)data;
    else if (request==PTRACE_GETREGSET || request==PTRACE_SETREGSET) {
        struct iovec *io=data;
        if ((uintptr_t)address==NT_PRSTATUS) {
            if (request==PTRACE_GETREGSET) memcpy(io->iov_base,&continuation_registers,sizeof(continuation_registers));
            else memcpy(&continuation_registers,io->iov_base,sizeof(continuation_registers));
        } else assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_ARM_SYSTEM_CALL);
    } else {
        assert(request==PTRACE_SYSCALL || request==PTRACE_SYSEMU);
        assert(!address && !data); continuation_request=request;
    }
    return 0;
}
static unsigned replay_writes;
static long replay_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_GETEVENTMSG) {
        *(unsigned long *)data=MD_INTERCEPT_TASK;
        return 0;
    }
    if (request==PTRACE_GETREGSET && (uintptr_t)address==NT_ARM_SYSTEM_CALL) {
        struct iovec *io=data;
        *(int *)io->iov_base=SYS_getpid;
        return 0;
    }
    if (request==PTRACE_CONT) return 0;
    if (request==PTRACE_SETREGSET && (uintptr_t)address==NT_PRSTATUS) ++replay_writes;
    return continuation_trace(request,pid,address,data);
}
static void borrowed_replay_pstate(void) {
    const unsigned long ssbs=1ul<<12;
    const int stop=((SIGTRAP|0x80)<<8)|0x7f;
    for (unsigned before=0;before<2;++before) for (unsigned after=0;after<2;++after) {
        struct user_pt_regs saved={.pc=0x2004,.regs={[8]=SYS_getpid},.pstate=before*ssbs};
        struct md_task_call_arguments args={.number=SYS_gettid};
        struct md_task_call call={0};
        continuation_mask=0;
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_SECCOMP,
            .instruction_pointer=saved.pc,.seccomp={.nr=SYS_getpid}};
        assert(!md_task_call_begin(&call,replay_trace,123,MD_TASK_CALL_SECCOMP,&saved,0x1000,0x1004,&args));
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT,
            .instruction_pointer=0x1004,.exit={.rval=123}};
        assert(!md_task_call_event(&call,stop));
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
            .instruction_pointer=0x1004,.entry={.nr=SYS_getpid}};
        assert(!md_task_call_event(&call,stop));
        assert(!memcmp(&continuation_registers,&saved,sizeof(saved)));
        /* Model a change during the resume from syscall entry to the filter stop. */
        continuation_registers.pstate=after*ssbs;
        replay_writes=0;
        assert(md_task_call_event(&call,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f)==1);
        assert(!memcmp(&continuation_registers,&saved,sizeof(saved)));
        assert(replay_writes==(before!=after) && !continuation_mask && call.result==123);
    }
    puts("PASS borrowed replay: exact PSTATE without redundant register writes");
}
static long rejected_resume_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_SYSCALL) { errno=ESRCH; return -1; }
    return replay_trace(request,pid,address,data);
}
static void borrowed_close_release_receipt(void) {
    struct user_pt_regs saved={.pc=0x2004};
    struct md_task_call_arguments args={.number=SYS_close,.value={3}};
    for (int reject=0;reject<=1;++reject) {
        struct md_task_call call={0};
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT};
        continuation_mask=0;
        assert(!md_task_call_begin(&call,continuation_trace,123,MD_TASK_CALL_EXIT,&saved,0x1000,0x1004,&args));
        assert(call.effect==MD_EFFECT_UNSTARTED);
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
            .instruction_pointer=0x1004,.entry={.nr=SYS_close,.args={3}}};
        if (reject) call.trace=rejected_resume_trace;
        assert(md_task_call_event(&call,((SIGTRAP|0x80)<<8)|0x7f)==(reject ? -ESRCH : 0));
        assert(md_task_call_event(&call,SIGKILL)==-ESRCH);
        assert(call.effect==(reject ? MD_EFFECT_UNSTARTED : MD_EFFECT_UNCERTAIN));
    }
    puts("PASS borrowed close: actor loss before and after accepted release has distinct custody");
}
static void borrowed_close_gate(void) {
    struct md_task_call_arguments args=loan_close_call(14,SYS_close);
    for (unsigned admitted=0;admitted<2;++admitted) {
        struct user_pt_regs saved={.pc=0x2004,.regs={[0]=14,[8]=SYS_getpid}};
        struct md_task_call call={0};
        continuation_mask=0;
        continuation_info=(struct ptrace_syscall_info){.op=admitted ? PTRACE_SYSCALL_INFO_SECCOMP :
            PTRACE_SYSCALL_INFO_ENTRY,.instruction_pointer=saved.pc,.entry={.nr=SYS_getpid,.args={14}}};
        assert(!md_task_call_begin(&call,replay_trace,123,admitted ? MD_TASK_CALL_SECCOMP : MD_TASK_CALL_ENTRY,
            &saved,0x1000,0x1004,&args));
        if (admitted) {
            /* A replacement at the filter itself receives no second TRACE. */
            assert(call.effect==MD_EFFECT_UNCERTAIN);
        } else {
            assert(call.effect==MD_EFFECT_UNSTARTED);
            call.trace=rejected_resume_trace;
            assert(md_task_call_event(&call,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f)==-ESRCH);
            assert(call.effect==MD_EFFECT_UNSTARTED);
        }
    }
}
static long native_receipt_value;
static unsigned native_receipts;
static void collect_native_receipt(struct thread *t,long value) {
    assert(!t->entry.effect && !t->entry.waiting);
    ++native_receipts; native_receipt_value=value;
}
static void allocation_terminal_journal(void) {
    struct md_interception_abi saved=abi;
    abi.adapter_native_return=0x2004;
    abi.native_return=0x1008; abi.native_end=0x1014;
    struct thread t={.pid=123,.kernel_stopped=1,.phase=ADAPTER_NATIVE,
        .execution.request={.nr=SYS_accept,.args={7}}};
    assert(!thread_index[t.pid%THREAD_BUCKETS]); thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=continuation_trace;
    struct md_entry_channel channel={0};
    for (int path=0;path<3;++path) {
        t.entry.execution=path ? &channel : NULL;
        t.entry.effect=path==2 ? entry_adapter_native_done : NULL;
        struct md_entry_native *n=path==2 ? &channel.native : &channel.adapter_native;
        n->number=SYS_accept4; n->result=41;
        atomic_store(&n->state,MD_NATIVE_EMPTY);
        const uintptr_t pc=path ? abi.native_return : abi.adapter_native_return;
        continuation_registers=(struct user_pt_regs){.pc=pc-4,.regs={9,[8]=SYS_accept4}};
        t.descriptors.attempt=(struct md_fd_attempt){.published=-1};
        entry_allocation_begin(&t);
        assert(entry_allocation_terminal(&t)<0);
        atomic_store(&n->state,MD_NATIVE_RUNNING);
        assert(entry_allocation_terminal(&t)<0);
        continuation_registers.pc=pc; continuation_registers.regs[0]=7;
        assert(entry_allocation_terminal(&t)<0);
        continuation_registers.regs[0]=0;
        assert(entry_allocation_terminal(&t)==0);
        continuation_registers.pc=pc+64;
        assert(entry_allocation_terminal(&t)<0);
        if (path) {
            n->result=12;
            atomic_store(&n->state,MD_NATIVE_CANCELLED);
            assert(entry_allocation_terminal(&t)<0);
            atomic_store(&n->state,MD_NATIVE_DONE);
            assert(entry_allocation_terminal(&t)==12);
            atomic_store(&n->state,MD_NATIVE_EMPTY);
            if (path==1) assert(entry_allocation_terminal(&t)==12);
        }
        atomic_store(&t.descriptors.attempt.published,15);
        assert(entry_allocation_terminal(&t)==15);
    }
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL; abi=saved;
}
static void allocation_during_table_copy(void) {
    const int calls[]={SYS_unshare,SYS_close_range,SYS_execve,SYS_execveat,SYS_clone};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) for (int trial=0;trial<8;++trial) {
        int nr=calls[i],exec=nr==SYS_execve || nr==SYS_execveat;
        struct thread t={.pid=123,.resources.files=md_fd_origins_new()};
        struct md_fd_order *turn=&t.descriptors.order;
        assert(t.resources.files && md_fd_order_begin(t.resources.files,turn,NULL)==1);
        assert(!md_fd_order_start(turn));
        struct md_fd_attempt a={0},b={0};
        assert(!md_fd_attempt_begin(turn,&a) && !md_fd_attempt_begin(turn,&b));
        int64_t journal=-1;
        if (trial&1) a.journal=&journal;
        assert(!md_fd_mark_prepare(turn,10) && !md_fd_mark_prepare(turn,11));
        md_fd_marks_finish(turn,1);
        /* One reservation is lost either before or during the copy. A
         * native producer can reuse that hole without an ordered receipt. */
        if (!(trial&2)) md_fd_attempt_terminal(&b,-1);
        assert(!copy_prepare(&t,exec));
        if (trial&2) md_fd_attempt_terminal(&b,-1);
        if (trial&1) journal=10;
        else atomic_store(&a.published,10);
        t.descriptors.mutation=(struct md_fd_mutation){.nr=nr};
        if (nr==SYS_close_range) t.descriptors.mutation.args[2]=CLOSE_RANGE_UNSHARE;
        t.descriptors.running=1;
        fd_finish(&t,trial&4 ? -ENOMEM : nr==SYS_clone ? 124 : 0);
        struct fd_copied_flags *copy=t.descriptors.copied;
        if (trial&4) assert(!copy);
        else {
            assert(copy && copy->count==1 && copy->number[0]==10 && copy->exec==exec);
            copy_discard(&t);
        }
        md_fd_attempt_terminal(&a,10);
        md_fd_origins_release(t.resources.files);
    }
    puts("PASS private FD copy: publication and cancellation during the source turn");
}
static void native_terminal_journal(void) {
    struct md_interception_abi saved=abi;
    abi.native_begin=0x1000; abi.native_call=0x1004; abi.native_end=0x1010;
    struct thread t={.pid=123,.kernel_stopped=1};
    assert(!thread_index[t.pid%THREAD_BUCKETS]); thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=continuation_trace;
    const uintptr_t pcs[]={0x800,0x1004,0x1008,0x2000};
    for (unsigned terminal=0;terminal<2;++terminal) for (unsigned i=0;i<4;++i) {
        struct md_entry_native native={.state=MD_NATIVE_RUNNING,.number=SYS_close,.result=-EINTR};
        continuation_registers=(struct user_pt_regs){.pc=pcs[i],.regs={7}};
        struct user_pt_regs before=continuation_registers;
        int outside=i==0 || i==3;
        assert(cooperative_native_observe(t.pid,&native,terminal)==(outside && !terminal ? -EPROTO : 0));
        unsigned expected=outside ? (terminal ? MD_NATIVE_UNKNOWN : MD_NATIVE_RUNNING)
            : i==1 ? MD_NATIVE_CANCELLED : MD_NATIVE_DONE;
        assert(atomic_load(&native.state)==expected);
        assert(native.result==(expected==MD_NATIVE_DONE ? 7 : -EINTR));
        if (terminal || outside) assert(!memcmp(&continuation_registers,&before,sizeof(before)));
        else assert(continuation_registers.pc==abi.native_end);
        if (terminal) assert(!cooperative_native_observe(t.pid,&native,1));
    }
    /* Both observers can visit one offer before EFFECT_DONE consumes it.
     * A completed -EINTR and an unstarted cancellation have distinct custody. */
    const unsigned starts[]={MD_NATIVE_READY,MD_NATIVE_RUNNING,MD_NATIVE_DONE,MD_NATIVE_DONE};
    for (unsigned i=0;i<4;++i) for (unsigned stop_first=0;stop_first<2;++stop_first) {
        struct md_entry_channel channel={.call.reserved=MD_ENTRY_EFFECT_DONE};
        md_broker_entry_effect(&channel,SYS_close,(uint64_t[6]){7},1);
        t.entry.control=&channel; t.entry.effect=collect_native_receipt; t.entry.waiting=1;
        const int cancelled=i<2;
        const long expected=i==3 ? 0 : -EINTR;
        if (starts[i]==MD_NATIVE_RUNNING) continuation_registers.pc=abi.native_call;
        if (starts[i]==MD_NATIVE_DONE) channel.native.result=expected;
        atomic_store(&channel.native.state,starts[i]);
        if (stop_first) assert(!entry_effect_observe(&t));
        assert(entry_effect_reconcile(&t)==(cancelled ? MD_NATIVE_CANCELLED : MD_NATIVE_DONE));
        assert(!entry_effect_observe(&t));
        unsigned before=native_receipts;
        entry_control(t.pid,&channel);
        assert(native_receipts==before+1 && native_receipt_value==expected);
        assert(t.entry.effect_cancelled==cancelled && atomic_load(&channel.native.state)==MD_NATIVE_EMPTY);
        t.entry.control=NULL;
    }
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL; abi=saved;
    puts("PASS terminal native journal: exact results retained, displaced execution unknown, no terminal register mutation");
}
static void borrowed_continuations(void) {
    for (unsigned owner=0;owner<5;++owner) {
        struct signal_control signal={.started=1};
        struct guest_notification notification={0};
        struct filter_install filter={0};
        struct md_task_copy_scratch scratch={0};
        struct thread t={.pid=123,.kernel_stopped=1,.signals.shielded=1};
        if (owner<2) {
            t.phase=SIGNAL_CONTROL; t.signals.control=&signal;
            signal.control.operation.invoking=owner==0; signal.control.operation.copying=owner==1;
        } else if (owner==2) {
            t.phase=GUEST_NOTIFICATION; t.seccomp.notification=&notification;
        } else {
            t.phase=FILTER_CAPTURE; t.seccomp.install=&filter;
            if (owner==3) filter.admission.stage=1;
            else filter.copy.scratch=&scratch;
        }
        struct md_task_call *call=task_call_continuation(&t); assert(call);
        *call=(struct md_task_call){0};
        continuation_registers=(struct user_pt_regs){.pc=0x2004,.regs={[8]=SYS_getpid,[0]=123}};
        struct user_pt_regs saved=continuation_registers;
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT,
            .instruction_pointer=continuation_registers.pc,.exit.rval=123};
        continuation_mask=0;
        struct md_task_call_arguments arguments={.number=SYS_gettid};
        assert(!md_task_call_begin(call,continuation_trace,t.pid,MD_TASK_CALL_EXIT,&saved,0x1000,0x1004,&arguments));
        assert(!thread_index[t.pid%THREAD_BUCKETS]); thread_index[t.pid%THREAD_BUCKETS]=&t;
        const int expected[]={PTRACE_SYSCALL,PTRACE_SYSCALL,PTRACE_SYSEMU,PTRACE_SYSCALL};
        for (unsigned step=0;step<4;++step) {
            t.kernel_stopped=1; continuation_request=0;
            resume(t.pid,0);
            assert(continuation_request==expected[step] && !t.kernel_stopped);
            continuation_registers.pc=0x1004;
            continuation_info=(struct ptrace_syscall_info){.op=step%2
                ? PTRACE_SYSCALL_INFO_EXIT : PTRACE_SYSCALL_INFO_ENTRY,
                .instruction_pointer=continuation_registers.pc};
            if (step%2) {
                continuation_registers.regs[0]=123; continuation_info.exit.rval=123;
            }
            else {
                continuation_info.entry.nr=step ? SYS_getpid : SYS_gettid;
                memcpy(continuation_info.entry.args,continuation_registers.regs,sizeof(continuation_info.entry.args));
            }
            assert(md_task_call_event(call,((SIGTRAP|0x80)<<8)|0x7f)==(step==3));
        }
        assert(!memcmp(&saved,&continuation_registers,sizeof(saved)) && !continuation_mask);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS borrowed continuations: signal/copy, notification and filter owners retain entry, exit and SYSEMU restoration");
}
static long pending_test_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_PEEKSIGINFO && pid==123);
    const struct ptrace_peeksiginfo_args *args=address;
    assert(!args->flags && args->off<=pending_test_count);
    ++pending_test_calls;
    unsigned count=pending_test_count-args->off;
    if (count>(unsigned)args->nr) count=args->nr;
    for (unsigned i=0;i<count;++i)
        ((siginfo_t *)data)[i]=(siginfo_t){.si_signo=SIGRTMIN,.si_errno=args->off+i};
    return count;
}
static int pending_test_visit(void *unused,const siginfo_t *info) {
    (void)unused;
    assert(info->si_signo==SIGRTMIN && info->si_errno==(int)pending_test_seen++);
    return 0;
}
static void pending_queue_scan(void) {
    const unsigned counts[]={0,1,15,16,17,4096,32768};
    for (unsigned i=0;i<sizeof(counts)/sizeof(*counts);++i) {
        pending_test_count=counts[i]; pending_test_seen=pending_test_calls=0;
        assert(!md_task_pending_scan(pending_test_trace,123,pending_test_visit,NULL));
        assert(pending_test_seen==pending_test_count && pending_test_calls<=12);
    }
    puts("PASS pending signals: exact ordered scan and geometric kernel queue traversal");
}
static siginfo_t debug_host_signal;
static unsigned debug_host_scans,debug_host_numbers,debug_host_register_reads;
static long debug_host_result;
static struct user_pt_regs debug_host_registers;
static long debug_host_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_SETREGSET) {
        assert(pid==123 && (uintptr_t)address==NT_PRSTATUS);
        struct iovec *io=data;
        assert(io->iov_len==sizeof(uint64_t));
        debug_host_result=*(long *)io->iov_base;
        return 0;
    }
    if (request==PTRACE_GETREGSET) {
        assert(pid==123);
        struct iovec *io=data;
        if ((uintptr_t)address==NT_PRSTATUS) {
            assert(io->iov_len==sizeof(debug_host_registers));
            memcpy(io->iov_base,&debug_host_registers,sizeof(debug_host_registers));
            ++debug_host_register_reads; return 0;
        }
        assert((uintptr_t)address==NT_ARM_SYSTEM_CALL); ++debug_host_numbers;
        assert(io->iov_len==sizeof(int));
        *(int *)io->iov_base=debug_host_signal.si_syscall;
        return 0;
    }
    assert(request==PTRACE_PEEKSIGINFO && pid==123);
    const struct ptrace_peeksiginfo_args *args=address;
    assert(!args->flags && !args->off);
    ++debug_host_scans;
    if (!debug_host_signal.si_signo) return 0;
    *(siginfo_t *)data=debug_host_signal;
    return 1;
}
static void debug_host_exit(void) {
    struct thread t={.pid=123,.entered=1,.signals.host=1,.debug.call_active=1};
    t.signals.actions=md_signal_actions_new(); assert(t.signals.actions);
    assert(!thread_index[t.pid%THREAD_BUCKETS]);
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    debug_host_registers=(struct user_pt_regs){.pc=0x12345678,.regs={[8]=SYS_setresgid,[0]=81}};
    struct ptrace_syscall_info info={.op=PTRACE_SYSCALL_INFO_EXIT,.arch=AUDIT_ARCH_AARCH64,
        .instruction_pointer=debug_host_registers.pc,.exit={.rval=81}};
    debug_host_signal=(siginfo_t){.si_signo=SIGSYS,.si_code=SYS_SECCOMP};
    debug_host_signal.si_arch=AUDIT_ARCH_AARCH64;
    debug_host_signal.si_syscall=SYS_setresgid;
    debug_host_signal.si_call_addr=(void *)(uintptr_t)info.instruction_pointer;
    checkpoints.trace=debug_host_trace; debug_host_scans=debug_host_numbers=0;
    debug_host_register_reads=0;
    assert(debug_host_policy_pending(&t,&info)==1 && debug_host_scans==1 && debug_host_numbers==1
        && debug_host_register_reads==1);
    t.signals.host=0; assert(!debug_host_policy_pending(&t,&info) && debug_host_scans==1);
    t.signals.host=1; t.debug.call_active=0;
    assert(!debug_host_policy_pending(&t,&info) && debug_host_scans==1);
    t.debug.call_active=1;
    ++info.instruction_pointer; assert(!debug_host_policy_pending(&t,&info)); --info.instruction_pointer;
    debug_host_signal.si_code=SI_QUEUE; assert(!debug_host_policy_pending(&t,&info));
    assert(debug_host_numbers==1 && debug_host_register_reads==1);
    debug_host_signal.si_code=SYS_SECCOMP;
    const uint32_t actions[]={SECCOMP_RET_ALLOW,SECCOMP_RET_LOG,SECCOMP_RET_ERRNO|EACCES,
        SECCOMP_RET_TRACE|17,SECCOMP_RET_USER_NOTIF,SECCOMP_RET_TRAP|19,
        SECCOMP_RET_KILL_PROCESS,SECCOMP_RET_KILL_THREAD};
    for (unsigned i=0;i<sizeof(actions)/sizeof(*actions);++i) {
        struct md_kernel_action disposition={.handler=(uintptr_t)SIG_IGN,
            .flags=SA_RESTART,.mask=UINT64_C(1)<<(SIGUSR1-1)};
        assert(!md_signal_actions_commit(t.signals.actions,SIGSYS,&disposition));
        t.signals.host_blocked=1; t.signals.handler_mask_known=1;
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,actions[i])};
        struct sock_fprog program={1,code};
        assert(!md_seccomp_policy_capture(NULL,&program,&t.seccomp.policy));
        assert(debug_host_policy_pending(&t,&info)==(i<5 && i!=2));
        if (i==2) {
            assert(debug_host_result==-EACCES && info.exit.rval==-EACCES && info.exit.is_error);
            assert(debug_host_policy_completed(&t,&debug_host_signal));
        }
        struct md_kernel_action observed;
        assert(!md_signal_actions_read(t.signals.actions,SIGSYS,&observed));
        assert(observed.handler==(i>=6 ? (uintptr_t)SIG_DFL : disposition.handler)
            && observed.flags==disposition.flags && observed.mask==disposition.mask);
        assert(t.signals.host_blocked==(i<6) && t.signals.handler_mask_known==(i<6));
        md_seccomp_policy_release(t.seccomp.policy); t.seccomp.policy=NULL;
    }
    debug_host_registers.regs[8]=debug_host_signal.si_syscall=SYS_getpid;
    assert(!debug_host_policy_pending(&t,&info));
    debug_host_registers.regs[8]=debug_host_signal.si_syscall=SYS_epoll_pwait2;
    assert(debug_host_policy_pending(&t,&info)==1);
    debug_host_registers.regs[8]=debug_host_signal.si_syscall=SYS_epoll_pwait;
    assert(!debug_host_policy_pending(&t,&info));
    const int optional[]={SYS_set_robust_list,SYS_get_robust_list,SYS_clone3,SYS_rseq,
        SYS_get_mempolicy,SYS_set_mempolicy,SYS_mbind,SYS_adjtimex,SYS_clock_adjtime,SYS_kcmp};
    for (unsigned i=0;i<sizeof(optional)/sizeof(*optional);++i) {
        debug_host_registers.regs[8]=debug_host_signal.si_syscall=optional[i];
        assert(debug_host_policy_pending(&t,&info)==(i<3));
        if (i>=3) {
            assert(debug_host_result==-ENOSYS && info.exit.rval==-ENOSYS && info.exit.is_error);
            assert(debug_host_policy_completed(&t,&debug_host_signal));
        }
    }
    debug_host_registers.regs[8]=SYS_gettid;
    debug_host_signal.si_syscall=-1;
    assert(!debug_host_policy_pending(&t,&info));
    assert(debug_host_result==-ENOSYS && info.exit.rval==-ENOSYS && info.exit.is_error);
    siginfo_t other=debug_host_signal; ++other.si_syscall;
    assert(!debug_host_policy_completed(&t,&other));
    other=debug_host_signal; other.si_code=SI_QUEUE;
    assert(!debug_host_policy_completed(&t,&other));
    other=debug_host_signal; other.si_call_addr=(void *)(uintptr_t)(info.instruction_pointer+4);
    assert(!debug_host_policy_completed(&t,&other));
    assert(debug_host_policy_completed(&t,&debug_host_signal));
    assert(!debug_host_policy_completed(&t,&debug_host_signal));
    debug_host_signal.si_signo=0;
    unsigned before=debug_host_numbers;
    unsigned before_registers=debug_host_register_reads;
    for (unsigned i=0;i<128;++i) assert(!debug_host_policy_pending(&t,&info));
    assert(debug_host_numbers==before && debug_host_register_reads==before_registers);
    thread_index[t.pid%THREAD_BUCKETS]=NULL;
    md_signal_actions_release(t.signals.actions);
    checkpoints.trace=NULL;
    puts("PASS debugger host exit: deferred adapter results, guest policy precedence and native signal ordering");
}
static void reported_trace_exit(const struct seccomp_data *call,const struct user_pt_regs *visible) {
    struct thread t={.pid=123,.entered=1,.signals.host=1,.debug.call_active=1};
    assert(!thread_index[t.pid%THREAD_BUCKETS]);
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    debug_host_registers=*visible;
    debug_host_signal=(siginfo_t){.si_signo=SIGSYS,.si_code=SYS_SECCOMP};
    debug_host_signal.si_arch=call->arch;
    debug_host_signal.si_syscall=call->nr;
    debug_host_signal.si_call_addr=(void *)(uintptr_t)call->instruction_pointer;
    long (*previous)(int,pid_t,void *,void *)=checkpoints.trace;
    checkpoints.trace=debug_host_trace;
    const uint32_t actions[]={SECCOMP_RET_TRACE|23,SECCOMP_RET_ERRNO|EACCES};
    for (unsigned i=0;i<2;++i) {
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,actions[i])};
        struct sock_fprog policy={1,code};
        assert(!md_seccomp_policy_capture(NULL,&policy,&t.seccomp.policy));
        t.seccomp.trace.stage=GUEST_TRACE_DRAIN; t.seccomp.trace.call=*call;
        struct ptrace_syscall_info exit={.op=PTRACE_SYSCALL_INFO_EXIT,.arch=call->arch,
            .instruction_pointer=call->instruction_pointer,.exit={.rval=-ENOSYS,.is_error=1}};
        assert(!debug_host_policy_pending(&t,&exit) && t.seccomp.trace.stage==GUEST_TRACE_NONE);
        assert(exit.exit.rval==(i ? -EACCES : -ENOSYS) && exit.exit.is_error);
        assert(debug_host_policy_completed(&t,&debug_host_signal));
        assert(!debug_host_policy_completed(&t,&debug_host_signal));
        md_seccomp_policy_release(t.seccomp.policy); t.seccomp.policy=NULL;
    }
    checkpoints.trace=previous; thread_index[t.pid%THREAD_BUCKETS]=NULL;
}
static void signalfd_information(void) {
    sigset_t set,previous; sigemptyset(&set); sigaddset(&set,SIGSYS); sigaddset(&set,SIGUSR1);
    assert(!sigprocmask(SIG_BLOCK,&set,&previous));
    int fd=signalfd(-1,&set,SFD_CLOEXEC|SFD_NONBLOCK); assert(fd>=0);
    const int codes[]={SI_USER,SI_KERNEL,SI_QUEUE,SI_TIMER,SI_SIGIO,1,2,3,6,7,127,-64};
    for (unsigned s=0;s<2;++s) for (unsigned i=0;i<sizeof(codes)/sizeof(*codes);++i) {
        siginfo_t info={.si_signo=s ? SIGUSR1 : SIGSYS,.si_code=codes[i],.si_errno=17};
        info.si_pid=getpid(); info.si_uid=getuid(); info.si_value.sival_ptr=(void *)0x12345678UL;
        assert(!syscall(SYS_rt_sigqueueinfo,getpid(),info.si_signo,&info));
        struct signalfd_siginfo actual,expected;
        assert(read(fd,&actual,sizeof(actual))==sizeof(actual));
        md_signal_fd_info(&info,&expected);
        if (info.si_signo==SIGSYS && info.si_code==MD_SYS_USER_DISPATCH) {
            struct signalfd_siginfo dispatch={.ssi_signo=SIGSYS,.ssi_errno=info.si_errno,
                .ssi_code=info.si_code,.ssi_call_addr=(uintptr_t)info.si_call_addr,
                .ssi_syscall=info.si_syscall,.ssi_arch=info.si_arch};
            /* Before user dispatch this positive si_code used the poll layout. */
            struct signalfd_siginfo poll={.ssi_signo=SIGSYS,.ssi_errno=info.si_errno,
                .ssi_code=info.si_code,.ssi_fd=info.si_fd,.ssi_band=info.si_band};
            assert(!memcmp(&expected,&dispatch,sizeof(expected)));
            assert(!memcmp(&actual,&dispatch,sizeof(actual)) || !memcmp(&actual,&poll,sizeof(actual)));
        } else {
            assert(!memcmp(&actual,&expected,sizeof(actual)));
        }
    }
    assert(!close(fd) && !sigprocmask(SIG_SETMASK,&previous,NULL));
    puts("PASS signalfd information: native kernel layout oracle for queued, timer, poll and signal-specific codes");
}
static int pending_child_gone;
static unsigned pending_peek_calls;
static int pending_peek_error;
static long pending_peek_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_PEEKSIGINFO && pid==123 && address);
    ++pending_peek_calls;
    const struct ptrace_peeksiginfo_args *args=address;
    if (pending_peek_error) { errno=pending_peek_error; return -1; }
    if (args->nr<0 || (args->flags&~PTRACE_PEEKSIGINFO_SHARED)) { errno=EINVAL; return -1; }
    siginfo_t *items=data;
    unsigned count=0;
    while (args->off<2 && count<(unsigned)args->nr && args->off+count<2) {
        items[count]=(siginfo_t){.si_signo=MD_SIGRTMIN,.si_code=SI_QUEUE,
            .si_errno=(int)(args->off+count+1)};
        ++count;
    }
    return count;
}
static void debugger_pending_queues(void) {
    struct thread t={.pid=123,.signals.pending=md_signal_pending_new()};
    assert(t.signals.pending);
    siginfo_t info={.si_signo=SIGSYS,.si_code=SI_QUEUE,.si_errno=71};
    assert(md_signal_pending_put(t.signals.pending,MD_SIGNAL_PRIVATE,&info)==1);
    info.si_errno=72;
    assert(md_signal_pending_put(t.signals.pending,MD_SIGNAL_SHARED,&info)==1);
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=pending_peek_trace;
    for (unsigned shared=0;shared<2;++shared) {
        unsigned flags=shared ? PTRACE_PEEKSIGINFO_SHARED : 0;
        for (uint64_t offset=0;offset<5;++offset) for (unsigned size=0;size<5;++size) {
            struct ptrace_peeksiginfo_args args={.off=offset,.flags=flags,.nr=(int)size};
            siginfo_t values[5]; memset(values,0xa5,sizeof(values));
            for (unsigned repeat=0;repeat<2;++repeat) {
                pending_peek_calls=0;
                long result=debugger_trace(PTRACE_PEEKSIGINFO,123,&args,values);
                long expected=offset>=3 ? 0 : 3-offset;
                if (expected>(long)size) expected=size;
                assert(result==expected && pending_peek_calls==(offset==0 && size==1 ? 0u : 1u));
                for (long i=0;i<result;++i) {
                    assert(values[i].si_signo==(offset+i ? MD_SIGRTMIN : SIGSYS));
                    assert(values[i].si_errno==(offset+i ? (int)(offset+i) : 71+(int)shared));
                }
            }
        }
        struct ptrace_peeksiginfo_args args={.off=UINT64_MAX,.flags=flags,.nr=1};
        siginfo_t value;
        assert(!debugger_trace(PTRACE_PEEKSIGINFO,123,&args,&value));
        args.off=0; args.nr=-1;
        assert(debugger_trace(PTRACE_PEEKSIGINFO,123,&args,&value)==-1 && errno==EINVAL);
        args.nr=1; args.flags|=2;
        assert(debugger_trace(PTRACE_PEEKSIGINFO,123,&args,&value)==-1 && errno==EINVAL);
        args.nr=2; args.flags=flags; pending_peek_error=ESRCH;
        assert(debugger_trace(PTRACE_PEEKSIGINFO,123,&args,&value)==-1 && errno==ESRCH);
        pending_peek_error=0;
    }
    md_signal_pending_clear(t.signals.pending,1);
    struct ptrace_peeksiginfo_args args={.nr=1};
    siginfo_t value; pending_peek_calls=0;
    assert(debugger_trace(PTRACE_PEEKSIGINFO,123,&args,&value)==1 && value.si_errno==1 && pending_peek_calls==1);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    md_signal_pending_release(t.signals.pending);
    puts("PASS debugger pending queues: native/logical scopes, offsets, bounded batches, repeated peeks and native failures");
}
static long pending_child_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_PEEKSIGINFO && pid==123 && address && data);
    if (pending_child_gone) { errno=ESRCH; return -1; }
    return 0;
}
static void pending_signal_ownership(void) {
    struct md_signal_pending *first=md_signal_pending_new(); assert(first);
    struct md_signal_pending *peer=md_signal_pending_fork(first,1,1); assert(peer);
    siginfo_t shared={.si_signo=SIGSYS,.si_code=SI_QUEUE,.si_errno=1};
    siginfo_t private={.si_signo=SIGSYS,.si_code=SI_QUEUE,.si_errno=2};
    assert(md_signal_pending_put(first,MD_SIGNAL_SHARED,&shared)==1);
    assert(md_signal_pending_put(peer,MD_SIGNAL_SHARED,&private)==0);
    assert(md_signal_pending_put(first,MD_SIGNAL_PRIVATE,&private)==1);
    struct md_signal_pending_value a,b;
    assert(md_signal_pending_peek(first,&a) && a.scope==MD_SIGNAL_PRIVATE && a.info.si_errno==2);
    assert(md_signal_pending_peek(peer,&b) && b.scope==MD_SIGNAL_SHARED && b.info.si_errno==1);
    struct md_signal_pending *child=md_signal_pending_fork(first,0,0); assert(child);
    struct md_signal_pending *handler_peer=md_signal_pending_fork(first,0,1); assert(handler_peer);
    siginfo_t notice={.si_signo=SIGCHLD,.si_code=CLD_EXITED};
    notice.si_pid=456; notice.si_uid=2000; notice.si_status=23;
    struct md_signal_origin origin={.info=notice,.uid=1000,.valid=1};
    *md_signal_pending_child(first,MD_SIGNAL_SHARED)=origin;
    *md_signal_pending_child(first,MD_SIGNAL_PRIVATE)=origin;
    md_signal_pending_child_changed(first);
    assert(md_signal_pending_child_dirty(peer) && !md_signal_pending_child_dirty(child));
    assert(!md_signal_pending_origin(child,&notice) && !md_signal_pending_origin(handler_peer,&notice));
    assert(md_signal_pending_origin(peer,&notice)->uid==1000);
    md_signal_pending_consumed(first,&notice);
    assert(!md_signal_pending_child(first,MD_SIGNAL_PRIVATE)->valid);
    assert(md_signal_pending_origin(first,&notice)==md_signal_pending_child(peer,MD_SIGNAL_SHARED));
    assert(!md_signal_pending_exec(peer) && md_signal_pending_origin(peer,&notice)->uid==1000);
    assert(md_signal_pending_domain(first)==md_signal_pending_domain(handler_peer));
    assert(md_signal_pending_domain(first)!=md_signal_pending_domain(child));
    assert(!md_signal_pending_peek(handler_peer,&a));
    assert(!md_signal_pending_exec(handler_peer));
    assert(md_signal_pending_domain(first)!=md_signal_pending_domain(handler_peer));
    md_signal_pending_release(handler_peer);
    uint64_t domain=md_signal_pending_domain(first);
    assert(!md_signal_pending_exec(first) && md_signal_pending_domain(first)==domain);
    assert(md_signal_pending_peek(first,&a));
    struct md_signal_pending_value empty;
    assert(!md_signal_pending_peek(child,&empty));
    assert(md_signal_pending_take(peer,&b) && !md_signal_pending_take(first,&b));
    assert(md_signal_pending_put(first,MD_SIGNAL_SHARED,&private)==1);
    assert(!md_signal_pending_take(peer,&b));
    assert(md_signal_pending_take(first,&a));
    md_signal_pending_release(first);
    assert(md_signal_pending_peek(peer,&b) && b.info.si_errno==2);
    md_signal_pending_clear(peer,1);
    assert(!md_signal_pending_peek(peer,&b));
    assert(md_signal_pending_origin(peer,&notice)->uid==1000);
    md_signal_pending_consumed(peer,&notice);
    assert(!md_signal_pending_origin(peer,&notice));
    struct thread t={.pid=123,.signals.pending=peer};
    int old_collection=pid_collection_pending;
    checkpoints.trace=pending_child_trace;
    int stopped=(PTRACE_EVENT_STOP<<16) | (SIGTRAP<<8) | 0x7f;
    pending_child_gone=1;
    child_signals_observe(&t,stopped);
    assert(md_signal_pending_child_dirty(peer));
    pending_child_gone=0;
    child_signals_observe(&t,stopped);
    assert(!md_signal_pending_child_dirty(peer) && pid_collection_pending);
    /* No pending-signal query may be issued against a running shared caller. */
    checkpoints.trace=NULL;
    process_reap(&t,456);
    assert(md_signal_pending_child_dirty(peer));
    checkpoints.trace=pending_child_trace;
    child_signals_observe(&t,stopped);
    assert(!md_signal_pending_child_dirty(peer));
    checkpoints.trace=NULL; pid_collection_pending=old_collection;
    md_signal_pending_release(peer); md_signal_pending_release(child);
    puts("PASS pending signal ownership: shared/private scope, first-info coalescing, fork, exit and consumption tokens");
}

static int external_signal_code;
static uint64_t shield_test_mask;
static struct user_pt_regs transfer_restored;
static unsigned transfer_completions;
static int transfer_result;
static struct md_entry_channel *debug_stop_reply;
static enum md_entry_outcome debug_reply_outcome=MD_ENTRY_NEEDS_STOP;
static long debug_reply_value=RESTART_SIGNAL;
static int path_denial;
static unsigned path_attempts;
ssize_t __real_process_vm_readv(pid_t,const struct iovec *,unsigned long,const struct iovec *,unsigned long,unsigned long);
ssize_t __wrap_process_vm_readv(pid_t pid,const struct iovec *local,unsigned long ln,
        const struct iovec *remote,unsigned long rn,unsigned long flags) {
    if (pid!=MODEL_TID || !path_denial) return __real_process_vm_readv(pid,local,ln,remote,rn,flags);
    assert(ln==1 && rn==1 && !flags && (uintptr_t)remote->iov_base==0x10000);
    ++path_attempts;
    errno=path_denial; return -1;
}
static void denied_domain_path(void) {
    struct seccomp_data call={.nr=SYS_chdir,.args={0x10000}};
    const int errors[]={EACCES,EPERM};
    for (unsigned i=0;i<sizeof(errors)/sizeof(*errors);++i) {
        struct md_entry_channel channel={0};
        struct thread t={.pid=MODEL_TID,.ready=1,.memory=md_memory_new(),.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        assert(t.memory);
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        path_attempts=0; path_denial=errors[i];
        domain_path_call(&t,&call,NULL);
        path_denial=0;
        assert(path_attempts==1);
        assert(!debug_stop_reply && t.phase==TRANSFERRING);
        assert(channel.execution_action==MD_EXECUTION_TRANSFER && channel.transfer.kind==MD_TRANSFER_STRING
            && channel.transfer.address==call.args[0]);
        debug_stop_reply=&channel; debug_reply_value=i ? -EFAULT : -ENOTSUP;
        memcpy(channel.transfer.data,"other",6);
        transfer_response(&t,i ? -EFAULT : 0);
        assert(!debug_stop_reply && !t.transfer && !t.entry.control && t.phase==IDLE);
        md_memory_release(t.memory);
    }
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS domain path: one denied read before task-local string transfer, result and fault preserved");
}
static long transfer_test_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS);
    struct iovec *iov=data; assert(iov->iov_len==sizeof(transfer_restored));
    memcpy(&transfer_restored,iov->iov_base,sizeof(transfer_restored));
    return 0;
}
static void transfer_test_complete(struct thread *t,int error) {
    assert(t->phase==DISPATCHING && !t->transfer);
    ++transfer_completions; transfer_result=error;
}
static void typed_transfer_ownership(void) {
    struct thread t={.pid=123,.memory=md_memory_new()}; assert(t.memory);
    assert(!md_memory_buffers_prepare(t.memory,1,sizeof(struct md_guest_transfer),0,1));
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=transfer_test_trace;
    struct user_pt_regs saved={.pc=0x1234,.sp=0x8000,.regs={1,2,3,4,5,6}};
    transfer_completions=0;
    for (unsigned mode=0;mode<5;++mode) {
        unsigned char output[32]; memset(output,0xa5,sizeof(output));
        struct supervisor_transfer *copy=calloc(1,sizeof(*copy)); assert(copy);
        *copy=(struct supervisor_transfer){.saved=saved,.previous=DISPATCHING,.data=output,
            .size=sizeof(output),.length=sizeof(output),.kind=mode==2 || mode==3 ? MD_TRANSFER_STRING : MD_TRANSFER_READ,
            .complete=transfer_test_complete};
        assert(!md_buffers_take_reserved(md_memory_buffers(t.memory),&copy->buffer));
        struct md_buffer_span span; assert(!md_buffer_span(&copy->buffer,&span));
        struct md_guest_transfer *frame=span.data;
        memset(frame->data,0x77,sizeof(output));
        if (mode==2) memcpy(frame->data,"path",5);
        t.transfer=copy; t.phase=TRANSFERRING;
        if (mode==4) {
            retry_wait(&t,RETRY_TRANSFER);
            assert(t.retries[0].node.list && !t.retries[1].node.list);
            transfer_discard(&t);
            assert(!t.transfer && !t.retries[0].node.list && transfer_completions==4);
        } else {
            struct user_pt_regs returned={.regs={mode==1 ? (uint64_t)-EFAULT : 0}};
            assert(transfer_checkpoint(&t,DONE,&returned)==1);
            assert(transfer_completions==mode+1 && !memcmp(&saved,&transfer_restored,sizeof(saved)));
            assert(transfer_result==(mode==1 ? -EFAULT : mode==3 ? -ENAMETOOLONG : 0));
            if (!mode) assert(output[0]==0x77 && output[31]==0x77);
            else if (mode==2) assert(!strcmp((char *)output,"path") && output[5]==0xa5);
            else assert(output[0]==0xa5 && output[31]==0xa5);
        }
        struct md_interception_buffer reused={0};
        assert(!md_buffers_take_reserved(md_memory_buffers(t.memory),&reused));
        assert(!md_buffer_release(&reused));
    }
    struct md_entry_channel channel={0};
    unsigned char output[5000]; memset(output,0xa5,sizeof(output));
    struct supervisor_transfer *copy=calloc(1,sizeof(*copy)); assert(copy);
    *copy=(struct supervisor_transfer){.previous=DISPATCHING,.address=0x8000,
        .data=output,.size=sizeof(output),.resident=1,.kind=MD_TRANSFER_READ,.complete=transfer_test_complete};
    t.transfer=copy; t.phase=TRANSFERRING; t.entry.control=&channel;
    memset(&transfer_restored,0,sizeof(transfer_restored));
    debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
    transfer_progress(&t);
    assert(!debug_stop_reply);
    assert(channel.execution_action==MD_EXECUTION_TRANSFER && channel.transfer.size==4096);
    memset(channel.transfer.data,0x44,channel.transfer.size);
    debug_stop_reply=&channel;
    transfer_response(&t,0);
    assert(!debug_stop_reply);
    assert(t.transfer==copy && copy->offset==4096 && transfer_completions==4);
    assert(channel.transfer.address==0x9000 && channel.transfer.size==904);
    memset(channel.transfer.data,0x55,channel.transfer.size);
    transfer_response(&t,0);
    assert(!t.transfer && transfer_completions==5 && !transfer_result);
    assert(output[0]==0x44 && output[4095]==0x44 && output[4096]==0x55 && output[4999]==0x55);
    assert(!channel.input.sequence && !transfer_restored.pc);
    t.entry.control=NULL;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    md_memory_release(t.memory); thread_index[t.pid%THREAD_BUCKETS]=NULL;
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS typed maintenance transfer: nested continuation, bounded strings, fault, cancellation and buffer reuse");
}
static long shield_test_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETSIGMASK && pid==123 && (uintptr_t)address==sizeof(uint64_t));
    shield_test_mask=*(uint64_t *)data;
    return 0;
}
static void signal_shield_ownership(void) {
    struct thread t={.pid=123,.execution.mask=MD_SIGNAL_SYS_BIT};
    checkpoints.trace=shield_test_trace;
    for (int app=0;app<2;++app) {
        t.signals.host=app;
        assert(shield(&t) && t.signals.shielded);
        assert(!!(shield_test_mask&MD_SIGNAL_SYS_BIT)==!app);
        assert(shield_test_mask&(UINT64_C(1)<<(SIGUSR1-1)));
        assert(restore_mask(&t) && !t.signals.shielded && shield_test_mask==t.execution.mask);
    }
    checkpoints.trace=NULL;
    puts("PASS signal shield: native pending SIGSYS retained, app gate available, guest mask restored");
}
static void metadata_mask_mutation(void) {
    struct thread t={.pid=123,.phase=IDLE,.ready=1,.entered=1,.memory=md_memory_new()};
    assert(t.memory);
    const uint64_t inputs[]={0x1000,UINT64_C(0x100000000)};
    const int actions[]={SIG_BLOCK,SIG_UNBLOCK,SIG_SETMASK};
    for (unsigned host=0;host<2;++host) for (unsigned i=0;i<2;++i)
            for (unsigned j=0;j<sizeof(actions)/sizeof(*actions);++j) {
        t.signals.host=host;
        struct md_task_signal_stop stop={.has_info=1,.has_regs=1,
            .info={.si_signo=SIGALRM,.si_code=SI_KERNEL},.regs={.pc=0x400004}};
        stop.regs.regs[8]=SYS_rt_sigprocmask;
        stop.regs.regs[0]=actions[j]; stop.regs.regs[1]=inputs[i];
        stop.regs.regs[2]=0x2000; stop.regs.regs[3]=8;
        assert(!interrupted_metadata_event(&t,(SIGALRM<<8)|0x7f,NULL,&stop));
        assert(!t.metadata_restart && !t.broker_event.held && !t.signals.shielded);
    }
    md_memory_release(t.memory);
    puts("PASS metadata admission: signal-mask mutations retain their native completion owner");
}
static void metadata_policy_wait(void) {
    const uint32_t actions[]={SECCOMP_RET_USER_NOTIF,SECCOMP_RET_TRACE|17};
    const unsigned calls[]={SYS_fstat,SYS_newfstatat,SYS_readlinkat,SYS_rt_sigprocmask};
    struct thread t={.pid=123,.phase=IDLE,.ready=1,.entered=1,.memory=md_memory_new(),
        .seccomp.guest_filter_count=1};
    assert(t.memory);
    for (unsigned host=0;host<2;++host) for (unsigned a=0;a<2;++a)
        for (unsigned n=0;n<sizeof(calls)/sizeof(*calls);++n) {
            t.signals.host=host;
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0x400004,0,3),
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,calls[n],0,1),
                BPF_STMT(BPF_RET|BPF_K,actions[a]),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!md_seccomp_policy_capture(NULL,&program,&t.seccomp.policy));
            struct md_task_signal_stop stop={.has_info=1,.has_regs=1,
                .info={.si_signo=SIGALRM,.si_code=SI_KERNEL},.regs={.pc=0x400000}};
            stop.regs.regs[8]=calls[n];
            assert(!interrupted_metadata_event(&t,(SIGALRM<<8)|0x7f,NULL,&stop));
            assert(!t.metadata_restart && !t.broker_event.held && !t.signals.shielded);
            md_seccomp_policy_release(t.seccomp.policy); t.seccomp.policy=NULL;
        }
    md_memory_release(t.memory);
    puts("PASS metadata admission: guest notification and TRACE waits retain signal interruption");
}
static unsigned metadata_replay_step;
static struct user_pt_regs metadata_retry_saved;
static long metadata_retry_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (!metadata_replay_step++) {
        assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_PRSTATUS);
        struct user_pt_regs expected=metadata_retry_saved; expected.pc=RAW_GATE-4;
        assert(!memcmp(((struct iovec *)data)->iov_base,&expected,sizeof(expected)));
    } else assert(metadata_replay_step==2 && request==PTRACE_SYSCALL && !address && !data);
    return 0;
}
static void metadata_replay_retry(void) {
    const enum md_task_call_boundary boundaries[]={MD_TASK_CALL_USER,MD_TASK_CALL_EXIT};
    for (unsigned i=0;i<sizeof(boundaries)/sizeof(*boundaries);++i) {
        struct metadata_restart restart={.stage=METADATA_WAIT,.mask=MD_SIGNAL_SYS_BIT,
            .saved={.pc=0x410000,.sp=0x800000,.regs={123,456}},.requeued_signal=SIGALRM};
        struct thread t={.pid=123,.phase=IDLE,.kernel_stopped=1,.metadata_restart=&restart};
        restart.saved.regs[8]=SYS_newfstatat;
        metadata_retry_saved=restart.saved; metadata_replay_step=0;
        struct user_pt_regs borrowed={.pc=0x900004,.regs={999}};
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=metadata_retry_trace;
        restart_boundary(&t,&borrowed,0,RESTART_SIGNAL,boundaries[i]);
        assert(metadata_replay_step==2 && restart.stage==METADATA_ENTRY && t.phase==IDLE);
        assert(!memcmp(&restart.saved,&metadata_retry_saved,sizeof(restart.saved)));
        assert(restart.mask==MD_SIGNAL_SYS_BIT && restart.requeued_signal==SIGALRM);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS metadata retry: borrowed USER/EXIT cancellation returns to its existing continuation");
}
static int metadata_replay_borrowed;
static uint64_t metadata_replay_mask;
static long metadata_replay_value;
static struct user_pt_regs metadata_replay_saved;
static long metadata_replay_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    unsigned step=metadata_replay_step++;
    if (metadata_replay_borrowed && step>=5) step+=2;
    if (step==0 || step==5) {
        assert(request==PTRACE_GETREGSET && (uintptr_t)address==NT_PRSTATUS);
        struct user_pt_regs *regs=((struct iovec *)data)->iov_base;
        *regs=metadata_replay_saved;
        regs->pc=step ? metadata_replay_saved.pc+4 : RAW_GATE;
        if (step) regs->regs[0]=(unsigned long)metadata_replay_value;
    } else if (step==1 || step==6) {
        assert(request==PTRACE_GET_SYSCALL_INFO);
        struct ptrace_syscall_info *info=data;
        *info=(struct ptrace_syscall_info){.op=step==1 ? PTRACE_SYSCALL_INFO_ENTRY : PTRACE_SYSCALL_INFO_EXIT,
            .instruction_pointer=step==1 ? RAW_GATE : metadata_replay_saved.pc+4};
        if (step==1) {
            info->entry.nr=metadata_replay_saved.regs[8];
            memcpy(info->entry.args,metadata_replay_saved.regs,sizeof(info->entry.args));
        } else info->exit.rval=metadata_replay_value;
    } else if (step==2 || step==8) {
        assert(request==PTRACE_SETSIGMASK && (uintptr_t)address==sizeof(uint64_t));
        uint64_t expected=step==2
            ? (md_signal_blockable_mask()&~MD_SIGNAL_SYS_BIT)|(metadata_replay_mask&MD_SIGNAL_SYS_BIT)
            : metadata_replay_mask;
        assert(*(uint64_t *)data==expected);
    } else if (step==3 || step==7) {
        assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_PRSTATUS);
        struct user_pt_regs expected=metadata_replay_saved; expected.pc+=4;
        if (step==7) expected.regs[0]=(unsigned long)metadata_replay_value;
        assert(!memcmp(((struct iovec *)data)->iov_base,&expected,sizeof(expected)));
    } else {
        assert(step==4 || step==9);
        assert(request==(step==4 ? PTRACE_SYSCALL : PTRACE_CONT) && !address && !data);
    }
    return 0;
}
static void metadata_replay_completion(void) {
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    metadata_replay_retry();
    const long values[]={0,-EACCES,-3};
    for (unsigned completion=0;completion<3;++completion)
        for (unsigned host=0;host<2;++host) for (unsigned blocked=0;blocked<2;++blocked)
            for (unsigned i=0;i<sizeof(values)/sizeof(*values);++i) {
        struct thread t={.pid=123,.phase=IDLE,.kernel_stopped=1,.signals.host=host,
            .memory=md_memory_new(),.metadata_restart=calloc(1,sizeof(struct metadata_restart))};
        assert(t.memory && t.metadata_restart);
        metadata_replay_saved=(struct user_pt_regs){.pc=0x123400,.sp=0x567800,.pstate=0x60000000};
        for (unsigned n=0;n<31;++n) metadata_replay_saved.regs[n]=0x112233440000+n;
        metadata_replay_saved.regs[0]=(unsigned long)-3; metadata_replay_saved.regs[8]=SYS_fstat;
        metadata_replay_mask=(UINT64_C(1)<<(SIGUSR2-1))|(blocked ? MD_SIGNAL_SYS_BIT : 0);
        metadata_replay_value=values[i]; metadata_replay_step=0;
        metadata_replay_borrowed=completion!=0;
        *t.metadata_restart=(struct metadata_restart){.saved=metadata_replay_saved,
            .stage=METADATA_ENTRY,.mask=metadata_replay_mask,.requeued_signal=SIGALRM};
        t.broker_event.held=t.broker_event.has_info=1;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=metadata_replay_trace;
        int status=((SIGTRAP|0x80)<<8)|0x7f;
        assert(metadata_restart_event(&t,status) && metadata_replay_step==5);
        assert(t.metadata_restart->stage==METADATA_WAIT && t.signals.shielded);
        if (completion) {
            struct user_pt_regs returned=metadata_replay_saved; returned.pc+=4;
            return_task_value(&t,&returned,metadata_replay_value,
                completion==1 ? MD_TASK_CALL_USER : MD_TASK_CALL_EXIT);
            assert(metadata_replay_step==8);
        } else assert(metadata_restart_event(&t,status) && metadata_replay_step==10);
        assert(!t.metadata_restart && !t.broker_event.held && !t.signals.shielded
            && !t.kernel_stopped && t.metadata_signal_requeued==SIGALRM && t.phase==IDLE);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_memory_release(t.memory);
    }
    md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS metadata replay: policy mask and original registers after native or borrowed-call completion");
}
extern void test_wait_svc(void);
static volatile sig_atomic_t replay_traps,replay_alarms;
static void replay_signal(int signal,siginfo_t *info,void *context) {
    if (signal==SIGALRM) { ++replay_alarms; return; }
    ucontext_t *frame=context;
    assert(signal==SIGSYS && info->si_syscall==SYS_fstat);
    assert(frame->uc_mcontext.regs[0]==(unsigned long)-3);
    frame->uc_mcontext.regs[0]=(unsigned long)-EACCES;
    ++replay_traps;
}
static void metadata_policy_delivery(void) {
    replay_traps=replay_alarms=0;
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,channel));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        close(channel[0]);
        struct sigaction action={.sa_sigaction=replay_signal,.sa_flags=SA_SIGINFO};
        assert(!sigaction(SIGSYS,&action,NULL) && !sigaction(SIGALRM,&action,NULL));
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fstat,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
        char byte='r'; assert(write(channel[1],&byte,1)==1);
        /* EVENT_WAIT: parent installs the replay at an acknowledged stop. */
        ssize_t received=read(channel[1],&byte,1); (void)received;
        (void)syscall(SYS_getpid);
        _exit(replay_traps!=1 || replay_alarms!=1);
    }
    close(channel[1]); char byte;
    assert(read(channel[0],&byte,1)==1);
    assert(!ptrace(PTRACE_SEIZE,pid,NULL,(void *)(uintptr_t)
        (PTRACE_O_EXITKILL|PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACESECCOMP)));
    assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
    assert(write(channel[0],&byte,1)==1); close(channel[0]);
    assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
    assert(waitpid(pid,&status,0)==pid && (unsigned)status>>16==PTRACE_EVENT_SECCOMP);
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    struct thread t={.pid=pid,.tgid=pid,.kernel_stopped=1,.memory=md_memory_new(),
        .metadata_restart=calloc(1,sizeof(struct metadata_restart))};
    assert(t.memory && t.metadata_restart && !thread_index[(unsigned)pid%THREAD_BUCKETS]);
    thread_index[(unsigned)pid%THREAD_BUCKETS]=&t;
    assert(skip(pid));
    assert(!ptrace(PTRACE_SYSCALL,pid,NULL,NULL));
    assert(waitpid(pid,&status,0)==pid && WSTOPSIG(status)==(SIGTRAP|0x80));
    struct metadata_restart *r=t.metadata_restart;
    assert(registers(pid,&r->saved));
    uintptr_t return_pc=r->saved.pc; r->saved.pc-=4;
    r->saved.regs[0]=(unsigned long)-3; r->saved.regs[8]=SYS_fstat;
    assert(save_signal_mask(&t,&r->mask,"test-replay-mask"));
    siginfo_t pending={.si_signo=SIGALRM,.si_code=SI_KERNEL};
    assert(!md_signal_delivery_hold(&t.signals.delivery,&pending));
    t.broker_event.held=t.broker_event.has_info=1;
    uintptr_t gate=abi.raw_gate; abi.raw_gate=(uintptr_t)test_wait_svc+4;
    assert(shield(&t));
    metadata_restart_retry(&t);
    while (waitpid(pid,&status,0)==pid && WIFSTOPPED(status)) {
        t.kernel_stopped=1; t.interrupt_pending=0;
        md_signal_delivery_checkpoint(&t.signals.delivery,status);
        if ((unsigned)status>>16==PTRACE_EVENT_STOP) { resume(pid,0); continue; }
        if (metadata_restart_event(&t,status)) continue;
        int signal=WSTOPSIG(status),deliver=signal;
        int owned=md_signal_delivery_event(&t.signals.delivery,pid,signal,&deliver);
        assert(owned>=0);
        if (signal==SIGSYS) {
            struct user_pt_regs regs; assert(registers(pid,&regs));
            assert(regs.pc==return_pc && regs.regs[0]==(unsigned long)-3);
            siginfo_t info; assert(!ptrace(PTRACE_GETSIGINFO,pid,NULL,&info));
            assert(!md_signal_delivery_before_handler(&t.signals.delivery,pid,&info));
        }
        resume(pid,deliver);
    }
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
    abi.raw_gate=gate; md_signal_delivery_clear(&t.signals.delivery); md_memory_release(t.memory);
    thread_index[(unsigned)pid%THREAD_BUCKETS]=NULL;
    md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS metadata replay: pending policy signal retains original call before asynchronous delivery");
}
static long external_signal_trace(int request,pid_t pid,void *address,void *data) {
    (void)address;
    assert(request==PTRACE_GETSIGINFO && pid==123);
    *(siginfo_t *)data=(siginfo_t){.si_signo=SIGSYS,.si_code=external_signal_code,.si_errno=19};
    find_thread(pid)->resume_lost=1;
    return 0;
}
static void external_signal_target(void) {
    struct md_signal_pending *pending=md_signal_pending_new(); assert(pending);
    struct md_signal_pending *peer=md_signal_pending_fork(pending,1,1); assert(peer);
    struct thread t={.pid=123,.signals.host=1,.entered=1,.signals.host_blocked=1,.signals.pending=pending};
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=external_signal_trace;
    const int codes[]={SI_USER,SI_TKILL,SI_QUEUE,SI_TIMER};
    for (unsigned restored=0;restored<2;++restored) for (unsigned i=0;i<sizeof(codes)/sizeof(*codes);++i) {
        t.resume_lost=0; external_signal_code=codes[i];
        struct md_task_signal_stop stop;
        md_task_signal_stop_init(&stop,native_trace);
        if (restored) signals_event(&t,t.pid,SIGSYS,&stop,1);
        else assert(signal_logical_receive(&t,SIGSYS,&stop));
        struct md_signal_pending_value value;
        assert(!md_signal_pending_peek(peer,&value));
        assert(md_signal_pending_peek(pending,&value) && value.scope==MD_SIGNAL_PRIVATE);
        assert(value.info.si_code==codes[i] && value.info.si_errno==19);
        assert(md_signal_pending_take(pending,&value));
    }
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    md_signal_pending_release(peer); md_signal_pending_release(pending);
    puts("PASS external signal delivery: retained kernel-selected task, independent of siginfo source code");
}
static void debugger_delivery_mask(void) {
    for (unsigned host=0;host<2;++host) {
        pid_t pid=fork(); assert(pid>=0);
        if (!pid) { assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL)); raise(SIGSTOP); _exit(0); }
        int status; assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
        struct thread t={.pid=pid,.signals.host=host,.signals.host_blocked=1};
        assert(!thread_index[(unsigned)pid%THREAD_BUCKETS]);
        thread_index[(unsigned)pid%THREAD_BUCKETS]=&t;
        uint64_t original=UINT64_C(1)<<(SIGUSR2-1),mask=original;
        assert(!ptrace(PTRACE_SETSIGMASK,pid,(void *)sizeof(mask),&mask));
        assert(!debugger_signal_mask(pid,0,&mask));
        assert(mask==(original|(host ? MD_SIGNAL_SYS_BIT : 0)));
        siginfo_t retained={.si_signo=SIGUSR1,.si_code=SI_USER,.si_pid=getpid(),.si_uid=getuid()};
        assert(!md_signal_delivery_hold(&t.signals.delivery,&retained));
        assert(!md_signal_delivery_publish(&t.signals.delivery,pid,pid) && t.signals.delivery.active);
        assert(!debugger_signal_mask(pid,0,&mask));
        assert(mask==(original|(host ? MD_SIGNAL_SYS_BIT : 0)));
        mask=UINT64_MAX; t.signals.handler_mask_known=1;
        assert(!debugger_signal_mask(pid,1,&mask) && !t.signals.handler_mask_known);
        assert(!debugger_signal_mask(pid,0,&mask) && mask==md_signal_blockable_mask());
        uint64_t native=0;
        assert(!ptrace(PTRACE_GETSIGMASK,pid,(void *)sizeof(native),&native));
        assert(native==(md_signal_blockable_mask()&~(UINT64_C(1)<<(SIGUSR1-1))));
        assert(!kill(pid,SIGKILL));
        assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status));
        uint64_t saved=t.signals.delivery.mask; mask=0;
        t.signals.wait_view=(struct md_signal_wait_view){.active=1,.saved=original};
        assert(debugger_signal_mask(pid,1,&mask)==-ESRCH);
        assert(t.signals.wait_view.active && t.signals.wait_view.saved==original);
        assert(t.signals.delivery.mask==saved && t.signals.host_blocked==1);
        md_signal_delivery_clear(&t.signals.delivery);
        thread_index[(unsigned)pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS debugger masks: native and logical views, retained carriers and failed mutation rollback");
}
static unsigned policy_info_reads,policy_register_reads,policy_info_writes;
static long policy_signal_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GETSIGINFO) {
        ++policy_info_reads;
        siginfo_t info={.si_signo=SIGSYS,.si_code=SYS_SECCOMP,.si_errno=19};
        info.si_syscall=SYS_getpid; info.si_arch=AUDIT_ARCH_AARCH64;
        info.si_call_addr=(void *)0x1234; *(siginfo_t *)data=info;
    } else if (request==PTRACE_GETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS); ++policy_register_reads;
        *(struct user_pt_regs *)((struct iovec *)data)->iov_base=(struct user_pt_regs){.pc=0x1234};
    } else { assert(request==PTRACE_SETSIGINFO); ++policy_info_writes; }
    return 0;
}
static void policy_signal_observation(void) {
    struct thread t={.pid=123,.phase=IDLE,.entered=1,.signals.actions=md_signal_actions_new()};
    assert(t.signals.actions);
    struct md_kernel_action action={.handler=0x5678};
    assert(!md_signal_actions_commit(t.signals.actions,SIGSYS,&action));
    checkpoints.trace=policy_signal_trace;
    for (unsigned cookie=19;cookie<21;++cookie) {
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP|cookie)};
        struct sock_fprog program={1,code};
        assert(!md_seccomp_policy_capture(NULL,&program,&t.seccomp.policy));
        struct md_task_signal_stop stop;
        md_task_signal_stop_init(&stop,native_trace);
        policy_info_reads=policy_register_reads=policy_info_writes=0;
        t.signals.host=0;
        assert(!host_policy_signal(&t,&stop));
        assert(!policy_info_reads && !policy_register_reads && !policy_info_writes);
        t.signals.host=1;
        assert(signal_observe(&t,&stop,1));
        assert(!host_policy_signal(&t,&stop) && stop.info.si_errno==(int)cookie);
        assert(signal_observe(&t,&stop,1));
        assert(signal_replace_info(&t,&stop,&stop.info));
        assert(policy_info_reads==1 && policy_register_reads==1 && policy_info_writes==(cookie!=19));
        md_seccomp_policy_release(t.seccomp.policy); t.seccomp.policy=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    md_signal_actions_release(t.signals.actions);
    puts("PASS policy signal observation: one native snapshot, exact changed siginfo, no host gate for shell");
}
static void trace_policy_admission(void) {
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_newfstatat,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE|MD_INTERCEPT_SIGNAL),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    struct thread t={.signals.host=1,.entered=1,.phase=IDLE};
    assert(!md_seccomp_policy_capture(NULL,&program,&t.seccomp.policy));
    struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.nr=SYS_newfstatat,.instruction_pointer=0x12345678};
    uint32_t traced=SECCOMP_RET_TRACE|MD_INTERCEPT_SIGNAL;
    assert(guest_trace_decision(&t,&call)==traced);
    call.nr=SYS_openat; assert(guest_trace_decision(&t,&call)==SECCOMP_RET_ALLOW);
    call.nr=SYS_newfstatat; call.instruction_pointer=RAW_GATE;
    assert(guest_trace_decision(&t,&call)==SECCOMP_RET_ALLOW);
    call.instruction_pointer=abi.task_return; assert(guest_trace_decision(&t,&call)==SECCOMP_RET_ALLOW);
    uintptr_t begin=abi.code_begin,end=abi.code_end;
    abi.code_begin=0x20000; abi.code_end=0x30000;
    for (uintptr_t pc=abi.code_begin;pc<abi.code_end;pc+=0x1000) {
        call.instruction_pointer=pc;
        assert(!guest_policy_boundary(&t,&call) && guest_trace_decision(&t,&call)==SECCOMP_RET_ALLOW);
    }
    call.instruction_pointer=abi.code_end;
    assert(guest_policy_boundary(&t,&call) && guest_trace_decision(&t,&call)==traced);
    abi.code_begin=begin; abi.code_end=end;
    call.instruction_pointer=0x12345678;
    t.phase=DISPATCHING; assert(guest_trace_decision(&t,&call)==SECCOMP_RET_ALLOW);
    t.phase=IDLE; t.signals.host=0; assert(guest_trace_decision(&t,&call)==traced);
    assert(debugger_at_boundary(&t));
    t.seccomp.trace.stage=GUEST_TRACE_REPLAY; assert(!debugger_at_boundary(&t));
    t.seccomp.trace.stage=GUEST_TRACE_ADMISSION; assert(!debugger_at_boundary(&t));
    t.seccomp.trace.stage=GUEST_TRACE_EXECUTION; assert(!debugger_at_boundary(&t));
    t.seccomp.trace.stage=GUEST_TRACE_DRAIN; assert(!debugger_at_boundary(&t));
    t.seccomp.trace.stage=GUEST_TRACE_NONE; assert(debugger_at_boundary(&t));
    t.signals.host=1; t.entered=0; assert(guest_trace_decision(&t,&call)==SECCOMP_RET_ALLOW);
    md_seccomp_policy_release(t.seccomp.policy);
    puts("PASS original TRACE admission: notification calls, selector collision and owned-gate isolation");
}

static void filter_result(struct thread *caller,long result) {
    execution_capture(caller,&caller->execution.registers);
    struct user_pt_regs regs=caller->execution.registers;
    regs.regs[0]=result;
    assert(!filter_observed(caller,&regs));
}
static void filter_publication(void) {
    struct thread *saved=threads;
    struct thread outside={.pid=3,.tgid=3};
    struct thread retired={.pid=0,.tgid=1,.next=&outside};
    struct thread peer={.pid=2,.tgid=1,.next=&retired};
    struct thread caller={.pid=1,.tgid=1,.entered=1,.next=&peer};
    threads=&caller;
    caller.execution.registers.regs[8]=SYS_seccomp;
    caller.execution.registers.regs[0]=SECCOMP_SET_MODE_FILTER;
    caller.execution.registers.regs[1]=SECCOMP_FILTER_FLAG_TSYNC;
    filter_result(&caller,2);
    assert(!caller.seccomp.guest_filter_count && !peer.seccomp.guest_filter_count);
    filter_result(&caller,-EINVAL);
    assert(!caller.seccomp.guest_filter_count && !peer.seccomp.guest_filter_count);
    filter_result(&caller,0);
    assert(caller.seccomp.guest_filter_count==1 && peer.seccomp.guest_filter_count==1);
    caller.execution.registers.regs[1]=0;
    filter_result(&caller,0);
    assert(caller.seccomp.guest_filter_count==2 && peer.seccomp.guest_filter_count==1);
    caller.execution.registers.regs[1]=SECCOMP_FILTER_FLAG_TSYNC;
    filter_result(&caller,peer.pid);
    assert(caller.seccomp.guest_filter_count==2 && peer.seccomp.guest_filter_count==1);
    filter_result(&caller,0);
    assert(caller.seccomp.guest_filter_count==3 && peer.seccomp.guest_filter_count==3);
    assert(!outside.seccomp.guest_filter_count && !retired.seccomp.guest_filter_count);
    caller.seccomp.guest_filter_count=peer.seccomp.guest_filter_count=0;
    caller.execution.registers.regs[1]=SECCOMP_FILTER_FLAG_NEW_LISTENER;
    filter_result(&caller,5);
    assert(caller.seccomp.guest_filter_count && !peer.seccomp.guest_filter_count);
    caller.seccomp.guest_filter_count=0;
    filter_result(&caller,0);
    assert(caller.seccomp.guest_filter_count && !peer.seccomp.guest_filter_count);
    caller.seccomp.guest_filter_count=0; caller.entered=0;
    filter_result(&caller,5); assert(!caller.seccomp.guest_filter_count);
    caller.entered=1; caller.execution.registers.regs[8]=SYS_prctl;
    caller.execution.registers.regs[0]=PR_SET_SECCOMP; caller.execution.registers.regs[1]=SECCOMP_MODE_STRICT;
    filter_result(&caller,0); assert(!caller.seccomp.guest_filter_count);
    caller.execution.registers.regs[1]=SECCOMP_MODE_FILTER;
    filter_result(&caller,0); assert(caller.seccomp.guest_filter_count && !peer.seccomp.guest_filter_count);
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create_readonly(1,sizeof(struct md_seccomp_image),&pool));
    const long outcomes[]={-EINVAL,23,0};
    for (unsigned i=0;i<sizeof(outcomes)/sizeof(*outcomes);++i) {
        caller.seccomp.guest_filter_count=peer.seccomp.guest_filter_count=0;
        caller.execution.registers.regs[8]=SYS_seccomp;
        caller.execution.registers.regs[0]=SECCOMP_SET_MODE_FILTER;
        caller.execution.registers.regs[1]=SECCOMP_FILTER_FLAG_TSYNC;
        caller.seccomp.install=calloc(1,sizeof(*caller.seccomp.install)); assert(caller.seccomp.install);
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES)};
        struct sock_fprog program={1,code};
        assert(!md_seccomp_capture_prepare(&caller.seccomp.install->capture,pool,0x100000,
            NULL,&program,NULL,0,0,NULL));
        policy_admission_retain(&peer,1);
        filter_result(&caller,outcomes[i]);
        assert(!caller.seccomp.install);
        assert(!!caller.seccomp.policy==(outcomes[i]==0) && caller.seccomp.policy==peer.seccomp.policy);
        assert(!outside.seccomp.policy && !retired.seccomp.policy);
        uint32_t admitted;
        assert(peer.seccomp.admission_policy_valid && peer.seccomp.admission_policy_pending);
        assert(!md_seccomp_policy_eval(admission_policy(&peer),&(struct seccomp_data){.nr=SYS_mount},&admitted));
        assert(admitted==SECCOMP_RET_ALLOW);
        md_seccomp_policy_release(peer.seccomp.admission_policy); peer.seccomp.admission_policy=NULL;
        peer.seccomp.admission_policy_valid=peer.seccomp.admission_policy_pending=0;
        if (caller.seccomp.policy) {
            uint32_t decision;
            assert(!md_seccomp_policy_eval(caller.seccomp.policy,&(struct seccomp_data){.nr=SYS_mount},&decision));
            assert(decision==(SECCOMP_RET_ERRNO|EACCES));
            md_seccomp_policy_replace(&caller.seccomp.policy,NULL);
            md_seccomp_policy_replace(&peer.seccomp.policy,NULL);
        }
        struct md_interception_buffer loan={0};
        assert(!md_buffers_take(pool,&loan) && !md_buffer_release(&loan));
    }
    md_buffers_release(pool);
    threads=saved;
    puts("PASS filter publication: captured chain, slot retirement, listener results, failed TSYNC, exact peer scope and bootstrap isolation");
}
static void filter_birth_order(void) {
    /* A 5.4 host rejects nonzero extension bytes before checking flags.
     * A native ancestor TID, unlike virtual placement, still needs VER1. */
    const struct clone_args guest={.flags=CLONE_INTO_CGROUP|CLONE_NEWNS|CLONE_PIDFD|CLONE_CLEAR_SIGHAND,
        .set_tid=0x1000,.set_tid_size=2,.cgroup=7,.pidfd=0x2000,.exit_signal=SIGCHLD};
    for (unsigned selected=1;selected<=2;++selected) {
        struct clone_args host=guest;
        size_t length=md_clone3_host_args(&host,0x4000,CLONE_NEWNS,selected);
        assert(host.flags==(CLONE_PIDFD|CLONE_CLEAR_SIGHAND) && !host.cgroup);
        assert(host.pidfd==guest.pidfd && host.exit_signal==guest.exit_signal);
        assert(host.set_tid_size==2-selected);
        if (selected==2) assert(length==CLONE_ARGS_SIZE_VER0 && !host.set_tid);
        else assert(length==CLONE_ARGS_SIZE_VER1 && host.set_tid==0x4000+offsetof(struct md_clone_request,tids[1]));
    }
    const long numbers[]={SYS_clone,SYS_clone3,SYS_execve,SYS_execveat};
    for (unsigned i=0;i<sizeof(numbers)/sizeof(*numbers);++i) {
        struct thread t={.pid=123,.phase=IDLE,.memory=md_memory_new()}; assert(t.memory);
        t.resources.files=md_fd_origins_new(); assert(t.resources.files);
        assert(!md_memory_readonly_prepare(t.memory,1,sizeof(struct md_seccomp_image)));
        struct md_resource_order install={0};
        assert(md_memory_order_begin(t.memory,&install,NULL)==1);
        assert(!md_resource_order_start(&install));
        struct user_pt_regs registers={0}; registers.regs[8]=numbers[i];
        struct seccomp_data call=syscall_description(&registers);
        fd_begin(&t,&call,&registers,MD_INTERCEPT_FD);
        assert(md_resource_order_state(&t.descriptors.image_order)==MD_RESOURCE_ORDER_QUEUED);
        assert(!t.descriptors.order.table && !debugger_at_boundary(&t) && !entry_fence_boundary(&t));
        assert(!memcmp(&t.descriptors.registers,&registers,sizeof(registers)));
        fd_discard(&t);
        assert(!t.descriptors.image_order.queue && debugger_at_boundary(&t));
        assert(!md_resource_order_complete(&install));
        md_fd_origins_release(t.resources.files); md_memory_release(t.memory);
    }
    puts("PASS filter/birth ordering: clone, clone3 and exec wait before FD ownership; cancellation releases the exact turn");
}
static void fork_mapping_order(void) {
    /* Hold the FD table so that no real clone can run. Test both publication
     * orders in an address space with no optional read-only or policy view. */
    for (int clone3=0;clone3<=1;++clone3) for (int share=0;share<=1;++share)
        for (int first=0;first<=1;++first) {
        struct thread t={.pid=123,.phase=IDLE,.memory=md_memory_new(),.resources.files=md_fd_origins_new()};
        assert(t.memory && t.resources.files);
        struct md_interception_memory *peer=md_memory_fork(t.memory,1);
        assert(peer && !md_memory_readonly_buffers(peer) && !md_memory_has_policy(peer));
        struct md_fd_order held={0};
        assert(md_fd_order_begin(t.resources.files,&held,NULL)==1 && !md_fd_order_start(&held));
        struct md_resource_order map={0};
        if (first) assert(md_memory_order_begin(peer,&map,NULL)==1 && !md_resource_order_start(&map));
        t.process_op.cloning=share ? CLONE_VM : 0;
        struct user_pt_regs regs={.regs={[8]=clone3 ? SYS_clone3 : SYS_clone}};
        struct seccomp_data call=syscall_description(&regs);
        fd_begin(&t,&call,&regs,MD_INTERCEPT_FD);
        if (!first) assert(md_memory_order_begin(peer,&map,NULL)==share);
        assert(!!t.descriptors.order.table==(!first || share));
        if (first) {
            assert(!md_resource_order_complete(&map));
            fd_start(&t);
            assert(t.descriptors.order.table);
        }
        assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_QUEUED);
        fd_discard(&t);
        if (!first) {
            assert(md_resource_order_state(&map)==MD_RESOURCE_ORDER_READY);
            assert(!md_resource_order_release(&map));
        }
        assert(!md_fd_order_complete(&held));
        md_memory_release(peer); md_memory_release(t.memory); md_fd_origins_release(t.resources.files);
    }
    puts("PASS private birth orders address-space publication without a policy view; CLONE_VM shares it directly");
}
static void filter_sleeping_peer(void) {
    int data[2]; assert(!pipe2(data,O_CLOEXEC));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
        raise(SIGSTOP);
        char byte;
        _exit(read(data[0],&byte,1)!=1 || byte!='x');
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
    assert(!ptrace(PTRACE_SETOPTIONS,pid,NULL,(void *)(uintptr_t)(PTRACE_O_TRACESYSGOOD|PTRACE_O_EXITKILL)));
    struct ptrace_syscall_info info;
    /* EVENT_WAIT: libc may restore a mask before the blocking read. */
    do {
        assert(!ptrace(PTRACE_SYSCALL,pid,NULL,NULL));
        assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status) && WSTOPSIG(status)==(SIGTRAP|0x80));
        assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0);
    } while (info.op!=PTRACE_SYSCALL_INFO_ENTRY || info.entry.nr!=SYS_read);
    struct thread peer={.pid=pid,.entered=1,.phase=IDLE,.kernel_resume=PTRACE_SYSCALL};
    assert(!policy_native_sleeper(&peer));
    assert(!ptrace(PTRACE_SYSCALL,pid,NULL,NULL));
    /* EVENT_WAIT: the child cannot finish its read until we supply the byte. */
    int state;
    do state=md_task_sleep_unless_pending(pid,MD_SIGNAL_SYS_BIT); while (!state);
    assert(state==1 && policy_native_sleeper(&peer)==1);
    assert(write(data[1],"x",1)==1);
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status) && WSTOPSIG(status)==(SIGTRAP|0x80));
    assert(ptrace(PTRACE_GET_SYSCALL_INFO,pid,sizeof(info),&info)>0 &&
        info.op==PTRACE_SYSCALL_INFO_EXIT && info.exit.rval==1);
    assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    close(data[0]); close(data[1]);
}
static void filter_unobserved_peer(void) {
    filter_sleeping_peer();
    struct thread *saved=threads;
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    struct thread caller={.pid=123,.tgid=123,.execution.request={.nr=SYS_seccomp,
        .args={SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_TSYNC}}};
    struct thread peer={.pid=MODEL_TID,.tgid=123,.phase=IDLE,.entered=1,.kernel_resume=PTRACE_CONT};
    struct thread held={.pid=124,.tgid=123,.kernel_stopped=1,.next=&peer};
    threads=&held;
    /* A failed observation after collecting a peer must not publish half a
     * barrier or interrupt a potentially admitted read. */
    assert(!policy_barrier && !policy_installer);
    int error=policy_sync_begin(&caller);
    assert(error==-ENOENT || error==-EACCES || error==-EPERM || error==-ESRCH);
    assert(!policy_barrier && !policy_installer && !peer.interrupt_pending);
    /* A known stop needs no proc observation. The next install can start. */
    peer.kernel_stopped=1;
    assert(policy_sync_begin(&caller)==1 && policy_installer==&caller);
    assert(md_task_quiesce_ready(policy_barrier) && md_task_quiesce_contains(policy_barrier,peer.pid)
        && md_task_quiesce_contains(policy_barrier,held.pid));
    policy_sync_release(&caller);
    md_task_quiesce_destroy(policy_barrier); policy_barrier=NULL;
    assert(!close(fd_ready)); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    threads=saved;
    puts("PASS TSYNC: missing peer observation rejects before interruption; retry collects known stops");
}
static void filter_preflight_order(void) {
    for (unsigned cancel=0;cancel<2;++cancel) {
        struct thread t={.pid=123,.phase=FILTER_CAPTURE,.memory=md_memory_new()};
        assert(t.memory);
        struct md_resource_order previous={0};
        assert(md_memory_order_begin(t.memory,&previous,NULL)==1);
        assert(!md_resource_order_start(&previous));
        t.seccomp.install=calloc(1,sizeof(*t.seccomp.install)); assert(t.seccomp.install);
        t.seccomp.install->source=-1;
        assert(!md_memory_order_begin(t.memory,&t.seccomp.install->memory,NULL));
        filter_install_progress(&t);
        assert(!t.seccomp.preflight && !t.memory_op.buffer_mapping);
        assert(md_resource_order_state(&t.seccomp.install->memory)==MD_RESOURCE_ORDER_QUEUED);
        if (cancel) {
            filter_install_discard(&t);
            assert(md_resource_order_state(&previous)==MD_RESOURCE_ORDER_RUNNING);
            assert(!md_resource_order_complete(&previous));
        } else {
            assert(!md_resource_order_complete(&previous));
            assert(md_resource_order_state(&t.seccomp.install->memory)==MD_RESOURCE_ORDER_READY);
            filter_install_discard(&t);
        }
        assert(!t.seccomp.install && !t.seccomp.preflight);
        md_memory_release(t.memory);
    }
    puts("PASS filter preflight: immutable-buffer preparation waits for memory ownership; cancellation releases its turn");
}
static struct md_resource_order filter_replay_waiter;
static long filter_replay_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS && data);
    assert(!find_thread(pid)->seccomp.install);
    assert(md_resource_order_state(&filter_replay_waiter)==MD_RESOURCE_ORDER_READY);
    /* Stop at the first kernel publication, before restoring the signal mask. */
    errno=ESRCH; return -1;
}
static void filter_replay_ownership(void) {
    const long outcomes[]={0,-ENOMEM,-EINVAL};
    for (unsigned i=0;i<sizeof(outcomes)/sizeof(*outcomes);++i) {
        struct thread t={.pid=123,.phase=DISPATCHING,.seccomp.preflight=1,.memory=md_memory_new()};
        assert(t.memory);
        t.execution.request.nr=SYS_seccomp; t.execution.request.instruction_pointer=0x1000;
        t.seccomp.install=calloc(1,sizeof(*t.seccomp.install)); assert(t.seccomp.install);
        t.seccomp.install->source=-1;
        assert(md_memory_order_begin(t.memory,&t.seccomp.install->memory,NULL)==1);
        assert(!md_resource_order_start(&t.seccomp.install->memory));
        assert(!md_memory_order_begin(t.memory,&filter_replay_waiter,NULL));
        checkpoints.trace=filter_replay_trace; thread_index[t.pid%THREAD_BUCKETS]=&t;
        dispatch_complete(&t,outcomes[i]);
        assert(t.resume_lost && !t.seccomp.install && !t.seccomp.preflight && t.entry.registration_revoked);
        assert(!md_resource_order_start(&filter_replay_waiter));
        assert(!md_resource_order_complete(&filter_replay_waiter));
        thread_index[t.pid%THREAD_BUCKETS]=NULL; checkpoints.trace=checkpoint_native_trace;
        md_memory_release(t.memory);
    }
    puts("PASS filter replay: preparation releases memory ownership before application signals or repeated entry");
}
static void filter_listener_ownership(void) {
    const long outcomes[]={-EINVAL,0,5};
    for (unsigned i=0;i<sizeof(outcomes)/sizeof(*outcomes);++i) {
        struct thread caller={.pid=1,.tgid=1,.entered=1};
        caller.execution.registers.regs[8]=SYS_seccomp;
        caller.execution.registers.regs[0]=SECCOMP_SET_MODE_FILTER;
        caller.execution.registers.regs[1]=SECCOMP_FILTER_FLAG_NEW_LISTENER;
        execution_capture(&caller,&caller.execution.registers);
        caller.resources.files=md_fd_origins_new(); assert(caller.resources.files);
        caller.seccomp.install=calloc(1,sizeof(*caller.seccomp.install)); assert(caller.seccomp.install);
        caller.seccomp.install->virtual_listener=1; caller.seccomp.install->source=-1;
        struct md_interception_buffers *pool=NULL;
        assert(!md_buffers_create_readonly(1,sizeof(struct md_seccomp_image),&pool));
        struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF)};
        struct sock_fprog program={1,code};
        assert(!md_seccomp_capture_prepare(&caller.seccomp.install->capture,pool,0x100000,
            NULL,&program,NULL,0,0,NULL));
        struct md_fd_order previous={0};
        assert(md_fd_order_begin(caller.resources.files,&previous,NULL)==1);
        assert(!md_fd_order_start(&previous));
        assert(filter_listener_prepare(&caller)==-EAGAIN);
        assert(caller.seccomp.install->capture.policy && !caller.seccomp.install->listener.table);
        assert(!md_fd_order_complete(&previous));
        assert(!filter_listener_prepare(&caller));
        assert(!filter_listener_prepare(&caller));
        assert(caller.seccomp.install->selectors==((1U<<MD_FD_SELECTOR_PROC)
            |(1U<<MD_FD_SELECTOR_EPOLL_TARGET)|(1U<<MD_FD_SELECTOR_POLL)));
        assert(md_fd_order_state(&caller.seccomp.install->files)==MD_RESOURCE_ORDER_RUNNING);
        if (outcomes[i]>=0) {
            caller.seccomp.install->loan->number=outcomes[i];
            caller.seccomp.install->admitted=1;
            filter_result(&caller,outcomes[i]);
        } else filter_install_discard(&caller);
        assert(!caller.seccomp.install);
        struct md_fd_object *object=md_fd_origins_object(caller.resources.files,(int)outcomes[i],NULL);
        assert(!!object==(outcomes[i]>=0));
        if (object) {
            assert(md_seccomp_listener_policy(object)==caller.seccomp.policy);
            struct md_fd_origins *copy=md_fd_origins_fork(caller.resources.files,0); assert(copy);
            struct md_fd_object *forked=md_fd_origins_object(copy,(int)outcomes[i],NULL);
            assert(forked==object); md_fd_object_release(forked);
            /* The ordinary SCM_RIGHTS publication preserves the exact object. */
            struct md_fd_origins *destination=md_fd_origins_new(); assert(destination);
            struct md_fd_origin_update update={0};
            assert(!md_fd_origins_prepare_batch(destination,&object,FD_CLOEXEC,1,&update));
            int number=37;
            assert(!md_fd_origins_finish_batch(&update,1,&number,1));
            assert(!md_fd_origins_close_range(caller.resources.files,0,UINT_MAX,0));
            md_fd_origins_release(copy);
            struct md_fd_object *received=md_fd_origins_object(destination,number,NULL);
            assert(received==object);
            md_fd_object_release(received);
            struct md_fd_object *other=md_seccomp_listener_new(caller.seccomp.policy); assert(other && other!=object);
            assert(!md_fd_origins_prepare_object(destination,other,FD_CLOEXEC,&update));
            md_fd_origins_finish(&update,number);
            received=md_fd_origins_object(destination,number,NULL);
            assert(received==other && received!=object);
            md_fd_object_release(received); md_fd_object_release(other);
            md_fd_origins_release(destination);
            md_seccomp_policy_replace(&caller.seccomp.policy,NULL);
            uint32_t action;
            assert(!md_seccomp_policy_eval(md_seccomp_listener_policy(object),&(struct seccomp_data){0},&action)
                && action==SECCOMP_RET_USER_NOTIF);
        }
        md_fd_object_release(object); md_seccomp_policy_replace(&caller.seccomp.policy,NULL);
        md_fd_origins_release(caller.resources.files); md_buffers_release(pool);
    }
    puts("PASS listener ownership: ordered publication, FD zero, failure, fork, SCM_RIGHTS and descriptor reuse");
}
static void process_snapshot(void) {
    const char *leaves[]={"fd/0","fdinfo/0","cwd","root"};
    const enum md_proc_kind resources[]={MD_PROC_FD,MD_PROC_FDINFO,MD_PROC_CWD,MD_PROC_ROOT};
    for (unsigned i=0;i<sizeof(resources)/sizeof(*resources);++i) {
        const char *owners[]={"self","42","42/task/42","thread-self","43","42/task/43"};
        for (unsigned j=0;j<sizeof(owners)/sizeof(*owners);++j) {
            char path[128]; snprintf(path,sizeof(path),"/proc/%s/%s",owners[j],leaves[i]);
            struct md_proc_path selected=md_proc_path_for(path,43,42);
            assert(selected.process==(j<3 ? 42 : 43));
            assert(selected.kind==(j<3 ? MD_PROC_FOREIGN : resources[i]));
            if (j<3) assert(selected.foreign_kind==resources[i]);
        }
    }
    assert(md_proc_path_for("/dev/fd/0",43,42).kind==MD_PROC_FOREIGN);
    const char *public_dentries[]={"/proc/123", "/proc/123/exe", "/proc/123/cwd", "/proc/123/root",
        "/proc/123/mem", "/proc/123/auxv", "/proc/123/cmdline",
        "/proc/123/task/124", "/proc/123/task/124/exe", "/proc/123/task/124/mem",
        "/proc/123/task/124/auxv", "/proc/123/task/124/cmdline"};
    for (unsigned i=0;i<sizeof(public_dentries)/sizeof(*public_dentries);++i)
        assert(md_proc_public_task_dentry(md_proc_path_for(public_dentries[i],0,0)));
    const char *private_paths[]={"/proc", "/proc/123/fd", "/proc/123/fd/0",
        "/proc/123/exe/child", "/proc/123/root/etc/passwd", "/proc/123/mem/child",
        "/proc/123/auxv/child", "/proc/123/task/124/cmdline/child"};
    for (unsigned i=0;i<sizeof(private_paths)/sizeof(*private_paths);++i)
        assert(!md_proc_public_task_dentry(md_proc_path_for(private_paths[i],0,0)));
    char arguments[8192]; memset(arguments,'x',sizeof(arguments));
    arguments[sizeof(arguments)-1]=0;
    struct md_process_image view={.arguments=arguments,.argument_bytes=sizeof(arguments),
        .auxv_bytes=2*sizeof(Elf64_auxv_t)};
    Elf64_auxv_t aux[]={{.a_type=AT_PAGESZ,.a_un.a_val=4096},{.a_type=AT_NULL}};
    memcpy(view.auxv,aux,sizeof(aux));
    const unsigned kinds[]={MD_PROC_CMDLINE,MD_PROC_AUXV};
    for (unsigned i=0;i<sizeof(kinds)/sizeof(*kinds);++i) {
        unsigned kind=kinds[i];
        const void *expected=kind==MD_PROC_CMDLINE ? (void *)arguments : (void *)aux;
        size_t size=kind==MD_PROC_CMDLINE ? sizeof(arguments) : sizeof(aux);
        void *bytes=NULL;
        assert(md_process_image_snapshot(getpid(),(uintptr_t)&view,-1,kind,&bytes)==(ssize_t)size);
        assert(!memcmp(bytes,expected,size)); free(bytes);
    }
    void *bytes=NULL;
    assert(md_process_image_snapshot(getpid(),(uintptr_t)&view,-1,MD_PROC_EXE,&bytes)==-ENOTSUP && !bytes);
    view.arguments=(void *)1;
    assert(md_process_image_snapshot(getpid(),(uintptr_t)&view,-1,MD_PROC_CMDLINE,&bytes)==-EFAULT && !bytes);
    const size_t saved=25*sizeof(Elf64_auxv_t);
    memset(view.auxv+sizeof(aux),0xa5,sizeof(view.auxv)-sizeof(aux));
    assert(md_process_image_prctl_auxv(getpid(),(uintptr_t)&view,0,&bytes)==(ssize_t)saved && !bytes);
    assert(md_process_image_prctl_auxv(getpid(),(uintptr_t)&view,sizeof(aux)+1,&bytes)==(ssize_t)saved);
    assert(!memcmp(bytes,aux,sizeof(aux)) && ((unsigned char *)bytes)[sizeof(aux)]==0);
    free(bytes); bytes=NULL;
    view.auxv_bytes=saved+sizeof(Elf64_auxv_t);
    assert(md_process_image_prctl_auxv(getpid(),(uintptr_t)&view,3,&bytes)==(ssize_t)view.auxv_bytes);
    assert(!memcmp(bytes,aux,3));
    free(bytes); bytes=NULL;
    view.auxv_bytes=sizeof(view.auxv)+1;
    assert(md_process_image_prctl_auxv(getpid(),(uintptr_t)&view,0,&bytes)==-EPROTO && !bytes);
    puts("PASS process snapshot: worker-independent cmdline/auxv and invalid memory");
}
static int accounting_enabled, accounting_requested, adoption_error, adoption_calls;
static pid_t wait_result=123;
static struct md_fs_buffer_open adopted={.fd=-1};
static unsigned lost_stop_reads;
static int lost_stop_code, lost_stop_error;
static long lost_stop_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_GETSIGINFO && pid==123 && !address);
    ++lost_stop_reads;
    if (lost_stop_error) { errno=lost_stop_error; return -1; }
    *(siginfo_t *)data=(siginfo_t){.si_signo=SIGTRAP,.si_code=lost_stop_code};
    return 0;
}
static void lost_stop_delivery(void) {
    struct thread t={.pid=123};
    lost_stop_reads=0;
    checkpoints.trace=lost_stop_trace;
    assert(!lost_stop_event(&t,PTRACE_EVENT_SECCOMP) && !lost_stop_reads);
    t.resume_lost=1;
    assert(!lost_stop_event(&t,PTRACE_EVENT_EXIT) && !lost_stop_reads);
    assert(!lost_stop_event(&t,PTRACE_EVENT_EXEC) && !lost_stop_reads);
    const unsigned events[]={PTRACE_EVENT_EXIT,PTRACE_EVENT_EXEC};
    for (unsigned i=0;i<2;++i) {
        lost_stop_code=SIGTRAP|(events[i]<<8);
        assert(lost_stop_event(&t,PTRACE_EVENT_SECCOMP));
        assert(t.resume_lost && t.pid==123 && !t.terminal_stop);
    }
    lost_stop_error=ESRCH;
    assert(lost_stop_event(&t,0) && t.resume_lost && lost_stop_reads==3);
    t.resume_lost=0;
    lost_stop_error=0; lost_stop_code=SIGTRAP|(PTRACE_EVENT_EXIT<<8);
    assert(!tracee_stop_error(&t,EIO,"skip-syscall") && t.resume_lost && lost_stop_reads==4);
    lost_stop_error=0; lost_stop_code=SIGTRAP|(PTRACE_EVENT_SECCOMP<<8);
    assert(!md_task_stop_displaced(lost_stop_trace,t.pid));
    lost_stop_error=EIO;
    assert(md_task_stop_displaced(lost_stop_trace,t.pid)==-EIO);
    lost_stop_error=0; checkpoints.trace=checkpoint_native_trace;
    puts("PASS lost stop: stale broker event discarded, terminal ownership retained, live/mismatched stops not hidden");
}
static struct user_pt_regs memory_saved;
static unsigned memory_reads;
static int memory_read_error;
static long memory_context_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_GETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS);
    ++memory_reads;
    if (memory_read_error) { errno=ESRCH; return -1; }
    struct iovec *io=data;
    assert(io->iov_len==sizeof(memory_saved));
    memcpy(io->iov_base,&memory_saved,sizeof(memory_saved));
    return 0;
}
static void memory_context_capture(void) {
    struct thread t={.pid=123,.memory_op.arguments_only=1};
    t.execution.request=(struct seccomp_data){.nr=SYS_mprotect,.instruction_pointer=0x4004,
        .args={0x10000,4096,PROT_READ}};
    const struct seccomp_data request=t.execution.request;
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=memory_context_trace;
    memory_saved=md_task_registers_entry(0x1004,0x8000,UINT64_C(1)<<12);
    for (unsigned i=0;i<31;++i) memory_saved.regs[i]=0x100+i;
    memory_saved.regs[8]=SYS_mmap;
    struct user_pt_regs operands={.pc=memory_saved.pc,.sp=memory_saved.sp};
    assert(memory_context(&t,&operands));
    assert(!t.memory_op.arguments_only && memory_reads==1);
    assert(!memcmp(&operands,&memory_saved,sizeof(operands)));
    assert(!memcmp(&t.execution.registers,&memory_saved,sizeof(t.execution.registers)));
    assert(!memcmp(&t.execution.request,&request,sizeof(request)));
    assert(memory_context(&t,&operands) && memory_reads==1);
    t.memory_op.arguments_only=1; memory_read_error=1;
    assert(!memory_context(&t,&operands) && t.resume_lost && t.memory_op.arguments_only);
    assert(memory_reads==2 && !memcmp(&operands,&memory_saved,sizeof(operands)));
    memory_read_error=0; checkpoints.trace=checkpoint_native_trace;
    thread_index[t.pid%THREAD_BUCKETS]=NULL;
    puts("PASS memory observation: lazy complete GPR capture, processor controls and lost-task cancellation");
}
static void memory_shared_mutations(void) {
    const struct seccomp_data calls[]={
        {.nr=SYS_mmap,.args={0,4096,PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS,(uint64_t)-1,0}},
        {.nr=SYS_munmap,.args={0x10000,4096}},
        {.nr=SYS_mprotect,.args={0x10000,4096,PROT_READ}},
        {.nr=SYS_mremap,.args={0x10000,4096,8192,MREMAP_MAYMOVE}}};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        struct thread t={.pid=123,.memory=md_memory_new(),.shm_space=md_shm_space_new(),
            .entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        assert(t.memory && t.shm_space);
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        memory_begin(&t,&calls[i],NULL,MEMORY_KERNEL);
        assert(t.phase==IDLE && t.entry.effect==memory_entry_complete);
        assert(t.memory_op.action==MEMORY_KERNEL && !entry_fence_drained(&t) && !debugger_at_boundary(&t));
        assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==calls[i].nr);
        assert(!memcmp(channel.native.args,calls[i].args,sizeof(calls[i].args)));
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        struct md_resource_order next={0};
        assert(!md_memory_order_begin(t.memory,&next,NULL));
        memory_kernel_complete(&t,-ENOMEM);
        assert(!t.memory_op.action && !t.memory_op.order.queue && !t.memory_op.change.prepared);
        assert(md_resource_order_state(&next)==MD_RESOURCE_ORDER_READY);
        assert(!md_resource_order_cancel(&next));
        assert(!md_shm_space_release(&t.shm_space)); md_memory_release(t.memory);
    }
    puts("PASS shared memory mutations: typed effects, unchanged GPRs, exact publication and ordered completion");
}
static void entry_revocation_lost_stop(void) {
    struct thread t={.pid=INT_MAX,.memory=md_memory_new()}; assert(t.memory);
    struct md_svc_registry *r=md_svc_registry_new(0x1000000,0x4000,0x5000); assert(r);
    assert(!md_memory_svc_set(t.memory,r));
    assert(!svc_revoke_entry(&t) && t.resume_lost && r->disabled && r->revoke_pending);
    t.resume_lost=0;
    struct seccomp_data call={.nr=SYS_seccomp,.args={[1]=SECCOMP_FILTER_FLAG_TSYNC}};
    assert(!filter_revoke_entry(&t,&call) && t.resume_lost && r->revoke_pending);
    assert(!t.seccomp.install && !t.entry.blocked);
    md_memory_release(t.memory);
    puts("PASS entry revocation: lost stop retains mm retry without committing a filter");
}
static void memory_observation_routes(void) {
    struct thread t={.pid=123,.memory=md_memory_new()}; assert(t.memory);
    struct md_svc_registry *r=md_svc_registry_new(0x1000000,0x4000,0x5000); assert(r);
    assert(!md_memory_svc_set(t.memory,r));
    assert(!md_svc_registry_pool_reserve(r));
    r->pool_count=1; r->pools[0]=(struct md_svc_code_pool){.address=0x3000,.used=8};
    r->count=1; r->sites[0]=(struct md_svc_site){.direct={.svc=0x2000,.gate=0x3000,.number=SYS_mmap},
        .kernel_alias=0x3000,.state=MD_SVC_PUBLISHED};
    struct ptrace_syscall_info info={.arch=AUDIT_ARCH_AARCH64,.instruction_pointer=0x2004,
        .stack_pointer=0x800000,.seccomp={.nr=SYS_mmap,.ret_data=MD_INTERCEPT_MEMORY,
            .args={0x1000,0x2000,PROT_READ,MAP_PRIVATE,19,0x3000}}};
    struct seccomp_data observed;
    int alias;
    assert(memory_observation(&t,&info,&observed,&alias) && !alias);
    assert(observed.instruction_pointer==info.instruction_pointer && observed.arch==info.arch
        && observed.nr==SYS_mmap && !memcmp(observed.args,info.seccomp.args,sizeof(info.seccomp.args)));
    info.instruction_pointer=0x3004;
    assert(memory_observation(&t,&info,&observed,&alias) && alias==1);
    assert(observed.instruction_pointer==0x3004 && observed.args[4]==19);
    info.seccomp.nr=SYS_munmap;
    assert(memory_observation(&t,&info,&observed,&alias) && alias==2);
    r->sites[0].state=MD_SVC_RETIRED;
    assert(!memory_observation(&t,&info,&observed,&alias));
    r->sites[0].state=MD_SVC_PUBLISHED;
    info.stack_pointer=r->frames+16;
    assert(!memory_observation(&t,&info,&observed,&alias));
    info.stack_pointer=0x800000; info.instruction_pointer=0x3000;
    assert(!memory_observation(&t,&info,&observed,&alias));
    info.instruction_pointer=0x3004; r->disabled=1;
    assert(!memory_observation(&t,&info,&observed,&alias)); r->disabled=0;
    t.seccomp.guest_filter_count=1;
    assert(!memory_observation(&t,&info,&observed,&alias)); t.seccomp.guest_filter_count=0;
    t.entry.blocked=1;
    assert(!memory_observation(&t,&info,&observed,&alias)); t.entry.blocked=0;
    t.debug.options=1;
    assert(!memory_observation(&t,&info,&observed,&alias)); t.debug.options=0;
    t.entry.fence_result=-EPERM;
    assert(!memory_observation(&t,&info,&observed,&alias)); t.entry.fence_result=0;
    info.seccomp.ret_data=MD_INTERCEPT_PROC;
    assert(!memory_observation(&t,&info,&observed,&alias));
    md_memory_release(t.memory);
    puts("PASS compact memory routes: original/known/cold alias, exact operands, no private stack, retired gate, filter or debugger");
}
static void stopped_path_admission(void) {
    struct thread t={.endpoint="fixture"};
    const struct { int nr; unsigned operation; } mutations[]={
        {SYS_unlinkat,MD_FS_UNLINK},{SYS_mkdirat,MD_FS_MKDIR},{SYS_linkat,MD_FS_LINK},
        {SYS_renameat,MD_FS_RENAME},{SYS_renameat2,MD_FS_RENAME}
    };
    struct md_launch_entry saved=launch_entry;
    for (int host=0;host<=1;++host) for (int base=0;base<=host;++base) {
        launch_entry=entry_admission(host ? SECCOMP_MODE_FILTER : SECCOMP_MODE_DISABLED,!base,1);
        for (unsigned i=0;i<sizeof(mutations)/sizeof(*mutations);++i) {
            t.execution.request.nr=mutations[i].nr;
            assert(direct_path_operation(&t)==mutations[i].operation);
            t.seccomp.guest_filter_count=1;
            assert(!direct_path_operation(&t));
            t.seccomp.guest_filter_count=0; t.debug.step_call=1;
            assert(!direct_path_operation(&t));
            t.debug.step_call=0;
        }
        t.execution.request.nr=SYS_openat;
        assert(direct_path_operation(&t)==(host ? 0 : MD_FS_OPEN));
        t.seccomp.guest_filter_count=1;
        assert(!direct_path_operation(&t));
        t.seccomp.guest_filter_count=0;
        t.execution.request.nr=SYS_newfstatat;
        assert(!direct_path_operation(&t));
    }
    launch_entry=saved;
}

static void exec_peer_discovery(void) {
    struct md_process_limits limits;
    assert(!md_process_limits_read(&limits));
    for (int mode=0;mode<6;++mode) {
        struct thread t={.pid=123,.phase=EXECUTING,.memory=md_memory_new()};
        struct thread peer={.pid=INT_MAX,.entered=1,.memory=t.memory};
        struct md_svc_registry *r=md_svc_registry_new(0x1000000,0x4000,0x5000);
        assert(t.memory && r && !md_memory_svc_set(t.memory,r));
        t.resources.process=md_process_member_new(&t.identity,&limits);
        assert(t.resources.process && !md_process_member_fork(t.resources.process,&t.identity,
            CLONE_VM|CLONE_SIGHAND|CLONE_THREAD,&peer.resources.process));
        t.resources.files=md_fd_origins_new();
        assert(t.resources.files && md_fd_order_begin(t.resources.files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        t.descriptors.call.nr=mode&1 ? SYS_execveat : SYS_execve;
        assert(!thread_index[t.pid%THREAD_BUCKETS]);
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=continuation_trace;
        fd_native_start(&t);
        assert(t.descriptors.running);
        /* A cold miss on an inaccessible instruction is normally cached. A
         * peer stopped across native exec must not even read that address. */
        assert(!machine_observe(&peer,0x2004,SYS_close));
        assert(!r->deferred_count && !r->count);
        struct thread child={.pid=INT_MAX,.entered=1,.memory=t.memory};
        assert(!md_process_member_fork(t.resources.process,&t.identity,CLONE_VM,&child.resources.process));
        assert(!machine_observe(&child,0x6004,SYS_close));
        assert(md_svc_registry_deferred(r,0x6000,4));
        md_process_member_release(child.resources.process);
        if (mode&2) fd_discard(&t);
        else fd_finish(&t,mode&4 ? 0 : -ENOEXEC);
        assert(!machine_observe(&peer,0x2004,SYS_close));
        assert(md_svc_registry_deferred(r,0x2000,4));
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_process_member_release(peer.resources.process);
        md_process_member_release(t.resources.process);
        md_fd_origins_release(t.resources.files); md_memory_release(t.memory);
    }
    puts("PASS native exec: peer-only discovery exclusion, independent CLONE_VM, success, failure and cancellation");
}
static void machine_context_admission(void) {
    struct thread t={.pid=123,.entered=1,.memory=md_memory_new()}; assert(t.memory);
    struct ptrace_syscall_info info={.op=PTRACE_SYSCALL_INFO_SECCOMP,
        .instruction_pointer=0x2004,.stack_pointer=0x800000,.seccomp={.nr=SYS_close}};
    assert(!machine_context(&t,&info) && !machine_discovery(&t));
    struct md_svc_registry *r=md_svc_registry_new(0x1000000,0x4000,0x5000); assert(r);
    assert(!md_memory_svc_set(t.memory,r));
    assert(!md_svc_registry_pool_reserve(r));
    r->pool_count=1; r->pools[0]=(struct md_svc_code_pool){.address=0x3000,.used=8};
    assert(machine_context(&t,&info) && machine_discovery(&t));
    launch_entry=entry_admission(SECCOMP_MODE_FILTER,1,0);
    assert(!machine_discovery(&t) && !launch_entry.cooperative && !filter_entry_eligible(&t));
    launch_entry=entry_admission(SECCOMP_MODE_FILTER,0,1);
    assert(!machine_discovery(&t) && effective_filter(&t) && launch_entry.original_site);
    assert(!entry_needs_policy(&t) && filter_entry_eligible(&t));
    t.seccomp.guest_filter_count=1;
    assert(entry_needs_policy(&t) && !filter_entry_eligible(&t));
    t.seccomp.guest_filter_count=0;
    for (int machine=0;machine<=1;++machine) {
        launch_entry=entry_admission(-1,machine,1);
        assert(!machine_discovery(&t) && effective_filter(&t) && launch_entry.original_site);
        assert(entry_needs_policy(&t) && !filter_entry_eligible(&t));
    }
    launch_entry=entry_admission(SECCOMP_MODE_DISABLED,1,1);
    t.seccomp.notification_continued=1;
    assert(!machine_discovery(&t));
    t.seccomp.notification_continued=0; t.seccomp.admission_policy_valid=1;
    assert(!machine_discovery(&t));
    t.seccomp.admission_policy_valid=0;
    for (unsigned i=0;i<4;++i) {
        t.seccomp.guest_filter_count=i==0; t.entry.blocked=i==1;
        t.debug.options=i==2; r->disabled=i==3;
        assert(!machine_discovery(&t) && !machine_context(&t,&info));
        info.instruction_pointer=0x3004;
        assert(machine_context(&t,&info));
        info.instruction_pointer=0x2004; info.stack_pointer=r->frames+16;
        assert(machine_context(&t,&info));
        info.stack_pointer=0x800000;
        assert(machine_context(&t,NULL));
    }
    t.seccomp.guest_filter_count=t.entry.blocked=0; t.debug.options=0; r->disabled=0;
    t.entered=0;
    assert(!machine_discovery(&t) && !machine_context(&t,&info));
    t.entered=1;
    for (unsigned nr=0;nr<512;++nr) {
        info.seccomp.nr=nr;
        assert(machine_context(&t,&info));
    }
    info.seccomp.nr=512;
    assert(!machine_context(&t,&info));
    entry_fence_owner=&t;
    assert(!machine_discovery(&t));
    entry_fence_owner=NULL;
    info.instruction_pointer=0x3004;
    assert(machine_context(&t,&info));
    t.phase=DISPATCHING;
    assert(!machine_context(&t,&info) && !machine_context(&t,NULL));
    t.phase=IDLE; t.seccomp.guest_filter_count=1;
    struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={1,code};
    assert(!md_seccomp_policy_capture(NULL,&program,&t.seccomp.policy));
    assert(!machine_discovery(&t));
    struct md_seccomp_gate gates[FILTER_SERVICE_GATES];
    filter_service_gates(gates);
    assert(!md_seccomp_policy_bind_entry(t.seccomp.policy,r->image,gates,FILTER_SERVICE_GATES));
    assert(!machine_discovery(&t));
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create_readonly(1,128,&pool));
    assert(!md_memory_snapshot_publish(t.memory,md_seccomp_policy_identity(t.seccomp.policy),pool,0x200000));
    assert(machine_discovery(&t));
    /* Host policy still checks the carrier; the guest gate is independent
     * of both launch entry mode and inherited host filtering. */
    t.execution.request.nr=SYS_openat;
    assert(guest_service_gates_bound(&t) && !buffer_result_needs_replay(&t,0));
    launch_entry=entry_admission(SECCOMP_MODE_DISABLED,0,1);
    assert(!machine_entry_admitted() && !machine_discovery(&t) && guest_service_gates_bound(&t));
    launch_entry=entry_admission(-1,1,1);
    assert(effective_filter(&t) && guest_service_gates_bound(&t) && !machine_discovery(&t));
    assert(ipc_requires_broker(&t));
    assert(!buffer_result_needs_replay(&t,0));
    struct md_seccomp_policy *bound=t.seccomp.policy;
    t.seccomp.policy=NULL;
    assert(buffer_result_needs_replay(&t,0) && !buffer_result_needs_replay(&t,1));
    t.execution.request.nr=SYS_getuid;
    assert(!buffer_result_needs_replay(&t,0));
    t.seccomp.guest_filter_count=0;
    assert(effective_filter(&t) && !machine_discovery(&t));
    assert(!ipc_requires_broker(&t));
    launch_entry=entry_admission(SECCOMP_MODE_FILTER,1,1);
    assert(effective_filter(&t) && machine_discovery(&t) && !guest_service_gates_bound(&t));
    assert(!memory_backing_export_pending(&t));
    t.memory_op.backing_pending=1;
    assert(memory_backing_export_pending(&t));
    t.seccomp.guest_filter_count=1;
    assert(!memory_backing_export_pending(&t));
    t.seccomp.guest_filter_count=0;
    t.memory_op.backing_pending=0;
    launch_entry=entry_admission(SECCOMP_MODE_DISABLED,1,1);
    assert(!effective_filter(&t));
    t.seccomp.guest_filter_count=1;
    t.seccomp.policy=bound;
    assert(machine_discovery(&t));
    const long mapping_calls[]={SYS_mmap,SYS_munmap,SYS_mprotect,SYS_mremap};
    for (unsigned i=0;i<sizeof(mapping_calls)/sizeof(*mapping_calls);++i) {
        __u64 args[]={0x200000,4096,4096,MAP_FIXED,0x400000,0};
        assert(entry_snapshot_change(&t,mapping_calls[i],args));
        args[0]=0x400000;
        assert(!entry_snapshot_change(&t,mapping_calls[i],args));
    }
    __u64 args[]={0x400000,4096,4096,MREMAP_MAYMOVE|MREMAP_FIXED,0x200000,0};
    assert(entry_snapshot_change(&t,SYS_mremap,args));
    __u64 fixed[]={0x200000,4096,PROT_READ,MAP_FIXED_NOREPLACE,0,0};
    assert(!entry_snapshot_change(&t,SYS_mmap,fixed));
    fixed[3]|=MAP_FIXED;
    assert(!entry_snapshot_change(&t,SYS_mmap,fixed));
    fixed[3]=MAP_FIXED;
    assert(entry_snapshot_change(&t,SYS_mmap,fixed));
    __u64 attach[]={1,0x200000,0,0,0,0};
    assert(!entry_snapshot_change(&t,SYS_shmat,attach));
    attach[2]=SHM_REMAP;
    assert(!entry_snapshot_change(&t,SYS_shmat,attach));
    assert(!entry_snapshot_change(&t,SYS_read,args));
    struct thread child=t;
    child.memory=md_memory_fork(t.memory,0); assert(child.memory);
    assert(machine_discovery(&child));
    struct md_interception_memory *image=md_memory_new_image(child.memory); assert(image);
    md_memory_release(child.memory); child.memory=image;
    assert(!machine_discovery(&child)); md_memory_release(image);
    md_memory_snapshots_invalidate(t.memory);
    assert(!machine_discovery(&t));
    md_buffers_release(pool); md_seccomp_policy_release(t.seccomp.policy);
    md_memory_release(t.memory);
    puts("PASS machine context: lazy discovery capture, revoked entry recovery and task-owned dispatch");
    puts("PASS policy entry admission: published view, exact image, fork/exec and mapping mutation scope");
}
static void native_alias_routing(void) {
    struct thread t={.pid=123,.entered=1,.seccomp.guest_filter_count=1,.memory=md_memory_new()};
    assert(t.memory);
    struct md_svc_registry *r=md_svc_registry_new(0x1000000,0x4000,0x5000); assert(r);
    assert(!md_memory_svc_set(t.memory,r));
    assert(!md_svc_registry_pool_reserve(r));
    r->pool_count=1; r->pools[0]=(struct md_svc_code_pool){.address=0x3000,.used=8};
    r->count=1;
    r->sites[0]=(struct md_svc_site){.direct={.svc=0x2000,.gate=0x3000,.number=SYS_getpid},.kernel_alias=0x3000};
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,instruction_pointer)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0x2004,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,17,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EACCES)};
    struct sock_fprog program={sizeof(code)/sizeof(*code),code};
    assert(!md_seccomp_policy_capture(NULL,&program,&t.seccomp.policy));
    assert(!md_seccomp_policy_bind_entry(t.seccomp.policy,r->image,NULL,0));
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create_readonly(1,128,&pool));
    assert(!md_memory_snapshot_publish(t.memory,md_seccomp_policy_identity(t.seccomp.policy),pool,0x200000));
    struct seccomp_data call={.instruction_pointer=0x3004,.arch=AUDIT_ARCH_AARCH64};
    const long calls[]={SYS_getpid,SYS_munmap,SYS_close};
    const unsigned expected[]={MD_INTERCEPT_NATIVE,MD_INTERCEPT_MEMORY,MD_INTERCEPT_CLOSE|7};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        call.nr=calls[i]; call.args[0]=7;
        unsigned long cookie=MD_INTERCEPT_TASK;
        assert(machine_native_entry(&t,&call,&cookie)==(i ? 2 : 1) && cookie==expected[i]);
        struct ptrace_syscall_info info={.op=PTRACE_SYSCALL_INFO_SECCOMP,.arch=call.arch,
            .instruction_pointer=call.instruction_pointer,.stack_pointer=0x800000,
            .seccomp={.nr=call.nr}};
        memcpy(info.seccomp.args,call.args,sizeof(info.seccomp.args));
        cookie=MD_INTERCEPT_TASK;
        assert(machine_observed_entry(&t,&info,&cookie)==(i ? 2 : 1) && cookie==expected[i]);
        info.stack_pointer=r->frames+16; cookie=MD_INTERCEPT_TASK;
        assert(!machine_observed_entry(&t,&info,&cookie) && cookie==MD_INTERCEPT_TASK);
        info.stack_pointer=0x800000; info.seccomp.args[0]=17;
        assert(!machine_observed_entry(&t,&info,&cookie) && cookie==MD_INTERCEPT_TASK);
        call.args[0]=17; cookie=MD_INTERCEPT_TASK;
        assert(!machine_native_entry(&t,&call,&cookie) && cookie==MD_INTERCEPT_TASK);
    }
    call.nr=SYS_getpid; call.args[0]=7; t.process_op.selectors=MD_ROUTE_PID;
    unsigned long cookie=MD_INTERCEPT_TASK;
    assert(machine_native_entry(&t,&call,&cookie)==1 && cookie==MD_INTERCEPT_PROCESS);
    call.nr=SYS_openat; cookie=MD_INTERCEPT_TASK;
    assert(!machine_native_entry(&t,&call,&cookie) && cookie==MD_INTERCEPT_TASK);
    call.nr=SYS_prctl; call.args[0]=PR_SET_SECCOMP; call.args[1]=SECCOMP_MODE_FILTER;
    assert(!machine_native_entry(&t,&call,&cookie));
    md_buffers_release(pool); md_seccomp_policy_release(t.seccomp.policy); md_memory_release(t.memory);
    puts("PASS native alias: original IP/arguments, shared native/PID/memory/FD routes and notification/filter fallback");
}
static void execution_context_contract(void) {
    uint64_t args[6]={0};
    assert(md_execution_native_context(SYS_uname,args)==MD_CONTEXT_COUNT);
    assert(md_execution_native_context(SYS_clone,args)==MD_CONTEXT_BIRTH);
    assert(md_execution_native_context(SYS_rt_sigreturn,args)==MD_CONTEXT_SIGNAL);
    assert(md_execution_native_context(SYS_rt_sigprocmask,args)==MD_CONTEXT_COUNT);
    args[1]=1;
    assert(md_execution_native_context(SYS_rt_sigprocmask,args)==MD_CONTEXT_COUNT);
    assert(md_execution_native_context(SYS_rt_sigaction,args)==MD_CONTEXT_COUNT);
    args[1]=0;
    assert(md_execution_native_context(SYS_set_robust_list,args)==MD_CONTEXT_PROCESS);
    assert(md_execution_native_context(SYS_set_tid_address,args)==MD_CONTEXT_COUNT);
    assert(md_execution_native_context(SYS_ptrace,args)==MD_CONTEXT_DEBUG);
    const long waits[]={SYS_read,SYS_write,SYS_futex,SYS_wait4,SYS_connect,SYS_recvmsg};
    for (unsigned i=0;i<sizeof(waits)/sizeof(*waits);++i)
        assert(md_execution_native_context(waits[i],args)==MD_CONTEXT_WAIT);
    const long sockets[]={SYS_sendto,SYS_recvfrom,SYS_sendmsg,SYS_recvmsg,SYS_sendmmsg,SYS_recvmmsg};
    for (unsigned i=0;i<sizeof(sockets)/sizeof(*sockets);++i) {
        unsigned flag=sockets[i]==SYS_sendmsg || sockets[i]==SYS_recvmsg ? 2 : 3;
        args[flag]=MSG_DONTWAIT;
        assert(md_execution_native_context(sockets[i],args)==MD_CONTEXT_COUNT);
        args[flag]=0;
        assert(md_execution_native_context(sockets[i],args)==MD_CONTEXT_WAIT);
    }
    for (unsigned receive=0;receive<2;++receive) {
        long nr=receive ? SYS_msgrcv : SYS_msgsnd;
        args[3+receive]=IPC_NOWAIT;
        assert(md_execution_native_context(nr,args)==MD_CONTEXT_COUNT);
        args[3+receive]=0;
        assert(md_execution_native_context(nr,args)==MD_CONTEXT_WAIT);
    }
    assert(md_execution_native_context(SYS_epoll_pwait,args)==MD_CONTEXT_COUNT);
    args[3]=-1;
    assert(md_execution_native_context(SYS_epoll_pwait,args)==MD_CONTEXT_WAIT);
    args[3]=0; args[4]=1;
    assert(md_execution_native_context(SYS_epoll_pwait,args)==MD_CONTEXT_WAIT);
    args[4]=0;
    const long shared_waits[]={SYS_epoll_pwait,SYS_epoll_pwait2,SYS_ppoll,SYS_pselect6};
    for (unsigned i=0;i<sizeof(shared_waits)/sizeof(*shared_waits);++i) {
        unsigned mask=shared_waits[i]==SYS_ppoll ? 3 : shared_waits[i]==SYS_pselect6 ? 5 : 4;
        assert(md_execution_dispatch_context(shared_waits[i])==MD_CONTEXT_COUNT);
        args[mask]=1;
        assert(md_execution_native_context(shared_waits[i],args)==MD_CONTEXT_WAIT);
        args[mask]=0;
    }
    /* The C owner has selected the adapter. Adding another syscall must not
     * require adding it to a transport allow-list as well. */
    for (long nr=0;nr<512;++nr) {
        enum md_execution_context expected=nr==SYS_execve || nr==SYS_execveat ? MD_CONTEXT_EXEC
            : nr==SYS_rt_sigreturn ? MD_CONTEXT_SIGNAL : MD_CONTEXT_COUNT;
        assert(md_execution_dispatch_context(nr)==expected);
    }
    const unsigned queries[]={FIONREAD,TIOCGWINSZ,TCGETS,TCGETS2};
    for (unsigned i=0;i<sizeof(queries)/sizeof(*queries);++i) {
        args[1]=queries[i];
        assert(md_execution_native_context(SYS_ioctl,args)==MD_CONTEXT_COUNT);
    }
    args[1]=TCSETSW2;
    assert(md_execution_native_context(SYS_ioctl,args)==MD_CONTEXT_WAIT);
    args[1]=0xdeadbeef;
    assert(md_execution_native_context(SYS_ioctl,args)==MD_CONTEXT_WAIT);
    assert(md_execution_dispatch_context(SYS_ioctl)==MD_CONTEXT_COUNT);
    const unsigned control_commands[]={MD_BUFFER_CONTROL_IOCTL,MD_BUFFER_CONTROL_CAPTURE,
        MD_BUFFER_CONTROL_CAPTURE_READY,MD_BUFFER_CONTROL_CAPTURE_SENT,MD_BUFFER_CONTROL_CAPTURE_OBSERVED};
    for (unsigned i=0;i<sizeof(control_commands)/sizeof(*control_commands);++i)
        assert(md_adapter_buffer_shared(control_commands[i]));
    puts("PASS execution context: all C calls share admission; native waits, masks and original-stack owners stay distinct");
}
static void processor_controls(void) {
    const uint64_t controls[]={0,UINT64_C(1)<<12,UINT64_C(1)<<24,(UINT64_C(1)<<12)|(UINT64_C(1)<<24)};
    for (unsigned i=0;i<sizeof(controls)/sizeof(*controls);++i) {
        struct user_pt_regs regs=md_task_registers_entry(0x1000,0x2000,controls[i]|UINT64_C(0xf0000000));
        assert(regs.pc==0x1000 && regs.sp==0x2000 && regs.pstate==controls[i]);
        for (unsigned j=0;j<sizeof(regs.regs)/sizeof(*regs.regs);++j) assert(!regs.regs[j]);
    }
    puts("PASS fresh continuation: operands/NZCV cleared, processor controls retained");
    for (unsigned offset=0;offset<=12;offset+=4) {
        struct user_pt_regs r={.pc=0x1004+offset};
        r.regs[8]=offset<8 ? SYS_mmap : SYS_gettid;
        r.regs[19]=offset ? SYS_mmap : 0;
        assert(md_task_registers_call_result(&r,0x1004,0x100c,SYS_mmap));
        assert(!md_task_registers_call_result(&r,0x1004,0x100c,SYS_munmap));
        r.pc++;
        assert(!md_task_registers_call_result(&r,0x1004,0x100c,SYS_mmap));
    }
    struct user_pt_regs outside={.pc=0x1014};
    outside.regs[8]=SYS_gettid; outside.regs[19]=SYS_mmap;
    assert(!md_task_registers_call_result(&outside,0x1004,0x100c,SYS_mmap));
    puts("PASS service call result: exact return/marker positions, saved number, reject unrelated state");
}
static void svc_client_lifetime(void) {
    for (unsigned expanded=0;expanded<2;++expanded) {
        struct md_interception_memory *memory=md_memory_new(); assert(memory);
        struct md_interception_memory *other=md_memory_new(); assert(other);
        struct md_svc_registry *registry=md_svc_registry_new(0x1000000,0x4000,0x5000);
        assert(registry && !md_memory_svc_set(memory,registry));
        registry->disabled=expanded;
        struct md_interception_buffers *pool;
        if (expanded) {
            assert(!md_buffers_create(2,sizeof(struct md_entry_channel),0,0,&pool));
            assert(!md_memory_channels_publish(memory,pool,0x100000));
            md_buffers_release(pool);
        } else {
            assert(!md_memory_buffers_prepare(memory,2,sizeof(struct md_entry_channel),0,0));
            pool=md_memory_buffers(memory);
            assert(!md_memory_buffers_mapped(memory,0x100000,md_buffers_size(pool)));
        }
        struct thread t={.pid=111,.memory=memory};
        unsigned bucket=(unsigned)t.pid%THREAD_BUCKETS;
        assert(!thread_index[bucket]); thread_index[bucket]=&t;
        assert(svc_client_alive(t.pid,0,memory) && !svc_client_alive(t.pid,0,other));
        assert(!md_buffers_take(pool,&t.entry.buffer));
        uintptr_t channel=md_memory_buffer_address(memory,&t.entry.buffer);
        assert(channel && svc_client_alive(t.pid,channel,memory));
        t.resume_lost=1;
        assert(svc_client_alive(t.pid,channel,memory));
        t.terminal_stop=1;
        assert(!svc_client_alive(t.pid,channel,memory));
        struct md_interception_buffer peer={0};
        assert(!md_buffer_pin(&t.entry.buffer,&peer));
        cooperative_buffer_release(&t);
        assert(!t.entry.buffer.pool && !registry->clients_dirty);
        /* Model vfork reusing a departed thread's TID in the same mm after
         * its old channel was retained by a different owner. */
        assert(md_memory_buffer_address(memory,&peer)==channel);
        t=(struct thread){.pid=111,.memory=memory};
        assert(svc_client_alive(t.pid,0,memory) && !svc_client_alive(t.pid,channel,memory));
        assert(!md_buffers_take(pool,&t.entry.buffer));
        uintptr_t rebound=md_memory_buffer_address(memory,&t.entry.buffer);
        assert(rebound && rebound!=channel && svc_client_alive(t.pid,rebound,memory));
        assert(!svc_client_alive(t.pid,channel,memory));
        assert(!md_buffer_release(&peer));
        cooperative_buffer_release(&t);
        assert(!t.entry.buffer.pool && registry->clients_dirty);
        thread_index[bucket]=NULL;
        assert(!svc_client_alive(t.pid,0,memory));
        md_memory_release(other); md_memory_release(memory);
    }
    puts("PASS SVC client lifetime: exact mm/lease, lost stop, reused TID, bootstrap and expanded channels");
}
static void receive_error_queue(void) {
    const int families[]={AF_INET,AF_INET6};
    for (unsigned i=0;i<2;++i) {
        int fd=socket(families[i],SOCK_DGRAM|SOCK_CLOEXEC,0); assert(fd>=0);
        struct md_received_fds *fds=NULL;
        assert(!md_received_fds_reserve(&fds,1));
        fds->fds[fds->count++]=fd;
        struct md_ipc_io op={0};
        struct md_ipc_io_message *io=calloc(1,sizeof(*io)); assert(io);
        io->size=16; io->control_size=128; io->address_size=sizeof(io->address);
        long result=0;
        assert(!md_ipc_io_receive(&op,&fds,io,MSG_ERRQUEUE,&result));
        assert(result==-EAGAIN && op.nonblocking && !op.job.started);
        md_ipc_io_release(&op); md_received_fds_release(fds); free(io);
    }
    puts("PASS empty IP error queue: immediate EAGAIN on blocking IPv4/IPv6 sockets");
}
static void nonblocking_socket_admission(void) {
    for (unsigned explicit=0;explicit<2;++explicit) for (unsigned sending=0;sending<2;++sending) {
        int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets));
        struct timeval timeout={.tv_sec=5};
        assert(!setsockopt(sockets[0],SOL_SOCKET,sending ? SO_SNDTIMEO : SO_RCVTIMEO,&timeout,sizeof(timeout)));
        if (!explicit) assert(!fcntl(sockets[0],F_SETFL,O_NONBLOCK));
        struct md_ipc_io op={0};
        struct md_ipc_io_message *io=calloc(1,sizeof(*io)); assert(io);
        io->size=1;
        assert(!md_ipc_io_prepare(&op,io,sockets[0],explicit ? MSG_DONTWAIT : 0,sending));
        assert(op.nonblocking && !op.native_wait && op.deadline==INT64_MAX);
        md_ipc_io_release(&op);
        assert(!fcntl(sockets[0],F_SETFL,0));
        assert(!md_ipc_io_prepare(&op,io,sockets[0],0,sending));
        assert(!op.nonblocking && op.deadline!=INT64_MAX);
        md_ipc_io_release(&op);
        int file=open("/dev/null",O_RDONLY|O_CLOEXEC); assert(file>=0);
        assert(md_ipc_io_prepare(&op,io,file,MSG_DONTWAIT,sending)==-ENOTSOCK && !op.initialized);
        close(file); close(sockets[0]); close(sockets[1]); free(io);
    }
    puts("PASS socket admission: per-call and OFD nonblocking, fresh blocking deadlines and exact socket validation");
}
static void udp_connect_now(struct md_fd_object *client,struct md_received_fds **fds,
        struct md_identity *identity,const struct md_inet_address *peer) {
    struct md_network_io network={.endpoint=md_fd_object_retain(client),.identity=identity,.number=SYS_connect};
    struct md_ipc_io op={0};
    struct md_ipc_io_message *io=calloc(1,sizeof(*io)); assert(io);
    if (peer) assert(!md_inet_encode(peer,0,&io->address,&io->address_size));
    else {
        io->address.ss_family=AF_UNSPEC;
        io->address_size=sizeof(struct sockaddr);
    }
    /* A pending return would let a guest signal interrupt the operation
     * before the host even attempts the datagram connect. */
    long result=-EIO;
    assert(!md_network_io_progress(&network,&op,fds,io,&result));
    assert(!result);
    md_network_io_release(&network,&op); md_ipc_io_release(&op); free(io);

    struct sockaddr_storage address; socklen_t size=sizeof(address);
    int error=md_network_endpoint_name(client,(*fds)->fds[0],1,&address,&size);
    if (peer) {
        struct md_inet_address actual;
        assert(!error && !md_inet_decode((void *)&address,size,&actual));
        assert(md_inet_equal(&actual,peer));
    } else assert(error==-ENOTCONN);
}
static void udp_connect_receive(int fd,uint32_t expected,struct sockaddr_storage *source,socklen_t *size) {
    struct pollfd ready={.fd=fd,.events=POLLIN};
    /* EVENT_WAIT: only the owned loopback relay is asynchronous. Missing
     * delivery fails the exchange; connect itself never waits here. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    uint32_t data;
    assert(recvfrom(fd,&data,sizeof(data),MSG_DONTWAIT|MSG_TRUNC,(void *)source,size)==sizeof(data));
    assert(data==expected);
}
static void udp_connect_immediate(void) {
    const int families[]={AF_INET,AF_INET6};
    struct md_network_namespace *space=md_network_namespace_new(NULL,MD_NETWORK_ROUTED); assert(space);
    struct md_identity identity=md_identity_new(0,0);
    for (unsigned i=0;i<2;++i) for (unsigned nonblock=0;nonblock<2;++nonblock) {
        int family=families[i],type=SOCK_DGRAM|(nonblock ? SOCK_NONBLOCK : 0);
        struct md_fd_object *client,*servers[2];
        struct md_received_fds *fds=NULL;
        assert(!md_received_fds_reserve(&fds,1));
        assert(!md_network_endpoint_open(space,0,family,type,0,&client,&fds->fds[0]));
        fds->count=1;
        int fd=fds->fds[0],sockets[2];
        /* Keep both peers alive: reconnect must change the destination of
         * an unaddressed send, not merely the reported peer name. */
        for (unsigned j=0;j<2;++j) {
            struct md_inet_address peer={.ip=md_ip_loopback(family)};
            struct sockaddr_storage address; socklen_t size;
            assert(!md_network_endpoint_open(space,0,family,SOCK_DGRAM,0,&servers[j],&sockets[j]));
            assert(!md_inet_encode(&peer,0,&address,&size));
            assert(!md_network_endpoint_bind(servers[j],sockets[j],&identity,(void *)&address,size));
            assert(!md_network_endpoint_name(servers[j],sockets[j],0,&address,&size));
            assert(!md_inet_decode((void *)&address,size,&peer) && peer.port);
            udp_connect_now(client,&fds,&identity,&peer);
            uint32_t request=0x12340000U+j,reply=~request;
            assert(send(fd,&request,sizeof(request),MSG_DONTWAIT)==sizeof(request));
            size=sizeof(address);
            udp_connect_receive(sockets[j],request,&address,&size);
            assert(sendto(sockets[j],&reply,sizeof(reply),MSG_DONTWAIT,(void *)&address,size)==sizeof(reply));
            udp_connect_receive(fd,reply,NULL,NULL);
        }
        udp_connect_now(client,&fds,&identity,NULL);
        assert(send(fd,"x",1,MSG_DONTWAIT)==-1 && errno==EDESTADDRREQ);
        md_received_fds_release(fds); md_fd_object_release(client);
        for (unsigned j=0;j<2;++j) { close(sockets[j]); md_fd_object_release(servers[j]); }
    }
    md_identity_release(&identity); md_network_namespace_release(space);
    puts("PASS UDP connect: immediate IPv4/IPv6 connect, reconnect and AF_UNSPEC on blocking and nonblocking sockets");
}
static void inet_send_custody(void) {
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));
    int slot=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0); assert(slot>=0);
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t length=sizeof(address);
    assert(!bind(slot,(void *)&address,length) && !getsockname(slot,(void *)&address,&length));
    assert(!connect(slot,(void *)&address,length));
    struct md_received_fds *fds=NULL;
    assert(!md_received_fds_reserve(&fds,1));
    fds->fds[0]=dup(slot); assert(fds->fds[0]>=0); fds->count=1;
    assert(dup2(pair[0],slot)==slot);
    struct md_ipc_io_message *io=calloc(1,sizeof(*io)); assert(io);
    io->size=1; io->data[0]='i'; io->control_size=MD_CMSG_SPACE(sizeof(int));
    struct md_cmsghdr *h=(void *)io->control;
    *h=(struct md_cmsghdr){.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS,.cmsg_len=MD_CMSG_LEN(sizeof(int))};
    memcpy(MD_CMSG_DATA(h),&slot,sizeof(slot));
    struct md_network_io network={.number=SYS_sendmsg,.args={slot,0,MSG_DONTWAIT}};
    struct md_ipc_io op={0};
    long result;
    assert(!md_network_io_progress(&network,&op,&fds,io,&result) && result==1);
    char byte;
    assert(recv(fds->fds[0],&byte,1,MSG_DONTWAIT)==1 && byte=='i');
    md_network_io_release(&network,&op); md_ipc_io_release(&op);
    /* A stale family hint can never turn an acquired Unix socket into an
     * IP carrier. Reject it before the kernel can interpret the cmsg. */
    assert(dup2(slot,fds->fds[0])==fds->fds[0]);
    network=(struct md_network_io){.number=SYS_sendmsg,.args={slot,0,MSG_DONTWAIT}};
    assert(!md_network_io_progress(&network,&op,&fds,io,&result) && result==-EBADF);
    assert(recv(pair[1],&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    md_network_io_release(&network,&op); md_ipc_io_release(&op);
    md_received_fds_release(fds); free(io); close(slot); close(pair[0]); close(pair[1]);
    puts("PASS native IP send: captured socket survives slot reuse and rejects stale family hints");
}
static void socket_control_lengths(void) {
    const int families[]={AF_INET,AF_INET6};
    struct md_network_namespace *space=md_network_namespace_new(NULL,MD_NETWORK_ROUTED); assert(space);
    struct md_identity identity=md_identity_new(0,0);
    for (unsigned i=0;i<2;++i) {
        struct md_network_io network={.identity=&identity,.number=SYS_sendmsg};
        struct md_received_fds *fds=NULL;
        assert(!md_received_fds_reserve(&fds,1));
        assert(!md_network_endpoint_open(space,0,families[i],SOCK_DGRAM,0,&network.endpoint,&fds->fds[0]));
        fds->count=1;
        struct md_ipc_io op={0};
        struct md_ipc_io_message *io=calloc(1,sizeof(*io)); assert(io);
        io->size=1; io->control_size=MD_CMSG_SPACE(sizeof(int));
        struct md_cmsghdr header={.cmsg_len=MD_CMSG_LEN(sizeof(int))|(UINT64_C(1)<<32),
            .cmsg_level=i ? IPPROTO_IPV6 : IPPROTO_IP,.cmsg_type=i ? IPV6_HOPLIMIT : IP_TTL};
        int hops=42;
        memcpy(io->control,&header,sizeof(header)); memcpy(io->control+sizeof(header),&hops,sizeof(hops));
        long result=0;
        assert(!md_network_io_progress(&network,&op,&fds,io,&result));
        assert(result==-EINVAL && !network.started && !op.initialized);
        assert(!md_ipc_io_send(&op,fds,io,MSG_DONTWAIT,&result) && result==-EINVAL);
        md_network_io_release(&network,&op); md_ipc_io_release(&op);
        md_received_fds_release(fds); free(io);
    }
    md_identity_release(&identity); md_network_namespace_release(space);
    puts("PASS socket control lengths: full-width kernel fields in IPv4, IPv6 and native IO admission");
}
static void receive_layouts(void) {
    struct md_ipc_io_message *io=calloc(1,sizeof(*io)); assert(io);
    struct md_ipc_io op={0};
    int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,sockets));
    io->batch_count=MD_IPC_IO_BATCH;
    assert(md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,0)==-EINVAL);
    assert(md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,MD_IPC_IO_BATCH+1)==-EINVAL);
    for (unsigned i=0;i<MD_IPC_IO_BATCH;++i)
        io->layouts[i]=(struct md_ipc_io_layout){.size=i+1,.control_size=32};
    assert(!md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,MD_IPC_IO_BATCH));
    assert(op.capacity==MD_IPC_IO_BATCH && op.control_capacity==32 && op.nonblocking);
    assert(md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,1)==-EINVAL);
    md_ipc_io_release(&op);
    io->layouts[0].vector_error=-EFAULT;
    assert(md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,2)==-EINVAL && !op.initialized);
    io->layouts[0].vector_error=0; io->layouts[1].vector_error=-EFAULT;
    assert(!md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,2));
    md_ipc_io_release(&op);
    io->layouts[0].size=SIZE_MAX;
    assert(md_ipc_io_prepare_batch(&op,io,sockets[0],MSG_DONTWAIT,1)==-EINVAL && !op.initialized);
    close(sockets[0]); close(sockets[1]); free(io);
    puts("PASS receive batch layouts: bounded shared vector, one admission, late fault and invalid metadata");
}
static void native_capture_retained(void) {
    int channels[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channels));
    int file=memfd_create("retained-capture",MFD_CLOEXEC); assert(file>=0);
    assert(write(file,"a",1)==1 && !lseek(file,0,SEEK_SET));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(channels[0]);
        assert(!prctl(PR_SET_DUMPABLE,1));
        char command='a';
        do {
            assert(write(channels[1],&command,1)==1);
            /* EVENT_WAIT: exact parent command; the fixture alarm bounds a
             * missing acknowledgement, not a guessed task settling delay. */
            assert(read(channels[1],&command,1)==1);
            if (command=='r') {
                int next=memfd_create("replacement-capture",MFD_CLOEXEC); assert(next>=0);
                assert(write(next,"b",1)==1 && !lseek(next,0,SEEK_SET));
                assert(dup3(next,file,O_CLOEXEC)==file); close(next);
            } else if (command=='d' || command=='u') {
                assert(!prctl(PR_SET_DUMPABLE,command=='u'));
            } else assert(command=='x');
        } while (command!='x');
        _exit(0);
    }
    close(channels[1]);
    char byte; assert(read(channels[0],&byte,1)==1 && byte=='a');
    int process=-1;
    struct md_received_fds *received=NULL;
    int result=md_fd_capture_native(child,&process,&file,1,&received);
    assert(result==0 || result==1);
    assert(process>=0 && fcntl(process,F_GETFD)==FD_CLOEXEC);
    int handle=process, native=result==1;
    if (native) assert(read(received->fds[0],&byte,1)==1 && byte=='a');
    md_received_fds_release(received); received=NULL;
    /* A retained handle must continue working when new acquisition fails. */
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_pidfd_open,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EMFILE),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    };
    struct sock_fprog policy={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&policy));
    const char commands[]={'r','d','u'};
    for (unsigned i=0;i<sizeof(commands);++i) {
        assert(write(channels[0],commands+i,1)==1);
        assert(read(channels[0],&byte,1)==1 && byte==commands[i]);
        struct __user_cap_data_struct capabilities[2];
        md_test_capabilities_suspend(UINT64_C(1)<<CAP_SYS_PTRACE,capabilities);
        int captured=md_fd_capture_native(child,&process,&file,1,&received);
        md_test_capabilities_restore(capabilities);
        assert(process==handle);
        if (commands[i]=='d') assert(!captured && !received);
        else {
            assert(captured==result);
            if (native) {
                assert(pread(received->fds[0],&byte,1,0)==1 && byte=='b');
                assert(pread(file,&byte,1,0)==1 && byte=='a');
            }
        }
        md_received_fds_release(received); received=NULL;
    }
    if (native) {
        struct rlimit previous; assert(!getrlimit(RLIMIT_NOFILE,&previous));
        struct rlimit limited=previous; limited.rlim_cur=32;
        assert(!setrlimit(RLIMIT_NOFILE,&limited));
        int fillers[32]; unsigned count=0;
        for (;;) {
            int fd=fcntl(file,F_DUPFD_CLOEXEC,0);
            if (fd<0) { assert(errno==EMFILE); break; }
            assert(count<32); fillers[count++]=fd;
        }
        int exhausted=md_fd_capture_native(child,&process,&file,1,&received);
        if (exhausted!=-EMFILE || received)
            fprintf(stderr,"exhausted native capture result=%d received=%p\n",exhausted,(void *)received);
        assert(exhausted==-EMFILE && !received);
        assert(process==handle && fcntl(handle,F_GETFD)>=0);
        while (count) close(fillers[--count]);
        assert(!setrlimit(RLIMIT_NOFILE,&previous));
        assert(md_fd_capture_native(child,&process,&file,1,&received)==1);
        md_received_fds_release(received); received=NULL;
    }
    assert(write(channels[0],"x",1)==1);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    int ended=md_task_descriptor_copy(child,file,&process);
    assert(ended==-ESRCH || md_task_descriptor_needs_export(ended));
    assert(process==handle);
    md_task_descriptor_release(&process);
    assert(process==-1 && fcntl(handle,F_GETFD)==-1 && errno==EBADF);
    md_task_descriptor_release(&process);
    close(channels[0]); close(file);
    puts("PASS retained task descriptor: no reacquisition, slot replacement, live access, FD pressure and retirement");
}
static void check_task_membership(unsigned expected) {
    unsigned seen=0;
    for (struct thread *p=threads;p;p=p->next) {
        assert(p->pid>0 && find_thread(p->pid)==p);
        assert(++seen<=expected);
    }
    assert(seen==expected && live==expected && task_wait.members==expected);
    assert(!!task_wait.cursor==!!expected);
}
static void task_membership(void) {
    check_task_membership(0);
    /* A collision in the PID index must not affect enumeration or reuse. */
    struct thread *a=thread_for_event(MODEL_TID);
    struct thread *b=thread_for_event(MODEL_TID+THREAD_BUCKETS);
    struct thread *c=thread_for_event(MODEL_TID+2*THREAD_BUCKETS);
    assert(!a->born && !a->memory && !a->shm_space && !a->descriptors.selector);
    assert(thread_for_event(a->pid)==a && thread_for_event(c->pid)==c);
    check_task_membership(3);
    b->entered=1; pid_collection_blocker=b;
    release_thread(b);
    assert(!find_thread(MODEL_TID+THREAD_BUCKETS) && !pid_collection_blocker);
    pid_t retired=MODEL_TID+THREAD_BUCKETS;
    struct user_pt_regs regs={0};
    assert(!registers(retired,&regs) && !set_registers(retired,&regs) && !skip(retired));
    resume(retired,0);
    resume_signal(retired,0,NULL,0);
    deliver_signal(retired,SIGUSR1,0,NULL);
    assert(!find_thread(retired));
    check_task_membership(2);
    struct thread *d=thread_for_event(MODEL_TID+1);
    assert(d==b && !d->entered && !find_thread(MODEL_TID+THREAD_BUCKETS));
    check_task_membership(3);
    release_thread(d);
    release_thread(a);
    check_task_membership(1);
    assert(threads==c);
    release_thread(c);
    check_task_membership(0);
    for (int i=0;i<3;i++) thread_for_event(MODEL_TID+i);
    for (struct thread *p=threads;p;p=p->next) release_thread(p);
    check_task_membership(0);
    puts("PASS task membership: retirement, colliding PIDs and slot reuse");
}
static void native_capture_owner(void) {
    assert(!threads && !task_wait.cursor);
    for (unsigned i=0;i<2;++i) {
        struct thread *t=initial_thread(getpid());
        assert(t->descriptor_process==-1);
        t->descriptor_process=md_task_pidfd_open(getpid());
        assert(t->descriptor_process>=0);
        int handle=t->descriptor_process;
        release_thread(t);
        assert(!t->pid && t->descriptor_process==-1 && !find_thread(getpid()));
        assert(fcntl(handle,F_GETFD)==-1 && errno==EBADF);
    }
    assert(!task_wait.cursor);
    puts("PASS descriptor task owner: lazy acquisition, terminal release and clean record reuse");
}
static void shared_table_capture(int unavailable) {
    struct cancellation_candidate c;
    assert(!pipe2(c.ready,O_CLOEXEC) && !pipe2(c.release,O_CLOEXEC));
    pthread_t worker;
    assert(!pthread_create(&worker,NULL,cancellation_thread_candidate,&c));
    pid_t tid; assert(read(c.ready[0],&tid,sizeof(tid))==sizeof(tid));
    struct thread *leader=initial_thread(getpid()), *t=initial_thread(tid);
    t->tgid=leader->pid;
    leader->resources.files=md_fd_origins_new(); assert(leader->resources.files);
    t->resources.files=md_fd_origins_fork(leader->resources.files,1);
    int file=memfd_create("ordered-capture",MFD_CLOEXEC); assert(file>=0);
    assert(write(file,"ab",2)==2 && !lseek(file,0,SEEK_SET));
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_pidfd_open,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,MD_PIDFD_THREAD,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|(unavailable ? EINVAL : EPERM)),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog policy={sizeof(code)/sizeof(*code),code};
    assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&policy));
    struct md_received_fds *parcel=NULL;
    int slots[]={file,file};
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(t->resources.files,&turn,NULL)>0);
    assert(!fd_capture_ordered(t,&turn,slots,2,&parcel) && !parcel);
    assert(buffer_copy_fd(tid,&turn,file)==(unavailable ? -ENOTSUP : -EPERM));
    assert(!md_fd_order_start(&turn));
    assert(fd_capture_ordered(t,&turn,slots,2,&parcel)==unavailable);
    if (unavailable) {
        char a,b;
        assert(parcel && parcel->count==2 && read(parcel->fds[0],&a,1)==1 && a=='a'
            && read(parcel->fds[1],&b,1)==1 && b=='b' && lseek(file,0,SEEK_CUR)==2);
        md_received_fds_release(parcel); parcel=NULL;
        int fd=buffer_copy_fd(tid,&turn,file);
        assert(fd>=0 && lseek(fd,0,SEEK_CUR)==2 && !close(fd));
    } else assert(!parcel && buffer_copy_fd(tid,&turn,file)==-EPERM);
    assert(!md_fd_order_complete(&turn));
    struct md_fd_origins *private=md_fd_origins_fork(t->resources.files,0); assert(private && private!=leader->resources.files);
    md_fd_origins_release(t->resources.files); t->resources.files=private;
    assert(md_fd_order_begin(private,&turn,NULL)>0 && !md_fd_order_start(&turn));
    assert(!fd_capture_ordered(t,&turn,slots,2,&parcel) && !parcel);
    assert(buffer_copy_fd(tid,&turn,file)==(unavailable ? -ENOTSUP : -EPERM));
    assert(!md_fd_order_complete(&turn));
    release_thread(t); release_thread(leader);
    assert(write(c.release[1],"x",1)==1 && !pthread_join(worker,NULL));
    close(file);
    for (unsigned i=0;i<2;++i) { close(c.ready[i]); close(c.release[i]); }
}
static void single_capture(void) {
    unsigned before=md_test_open_fds();
    enum { NO_SLOT, CANCEL_OFFER, CANCEL_RECEIPT, ACCEPT };
    for (int step=NO_SLOT;step<=ACCEPT;++step) {
        struct md_fd_capture capture={0};
        struct md_fd_capture_frame frame;
        int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
        assert(md_fd_capture_once(&capture,getpid(),&frame)==MD_FD_CAPTURE_ONCE);
        if (step==NO_SLOT) {
            assert(md_fd_capture_sent(&capture,-EMFILE)==-EMFILE);
        } else {
            assert(!md_fd_inbox_offer(frame.inbox.name,frame.inbox.recipient,pair[0]));
            assert(md_test_open_fds()==before+3);
            /* The queued right, not the current occupant of its source slot,
             * must keep the original peer alive through acknowledgement. */
            assert(dup3(pair[1],pair[0],O_CLOEXEC)==pair[0]);
            if (step!=CANCEL_OFFER) {
                assert(!md_fd_capture_sent(&capture,0));
                assert(!md_fd_capture_progress(&capture,NULL,getpid(),1,MD_FD_CAPTURE_EXACT,&frame));
                if (step==ACCEPT) {
                    struct md_received_fds *v=md_fd_capture_take(&capture);
                    assert(v && v->count==1 && (fcntl(v->fds[0],F_GETFD)&FD_CLOEXEC));
                    char byte;
                    assert(write(pair[1],"x",1)==1 && recv(v->fds[0],&byte,1,MSG_DONTWAIT)==1 && byte=='x');
                    md_received_fds_release(v);
                }
            }
        }
        md_fd_capture_cancel(&capture);
        close(pair[0]);
        char byte;
        assert(!recv(pair[1],&byte,1,MSG_DONTWAIT));
        close(pair[1]);
        assert(md_test_open_fds()==before);
    }
    puts("PASS one-shot capture: exact socket, slot reuse, rejection and cancellation");
}
static void native_capture(void) {
    int process=-1;
    int file=memfd_create("native-capture",MFD_CLOEXEC);
    assert(file>=0 && write(file,"ab",2)==2 && !lseek(file,0,SEEK_SET));
    int numbers[]={file,file};
    struct md_received_fds *received=NULL;
    assert(md_fd_capture_native(getpid(),&process,numbers,2,&received)==1 && received->count==2);
    assert(process==-1);
    char byte;
    assert(read(received->fds[0],&byte,1)==1 && byte=='a');
    assert(read(received->fds[1],&byte,1)==1 && byte=='b');
    assert(lseek(file,0,SEEK_CUR)==2);
    int next=received->fds[0];
    md_received_fds_release(received); received=NULL;
    numbers[1]=-1;
    for (unsigned i=0;i<64;++i)
        assert(md_fd_capture_native(getpid(),&process,numbers,2,&received)==-EBADF && !received);
    int copy=fcntl(file,F_DUPFD_CLOEXEC,0);
    assert(copy==next); close(copy);
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) {
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_pidfd_getfd,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        };
        struct sock_fprog policy={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&policy));
        assert(!md_fd_capture_native(parent,&process,numbers,1,&received) && !received);
        md_task_descriptor_release(&process);
        _exit(0);
    }
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(file);
    puts("PASS native capture: exact OFD, duplicate slots, partial rollback and denied-copy fallback");
    fflush(stdout);
    child=fork(); assert(child>=0);
    if (!child) { task_membership(); native_capture_owner(); native_capture_retained(); fflush(stdout); _exit(0); }
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    for (int unavailable=0;unavailable<=1;++unavailable) {
        child=fork(); assert(child>=0);
        if (!child) { shared_table_capture(unavailable); _exit(0); }
        assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    puts("PASS ordered FD capture: shared OFD vector, table split, running turn and native denial");
}
int __wrap_md_debugger_active(struct md_debugger *d) {
    (void)d; return accounting_enabled;
}
pid_t __wrap_md_task_wait_ready(struct md_task_wait *w,int *status,struct rusage *usage,int runnable) {
    (void)w; (void)runnable;
    accounting_requested=usage!=NULL;
    if (wait_result>0) {
        *status=(SIGTRAP|0x80)<<8|0x7f;
        if (usage) *usage=(struct rusage){.ru_utime.tv_usec=123,.ru_maxrss=456};
    }
    return wait_result;
}
int __wrap_md_fs_buffer_adopt(struct md_fs_buffer_service *s,pid_t actor,struct md_guest_domain *fs,
        unsigned operation,unsigned flags,const struct md_interception_buffer *buffer,
        struct md_fs_result *result,struct md_fs_buffer_open *opened,struct md_fs_buffer_request **out) {
    (void)s; (void)fs; (void)operation; (void)flags;
    assert(actor>0 && buffer->pool && !result->error && opened->fd>=0 && !*out);
    ++adoption_calls;
    if (adoption_error) return adoption_error;
    adopted=*opened; *opened=(struct md_fs_buffer_open){.fd=-1};
    *out=(struct md_fs_buffer_request *)&adopted;
    return 0;
}
static void barrier_admission(void) {
    struct thread installer={0};
    struct mapping_owner mapping={0},other={0};
    struct task_action action={0},loan={0};
    struct memory_execution memory={0};
    struct retained_memory robust={0};
    struct retained_retirement retirement={0};
    assert(!quiescence_busy(NULL));
    retained_creation=&robust;
    assert(quiescence_busy(NULL) && quiescence_busy(&mapping));
    retained_creation=NULL; retained_retirement=&retirement;
    assert(quiescence_busy(NULL) && quiescence_busy(&mapping));
    retained_retirement=NULL;
    policy_installer=&installer;
    assert(quiescence_busy(NULL) && quiescence_busy(&mapping));
    /* Even a retirement without a requester must not acquire a table or actor. */
    loan_start(&loan);
    assert(!loan.files.table && !loan.actor && !task_action_execution && !cancelling);
    policy_installer=NULL;
    assert(!quiescence_busy(NULL));
    memory_execution=&memory;
    assert(quiescence_busy(NULL) && quiescence_busy(&mapping));
    memory_execution=NULL;
    task_action_execution=&action;
    assert(quiescence_busy(NULL) && quiescence_busy(&mapping));
    task_action_execution=NULL; task_action_releasing=1;
    assert(quiescence_busy(NULL) && quiescence_busy(&mapping));
    task_action_releasing=0; mapping_execution=&mapping;
    assert(quiescence_busy(NULL) && quiescence_busy(&other) && !quiescence_busy(&mapping));
    policy_installer=&installer;
    assert(quiescence_busy(&mapping));
    policy_installer=NULL; mapping_execution=NULL;
    puts("PASS supervisor admission: robust actors, policy, repair, injection, release and exact nested retirement");
}
static struct thread *action_cancel,*action_enqueue;
static unsigned actions_completed;
static void queued_action_complete(struct thread *t,long result);
static void ready_action(struct thread *t) {
    struct task_action *owner=task_action_new(t);
    assert(owner);
    owner->number=-1; owner->kind=MD_FD_SELECTOR_WATCH;
    owner->selected_group=md_fd_selector_new();
    assert(owner->selected_group);
    assert(!md_fd_selector_mark(owner->selected_group,owner->kind,-1));
    owner->complete=queued_action_complete;
}
static void queued_action_complete(struct thread *t,long result) {
    assert(!result && !t->action); ++actions_completed;
    if (action_cancel) { task_action_discard(action_cancel); action_cancel=NULL; }
    if (action_enqueue) { ready_action(action_enqueue); action_enqueue=NULL; }
}
static void queued_actions(void) {
    struct thread a={.pid=123},b={.pid=456},c={.pid=789};
    assert(!threads && !task_action_calls && !task_action_execution);
    ready_action(&a); ready_action(&b);
    policy_installer=&c;
    task_action_schedule();
    assert(a.retries[0].mask==RETRY_TASK_ACTION && b.retries[0].mask==RETRY_TASK_ACTION);
    assert(task_action_calls==2 && a.action->pending.list && b.action->pending.list);
    retry_clear(&a,RETRY_TASK_ACTION); retry_clear(&b,RETRY_TASK_ACTION);
    policy_installer=NULL;
    task_action_discard(&a);
    ready_action(&c);
    action_cancel=&c; action_enqueue=&a;
    task_action_schedule();
    assert(actions_completed==1 && !b.action && !c.action && a.action && task_action_calls==1);
    task_action_schedule();
    assert(actions_completed==2 && !a.action && !task_action_calls);
    /* An actor can outlive its requester; teardown cancels its queue node. */
    struct task_action *active=task_action_new(&a);
    assert(active); task_action_execution=active; active->filter.task.stage=1;
    task_action_discard(&a);
    task_action_schedule();
    assert(!a.action && !active->requester && task_action_calls==1);
    task_action_cleanup();
    assert(!task_action_calls && !task_action_execution);
    assert(!task_action_queue.lists[0].first && !task_action_queue.lists[1].first);
    puts("PASS action queue: no population scan, blocked retry, cancellation, deferred insertion and detached teardown");
}
static struct user_pt_regs readiness_returned;
static long readiness_return_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS);
    readiness_returned=*(struct user_pt_regs *)((struct iovec *)data)->iov_base;
    errno=ESRCH; return -1;
}
static void readiness_admission_order(void) {
    struct md_fd_origins *files=md_fd_origins_new();
    struct md_fd_selector *group=md_fd_selector_new();
    struct md_control_epoll *queue=md_control_epoll_new();
    assert(files && group && queue);
    struct readiness_owner prior={0},activation={0};
    struct thread t={.pid=123,.phase=DISPATCHING,.readiness=&prior};
    t.resources.files=files; t.execution.request.args[0]=5; t.execution.request.nr=SYS_epoll_pwait;
    assert(md_fd_order_begin(files,&prior.files,NULL)==1);
    activation.admission=md_fd_admission_new(md_control_epoll_object(queue),1U<<MD_FD_SELECTOR_EPOLL);
    assert(activation.admission && !md_fd_admission_add(activation.admission,files,group));
    assert(!md_fd_admission_begin(activation.admission,NULL));
    assert(!md_fd_admission_prepare(activation.admission));
    readiness_activation=&activation;
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=readiness_return_trace;
    readiness_start(&t);
    checkpoints.trace=checkpoint_native_trace;
    thread_index[t.pid%THREAD_BUCKETS]=NULL;
    assert(prior.done && !prior.files.table && t.resume_lost);
    assert((long)readiness_returned.regs[0]==MD_EPOLL_NATIVE);
    assert(md_fd_admission_prepare(activation.admission)==1);
    assert(!t.retries[0].mask && !t.retries[1].mask);
    readiness_activation=NULL;
    md_fd_admission_release(activation.admission);
    md_control_epoll_release(queue); md_fd_selector_release(group); md_fd_origins_release(files);
    puts("PASS supervisor readiness: earlier table turn drains during cold admission");
}
static void readiness_deferred_peer_case(enum phase phase,int direct) {
    int saved_fd=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    assert(fd_ready>=0 && !threads);
    struct md_control_epoll *queue=md_control_epoll_new();
    struct md_fd_origins *files=md_fd_origins_new();
    struct md_fd_selector *group=md_fd_selector_new();
    assert(queue && files && group);
    struct md_fd_origin_update update={0};
    assert(!md_fd_origins_prepare_object(files,md_control_epoll_object(queue),0,&update));
    md_fd_origins_finish(&update,4);
    struct readiness_owner o={.operation=EPOLL_CTL_ADD,.classified=1,.sealed=1,
        .queue=md_control_epoll_object(queue)};
    o.admission=md_fd_admission_new(o.queue,1U<<MD_FD_SELECTOR_EPOLL);
    assert(o.admission && !md_fd_admission_add(o.admission,files,group));
    assert(!md_fd_admission_begin(o.admission,NULL) && md_fd_admission_prepare(o.admission)==1);
    assert(!md_fd_admission_seal(o.admission));
    struct md_entry_channel channel={0};
    struct thread t={.pid=123,.phase=DISPATCHING,.readiness=&o};
    struct thread peer={.pid=456,.born=1,.phase=DISPATCHING};
    peer.descriptors.selector=group; peer.resources.files=files; peer.entry.execution=&channel;
    assert(entry_has_guest_receipt(&peer));
    threads=&peer;
    /* A task-affine source capture can finish over the channel even when
     * classification began at a stop. Its receipt has no machine frame. */
    t.descriptors.selector=group;
    t.entry.execution=t.entry.control=&channel;
    struct user_pt_regs receipt={.pc=0x7890,.regs={MD_BUFFER_EPOLL_CAPTURE_SENT}};
    t.fs.request=control_description(&receipt);
    policy_installer=&peer;
    debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=0;
    readiness_start(&t);
    assert(!debug_stop_reply && !t.action && t.entry.stop.reason==MD_CONTEXT_DESCRIPTOR);
    readiness_start(&t);
    assert(!t.action && t.entry.stop.resume);
    buffer_control(&t,&t.fs.request,&receipt);
    assert(t.action && !t.entry.stop.resume && t.action->continuation.pc==receipt.pc
        && o.continuation.pc==receipt.pc && !t.resume_lost);
    task_action_discard(&t); retry_clear(&t,RETRY_TASK_ACTION);
    policy_installer=NULL;
    t.descriptors.selector=NULL; t.entry.execution=NULL;
    /* A peer's completed open may still need the very table held by
     * admission. Only a guaranteed return can carry this obligation. */
    peer.phase=phase;
    peer.fs.direct=direct;
    if (phase!=DISPATCHING || direct) peer.entry.execution=NULL;
    readiness_start(&t);
    assert(!t.action && peer.descriptors.deferred_selector);
    assert(md_fd_selector_has(peer.descriptors.deferred_selector,MD_FD_SELECTOR_EPOLL,4)==1);
    assert(!md_fd_selector_has(group,MD_FD_SELECTOR_EPOLL,4));
    assert(md_fd_admission_next(o.admission,&o.request)==2);
    retry_clear(&t,RETRY_READINESS);
    threads=NULL;
    md_fd_admission_release(o.admission);
    md_fd_selector_release(peer.descriptors.deferred_selector);
    md_fd_selector_release(group); md_fd_origins_release(files); md_control_epoll_release(queue);
    close(fd_ready); fd_ready=saved_fd;
}
static void readiness_deferred_peer(void) {
    readiness_deferred_peer_case(DISPATCHING,DIRECT_NONE);
    readiness_deferred_peer_case(RESULT_REPLAY_EXIT,DIRECT_NONE);
    readiness_deferred_peer_case(DISPATCHING,DIRECT_ADMIT);
    struct thread peer={.phase=DISPATCHING};
    peer.descriptors.selector=md_fd_selector_new();
    assert(peer.descriptors.selector && !selector_peer_ready(&peer,MD_FD_SELECTOR_EPOLL,4));
    assert(!peer.descriptors.deferred_selector);
    md_fd_selector_release(peer.descriptors.selector);
    puts("PASS readiness admission: adapter receipts and FD publication exits own deferred coverage");
}
static void readiness_private_capture_receipt(void) {
    struct readiness_owner o={.continuation={.pc=0x1004}};
    struct thread t={.pid=123,.phase=DISPATCHING,.readiness=&o};
    t.fs.registers=(struct user_pt_regs){.pc=0x2004,.regs={MD_BUFFER_EPOLL_CAPTURE_SENT}};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=readiness_return_trace;
    readiness_capture_private(&t,(struct md_task_helper_result){.value=-EIO,.descriptor=-1});
    checkpoints.trace=checkpoint_native_trace;
    thread_index[t.pid%THREAD_BUCKETS]=NULL;
    assert(o.done && (long)readiness_returned.regs[0]==-EIO && readiness_returned.pc==0x2004);
    puts("PASS private epoll capture: reply uses the promoted capture receipt");
}
static unsigned readiness_cancel_step;
static struct user_pt_regs readiness_before_call;
static unsigned readiness_entry_reads,readiness_entry_resumes;
static long readiness_entry_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS);
        *(struct user_pt_regs *)((struct iovec *)data)->iov_base=readiness_before_call;
        ++readiness_entry_reads;
    } else {
        assert(request==PTRACE_SYSCALL && !address && !data);
        ++readiness_entry_resumes;
    }
    return 0;
}
static void readiness_entry_interrupt(void) {
    uintptr_t call=abi.task_call,returned=abi.task_return;
    abi.task_call=0x1000; abi.task_return=0x1004;
    const long numbers[]={SYS_epoll_pwait,SYS_epoll_pwait2,SYS_ppoll};
    for (unsigned i=0;i<sizeof(numbers)/sizeof(*numbers);++i) for (unsigned evict=0;evict<2;++evict) {
        struct readiness_owner owner={.evicting=evict ? &owner.loans[0] : NULL,
            .native_call={.number=numbers[i],.value={35,0x4000,2,1000,0,8}}};
        struct thread t={.pid=123,.phase=EPOLL_CALL,.kernel_stopped=1,
            .io.socket_waking=1,.signals.shielded=1,.readiness=&owner};
        readiness_before_call=(struct user_pt_regs){.pc=abi.task_call};
        readiness_before_call.regs[8]=numbers[i];
        memcpy(readiness_before_call.regs,owner.native_call.value,sizeof(owner.native_call.value));
        readiness_entry_reads=readiness_entry_resumes=0;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_entry_trace;
        int status=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f;
        assert(readiness_native_event(&t,status));
        assert(readiness_entry_reads==1 && readiness_entry_resumes==1);
        assert(t.phase==EPOLL_CALL && !t.io.socket_waking && !t.kernel_stopped && t.signals.shielded);
        assert(!owner.done && !owner.finishing && !owner.parked && !!owner.evicting==(int)evict);
        assert(!readiness_native_event(&t,(SIGUSR1<<8)|0x7f));
        assert(readiness_entry_reads==1 && readiness_entry_resumes==1);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    abi.task_call=call; abi.task_return=returned;
    puts("PASS readiness entry interrupt: resume exact call, retain eviction and mask, consume only service wake");
}
static void readiness_wait_retirement(void) {
    int previous=socket_events;
    socket_events=epoll_create1(EPOLL_CLOEXEC); assert(socket_events>=0);
    for (unsigned completed=0;completed<2;++completed) {
        struct readiness_owner owner={0};
        struct thread t={.pid=123,.readiness=&owner};
        long args[5]={0};
        assert(!md_ipc_io_job_start(&owner.wait.job,completed ? SYS_gettid : SYS_ppoll,args));
        int event=md_ipc_io_job_event(&owner.wait.job); assert(event>=0);
        assert(!socket_watch(&t) && owner.io_waiting);
        if (completed) {
            struct pollfd ready={.fd=event,.events=POLLIN};
            /* EVENT_WAIT: the real helper acknowledges completion; timeout fails the test. */
            assert(poll(&ready,1,1000)==1);
        }
        readiness_wait_cancel(&t);
        assert(!owner.io_waiting && !owner.wait.job.started);
        assert(fcntl(event,F_GETFD)==-1 && errno==EBADF);
        struct epoll_event ready;
        assert(!epoll_wait(socket_events,&ready,1,0));
        readiness_wait_cancel(&t);
    }
    close(socket_events); socket_events=previous;
    puts("PASS readiness retirement: unwatch precedes helper event closure after completion or cancellation");
}
static void handshake_waits(void) {
    enum { REPLACED, RESET, REFUSED, CONNECTED, CANCEL };
    unsigned before=md_test_open_fds();
    int saved=socket_events;
    socket_events=epoll_create1(EPOLL_CLOEXEC); assert(socket_events>=0);
    struct md_network_namespace *space=md_network_namespace_new(NULL,MD_NETWORK_ROUTED); assert(space);
    struct md_ipc_io_message *message=calloc(1,sizeof(*message)); assert(message);
    struct md_inet_address peer={.ip=md_ip_loopback(AF_INET),.port=12345};
    assert(!md_inet_encode(&peer,0,&message->address,&message->address_size));
    for (int step=REPLACED;step<=CANCEL;++step) {
        struct receive_owner *in=calloc(1,sizeof(*in)); assert(in);
        assert(!md_received_fds_reserve(&in->received,1));
        struct md_fd_object *tcp;
        assert(!md_network_endpoint_open(space,0,AF_INET,SOCK_STREAM,0,&tcp,&in->received->fds[0]));
        in->received->count=1;
        int fd=in->received->fds[0];
        assert(!md_network_endpoint_connect_begin(tcp));
        /* Drive the actual post-carrier transition, holding upstream completion
         * until the supervisor has installed its watch. */
        struct thread t={.pid=123,.io.receive=in};
        in->network=(struct md_network_io){.number=SYS_connect,.started=1,.endpoint=md_fd_object_retain(tcp)};
        in->io=(struct md_ipc_io){.initialized=1,.native_ready=1,.deadline=INT64_MAX};
        long result=-1;
        assert(md_network_io_progress(&in->network,&in->io,&in->received,message,&result)==1);
        assert(!in->io.job.started);
        assert(!socket_watch(&t));
        struct epoll_event event;
        assert(!epoll_wait(socket_events,&event,1,0));
        if (step==CANCEL) {
            receive_release(in);
            assert(md_network_endpoint_connect_result(tcp,NULL)==-EINPROGRESS);
            md_network_endpoint_connect_complete(tcp,0);
        } else {
            if (step==RESET || step==REPLACED) {
                struct sockaddr reset={.sa_family=AF_UNSPEC};
                assert(!md_network_endpoint_connected(tcp,fd,&reset,sizeof(reset)));
            } else md_network_endpoint_connect_complete(tcp,step==REFUSED ? -ECONNREFUSED : 0);
            /* EVENT_WAIT: delivery of the specific attempt, never a later peer. */
            assert(epoll_wait(socket_events,&event,1,1000)==1 && event.data.u64==123);
            if (step==REPLACED) {
                assert(!md_network_endpoint_connect_begin(tcp));
                md_network_endpoint_connect_complete(tcp,-ECONNREFUSED);
            }
            socket_unwatch(&t);
            assert(!md_network_io_progress(&in->network,&in->io,&in->received,message,&result));
            assert(result==(step==CONNECTED ? 0 : step==REFUSED ? -ECONNREFUSED : -ECONNABORTED));
            int error=-1; socklen_t size=sizeof(error);
            assert(!md_network_endpoint_sockopt(tcp,fd,NULL,0,SOL_SOCKET,SO_ERROR,&error,&size));
            assert(error==(step==REPLACED ? ECONNREFUSED : 0));
            receive_release(in);
        }
        assert(!epoll_wait(socket_events,&event,1,0));
        md_fd_object_release(tcp);
    }
    md_network_namespace_release(space); free(message);
    close(socket_events); socket_events=saved;
    assert(md_test_open_fds()==before);
    puts("PASS handshake ownership: disconnect, replacement SO_ERROR, refusal, success and cancelled observer");
}
static void readiness_poll_observers(void) {
    struct md_network_namespace *space=md_network_namespace_new(NULL,MD_NETWORK_ROUTED); assert(space);
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_object *tcp[2]; int sockets[2];
    for (int i=0;i<2;++i) {
        assert(!md_network_endpoint_open(space,0,AF_INET,SOCK_STREAM,0,&tcp[i],&sockets[i]));
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare_object(files,tcp[i],0,&update));
        md_fd_origins_finish(&update,i);
        assert(!md_network_endpoint_connect_begin(tcp[i]));
    }
    md_network_endpoint_connect_complete(tcp[0],0);
    for (unsigned select=0;select<2;++select) {
        struct md_poll_frame *f=calloc(1,md_poll_bytes(2)); assert(f);
        f->total=f->count=2; f->select=select;
        for (int i=0;i<2;++i) f->items[i]=(struct pollfd){i,POLLIN,0};
        struct md_poll_wait *p=md_poll_wait_new(2,select);
        assert(p && !md_poll_wait_load(p,files,f));
        struct md_epoll_wait wait={.deadline=INT64_MAX};
        struct md_task_call_arguments call={0};
        long result=-1;
        /* Initial nonblocking sample, followed by a blocking caller wait.
         * Only the pending handshake needs a supervisor wake descriptor. */
        for (int step=0;step<4;++step) {
            assert(md_poll_wait_task(p,&wait,f,(uintptr_t)f,step!=0,0,NULL,&call,&result)==1);
            assert(call.number==(select ? SYS_pselect6 : SYS_ppoll));
            assert(md_poll_native(f)[0].fd==0 && md_poll_native(f)[1].fd==(step<2 ? -1 : 1));
            assert(wait.blocking==(step%2));
            if (step==1) {
                assert(wait.job.started);
                md_network_endpoint_connect_complete(tcp[1],0);
                struct pollfd wake={md_ipc_io_job_event(&wait.job),POLLIN,0};
                /* EVENT_WAIT: only the pending handshake completes the helper. */
                assert(poll(&wake,1,1000)==1 && wake.revents==POLLIN);
                long count;
                assert(md_ipc_io_job_collect(&wait.job,&count) && count==1);
            } else assert(!wait.job.started);
        }
        assert(wait.job.args[1]==1);
        md_poll_native(f)[0].revents=POLLIN;
        if (select) *(unsigned long *)(md_poll_native(f)+2)=1;
        assert(!md_poll_wait_task(p,&wait,f,(uintptr_t)f,1,1,NULL,&call,&result));
        assert(result==1 && !md_poll_wait_copy(p,f,0));
        assert(f->items[0].revents==POLLIN && !f->items[1].revents);
        md_poll_wait_free(p); free(f);
        if (!select) {
            struct sockaddr peer={.sa_family=AF_UNSPEC};
            assert(!md_network_endpoint_connected(tcp[1],sockets[1],&peer,sizeof(peer)));
            assert(!md_network_endpoint_connect_begin(tcp[1]));
        }
    }
    md_fd_origins_release(files);
    for (int i=0;i<2;++i) { close(sockets[i]); md_fd_object_release(tcp[i]); }
    md_network_namespace_release(space);
    puts("PASS poll/select: one pending TCP gate, native recheck and no empty observer");
}
static void readiness_expired_observer(void) {
    struct md_epoll_frame frame={.timed=1,.timeout={1,17}};
    struct md_epoll_wait prior={0};
    assert(!md_epoll_wait_initialize(&prior,&frame,123));
    assert(prior.deadline==1000000140);
    frame.timeout=(struct timespec){0};
    struct md_epoll_wait probe={0};
    assert(!md_epoll_wait_initialize(&probe,&frame,0));
    assert(!md_epoll_wait_remaining(&probe));
    struct md_epoll_wait large={0};
    frame.timeout=(struct timespec){1,17};
    assert(!md_epoll_wait_initialize(&large,&frame,INT64_MAX-1000000020LL));
    assert(large.deadline==INT64_MAX-3);
    struct md_epoll_wait saturated={0};
    assert(!md_epoll_wait_initialize(&saturated,&frame,INT64_MAX-10));
    assert(md_epoll_wait_remaining(&saturated)==INT64_MAX);
    struct md_epoll_wait unavailable={0};
    assert(md_epoll_wait_initialize(&unavailable,&frame,-EIO)==-EIO);
    const long numbers[]={SYS_epoll_pwait,SYS_epoll_pwait2};
    struct md_control_epoll *queue=md_control_epoll_new(); assert(queue);
    assert(md_control_epoll_admit_begin(queue)==1 && !md_control_epoll_admit_finish(queue,1));
    for (unsigned n=0;n<2;++n) for (unsigned scalar=0;scalar<2;++scalar) for (unsigned expired=0;expired<2;++expired) {
        struct md_epoll_wait wait={.task_started=1,.blocking=1,
            .deadline=expired ? 0 : INT64_MAX,.scalar_timeout_only=scalar};
        struct md_epoll_frame frame={.capacity=1};
        struct md_task_call_arguments call={0};
        long result=-1;
        assert(md_epoll_wait_task(&wait,queue,&frame,0x1000,numbers[n],5,0,0,&call,&result)==1);
        assert(call.number==(scalar ? SYS_epoll_pwait : numbers[n]));
        assert(wait.blocking==!expired && wait.job.started==!expired);
        if (call.number==SYS_epoll_pwait) assert((long)call.value[3]==(expired ? 0 : -1));
        if (expired) assert(!frame.timeout.tv_sec && !frame.timeout.tv_nsec);
        md_epoll_wait_cancel(&wait);
    }
    md_control_epoll_release(queue);
    puts("PASS readiness deadlines: expired waits still sample native IO without starting a wake observer");
}
static void readiness_timespec_compat(void) {
    const uintptr_t address=0x10000;
    for (unsigned scenario=0;scenario<4;++scenario) {
        struct md_epoll_wait wait={.scalar_timeout_only=1};
        struct md_epoll_frame frame={.timed=1,.timeout={120,17},.capacity=2,.output=0x4000,.masked=1,.mask=0x20};
        assert(!md_epoll_wait_initialize(&wait,&frame,0));
        struct md_task_call_arguments call={0};
        long result=-1;
        assert(md_epoll_wait_task(&wait,NULL,&frame,address,SYS_epoll_pwait2,5,0,0,&call,&result)==1);
        assert(call.number==SYS_epoll_pwait && call.value[0]==5 && !call.value[3] && call.value[1]==frame.output);
        int64_t deadline=wait.deadline;
        if (!scenario) {
            assert(!md_epoll_wait_task(&wait,NULL,&frame,address,SYS_epoll_pwait2,5,1,-EBADF,&call,&result));
            assert(result==-EBADF && !wait.polling_native); continue;
        }
        for (unsigned pass=0;pass<2;++pass) {
            assert(md_epoll_wait_task(&wait,NULL,&frame,address,SYS_epoll_pwait2,5,1,0,&call,&result)==1);
            uintptr_t park=address+offsetof(struct md_epoll_frame,park);
            assert(call.number==SYS_ppoll && call.value[0]==park+offsetof(struct md_epoll_park,queues)
                && call.value[1]==1 && frame.park.queues[0].fd==5 && frame.park.queues[0].events==POLLIN);
            assert(call.value[2]==park+offsetof(struct md_epoll_park,timeout)
                && call.value[3]==park+offsetof(struct md_epoll_park,mask) && call.value[4]==8);
            assert(frame.park.mask==frame.mask && frame.park.timeout.tv_sec==frame.timeout.tv_sec
                && frame.park.timeout.tv_nsec==frame.timeout.tv_nsec && wait.deadline==deadline);
            if (scenario==1) {
                assert(!md_epoll_wait_task(&wait,NULL,&frame,address,SYS_epoll_pwait2,5,1,-EINTR,&call,&result));
                assert(result==-EINTR && !wait.polling_native); break;
            }
            if (scenario==2) wait.deadline=0;
            assert(md_epoll_wait_task(&wait,NULL,&frame,address,SYS_epoll_pwait2,5,1,scenario!=2,&call,&result)==1);
            assert(!wait.polling_native && call.number==SYS_epoll_pwait && !call.value[3]);
            if (scenario==2 || pass) {
                assert(!md_epoll_wait_task(&wait,NULL,&frame,address,SYS_epoll_pwait2,5,1,scenario!=2,&call,&result));
                assert(result==(scenario!=2)); break;
            }
            /* Another reader consumed the ready event before our sample. */
        }
    }
    puts("PASS timespec epoll without pwait2: validate before park, exact deadline, mask, signal and competing reader");
}
static unsigned readiness_ignored_reads,readiness_ignored_writes,readiness_ignored_resumes;
static struct md_task_call_arguments wait_admitted_call;
static unsigned wait_admitted_skips,wait_admitted_resumes;
static long wait_admitted_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GET_SYSCALL_INFO) {
        struct ptrace_syscall_info *info=data;
        if (find_thread(pid)->phase==WAIT_CANCEL_EXIT) {
            *info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT};
            return 0;
        }
        *info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_SECCOMP,
            .instruction_pointer=abi.task_return,.seccomp={.nr=wait_admitted_call.number}};
        memcpy(info->seccomp.args,wait_admitted_call.value,sizeof(info->seccomp.args));
    } else if (request==PTRACE_SETSIGMASK) {
        assert((uintptr_t)address==sizeof(uint64_t));
    } else if (request==PTRACE_SETREGSET) {
        assert((uintptr_t)address==NT_ARM_SYSTEM_CALL && *(int *)((struct iovec *)data)->iov_base==-1);
        ++wait_admitted_skips;
    } else {
        assert(request==PTRACE_SYSCALL && !address && !data);
        ++wait_admitted_resumes;
    }
    return 0;
}
static void wait_admission_wakeup(void) {
    int previous=socket_events;
    socket_events=epoll_create1(EPOLL_CLOEXEC); assert(socket_events>=0);
    const long calls[]={SYS_ppoll,SYS_epoll_pwait,SYS_epoll_pwait2};
    const enum phase phases[]={IPC_WAITING,SOCKET_WAITING,FILE_WAITING,CONTROL_WAITING,CLOSE_WAITING,DEBUG_PARK_EXIT};
    for (unsigned host=0;host<2;++host) {
        for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) for (unsigned blocking=0;blocking<2;++blocking) {
            struct readiness_owner owner={.wait.blocking=blocking,
                .native_call={.number=calls[i],.value={35,0x4000,2,1000,0,8}}};
            struct thread t={.pid=123,.phase=EPOLL_WAIT,.kernel_stopped=1,.io.socket_waking=1,
                .readiness=&owner,.signals={.host=host,.wait_view={.active=1,.saved=MD_SIGNAL_SYS_BIT}}};
            thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=wait_admitted_trace;
            wait_admitted_call=owner.native_call; wait_admitted_skips=wait_admitted_resumes=0;
            if (blocking) {
                long args[5]={0};
                assert(!md_ipc_io_job_start(&owner.wait.job,SYS_ppoll,args));
                assert(!socket_watch(&t) && owner.io_waiting);
            }
            assert(readiness_native_event(&t,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f));
            if (!blocking) {
                assert(t.phase==EPOLL_WAIT && !owner.resample && t.io.socket_waking);
                assert(t.signals.wait_view.active && !wait_admitted_skips && wait_admitted_resumes==1);
                continue;
            }
            assert(t.phase==WAIT_CANCEL_EXIT && t.execution.wait_resume==EPOLL_CALL);
            assert(owner.resample && !t.io.socket_waking && !t.signals.wait_view.active && t.signals.shielded);
            assert(!owner.io_waiting && !owner.wait.job.started);
            socket_events_ready();
            assert(wait_admitted_skips==1 && wait_admitted_resumes==1);
        }
        for (unsigned i=0;i<sizeof(phases)/sizeof(*phases);++i) {
            struct thread t={.pid=123,.phase=phases[i],.kernel_stopped=1,.signals.host=host};
            assert(!wait_service_ready(&t));
            t.io.waking=t.io.socket_waking=t.control.done=t.close.done=t.debug.wait_waking=1;
            assert(wait_service_ready(&t)==(phases[i]!=FILE_WAITING));
            struct readiness_owner owner={0};
            if (phases[i]==SOCKET_WAITING) {
                t.readiness=&owner;
                long args[5]={0};
                assert(!md_ipc_io_job_start(&owner.wait.job,SYS_ppoll,args));
                assert(!socket_watch(&t) && owner.io_waiting);
            }
            thread_index[t.pid%THREAD_BUCKETS]=&t;
            wait_admitted_skips=wait_admitted_resumes=0;
            wait_cancel_admitted(&t,phases[i]);
            assert(t.phase==WAIT_CANCEL_EXIT && t.execution.wait_resume==phases[i] && t.signals.shielded);
            assert(wait_admitted_skips==1 && wait_admitted_resumes==1);
            if (t.readiness) {
                assert(!owner.io_waiting && owner.wait.job.started);
                socket_events_ready();
                readiness_wait_cancel(&t);
            }
        }
    }
    thread_index[123%THREAD_BUCKETS]=NULL; checkpoints.trace=checkpoint_native_trace;
    close(socket_events); socket_events=previous;
    puts("PASS service wait admission: seccomp-coalesced wakes cancel before effect for readiness, IPC, sockets, FIFO, providers and debugger");
}
static long readiness_ignored_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GETREGSET || request==PTRACE_SETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS);
        struct user_pt_regs *regs=((struct iovec *)data)->iov_base;
        if (request==PTRACE_GETREGSET) {
            *regs=(struct user_pt_regs){.pc=abi.native_call,.regs={-514}};
            ++readiness_ignored_reads;
        } else {
            assert(regs->pc==abi.native_end && (long)regs->regs[0]==-EINTR);
            ++readiness_ignored_writes;
        }
    } else {
        assert(request==PTRACE_CONT && !address && !data);
        ++readiness_ignored_resumes;
    }
    return 0;
}
static void readiness_ignored_effect(void) {
    uintptr_t begin=abi.native_begin,call=abi.native_call,end=abi.native_end;
    abi.native_begin=0x1000; abi.native_call=0x1040; abi.native_end=0x1080;
    const unsigned states[]={MD_NATIVE_READY,MD_NATIVE_RUNNING,MD_NATIVE_DONE};
    const long numbers[]={SYS_ppoll,SYS_epoll_pwait,SYS_epoll_pwait2};
    for (unsigned i=0;i<3;++i) for (unsigned n=0;n<3;++n) {
        struct md_entry_channel channel={.native={.state=states[i],.number=numbers[n],.result=1}};
        struct readiness_owner owner={0};
        struct thread t={.pid=123,.phase=DISPATCHING,.kernel_stopped=1,.readiness=&owner,
            .entry={.control=&channel,.execution=&channel,.effect=readiness_effect_done,.waiting=1},
            .signals.actions=md_signal_actions_new()};
        struct md_kernel_action action={.handler=(uintptr_t)SIG_DFL};
        assert(t.signals.actions && !md_signal_actions_commit(t.signals.actions,SIGCHLD,&action));
        struct md_task_signal_stop stop={.has_info=1,.info={.si_signo=SIGCHLD,.si_code=CLD_EXITED}};
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_ignored_trace;
        readiness_ignored_reads=readiness_ignored_writes=readiness_ignored_resumes=0;
        assert(readiness_signal_event(&t,SIGCHLD,&stop,0));
        assert(t.io.socket_waking && !t.kernel_stopped && t.entry.effect==readiness_effect_done);
        assert(atomic_load(&channel.native.state)==(states[i]==MD_NATIVE_DONE ? MD_NATIVE_DONE : MD_NATIVE_CANCELLED));
        assert(channel.native.result==(states[i]==MD_NATIVE_DONE ? 1 : -EINTR));
        assert(readiness_ignored_reads==(states[i]==MD_NATIVE_RUNNING));
        assert(readiness_ignored_writes==readiness_ignored_reads && readiness_ignored_resumes==1);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_signal_actions_release(t.signals.actions);
    }
    abi.native_begin=begin; abi.native_call=call; abi.native_end=end;
    puts("PASS ignored readiness signal: resident effect reaches its retained completion without stranded restart");
}
static unsigned readiness_terminal_queries;
static int readiness_stop_code;
static long readiness_terminal_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS);
        *(struct user_pt_regs *)((struct iovec *)data)->iov_base=readiness_before_call;
    } else if (request==PTRACE_GET_SYSCALL_INFO) {
        assert(find_thread(pid)->phase==EPOLL_CALL);
        *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_NONE};
    } else {
        assert(request==PTRACE_GETSIGINFO && !address);
        ++readiness_terminal_queries;
        *(siginfo_t *)data=(siginfo_t){.si_signo=SIGTRAP,.si_code=readiness_stop_code};
    }
    return 0;
}
static void readiness_terminal_replacement(void) {
    struct readiness_owner owner={.native_call={.number=SYS_epoll_pwait}};
    struct thread t={.pid=123,.phase=EPOLL_CALL,.readiness=&owner};
    readiness_before_call=(struct user_pt_regs){.pc=abi.task_return};
    readiness_before_call.regs[8]=SYS_epoll_pwait;
    readiness_terminal_queries=0; readiness_stop_code=SIGTRAP|(PTRACE_EVENT_EXIT<<8);
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_terminal_trace;
    assert(readiness_native_event(&t,((SIGTRAP|0x80)<<8)|0x7f));
    assert(readiness_terminal_queries==1 && t.resume_lost && t.readiness==&owner);
    assert(!t.terminal_stop && !owner.done && !owner.finishing);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    puts("PASS readiness terminal replacement: missing syscall snapshot retains exact exit cleanup");
}
static void readiness_return_replacement(void) {
    struct readiness_owner owner={.native_call.number=SYS_ppoll,.wait.blocking=1};
    struct thread t={.pid=123,.phase=EPOLL_WAIT,.readiness=&owner,.kernel_stopped=1,.io.socket_waking=1};
    int status=((SIGTRAP|0x80)<<8)|0x7f;
    readiness_before_call=(struct user_pt_regs){.pc=abi.task_return^4};
    readiness_before_call.regs[8]=SYS_ppoll;
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_terminal_trace;
    readiness_terminal_queries=0; readiness_stop_code=SIGTRAP|(PTRACE_EVENT_EXIT<<8);
    assert(readiness_native_event(&t,status));
    assert(readiness_terminal_queries==1 && t.resume_lost && t.kernel_stopped && t.phase==EPOLL_WAIT);
    assert(t.readiness==&owner && !owner.done && !owner.finishing && t.io.socket_waking);
    assert(!lost_stop_event(&t,PTRACE_EVENT_EXIT));

    /* Identical registers at a live syscall stop are still a protocol error. */
    int output[2]; assert(!pipe2(output,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(output[0]); assert(dup2(output[1],STDERR_FILENO)==STDERR_FILENO); close(output[1]);
        t.resume_lost=0; readiness_stop_code=SIGTRAP|0x80;
        readiness_native_event(&t,status);
        _exit(92);
    }
    close(output[1]);
    int result; assert(waitpid(child,&result,0)==child && WIFEXITED(result) && WEXITSTATUS(result)==125);
    char report[1024]={0}; assert(read(output[0],report,sizeof(report)-1)>0); close(output[0]);
    assert(strstr(report,"readiness stop") && strstr(report,"supervisor failure"));
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    puts("PASS readiness return: displaced ppoll result retains exit ownership, live PC mismatch fails");
}
static void readiness_signal_return(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct thread t={.pid=123,.ready=1,.born=1,.initial_stop=1,.phase=IDLE,
        .resources={.files=files}};
    assert(task_action_borrowable(&t,NULL));
    struct svc_pool_mapping pool={0};
    t.memory_op.svc_pool=&pool;
    assert(!task_action_borrowable(&t,NULL));
    t.memory_op.svc_pool=NULL;
    /* A native waiter owns its syscall exit, but no descriptor turn. */
    t.phase=NATIVE_WAIT;
    assert(task_action_borrowable(&t,NULL));
    t.kernel_stopped=1; assert(!task_action_borrowable(&t,NULL));
    t.kernel_stopped=0;
    const enum phase parked[]={WATCH_READ,IPC_WAITING,SOCKET_WAITING,FILE_WAITING,
        CONTROL_WAITING,CLOSE_WAITING,EPOLL_WAIT};
    for (unsigned i=0;i<sizeof(parked)/sizeof(*parked);++i) {
        t.phase=parked[i];
        assert(task_parked(&t) && freezer_parked(&t) && task_action_borrowable(&t,NULL));
        t.signals.return_pending=1;
        assert(!task_action_borrowable(&t,NULL));
        t.signals.return_pending=0;
        t.interrupt_pending=1;
        assert(!task_action_borrowable(&t,NULL));
        t.interrupt_pending=0;
    }
    const enum phase entering[]={FILE_WAIT_ENTRY,FILE_INTERRUPTING,CONTROL_WAIT_ENTRY,
        CLOSE_WAIT_ENTRY,WAIT_CANCEL_EXIT,DEBUG_PARK_EXIT};
    for (unsigned i=0;i<sizeof(entering)/sizeof(*entering);++i) {
        t.phase=entering[i];
        assert(!task_parked(&t) && !task_action_borrowable(&t,NULL));
    }
    t.phase=IDLE;
    t.signals.return_pending=1;
    assert(!task_action_borrowable(&t,NULL));
    struct task_action owner={.loan_table=files};
    for (unsigned mode=0;mode<3;++mode) {
        owner.requester=mode==1 ? &t : NULL;
        owner.retirement.task=mode==2 ? t.pid : 0;
        int alive=0,stopped=7;
        assert(!loan_borrow(&owner,&t,&alive,&stopped) && alive && stopped==7);
    }
    /* Even a queued carrier must not rewrite an atomic wait's pending mask. */
    siginfo_t signal={.si_signo=SIGUSR2,.si_code=SI_USER};
    assert(!md_signal_delivery_hold(&t.signals.delivery,&signal));
    t.ready=0; t.kernel_stopped=1;
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_entry_trace;
    readiness_entry_reads=readiness_entry_resumes=0;
    resume(t.pid,0);
    assert(readiness_entry_resumes==1 && !readiness_entry_reads && !t.kernel_stopped);
    assert(t.signals.return_pending && !t.signals.delivery.active
        && md_signal_delivery_pending(&t.signals.delivery));
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    md_signal_delivery_clear(&t.signals.delivery); md_fd_origins_release(files);
    puts("PASS readiness signal return: no borrowed FD action or carrier before next kernel entry");
}
static void retained_continuation_custody(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct thread t={.pid=123,.ready=1,.born=1,.initial_stop=1,.phase=IDLE,
        .resources={.files=files}};
    struct task_action owner={.loan_table=files};
    struct md_pending_list registrations={0};
    const enum phase phases[]={IDLE,EPOLL_WAIT,PROCESS_OBSERVING};
    for (unsigned phase=0;phase<sizeof(phases)/sizeof(*phases);++phase)
        for (unsigned state=0;state<4;++state) for (unsigned mode=0;mode<3;++mode) {
            t.phase=phases[phase];
            if (!state) robust_enqueue(&registrations,&t,ROBUST_REGISTERING);
            else t.robust.stage=state==1 ? ROBUST_CLEANUP : state==2 ? ROBUST_COMPLETED : ROBUST_REPLAY;
            owner.requester=mode==1 ? &t : NULL;
            owner.retirement.task=mode==2 ? t.pid : 0;
            for (int stopped=0;stopped<2;++stopped) {
                t.kernel_stopped=stopped;
                assert(!task_action_borrowable(&t,owner.requester));
                int alive=0,boundary=7;
                assert(!loan_borrow(&owner,&t,&alive,&boundary) && alive && boundary==7);
                assert(task_action_native_borrow(&owner,&t,&boundary)==-EBUSY && boundary==7);
                assert(!owner.broker_borrowed && t.kernel_stopped==stopped);
            }
            /* A resource becoming ready cannot replace the held lifecycle
             * stop with the preceding selector continuation either. */
            t.descriptors.selector_exit=456; t.kernel_stopped=1;
            thread_index[t.pid%THREAD_BUCKETS]=&t;
            assert(!task_completion_available(t.pid));
            assert(!task_continuation_available(&t));
            retry_wait(&t,RETRY_TASK_ACTION);
            retry_dispatch(0);
            assert(t.descriptors.selector_exit==456 && !t.resume_lost && retained_task_held(&t));
            assert(t.retries[0].mask==RETRY_TASK_ACTION && t.retries[0].node.list);
            retry_clear(&t,RETRY_TASK_ACTION);
            thread_index[t.pid%THREAD_BUCKETS]=NULL;
            md_pending_cancel(&t.robust.wait);
        }
    t.robust.stage=ROBUST_IDLE;
    assert(task_continuation_available(&t));
    struct retained_memory memory={0}; t.memory_actor=&memory;
    for (unsigned cleaning=0;cleaning<3;++cleaning) {
        t.kernel_stopped=0;
        struct md_pending_node pending={0};
        if (!cleaning) md_pending_append(&memory.pending,&pending);
        memory.cleaning=cleaning;
        assert(retained_cleanup_pending(&t));
        assert(!task_action_borrowable(&t,NULL));
        int boundary=7;
        assert(task_action_native_borrow(&owner,&t,&boundary)==-EBUSY && boundary==7);
        /* The peer's cleanup does not own this task's ordinary continuation. */
        assert(task_continuation_available(&t));
        /* A mapping already holding this boundary must still retire its FD
         * before releasing the outer barrier to the peer's cleanup. */
        t.kernel_stopped=1; t.action=&owner;
        assert(task_action_borrowable(&t,NULL));
        assert(!task_action_native_borrow(&owner,&t,&boundary) && boundary==1);
        t.action=NULL;
        md_pending_cancel(&pending);
    }
    t.memory_actor=NULL;
    md_fd_origins_release(files);
    puts("PASS retained continuation custody: registration, terminal cleanup and replay exclude every borrowed actor role");
}
static void resident_file_waiter_custody(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_order preceding={0};
    assert(md_fd_order_begin(files,&preceding,NULL)==1 && !md_fd_order_start(&preceding));
    struct md_entry_channel channel={0};
    struct thread t={.pid=123,.ready=1,.born=1,.initial_stop=1,.phase=MEMORY_WAIT,
        .resources={.files=files},.entry={.control=&channel}};
    struct readiness_owner readiness={0}; t.readiness=&readiness;
    struct filter_install install={0}; t.seccomp.install=&install;
    struct md_fd_order *turns[]={&t.descriptors.order,&t.proc.lookup,&t.memory_op.files,
        &t.metadata.files,&t.fs.descriptor_order,&t.fs.returned.files,&t.proc.delivery.install.files,&readiness.files,
        &install.files};
    for (unsigned i=0;i<sizeof(turns)/sizeof(*turns);++i) {
        assert(!md_fd_order_begin(files,turns[i],NULL));
        assert(task_files_queued(&t) && task_action_borrowable(&t,NULL));
        t.entry.effect=entry_watch_ready; assert(!task_action_borrowable(&t,NULL)); t.entry.effect=NULL;
        t.entry.stop.resume=entry_restart_stopped; assert(!task_action_borrowable(&t,NULL)); t.entry.stop.resume=NULL;
        t.entry.control=NULL; assert(!task_action_borrowable(&t,NULL));
        t.kernel_stopped=1; assert(task_action_borrowable(&t,NULL));
        t.kernel_stopped=0; t.entry.control=&channel;
        assert(!md_fd_order_cancel(turns[i]));
    }
    assert(!task_action_borrowable(&t,NULL));
    assert(!md_fd_order_complete(&preceding)); md_fd_origins_release(files);
    puts("PASS resident file waiters: queued ownership admits exact borrowed continuation across descriptor, memory, metadata, transfer and readiness owners");
}
static unsigned readiness_interrupted_step;
static long readiness_interrupted_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    struct thread *t=find_thread(pid); assert(t);
    switch (readiness_interrupted_step++) {
    case 0:
        assert(request==PTRACE_GETREGSET && (uintptr_t)address==NT_PRSTATUS);
        assert(((struct iovec *)data)->iov_len==sizeof(long));
        *(long *)((struct iovec *)data)->iov_base=-514;
        break;
    case 1: {
        assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_PRSTATUS);
        struct user_pt_regs expected=t->execution.registers; expected.regs[0]=(uint64_t)-EINTR;
        assert(!memcmp(((struct iovec *)data)->iov_base,&expected,sizeof(expected)));
        assert(t->signals.return_pending && !t->readiness);
        break;
    }
    case 2:
        assert(request==PTRACE_SYSCALL && !address && !data);
        assert(t->signals.return_pending && t->phase==IDLE && !t->signals.shielded);
        break;
    default: assert(!"unexpected mask change or injected call after interrupted wait");
    }
    return 0;
}
static void readiness_parked_signal_return(void) {
    struct thread t={.pid=123,.phase=SOCKET_WAITING,.kernel_stopped=1,
        .memory=md_memory_new(),.readiness=calloc(1,sizeof(struct readiness_owner))};
    assert(t.memory && t.readiness);
    t.execution.registers=(struct user_pt_regs){.pc=0x1004,.regs={7,0x2000,3,4000,0,8}};
    t.execution.registers.regs[8]=SYS_epoll_pwait;
    execution_capture(&t,&t.execution.registers);
    readiness_interrupted_step=0;
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_interrupted_trace;
    socket_wait_complete(&t);
    assert(readiness_interrupted_step==3 && !t.kernel_stopped && t.signals.return_pending);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    md_memory_release(t.memory);
    puts("PASS readiness parked signal return: original EINTR, no mask rewrite and deferred cleanup");
}
static long readiness_cancel_error;
static long readiness_cancel_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    switch (readiness_cancel_step++) {
    case 0: {
        assert(request==PTRACE_GET_SYSCALL_INFO);
        struct ptrace_syscall_info *info=data;
        *info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
            .instruction_pointer=abi.task_return,.entry={.nr=SYS_epoll_pwait}};
        break;
    }
    case 1: {
        assert(request==PTRACE_GETREGSET && (uintptr_t)address==NT_PRSTATUS);
        *(struct user_pt_regs *)((struct iovec *)data)->iov_base=(struct user_pt_regs){.pc=abi.task_return};
        break;
    }
    case 2: {
        assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_PRSTATUS);
        struct user_pt_regs *regs=((struct iovec *)data)->iov_base;
        assert(regs->pc==abi.task_return && regs->regs[8]==SYS_gettid);
        break;
    }
    case 3:
        assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_ARM_SYSTEM_CALL
            && *(int *)((struct iovec *)data)->iov_base==SYS_gettid);
        break;
    case 4:
        assert(request==PTRACE_SYSCALL && !address && !data);
        break;
    case 5:
        assert(request==PTRACE_GET_SYSCALL_INFO);
        *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT};
        break;
    case 6:
        assert(request==PTRACE_SETREGSET && (uintptr_t)address==NT_PRSTATUS);
        assert((long)((struct user_pt_regs *)((struct iovec *)data)->iov_base)->regs[0]==readiness_cancel_error);
        break;
    case 7:
        assert(request==PTRACE_CONT && !address && !data);
        break;
    default: assert(!"unexpected readiness cancellation request");
    }
    return 0;
}
static void readiness_cancel_entry(void) {
    uintptr_t saved_return=abi.task_return;
    abi.task_return=0x1004;
    struct readiness_owner owner={.evicting=&owner.loans[0],.native_call={.number=SYS_epoll_pwait}};
    struct thread t={.pid=123,.phase=EPOLL_CALL,.kernel_stopped=1,.readiness=&owner};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=readiness_cancel_trace;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    int status=((SIGTRAP|0x80)<<8)|0x7f;
    assert(readiness_native_event(&t,status));
    assert(t.phase==WAIT_CANCEL_EXIT && t.execution.wait_resume==EPOLL_CALL && !owner.parked);
    assert(readiness_cancel_step==5);
    uint64_t events;
    assert(read(fd_ready,&events,sizeof(events))==-1 && errno==EAGAIN);
    /* A pending signal/interrupt cannot publish a still-entering wait. */
    assert(!readiness_native_event(&t,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f));
    assert(!owner.parked && readiness_cancel_step==5);
    t.kernel_stopped=1;
    assert(readiness_native_event(&t,status));
    assert(owner.parked && t.phase==DISPATCHING && t.execution.wait_resume==IDLE && readiness_cancel_step==6);
    assert(read(fd_ready,&events,sizeof(events))==sizeof(events) && events==1);
    /* A failed observer registration has the same entry/exit fence, but
     * returns its error instead of parking for another file-table owner. */
    int previous_socket_events=socket_events;
    socket_events=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(socket_events>=0);
    struct md_control_epoll *queue=md_control_epoll_new(); assert(queue);
    assert(md_control_epoll_admit_begin(queue)==1 && !md_control_epoll_admit_finish(queue,1));
    owner=(struct readiness_owner){.native_call={.number=SYS_epoll_pwait},.wait={.blocking=1},
        .queue=md_control_epoll_object(queue)};
    t.phase=EPOLL_CALL; t.kernel_stopped=1; readiness_cancel_step=0;
    assert(readiness_native_event(&t,status));
    assert(t.phase==WAIT_CANCEL_EXIT && t.execution.wait_resume==EPOLL_CALL && owner.finishing && !owner.done);
    readiness_cancel_error=owner.finish_result; assert(readiness_cancel_error<0);
    assert(readiness_cancel_step==5 && !owner.parked);
    assert(read(fd_ready,&events,sizeof(events))==-1 && errno==EAGAIN);
    t.kernel_stopped=1;
    assert(readiness_native_event(&t,status));
    assert(owner.done && !owner.parked && t.phase==DISPATCHING && t.execution.wait_resume==IDLE);
    assert(readiness_cancel_step==8);
    assert(read(fd_ready,&events,sizeof(events))==-1 && errno==EAGAIN);
    assert(!owner.wait.job.started);
    md_control_epoll_release(queue);
    close(socket_events); socket_events=previous_socket_events;
    close(fd_ready); fd_ready=-1;
    checkpoints.trace=checkpoint_native_trace;
    thread_index[t.pid%THREAD_BUCKETS]=NULL;
    abi.task_return=saved_return;
    puts("PASS epoll loan revocation: skipped entry drains before descriptor retirement or adapter reply");
}
static void readiness_revoke_during_resample(void) {
    int saved=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    struct task_action close_action={.number=35};
    struct readiness_owner owner={.wait.blocking=1,.native_call={.number=SYS_epoll_pwait}};
    struct readiness_loan *slot=&owner.loans[READINESS_NATIVE_QUEUE];
    slot->retirement=&close_action;
    struct thread t={.pid=123,.phase=EPOLL_WAIT,.kernel_stopped=1,.io.socket_waking=1,.readiness=&owner};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=wait_admitted_trace;
    wait_admitted_call=owner.native_call;
    assert(readiness_native_event(&t,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f));
    assert(t.phase==WAIT_CANCEL_EXIT && owner.resample && !owner.parked);
    /* Revocation wins this drain. Its restart must not leave the original
     * wake pending to override a later observer error. */
    readiness_revoke(&t,slot);
    assert(owner.evicting==slot && !owner.parked);
    t.kernel_stopped=1;
    assert(readiness_native_event(&t,((SIGTRAP|0x80)<<8)|0x7f));
    assert(owner.parked && !owner.resample && t.phase==DISPATCHING);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    close(fd_ready); fd_ready=saved;
    puts("PASS epoll loan revocation: cancellation consumes the wake before the next wait");
}
static unsigned readiness_pending_resumes;
static long readiness_pending_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    struct thread *t=find_thread(pid);
    if (request==PTRACE_GETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS);
        *(struct user_pt_regs *)((struct iovec *)data)->iov_base=(struct user_pt_regs){.pc=abi.task_return};
    } else if (request==PTRACE_GET_SYSCALL_INFO) {
        *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
            .instruction_pointer=abi.task_return,.entry={.nr=t->readiness->native_call.number}};
    } else if (request==PTRACE_SETREGSET) {
        assert(!t->readiness->io_waiting && !t->readiness->wait.job.started);
        if ((uintptr_t)address==NT_PRSTATUS)
            assert(((struct user_pt_regs *)((struct iovec *)data)->iov_base)->regs[8]==SYS_gettid);
        else {
            assert((uintptr_t)address==NT_ARM_SYSTEM_CALL);
            assert(*(int *)((struct iovec *)data)->iov_base==SYS_gettid);
        }
    } else {
        assert(request==PTRACE_SYSCALL && !address && !data);
        ++readiness_pending_resumes;
    }
    return 0;
}
static void readiness_pending_signal_cancel(void) {
    int previous=socket_events;
    socket_events=epoll_create1(EPOLL_CLOEXEC); assert(socket_events>=0);
    uintptr_t returned=abi.task_return; abi.task_return=0x1004;
    const long numbers[]={SYS_ppoll,SYS_epoll_pwait,SYS_epoll_pwait2};
    for (unsigned n=0;n<3;++n) for (unsigned shared=0;shared<2;++shared) {
        struct md_control_epoll *queue=md_control_epoll_new(); assert(queue);
        assert(md_control_epoll_admit_begin(queue)==1 && !md_control_epoll_admit_finish(queue,1));
        struct md_epoll_frame frame={.masked=1};
        struct readiness_owner owner={.native_call={.number=numbers[n]},.wait={.blocking=1},
            .queue=md_control_epoll_object(queue),.detached=&frame};
        struct thread t={.pid=123,.phase=EPOLL_CALL,.kernel_stopped=1,.readiness=&owner,
            .signals={.host=1,.host_blocked=1,.pending=md_signal_pending_new()}};
        assert(t.signals.pending);
        siginfo_t info={.si_signo=SIGSYS,.si_code=SI_USER};
        assert(md_signal_pending_put(t.signals.pending,shared ? MD_SIGNAL_SHARED : MD_SIGNAL_PRIVATE,&info)==1);
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=readiness_pending_trace;
        readiness_pending_resumes=0;
        assert(readiness_native_event(&t,((SIGTRAP|0x80)<<8)|0x7f));
        assert(owner.signal_ready && !owner.io_waiting && !owner.wait.job.started);
        assert(t.phase==WAIT_CANCEL_EXIT && t.execution.wait_resume==EPOLL_CALL);
        assert(t.signals.wait_view.active && !t.signals.host_blocked && readiness_pending_resumes==1);
        struct md_signal_pending_value pending;
        assert(md_signal_pending_peek(t.signals.pending,&pending));
        socket_events_ready();
        md_signal_pending_release(t.signals.pending); md_control_epoll_release(queue);
    }
    checkpoints.trace=checkpoint_native_trace; thread_index[123%THREAD_BUCKETS]=NULL;
    abi.task_return=returned; close(socket_events); socket_events=previous;
    puts("PASS readiness signal cancellation: private/shared pending signals retire observers before leaving entry");
}
static long duplicate_reply;
static long duplicate_return_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS);
    struct user_pt_regs *regs=((struct iovec *)data)->iov_base;
    assert((long)regs->regs[0]==duplicate_reply);
    errno=ESRCH; return -1;
}
static void duplicate_retirement_order(void) {
    for (unsigned owned=0;owned<2;++owned) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_observation view;
        assert(!md_fd_origins_observe(files,5,&view));
        struct thread t={.pid=123,.descriptors.job=MD_FD_DUPLICATE_BEGIN};
        t.resources.files=files; t.execution.request.args[0]=5; t.execution.request.nr=SYS_dup3;
        t.descriptors.request=(struct supervisor_control_request){.command=MD_FD_DUPLICATE_BEGIN};
        if (!owned) {
            t.execution.request.nr=SYS_pidfd_getfd;
            t.descriptors.foreign=calloc(1,sizeof(*t.descriptors.foreign));
            assert(t.descriptors.foreign);
            t.descriptors.foreign->generation=view.generation;
        }
        assert(md_fd_order_begin(files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        assert(!md_fd_origins_validate(&t.descriptors.order,view.generation));
        assert(!md_fd_origins_close_range(files,10,10,0));
        assert(md_fd_origins_validate(&t.descriptors.order,view.generation)==-EAGAIN);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=duplicate_return_trace;
        duplicate_reply=owned ? 0 : -EAGAIN;
        if (owned) fd_loan_closed(&t,0);
        else fd_start(&t);
        checkpoints.trace=checkpoint_native_trace;
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
        assert(t.resume_lost && !t.retries[0].mask && !t.retries[1].mask);
        if (owned) {
            assert(t.descriptors.job==MD_FD_DUPLICATE_BEGIN);
            assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
            assert(!md_fd_order_complete(&t.descriptors.order));
        } else assert(!t.descriptors.job && !t.descriptors.order.table && !t.descriptors.foreign);
        md_fd_origins_release(files);
    }
    puts("PASS duplicate admission: foreign generation retries, owned loan retirement retains its table turn");
}
static long no_trace(int request,pid_t pid,void *address,void *data) {
    (void)request; (void)pid; (void)address; (void)data;
    assert(!"deferring a repair must not stop unrelated tasks"); return -1;
}
static void orphan_loan_retirement(void) {
    assert(!threads && !loan_retirements && !task_action_calls);
    int previous_fd_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    checkpoints.trace=no_trace;
    for (unsigned copied=0;copied<2;++copied) for (unsigned ended=0;ended<2;++ended) {
        if (!copied && !ended) continue;
        struct md_fd_origins *home=md_fd_origins_new(); assert(home);
        struct md_fd_loan *loan=md_fd_loan_new(home); assert(loan);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(home,NULL,FD_CLOEXEC,&update));
        assert(!md_fd_origins_prepare_loan(&update,loan));
        md_fd_origins_finish(&update,14);
        struct md_fd_origins *files=copied ? md_fd_origins_fork(home,0) : home;
        assert(files);
        if (ended) md_fd_loan_end(loan);
        struct task_action parent_retirement={.loan=loan,.loan_table=home,.number=14};
        struct readiness_owner parent_wait={.loans={{.retirement=&parent_retirement}}};
        struct thread parent_task={.pid=122,.phase=EPOLL_WAIT,.readiness=&parent_wait};
        parent_task.resources.files=home;
        if (copied && !ended) threads=&parent_task;
        struct thread t={.pid=123}; t.resources.files=files;
        t.descriptors.call=(struct seccomp_data){.nr=SYS_close,.args={14}};
        assert(md_fd_order_begin(files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        assert(!fd_loans_ready(&t));
        struct task_action *action=t.action;
        assert(action && loan_retirements==action && task_action_calls==1);
        assert(action->loan==loan && action->loan_table==files && action->number==14);
        assert(action->loan_turn==&t.descriptors.order && action->complete==fd_loan_closed);
        assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
        assert(!parent_wait.evicting && parent_wait.loans[0].retirement==&parent_retirement);
        assert(!md_fd_origins_close_range(files,14,14,0));
        t.action=NULL; task_action_release(action);
        assert(fd_loans_ready(&t));
        assert(!md_fd_order_complete(&t.descriptors.order));
        if (copied) {
            struct md_fd_order parent={0}; int number=-1;
            assert(md_fd_order_begin(home,&parent,NULL)==1 && !md_fd_order_start(&parent));
            assert(md_fd_origins_loan_matches(&parent,14,loan)==1);
            assert(md_fd_origins_loan_next(&parent,&number)==(int)ended);
            assert(!md_fd_order_complete(&parent));
            md_fd_origins_release(files);
        }
        md_fd_loan_end(loan); md_fd_loan_release(loan); md_fd_origins_release(home);
        threads=NULL;
        assert(!loan_retirements && !task_action_calls);
    }
    checkpoints.trace=checkpoint_native_trace;
    close(fd_ready); fd_ready=previous_fd_ready;
    puts("PASS orphan loan retirement: expired and fork-copied slots retain table order without revoking the parent");
}
static void readiness_loan_cancellation(int replace) {
    assert(!threads && !loan_retirements && !task_action_calls);
    int saved=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    for (unsigned index=0;index<READINESS_QUEUES;++index) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct readiness_owner *o=calloc(1,sizeof(*o)); assert(o);
        struct readiness_loan *slot=&o->loans[index];
        assert(!loan_reserve(files,&slot->retirement));
        struct task_action *close_action=slot->retirement;
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
        assert(!md_fd_origins_prepare_loan(&update,close_action->loan));
        md_fd_origins_finish(&update,14); close_action->number=14;
        struct md_entry_channel channel={0};
        struct thread waiter={.pid=123,.resources.files=files,.readiness=o,.phase=EPOLL_CALL,
            .entry={.control=&channel,.execution=&channel}};
        struct thread mutator={.pid=124,.resources.files=files};
        threads=&waiter; thread_index[waiter.pid%THREAD_BUCKETS]=&waiter;
        mutator.descriptors.call=(struct seccomp_data){.nr=SYS_close,.args={14}};
        assert(md_fd_order_begin(files,&mutator.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&mutator.descriptors.order));
        o->delivery_waiting=replace;
        assert(!fd_loans_ready(&mutator));
        assert(o->evicting && o->parked==replace);
        if (replace) {
            /* The interrupted operation ends before the close receipt. Even
             * reuse of the task slot and TID cannot designate the new wait. */
            readiness_release(&waiter);
            waiter.readiness=o=calloc(1,sizeof(*o)); assert(o);
            o->parked=o->finishing=1; o->finish_result=1;
        }
        fd_discard(&mutator);
        assert(!mutator.action && !mutator.descriptors.order.table);
        if (!replace) {
            /* The entry stop still belongs to the waiter. The thread that
             * requested eviction has exited before that stop was drained. */
            task_action_schedule();
            assert(!task_action_execution && !waiter.entry.effect);
            readiness_evict_park(&waiter,1,1);
        }
        assert(loan_retirements==close_action && task_action_calls==1);
        assert(!md_fd_origins_close_range(files,14,14,0));
        debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=MD_EPOLL_DONE+1;
        debug_stop_reply=&channel;
        task_action_schedule();
        assert(!loan_retirements && !task_action_calls && !md_fd_origins_has_loans(files));
        if (replace) {
            assert(debug_stop_reply==&channel && o->parked && !o->done);
            debug_stop_reply=NULL;
            readiness_release(&waiter);
        } else {
            assert(!debug_stop_reply && o->done && !o->parked && !o->evicting);
            assert(buffer_result_finish(&waiter,0,1)==1 && !waiter.readiness);
        }
        thread_index[waiter.pid%THREAD_BUCKETS]=NULL; threads=NULL;
        md_fd_origins_release(files);
    }
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    close(fd_ready); fd_ready=saved;
    puts(replace ? "PASS readiness retirement: no receipt crosses waiter replacement" :
        "PASS readiness retirement: requester exit cannot strand the parked result");
}
static void readiness_loan_handoff(void) {
    int saved=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    for (unsigned index=0;index<READINESS_QUEUES;++index) {
        assert(!threads && !loan_retirements && !task_action_calls);
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct readiness_owner *o=calloc(1,sizeof(*o)); assert(o);
        struct readiness_loan *live=&o->loans[index];
        struct readiness_loan *next=&o->loans[1-index];
        assert(!loan_reserve(files,&live->retirement));
        assert(!loan_reserve(files,&next->retirement));
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
        assert(!md_fd_origins_prepare_loan(&update,live->retirement->loan));
        md_fd_origins_finish(&update,14); live->retirement->number=14;
        struct md_entry_channel channel={0};
        struct thread waiter={.pid=123,.resources.files=files,.readiness=o,.phase=DISPATCHING};
        struct thread mutator={.pid=124,.resources.files=files,.entry.control=&channel};
        threads=&waiter;
        mutator.descriptors.call=(struct seccomp_data){.nr=SYS_close,.args={14}};
        assert(md_fd_order_begin(files,&mutator.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&mutator.descriptors.order));
        /* Task and native queues are admitted independently. While the
         * second installation is queued, no kernel wait is using the first. */
        o->lending=1-index; o->loan_stage=READINESS_LOAN_REPLY;
        assert(!md_fd_install_begin(&next->delivery,files,fd_ready,1,fd_ready,NULL,O_CLOEXEC,NULL));
        assert(!md_fd_install_loan(&next->delivery,next->retirement->loan));
        assert(md_fd_order_state(&next->delivery.files)==MD_RESOURCE_ORDER_QUEUED);
        assert(!fd_loans_ready(&mutator));
        task_action_schedule();
        assert(mutator.entry.effect==loan_entry_complete && channel.native.number==SYS_close);
        assert(channel.native.args[0]==14 && !live->retirement && !o->evicting);
        assert(loan_requested(o) && next->retirement && !o->parked);
        channel.native.result=0; atomic_store(&channel.native.state,MD_NATIVE_DONE);
        fd_discard(&mutator);
        assert(md_fd_order_state(&next->delivery.files)==MD_RESOURCE_ORDER_READY);
        readiness_release(&waiter);
        task_action_schedule();
        assert(!loan_retirements && !task_action_calls && !md_fd_origins_has_loans(files));
        threads=NULL; md_fd_origins_release(files);
    }
    close(fd_ready); fd_ready=saved;
    puts("PASS readiness retirement: one queue installation cannot block release of the other");
}
static void readiness_inbox_order(void) {
    int saved=bootstrap_inbox_required;
    for (int inbox=0;inbox<2;++inbox) for (int cancel=0;cancel<=inbox;++cancel) {
        bootstrap_inbox_required=inbox;
        struct md_entry_channel channel={0};
        struct readiness_owner *o=calloc(1,sizeof(*o)); assert(o);
        struct thread t={.pid=123,.phase=DISPATCHING,.memory=md_memory_new(),.readiness=o,
            .resources.files=md_fd_origins_new(),.entry={.control=&channel,.execution=&channel}};
        assert(t.memory && t.resources.files);
        assert(!md_memory_buffers_prepare(t.memory,1,sizeof(struct md_epoll_frame),0,0));
        assert(!md_buffers_take(md_memory_buffers(t.memory),&t.fs.buffer));
        struct md_fd_order replacing={0},next={0};
        assert(md_fd_order_begin(t.resources.files,&replacing,NULL)==1 && !md_fd_order_start(&replacing));
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=MD_EPOLL_LOAN;
        readiness_request_loan(&t);
        /* An inbox opens its socket before issuing the notification. ADDFD
         * needs no local slot and can submit while a dup3 still owns the turn. */
        assert((debug_stop_reply!=NULL)==inbox);
        assert(!md_fd_order_begin(t.resources.files,&next,NULL));
        if (cancel) {
            retry_clear(&t,RETRY_READINESS);
            readiness_release(&t);
        }
        assert(!md_fd_order_complete(&replacing));
        if (inbox && !cancel) {
            readiness_start(&t);
            assert(!debug_stop_reply && md_fd_order_state(&next)==MD_RESOURCE_ORDER_QUEUED);
        }
        readiness_release(&t);
        assert(!md_fd_order_start(&next) && !md_fd_order_complete(&next));
        assert(!md_buffer_release(&t.fs.buffer));
        md_memory_release(t.memory); md_fd_origins_release(t.resources.files);
        debug_stop_reply=NULL;
    }
    bootstrap_inbox_required=saved;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS readiness loan: inbox waits for slot replacement, cancellation releases the turn, ADDFD remains direct");
}
static unsigned resident_loan_completions;
static void resident_loan_complete(struct thread *t,long result) {
    assert(!result && !t->action && !t->entry.effect);
    ++resident_loan_completions;
}
static void resident_loan_retirement(void) {
    int previous_fd_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    checkpoints.trace=no_trace;
    const long results[]={0,-EINTR,-EIO,-EBADF,-EPERM,-EACCES,-ENOSYS};
    for (unsigned borrowed=0;borrowed<2;++borrowed)
    for (unsigned i=0;i<sizeof(results)/sizeof(*results);++i) {
        assert(!threads && !loan_retirements && !task_action_calls);
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
        assert(!md_fd_origins_prepare_loan(&update,loan)); md_fd_origins_finish(&update,14);
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.tgid=123,.entry={.control=&channel}};
        t.resources.files=files; thread_index[t.pid%THREAD_BUCKETS]=&t;
        struct task_action *owner=calloc(1,sizeof(*owner)); assert(owner);
        owner->loan=loan; owner->loan_table=md_fd_origins_pin(files); owner->number=14;
        struct md_fd_order turn={0};
        if (borrowed) assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
        resident_loan_completions=0;
        loan_retire(owner,&t,borrowed ? &turn : NULL,resident_loan_complete);
        task_action_schedule();
        assert(owner->resident && t.entry.effect==loan_entry_complete && !task_action_execution);
        assert(channel.native.number==SYS_close && channel.native.args[0]==14);
        task_action_schedule(); assert(owner->resident && !resident_loan_completions);
        /* Withdrawn plans are retried under the same turn, not committed as
         * close(-EINTR), which would retire a kernel descriptor. */
        channel.call.reserved=MD_ENTRY_EFFECT_DONE; channel.native.result=-EINTR;
        atomic_store(&channel.native.state,MD_NATIVE_CANCELLED);
        entry_control(t.pid,&channel);
        assert(owner->resident && atomic_load(&channel.native.state)==MD_NATIVE_READY);
        assert(md_fd_origins_loan_matches(borrowed ? &turn : &owner->files,14,loan)==1);
        channel.native.result=results[i]; atomic_store(&channel.native.state,MD_NATIVE_DONE);
        entry_control(t.pid,&channel);
        if (i>=4) {
            assert(owner->resident && channel.native.number==SYS_close_range
                && channel.native.args[0]==14 && channel.native.args[1]==14 && !channel.native.args[2]);
            channel.native.result=0; atomic_store(&channel.native.state,MD_NATIVE_DONE);
            entry_control(t.pid,&channel);
        }
        assert(resident_loan_completions==1 && !t.action && !loan_retirements && !task_action_calls);
        if (!borrowed) assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
        int remaining=-1;
        assert(!md_fd_origins_loan_next(&turn,&remaining) && remaining==-1);
        assert(!md_fd_order_complete(&turn));
        thread_index[t.pid%THREAD_BUCKETS]=NULL; md_fd_origins_release(files);
    }
    checkpoints.trace=checkpoint_native_trace;
    close(fd_ready); fd_ready=previous_fd_ready;
    puts("PASS resident loan retirement: shared turn, cancellation, EINTR, EBADF and close_range fallback without ptrace");
}
static void resident_loan_abandonment(void) {
    int previous_fd_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    struct md_interception_abi saved=abi;
    abi.native_begin=0x1000; abi.native_call=0x1004; abi.native_end=0x1010;
    const struct { unsigned state; uintptr_t pc; long value; int remaining; } cases[]={
        {MD_NATIVE_READY,0,0,1}, {MD_NATIVE_CANCELLED,0,0,1},
        {MD_NATIVE_DONE,0,0,0}, {MD_NATIVE_DONE,0,-EINTR,0},
        {MD_NATIVE_RUNNING,0,0,-ESTALE}, {MD_NATIVE_UNKNOWN,0,0,-ESTALE},
        {MD_NATIVE_RUNNING,abi.native_call,14,1},
        {MD_NATIVE_RUNNING,abi.native_call+4,-EINTR,0},
        {MD_NATIVE_RUNNING,abi.native_end+4,14,-ESTALE}
    };
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        checkpoints.trace=no_trace;
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
        assert(!md_fd_origins_prepare_loan(&update,loan)); md_fd_origins_finish(&update,14);
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.entry={.control=&channel}}; t.resources.files=files;
        struct task_action *owner=calloc(1,sizeof(*owner)); assert(owner);
        owner->loan=loan; owner->loan_table=md_fd_origins_pin(files); owner->number=14;
        assert(md_fd_order_begin(files,&t.descriptors.order,NULL)==1 && !md_fd_order_start(&t.descriptors.order));
        loan_retire(owner,&t,&t.descriptors.order,resident_loan_complete); loan_start(owner);
        if (cases[i].state==MD_NATIVE_DONE) channel.native.result=cases[i].value;
        atomic_store(&channel.native.state,cases[i].state);
        if (cases[i].pc) {
            assert(!thread_index[t.pid%THREAD_BUCKETS]); thread_index[t.pid%THREAD_BUCKETS]=&t;
            t.kernel_stopped=t.terminal_stop=1; checkpoints.trace=continuation_trace;
            continuation_registers=(struct user_pt_regs){.pc=cases[i].pc,.regs={cases[i].value}};
        }
        fd_discard(&t);
        if (cases[i].pc) thread_index[t.pid%THREAD_BUCKETS]=NULL;
        assert(!t.action && !t.entry.effect && !owner->resident && !owner->loan_turn && !owner->requester);
        assert(!t.descriptors.order.table);
        struct md_fd_order turn={0};
        assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
        int remaining=md_fd_origins_loan_matches(&turn,14,loan);
        assert(remaining==cases[i].remaining);
        assert(!md_fd_order_complete(&turn)); task_action_release(owner);
        md_fd_origins_release(files);
        assert(!task_action_calls && !loan_retirements);
    }
    checkpoints.trace=checkpoint_native_trace; abi=saved;
    close(fd_ready); fd_ready=previous_fd_ready;
    puts("PASS resident loan cancellation: receipt before borrowed-turn release, withdrawn plans and uncertain effects never replayed");
}
struct retirement_receipt {
    struct md_fd_order original,successor;
    unsigned calls;
};
static void observe_retirement(void *context,int error) {
    struct retirement_receipt *r=context;
    assert(!error && !r->calls);
    ++r->calls;
    assert(md_fd_order_state(&r->original)==MD_RESOURCE_ORDER_RUNNING);
    assert(md_fd_order_state(&r->successor)==MD_RESOURCE_ORDER_QUEUED);
}
static void provisional_retirement_order(unsigned submit,unsigned exit_caller) {
    struct retirement_receipt r={0};
    struct md_fd_origins *home=md_fd_origins_new(); assert(home);
    struct md_fd_loan *loan=md_fd_loan_new(home); assert(loan);
    struct md_fd_channel *marker=NULL; assert(!md_fd_channel_new(&marker));
    struct md_fd_origin_update update;
    assert(md_fd_order_begin(home,&r.original,NULL)==1 && !md_fd_order_start(&r.original));
    assert(!md_fd_origins_prepare_channel(home,marker,0,&update));
    assert(!md_fd_origins_prepare_custody(&update,loan,&r.original)); md_fd_origins_finish(&update,14);
    assert(!md_fd_order_begin(home,&r.successor,NULL));

    struct thread caller={.pid=123,.resources.files=home,.signals.return_pending=1};
    struct thread peer={.pid=124,.resources.files=home,.signals.return_pending=1};
    struct md_fd_origins *copy=md_fd_origins_fork(home,0); assert(copy);
    struct thread replacement={.pid=caller.pid,.resources.files=copy,.next=&peer};
    struct md_broker_retirement request={.task=caller.pid,.number=14,.turn=&r.original,.loan=loan,
        .complete=observe_retirement,.context=&r};
    /* Same PID, same FD, even the same copied loan. Only the original table
     * counts: the surviving peer delays completion, the replacement cannot. */
    threads=&caller; caller.next=&peer;
    for (unsigned i=0;i<3;++i) {
        if (i==submit) assert(!broker_retire(&request));
        else if (i==exit_caller) { replacement.next=caller.next; threads=&replacement; }
        else threads->next=NULL;
        /* A lost close receipt cannot leave a kernel FD in a table that no
         * task still holds. The same-numbered slot in the copy is independent. */
        if (i==2 && submit!=2) assert(!md_fd_origins_abandon_range(home,14,14));
        task_action_schedule();
        assert(r.calls==(i==2) && task_action_calls==(i>=submit && i<2));
    }
    task_action_schedule();
    assert(r.calls==1 && !task_action_calls && !loan_retirements);
    assert(md_fd_order_state(&r.successor)==MD_RESOURCE_ORDER_QUEUED);
    assert(!md_fd_order_complete(&r.original));
    assert(md_fd_order_state(&r.successor)==MD_RESOURCE_ORDER_READY);
    assert(!md_fd_order_start(&r.successor) && !md_fd_order_complete(&r.successor));

    struct md_fd_order turn={0};
    assert(md_fd_order_begin(copy,&turn,NULL)==1 && !md_fd_order_start(&turn));
    assert(md_fd_origins_loan_matches(&turn,14,loan)==1);
    struct md_fd_loan *fresh=md_fd_loan_new(copy); assert(fresh);
    assert(!md_fd_origins_prepare_channel(copy,marker,0,&update));
    assert(!md_fd_origins_prepare_custody(&update,fresh,&turn)); md_fd_origins_finish(&update,14);
    request.turn=&turn;
    assert(broker_retire(&request)==-ESTALE && !task_action_calls && r.calls==1);
    assert(md_fd_origins_loan_matches(&turn,14,fresh)==1 && !md_fd_order_complete(&turn));
    threads=NULL; md_fd_channel_release(marker); md_fd_loan_release(fresh); md_fd_loan_release(loan);
    md_fd_origins_release(copy); md_fd_origins_release(home);
}
static void provisional_retirement_identity(void) {
    struct thread *saved=threads;
    int previous_fd_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    checkpoints.trace=no_trace;
    for (unsigned submit=0;submit<3;++submit) for (unsigned exit_caller=0;exit_caller<3;++exit_caller)
        if (submit!=exit_caller) provisional_retirement_order(submit,exit_caller);
    threads=saved;
    checkpoints.trace=checkpoint_native_trace;
    close(fd_ready); fd_ready=previous_fd_ready;
    puts("PASS provisional FD retirement: six admission/exit schedules, exact table and slot, one receipt before successor admission");
}
static void loan_pending_lifecycle(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
    struct md_fd_origin_update update;
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
    assert(!md_fd_origins_prepare_loan(&update,loan)); md_fd_origins_finish(&update,3);
    assert(!md_fd_origins_abandon_range(files,3,3));
    struct thread holder={.pid=123,.resources.files=files},peer={.pid=124,.resources.files=md_fd_origins_fork(files,1)};
    assert(peer.resources.files==files);
    struct task_action owner={.loan_table=files,.loan=loan,.number=3,.requester=&holder};
    struct md_task_quiesce **barriers[]={&task_action_barrier,&mapping_barrier,&memory_barrier,&policy_barrier,&retained_barrier};
    assert(!threads); threads=&holder;
    const int statuses[]={(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,
        (PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f};
    for (unsigned i=0;i<=sizeof(barriers)/sizeof(*barriers);++i) for (unsigned j=0;j<2;++j) {
        struct md_task_quiesce **q=i<sizeof(barriers)/sizeof(*barriers) ? barriers[i] : NULL;
        if (q) {
            assert(!*q); *q=md_task_quiesce_new(no_trace); assert(*q);
            assert(!md_task_quiesce_event(*q,0,holder.pid,statuses[j],NULL));
        } else { holder.robust.stage=ROBUST_CLEANUP; holder.robust.status=statuses[j]; }
        holder.next=&peer;
        assert(loan_close_needed(&owner,&turn)==-ESTALE);
        holder.next=NULL;
        assert(loan_close_needed(&owner,&turn)==(j ? -ESTALE : 0));
        if (q) { md_task_quiesce_destroy(*q); *q=NULL; }
        else holder.robust.stage=ROBUST_IDLE;
        assert(loan_close_needed(&owner,&turn)==-ESTALE);
    }
    threads=NULL; assert(!md_fd_order_complete(&turn));
    md_fd_loan_release(loan); md_fd_origins_release(peer.resources.files); md_fd_origins_release(files);
    puts("PASS temporary FD custody: deferred exit across barrier and robust owners, exec and surviving peers");
}
static void uncertain_loan_with_survivor(void) {
    int old_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    int number=fcntl(fd_ready,F_DUPFD_CLOEXEC,128); assert(number>=128);
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
    assert(!md_fd_origins_prepare_loan(&update,loan)); md_fd_origins_finish(&update,number);
    struct md_fd_order turn={0};
    assert(md_fd_order_begin(files,&turn,NULL)==1 && !md_fd_order_start(&turn));
    assert(!md_fd_origins_abandon_range(files,number,number));
    struct thread survivor={.pid=getpid(),.tgid=getpid(),.ready=1,.kernel_stopped=1,.resources.files=files};
    struct thread exiting={.pid=0x7ffffffe,.tgid=getpid(),.next=&survivor,.resources.files=md_fd_origins_fork(files,1)};
    exiting.robust.stage=ROBUST_CLEANUP; exiting.robust.status=(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f;
    assert(!threads && exiting.resources.files==files); threads=&exiting;
    assert(!md_fd_order_begin(files,&survivor.descriptors.order,NULL));
    struct task_action *owner=calloc(1,sizeof(*owner)); assert(owner);
    owner->loan=loan; owner->loan_table=md_fd_origins_pin(files); owner->number=number;
    resident_loan_completions=0;
    loan_retire(owner,&exiting,&turn,resident_loan_complete);
    assert(loan_verify_absence(owner,&survivor)==-ESTALE);
    assert(!close(number) && dup2(STDERR_FILENO,number)==number);
    assert(loan_verify_absence(owner,&survivor)==-ESTALE && fcntl(number,F_GETFD)>=0);
    struct thread unavailable={.pid=0x7fffffff,.resources.files=files};
    assert(loan_verify_absence(owner,&unavailable)<0 && md_fd_origins_loan_matches(&turn,number,loan)==-ESTALE);
    assert(!close(number));
    loan_start(owner);
    assert(resident_loan_completions==1 && !exiting.action && !task_action_execution);
    assert(!md_fd_origins_has_loans(files) && !md_fd_order_complete(&turn));
    assert(md_fd_order_state(&survivor.descriptors.order)==MD_RESOURCE_ORDER_READY);
    assert(!md_fd_order_cancel(&survivor.descriptors.order));
    threads=NULL; md_fd_origins_release(exiting.resources.files);
    md_fd_origins_release(files); close(fd_ready); fd_ready=old_ready;
    puts("PASS interrupted FD retirement: verified empty slot in surviving table, no close of reused FD");
}
static void queued_loan_retirement(int exported) {
    int previous_fd_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    checkpoints.trace=no_trace;
    for (unsigned copied=0;copied<(exported ? 1U : 2U);++copied) {
        struct md_fd_origins *home=md_fd_origins_new(); assert(home);
        struct md_fd_loan *loan=md_fd_loan_new(home); assert(loan);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare(home,NULL,FD_CLOEXEC,&update));
        assert(!md_fd_origins_prepare_loan(&update,loan)); md_fd_origins_finish(&update,14);
        struct thread t={.pid=123};
        t.resources.files=copied ? md_fd_origins_fork(home,0) : home; assert(t.resources.files);
        t.descriptors.call=(struct seccomp_data){.nr=SYS_close,.args={14}};
        assert(md_fd_order_begin(t.resources.files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        struct task_action *prior=calloc(1,sizeof(*prior)); assert(prior);
        prior->loan=loan; prior->loan_table=md_fd_origins_pin(home); prior->number=14;
        loan_retire(prior,NULL,NULL,NULL);
        if (exported) {
            /* The waiter left before its queue snapshot arrived. Even a
             * failed snapshot must now yield to the queued close. */
            int fd=dup(fd_ready); assert(fd>=0);
            struct md_task_helper_result result={.descriptor=-1,.value=-EIO};
            assert(!md_received_fds_append(&result.received,fd,NULL));
            t.descriptors.eviction.waiter=456;
            t.descriptors.eviction.number=14;
            loan_queue_exported(&t,result);
            assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
        } else assert(!fd_loans_ready(&t));
        if (copied) {
            assert(t.action && t.action!=prior && task_action_calls==2);
            assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
            struct task_action *local=t.action; t.action=NULL; task_action_release(local);
            md_fd_origins_release(t.resources.files);
        } else {
            assert(!t.action && task_action_calls==1);
            assert(md_fd_order_state(&prior->files)==MD_RESOURCE_ORDER_READY);
            assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_QUEUED);
            retry_clear(&t,RETRY_FD);
        }
        task_action_release(prior);
        if (md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_READY) assert(!md_fd_order_start(&t.descriptors.order));
        assert(!md_fd_order_complete(&t.descriptors.order));
        assert(!loan_retirements && !task_action_calls);
        md_fd_origins_release(home);
    }
    checkpoints.trace=checkpoint_native_trace;
    close(fd_ready); fd_ready=previous_fd_ready;
    puts("PASS queued loan retirement: same-table close wins, copied-table close remains independent");
}
static int fd_expected_resume, fd_resume_calls, fd_test_operation, fd_test_mode;
static long fd_resume_trace(int request,pid_t pid,void *address,void *data) {
    if (request!=fd_expected_resume || pid!=123 || address || data)
        fprintf(stderr,"FD resume op=%d mode=%d expected=%d actual=%d pid=%d address=%p data=%p\n",
            fd_test_operation,fd_test_mode,fd_expected_resume,request,pid,address,data);
    assert(request==fd_expected_resume && pid==123 && !address && !data);
    ++fd_resume_calls; return 0;
}
static unsigned signal_delivery_queries,signal_delivery_resumes;
static int signal_delivery_number;
static long signal_delivery_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GETSIGMASK) {
        assert(address==(void *)sizeof(uint64_t));
        *(uint64_t *)data=UINT64_C(1)<<(SIGUSR2-1);
        ++signal_delivery_queries; return 0;
    }
    assert(request==PTRACE_CONT && !address && data==(void *)(uintptr_t)signal_delivery_number);
    ++signal_delivery_resumes; return 0;
}
static void exclusive_signal_entry(void) {
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    for (unsigned reset=0;reset<2;++reset) for (unsigned sys=0;sys<2;++sys)
            for (unsigned blocked=0;blocked<2;++blocked) for (unsigned nodefer=0;nodefer<2;++nodefer) {
        struct thread t={.pid=123,.phase=IDLE,.kernel_stopped=1,.entered=1,.signals.host=1,
            .memory=md_memory_new(),.signals.actions=md_signal_actions_new()};
        assert(t.memory && t.signals.actions);
        signal_delivery_number=sys ? SIGSYS : SIGALRM;
        struct md_kernel_action action={.handler=0x1234,
            .mask=(UINT64_C(1)<<(SIGUSR2-1))|(blocked ? MD_SIGNAL_SYS_BIT : 0),
            .flags=(reset ? SA_RESETHAND : 0)|(nodefer ? SA_NODEFER : 0)};
        assert(!md_signal_actions_commit(t.signals.actions,signal_delivery_number,&action));
        assert(signal_frame_native(&t));
        t.signals.host_blocked=1; assert(!signal_frame_native(&t));
        t.signals.host_blocked=0; t.signals.wait_view.active=1;
        assert(!signal_frame_native(&t));
        t.signals.wait_view.active=0;
        t.signals.handler_mask=UINT64_MAX; t.signals.handler_mask_known=1;
        signal_delivery_queries=signal_delivery_resumes=0;
        checkpoints.trace=signal_delivery_trace; thread_index[t.pid%THREAD_BUCKETS]=&t;
        assert(signal_control_delivery(&t,signal_delivery_number,NULL));
        assert(signal_delivery_queries==1 && signal_delivery_resumes==1 && !t.signals.control
            && t.phase==IDLE && !t.kernel_stopped && t.signals.host_blocked==!!(blocked || (sys && !nodefer)));
        uint64_t saved=UINT64_C(1)<<(SIGUSR2-1);
        uint64_t expected=md_signal_view_enter(signal_delivery_number,&action,0,NULL,&saved);
        assert(t.signals.handler_mask_known && t.signals.handler_mask==expected);
        assert(!md_signal_actions_read(t.signals.actions,signal_delivery_number,&action));
        assert(action.handler==(reset ? (uintptr_t)SIG_DFL : 0x1234));
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_signal_actions_release(t.signals.actions); md_memory_release(t.memory);
    }
    md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS exclusive signal entry: native frame delivery without an interrupt or register rewrite");
}
static uint64_t signal_query_mask;
static unsigned signal_query_reads,signal_query_writes,signal_query_calls,signal_query_returns;
static long signal_query_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==MODEL_TID);
    if (request==PTRACE_GETSIGMASK || request==PTRACE_SETSIGMASK) {
        assert(address==(void *)sizeof(uint64_t));
        if (request==PTRACE_GETSIGMASK) { *(uint64_t *)data=signal_query_mask; ++signal_query_reads; }
        else { signal_query_mask=*(uint64_t *)data; ++signal_query_writes; }
        return 0;
    }
    assert(!address && !data);
    if (request==PTRACE_SYSCALL) ++signal_query_calls;
    else { assert(request==PTRACE_CONT); ++signal_query_returns; }
    return 0;
}
static void native_signal_query(void) {
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    struct thread eligible={.phase=IDLE,.signals.host=1};
    assert(signal_query_native(&eligible));
    eligible.signals.host_blocked=1; assert(!signal_query_native(&eligible)); eligible.signals.host_blocked=0;
    eligible.signals.shielded=1; assert(!signal_query_native(&eligible)); eligible.signals.shielded=0;
    eligible.signals.delivery.active=1; assert(!signal_query_native(&eligible)); eligible.signals.delivery.active=0;
    eligible.phase=DISPATCHING; assert(!signal_query_native(&eligible)); eligible.phase=IDLE;
    eligible.debug.call_active=1; assert(!signal_query_native(&eligible)); eligible.debug.call_active=0;
    assert(signal_query_native(&eligible));
    for (unsigned blocked=0;blocked<2;++blocked) for (unsigned output=0;output<2;++output)
            for (unsigned input=0;input<2;++input) {
        struct thread t={.pid=MODEL_TID,.phase=IDLE,.kernel_stopped=1,.entered=1,.signals.host=1,
            .signals.host_blocked=blocked,.memory=md_memory_new()};
        assert(t.memory);
        uint64_t before=UINT64_C(1)<<(SIGUSR2-1);
        signal_query_mask=before;
        signal_query_reads=signal_query_writes=signal_query_calls=signal_query_returns=0;
        checkpoints.trace=signal_query_trace; thread_index[t.pid%THREAD_BUCKETS]=&t;
        assert(signal_native_call(&t,SYS_rt_sigprocmask,input,output,8,NULL));
        unsigned expected_blocked=blocked;
        if (input || (blocked && output)) {
            assert(t.phase==SIGNAL_NATIVE_EXIT && signal_query_mask==(before|(blocked ? MD_SIGNAL_SYS_BIT : 0))
                && signal_query_reads==blocked && signal_query_writes==blocked && signal_query_calls==1
                && !signal_query_returns);
            if (input) {
                before|=UINT64_C(1)<<(SIGUSR1-1);
                expected_blocked=!blocked;
                signal_query_mask=before|(expected_blocked ? MD_SIGNAL_SYS_BIT : 0);
            }
            t.kernel_stopped=1;
            signal_native_complete(&t);
            assert(signal_query_reads==blocked+input && signal_query_writes==blocked+expected_blocked);
        } else assert(!signal_query_reads && !signal_query_writes && !signal_query_calls);
        assert(t.phase==IDLE && signal_query_returns==1 && signal_query_mask==before
            && t.signals.host_blocked==(int)expected_blocked && !t.signals.control && !t.signals.query_active);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_memory_release(t.memory);
    }
    struct thread pending={.pid=MODEL_TID,.phase=SIGNAL_NATIVE_EXIT,.kernel_stopped=1,
        .entered=1,.signals.host=1,.signals.delivery={.active=1},.memory=md_memory_new()};
    assert(pending.memory);
    signal_query_calls=signal_query_returns=0;
    checkpoints.trace=signal_query_trace; thread_index[pending.pid%THREAD_BUCKETS]=&pending;
    resume(pending.pid,0);
    assert(signal_query_calls==1 && !signal_query_returns && !pending.kernel_stopped);
    checkpoints.trace=checkpoint_native_trace; thread_index[pending.pid%THREAD_BUCKETS]=NULL;
    md_memory_release(pending.memory);
    md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS native signal masks: query and mutation at admitted syscall, restored before application execution");
}
static unsigned signal_frame_interrupts,signal_frame_deliveries;
static struct user_pt_regs query_completed;
static unsigned query_register_reads,query_register_writes,query_resumes;
static long direct_query_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==getpid());
    if (request==PTRACE_GETSIGMASK) {
        assert(address==(void *)sizeof(uint64_t));
        *(uint64_t *)data=UINT64_C(1)<<(SIGUSR2-1); return 0;
    }
    if (request==PTRACE_GETREGSET) {
        assert(address==(void *)NT_PRSTATUS);
        *(struct user_pt_regs *)((struct iovec *)data)->iov_base=
            (struct user_pt_regs){.pc=0x1004,.regs={[8]=SYS_rt_sigprocmask}};
        ++query_register_reads; return 0;
    }
    if (request==PTRACE_SETREGSET) {
        struct iovec *io=data;
        if (address==(void *)NT_ARM_SYSTEM_CALL) assert(*(int *)io->iov_base==-1);
        else {
            assert(address==(void *)NT_PRSTATUS);
            assert(io->iov_len==sizeof(uint64_t));
            memcpy(&query_completed,io->iov_base,io->iov_len);
        }
        ++query_register_writes; return 0;
    }
    assert(request==PTRACE_CONT && !address && !data); ++query_resumes; return 0;
}
static void direct_signal_query(void) {
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    struct thread t={.pid=getpid(),.phase=IDLE,.kernel_stopped=1,.entered=1,.signals.host=1,
        .signals.host_blocked=1,.memory=md_memory_new()}; assert(t.memory);
    uint64_t *output=mmap(NULL,getpagesize(),PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(output!=MAP_FAILED);
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=direct_query_trace;
    for (unsigned fault=0;fault<2;++fault) {
        if (fault) assert(!mprotect(output,getpagesize(),PROT_READ));
        query_register_reads=query_register_writes=query_resumes=0; t.kernel_stopped=1;
        assert(signal_native_call(&t,SYS_rt_sigprocmask,0,(uintptr_t)output,8,NULL));
        assert(t.phase==IDLE && !t.signals.query_active && !t.kernel_stopped && t.signals.host_blocked);
        assert(query_register_reads==0 && query_register_writes==2 && query_resumes==1);
        assert((long)query_completed.regs[0]==(fault ? -EFAULT : 0));
        assert(*output==((UINT64_C(1)<<(SIGUSR2-1))|MD_SIGNAL_SYS_BIT));
    }
    assert(!munmap(output,getpagesize()));
    thread_index[t.pid%THREAD_BUCKETS]=NULL; checkpoints.trace=checkpoint_native_trace;
    md_memory_release(t.memory); md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS direct signal query: kernel-checked copy and EFAULT, no mask loan or guest exit stop");
}
static long signal_frame_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_INTERRUPT || (request==PTRACE_CONT && data==(void *)(uintptr_t)SIGALRM)) {
        assert(pid==MODEL_TID && !address);
        if (request==PTRACE_INTERRUPT) { assert(!data); ++signal_frame_interrupts; }
        else ++signal_frame_deliveries;
        return 0;
    }
    return signal_query_trace(request,pid,address,data);
}
static void logical_signal_frame(void) {
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    for (unsigned blocked=0;blocked<2;++blocked) for (unsigned action_bit=0;action_bit<2;++action_bit) {
        struct thread t={.pid=MODEL_TID,.phase=IDLE,.kernel_stopped=1,.entered=1,.signals.host=1,
            .signals.host_blocked=blocked,.memory=md_memory_new(),.signals.actions=md_signal_actions_new()};
        assert(t.memory && t.signals.actions);
        struct md_signal_actions *peer=md_signal_actions_fork(t.signals.actions,1,0); assert(peer);
        uint64_t before=UINT64_C(1)<<(SIGUSR2-1);
        struct md_kernel_action action={.handler=0x1234,.mask=action_bit ? MD_SIGNAL_SYS_BIT : 0};
        assert(!md_signal_actions_commit(t.signals.actions,SIGALRM,&action));
        signal_query_mask=before;
        signal_query_reads=signal_query_writes=signal_query_calls=signal_query_returns=0;
        signal_frame_interrupts=signal_frame_deliveries=0;
        checkpoints.trace=signal_frame_trace; thread_index[t.pid%THREAD_BUCKETS]=&t;
        assert(signal_control_delivery(&t,SIGALRM,NULL));
        assert(t.phase==SIGNAL_ENTRY && t.signals.control && !t.signals.frame.scratch.pool
            && signal_query_reads==1 && signal_query_writes==blocked
            && signal_query_mask==(before|(blocked ? MD_SIGNAL_SYS_BIT : 0))
            && signal_frame_interrupts==1 && signal_frame_deliveries==1);
        signal_query_mask|=UINT64_C(1)<<(SIGALRM-1);
        t.kernel_stopped=1;
        assert(signal_control_event(&t,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f));
        assert(t.phase==IDLE && !t.signals.control && !t.kernel_stopped
            && t.signals.host_blocked==!!(blocked|action_bit)
            && signal_query_mask==(before|(UINT64_C(1)<<(SIGALRM-1)))
            && signal_query_reads==1 && signal_query_writes==2*blocked
            && !signal_query_calls && signal_query_returns==1);
        assert(t.signals.handler_mask_known && t.signals.handler_mask
            ==(before|(UINT64_C(1)<<(SIGALRM-1))|((blocked|action_bit) ? MD_SIGNAL_SYS_BIT : 0)));
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_signal_actions_release(peer); md_signal_actions_release(t.signals.actions); md_memory_release(t.memory);
    }
    md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS logical signal frame: kernel mask publication, no buffer or register copy, native handler mask restored");
}
static void native_signal_entry(void) {
    for (unsigned reset=0;reset<2;++reset) {
        struct thread t={.pid=123,.phase=SIGNAL_ENTRY,.kernel_stopped=1,
            .memory=md_memory_new(),.signals.actions=md_signal_actions_new()};
        assert(t.memory && t.signals.actions);
        struct signal_control *owner=calloc(1,sizeof(*owner)); assert(owner);
        t.signals.control=owner; owner->started=1; owner->signal=SIGALRM;
        owner->action=(struct md_kernel_action){.handler=0x1234,
            .mask=UINT64_C(1)<<(SIGUSR2-1),.flags=reset ? SA_RESETHAND : 0};
        assert(!md_signal_actions_commit(t.signals.actions,SIGALRM,&owner->action));
        assert(md_memory_order_begin(t.memory,&t.signals.frame.memory,NULL)==1);
        assert(!md_resource_order_start(&t.signals.frame.memory));
        fd_expected_resume=PTRACE_CONT; fd_resume_calls=0;
        checkpoints.trace=fd_resume_trace; thread_index[t.pid%THREAD_BUCKETS]=&t;
        assert(signal_control_event(&t,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f));
        assert(fd_resume_calls==1 && !t.signals.control && t.phase==IDLE
            && !t.kernel_stopped && !t.signals.host_blocked);
        struct md_kernel_action action;
        assert(!md_signal_actions_read(t.signals.actions,SIGALRM,&action));
        assert(action.handler==(reset ? (uintptr_t)SIG_DFL : 0x1234));
        struct md_resource_order next={0};
        assert(md_memory_order_begin(t.memory,&next,NULL)==1);
        assert(!md_resource_order_start(&next) && !md_resource_order_complete(&next));
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_signal_actions_release(t.signals.actions); md_memory_release(t.memory);
    }
    puts("PASS native signal entry: no register or mask rewrite, one-shot action reset and released admission");
}
static unsigned pending_signal_interrupts;
static long pending_signal_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_INTERRUPT && pid==123 && !address && !data);
    ++pending_signal_interrupts;
    return 0;
}
static void pending_signal_wakeup(void) {
    checkpoints.trace=pending_signal_trace;
    for (unsigned state=0;state<4;++state) for (unsigned held=0;held<4;++held) {
        struct md_signal_entry packet={.pending=1};
        struct signal_control owner={.entry_packet=state==1 ? &packet : NULL};
        struct thread t={.pid=123,.signals.control=state==1 || state==3 ? &owner : NULL,
            .signals.host_blocked=held==1,.kernel_stopped=held==2,.interrupt_pending=held==3};
        if (state==1 || state==2) signal_frame_publish(&t);
        pending_signal_interrupts=0;
        assert(!signal_pending_wake(&t));
        assert(pending_signal_interrupts==(unsigned)(state!=3 && !held));
        assert(!signal_pending_wake(&t));
        assert(pending_signal_interrupts==(unsigned)(state!=3 && !held));
        signal_frame_release(&t.signals.frame);
    }
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS pending signal wake: native execution, entry/return packets, borrowed owner and duplicate suppression");
}
static void signal_wait_preparation(void) {
    for (unsigned before_copy=0;before_copy<2;++before_copy) {
        struct md_signal_pending *pending=md_signal_pending_new(); assert(pending);
        uint64_t scratch[128]={0}; int blocked=1;
        struct seccomp_data request={.nr=SYS_rt_sigtimedwait,.args={0x2000,0,0,8}};
        struct md_signal_operation op;
        assert(!md_signal_operation_begin(&op,&request,NULL,pending,&blocked,NULL,NULL,
            scratch,0x1000,sizeof(scratch)));
        assert(op.copying && op.transfer.size==8);
        *(uint64_t *)op.transfer.data=MD_SIGNAL_SYS_BIT;
        assert(md_signal_operation_copy_done(&op,8)==MD_SIGNAL_WAIT_RELEASE);
        assert(!md_signal_operation_park(&op,0x3000));
        siginfo_t info={.si_signo=SIGSYS,.si_code=SI_TKILL};
        if (before_copy) assert(md_signal_pending_put(pending,MD_SIGNAL_PRIVATE,&info)==1);
        assert(md_signal_operation_copy_done(&op,op.transfer.size)==MD_SIGNAL_WAIT_PARKED);
        op.scratch=NULL; op.peer=0; op.capacity=0;
        if (!before_copy) assert(md_signal_pending_put(pending,MD_SIGNAL_PRIVATE,&info)==1);
        assert(md_signal_operation_start_wait(&op,0)==MD_SIGNAL_WAIT_ACQUIRE);
        assert(!op.invoking && !op.wait_native);
        op.scratch=scratch; op.peer=0x1000; op.capacity=sizeof(scratch);
        assert(md_signal_operation_continue(&op)==MD_SIGNAL_PENDING && !op.pending_wanted);
        assert(md_signal_operation_pending_done(&op,0,0)==1 && op.result==SIGSYS);
        assert(!md_signal_pending_has(pending,MD_SIGNAL_PRIVATE));
        md_signal_operation_dispose(&op); md_signal_pending_release(pending);
    }
    puts("PASS signal wait preparation: pending arrival before/after park copy cannot lose its wake");
}
static void signal_wait_cancellation(void) {
    enum { QUEUED_SIGNAL, EMPTY_QUEUE, COMPLETED_WAIT, INTERNAL_WAKE, VIRTUAL_SIGNAL };
    for (unsigned mode=QUEUED_SIGNAL;mode<=VIRTUAL_SIGNAL;++mode) {
        struct md_signal_pending *pending=md_signal_pending_new(); assert(pending);
        struct md_signal_wait_exchange scratch;
        int blocked=1;
        struct seccomp_data request={.nr=SYS_rt_sigtimedwait,.args={0x2000,0,0,8}};
        struct md_signal_operation op;
        uint64_t set=mode==VIRTUAL_SIGNAL ? MD_SIGNAL_SYS_BIT : UINT64_C(1)<<(SIGUSR2-1);
        assert(!md_signal_operation_begin(&op,&request,NULL,pending,&blocked,NULL,NULL,
            &scratch,0x1000,sizeof(scratch)));
        assert(op.copying && op.transfer.size==sizeof(set));
        memcpy(op.transfer.data,&set,sizeof(set));
        assert(md_signal_operation_copy_done(&op,sizeof(set))==MD_SIGNAL_WAIT_RELEASE);
        assert(!md_signal_operation_park(&op,0x3000));
        assert(md_signal_operation_copy_done(&op,op.transfer.size)==MD_SIGNAL_WAIT_PARKED);
        op.scratch=NULL; op.peer=0; op.capacity=0;
        assert(!md_signal_operation_start_wait(&op,0));
        assert(md_signal_operation_parked(&op) && (op.effect.flags&MD_TASK_CALL_INTERRUPTIBLE));
        if (mode==INTERNAL_WAKE) md_signal_operation_quiesced(&op);
        if (mode==VIRTUAL_SIGNAL) {
            siginfo_t info={.si_signo=SIGSYS,.si_code=SI_TKILL};
            assert(md_signal_pending_put(pending,MD_SIGNAL_PRIVATE,&info)==1);
        }
        int state=mode==COMPLETED_WAIT ? md_signal_operation_effect_done(&op,-EINTR)
            : md_signal_operation_wait_cancelled(&op);
        assert(state==MD_SIGNAL_WAIT_ACQUIRE && !op.invoking && !op.wait_native);
        op.scratch=&scratch; op.peer=0x1000; op.capacity=sizeof(scratch);
        state=md_signal_operation_continue(&op);
        if (mode==INTERNAL_WAKE) assert(state==MD_SIGNAL_WAIT_RELEASE && op.wait_native);
        else if (mode==COMPLETED_WAIT) assert(state==1 && op.result==-EINTR && !op.invoking);
        else if (mode==VIRTUAL_SIGNAL) {
            assert(state==MD_SIGNAL_PENDING && !op.pending_wanted);
            assert(md_signal_operation_pending_done(&op,0,0)==1 && op.result==SIGSYS);
            assert(!md_signal_pending_has(pending,MD_SIGNAL_PRIVATE));
        } else {
            assert(!state && op.invoking && op.effect.number==SYS_rt_sigtimedwait);
            assert(!op.effect.flags && scratch.set==set && !scratch.timeout.tv_sec && !scratch.timeout.tv_nsec);
            assert(md_signal_operation_wait_cancelled(&op)==-EINVAL);
            assert(md_signal_operation_effect_done(&op,mode==QUEUED_SIGNAL ? SIGUSR2 : -EAGAIN)==1);
            assert(op.result==(mode==QUEUED_SIGNAL ? SIGUSR2 : -EINTR));
        }
        md_signal_operation_dispose(&op); md_signal_pending_release(pending);
    }
    puts("PASS signal wait cancellation: one nonblocking dequeue, virtual priority, internal wake and completed EINTR");
}
static void signal_execution_admission(void) {
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (unsigned interrupted=0;interrupted<2;++interrupted) for (unsigned reset=0;reset<2;++reset) {
        struct thread t={.pid=123,.phase=SIGNAL_ENTRY,.kernel_stopped=1,
            .signals.actions=md_signal_actions_new(),.signals.return_pending=interrupted};
        assert(t.signals.actions);
        struct signal_control *owner=calloc(1,sizeof(*owner)); assert(owner);
        struct md_signal_entry packet={.pending=1};
        t.signals.control=owner; owner->signal=SIGALRM; owner->started=1;
        owner->entry_packet=&packet;
        signal_frame_publish(&t);
        assert(signal_entry_published(&t));
        owner->started=0; assert(!signal_entry_published(&t)); owner->started=1;
        t.phase=SIGNAL_CONTROL; assert(!signal_entry_published(&t)); t.phase=SIGNAL_ENTRY;
        struct md_kernel_action action={.handler=0x1234,.flags=reset ? SA_RESETHAND : 0};
        assert(!md_signal_actions_commit(t.signals.actions,SIGALRM,&action));
        signal_entries_progress();
        assert(t.signals.control==owner && t.phase==SIGNAL_ENTRY);
        assert(t.signals.return_pending==(int)interrupted);
        /* The handler acknowledges entry after the global scan but before its
         * syscall is admitted. No ptrace stop is needed to retire the packet. */
        atomic_store_explicit(&packet.pending,0,memory_order_release);
        signal_execution_checkpoint(&t);
        assert(!t.signals.control && t.phase==IDLE && !signal_entries);
        assert(!signal_entry_published(&t));
        signal_execution_checkpoint(&t);
        assert(!t.signals.return_pending);
        uint64_t wakes;
        if (interrupted) assert(read(fd_ready,&wakes,sizeof(wakes))==sizeof(wakes) && wakes==1);
        assert(read(fd_ready,&wakes,sizeof(wakes))==-1 && errno==EAGAIN);
        assert(!md_signal_actions_read(t.signals.actions,SIGALRM,&action));
        assert(action.handler==(reset ? (uintptr_t)SIG_DFL : 0x1234));
        md_signal_actions_release(t.signals.actions);
    }
    /* A failed kernel frame has not consumed the interrupted wait. */
    struct thread failed={.pid=123,.phase=SIGNAL_ENTRY,.signals.actions=md_signal_actions_new(),
        .signals.return_pending=1};
    struct signal_control *rollback=calloc(1,sizeof(*rollback)); assert(rollback && failed.signals.actions);
    assert(!md_signal_actions_commit(failed.signals.actions,SIGALRM,&(struct md_kernel_action){.handler=0x1234}));
    rollback->signal=SIGALRM; rollback->entry_wait_view=(struct md_signal_wait_view){
        .active=1,.saved=MD_SIGNAL_SYS_BIT,.temporary=0};
    failed.signals.control=rollback;
    signal_entry_complete(&failed,1);
    assert(failed.signals.return_pending && failed.signals.wait_view.active
        && failed.signals.wait_view.saved==MD_SIGNAL_SYS_BIT && !failed.signals.control);
    md_signal_actions_release(failed.signals.actions);
    struct thread t={.pid=123,.phase=IDLE,.memory=md_memory_new()};
    assert(t.memory);
    assert(md_memory_order_begin(t.memory,&t.signals.frame.memory,NULL)==1);
    assert(!md_resource_order_start(&t.signals.frame.memory));
    signal_frame_publish(&t);
    assert(!signal_entry_published(&t) && !signal_entry_committed(&t));
    struct thread peer={.pid=124};
    signal_frame_publish(&peer);
    struct md_resource_order next={0};
    assert(!md_memory_order_begin(t.memory,&next,NULL));
    signal_execution_checkpoint(&t);
    assert(!t.signals.control && !t.signals.frame.previous && t.phase==IDLE);
    assert(signal_entries==&peer && !peer.signals.frame.next);
    signal_control_discard(&peer);
    assert(!signal_entries);
    assert(!md_resource_order_start(&next) && !md_resource_order_complete(&next));
    signal_execution_checkpoint(&t);
    md_memory_release(t.memory);
    close(fd_ready); fd_ready=saved_fd;
    puts("PASS signal execution checkpoint: interrupted wait, handler acknowledgement and sigreturn retirement");
}
static void host_view_transitions(void) {
    enum md_file_scope saved=abi.files;
    struct thread t={.ready=1,.entered=1,.phase=IDLE};
    struct seccomp_data call={.nr=SYS_clone,.instruction_pointer=0x4010000004};
    abi.files=MD_FILES_HOST;
    call.args[0]=SIGCHLD;
    assert(!host_view_change(&t,&call));
    call.args[0]|=CLONE_FILES|CLONE_VM;
    assert(!host_view_change(&t,&call));
    call.args[0]|=CLONE_FS;
    assert(host_view_change(&t,&call));
    call.nr=SYS_unshare;
    call.args[0]=CLONE_FS;
    assert(!host_view_change(&t,&call));
    call.args[0]=CLONE_NEWUSER;
    assert(host_view_change(&t,&call));
    call.nr=SYS_seccomp;
    call.args[0]=SECCOMP_GET_ACTION_AVAIL;
    assert(!host_view_change(&t,&call));
    call.args[0]=SECCOMP_SET_MODE_FILTER;
    assert(host_view_change(&t,&call));
    const int changes[]={SYS_setresuid,SYS_setgid,SYS_setns,SYS_chroot,SYS_landlock_restrict_self};
    for (unsigned i=0;i<sizeof(changes)/sizeof(*changes);++i) {
        call.nr=changes[i];
        abi.files=MD_FILES_HOST;
        t.process_op.selectors=MD_ROUTE_PID;
        assert(host_view_change(&t,&call));
        t.process_op.selectors|=MD_ROUTE_HOST_VIEW;
        assert(!host_view_change(&t,&call));
        t.process_op.selectors=0;
        abi.files=MD_FILES_DIRECTORY;
        assert(!host_view_change(&t,&call));
    }
    abi.files=saved;
}
static void host_file_admission(void) {
    struct thread t={.pid=getpid(),.tgid=getpid(),.resources.files=md_fd_origins_new()};
    assert(t.resources.files);
    enum md_file_scope saved=abi.files;
    abi.files=MD_FILES_HOST;
    struct seccomp_data change={.nr=SYS_renameat2,.args={AT_FDCWD,(uintptr_t)"a",AT_FDCWD,(uintptr_t)"b"}};
    assert(host_file_request(&t,&change));
    abi.files=MD_FILES_DIRECTORY;
    assert(!host_file_request(&t,&change));
    abi.files=MD_FILES_NAMESPACE;
    assert(!host_file_request(&t,&change));
    abi.files=MD_FILES_HOST;
    change.args[4]=RENAME_NOREPLACE|RENAME_EXCHANGE;
    assert(!host_file_request(&t,&change));
    change.nr=SYS_linkat;
    change.args[1]=(uintptr_t)"/proc/self/exe";
    change.args[4]=0;
    assert(host_file_request(&t,&change));
    change.args[4]=AT_SYMLINK_FOLLOW;
    assert(!host_file_request(&t,&change));
    change.nr=SYS_utimensat;
    change.args[3]=0;
    assert(!host_file_request(&t,&change));
    change.args[1]=(uintptr_t)"a";
    assert(host_file_request(&t,&change));
    change.nr=SYS_fchownat;
    change.args[4]=0;
    assert(host_file_request(&t,&change));
    t.identity.user_namespace=md_user_namespace_new(NULL,1234,1234,0,UINT64_MAX);
    assert(t.identity.user_namespace && !host_file_request(&t,&change));
    md_user_namespace_release(t.identity.user_namespace);
    t.identity.user_namespace=NULL;
    struct seccomp_data link={.nr=SYS_readlinkat,.args={AT_FDCWD,(uintptr_t)"/proc/self/fd/5"}};
    struct seccomp_data statfs_call={.nr=SYS_fstatfs,.args={5}};
    struct seccomp_data empty={.nr=SYS_newfstatat,.args={5,(uintptr_t)"",0,AT_EMPTY_PATH}};
    struct seccomp_data extended={.nr=SYS_statx,.args={5,(uintptr_t)"",AT_EMPTY_PATH,STATX_BASIC_STATS}};
    struct seccomp_data times={.nr=SYS_utimensat,.args={5,0}};
    assert(host_file_request(&t,&empty) && host_file_request(&t,&extended) && host_file_request(&t,&times));
    empty.args[3]=0;
    assert(!host_file_request(&t,&empty));
    empty.args[3]=AT_EMPTY_PATH;
    extended.args[2]|=AT_STATX_SYNC_TYPE;
    assert(!host_file_request(&t,&extended));
    extended.args[2]=AT_EMPTY_PATH;
    assert(host_file_request(&t,&link) && host_file_request(&t,&statfs_call));
    struct md_fs_anchor *origin=NULL;
    struct md_fs_result result={.fd=memfd_create("host-file",MFD_CLOEXEC)};
    assert(result.fd>=0);
    md_view_capture(&(struct md_filesystem){0},NULL,NULL,&result,&(struct md_fs_output){.origin=&origin});
    assert(!result.error && origin && !close(result.fd));
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare(t.resources.files,origin,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,5);
    md_fs_anchor_release(origin);
    assert(!host_file_request(&t,&link) && !host_file_request(&t,&statfs_call));
    assert(!host_file_request(&t,&empty) && !host_file_request(&t,&extended) && !host_file_request(&t,&times));
    assert(!md_fd_origins_close_range(t.resources.files,5,5,0));
    assert(host_file_request(&t,&link) && host_file_request(&t,&statfs_call));
    struct md_fd_origins *shared=md_fd_origins_fork(t.resources.files,1);
    assert(shared && !host_file_request(&t,&link) && !host_file_request(&t,&statfs_call));
    assert(!host_file_request(&t,&empty) && !host_file_request(&t,&extended) && !host_file_request(&t,&times));
    md_fd_origins_release(shared);
    assert(host_file_request(&t,&link));
    link.args[1]=(uintptr_t)"/proc/self/fd/5/file";
    assert(!host_file_request(&t,&link));
    link.args[1]=(uintptr_t)"/proc/self/cwd";
    assert(host_file_request(&t,&link));
    link.args[1]=(uintptr_t)"/proc/self/exe";
    assert(!host_file_request(&t,&link));
    link.args[1]=(uintptr_t)"";
    assert(!host_file_request(&t,&link));
    link.args[1]=0;
    assert(!host_file_request(&t,&link));
    t.resources.fs=md_domain_new();
    assert(t.resources.fs && !md_domain_restrict(t.resources.fs,t.pid,"/proc/self/fd"));
    assert(!host_file_request(&t,&change));
    md_domain_release(t.resources.fs);
    abi.files=saved;
    md_fd_origins_release(t.resources.files);
    puts("PASS host file admission: image identity, descriptor publication and retirement");
}
static void fd_native_admission(void) {
    assert(!debugger);
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    struct thread t={.pid=getpid(),.phase=IDLE,.debug.options=PTRACE_O_TRACESECCOMP|PTRACE_O_TRACEEXIT};
    t.resources.files=md_fd_origins_new(); assert(t.resources.files);
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd>=0);
    struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.nr=SYS_read,.args={(unsigned)fd,0,8}};
    assert(fd_native_classify(&t,&call,MD_INTERCEPT_PROC)==1);
    call.nr=SYS_write;
    assert(fd_native_classify(&t,&call,MD_INTERCEPT_PROC)==1);
    assert(!fd_native_classify(&t,&call,MD_INTERCEPT_TASK));
    t.debug.call_active=1; assert(!fd_native_classify(&t,&call,MD_INTERCEPT_PROC));
    t.debug.call_active=0; t.debug.step_call=1;
    assert(!fd_native_classify(&t,&call,MD_INTERCEPT_PROC)); t.debug.step_call=0;
    struct md_fd_origins *peer=md_fd_origins_fork(t.resources.files,1); assert(peer);
    assert(!fd_native_classify(&t,&call,MD_INTERCEPT_PROC)); md_fd_origins_release(peer);
    assert(fd_native_classify(&t,&call,MD_INTERCEPT_PROC)==1);
    struct md_fd_order held={0};
    assert(md_fd_order_begin(t.resources.files,&held,NULL)==1 && !md_fd_order_start(&held));
    assert(!fd_native_classify(&t,&call,MD_INTERCEPT_PROC));
    assert(!md_fd_order_complete(&held));
    /* A selector on a retired slot still fires on its next native file.
     * No worker owns that IO and a negative probe must not poison fstat. */
    int next=memfd_create("slot-reuse",MFD_CLOEXEC);
    assert(next>=0 && !filesystem && dup3(next,fd,O_CLOEXEC)==fd);
    close(next);
    assert(!md_fd_origins_close_range(t.resources.files,fd,fd,0));
    assert(fd_native_classify(&t,&call,MD_INTERCEPT_PROC)==1);
    assert(md_fd_origins_untracked(t.resources.files,fd));
    call.nr=SYS_read;
    assert(fd_native_classify(&t,&call,MD_INTERCEPT_WATCH)==1);
    assert(md_fd_origins_untracked(t.resources.files,fd));
    assert(md_fd_order_begin(t.resources.files,&held,NULL)==1 && !md_fd_order_start(&held));
    assert(!md_fd_origins_native_io(&held,t.pid,fd,NULL));
    assert(!md_fd_order_complete(&held));
    close(fd); md_fd_origins_release(t.resources.files);
    md_debugger_destroy(debugger); debugger=NULL;
    puts("PASS native IO admission: debugger event options, syscall/step boundaries, selector identity and exclusive FD custody");
}
static void fd_native_retirement(void) {
    struct md_filesystem fs={0};
    struct md_fs_anchor *origin=NULL;
    struct md_fs_output output={.origin=&origin};
    struct md_fs_result result={.fd=memfd_create("fd-retirement",MFD_CLOEXEC)};
    assert(result.fd>=0);
    md_view_capture(&fs,NULL,NULL,&result,&output);
    assert(!result.error && origin); close(result.fd);
    /* Compact kernel close, ordered F_SETFD, and ordinary ordered close. */
    for (unsigned operation=0;operation<3;++operation) for (unsigned mode=0;mode<6;++mode) {
        struct thread t={.pid=123,.phase=IDLE};
        struct md_fd_origins *files=md_fd_origins_new(),*peer=NULL; assert(files);
        t.resources.files=files;
        int setfd=operation==1;
        int tracked=setfd || (mode>=2 && mode!=5);
        if (tracked) {
            struct md_fd_origin_update update;
            assert(!md_fd_origins_prepare(files,origin,FD_CLOEXEC,&update));
            md_fd_origins_finish(&update,5);
        }
        if (mode==1) peer=md_fd_origins_fork(files,1);
        if (mode==3) assert(!md_fd_origins_abandon_range(files,5,5));
        if (mode==4 && operation) t.debug.options=PTRACE_O_TRACEEXEC;
        if (mode==5) t.seccomp.guest_filter_count=1;
        /* Abandoning an ordinary origin removes it; it is not an uncertain
         * infrastructure slot. Close remains metadata-free, flags do not. */
        int direct=mode==0 || mode==5 || (!setfd && mode==3);
        fd_test_operation=operation; fd_test_mode=mode;
        fd_expected_resume=direct ? PTRACE_CONT : PTRACE_SYSCALL;
        fd_resume_calls=0; checkpoints.trace=fd_resume_trace;
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        if (operation) {
            t.descriptors.call=(struct seccomp_data){.nr=setfd ? SYS_fcntl : SYS_close,
                .args={5,(UINT64_C(1)<<32)|F_SETFD,mode==2 ? 0 : FD_CLOEXEC}};
            memset(&t.descriptors.registers,0xa5,sizeof(t.descriptors.registers));
            assert(md_fd_order_begin(files,&t.descriptors.order,NULL)==1 && !md_fd_order_start(&t.descriptors.order));
            fd_native_start(&t);
        } else {
            struct ptrace_syscall_info info={.op=PTRACE_SYSCALL_INFO_SECCOMP,.arch=AUDIT_ARCH_AARCH64,
                .seccomp={.nr=SYS_close,.args={5}}};
            memset(&t.descriptors.registers,0xa5,sizeof(t.descriptors.registers));
            struct user_pt_regs untouched=t.descriptors.registers;
            assert(fd_close_compact(&t,MD_INTERCEPT_FD,&info));
            assert(!memcmp(&untouched,&t.descriptors.registers,sizeof(untouched)));
        }
        assert(fd_resume_calls==1 && !t.resume_lost && t.descriptors.running==!direct);
        assert(!!t.descriptors.order.table==!direct);
        if (!direct) fd_finish(&t,-EPERM);
        checkpoints.trace=checkpoint_native_trace;
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_fd_origins_release(peer); md_fd_origins_release(files);
    }
    md_fs_anchor_release(origin);
    puts("PASS native FD retirement: real syscall continuation, metadata-free close, shared/changed/debugged observation, filtered no-op and wide command");
}
static void scalar_activation_order(void) {
    for (unsigned mode=0;mode<5;++mode) {
        struct thread t={.pid=123,.phase=DISPATCHING};
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_origins *peer=md_fd_origins_fork(files,1); assert(peer==files);
        t.resources.files=files;
        struct md_fd_object *object=md_descriptor_inode_new(&t.identity,S_IFIFO|0600); assert(object);
        t.fs.open.object=object;
        t.fs.open.source_parent=mode!=0;
        t.descriptors.capture=1;
        t.descriptors.call=(struct seccomp_data){.nr=SYS_openat,
            .args={AT_FDCWD,0,O_PATH,0,MD_FS_BUFFER_SOURCE}};
        assert(md_fd_order_begin(files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        struct md_fd_order replace={0};
        assert(!md_fd_order_begin(peer,&replace,NULL));
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=fd_resume_trace; fd_expected_resume=PTRACE_SYSCALL; fd_resume_calls=0;
        fd_native_start(&t);
        assert(t.descriptors.running && fd_resume_calls==1);
        int number=mode&1 ? 0 : 7;
        fd_finish(&t,mode==4 ? -EACCES : number);
        if (mode && mode!=4) {
            assert(t.fs.activation.files.table==files && t.fs.activation.number==number);
            assert(md_fd_order_state(&replace)==MD_RESOURCE_ORDER_QUEUED);
            if (mode!=1) {
                struct user_pt_regs regs={0};
                struct seccomp_data rollback={.nr=SYS_close,.instruction_pointer=RAW_GATE,.args={number}};
                fd_begin(&t,&rollback,&regs,MD_INTERCEPT_FD);
                assert(t.descriptors.running && fd_resume_calls==2);
                assert(md_fd_order_state(&replace)==MD_RESOURCE_ORDER_QUEUED);
                fd_finish(&t,mode==2 ? -EINTR : -EPERM);
            }
        } else assert(!t.fs.activation.files.table && md_fd_order_state(&replace)==MD_RESOURCE_ORDER_READY);
        buffer_publication_release(&t);
        assert(!md_fd_order_start(&replace));
        struct md_fd_object *seen=md_fd_origins_object(peer,number,NULL);
        assert(seen==(mode==2 || mode==4 ? NULL : object));
        md_fd_object_release(seen);
        /* Reusing the slot, even for the same object, ends any old authority. */
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare_object(peer,object,FD_CLOEXEC,&update));
        md_fd_origins_finish(&update,number);
        buffer_publication_release(&t);
        unsigned flags=0;
        seen=md_fd_origins_object(peer,number,&flags);
        assert(seen==object && flags==FD_CLOEXEC);
        md_fd_object_release(seen);
        assert(!md_fd_order_complete(&replace));
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_fd_object_release(object); md_fd_origins_release(peer); md_fd_origins_release(files);
    }
    puts("PASS scalar activation: plain and verified capture, ordered rollback, close result and same-object reuse");
}
static long duplicate_exit_result;
static unsigned duplicate_exit_reads;
static long duplicate_exit_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_GETREGSET) {
        struct iovec *io=data;
        assert(pid==123 && (uintptr_t)address==NT_PRSTATUS && io->iov_len==sizeof(long));
        *(long *)io->iov_base=duplicate_exit_result; ++duplicate_exit_reads; return 0;
    }
    return fd_resume_trace(request,pid,address,data);
}
static void pair_selector_scope(void) {
    struct thread opener={.pid=123,.born=1},peer={.pid=124,.born=1};
    opener.resources.files=md_fd_origins_new(); assert(opener.resources.files);
    peer.resources.files=md_fd_origins_fork(opener.resources.files,1);
    assert(peer.resources.files==opener.resources.files);
    opener.descriptors.selector=md_fd_selector_new(); peer.descriptors.selector=md_fd_selector_new();
    assert(opener.descriptors.selector && peer.descriptors.selector);
    struct thread *previous=threads;
    threads=&opener; opener.next=&peer;
    opener.descriptors.job=MD_FD_PAIR_BEGIN;
    assert(selector_has(&opener,MD_FD_SELECTOR_IOCTL,-1)==1); /* Directory-mode base owns every ioctl. */
    strcpy(opener.endpoint,"test");
    assert(!selector_has(&opener,MD_FD_SELECTOR_IOCTL,-1));
    assert(!md_fd_selector_mark(opener.descriptors.selector,MD_FD_SELECTOR_IOCTL,-1));
    assert(!selector_has(&opener,MD_FD_SELECTOR_IOCTL,-1)); /* Separate filter group, shared table. */
    assert(!md_fd_selector_mark(peer.descriptors.selector,MD_FD_SELECTOR_PROC,-1));
    assert(selector_has(&opener,MD_FD_SELECTOR_IOCTL,-1)==1);
    threads=previous;
    md_fd_selector_release(opener.descriptors.selector); md_fd_selector_release(peer.descriptors.selector);
    md_fd_origins_release(peer.resources.files); md_fd_origins_release(opener.resources.files);
}
static void selector_actor_scope(void) {
    struct thread holder={.pid=123,.tgid=123,.ready=1,.born=1,.initial_stop=1,.phase=ADAPTER_NATIVE};
    struct thread sibling={.pid=124,.tgid=123,.ready=1,.born=1,.initial_stop=1,.phase=IDLE};
    struct md_fd_selector *group=md_fd_selector_new(),*other=md_fd_selector_new();
    assert(group && other);
    struct thread *previous=threads;
    threads=&holder; holder.next=&sibling;
    holder.descriptors.selector=sibling.descriptors.selector=group;
    assert(selector_actor(&holder,NULL)==&sibling);
    sibling.tgid=124; assert(!selector_actor(&holder,NULL)); sibling.tgid=123;
    sibling.descriptors.selector=other; assert(!selector_actor(&holder,NULL)); sibling.descriptors.selector=group;
    struct sock_filter allow[]= {BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={1,allow};
    assert(!md_seccomp_policy_capture(NULL,&program,&sibling.seccomp.policy));
    assert(!selector_actor(&holder,NULL));
    md_seccomp_policy_release(sibling.seccomp.policy); sibling.seccomp.policy=NULL;
    sibling.initial_stop=0; assert(!selector_actor(&holder,NULL)); sibling.initial_stop=1;
    struct md_entry_channel channel={0};
    atomic_store(&channel.adapter_native.state,MD_NATIVE_RUNNING);
    sibling.entry.execution=&channel; assert(!selector_actor(&holder,NULL)); sibling.entry.execution=NULL;
    holder.phase=IDLE; assert(selector_actor(&holder,NULL)==&holder);
    holder.entry.execution=&channel; assert(selector_actor(&holder,NULL)==&sibling);
    threads=previous; md_fd_selector_release(group); md_fd_selector_release(other);
}
static void duplicate_admission(int prepared) {
    struct thread t={.pid=123,.phase=IDLE,.ready=1};
    t.resources.files=md_fd_origins_new(); assert(t.resources.files);
    t.descriptors.selector=md_fd_selector_new(); assert(t.descriptors.selector);
    struct user_pt_regs regs={0}; regs.regs[8]=SYS_fcntl;
    regs.regs[0]=5; regs.regs[1]=F_DUPFD_CLOEXEC;
    struct seccomp_data call=syscall_description(&regs);
    struct md_fd_order busy={0};
    assert(md_fd_order_begin(t.resources.files,&busy,NULL)==1 && !md_fd_order_start(&busy));
    assert(!fd_duplicate_begin(&t,&call,&regs,MD_INTERCEPT_DISPATCH) && !t.descriptors.order.table);
    assert(!md_fd_order_complete(&busy));
    struct md_control_epoll *queue=md_control_epoll_new(); assert(queue);
    struct md_fd_origin_update update;
    assert(!md_fd_origins_prepare_object(t.resources.files,md_control_epoll_object(queue),0,&update));
    md_fd_origins_finish(&update,5);
    assert(md_control_epoll_admit_begin(queue)==1);
    assert(!fd_duplicate_begin(&t,&call,&regs,MD_INTERCEPT_DISPATCH) && !t.descriptors.order.table);
    assert(!md_control_epoll_admit_finish(queue,0));
    md_control_epoll_release(queue);
    if (!prepared) {
        assert(!md_fd_selector_has(t.descriptors.selector,MD_FD_SELECTOR_STATUS,3));
        assert(!md_fd_selector_mark(t.descriptors.selector,MD_FD_SELECTOR_STATUS,3));
    } else for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind)
        if (MD_FD_SANDBOX_SELECTORS&(1U<<kind)) assert(!md_fd_selector_mark(t.descriptors.selector,kind,-1));
    struct md_fd_object *object=md_descriptor_inode_new(&t.identity,S_IFIFO|0600); assert(object);
    assert(!md_fd_origins_prepare_object(t.resources.files,object,0,&update));
    md_fd_origins_finish(&update,5);
    struct md_fd_origins *peer=md_fd_origins_fork(t.resources.files,1); assert(peer);
    for (unsigned shared=0;shared<2;++shared)
    for (unsigned operation=0;operation<4;++operation) for (unsigned success=0;success<2;++success) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        t.entry.control=shared ? &channel : NULL; t.entry.origin=shared ? ENTRY_ADMISSION : ENTRY_ORDINARY;
        regs.regs[8]=operation<2 ? SYS_fcntl : operation==2 ? SYS_dup : SYS_dup3;
        regs.regs[1]=operation<2 ? (UINT64_C(1)<<32)|(operation ? F_DUPFD : F_DUPFD_CLOEXEC) : 6;
        regs.regs[2]=operation==3 ? O_CLOEXEC : 0;
        call=syscall_description(&regs);
        assert(!fd_duplicate_begin(&t,&call,&regs,MD_INTERCEPT_PROC));
        t.debug.options=PTRACE_O_TRACEEXEC;
        assert(!fd_duplicate_begin(&t,&call,&regs,MD_INTERCEPT_DISPATCH)); t.debug.options=0;
        t.seccomp.guest_filter_count=1;
        fd_expected_resume=PTRACE_SYSCALL; fd_resume_calls=0;
        checkpoints.trace=shared ? no_trace : fd_resume_trace; thread_index[t.pid%THREAD_BUCKETS]=&t;
        unsigned long cookie=MD_INTERCEPT_DISPATCH;
        assert(resource_call(&t,&call,shared ? NULL : &regs,&cookie));
        assert(fd_resume_calls==!shared && t.descriptors.running && t.descriptors.order.table);
        if (shared) {
            assert(t.entry.effect==fd_entry_complete && !t.entry.execution);
            assert(channel.native.number==call.nr && !memcmp(channel.native.args,call.args,sizeof(call.args)));
        }
        struct md_fd_object *before=md_fd_origins_object(peer,6,NULL); assert(!before);
        if (shared) fd_finish(&t,success ? 6 : -EPERM);
        else {
            checkpoints.trace=duplicate_exit_trace;
            duplicate_exit_result=success ? 6 : -EPERM; duplicate_exit_reads=0;
            fd_expected_resume=PTRACE_CONT;
            assert(descriptors_native_exit(&t));
            assert(duplicate_exit_reads==1 && fd_resume_calls==2);
        }
        t.entry.effect=NULL; t.entry.control=NULL; t.entry.origin=ENTRY_ORDINARY;
        assert(!t.descriptors.running && !t.descriptors.order.table);
        unsigned flags=0;
        struct md_fd_object *after=md_fd_origins_object(peer,6,&flags);
        assert(after==(success ? object : NULL));
        if (success) assert(flags==((operation==0 || operation==3) ? FD_CLOEXEC : 0));
        md_fd_object_release(after);
        assert(!md_fd_origins_close_range(peer,6,6,0));
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    regs.regs[8]=SYS_fcntl; regs.regs[1]=F_SETFL;
    call=syscall_description(&regs);
    assert(!fd_duplicate_begin(&t,&call,&regs,MD_INTERCEPT_DISPATCH));
    md_fd_object_release(object); md_fd_origins_release(peer); md_fd_origins_release(t.resources.files);
    md_fd_selector_release(t.descriptors.selector);
    puts("PASS duplicate: common Base/channel admission, shared authority, kernel failure, CLOEXEC and debugger fallback");
}
static void fd_shared_mutations(void) {
    const struct seccomp_data calls[]={
        {.nr=SYS_close,.args={5}}, {.nr=SYS_dup,.args={5}},
        {.nr=SYS_dup3,.args={5,6,O_CLOEXEC}},
        {.nr=SYS_fcntl,.args={5,F_DUPFD_CLOEXEC,6}},
        {.nr=SYS_fcntl,.args={5,F_SETFD,FD_CLOEXEC}},
        {.nr=SYS_close_range,.args={5,6,0}},
        {.nr=SYS_epoll_create1,.args={EPOLL_CLOEXEC}}};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        struct thread t={.pid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        t.resources.files=md_fd_origins_new(); assert(t.resources.files);
        struct md_fd_object *object=md_descriptor_inode_new(&t.identity,S_IFIFO|0600); assert(object);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare_object(t.resources.files,object,0,&update));
        md_fd_origins_finish(&update,5); md_fd_object_release(object);
        memset(&t.descriptors.registers,0xa5,sizeof(t.descriptors.registers));
        struct user_pt_regs untouched=t.descriptors.registers;
        fd_begin(&t,&calls[i],NULL,MD_INTERCEPT_FD);
        assert(t.descriptors.running && t.entry.effect==fd_entry_complete);
        assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==calls[i].nr);
        assert(!memcmp(channel.native.args,calls[i].args,sizeof(calls[i].args)));
        assert(!memcmp(&untouched,&t.descriptors.registers,sizeof(untouched)));
        assert(!descriptors_native_exit(&t));
        channel.call.reserved=MD_ENTRY_EFFECT_DONE;
        assert(entry_pending(&t));
        fd_finish(&t,-EBADF);
        assert(!t.descriptors.running && !t.descriptors.order.table && !t.close.closed.first);
        md_fd_origins_release(t.resources.files);
    }
    puts("PASS shared FD mutations: typed native effects, stable admission ownership and no machine context");
}
static void *private_descriptor_reader(void *arg) {
    int slot=*(const int *)arg;
    assert(!md_test_private_fd_table());
    unsigned before=md_test_open_fds();
    enum { PAIRS=10 };
    int pair[PAIRS][2];
    for (unsigned i=0;i<PAIRS;++i) assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair[i]));
    assert(dup3(pair[0][0],slot,O_CLOEXEC)==slot);
    assert(md_test_open_fds()==before+2*PAIRS);
    pid_t local=-1;
    assert(!md_pid_descriptor_read(slot,&local));
    pid_t leader=md_pid_descriptor_hint(getpid(),slot);
    struct md_ipc_inherited capture={0};
    assert(!md_ipc_inherited_capture(&capture));
    for (unsigned i=0;i<PAIRS;++i) for (unsigned side=0;side<2;++side) {
        struct md_ipc_socket_key key;
        int fd=pair[i][side];
        assert(!md_ipc_socket_identify(fd,&key));
        unsigned matched=0;
        for (unsigned j=0;j<capture.count;++j) matched+=key.cookie==capture.cookies[j];
        assert(matched==1 && !close(fd));
    }
    md_ipc_inherited_release(&capture);
    assert(md_test_open_fds()==before);
    assert(!close(slot));
    assert(!local && leader==getpid());
    return NULL;
}
static void private_descriptor_table(void) {
    int slot=(int)syscall(SYS_pidfd_open,getpid(),0);
    assert(slot>=0);
    pthread_t worker;
    assert(!pthread_create(&worker,NULL,private_descriptor_reader,&slot));
    assert(!pthread_join(worker,NULL));
    pid_t local=0;
    assert(!md_pid_descriptor_read(slot,&local) && local==getpid() && !close(slot));
}
static void pidfd_shared_birth(void) {
    for (unsigned translated=0;translated<2;++translated) for (unsigned failed=0;failed<2;++failed) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        struct thread t={.pid=123,.tgid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        t.resources.files=md_fd_origins_new(); assert(t.resources.files);
        struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL); assert(space);
        struct md_pid_identity *identity=NULL;
        assert(!md_pid_identity_prepare(space,&identity) && !md_pid_identity_publish(identity,t.pid,t.tgid));
        if (translated) t.resources.pid=t.resources.pid_group=identity;
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        const struct seccomp_data call={.nr=SYS_pidfd_open,.args={translated ? 1 : 123,0}};
        unsigned long cookie=MD_INTERCEPT_PROCESS;
        memset(&t.descriptors.registers,0xa5,sizeof(t.descriptors.registers));
        struct user_pt_regs untouched=t.descriptors.registers;
        assert(process_call(&t,&call,NULL,&cookie));
        assert(t.descriptors.running && t.entry.effect==fd_entry_complete);
        assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==SYS_pidfd_open);
        assert(channel.native.args[0]==123 && !channel.native.args[1]);
        assert(!memcmp(&untouched,&t.descriptors.registers,sizeof(untouched)));
        fd_finish(&t,failed ? -EINVAL : 7);
        assert(!t.descriptors.running && !t.descriptors.order.table);
        struct md_fd_object *object=md_fd_origins_object(t.resources.files,7,NULL);
        assert(md_pid_descriptor_identity(object)==(translated && !failed ? identity : NULL));
        md_fd_object_release(object); md_fd_origins_release(t.resources.files);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_pid_identity_release(identity); md_pid_namespace_release(space);
    }
    puts("PASS shared pidfd birth: translated identity, native effect and exact success/failure publication without registers");
}
static void process_remote_repair(void) {
    for (unsigned reading=0;reading<2;++reading) for (unsigned global=0;global<2;++global) {
        struct md_entry_channel channel={.state=MD_ENTRY_RUNNING,.call={.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        struct thread caller={.pid=123,.tgid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        struct thread target={.pid=456,.tgid=456,.memory=md_memory_new()};
        target.resources.access=md_process_access_new(NULL);
        assert(target.memory && target.resources.access);
        struct thread actor={.memory=global ? md_memory_new() : target.memory};
        assert(actor.memory);
        struct memory_execution repair={.actor=&actor,.global=(int)global,.stage=MEMORY_COPY};
        thread_index[caller.pid%THREAD_BUCKETS]=&caller;
        thread_index[target.pid%THREAD_BUCKETS]=&target;
        const struct seccomp_data call={.nr=reading ? SYS_process_vm_readv : SYS_process_vm_writev,
            .instruction_pointer=0x1000,.args={456,0x2000,1,0x3000,1,0}};
        unsigned long cookie=MD_INTERCEPT_PROCESS;
        memset(&caller.execution.registers,0xa5,sizeof(caller.execution.registers));
        struct user_pt_regs untouched=caller.execution.registers;
        memory_execution=&repair;
        assert(process_call(&caller,&call,NULL,&cookie));
        assert(caller.retries[1].mask&RETRY_MEMORY_ACCESS);
        assert(!caller.entry.effect && !caller.memory_op.remote);
        assert(atomic_load(&channel.state)==MD_ENTRY_RUNNING);
        memory_access_retry(&caller);
        assert(caller.retries[1].mask&RETRY_MEMORY_ACCESS && !caller.entry.effect);
        memory_execution=NULL;
        memory_access_retry(&caller);
        assert(!(caller.retries[1].mask&RETRY_MEMORY_ACCESS));
        assert(caller.memory_op.remote==target.memory && caller.entry.effect==process_entry_complete);
        assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==call.nr);
        assert(!memcmp(channel.native.args,call.args,sizeof(call.args)));
        assert(!memcmp(&untouched,&caller.execution.registers,sizeof(untouched)));
        assert(process_native_result(&caller,8)==8 && !caller.memory_op.remote);
        caller.entry.effect=NULL;
        caller.phase=DISPATCHING;
        atomic_store(&channel.state,MD_ENTRY_RUNNING);
        struct supervisor_control_request open={.command=MD_BUFFER_MEMORY_OPEN,.args={target.pid,O_PATH}};
        memory_execution=&repair;
        memory_buffer_control(&caller,&open,NULL);
        assert(caller.retries[1].mask&RETRY_MEMORY_ACCESS);
        assert(!caller.memory_op.exposure && atomic_load(&channel.state)==MD_ENTRY_RUNNING);
        memory_execution=NULL;
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        memory_access_retry(&caller);
        assert(caller.memory_op.exposure==target.memory && !debug_stop_reply && !caller.entry.control);
        md_memory_exposure_end(&caller.memory_op.exposure,0);
        caller.phase=IDLE; caller.entry.control=&channel; caller.entry.origin=ENTRY_ADMISSION;
        atomic_store(&channel.state,MD_ENTRY_RUNNING);
        const struct seccomp_data debug={.nr=SYS_ptrace,.args={PTRACE_PEEKDATA,target.pid,0x2000}};
        memory_execution=&repair;
        assert(debugger_call(&caller,&debug,NULL)==MD_DEBUG_CALL_HANDLED);
        assert(caller.retries[1].mask&RETRY_MEMORY_ACCESS && caller.memory_op.access_retry==debugger_call_retry);
        assert(atomic_load(&channel.state)==MD_ENTRY_RUNNING);
        memory_operation_discard(&caller);
        assert(!(caller.retries[1].mask&RETRY_MEMORY_ACCESS) && !caller.memory_op.access_retry);
        memory_execution=NULL;
        thread_index[caller.pid%THREAD_BUCKETS]=thread_index[target.pid%THREAD_BUCKETS]=NULL;
        md_process_access_release(target.resources.access);
        md_memory_release(target.memory);
        if (global) md_memory_release(actor.memory);
    }
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS remote memory admission: read/write, proc exposure and debugger share repair admission without registers or replay");
}
static void process_signal_admission(void) {
    const long calls[]={SYS_kill,SYS_tkill,SYS_tgkill,SYS_rt_sigqueueinfo,SYS_rt_tgsigqueueinfo};
    for (unsigned shared=0;shared<2;++shared) for (unsigned translated=0;translated<=shared;++translated)
    for (unsigned restricted=0;restricted<2;++restricted) for (unsigned host=0;host<2;++host)
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        struct md_entry_channel channel={.call={.number=calls[i],.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        struct thread caller={.pid=123,.tgid=123,.born=1,.signals.host=host,
            .seccomp.guest_filter_count=restricted};
        struct thread target={.pid=456,.tgid=456,.born=1,.signals.host=host};
        struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL); assert(space);
        struct md_pid_identity *identity=NULL;
        assert(!md_pid_identity_prepare(space,&identity) && !md_pid_identity_publish(identity,target.pid,target.tgid));
        if (translated) caller.resources.pid=identity;
        if (shared) { caller.entry.control=&channel; caller.entry.origin=ENTRY_ADMISSION; }
        struct seccomp_data call={.nr=calls[i],.instruction_pointer=0x1000,
            .args={translated ? 1 : target.pid,SIGUSR1,0x2000}};
        int group=calls[i]==SYS_tgkill || calls[i]==SYS_rt_tgsigqueueinfo;
        if (group) { call.args[1]=call.args[0]; call.args[2]=SIGUSR1; call.args[3]=0x2000; }
        memcpy(channel.call.args,call.args,sizeof(call.args));
        struct user_pt_regs regs={0}; memcpy(regs.regs,call.args,sizeof(call.args)); regs.regs[8]=call.nr;
        memset(&caller.execution.registers,0xa5,sizeof(caller.execution.registers));
        struct user_pt_regs untouched=caller.execution.registers;
        thread_index[caller.pid%THREAD_BUCKETS]=&caller;
        thread_index[target.pid%THREAD_BUCKETS]=&target;
        fd_expected_resume=PTRACE_CONT; fd_resume_calls=0;
        checkpoints.trace=shared ? no_trace : fd_resume_trace;
        if (shared && !translated && !restricted) {
            debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        }
        unsigned long cookie=MD_INTERCEPT_DISPATCH;
        assert(process_call(&caller,&call,shared ? NULL : &regs,&cookie));
        assert(caller.phase==IDLE && !caller.entry.execution && !caller.entry.stop.resume);
        assert(!memcmp(&untouched,&caller.execution.registers,sizeof(untouched)));
        assert(!memcmp(channel.call.args,call.args,sizeof(call.args)));
        if (!shared) {
            assert(fd_resume_calls==1 && !caller.entry.effect);
            call.args[group+1]=SIGCHLD; regs.regs[group+1]=SIGCHLD;
            caller.kernel_stopped=1;
            assert(process_call(&caller,&call,&regs,&cookie));
            assert(fd_resume_calls==2 && caller.phase==IDLE && !caller.kernel_stopped);
            assert(!caller.process_op.child_notice_target && caller.process_op.child_notice_continued==target.tgid);
            assert(retained_retirement_member(&caller,target.tgid));
            call.args[group+1]=SIGUSR1; regs.regs[group+1]=SIGUSR1;
            assert(process_call(&caller,&call,&regs,&cookie));
            assert(fd_resume_calls==3 && !caller.process_op.child_notice_continued);
        } else if (translated || restricted) {
            assert(caller.entry.effect==(translated ? process_entry_complete : entry_complete));
            assert(channel.native.number==call.nr && channel.native.args[0]==(unsigned)target.pid);
            assert(channel.native.args[group+1]==SIGUSR1);
            assert(!caller.entry.waiting && atomic_load(&channel.native.state)==MD_NATIVE_READY);
        } else {
            assert(!debug_stop_reply && !caller.entry.control && !caller.entry.effect);
            assert(channel.execution_action==MD_EXECUTION_NATIVE);
        }
        thread_index[caller.pid%THREAD_BUCKETS]=thread_index[target.pid%THREAD_BUCKETS]=NULL;
        md_pid_identity_release(identity); md_pid_namespace_release(space);
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS signal admission: native Base/channel return, restricted policy, translated PID and unchanged caller context");
}
static void process_shared_waits(void) {
    struct md_debugger *saved=debugger;
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    /* No positive PGID corresponds to -INT_MIN. The native kernel must
     * validate the selector, not receive a missing-group lookup result. */
    struct thread caller={0};
    struct seccomp_data extreme={.nr=SYS_wait4,.args={(uint64_t)INT32_MIN}};
    pid_t target;
    assert(!process_wait_target(&caller,&extreme,&target) && target==INT32_MIN);
    const struct seccomp_data calls[]={
        {.nr=SYS_wait4,.instruction_pointer=0x1000,.args={123,0x2000,WNOHANG,0x3000}},
        {.nr=SYS_waitid,.instruction_pointer=0x1000,.args={P_PID,123,0x2000,WEXITED|WNOWAIT,0x3000}},
        {.nr=SYS_waitid,.instruction_pointer=0x1000,.args={P_PID|(1UL<<32),123,0x2000,WEXITED|WNOWAIT,0x3000}},
        {.nr=SYS_waitid,.instruction_pointer=0x1000,.args={P_PGID|(1UL<<32),123,0x2000,WEXITED|WNOWAIT,0x3000}}};
    for (unsigned translated=0;translated<2;++translated) for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EXECUTION_BEGIN}};
        struct thread t={.pid=123,.tgid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL); assert(space);
        struct md_pid_identity *identity=NULL;
        assert(!md_pid_identity_prepare(space,&identity) && !md_pid_identity_publish(identity,t.pid,t.tgid));
        if (translated) t.resources.pid=t.resources.pid_group=identity;
        struct seccomp_data call=calls[i];
        call.args[i ? 1 : 0]=translated ? 1 : 123;
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        unsigned long cookie=translated ? MD_INTERCEPT_PROCESS : MD_INTERCEPT_DISPATCH;
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        assert(process_call(&t,&call,NULL,&cookie));
        assert(t.entry.effect==process_entry_complete && t.entry.waiting);
        assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==call.nr);
        assert(!memcmp(channel.native.args,calls[i].args,sizeof(call.args)));
        assert(!memcmp(&t.execution.request,&call,sizeof(call)));
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        assert(!process_wait_output(&t,-ECHILD));
        assert(process_native_result(&t,-ECHILD)==-ECHILD && !t.process_op.wait_result);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        assert(process_wait_interrupt(&t) && t.process_op.wait_recheck);
        assert(atomic_load(&channel.native.state)==MD_NATIVE_CANCELLED);
        t.entry.effect=NULL; t.entry.waiting=0;
        process_entry_complete(&t,-EINTR);
        assert(!t.process_op.wait_recheck && t.entry.effect==process_entry_complete);
        assert(atomic_load(&channel.native.state)==MD_NATIVE_READY);
        assert(!memcmp(channel.native.args,calls[i].args,sizeof(call.args)));
        channel.native.result=i ? 0 : 123;
        atomic_store(&channel.native.state,MD_NATIVE_DONE);
        assert(process_wait_interrupt(&t) && !t.process_op.wait_recheck);
        assert(atomic_load(&channel.native.state)==MD_NATIVE_DONE && channel.native.result==(i ? 0 : 123));
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_pid_identity_release(identity); md_pid_namespace_release(space);
    }
    md_debugger_destroy(debugger); debugger=saved;
    puts("PASS shared native waits: baseline/PID translation, cancelled-only retry, exact receipt and untouched register state");
}
static pid_t debug_reaped_child;
void __real_md_broker_entry_reply(struct md_namespace_broker *,struct md_entry_channel *,enum md_entry_outcome,long);
void __wrap_md_broker_entry_reply(struct md_namespace_broker *owner,struct md_entry_channel *channel,
        enum md_entry_outcome outcome,long result) {
    if (!debug_stop_reply) { __real_md_broker_entry_reply(owner,channel,outcome,result); return; }
    if (channel!=debug_stop_reply || outcome!=debug_reply_outcome || result!=debug_reply_value)
        fprintf(stderr,"entry reply: channel=%p expected=%p outcome=%d expected=%d result=%ld expected=%ld\n",
            (void *)channel,(void *)debug_stop_reply,outcome,debug_reply_outcome,result,debug_reply_value);
    assert(channel==debug_stop_reply && outcome==debug_reply_outcome && result==debug_reply_value);
    debug_stop_reply=NULL;
}
static void debug_wait_reaped(pid_t observer,pid_t child,int native_wait) {
    assert(observer==getpid() && native_wait); debug_reaped_child=child;
}
static void process_wait_signal_receipts(void) {
    const long calls[]={SYS_wait4,SYS_waitid};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) for (unsigned cancel=0;cancel<2;++cancel) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EFFECT_DONE}};
        struct thread t={.pid=123,.tgid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION,
            .effect=process_entry_complete,.waiting=1}};
        t.execution.request.nr=calls[i];
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        channel.native.result=-EINTR;
        atomic_store(&channel.native.state,cancel ? MD_NATIVE_CANCELLED : MD_NATIVE_DONE);
        debug_stop_reply=&channel;
        debug_reply_outcome=cancel ? MD_ENTRY_NEEDS_STOP : MD_ENTRY_COMPLETED;
        debug_reply_value=cancel ? RESTART_SIGNAL : -EINTR;
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=no_trace;
        entry_control(t.pid,&channel);
        assert(!t.entry.effect && !t.entry.control && !t.entry.waiting);
        if (cancel) {
            assert(!debug_stop_reply && t.entry.stop.resume==entry_restart_stopped);
            assert(t.entry.stop.reason==MD_CONTEXT_SIGNAL && t.execution.restart==RESTART_SIGNAL);
        } else {
            assert(!debug_stop_reply && !t.entry.stop.resume && channel.execution_action==MD_EXECUTION_RESULT);
        }
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS process wait receipts: cancelled signal boundary, completed EINTR and no register access");
}
static void memory_shared_detach(void) {
    for (unsigned queued=0;queued<2;++queued) {
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.tgid=123,.ready=1,.memory=md_memory_new(),
            .entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        assert(t.memory);
        struct seccomp_data call={.nr=SYS_shmdt,.instruction_pointer=0x1004,.args={0x2000}};
        struct md_resource_order before={0};
        if (queued) assert(md_memory_order_begin(t.memory,&before,NULL)==1 && !md_resource_order_start(&before));
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        unsigned long cookie=MD_INTERCEPT_DISPATCH;
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        checkpoints.trace=no_trace;
        assert(resource_call(&t,&call,NULL,&cookie));
        if (queued) {
            assert(debug_stop_reply==&channel && t.phase==MEMORY_WAIT && !t.entry.execution);
            assert(md_resource_order_state(&t.memory_op.order)==MD_RESOURCE_ORDER_QUEUED);
            assert(!md_resource_order_complete(&before)); memory_start(&t);
        }
        assert(!debug_stop_reply && t.phase==DISPATCHING && t.entry.execution==&channel);
        assert(channel.execution_action==MD_EXECUTION_GUEST && channel.execution.number==SYS_shmdt);
        assert(!memcmp(channel.execution.args,call.args,sizeof(call.args)));
        assert(t.memory_op.action==MEMORY_DETACH
            && md_resource_order_state(&t.memory_op.order)==MD_RESOURCE_ORDER_RUNNING);
        long value=queued ? -EINVAL : 0;
        assert(execution_complete(&t,&value)==EXECUTION_RETURN && value==(queued ? -EINVAL : 0));
        assert(!t.memory_op.action && !t.memory_op.order.queue);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        assert(!t.retries[0].mask && !t.retries[1].mask);
        md_memory_release(t.memory);
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS shared SysV detach: common memory turn, queued admission, exact retirement and no register access");
}
static void readiness_local_duplicate(void) {
    int previous_fd_ready=fd_ready;
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    checkpoints.trace=no_trace;
    const long results[]={14,-EMFILE,-EBADF,-EINTR};
    for (unsigned abandon=0;abandon<2;++abandon)
    for (unsigned i=0;i<sizeof(results)/sizeof(*results);++i) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_entry_channel channel={0};
        struct readiness_owner *o=calloc(1,sizeof(*o)); assert(o);
        struct thread t={.pid=123,.tgid=123,.readiness=o,.resources.files=files,.memory=md_memory_new(),
            .entry={.control=&channel,.execution=&channel}};
        assert(t.memory && !md_memory_buffers_prepare(t.memory,1,sizeof(struct md_epoll_frame),0,0));
        struct md_interception_buffers *pool=md_memory_buffers(t.memory);
        assert(!md_memory_buffers_mapped(t.memory,0x100000,md_buffers_size(pool)));
        assert(!md_buffers_take(pool,&t.fs.buffer));
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        struct md_epoll_frame *frame=span.data;
        frame->capacity=1; frame->output=0x200000;
        t.execution.request=(struct seccomp_data){.nr=SYS_epoll_pwait,.args={7,0,1,-1}};
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        assert(md_fd_order_begin(files,&o->files,NULL)==1 && !md_fd_order_start(&o->files));
        readiness_duplicate(&t);
        assert(t.entry.effect==readiness_duplicate_done && !t.entry.waiting);
        assert(channel.native.number==SYS_fcntl && channel.native.args[0]==7
            && channel.native.args[1]==F_DUPFD_CLOEXEC && !channel.native.args[2]);
        assert(o->loans[0].publication.table==files && readiness_descriptor(o,READINESS_NATIVE_QUEUE)==-1
            && !o->capture.channel && !o->received && !o->loans[0].delivery.files.table);
        channel.native.result=results[i];
        atomic_store(&channel.native.state,i==3 ? MD_NATIVE_READY : MD_NATIVE_DONE);
        if (!abandon) {
            if (i==3) atomic_store(&channel.native.state,MD_NATIVE_CANCELLED);
            channel.call.reserved=MD_ENTRY_EFFECT_DONE;
            debug_stop_reply=i ? &channel : NULL; debug_reply_outcome=MD_ENTRY_COMPLETED;
            debug_reply_value=i==3 ? RESTART_SIGNAL : results[i];
            entry_control(t.pid,&channel);
            assert(!debug_stop_reply);
            if (!i) {
                assert(t.entry.effect==readiness_effect_done && t.entry.control==&channel);
                assert(channel.native.number==SYS_epoll_pwait && channel.native.args[0]==14);
                assert(o->detached && !t.fs.buffer.pool);
                /* The next wait is already offered, without a CAPTURED/WAIT
                 * exchange. Teardown cancels this still-unexecuted effect. */
                atomic_store(&channel.native.state,MD_NATIVE_CANCELLED);
                t.entry.effect=NULL; t.entry.control=NULL;
            } else assert(!t.entry.effect && !t.entry.control);
            assert(!o->files.table && !o->loans[0].publication.table);
            assert(readiness_descriptor(o,READINESS_NATIVE_QUEUE)==(i ? -1 : 14) && o->native_caller==!i);
        }
        readiness_release(&t);
        assert(!t.readiness && !t.entry.effect);
        struct md_fd_order turn={0};
        struct md_fd_order *retiring=i ? &turn : &loan_retirements->files;
        if (i) assert(md_fd_order_begin(files,retiring,NULL)==1);
        assert(!md_fd_order_start(retiring));
        int number=-1;
        assert(md_fd_origins_loan_next(retiring,&number)==!i);
        if (!i) {
            assert(number==14 && loan_retirements && task_action_calls==1);
            assert(!md_fd_origins_close_range(files,14,14,0));
            task_action_release(loan_retirements);
        }
        assert(!loan_retirements && !task_action_calls);
        if (i) assert(!md_fd_order_complete(&turn));
        if (t.fs.buffer.pool) assert(!md_buffer_release(&t.fs.buffer));
        md_memory_release(t.memory);
        md_fd_origins_release(files); thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    close(fd_ready); fd_ready=previous_fd_ready;
    puts("PASS readiness local duplicate: exact loan publication, allocation errors, cancelled plans and terminal cleanup without capture or ADDFD");
}

static void interrupted_native_io(void) {
    /* A signal has arrived after guest admission, while the descriptor
     * owner was distinguishing a watch from an ordinary socket. */
    const long calls[]={SYS_read,SYS_readv,SYS_write,SYS_writev};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i)
    for (unsigned path=0;path<3;++path) {
        int committed=path==1;
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.phase=DISPATCHING,.entry.execution=&channel,
            .execution.request={.nr=calls[i],.args={0,0x1234,1},.instruction_pointer=0x2004}};
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        siginfo_t info={.si_signo=SIGTERM,.si_code=SI_USER};
        assert(!md_signal_delivery_hold(&t.signals.delivery,&info));
        debug_stop_reply=&channel;
        debug_reply_outcome=committed ? MD_ENTRY_COMPLETED : MD_ENTRY_NEEDS_STOP;
        /* Until the actual IO, a ready FD, EBADF and a blocking wait are
         * indistinguishable. A pending signal is not a restart result. */
        debug_reply_value=committed ? 1 : 0;
        if (path==2) {
            channel.call=(struct md_entry_request){.number=calls[i],.args={0,0x1234,1}};
            channel.instruction_pointer=0x2004;
            t.phase=IDLE; t.entry.execution=NULL;
            t.entry.control=&channel; t.entry.origin=ENTRY_ADMISSION;
            t.execution.request=(struct seccomp_data){0};
            native_continue(&t);
            assert(t.execution.request.nr==calls[i] && t.execution.request.instruction_pointer==0x2004);
        } else entry_execution_finish(&t,committed ? 1 : MD_CALL_NATIVE);
        assert(!debug_stop_reply && !t.entry.effect && md_signal_delivery_pending(&t.signals.delivery));
        if (committed) assert(channel.execution_action==MD_EXECUTION_RESULT && channel.return_checkpoint);
        else assert(t.entry.stop.resume && !t.execution.restart);
        md_signal_delivery_clear(&t.signals.delivery);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS native IO: kernel decides interruption of unstarted IO, committed data is not retried");
}

static void freezer_write(struct md_cgroup_view *view,struct md_cgroup_namespace *ns,
        int root,const struct thread *t,const char *name,const char *value) {
    int fd=openat(root,name,O_PATH|O_CLOEXEC); assert(fd>=0);
    const struct md_control_file_ops *ops;
    void *control;
    assert(!md_cgroup_open(view,fd,O_WRONLY,&t->identity,ns,NULL,&ops,&control));
    close(fd);
    struct md_control_actor actor={.pid=t->pid,.identity=&t->identity,.resources=&t->resources};
    assert(ops->write(control,&actor,value,1,0)==1);
    ops->release(control);
}

static void freezer_entry_return(void) {
    assert(!freezer && !freezer_enabled && !freezer_generation && !threads && !tasks);
    char temporary[]="freezer-entry-XXXXXX";
    assert(mkdtemp(temporary));
    int parent=open(temporary,O_DIRECTORY|O_RDONLY|O_CLOEXEC); assert(parent>=0);
    freezer=md_cgroup_member_new(); assert(freezer);
    struct thread t={.pid=getpid(),.tgid=getpid(),.born=1,.resources.cgroup=freezer};
    struct md_cgroup_namespace *ns=md_cgroup_namespace_new(freezer,NULL); assert(ns);
    struct md_cgroup_view *view=md_cgroup_mount(freezer,parent,0,&t.identity,ns,NULL); assert(view);
    int root=md_cgroup_open_root(view,ns); assert(root>=0);
    assert(!md_cgroup_mkdir(view,root,"leaf",&t.identity));
    md_cgroup_member_publish(freezer,t.pid,t.tgid,NULL,NULL);
    freezer_write(view,ns,root,&t,"leaf/cgroup.procs","0");
    threads=thread_index[t.pid%THREAD_BUCKETS]=&t;
    debug_reply_outcome=MD_ENTRY_COMPLETED;
    for (unsigned path=0;path<3;++path) for (int freeze=1;freeze>=0;--freeze) {
        struct md_entry_channel channel={.call={.number=SYS_read,.args={7,0x1000,1}}};
        t.execution.request=entry_request(&channel);
        if (path==2) {
            t.entry.control=&channel; t.entry.origin=ENTRY_ADMISSION;
        } else {
            t.phase=DISPATCHING; t.entry.execution=&channel;
            assert(entry_has_guest_receipt(&t));
        }
        /* Freeze after admission, while read classification still owns the
         * channel. No second generation or unrelated signal can rescue it. */
        freezer_write(view,ns,root,&t,"leaf/cgroup.freeze",freeze ? "1" : "0");
        freezer_progress();
        assert(md_cgroup_member_freezing(freezer)==freeze);
        assert(freezer_enabled==freeze);
        uint64_t generation=freezer_generation;
        freezer_write(view,ns,root,&t,"leaf/cgroup.procs","0");
        freezer_progress();
        assert(freezer_generation==generation);
        debug_stop_reply=&channel; debug_reply_value=path==1;
        if (path==2) native_continue(&t);
        else entry_execution_finish(&t,path==1 ? 1 : MD_CALL_NATIVE);
        assert(!debug_stop_reply && t.phase==IDLE && !t.entry.execution && !t.entry.control);
        assert(channel.execution_action==(path==1 ? MD_EXECUTION_RESULT : MD_EXECUTION_NATIVE));
        assert(channel.return_checkpoint==(unsigned)freeze);
    }
    /* A vacant frozen destination still matters for clone into cgroup,
     * but removing it must retire the last launch-wide request. */
    assert(!md_cgroup_mkdir(view,root,"empty",&t.identity));
    freezer_write(view,ns,root,&t,"empty/cgroup.freeze","1");
    freezer_progress();
    assert(freezer_enabled && !freezer_requested(&t));
    assert(!md_cgroup_rmdir(view,root,"empty",&t.identity));
    freezer_progress();
    assert(!freezer_enabled);
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    threads=thread_index[t.pid%THREAD_BUCKETS]=NULL;
    close(root); md_cgroup_release(view); md_cgroup_namespace_release(ns);
    md_cgroup_member_release(freezer); freezer=NULL;
    freezer_generation=0;
    close(parent); assert(!md_private_tree_discard(AT_FDCWD,temporary));
    puts("PASS freezer: native and completed resident returns observe freeze and thaw");
}

static void adapter_native_receipts(void) {
    interrupted_native_io();
    struct md_entry_channel local={0};
    struct thread owner={.phase=DISPATCHING,.entry.execution=&local};
    assert(!entry_native_journal(&owner) && !entry_fence_drained(&owner));
    const unsigned states[]={MD_NATIVE_READY,MD_NATIVE_DONE,MD_NATIVE_CANCELLED};
    for (unsigned i=0;i<sizeof(states)/sizeof(*states);++i) {
        local.adapter_native.number=SYS_recvmsg;
        local.adapter_native.result=states[i]==MD_NATIVE_READY ? 0 : -EINTR;
        atomic_store(&local.adapter_native.state,states[i]);
        assert(entry_native_journal(&owner)==&local.adapter_native && entry_fence_drained(&owner));
        assert(!entry_effect_observe(&owner));
        assert(atomic_load(&local.adapter_native.state)==(states[i]==MD_NATIVE_DONE ? MD_NATIVE_DONE : MD_NATIVE_CANCELLED));
        assert(local.adapter_native.result==-EINTR && !owner.entry.control && !owner.entry.effect);
        owner.descriptors.running=1;
        assert(!entry_fence_drained(&owner)); owner.descriptors.running=0;
    }
    atomic_store(&local.adapter_native.state,MD_NATIVE_EMPTY);
    assert(!entry_native_journal(&owner) && !entry_effect_observe(&owner) && !entry_fence_drained(&owner));
    /* Native-result ownership is published on every receipt, not inferred
     * from the guest syscall number or retained from the preceding request. */
    for (unsigned managed=0;managed<2;++managed) {
        owner.descriptors.job=managed ? MD_FD_DUPLICATE_BEGIN : 0;
        owner.entry.control=&local;
        local.adapter_native_managed=!managed;
        debug_stop_reply=&local; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        assert(entry_reply(&owner,0,0) && !debug_stop_reply);
        assert(local.adapter_native_managed==managed && !owner.entry.control);
    }
    owner.descriptors.job=0;
    const long native_calls[]={SYS_gettid,SYS_recvmsg};
    for (unsigned retained=0;retained<2;++retained)
    for (unsigned i=0;i<sizeof(native_calls)/sizeof(*native_calls);++i) {
        local.call=(struct md_entry_request){.number=native_calls[i]};
        owner=(struct thread){.pid=123,.entry={.control=&local,.origin=ENTRY_ADMISSION}};
        thread_index[owner.pid%THREAD_BUCKETS]=&owner;
        debug_stop_reply=&local; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        if (retained) {
            owner.phase=DISPATCHING;
            owner.entry.control=NULL; owner.entry.origin=ENTRY_ORDINARY; owner.entry.execution=&local;
            owner.execution.request.nr=native_calls[i];
            entry_execution_finish(&owner,MD_CALL_NATIVE);
        } else native_continue(&owner);
        assert(!debug_stop_reply && !owner.entry.control && !owner.entry.effect);
        assert(owner.phase==IDLE && !owner.entry.execution);
        assert(local.execution_action==MD_EXECUTION_NATIVE && !local.adapter_native_managed);
        thread_index[owner.pid%THREAD_BUCKETS]=NULL;
    }
    for (unsigned retained=0;retained<2;++retained) {
        local.call=(struct md_entry_request){.number=SYS_gettid};
        owner=(struct thread){.pid=123,.entry={.control=&local,.origin=ENTRY_ADMISSION},
            .seccomp.guest_filter_count=1};
        thread_index[owner.pid%THREAD_BUCKETS]=&owner;
        if (retained) {
            owner.phase=DISPATCHING;
            owner.entry.control=NULL; owner.entry.origin=ENTRY_ORDINARY; owner.entry.execution=&local;
            owner.execution.request.nr=SYS_gettid;
            entry_execution_finish(&owner,MD_CALL_NATIVE);
        } else native_continue(&owner);
        assert(owner.entry.control==&local && owner.entry.effect && !owner.entry.waiting);
        assert(atomic_load(&local.native.state)==MD_NATIVE_READY && local.native.number==SYS_gettid);
        thread_index[owner.pid%THREAD_BUCKETS]=NULL;
    }
    const long results[]={0,-EACCES,-ENOTTY,-EINTR};
    const long calls[]={SYS_ioctl,SYS_connect,SYS_recvmsg,SYS_readv};
    for (unsigned call=0;call<sizeof(calls)/sizeof(*calls);++call)
    for (unsigned i=0;i<sizeof(results)/sizeof(*results);++i) for (unsigned cancel=0;cancel<2;++cancel) {
        if (cancel && results[i]!=-EINTR) continue;
        struct md_entry_channel channel={.call={.number=SYS_ioctl,.reserved=MD_ENTRY_NATIVE_REQUEST,
            .args={7,TCSETSW2,0x12340}}};
        channel.call.number=calls[call];
        if (call) { channel.call.args[1]=0x12340; channel.call.args[2]=0; }
        struct thread t={.pid=123,.phase=DISPATCHING,.entry={.execution=&channel}};
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=no_trace;
        entry_control(t.pid,&channel);
        assert(t.entry.effect==entry_adapter_native_done && t.entry.waiting);
        assert(channel.native.number==calls[call] && !memcmp(channel.native.args,channel.call.args,sizeof(channel.call.args)));
        assert(atomic_load(&channel.native.state)==MD_NATIVE_READY);
        channel.call.reserved=MD_ENTRY_EFFECT_DONE;
        channel.native.result=results[i];
        atomic_store(&channel.native.state,cancel ? MD_NATIVE_CANCELLED : MD_NATIVE_DONE);
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED;
        debug_reply_value=cancel ? RESTART_SIGNAL : results[i];
        entry_control(t.pid,&channel);
        assert(!debug_stop_reply && !t.entry.effect && !t.entry.control && !t.entry.waiting);
        assert(t.entry.execution==&channel && t.phase==DISPATCHING && !t.entry.stop.resume);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS C native effects: typed operands, exact receipts, cancelled-only restart and retained C owner without registers");
}

static void duplicate_entry_receipts(void) {
    const long numbers[]={SYS_dup,SYS_dup3,SYS_fcntl};
    for (unsigned i=0;i<sizeof(numbers)/sizeof(*numbers);++i) for (unsigned cancel=0;cancel<2;++cancel) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.phase=DISPATCHING,.resources.files=files,.entry.execution=&channel};
        if (numbers[i]==SYS_dup3) {
            struct stat st={.st_mode=S_IFCHR|0666};
            struct md_control_file device=md_full_device_new(&st,NULL); assert(device.ops);
            struct md_proc_file *file=md_proc_file_open_control(device.ops,device.context,
                &(struct md_control_opener){.identity=&t.identity},O_RDWR); assert(file);
            md_control_file_release(device);
            struct md_fd_origin_update update;
            assert(!md_fd_origins_prepare_object(files,md_proc_file_object(file),0,&update));
            md_fd_origins_finish(&update,9); md_proc_file_release(file);
        }
        t.execution.request=(struct seccomp_data){.nr=(int)numbers[i],.arch=AUDIT_ARCH_AARCH64,
            .args={5,i==1 ? 9 : i==2 ? F_DUPFD_CLOEXEC : 0,i==1 ? O_CLOEXEC : 0}};
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        memset(&t.descriptors.registers,0x5a,sizeof(t.descriptors.registers));
        struct user_pt_regs original=t.execution.registers,internal=t.descriptors.registers;
        struct md_fd_observation view; assert(!md_fd_origins_observe(files,5,&view));
        channel.call=(struct md_entry_request){.number=MD_FD_DUPLICATE_BEGIN,.reserved=MD_ENTRY_FD_CONTROL};
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=no_trace;
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=view.selectors;
        entry_control(t.pid,&channel);
        assert(!debug_stop_reply && t.descriptors.job==MD_FD_DUPLICATE_BEGIN && !t.entry.control);
        assert(channel.adapter_native_managed);
        assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
        channel.call.number=numbers[i]; channel.call.reserved=MD_ENTRY_NATIVE_REQUEST;
        memcpy(channel.call.args,t.execution.request.args,sizeof(channel.call.args));
        entry_control(t.pid,&channel);
        assert(t.descriptors.running && t.entry.effect==fd_entry_complete);
        assert(channel.native.number==numbers[i] && !memcmp(channel.native.args,channel.call.args,sizeof(channel.call.args)));
        channel.call.reserved=MD_ENTRY_EFFECT_DONE;
        channel.native.result=cancel ? -EINTR : 9;
        atomic_store(&channel.native.state,cancel ? MD_NATIVE_CANCELLED : MD_NATIVE_DONE);
        debug_stop_reply=&channel; debug_reply_value=cancel ? RESTART_SIGNAL : 9;
        entry_control(t.pid,&channel);
        assert(!debug_stop_reply && !t.descriptors.running && !t.entry.control && !t.entry.effect);
        assert(t.descriptors.duplicate_result==(cancel ? -1 : 9));
        assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
        assert(!!t.close.closed.first==(numbers[i]==SYS_dup3 && !cancel));
        channel.call=(struct md_entry_request){.number=MD_FD_DUPLICATE_END,.reserved=MD_ENTRY_FD_CONTROL};
        debug_stop_reply=&channel; debug_reply_value=0;
        entry_control(t.pid,&channel);
        assert(!debug_stop_reply && !t.descriptors.job && !t.descriptors.order.table);
        assert(!t.close.closed.first);
        assert(!channel.adapter_native_managed);
        assert(!memcmp(&original,&t.execution.registers,sizeof(original)));
        assert(!memcmp(&internal,&t.descriptors.registers,sizeof(internal)));
        assert(t.phase==DISPATCHING && t.entry.execution==&channel);
        thread_index[t.pid%THREAD_BUCKETS]=NULL; md_fd_origins_release(files);
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS shared duplicate: exact table turn, typed effect, cancellation and unchanged registers");
}
static struct thread *duplicate_close_owner;
static unsigned duplicate_close_flushes,duplicate_close_disposals;
static long duplicate_close_result;
static long duplicate_close_resume(struct md_control_pending *pending,void *data,size_t size) {
    assert(pending && !data && !size);
    assert(!duplicate_close_owner->descriptors.order.table && !duplicate_close_owner->descriptors.job);
    return duplicate_close_result;
}
static void duplicate_close_dispose(struct md_control_pending *pending) {
    assert(pending); ++duplicate_close_disposals;
}
static long duplicate_close_flush(void *context,const struct md_control_actor *actor,
        struct md_control_pending **pending) {
    (void)context;
    static struct md_control_pending completion={.resume=duplicate_close_resume,.dispose=duplicate_close_dispose};
    assert(actor->pid==123 && !duplicate_close_owner->descriptors.order.table);
    ++duplicate_close_flushes;
    if (duplicate_close_result==MD_OPERATION_PENDING) *pending=&completion;
    return duplicate_close_result;
}
static void duplicate_close_transport(void) {
    for (unsigned resident=0;resident<2;++resident) for (unsigned deferred=0;deferred<3;++deferred) {
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_entry_channel channel={.call={.number=MD_FD_DUPLICATE_END,.reserved=MD_ENTRY_FD_CONTROL}};
        struct thread t={.pid=123,.phase=DISPATCHING,.resources.files=files,
            .entry.execution=resident ? &channel : NULL,.descriptors.job=MD_FD_DUPLICATE_BEGIN};
        struct stat st={.st_mode=S_IFCHR|0666};
        struct md_control_file device=md_full_device_new(&st,NULL); assert(device.ops);
        struct md_control_file_ops ops=*device.ops; ops.flush=duplicate_close_flush;
        struct md_proc_file *file=md_proc_file_open_control(&ops,device.context,
            &(struct md_control_opener){.identity=&t.identity},O_RDWR); assert(file);
        md_control_file_release(device);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare_object(files,md_proc_file_object(file),0,&update));
        md_fd_origins_finish(&update,9);
        md_proc_file_release(file);
        assert(md_fd_order_begin(files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        assert(!md_fd_origins_close_collect(files,9,9,0,&t.close.closed));
        assert(t.close.closed.first);
        duplicate_close_owner=&t; duplicate_close_flushes=duplicate_close_disposals=0;
        duplicate_close_result=deferred ? MD_OPERATION_PENDING : 0;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=no_trace;
        debug_stop_reply=&channel; debug_reply_value=0;
        debug_reply_outcome=resident ? MD_ENTRY_COMPLETED : MD_ENTRY_DECLINED;
        entry_control(t.pid,&channel);
        if (resident && deferred) {
            assert(debug_stop_reply && t.entry.control==&channel && t.entry.wait_complete);
            assert(!t.descriptors.order.table && !t.descriptors.job && t.close.pending);
            assert(duplicate_close_flushes==1 && !duplicate_close_disposals);
            if (deferred==2) entry_wait_complete(&t,-EINTR);
            else { duplicate_close_result=-EIO; close_progress(&t); }
        }
        assert(!debug_stop_reply && !t.entry.control && !t.resume_lost);
        assert(t.phase==DISPATCHING && t.entry.execution==(resident ? &channel : NULL));
        if (resident) {
            assert(!t.descriptors.job && !t.descriptors.order.table && !t.close.closed.first);
            assert(duplicate_close_flushes==1 && duplicate_close_disposals==!!deferred);
            assert(!t.close.pending && !t.close.complete && !t.entry.wait_complete);
        }
        else {
            assert(t.descriptors.job==MD_FD_DUPLICATE_BEGIN && t.close.closed.first);
            assert(!duplicate_close_flushes);
            assert(md_fd_order_state(&t.descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
            assert(!md_fd_order_complete(&t.descriptors.order));
            close_detach(&t);
        }
        thread_index[t.pid%THREAD_BUCKETS]=NULL; md_fd_origins_release(files);
    }
    duplicate_close_owner=NULL;
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS duplicate close transport: released table turn, provider completion/interruption and Base context admission without reading a running task");
}
static long mapping_unexpected(void *context,const struct md_control_actor *actor,
        unsigned protection,unsigned flags,struct md_control_pending **pending) {
    (void)context; (void)actor; (void)protection; (void)flags; (void)pending;
    assert(!"provider called before C admission"); return -EIO;
}
static void mapping_shared_provider(void) {
    for (unsigned route=0;route<2;++route) for (unsigned queued=0;queued<2;++queued)
    for (unsigned valid=0;valid<2;++valid) {
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.tgid=123,.ready=1,.memory=md_memory_new(),
            .shm_space=md_shm_space_new(),.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        t.resources.files=md_fd_origins_new();
        assert(t.memory && t.shm_space && t.resources.files);
        struct stat st={.st_mode=S_IFCHR|0666};
        struct md_control_file device=md_full_device_new(&st,NULL); assert(device.ops);
        struct md_control_file_ops ops=*device.ops; ops.mapping=mapping_unexpected;
        struct md_proc_file *file=md_proc_file_open_control(&ops,device.context,
            &(struct md_control_opener){.identity=&t.identity},O_RDONLY); assert(file);
        md_control_file_release(device);
        struct md_fd_origin_update update;
        assert(!md_fd_origins_prepare_object(t.resources.files,md_proc_file_object(file),0,&update));
        md_fd_origins_finish(&update,5);
        struct seccomp_data call={.nr=SYS_mmap,.args={0,valid ? 4096 : 0,PROT_READ,MAP_SHARED,5,0}};
        struct md_resource_order before={0};
        if (queued) assert(md_memory_order_begin(t.memory,&before,NULL)==1
            && !md_resource_order_start(&before));
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        const struct user_pt_regs untouched=t.execution.registers;
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED;
        debug_reply_value=valid ? 0 : -EINVAL; checkpoints.trace=no_trace;
        if (route) proc_lookup_begin(&t,&call,NULL);
        else memory_begin(&t,&call,NULL,MEMORY_KERNEL);
        if (queued) {
            assert(t.phase==MEMORY_WAIT && !t.entry.execution && debug_stop_reply==&channel);
            assert(!md_resource_order_complete(&before)); memory_start(&t);
        }
        assert(!debug_stop_reply && !t.entry.stop.resume && !t.entry.effect);
        assert(!t.memory_op.order.queue && !t.memory_op.files.table && !t.memory_op.action);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        if (valid) {
            assert(t.phase==DISPATCHING && t.entry.execution==&channel && t.proc.file==file);
            assert(channel.execution_action==MD_EXECUTION_GUEST && channel.execution.number==SYS_mmap);
            assert(!memcmp(channel.execution.args,call.args,sizeof(call.args)));
        } else assert(t.phase==IDLE && !t.proc.file && channel.execution_action==MD_EXECUTION_RESULT);
        md_proc_file_release(t.proc.file); md_proc_file_release(file);
        md_fd_origins_release(t.resources.files);
        assert(!md_shm_space_release(&t.shm_space)); md_memory_release(t.memory);
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS provider mmap: memory/proc ingress, queued admission and validation without registers or held turns");
}
static long mapping_lost_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_GET_SYSCALL_INFO && pid==MODEL_TID && address && data);
    errno=ESRCH; return -1;
}
static void mapping_lost_before_call(void) {
    assert(!threads && !mapping_execution && !mapping_barrier);
    struct thread peer={.pid=MODEL_TID+1,.tgid=MODEL_TID+1,.born=1,.kernel_stopped=1};
    struct thread t={.pid=MODEL_TID,.tgid=MODEL_TID,.born=1,.kernel_stopped=1,.next=&peer};
    t.resources.files=md_fd_origins_new(); assert(t.resources.files);
    peer.resources.files=md_fd_origins_fork(t.resources.files,1);
    assert(peer.resources.files==t.resources.files);
    struct md_interception_abi saved=abi;
    long (*previous)(int,pid_t,void *,void *)=checkpoints.trace;
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    abi.task_call=0x1000; abi.task_return=0x1004;
    assert(!thread_index[t.pid%THREAD_BUCKETS]);
    thread_index[t.pid%THREAD_BUCKETS]=threads=&t; checkpoints.trace=mapping_lost_trace;
    for (int detach=0;detach<2;++detach) {
        struct mapping_owner *owner=calloc(1,sizeof(*owner)); assert(owner);
        *owner=(struct mapping_owner){.caller=t.pid,.file=1,.admitted=1,.guarded=1,
            .memory=md_memory_new(),.space=md_shm_space_new(),
            .request={.source=-1,.size=4096,.protection=PROT_READ,.flags=MAP_SHARED}};
        assert(owner->memory && owner->space);
        t.memory_op.mapping=owner; t.resume_lost=0;
        assert(mapping_direct_start(&t)==-ESRCH && t.resume_lost && !owner->direct.call.stage);
        assert(mapping_execution==owner && !md_task_quiesce_ready(mapping_barrier));
        assert(md_task_quiesce_contains(mapping_barrier,peer.pid));
        struct md_fd_order next={0};
        assert(!md_fd_order_begin(peer.resources.files,&next,NULL));
        task_continuations_ready=0;
        if (detach) memory_operation_discard(&t);
        else mapping_complete(owner,(struct md_task_helper_result){.value=-ESRCH,.descriptor=-1});
        uint64_t wakes;
        assert(task_continuations_ready && read(fd_ready,&wakes,sizeof(wakes))==sizeof(wakes) && wakes==1);
        assert(!t.memory_op.mapping && !mapping_execution && md_task_quiesce_ready(mapping_barrier));
        assert(!md_task_quiesce_contains(mapping_barrier,t.pid)
            && !md_task_quiesce_contains(mapping_barrier,peer.pid));
        assert(!md_fd_origins_has_loans(peer.resources.files));
        assert(!md_fd_order_start(&next) && !md_fd_order_complete(&next));
    }
    md_task_quiesce_destroy(mapping_barrier); mapping_barrier=NULL;
    md_fd_origins_release(peer.resources.files); md_fd_origins_release(t.resources.files);
    close(fd_ready); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    thread_index[t.pid%THREAD_BUCKETS]=threads=NULL; checkpoints.trace=previous; abi=saved;
    puts("PASS mapping: caller lost before task call releases borrowed stop, loan and shared FD turn");
}
static void mapping_shared_admission(void) {
    for (unsigned valid=0;valid<2;++valid) for (unsigned queued=0;queued<2;++queued) {
        struct md_entry_channel channel={.call={.number=MD_BUFFER_MEMORY_MAP,
            .reserved=MD_ENTRY_BUFFER_CONTROL}};
        struct thread t={.pid=123,.tgid=123,.phase=DISPATCHING,.entry.execution=&channel,
            .memory=md_memory_new(),.shm_space=md_shm_space_new(),.control.mapping_fd=-1,
            .execution.request={.nr=SYS_mmap,.args={0,4096,PROT_READ,MAP_SHARED}}};
        assert(t.memory && t.shm_space && !md_memory_buffers_prepare(t.memory,1,4096,0,0));
        assert(!md_buffers_take(md_memory_buffers(t.memory),&t.fs.buffer));
        if (valid) {
            struct stat st={.st_mode=S_IFCHR|0666};
            struct md_control_file device=md_full_device_new(&st,NULL); assert(device.ops);
            t.proc.file=md_proc_file_open_control(device.ops,device.context,
                &(struct md_control_opener){.identity=&t.identity},O_RDWR);
            md_control_file_release(device);
            t.control.mapping_fd=memfd_create("mapping-admission",MFD_CLOEXEC);
            assert(t.proc.file && t.control.mapping_fd>=0 && !ftruncate(t.control.mapping_fd,4096));
        }
        struct md_resource_order before={0};
        if (queued) assert(md_memory_order_begin(t.memory,&before,NULL)==1
            && !md_resource_order_start(&before));
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        memset(&t.fs.registers,0x5a,sizeof(t.fs.registers));
        struct user_pt_regs execution=t.execution.registers,control=t.fs.registers;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=no_trace;
        if (valid) {
            /* A rejected admission owns neither a prior mapping nor the
             * provider descriptor awaiting a valid request. */
            struct mapping_owner prior={.caller=t.pid};
            int source=t.control.mapping_fd;
            t.memory_op.mapping=&prior;
            debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=-EPERM;
            entry_control(t.pid,&channel);
            assert(!debug_stop_reply && t.memory_op.mapping==&prior && t.control.mapping_fd==source);
            t.memory_op.mapping=NULL;
        }
        debug_stop_reply=&channel;
        debug_reply_outcome=valid ? MD_ENTRY_NEEDS_STOP : MD_ENTRY_COMPLETED;
        debug_reply_value=valid ? 0 : -EBADF;
        entry_control(t.pid,&channel);
        if (queued && valid) {
            assert(debug_stop_reply==&channel && !t.entry.stop.resume && t.memory_op.mapping);
            assert(md_resource_order_state(&t.memory_op.mapping->order)==MD_RESOURCE_ORDER_QUEUED);
        }
        if (queued) assert(!md_resource_order_complete(&before));
        if (valid) {
            if (queued) mapping_start(&t);
            assert(!debug_stop_reply && t.memory_op.mapping && !t.memory_op.mapping->admitted);
            assert(t.entry.stop.resume==mapping_admitted && t.entry.stop.reason==MD_CONTEXT_MEMORY);
            assert(t.memory_op.mapping->request.size==4096 && t.control.mapping_fd==-1);
            memory_operation_discard(&t);
            assert(!t.memory_op.mapping);
            retry_clear(&t,RETRY_MAPPING);
        } else assert(!debug_stop_reply && !t.memory_op.mapping && !t.entry.stop.resume);
        assert(!memcmp(&execution,&t.execution.registers,sizeof(execution)));
        assert(!memcmp(&control,&t.fs.registers,sizeof(control)));
        md_proc_file_release(t.proc.file);
        assert(!buffer_release(&t) && !md_shm_space_release(&t.shm_space));
        md_memory_release(t.memory);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS mapping admission: typed preparation, queued turn, rejection and cancellation without register transport");
}
static void signal_group_resource(void) {
    struct thread *saved_threads=threads;
    struct md_task_registry *saved_tasks=tasks;
    tasks=md_task_registry_create(); assert(tasks);
    for (unsigned host=0;host<2;++host) {
        struct md_interception_abi abi={.raw_gate=0x2000000040,.host_policy=host};
        struct md_interception_program program;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        for (unsigned original=0;original<2;++original) {
            struct seccomp_data call={.nr=SYS_rt_tgsigqueueinfo,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=abi.raw_gate+original*4};
            uint32_t decision;
            assert(!md_seccomp_program_eval(&filter,&call,&decision));
            assert(original ? decision!=SECCOMP_RET_ALLOW : decision==SECCOMP_RET_ALLOW);
        }
        const unsigned services[]={MD_GUEST_PID_SIGNAL_GROUP,MD_GUEST_FD_CHANNEL,MD_GUEST_BUFFER,
            MD_GUEST_PROC_IMAGE,MD_GUEST_SHM,MD_GUEST_IPC,MD_GUEST_MAP_IMAGE};
        for (unsigned i=0;i<sizeof(services)/sizeof(*services);++i) {
            struct seccomp_data call={.nr=SYS_prctl,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=abi.raw_gate,.args={services[i]}};
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result) && result==SECCOMP_RET_USER_NOTIF);
        }
        struct md_entry_channel channel={.call={.number=MD_GUEST_PID_SIGNAL_GROUP,
            .reserved=MD_ENTRY_RESOURCE_CONTROL}};
        struct thread t={.pid=getpid(),.tgid=getpid(),.born=1,.phase=DISPATCHING,
            .signals.host=host,.entry.execution=&channel,.execution.request={.nr=SYS_kill}};
        threads=&t; thread_index[t.pid%THREAD_BUCKETS]=&t;
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        const unsigned long args[4]={0};
        checkpoints.trace=no_trace;
        long selected=(long)t.pid<<1;
        assert(!kill(0,0));
        long result=resource_control(&t,MD_GUEST_PID_SIGNAL_GROUP,0,args);
        if (result!=selected)
            fprintf(stderr,"signal group: pid=%d pgid=%d result=%ld expected=%ld\n",
                t.pid,getpgid(t.pid),result,selected);
        assert(result==selected);
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=selected;
        entry_control(t.pid,&channel); assert(!debug_stop_reply);
        assert(!resource_control(&t,MD_GUEST_PID_SIGNAL_GROUP,0,(unsigned long[4]){0,t.pid}));
        assert(resource_control(&t,MD_GUEST_PID_SIGNAL_GROUP,1,args)==-EINVAL);
        assert(resource_control(&t,MD_GUEST_PID_SIGNAL_GROUP,0,(unsigned long[4]){SIGKILL})==-EINVAL);
        t.execution.request.nr=SYS_getpid;
        assert(resource_control(&t,MD_GUEST_PID_SIGNAL_GROUP,0,args)==-EINVAL);
        t.phase=IDLE;
        assert(resource_control(&t,MD_GUEST_PID_SIGNAL_GROUP,0,args)==-EPERM);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    md_task_registry_destroy(tasks); tasks=saved_tasks; threads=saved_threads;
    puts("PASS group signal service: app/shell notification admission, shared owner, validated operands and no register access");
}
static void thread_exit_target(void) {
    for (unsigned translated=0;translated<2;++translated) for (unsigned target=0;target<3;++target) {
        uintptr_t address=target==0 ? 0 : target==1 ? 1 : 0x2000;
        struct md_entry_channel channel={.call={.number=SYS_set_tid_address,.args={address}}};
        struct thread t={.pid=123,.tgid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL); assert(space);
        struct md_pid_identity *identity=NULL;
        assert(!md_pid_identity_prepare(space,&identity) && !md_pid_identity_publish(identity,t.pid,t.tgid));
        if (translated) t.resources.pid=t.resources.pid_group=identity;
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        struct seccomp_data call={.nr=SYS_set_tid_address,.instruction_pointer=0x1004,.args={address}};
        unsigned long cookie=MD_INTERCEPT_PROCESS;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=no_trace;
        if (!translated) {
            debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
        }
        if (!process_call(&t,&call,NULL,&cookie)) native_continue(&t);
        if (translated) {
            assert(t.entry.effect && !t.entry.waiting && !t.entry.stop.resume);
            assert(channel.native.number==SYS_set_tid_address && channel.native.args[0]==address);
            channel.call.reserved=MD_ENTRY_EFFECT_DONE;
            channel.native.result=t.pid; atomic_store(&channel.native.state,MD_NATIVE_DONE);
            debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=1;
            entry_control(t.pid,&channel);
        } else {
            assert(channel.execution_action==MD_EXECUTION_NATIVE && channel.call.number==SYS_set_tid_address);
            assert(channel.call.args[0]==address);
        }
        assert(!debug_stop_reply && !t.entry.effect && !t.entry.control && !t.entry.stop.resume);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_pid_identity_release(identity); md_pid_namespace_release(space);
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS thread exit target: native task effect, pointer preservation and PID translation without registers");
}
static int debug_wait_parent(pid_t child) { (void)child; return getpid(); }
static int debug_wait_group(pid_t pid) { return pid; }
static void debugger_shared_waits(void) {
    struct md_debugger *saved=debugger;
    const struct md_debugger_host host={.wait_children=wait_test_children,.complete=wait_test_complete,
        .wait=debugger_wait,.wait_admit=debugger_wait_admit,.wait_wake=debugger_wait_wake,
        .parent=debug_wait_parent,.group=debug_wait_group,.reaped=debug_wait_reaped};
    for (unsigned id=0;id<2;++id) for (unsigned mode=0;mode<6;++mode) {
        struct md_entry_channel channel={0};
        struct thread t={.pid=getpid(),.tgid=getpid(),.memory=md_memory_new(),
            .fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1,
            .entry={.control=&channel,.origin=ENTRY_ADMISSION}};
        assert(t.memory && !md_memory_buffers_prepare(t.memory,1,sizeof(union md_process_wait),0,0));
        assert(!md_memory_buffers_mapped(t.memory,0x100000,md_buffers_size(md_memory_buffers(t.memory))));
        debugger=md_debugger_create(&host); assert(debugger);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=no_trace;
        wait_test_hidden=1; wait_test_last=1; wait_test_done=0; debug_reaped_child=0;
        struct seccomp_data call=id
            ? (struct seccomp_data){.nr=SYS_waitid,.args={P_ALL,0,0,WEXITED}}
            : (struct seccomp_data){.nr=SYS_wait4,.args={(uint64_t)-1,0,0}};
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        assert(debugger_call(&t,&call,NULL)==MD_DEBUG_CALL_HANDLED);
        assert(t.entry.effect==debugger_entry_probed && pid_collection_waiting(&t));
        assert(atomic_load(&channel.state)==MD_ENTRY_NATIVE && channel.native.number==call.nr);
        assert(channel.native.args[id ? 3 : 2]&WNOHANG);
        assert(channel.native.args[id ? 2 : 1]>=0x100000);
        if (mode==1 || mode==2 || mode==5) {
            channel.native.result=0; atomic_store(&channel.native.state,MD_NATIVE_DONE);
            channel.call.reserved=MD_ENTRY_EFFECT_DONE; entry_control(t.pid,&channel);
            assert(t.entry.wait_complete==debugger_entry_woken && !t.entry.effect && !wait_test_done);
            assert(!t.debug.wait_output && !pid_collection_waiting(&t));
            if (mode==5) {
                /* The wait dies at the exit stop, not at the later final reap. */
                adapter_discard(&t);
                assert(!__real_md_debugger_active(debugger));
                md_debugger_child_changed(debugger,1);
                assert(!wait_test_done);
            } else if (mode==2) { debug_stop_reply=&channel; entry_wait_complete(&t,-EINTR); }
            else {
                /* A synchronous wake can consume/remove its own model node. */
                wait_test_last=0;
                md_debugger_child_changed(debugger,1);
                assert(wait_test_done==1 && wait_test_result==-ECHILD);
            }
        } else {
            struct md_buffer_span span; assert(!md_buffer_span(&t.debug.wait_output->buffer,&span));
            union md_process_wait *result=span.data;
            if (id) result->info=(siginfo_t){.si_signo=SIGCHLD,.si_pid=1,.si_code=CLD_EXITED};
            else result->status=7<<8;
            channel.native.result=mode ? -EINTR : id ? 0 : 1;
            if (mode==3) debug_stop_reply=&channel;
            atomic_store(&channel.native.state,mode==3 ? MD_NATIVE_CANCELLED : MD_NATIVE_DONE);
            channel.call.reserved=MD_ENTRY_EFFECT_DONE; entry_control(t.pid,&channel);
            if (mode!=3) {
                assert(wait_test_done==1 && wait_test_result==(mode ? -EINTR : id ? 0 : 1));
                assert(debug_reaped_child==(mode ? 0 : 1));
            }
        }
        if (mode==2 || mode==3) {
            assert(!debug_stop_reply && !wait_test_done && !t.entry.control && t.entry.stop.resume==entry_restart_stopped);
            assert(t.entry.stop.reason==MD_CONTEXT_SIGNAL && t.execution.restart==RESTART_SIGNAL);
        }
        assert(!__real_md_debugger_active(debugger) && !t.entry.wait_complete && !t.entry.effect
            && !t.debug.wait_output && !t.retries[0].mask && !t.retries[1].mask);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        assert(!memcmp(&call,&t.execution.request,sizeof(call)));
        thread_index[t.pid%THREAD_BUCKETS]=NULL; md_memory_release(t.memory);
        md_debugger_destroy(debugger);
    }
    checkpoints.trace=checkpoint_native_trace; debugger=saved;
    puts("PASS shared debugger waits: native probes, event wake, NULL output reaping, cancelled-only restart and no GPR access");
}
static long close_test_result;
static unsigned close_test_disposed,close_test_completed;
static long close_test_resume(struct md_control_pending *pending,void *data,size_t size) {
    assert(pending && !data && !size); return close_test_result;
}
static void close_test_dispose(struct md_control_pending *pending) {
    assert(pending); ++close_test_disposed;
}
static void close_test_complete(struct thread *t,long result) {
    assert(!t->entry.wait_complete && !t->close.pending && !t->close.complete);
    close_test_result=result; ++close_test_completed;
}
static void close_shared_completion(void) {
    const long results[]={0,-EIO,-EINPROGRESS};
    for (unsigned cancel=0;cancel<2;++cancel) for (unsigned errors=0;errors<2;++errors)
    for (unsigned i=0;i<sizeof(results)/sizeof(*results);++i) {
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EFFECT_DONE}};
        struct thread t={.pid=123,.entry={.control=&channel,.origin=ENTRY_ADMISSION},
            .close={.complete=close_test_complete,.errors=errors}};
        struct md_control_pending pending={.resume=close_test_resume,.dispose=close_test_dispose};
        t.close.pending=&pending;
        close_test_result=MD_OPERATION_PENDING; close_test_disposed=close_test_completed=0;
        close_progress(&t);
        assert(t.close.pending && !t.close.done && ((t.retries[0].mask|t.retries[1].mask)&RETRY_CLOSE));
        assert(entry_wait_begin(&t,INT64_MAX,close_entry_ready));
        if (cancel) entry_wait_complete(&t,-EINTR);
        else { close_test_result=results[i]; close_progress(&t); }
        assert(close_test_result==(errors ? (cancel ? -EINTR : results[i]) : 0));
        assert(close_test_disposed==1 && close_test_completed==1 && !t.close.done);
        assert(!t.retries[0].mask && !t.retries[1].mask && !wait_timers);
        entry_wait_complete(&t,-EINTR);
        assert(close_test_completed==1);
    }
    puts("PASS shared close completion: provider errors, interruption and exactly-once retirement without registers");
}
static long watch_mask_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_GETSIGMASK && pid==123 && address && data);
    ++fd_resume_calls; errno=ESRCH; return -1;
}
static void native_ioctl_route(void) {
    const struct { int nr; unsigned command; int watch; } calls[]={
        {SYS_ioctl,FIONBIO,0},{SYS_ioctl,0x12345678,0},{SYS_ioctl,FIONREAD,1},
        {SYS_read,0,1},{SYS_readv,0,1},{SYS_splice,0,1},{SYS_tee,0,1},{SYS_sendfile,0,1}};
    assert(!filesystem);
    for (unsigned worker=0;worker<2;++worker) for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        filesystem=worker ? (struct md_fs_worker *)(uintptr_t)1 : NULL;
        int watch=worker && calls[i].watch;
        struct thread t={.pid=123,.phase=IDLE,.ready=1,.seccomp.guest_filter_count=1};
        t.resources.files=md_fd_origins_new(); assert(t.resources.files);
        struct user_pt_regs regs={0}; regs.regs[8]=calls[i].nr; regs.regs[0]=5;
        regs.regs[1]=calls[i].command; regs.regs[2]=1;
        fd_expected_resume=PTRACE_CONT; fd_resume_calls=0;
        checkpoints.trace=watch ? watch_mask_trace : fd_resume_trace;
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        struct seccomp_data call=syscall_description(&regs);
        proc_lookup_begin(&t,&call,&regs);
        assert(fd_resume_calls==1 && !t.proc.lookup.table && t.phase==IDLE);
        assert(t.resume_lost==watch);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_fd_origins_release(t.resources.files);
    }
    filesystem=NULL;
    puts("PASS unowned FD routing: direct native IO and ioctl, namespace watch admission, original continuation");
}
static void readiness_admission_identity(void) {
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct readiness_owner owner={0};
    struct thread t={.readiness=&owner};
    struct seccomp_data call={.nr=SYS_epoll_pwait,.args={3,0x1234,8,100,0x4567,8}};
    t.execution.request.nr=call.nr;
    for (unsigned i=0;i<6;++i) t.execution.request.args[i]=call.args[i];
    assert(!readiness_admission_purpose(&t,&call));
    assert(md_fd_order_begin(files,&owner.files,NULL)==1 && !md_fd_order_start(&owner.files));
    assert(readiness_admission_purpose(&t,&call)==MD_FS_BUFFER_EPOLL_ADMIT);
    for (unsigned i=0;i<6;++i) {
        ++call.args[i]; assert(!readiness_admission_purpose(&t,&call)); --call.args[i];
    }
    ++call.nr; assert(!readiness_admission_purpose(&t,&call)); --call.nr;
    owner.done=1; assert(!readiness_admission_purpose(&t,&call)); owner.done=0;
    assert(!md_fd_order_complete(&owner.files));
    struct task_action retirement={.number=-1}; owner.loans[0].retirement=&retirement;
    assert(!readiness_admission_purpose(&t,&call));
    owner.loan_stage=READINESS_LOAN_REPLY;
    int saved_split=split_fd_delivery; split_fd_delivery=0;
    assert(readiness_admission_purpose(&t,&call)==MD_FS_BUFFER_EPOLL_LOAN);
    retirement.number=0; assert(!readiness_admission_purpose(&t,&call));
    split_fd_delivery=1;
    assert(readiness_admission_purpose(&t,&call)==MD_FS_BUFFER_EPOLL_LOAN);
    ++call.args[0]; assert(!readiness_admission_purpose(&t,&call)); --call.args[0];
    owner.loan_stage=READINESS_LOAN_IDLE; assert(!readiness_admission_purpose(&t,&call));
    split_fd_delivery=saved_split;
    t.readiness=NULL; assert(!readiness_admission_purpose(&t,&call));
    md_fd_origins_release(files);
    puts("PASS readiness admission: exact call identity, capture/loan ownership and completed-call rejection");
}
static void entry_fence_ownership(void) {
    int previous=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    struct thread a={.pid=123,.entry.fence_waiting=1,.entry.fence_status=17},
        b={.pid=124,.entry.fence_waiting=1,.entry.fence_status=19};
    a.next=&b; threads=&a; entry_fence_waiters=2;
    entry_fence.memory=md_memory_new(); assert(entry_fence.memory);
    a.memory=b.memory=entry_fence.memory;
    /* Expiry while a slot retry is pending must disarm both timers before
     * the first waiting caller consumes its failure. */
    entry_fence.retry_at=1; entry_fence.deadline=2;
    assert(memory_deadline()==1);
    entry_fence_progress();
    assert(entry_fence.error==-EBUSY && !entry_fence.retry_at && memory_deadline()==INT64_MAX);
    int status; struct rusage usage;
    assert(entry_fence_take(&status,&usage)==123 && status==17);
    assert(a.entry.fence_result==-EBUSY && !a.entry.fence_waiting && entry_fence_waiters==1);
    assert(entry_fence_owner==&a);
    assert(!entry_fence_take(&status,&usage));
    entry_fence_owner=NULL;
    /* Exit/exec cancels a waiter exactly once, before its slot can be reused. */
    entry_fence_cancel(&b); entry_fence_cancel(&b);
    assert(!entry_fence_waiters && !entry_fence_take(&status,&usage));
    assert(!entry_fence.memory && !entry_fence.releasing);
    threads=NULL;
    entry_fence_progress();
    assert(!entry_fence.memory);
    /* Replaying a held event can queue a new waiter while the previous fence
     * is releasing peers. It needs its own drain and timeout result. */
    a.memory=b.memory=md_memory_new(); assert(a.memory);
    threads=&a; entry_fence.memory=md_memory_fork(a.memory,1);
    entry_fence.releasing=1; entry_fence.error=-EBUSY;
    a.entry.fence_waiting=1; a.entry.fence_result=0; entry_fence_waiters=1;
    b.entry.fence_held=1;
    assert(entry_fence_take(&status,&usage)==b.pid && status==19);
    assert(!entry_fence_take(&status,&usage) && !entry_fence.memory);
    assert(!entry_fence_owner && a.entry.fence_waiting && entry_fence_waiters==1);
    entry_fence_progress();
    assert(entry_fence.memory==a.memory && !entry_fence.error);
    b.phase=DISPATCHING;
    assert(!entry_fence_take(&status,&usage) && !entry_fence_owner && a.entry.fence_waiting);
    b.phase=IDLE;
    assert(entry_fence_take(&status,&usage)==a.pid && !a.entry.fence_result);
    entry_fence_owner=NULL;
    assert(!entry_fence_take(&status,&usage) && !entry_fence_waiters);
    md_memory_release(a.memory); threads=NULL;
    struct thread peer={.phase=DISPATCHING,.initial_stop=1};
    entry_fence.memory=md_memory_new(); assert(entry_fence.memory);
    peer.memory=entry_fence.memory; entry_fence.releasing=0;
    assert(!entry_fence_boundary(&peer) && !entry_fence_adapt(&peer));
    peer.phase=IDLE;
    assert(entry_fence_boundary(&peer) && entry_fence_adapt(&peer));
    peer.machine.draining=1; assert(!entry_fence_adapt(&peer)); peer.machine.draining=0;
    peer.fs.direct=DIRECT_RESULT; assert(!entry_fence_adapt(&peer)); peer.fs.direct=DIRECT_NONE;
    peer.entry.fence_waiting=1; assert(!entry_fence_adapt(&peer)); peer.entry.fence_waiting=0;
    assert(entry_fence_adapt(&peer));
    entry_fence.releasing=1; assert(!entry_fence_adapt(&peer));
    assert(!entry_fence_adapt(&peer));
    struct readiness_owner wait={.native_caller=1};
    peer.readiness=&wait; peer.phase=EPOLL_WAIT; entry_fence.releasing=0;
    assert(entry_fence_drained(&peer) && !entry_fence_boundary(&peer) && !entry_fence_adapt(&peer));
    wait.evicting=&wait.loans[0]; assert(!entry_fence_drained(&peer)); wait.evicting=NULL;
    wait.finishing=1; assert(!entry_fence_drained(&peer)); wait.finishing=0;
    peer.machine.draining=1; assert(!entry_fence_drained(&peer)); peer.machine.draining=0;
    peer.phase=EPOLL_CALL; assert(!entry_fence_drained(&peer));
    peer.phase=SOCKET_WAITING; assert(!entry_fence_drained(&peer));
    peer.readiness=NULL; peer.phase=WATCH_READ; peer.watch_op=WATCH_NATIVE_IO;
    assert(entry_fence_drained(&peer) && !entry_fence_boundary(&peer));
    peer.machine.syscall_exit=1; assert(!entry_fence_drained(&peer)); peer.machine.syscall_exit=0;
    peer.watch_op=WATCH_READY_PEEK; assert(entry_fence_drained(&peer) && !entry_fence_boundary(&peer));
    peer.descriptors.running=1; assert(!entry_fence_drained(&peer)); peer.descriptors.running=0;
    peer.watch_op=WATCH_BROKER_IO; assert(entry_fence_drained(&peer));
    peer.watch_op=WATCH_NATIVE_IO; peer.phase=WATCH_ENTRY; assert(!entry_fence_drained(&peer));
    peer.phase=PROCESS_OBSERVING;
    const long waits[]={SYS_wait4,SYS_waitid};
    for (unsigned i=0;i<sizeof(waits)/sizeof(*waits);++i) {
        peer.execution.request.nr=waits[i]; assert(entry_fence_drained(&peer));
        peer.machine.draining=1; assert(!entry_fence_drained(&peer)); peer.machine.draining=0;
    }
    peer.execution.request.nr=SYS_rt_sigtimedwait; assert(!entry_fence_drained(&peer));
    peer.execution.request.nr=SYS_process_vm_writev; assert(!entry_fence_drained(&peer));
    peer.phase=DEBUG_PARK_EXIT; assert(entry_fence_drained(&peer));
    peer.machine.draining=1; assert(!entry_fence_drained(&peer)); peer.machine.draining=0;
    peer.phase=DEBUG_PARK_ENTRY; assert(!entry_fence_drained(&peer));
    struct guest_notification notice={.stage=NOTIFY_WAIT};
    peer.phase=GUEST_NOTIFICATION; peer.seccomp.notification=&notice;
    assert(!entry_fence_drained(&peer));
    notice.message=(void *)&notice;
    assert(entry_fence_drained(&peer) && !entry_fence_adapt(&peer));
    peer.machine.draining=1; assert(!entry_fence_drained(&peer)); peer.machine.draining=0;
    notice.stage=NOTIFY_IMPORT; assert(!entry_fence_drained(&peer));
    notice.stage=NOTIFY_WAIT; notice.continuation=NOTIFY_NATIVE;
    assert(!entry_fence_drained(&peer));
    notice.call.effect=MD_EFFECT_UNCERTAIN; assert(entry_fence_drained(&peer));
    notice.continuation=NOTIFY_FD; assert(!entry_fence_drained(&peer));
    peer.seccomp.notification=NULL;
    struct md_entry_channel channel={0};
    peer.phase=DISPATCHING; peer.entry.execution=&channel;
    peer.entry.control=&channel; peer.entry.effect=entry_watch_ready; peer.entry.waiting=1;
    assert(entry_fence_drained(&peer));
    peer.entry.waiting=0; assert(!entry_fence_drained(&peer)); peer.entry.waiting=1;
    peer.fs.direct=DIRECT_RESULT; assert(!entry_fence_drained(&peer)); peer.fs.direct=DIRECT_NONE;
    peer.machine.draining=1; assert(!entry_fence_drained(&peer)); peer.machine.draining=0;
    peer.descriptors.running=1; assert(!entry_fence_drained(&peer)); peer.descriptors.running=0;
    peer.readiness=&wait;
    assert(entry_fence_drained(&peer));
    wait.evicting=&wait.loans[0]; assert(!entry_fence_drained(&peer)); wait.evicting=NULL;
    wait.finishing=1; assert(!entry_fence_drained(&peer)); wait.finishing=0;
    wait.files.table=(void *)&wait; assert(!entry_fence_drained(&peer)); wait.files.table=NULL;
    wait.publication_memory.queue=(void *)&wait;
    assert(!entry_fence_drained(&peer)); wait.publication_memory.queue=NULL;
    assert(entry_fence_drained(&peer));
    entry_fence_discard();
    close(fd_ready); fd_ready=previous;
    puts("PASS supervisor entry fence: waiter retirement, transition ownership, private drain and admission hold");
}
static void deadline_dispose(struct md_control_pending *pending) {
    pending->dispose=NULL;
}
static void control_deadlines(void) {
    struct md_control_pending late={.deadline=500,.dispose=deadline_dispose},
        early={.deadline=100,.dispose=deadline_dispose};
    struct thread a={.pid=123,.phase=CONTROL_WAIT_ENTRY,.control.pending=&late},
        b={.pid=124,.phase=CONTROL_WAITING,.control.pending=&early},idle={.pid=125};
    assert(!wait_timers);
    retry_wait(&idle,RETRY_PROC_IO);
    retry_wait(&a,RETRY_CONTROL); control_park(&a);
    assert(wait_timers==&a);
    /* Requeued work and the still-dispatching generation both retain bounds. */
    retry_queues[1].current^=1;
    retry_wait(&b,RETRY_CONTROL); control_park(&b);
    assert(wait_timers==&b && b.timer.next==&a);
    early.deadline=600; control_park(&b);
    assert(wait_timers==&a && a.timer.next==&b);
    early.deadline=INT64_MAX; control_park(&b);
    assert(wait_timers==&a && !a.timer.next && !b.timer.previous);
    early.deadline=500; control_park(&b);
    assert(wait_timers==&a && a.timer.next==&b);
    retry_wait(&a,RETRY_PROC_IO);
    retry_clear(&a,RETRY_CONTROL); control_pending_complete(&a,-ECANCELED);
    assert(wait_timers==&b && a.retries[1].mask==RETRY_PROC_IO);
    retry_clear(&b,RETRY_CONTROL); retry_clear(&b,RETRY_CONTROL);
    control_pending_complete(&b,-ECANCELED); control_pending_complete(&b,-ECANCELED);
    assert(!late.dispose && !early.dispose && !wait_timers);
    retry_clear(&a,RETRY_PROC_IO); retry_clear(&idle,RETRY_PROC_IO);
    retry_queues[1].current=0;
    assert(!retry_queues[1].lists[0].first && !retry_queues[1].lists[1].first);
    puts("PASS control deadlines: active continuations only, both generations, reschedule and exact cancellation");
}
static long entry_wait_result;
static void entry_wait_test_complete(struct thread *t,long value) {
    assert(!t->entry.wait_complete && !t->timer.previous);
    entry_wait_result=value;
}
static void entry_wait_ownership(void) {
    struct md_entry_channel channel={0};
    struct thread a={.entry={.control=&channel,.execution=&channel}},b=a,c=a;
    struct md_control_pending receipt={.deadline=INT64_MAX,.dispose=deadline_dispose};
    a.control.pending=&receipt;
    retry_wait(&a,RETRY_CONTROL); control_park(&a);
    assert(a.entry.wait_complete && atomic_load(&channel.state)==MD_ENTRY_PARKED);
    receipt.interruption=MD_CONTROL_SETTLING;
    entry_wait_complete(&a,-EINTR);
    assert(a.control.pending==&receipt && receipt.dispose && a.retries[1].mask==RETRY_CONTROL);
    retry_clear(&a,RETRY_CONTROL); control_pending_complete(&a,7);
    assert(!receipt.dispose && !a.control.pending && !a.entry.wait_complete);
    assert(!wait_timers);
    assert(entry_wait_begin(&a,500,entry_wait_test_complete));
    assert(atomic_load(&channel.state)==MD_ENTRY_PARKED);
    assert(entry_wait_begin(&b,100,entry_wait_test_complete));
    assert(entry_wait_begin(&c,INT64_MAX,entry_wait_test_complete));
    assert(wait_timers==&b && !c.timer.previous);
    assert(entry_wait_begin(&a,50,entry_wait_test_complete));
    assert(wait_timers==&a);
    assert(entry_wait_begin(&a,50,entry_wait_test_complete));
    entry_wait_complete(&a,-ETIMEDOUT);
    assert(entry_wait_result==-ETIMEDOUT && wait_timers==&b);
    entry_wait_complete(&c,-EINTR);
    assert(entry_wait_result==-EINTR && wait_timers==&b);
    struct md_control_pending pending={.deadline=75,.dispose=deadline_dispose};
    struct thread base={.pid=MODEL_TID,.phase=CONTROL_WAIT_ENTRY,.control={.pending=&pending,.mapping_fd=-1},
        .fs.open.fd=-1,.proc.image_fd=-1};
    retry_wait(&base,RETRY_CONTROL); control_park(&base);
    assert(wait_timers==&base && base.timer.next==&b && !base.entry.wait_complete);
    adapter_discard(&base);
    assert(!base.timer.previous && !base.control.pending && !pending.dispose && wait_timers==&b);
    entry_wait_end(&b); entry_wait_end(&b);
    assert(!wait_timers);
    siginfo_t signal={.si_signo=SIGUSR1,.si_code=SI_USER,.si_pid=getpid()};
    assert(!md_signal_delivery_hold(&a.signals.delivery,&signal));
    assert(entry_wait_begin(&a,40,entry_wait_test_complete));
    assert(entry_wait_result==-EINTR && !a.entry.wait_complete && !wait_timers);
    md_signal_delivery_clear(&a.signals.delivery);
    a.entry.execution=NULL;
    assert(!entry_wait_begin(&a,0,entry_wait_test_complete));
    assert(!a.entry.wait_complete);
    a.entry.origin=ENTRY_ADMISSION; channel.call.reserved=MD_ENTRY_EFFECT_DONE;
    assert(entry_wait_begin(&a,INT64_MAX,entry_wait_test_complete));
    entry_wait_complete(&a,-EINTR);
    assert(entry_wait_result==-EINTR && !a.entry.wait_complete);
    puts("PASS resident waits: finite deadline ordering, infinite waits, cancellation and exact retirement");
}
static void pid_collection_quota(void) {
    /* A different wait still owns a result. The kernel has already reaped
     * this child, but its wait result and SIGCHLD may still need translation. */
    const pid_t retired=INT_MAX;
    struct thread parent={.pid=123,.tgid=123,.identity=md_identity_new(0,0)};
    unsigned bucket=parent.pid%THREAD_BUCKETS;
    assert(!thread_index[bucket]); thread_index[bucket]=&parent;
    tasks=md_task_registry_create(); assert(tasks && pid_gone(retired));
    struct md_pid_namespace *outer=md_pid_namespace_new(NULL,NULL); assert(outer);
    assert(!md_pid_identity_prepare(outer,&parent.resources.pid));
    assert(!md_pid_identity_publish(parent.resources.pid,parent.pid,parent.pid));
    struct md_identity child=md_identity_new(1234,1234);
    uint32_t limit=md_user_namespace_limit(NULL,MD_USER_NAMESPACES);
    assert(!md_user_namespace_set_limit(NULL,MD_USER_NAMESPACES,1));
    child.user_namespace=md_user_namespace_new(NULL,1234,1234,0,UINT64_MAX); assert(child.user_namespace);
    struct md_pid_namespace *inner=md_pid_namespace_new(outer,child.user_namespace); assert(inner);
    struct md_task_resources resources; assert(!md_resources_init(&resources,NULL));
    assert(!md_pid_identity_prepare(inner,&resources.pid));
    assert(!md_pid_identity_publish(resources.pid,retired,retired));
    assert(!md_task_registry_publish(tasks,retired,retired,&child,&resources));
    md_pid_namespace_reboot_started(inner,SIGHUP); md_pid_namespace_release(inner);
    assert(md_pid_identity_exit(resources.pid));
    md_task_registry_retire(tasks,retired,parent.pid,&child);
    assert(!md_resources_release(&resources)); md_identity_release(&child);
    assert(!md_user_namespace_new(NULL,1234,1234,0,UINT64_MAX) && errno==ENOSPC);
    md_task_registry_collect_limits(tasks,pid_gone);
    struct md_user_namespace *next=md_user_namespace_new(NULL,1234,1234,0,UINT64_MAX);
    assert(next); md_user_namespace_release(next);
    assert(!md_task_registry_retired(tasks,retired).identity);
    assert(!native_pid(&parent,2));
    assert(debugger_visible_pid(parent.pid,retired)==2);
    assert(debugger_visible_uid(parent.pid,retired,native_uid)==1234);
    int code=CLD_EXITED,status=0;
    process_reboot_info(retired,&code,&status);
    assert(code==CLD_KILLED && status==SIGHUP);
    siginfo_t info={.si_signo=SIGCHLD,.si_code=CLD_EXITED};
    info.si_pid=retired; info.si_uid=native_uid;
    struct md_signal_origin origin;
    signal_origin_capture(&parent,&info,&origin);
    assert(origin.valid); signal_origin_translate(&parent,&origin,&info);
    assert(info.si_pid==2 && info.si_uid==1234 && info.si_status==SIGHUP);
    md_task_registry_reap(tasks,retired);
    assert(!debugger_visible_pid(parent.pid,retired));
    assert(!md_user_namespace_set_limit(NULL,MD_USER_NAMESPACES,limit));
    md_pid_identity_exit(parent.resources.pid); md_pid_identity_release(parent.resources.pid);
    md_pid_namespace_release(outer); md_identity_release(&parent.identity);
    md_task_registry_destroy(tasks); tasks=NULL; thread_index[bucket]=NULL;
    puts("PASS reaped quota: child namespace released before wait and SIGCHLD translation");
}
static void pid_collection_waiters(void) {
    pid_collection_quota();
    const struct { enum phase phase; int wait_result; int effect; } states[]={
        {PROCESS_OBSERVING,0,0},{DISPATCHING,1,0},{DISPATCHING,2,0},
        {IDLE,0,1},{DEBUG_WAIT_ENTRY,0,0},{DEBUG_WAIT_EXIT,0,0}};
    const pid_t retired=INT_MAX;
    struct md_identity identity={0};
    struct thread first={.pid=123},last={.pid=124};
    first.next=&last; threads=&first;
    tasks=md_task_registry_create(); assert(tasks && pid_gone(retired));
    for (unsigned i=0;i<sizeof(states)/sizeof(*states);++i) {
        assert(!md_task_registry_publish(tasks,retired,retired,&identity,NULL));
        md_task_registry_retire(tasks,retired,0,&identity);
        first.phase=IDLE; first.process_op.wait_result=0;
        last.pid=124; last.phase=states[i].phase; last.process_op.wait_result=states[i].wait_result;
        last.entry.effect=states[i].effect ? process_entry_complete : NULL;
        pid_collection_pending=1; pid_collect();
        assert(pid_collection_pending && pid_collection_blocker==&last);
        assert(md_task_registry_has_retired(tasks));
        /* An earlier waiter must not replace a still-valid hint on each event. */
        first.phase=DISPATCHING; first.process_op.wait_result=1;
        for (unsigned event=0;event<1000;++event) {
            pid_collect(); assert(pid_collection_blocker==&last);
        }
        last.phase=IDLE; last.process_op.wait_result=0; last.entry.effect=NULL; pid_collect();
        assert(pid_collection_pending && pid_collection_blocker==&first);
        /* An exited slot is not a waiter, but a reused live slot can be one. */
        first.pid=0; last.pid=125; last.phase=states[i].phase;
        last.process_op.wait_result=states[i].wait_result;
        last.entry.effect=states[i].effect ? process_entry_complete : NULL;
        pid_collect();
        assert(pid_collection_pending && pid_collection_blocker==&last);
        last.pid=0; pid_collect();
        assert(!pid_collection_pending && !pid_collection_blocker);
        assert(!md_task_registry_has_retired(tasks));
        first.pid=123;
    }
    assert(!md_task_registry_publish(tasks,retired,retired,&identity,NULL));
    md_task_registry_retire(tasks,retired,0,&identity);
    first.phase=DEBUG_WAIT_EXIT; pid_collection_pending=1; pid_collect();
    assert(pid_collection_blocker==&first);
    md_task_registry_reap(tasks,retired); pid_collect();
    assert(!pid_collection_pending && !pid_collection_blocker);
    md_task_registry_destroy(tasks); tasks=NULL; threads=NULL;
    puts("PASS PID collection: retained waiter, phase changes, exit, slot reuse and explicit reap");
}
struct completion_probe { struct thread *task; size_t copied; unsigned commits; };
static void *completion_retain(void *p) { return p; }
static void completion_release(void *p) { (void)p; }
static int completion_access(void *p,const struct md_identity *id,unsigned mode) {
    (void)p; (void)id; (void)mode; return 0;
}
static long completion_read(void *p,const struct md_control_actor *actor,void *bytes,size_t size,int64_t offset) {
    (void)p; (void)actor; assert(size>=4 && !offset); memcpy(bytes,"data",4); return 4;
}
static long completion_write(void *p,const struct md_control_actor *actor,const void *bytes,size_t size,int64_t offset) {
    (void)p; (void)actor; assert(size==4 && !offset && !memcmp(bytes,"data",4)); return 4;
}
static void completion_commit(void *context,size_t copied) {
    struct completion_probe *p=context;
    struct md_buffer_span span;
    assert(!md_buffer_span(&p->task->fs.buffer,&span) && !memcmp(span.data,"data",4));
    ++p->commits; p->copied=copied;
}
static void terminal_buffer_completion(void) {
    const struct md_control_file_ops ops={.retain=completion_retain,.release=completion_release,
        .access=completion_access,.read=completion_read,.write=completion_write,.read_commit=completion_commit};
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create(1,4096,0,0,&pool));
    for (unsigned terminal=0;terminal<2;++terminal) for (unsigned mode=0;mode<5;++mode) {
        struct thread t={.fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
        struct completion_probe probe={.task=&t};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        struct md_proc_file *file=NULL;
        if (mode!=3) {
            file=md_proc_file_open_control(&ops,&probe,&(struct md_control_opener){.identity=&t.identity},O_RDONLY); assert(file);
            assert(md_proc_file_io_begin(&t.proc.io,file,MD_PROC_FILE_READ,0,0,0,4,NULL)==1);
            struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
            assert(md_proc_file_io_execute(&t.proc.io,&t.identity,NULL,span.data,span.size,4096)==4);
            assert(!md_proc_file_io_offer(&t.proc.io));
        }
        struct outgoing_owner busy={.stage=OUTGOING_SEND};
        if (mode==4) t.io.outgoing=&busy;
        long copied=mode==1 ? 2 : mode==2 ? -EFAULT : 4;
        if (terminal) {
            long result=buffer_result_finish(&t,copied,copied);
            assert(result==(mode==3 ? -EINVAL : mode==4 ? -EBUSY : copied));
        } else {
            struct buffer_completion result=buffer_finish(&t,copied);
            assert(result.value==(mode==3 ? -EINVAL : 0));
            assert(result.released==(mode==4 ? -EBUSY : 0));
        }
        assert(probe.commits==(mode!=3) && probe.copied==(mode==3 || copied<0 ? 0 : (size_t)copied));
        assert(!t.proc.io.file && !!t.fs.buffer.pool==(mode==4));
        t.io.outgoing=NULL;
        assert(!buffer_cleanup(&t));
        md_proc_file_release(file);
        /* The sole slot is reusable immediately, including a failed finish. */
        assert(!md_buffers_take(pool,&t.fs.buffer) && !md_buffer_release(&t.fs.buffer));
    }
    for (unsigned seek=0;seek<2;++seek) {
        struct thread t={.fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
        struct completion_probe probe={.task=&t};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        struct md_proc_file *file=md_proc_file_open_control(&ops,&probe,&(struct md_control_opener){.identity=&t.identity},O_RDWR); assert(file);
        assert(md_proc_file_io_begin(&t.proc.io,file,seek ? MD_PROC_FILE_SEEK : MD_PROC_FILE_WRITE,
            0,seek ? 7 : 0,SEEK_SET,seek ? 0 : 4,NULL)==1);
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        memcpy(span.data,"data",4);
        long expected=seek ? 7 : 4;
        assert(md_proc_file_io_execute(&t.proc.io,&t.identity,NULL,span.data,span.size,4096)==expected);
        assert(!md_proc_file_io_offer(&t.proc.io));
        assert(buffer_result_finish(&t,0,expected)==expected);
        assert(!probe.commits && !t.proc.io.file && !t.fs.buffer.pool);
        md_proc_file_release(file);
    }
    for (unsigned mode=0;mode<3;++mode) {
        struct thread t={.fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        long result=mode==0 ? -EAGAIN : mode==1 ? 32 : MD_CALL_NATIVE;
        assert(buffer_result_finish(&t,0,result)==result && !t.fs.buffer.pool);
        assert(!md_buffers_take(pool,&t.fs.buffer) && !md_buffer_release(&t.fs.buffer));
    }
    for (unsigned mode=0;mode<5;++mode) {
        long copied=mode==1 ? 2 : mode==2 ? -EFAULT : mode==3 ? 5 : 4;
        long expected=mode==3 ? -EINVAL : mode==4 ? -EIO : copied;
        struct md_entry_channel channel={.call={.reserved=MD_ENTRY_EXECUTION_END,
            .args={(uint64_t)(mode==4 ? -EIO : copied),1,(uint64_t)copied}}};
        struct thread t={.pid=123,.phase=DISPATCHING,.entry.execution=&channel,
            .fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
        struct completion_probe probe={.task=&t};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        struct md_proc_file *file=md_proc_file_open_control(&ops,&probe,
            &(struct md_control_opener){.identity=&t.identity},O_RDONLY); assert(file);
        assert(md_proc_file_io_begin(&t.proc.io,file,MD_PROC_FILE_READ,0,0,0,4,NULL)==1);
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        assert(md_proc_file_io_execute(&t.proc.io,&t.identity,NULL,span.data,span.size,4096)==4);
        assert(!md_proc_file_io_offer(&t.proc.io));
        memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
        struct user_pt_regs untouched=t.execution.registers;
        thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=no_trace;
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=expected;
        entry_control(t.pid,&channel);
        assert(!debug_stop_reply && !t.entry.execution && !t.entry.control && !t.entry.completing_buffer && t.phase==IDLE);
        assert(!t.fs.buffer.pool && !t.proc.io.file && channel.execution_action==MD_EXECUTION_RESULT);
        assert(!memcmp(&untouched,&t.execution.registers,sizeof(untouched)));
        assert(probe.commits==1 && probe.copied==(copied<0 || mode==3 ? 0 : (size_t)copied));
        md_proc_file_release(file);
        assert(!md_buffers_take(pool,&t.fs.buffer) && !md_buffer_release(&t.fs.buffer));
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    /* A retained wait still has END in its request, but its next reply resumes
     * C execution rather than acknowledging the already-consumed receipt. */
    struct md_entry_channel resumed={.call.reserved=MD_ENTRY_EXECUTION_END,
        .execution_action=MD_EXECUTION_GUEST};
    struct thread retry={.phase=DISPATCHING,.entry={.execution=&resumed,.control=&resumed}};
    debug_stop_reply=&resumed; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=0;
    assert(entry_reply(&retry,0,0));
    assert(!debug_stop_reply && retry.entry.execution==&resumed && !retry.entry.control);
    assert(retry.phase==DISPATCHING && resumed.execution_action==MD_EXECUTION_GUEST);
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    md_buffers_release(pool);
    puts("PASS terminal buffer completion: commit before release, partial copy, EFAULT, failed finish, cleanup error and combined resident END");
}
struct ioctl_publication_probe {
    struct md_control_pending pending;
    struct thread *task;
    unsigned copied, disposed;
    long result;
};
static void ioctl_publication_copied(struct md_control_pending *pending,long result) {
    struct ioctl_publication_probe *p=(void *)pending;
    struct md_buffer_span span;
    assert(!p->copied && !p->disposed && !p->task->control.publication);
    assert(!md_buffer_span(&p->task->fs.buffer,&span));
    assert(!memcmp(span.data,"reply",6));
    ++p->copied; p->result=result;
}
static void ioctl_publication_dispose(struct md_control_pending *pending) {
    struct ioctl_publication_probe *p=(void *)pending;
    assert(!p->disposed); ++p->disposed;
}
static void ioctl_publication_completion(void) {
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create(1,4096,0,0,&pool));
    for (unsigned mode=0;mode<6;++mode) {
        struct thread t={.fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
        struct ioctl_publication_probe p={.pending={.copied=ioctl_publication_copied,
            .dispose=ioctl_publication_dispose},.task=&t};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        memcpy(span.data,"reply",6);
        t.control.pending=&p.pending;
        if (mode==5) p.pending.copied=NULL;
        control_pending_complete(&t,mode==4 ? -ENOENT : 0);
        assert(!t.control.pending && !!t.control.publication==(mode<4));
        assert(p.disposed==(mode>=4) && !p.copied);
        long result=mode==1 ? -EFAULT : 0;
        if (mode==2) assert(!buffer_cleanup(&t));
        else if (mode==3) {
            control_publication_finish(&t,-ECANCELED);
            assert(!buffer_cleanup(&t));
        } else assert(buffer_result_finish(&t,0,result)==result);
        assert(p.disposed==1 && p.copied==(mode<4) && !t.control.publication);
        if (mode<4) assert(p.result==(mode>=2 ? -ECANCELED : result));
        control_publication_finish(&t,0);
        assert(!buffer_cleanup(&t) && p.disposed==1);
        assert(!md_buffers_take(pool,&t.fs.buffer) && !md_buffer_release(&t.fs.buffer));
    }
    md_buffers_release(pool);
    assert(md_control_ioctl_size(&(struct md_control_ioctl){.size=8,.direction=MD_CONTROL_ACK})==-EPROTO);
    assert(md_control_ioctl_size(&(struct md_control_ioctl){.size=8,.direction=MD_CONTROL_ACK|MD_CONTROL_OUT})==8);
    struct md_control_ioctl captured={.size=12,.direction=MD_CONTROL_IN|MD_CONTROL_FD,.descriptor=8};
    long bytes=md_control_ioctl_size(&captured);
    assert(bytes==12 && md_control_ioctl_capture_offset(bytes)==16);
    struct md_control_ioctl nested={.size=24,.direction=MD_CONTROL_IN|MD_CONTROL_FD|MD_CONTROL_INDIRECT,
        .descriptor=16,.fields=1,.field={{0,8,17,MD_CONTROL_IN}}};
    bytes=md_control_ioctl_size(&nested);
    assert(bytes==41 && md_control_ioctl_capture_offset(bytes)==48);
    captured.descriptor=9; assert(md_control_ioctl_size(&captured)==-EPROTO);
    captured.descriptor=8; captured.direction=MD_CONTROL_OUT|MD_CONTROL_FD;
    assert(md_control_ioctl_size(&captured)==-EPROTO);
    captured.direction=MD_CONTROL_IN|MD_CONTROL_FD|MD_CONTROL_STRING;
    assert(md_control_ioctl_size(&captured)==-EPROTO);
    puts("PASS ioctl output publication: exact copy acknowledgement, EFAULT, cancellation, failure and no extra ordinary-ioctl acknowledgement");
}
static long notify_ioctl(struct md_control_file file,unsigned command,void *data,size_t size,
        struct md_control_pending **pending) {
    return file.ops->ioctl_async(file.context,NULL,command,0,data,size,pending);
}
static long notify_send(struct md_control_file file,struct seccomp_notif_resp response) {
    struct md_control_pending *pending=NULL;
    long result=notify_ioctl(file,SECCOMP_IOCTL_NOTIF_SEND,&response,sizeof(response),&pending);
    assert(!pending); return result;
}
static long notify_valid(struct md_control_file file,uint64_t id) {
    struct md_control_pending *pending=NULL;
    long result=notify_ioctl(file,SECCOMP_IOCTL_NOTIF_ID_VALID,&id,sizeof(id),&pending);
    assert(!pending); return result;
}
static void notification_queue(void) {
    struct md_seccomp_notify *q=md_seccomp_notify_new(NULL); assert(q);
    struct md_control_file file=md_seccomp_notify_control(q);
    assert(!file.ops->ioctl && md_control_ioctl_available(file));
    struct md_control_file_ops incomplete=*file.ops;
    incomplete.ioctl_async=NULL;
    assert(!md_control_ioctl_available((struct md_control_file){&incomplete,q}));
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create(1,4096,0,0,&pool));
    int descriptor=-1;
    assert(!file.ops->poll_descriptor(file.context,&descriptor) && descriptor>=0);
    struct pollfd watch={.fd=descriptor,.events=POLLIN};
    assert(file.ops->poll(file.context)==0 && poll(&watch,1,0)==0);
    uint64_t last=0;
    for (unsigned mode=0;mode<7;++mode) {
        struct thread t={.fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        struct seccomp_notif *received=span.data;
        memset(received,0,sizeof(*received));
        assert(notify_ioctl(file,SECCOMP_IOCTL_NOTIF_RECV,received,sizeof(*received),&t.control.pending)==MD_OPERATION_PENDING);
        assert(t.control.pending && t.control.pending->deadline==INT64_MAX);
        struct seccomp_data call={.nr=SYS_getpid,.arch=AUDIT_ARCH_AARCH64,.instruction_pointer=0x12345004,
            .args={1,2,3,4,5,6}};
        struct md_seccomp_notification *request=NULL;
        assert(!md_seccomp_notify_begin(q,456,NULL,&call,&request));
        assert(poll(&watch,1,0)==1 && file.ops->poll(file.context)==(POLLIN|POLLRDNORM));
        /* Pending receive captured zero-initialization once. A later guest
         * write cannot retarget the queued operation. */
        memset(received,0x55,sizeof(*received));
        assert(t.control.pending->resume(t.control.pending,received,sizeof(*received))==0);
        uint64_t id=received->id;
        assert(id>last && received->pid==456 && !received->flags && !memcmp(&received->data,&call,sizeof(call)));
        last=id;
        assert(file.ops->poll(file.context)==(POLLOUT|POLLWRNORM));
        assert(!notify_valid(file,id) && notify_valid(file,id+1)==-ENOENT);
        assert(notify_send(file,(struct seccomp_notif_resp){.id=id,.flags=2})==-EINVAL);
        assert(notify_send(file,(struct seccomp_notif_resp){.id=id,.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE,.val=1})==-EINVAL);
        control_pending_complete(&t,0);
        struct seccomp_notif_resp expected={.id=id,.val=123};
        if (mode==0) expected=(struct seccomp_notif_resp){.id=id,.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE};
        if (mode==1) expected=(struct seccomp_notif_resp){.id=id,.error=-EACCES};
        if (mode==4) { md_seccomp_notification_release(request); request=NULL; }
        if (mode==5) assert(!notify_send(file,expected));
        long copy=mode>=2 ? -EFAULT : 0;
        if (mode==3) assert(!buffer_cleanup(&t));
        else assert(buffer_result_finish(&t,0,copy)==copy);
        assert(!t.control.pending && !t.control.publication);
        if (mode==4) {
            assert(notify_valid(file,id)==-ENOENT);
            assert(notify_send(file,expected)==-ENOENT);
            assert(file.ops->poll(file.context)==0);
            continue;
        }
        if (mode>=2 && mode!=5) {
            assert(file.ops->poll(file.context)==(POLLIN|POLLRDNORM));
            assert(notify_valid(file,id)==-ENOENT && notify_send(file,expected)==-EINPROGRESS);
            assert(!md_buffers_take(pool,&t.fs.buffer) && !md_buffer_span(&t.fs.buffer,&span));
            received=span.data; memset(received,0,sizeof(*received));
            assert(!notify_ioctl(file,SECCOMP_IOCTL_NOTIF_RECV,received,sizeof(*received),&t.control.pending));
            assert(received->id==id);
            control_pending_complete(&t,0);
            assert(!buffer_result_finish(&t,0,0));
        }
        if (mode!=5) assert(!notify_send(file,expected));
        assert(notify_send(file,expected)==-EINPROGRESS && notify_valid(file,id)==-ENOENT);
        struct seccomp_notif_resp actual={0};
        assert(md_seccomp_notification_result(request,&actual)==1 && !memcmp(&actual,&expected,sizeof(actual)));
        md_seccomp_notification_release(request);
        assert(notify_send(file,expected)==-ENOENT && file.ops->poll(file.context)==0);
    }
    struct md_seccomp_notification *queued=NULL,*sent=NULL,*replied=NULL;
    const struct seccomp_data call={.nr=SYS_mount};
    assert(!md_seccomp_notify_begin(q,1,NULL,&call,&sent));
    assert(!md_seccomp_notify_begin(q,2,NULL,&call,&replied));
    assert(!md_seccomp_notify_begin(q,3,NULL,&call,&queued));
    for (unsigned i=0;i<2;++i) {
        struct seccomp_notif message={0}; struct md_control_pending *pending=NULL;
        assert(!notify_ioctl(file,SECCOMP_IOCTL_NOTIF_RECV,&message,sizeof(message),&pending));
        pending->copied(pending,0); pending->dispose(pending);
        if (i) assert(!notify_send(file,(struct seccomp_notif_resp){.id=message.id,.val=99}));
    }
    md_seccomp_notify_close(q); md_seccomp_notify_close(q);
    struct seccomp_notif_resp result;
    assert(md_seccomp_notification_result(queued,&result)==1 && result.error==-ENOSYS);
    assert(md_seccomp_notification_result(sent,&result)==1 && result.error==-ENOSYS);
    assert(md_seccomp_notification_result(replied,&result)==1 && result.val==99 && !result.error);
    struct md_seccomp_notification *late=NULL;
    assert(md_seccomp_notify_begin(q,4,NULL,&call,&late)==-ENOSYS && !late);
    assert(file.ops->poll(file.context)==POLLHUP);
    md_seccomp_notify_release(q);
    md_seccomp_notification_release(queued); md_seccomp_notification_release(sent); md_seccomp_notification_release(replied);
    md_buffers_release(pool);
    puts("PASS virtual notification queue: copy acknowledgement, mutable input, cancellation, committed SEND, exact IDs and last listener close");
}
static void virtual_listener_lifetime(void) {
    struct md_identity identity=md_identity_new(1000,1000);
    struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF)};
    struct sock_fprog program={1,code};
    struct md_seccomp_policy *policy=NULL;
    assert(!md_seccomp_policy_capture(NULL,&program,&policy));
    struct md_fd_object *object=md_seccomp_listener_virtual(policy,
        &(struct md_control_opener){.identity=&identity},NULL); assert(object);
    assert(md_seccomp_listener_policy(object)==policy);
    struct md_fd_object *selected=md_seccomp_policy_listener(policy);
    assert(selected==object); md_fd_object_release(selected);
    struct md_proc_file *file=md_proc_file_from_object(object); assert(file);
    assert(md_proc_file_kind(file)==MD_PROC_FILE_CONTROL);
    unsigned expected=(1U<<MD_FD_SELECTOR_PROC)|(1U<<MD_FD_SELECTOR_POLL)|(1U<<MD_FD_SELECTOR_EPOLL_TARGET);
    assert(md_fd_object_selectors(object)==expected);
    int carrier=md_proc_file_descriptor(file); assert(carrier>=0); close(carrier);
    errno=0;
    assert(!md_proc_file_reopen(file,&(struct md_control_opener){.identity=&identity},O_RDWR,NULL) && errno==ENXIO);
    struct md_proc_file *path=md_proc_file_reopen(file,&(struct md_control_opener){.identity=&identity},O_PATH|O_CLOEXEC,NULL);
    assert(path && !md_seccomp_listener_notifications(md_proc_file_object(path)));
    assert(md_fd_object_selectors(md_proc_file_object(path))==(1U<<MD_FD_SELECTOR_PROC));
    assert(md_proc_file_access(path,MD_PROC_FILE_READ)==-EBADF);
    assert(md_proc_file_access(path,MD_PROC_FILE_WRITE)==-EBADF);
    struct stat before,after;
    assert(!md_proc_file_control_stat(file,&before));
    assert(md_proc_file_control_access(path,&identity,R_OK)==md_file_permissions(&before,R_OK,&identity));
    struct md_proc_file *path_copy=md_proc_file_reopen(path,&(struct md_control_opener){.identity=&identity},O_PATH,NULL);
    assert(path_copy); md_proc_file_release(path); path=path_copy;
    struct md_seccomp_notify *q=md_seccomp_listener_notifications(object); assert(q);
    struct md_control_file control=md_seccomp_notify_control(q);
    assert(control.ops->poll(control.context)&POLLHUP);
    struct md_seccomp_policy *task=NULL,*child=NULL,*descendant=NULL;
    md_seccomp_policy_replace(&task,policy);
    assert(!(control.ops->poll(control.context)&POLLHUP));
    md_seccomp_policy_replace(&child,task);
    assert(!md_seccomp_policy_capture(task,&program,&descendant));
    md_seccomp_policy_replace(&task,descendant);
    md_seccomp_policy_release(descendant);
    md_seccomp_policy_replace(&child,NULL);
    assert(!(control.ops->poll(control.context)&POLLHUP));
    md_seccomp_policy_replace(&task,NULL);
    assert(control.ops->poll(control.context)&POLLHUP);
    md_seccomp_policy_replace(&task,policy);
    struct md_seccomp_notification *request=NULL;
    assert(!md_seccomp_notify_begin(q,123,NULL,&(struct seccomp_data){.nr=SYS_gettid},&request));
    struct md_fd_origins *source=md_fd_origins_new(),*destination=md_fd_origins_new();
    assert(source && destination);
    struct md_fd_origin_update update={0};
    assert(!md_fd_origins_prepare_object(source,object,FD_CLOEXEC,&update));
    md_fd_origins_finish(&update,0);
    struct md_fd_origins *forked=md_fd_origins_fork(source,0); assert(forked);
    assert(!md_fd_origins_prepare_batch(destination,&object,FD_CLOEXEC,1,&update));
    const int received=17;
    assert(!md_fd_origins_finish_batch(&update,1,&received,1));
    struct seccomp_notif_resp result;
    md_fd_origins_release(source); md_fd_origins_release(forked);
    md_fd_object_release(object);
    assert(!md_seccomp_notification_result(request,&result));
    object=md_fd_origins_object(destination,received,NULL);
    assert(object && md_seccomp_listener_notifications(object)==q);
    md_fd_object_release(object);
    assert(!md_fd_origins_close_range(destination,received,received,0));
    assert(md_seccomp_notification_result(request,&result)==1 && result.error==-ENOSYS);
    assert(!md_seccomp_policy_listener(policy));
    assert(!md_proc_file_control_stat(path,&after) && before.st_dev==after.st_dev && before.st_ino==after.st_ino);
    errno=0;
    assert(!md_proc_file_reopen(path,&(struct md_control_opener){.identity=&identity},O_RDONLY,NULL) && errno==ENXIO);
    carrier=md_proc_file_descriptor(path);
    assert(carrier>=0 && (md_test_status_flags(carrier)&O_PATH)); close(carrier);
    md_proc_file_release(path);
    md_fd_origins_release(destination); md_seccomp_notification_release(request);
    md_seccomp_policy_replace(&task,NULL);
    md_seccomp_policy_release(policy);
    md_identity_release(&identity);
    puts("PASS virtual listener FD lifetime: shared proc/ioctl/readiness owner, descriptor zero, fork, SCM_RIGHTS and last-close ENOSYS");
}
static void notification_policy_binding(void) {
    struct md_identity identity=md_identity_new(0,0);
    struct md_control_opener opener={.identity=&identity};
    struct sock_filter code[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF)};
    struct sock_fprog program={1,code};
    struct md_seccomp_policy *older=NULL,*newer=NULL;
    assert(!md_seccomp_policy_capture(NULL,&program,&older));
    struct md_fd_object *listener=md_seccomp_listener_virtual(older,&opener,NULL); assert(listener);
    assert(!md_seccomp_policy_capture(older,&program,&newer));
    errno=0;
    assert(!md_seccomp_listener_virtual(newer,&opener,NULL) && errno==EBUSY);
    uint32_t action; const struct md_seccomp_policy *winner=NULL;
    assert(!md_seccomp_policy_decide(newer,&(struct seccomp_data){0},&action,&winner));
    assert(action==SECCOMP_RET_USER_NOTIF && winner==newer && !md_seccomp_policy_listener(winner));
    /* A newer unlistened filter must not deliver into an older listener. */
    struct md_fd_object *selected=md_seccomp_policy_listener(older);
    assert(selected==listener); md_fd_object_release(selected);
    md_fd_object_release(listener);
    assert(!md_seccomp_policy_listener(older));
    listener=md_seccomp_listener_virtual(newer,&opener,NULL); assert(listener);
    selected=md_seccomp_policy_listener(winner);
    assert(selected==listener); md_fd_object_release(selected);
    md_fd_object_release(listener);
    md_seccomp_policy_release(newer); md_seccomp_policy_release(older); md_identity_release(&identity);
    puts("PASS notification policy binding: newest exact winner, no ancestor substitution, duplicate rejection and weak last-close lifetime");
}
void md_test_seccomp_notify(void);
static void buffered_io_pressure(void) {
    struct thread t={.pid=123,.phase=DISPATCHING,.memory=md_memory_new(),.fs.waiting=1};
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,4096,0,0));
    struct md_interception_buffer held={0};
    assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
    const unsigned commands[]={MD_BUFFER_PROC_START,MD_BUFFER_UTS,MD_BUFFER_SHM_STAT,MD_BUFFER_IPC_PREPARE,
        MD_BUFFER_IDENTITY_QUERY,MD_BUFFER_PROCESS_QUERY,MD_BUFFER_FD_RANGE,MD_BUFFER_CONTROL_IOCTL_LAYOUT};
    for (unsigned i=0;i<sizeof(commands)/sizeof(*commands);++i) {
        t.fs.request.command=commands[i];
        t.fs.request.args[0]=commands[i]==MD_BUFFER_IDENTITY_QUERY ? _LINUX_CAPABILITY_VERSION_3 : 4;
        buffer_take(&t);
        assert(t.fs.waiting && !t.fs.buffer.pool && !t.proc.io.file && !t.proc.io.turn.queue && !t.io.transport.packet);
        assert(t.retries[RETRY_BUFFER>=RETRY_FD].mask==RETRY_BUFFER);
    }
    /* Cancellation while waiting has neither provider work nor a buffer to
     * retire; freeing capacity cannot resurrect the removed continuation. */
    retry_clear(&t,RETRY_BUFFER); t.fs.waiting=0;
    assert(!md_buffer_release(&held));
    assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
    assert(!md_buffer_release(&held));
    md_memory_release(t.memory);
    puts("PASS buffered IO pressure: no OFD turn before buffer admission and cancelled continuation stays retired");
}
static void signal_buffer_pressure(void) {
    struct thread t={.pid=123,.memory=md_memory_new(),.signals.actions=md_signal_actions_new()};
    assert(t.memory && t.signals.actions && !md_memory_buffers_prepare(t.memory,1,4096,0,0));
    assert(!md_signal_actions_commit(t.signals.actions,SIGSYS,
        &(struct md_kernel_action){.handler=(uintptr_t)SIG_IGN}));
    struct md_interception_buffer held={0};
    assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
    for (unsigned kind=0;kind<4;++kind) {
        if (kind==3) {
            /* A peer installs the handler veneer between our native
             * observation and admission. Only now is a buffer necessary. */
            struct md_resource_order peer={0};
            assert(md_memory_order_begin(t.memory,&peer,NULL)==1);
            assert(!md_resource_order_start(&peer));
            t.phase=IDLE;
            struct signal_control *owner=signal_control_new(&t); assert(owner);
            owner->signal=SIGALRM;
            owner->action=(struct md_kernel_action){.handler=0x1234};
            assert(!md_signal_actions_commit(t.signals.actions,SIGALRM,&owner->action));
            signal_control_progress(&t);
            assert(md_resource_order_state(&t.signals.frame.memory)==MD_RESOURCE_ORDER_QUEUED);
            md_signal_actions_entry_configure(t.signals.actions,0x4321);
            md_signal_actions_entry_publish(t.signals.actions,SIGALRM);
            assert(!md_resource_order_complete(&peer));
            uint64_t wakes;
            assert(read(fd_ready,&wakes,sizeof(wakes))==sizeof(wakes) && wakes==1);
            signal_control_progress(&t);
        } else if (kind==2) {
            t.phase=IDLE;
            struct user_pt_regs regs={.regs={[8]=SYS_getpid}};
            siginfo_t info={.si_signo=SIGSYS,.si_code=SYS_SECCOMP};
            assert(host_policy_deliver(&t,&regs,&info,0));
            assert(t.signals.control && t.signals.control->forced.si_signo==SIGSYS);
        } else {
            t.phase=SIGNAL_CONTROL;
            t.signals.control=calloc(1,sizeof(*t.signals.control)); assert(t.signals.control);
            t.signals.control->started=t.signals.control->reacquiring=kind;
            signal_control_progress(&t);
        }
        assert(t.phase==SIGNAL_CONTROL && !t.signals.frame.scratch.pool && !t.signals.frame.memory.queue);
        struct md_resource_order other={0};
        assert(md_memory_order_begin(t.memory,&other,NULL)==1);
        assert(!md_resource_order_start(&other) && !md_resource_order_complete(&other));
        signal_control_discard(&t);
    }
    md_signal_actions_release(t.signals.actions);
    assert(!md_buffer_release(&held)); md_memory_release(t.memory);
    puts("PASS signal buffer pressure: initial, returning, forced and replaced actions never block mappings");
}
static void prepared_input(void) {
    struct thread t={.memory=md_memory_new(),.fs.open.fd=-1,
        .proc.image_fd=-1,.control.mapping_fd=-1};
    struct md_identity identity=md_identity_new(1000,1000);
    struct md_process_limits limits;
    assert(!md_process_limits_read(&limits));
    t.resources.process=md_process_member_new(&identity,&limits);
    assert(t.memory && t.resources.process);
    assert(!md_memory_buffers_prepare(t.memory,1,sizeof(union md_adapter_frame),0,0));
    struct md_interception_buffers *pool=md_memory_buffers(t.memory);
    t.execution.request.nr=SYS_recvmsg;
    assert(!dispatch_input(&t,0) && !t.fs.buffer.pool && !t.execution.prepared);
    assert(!md_memory_buffers_mapped(t.memory,0x100000,md_buffers_size(pool)));
    t.execution.request.nr=SYS_execve;
    assert(!dispatch_input(&t,0) && !t.fs.buffer.pool);
    strcpy(t.endpoint,"managed");
    unsigned calls[]={SYS_recvmsg,SYS_recvmmsg,SYS_ppoll,SYS_pselect6,SYS_execve,SYS_execveat};
    unsigned adapters[]={MD_DISPATCH_NETWORK_DATA,MD_DISPATCH_NETWORK_CONTROL,MD_DISPATCH_DEVICE_EVENTS};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        t.execution.request.nr=calls[i]; t.execution.request.args[0]=t.execution.request.args[1]=8;
        for (unsigned j=0;j<sizeof(adapters)/sizeof(*adapters);++j)
            assert(!dispatch_input(&t,MD_DISPATCH_PATHS|adapters[j]) && !t.fs.buffer.pool && !t.execution.prepared);
        assert(dispatch_input(&t,0)==0x100000 && t.execution.prepared);
        struct md_interception_buffer held={0};
        assert(md_buffers_take(pool,&held)==-EAGAIN);
        struct md_buffer_span span;
        assert(!md_buffer_span(&t.fs.buffer,&span));
        memset(span.data,0xa5,span.size);
        /* An entry-prepared receive keeps its exact input/result frame when
         * the guest publication continuation acquires its adapter stack. */
        assert(dispatch_input(&t,0)==0x100000 && t.execution.prepared);
        for (size_t byte=0;byte<span.size;++byte)
            assert(((unsigned char *)span.data)[byte]==0xa5);
        assert(md_buffers_take(pool,&held)==-EAGAIN);
        /* Early validation failure and ordinary FINISH share exact cleanup. */
        assert(!buffer_cleanup(&t) && !t.execution.prepared && !t.fs.buffer.pool);
        assert(!md_buffers_take(pool,&held));
        assert(!dispatch_input(&t,0) && !t.execution.prepared && !t.fs.buffer.pool);
        assert(!md_buffer_release(&held));
    }
    t.execution.request.nr=SYS_ppoll;
    t.execution.request.args[1]=md_process_native_nofile(t.resources.process)+1;
    assert(!dispatch_input(&t,0) && !t.fs.buffer.pool);
    t.execution.request.nr=SYS_pselect6; t.execution.request.args[0]=ULONG_MAX;
    assert(!dispatch_input(&t,0) && !t.fs.buffer.pool);
    t.execution.request.args[0]=INT_MAX;
    assert(!dispatch_input(&t,0) && !t.fs.buffer.pool);
    t.execution.request.nr=SYS_write;
    assert(!dispatch_input(&t,0) && !t.fs.buffer.pool);
    md_process_member_release(t.resources.process);
    md_identity_release(&identity); md_memory_release(t.memory);
    puts("PASS prepared input: recv/poll/exec admission, native limits, unmapped and exhausted pool, early cleanup");
}
static void resident_receive_admission(void) {
    struct thread t={.pid=getpid(),.tgid=getpid(),.memory=md_memory_new(),.descriptor_process=-1,
        .fs.open.fd=-1,.proc.image_fd=-1,.control.mapping_fd=-1};
    t.resources.files=md_fd_origins_new();
    assert(t.memory && t.resources.files);
    strcpy(t.endpoint,"managed");
    assert(!md_memory_buffers_prepare(t.memory,1,sizeof(union md_adapter_frame),0,0));
    assert(!md_memory_buffers_mapped(t.memory,0x100000,md_buffers_size(md_memory_buffers(t.memory))));
    int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,sockets));
    for (unsigned mode=0;mode<6;++mode) {
        char payload[8]={0},control[CMSG_SPACE(sizeof(int))];
        struct iovec vector={payload,sizeof(payload)};
        struct msghdr message={.msg_iov=&vector,.msg_iovlen=1,
            .msg_control=control,.msg_controllen=sizeof(control)};
        if (mode==1 || mode==2) {
            char byte='x'; struct iovec sent={&byte,1};
            struct msghdr outgoing={.msg_iov=&sent,.msg_iovlen=1};
            if (mode==2) {
                outgoing.msg_control=control; outgoing.msg_controllen=sizeof(control);
                struct cmsghdr *header=CMSG_FIRSTHDR(&outgoing);
                *header=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof(int)),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
                memcpy(CMSG_DATA(header),&sockets[0],sizeof(int));
            }
            assert(sendmsg(sockets[0],&outgoing,0)==1);
        }
        if (mode==3) message.msg_iov=(void *)1;
        t.execution.request=(struct seccomp_data){.nr=SYS_recvmsg,
            .args={(unsigned)sockets[1],(uintptr_t)&message,mode==4 ? 0 : MSG_DONTWAIT}};
        assert(dispatch_input(&t,0));
        long result=99;
        int admitted=receive_resident(&t,mode==5 ? MD_DISPATCH_NETWORK_DATA : 0,&result);
        if (admitted!=(mode<3))
            fprintf(stderr,"resident recvmsg mode=%u admitted=%d result=%ld pidfd=%d errno=%d\n",
                mode,admitted,result,t.descriptor_process,errno);
        assert(admitted==(mode<3));
        if (mode<3) {
            assert(result==(mode ? 1 : -EAGAIN) && t.io.receive && t.io.receive->ready);
            struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
            struct md_task_receive_frame *frame=span.data;
            assert(frame->prepared && frame->io_completed && frame->result==result);
            assert(!t.io.receive->files.table && t.io.receive->received->count==(mode==2 ? 2u : 1u));
            if (mode) assert(frame->io.data[0]=='x' && !payload[0]);
        } else assert(!t.io.receive && result==99);
        receive_discard(&t);
        assert(!buffer_cleanup(&t));
    }
    close(sockets[0]); close(sockets[1]);
    md_task_descriptor_release(&t.descriptor_process);
    md_fd_origins_release(t.resources.files); md_memory_release(t.memory);
    puts("PASS resident receive: single nonblocking IO, retained rights, no early output, protected/blocked/provider fallback");
}
static void readiness_resident_native(void) {
    const long calls[]={SYS_ppoll,SYS_pselect6};
    checkpoints.trace=no_trace;
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) for (unsigned host=0;host<2;++host) {
        struct md_entry_channel channel={0};
        struct readiness_owner *owner=calloc(1,sizeof(*owner)); assert(owner);
        struct thread t={.pid=123,.phase=DISPATCHING,.memory=md_memory_new(),.readiness=owner,
            .resources.files=md_fd_origins_new(),.signals.host=host,
            .entry={.control=&channel,.execution=&channel}};
        assert(t.memory && t.resources.files);
        assert(!md_memory_buffers_prepare(t.memory,1,md_poll_bytes(1),0,0));
        assert(!md_buffers_take(md_memory_buffers(t.memory),&t.fs.buffer));
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        struct md_poll_frame *frame=span.data;
        *frame=(struct md_poll_frame){.total=1,.count=1,.select=i,.items={{5,POLLIN,0}}};
        owner->poll=md_poll_wait_new(1,i); owner->poll_count=1;
        assert(owner->poll);
        assert(md_fd_order_begin(t.resources.files,&owner->files,NULL)==1
            && !md_fd_order_start(&owner->files));
        t.execution.request.nr=calls[i];
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=MD_EPOLL_NATIVE;
        readiness_poll_load(&t);
        assert(!debug_stop_reply && owner->done && !owner->files.table && !t.entry.effect);
        assert(!t.entry.waiting && !t.entry.stop.resume && !owner->native_caller);
        assert(buffer_result_finish(&t,0,MD_CALL_NATIVE)==MD_CALL_NATIVE && !t.readiness && !t.fs.buffer.pool);
        md_memory_release(t.memory); md_fd_origins_release(t.resources.files);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS resident native poll/select: classification retires without an effect, stop or retained transport");
}
static void readiness_transport_pressure(void) {
    struct readiness_owner *owner=calloc(1,sizeof(*owner)); assert(owner);
    struct thread t={.memory=md_memory_new(),.readiness=owner};
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,sizeof(struct md_epoll_frame),0,0));
    struct md_interception_buffers *pool=md_memory_buffers(t.memory);
    assert(!md_memory_buffers_mapped(t.memory,0x100000,md_buffers_size(pool)));
    owner->detached=calloc(1,sizeof(*owner->detached)); assert(owner->detached);
    owner->detached->events[0].data.u64=73;
    owner->detached->timeout.tv_sec=19;
    struct md_interception_buffer held={0};
    assert(!md_buffers_take(pool,&held));
    assert(!readiness_restore(&t,READINESS_RESTORE_REPLY,1));
    assert(owner->restoring==READINESS_RESTORE_REPLY && owner->restore_result==1);
    assert(t.retries[1].mask==RETRY_READINESS && !t.fs.buffer.pool && owner->detached);
    struct md_buffer_span span;
    assert(!readiness_frame(&t,&span) && span.data==owner->detached);
    assert(!md_buffer_release(&held));
    retry_clear(&t,RETRY_READINESS);
    assert(readiness_restore(&t,READINESS_RESTORE_REPLY,1));
    assert(!owner->detached && !owner->restoring && t.fs.buffer.pool);
    assert(!readiness_frame(&t,&span));
    struct md_epoll_frame *frame=span.data;
    assert(frame->events[0].data.u64==73 && frame->timeout.tv_sec==19);
    assert(!md_buffer_release(&t.fs.buffer));
    free(owner); md_memory_release(t.memory);
    puts("PASS readiness transport: exact detached result survives capacity wait and reattachment");
}
static void readiness_restore_failure(void) {
    struct md_entry_channel channel={0};
    struct readiness_owner *o=calloc(1,sizeof(*o)); assert(o);
    struct thread t={.memory=md_memory_new(),.readiness=o,.entry={.control=&channel,.execution=&channel}};
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,64,0,0));
    o->poll_count=1; o->poll=md_poll_wait_new(1,0);
    struct md_epoll_frame frame={0};
    assert(o->poll && !readiness_detach(&t,&frame));
    struct md_buffer_span span;
    assert(!readiness_frame(&t,&span) && span.size==offsetof(struct md_epoll_frame,events));
    debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_COMPLETED; debug_reply_value=-ENOMEM;
    assert(!readiness_restore(&t,READINESS_RESTORE_WAIT,0));
    assert(!debug_stop_reply && o->done && !t.fs.buffer.pool && !t.entry.control);
    assert(buffer_result_finish(&t,0,-ENOMEM)==-ENOMEM && !t.readiness);
    t.readiness=o=calloc(1,sizeof(*o)); assert(o);
    t.entry.control=t.entry.execution=&channel;
    assert(!readiness_detach(&t,&frame));
    o->wait.delivered=1;
    debug_stop_reply=&channel; debug_reply_value=MD_EPOLL_DONE+1;
    assert(!readiness_restore(&t,READINESS_RESTORE_COPY,0));
    assert(!debug_stop_reply && o->done && !o->restoring && !t.fs.buffer.pool);
    assert(buffer_result_finish(&t,0,1)==1 && !t.readiness);
    md_memory_release(t.memory);
    debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=RESTART_SIGNAL;
    puts("PASS readiness transport: permanent restore failure replies once without an output loan");
}
static void readiness_publication_eviction(void) {
    fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    for (int completed=0;completed<2;++completed) for (int queued=0;queued<2;++queued)
            for (int resample=0;resample<2;++resample) {
        if (resample && completed) continue;
        struct md_control_epoll *q=md_control_epoll_new(); assert(q);
        struct task_action retirement={.number=9};
        struct readiness_owner owner={.queue=md_control_epoll_object(q),.evicting=&owner.loans[READINESS_TASK_QUEUE],
            .delivery_claimed=1,.delivery_waiting=queued,.loans={[READINESS_TASK_QUEUE]={.retirement=&retirement}},
            .wait={.task_sampled=3,.delivered=completed}};
        struct thread t={.memory=md_memory_new(),.readiness=&owner}; assert(t.memory);
        struct md_resource_order other={0},next={0};
        assert(md_control_epoll_task_delivery_begin(q)==1);
        if (queued) {
            assert(md_memory_order_begin(t.memory,&other,NULL)==1);
            assert(!md_resource_order_start(&other));
        }
        assert(md_memory_order_begin(t.memory,&owner.publication_memory,NULL)>=0);
        if (!queued) assert(!md_resource_order_start(&owner.publication_memory));
        assert(md_memory_order_begin(t.memory,&next,NULL)==0);
        if (resample) readiness_resample(&owner);
        else readiness_evict_park(&t,0,0);
        assert(owner.parked==!resample && !owner.delivery_claimed && !owner.delivery_waiting);
        assert(!owner.publication_memory.queue && t.phase==(resample ? IDLE : DISPATCHING));
        assert(owner.finishing==completed);
        if (completed) assert(owner.finish_result==1);
        else assert(!owner.wait.task_sampled && !owner.wait.delivered);
        if (queued) assert(!md_resource_order_complete(&other));
        assert(!md_resource_order_start(&next) && !md_resource_order_complete(&next));
        assert(md_control_epoll_task_delivery_begin(q)==1);
        md_control_epoll_task_delivery_finish(q,0);
        md_control_epoll_release(q); md_memory_release(t.memory);
    }
    close(fd_ready); fd_ready=-1;
    puts("PASS readiness publication: eviction/resampling release queued/running memory turns and preserve committed output");
}
static void image_entry_identity(void) {
    tasks=md_task_registry_create(); assert(tasks);
    for (unsigned mode=0;mode<6;++mode) {
        unsigned secure=mode&1, machine=mode>=2;
        struct thread t={.pid=getpid(),.tgid=getpid(),.ready=1,.image.mapped=1,
            .identity=md_identity_new(1000,1234),.image.backings={-1,-1},.memory=md_memory_new()};
        assert(t.memory && !md_resources_init(&t.resources,NULL));
        t.image.pending_identity=(struct md_exec_identity){.value=t.identity,.secure=secure};
        if (secure) t.image.pending_identity.value.uid.effective=0;
        Elf64_auxv_t aux[]={{.a_type=AT_UID},{.a_type=AT_EUID},{.a_type=AT_GID},
            {.a_type=AT_EGID},{.a_type=AT_SECURE},{0}};
        struct md_process_image image={.auxv_bytes=sizeof(aux)};
        assert(image_enter(&t,(uintptr_t)&image,(uintptr_t)aux,129,machine)==-EPERM && !t.entered);
        assert(image_enter(&t,(uintptr_t)&image,1,5,machine)==-EFAULT && !t.entered);
        assert(image_enter(&t,(uintptr_t)&image,(uintptr_t)aux,4,machine)==-EPROTO && !t.entered);
        assert(image_enter(&t,(uintptr_t)&image,(uintptr_t)aux,5,2)==-EPERM && !t.entered);
        int retained=memfd_create("exec-backing",MFD_CLOEXEC); assert(retained>=0);
        size_t page=(size_t)getpagesize(); assert(!ftruncate(retained,page));
        void *mapping=mode>=4 ? MAP_FAILED : mmap(NULL,page,PROT_READ,MAP_PRIVATE,retained,0);
        assert(mode>=4 || mapping!=MAP_FAILED);
        int loader=memfd_create("exec-loader",MFD_CLOEXEC); assert(loader>=0 && !ftruncate(loader,page));
        void *interpreter=mmap(NULL,page,PROT_READ,MAP_PRIVATE,loader,0);
        assert(interpreter!=MAP_FAILED);
        t.image.backings[0]=retained; t.image.backings[1]=loader;
        assert(!image_enter(&t,(uintptr_t)&image,(uintptr_t)aux,5,machine));
        assert(md_process_dumpable(t.resources.access)==!secure);
        assert(t.entered && !t.image.mapped && t.image.backings[0]==-1);
        assert(t.image.backings_ready==(machine && mode<4));
        int backing=-1; uint64_t offset=1;
        assert(md_memory_file_view(t.memory,(uintptr_t)mapping,page,&backing,&offset)==t.image.backings_ready);
        if (t.image.backings_ready) assert(backing>=0 && !offset && fcntl(backing,F_GETFD)>=0);
        assert(fcntl(loader,F_GETFD)<0 && errno==EBADF);
        /* A direct launch retains the program, not its interpreter. The
         * last observer, not the original task, releases the exact pin. */
        struct md_process_executable *child=md_process_executable_retain(t.image.executable);
        assert(child && md_process_executable_pin(child)==retained);
        md_process_executable_release(t.image.executable); t.image.executable=NULL;
        assert(fcntl(retained,F_GETFD)>=0);
        md_process_executable_release(child);
        assert(fcntl(retained,F_GETFD)<0 && errno==EBADF);
        if (t.image.backings_ready) assert(fcntl(backing,F_GETFD)>=0);
        assert(aux[0].a_un.a_val==1000 && aux[1].a_un.a_val==(secure ? 0 : 1000));
        assert(aux[2].a_un.a_val==1234 && aux[3].a_un.a_val==1234 && aux[4].a_un.a_val==secure);
        assert(!memcmp(aux,image.auxv,sizeof(aux)));
        assert(image_enter(&t,(uintptr_t)&image,(uintptr_t)aux,5,machine)==-EPERM);
        md_task_registry_forget(tasks,t.pid);
        assert(!munmap(interpreter,page));
        if (mapping!=MAP_FAILED) assert(!munmap(mapping,page));
        md_identity_release(&t.identity); md_memory_release(t.memory); assert(!md_resources_release(&t.resources));
    }
    md_task_registry_destroy(tasks); tasks=NULL;
    puts("PASS image entry: exact identity commit, live/snapshot auxv, secure continuation, invalid input, retained mappings and optional backing failure");
}
static void captured_writes(void) {
    struct thread t={.pid=getpid(),.memory=md_memory_new()};
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,sizeof(struct md_fs_buffer_frame),0,0));
    const struct md_control_file_ops ops={.retain=completion_retain,.release=completion_release,
        .access=completion_access,.write=completion_write};
    t.proc.file=md_proc_file_open_control(&ops,&t,&(struct md_control_opener){.identity=&t.identity},O_WRONLY); assert(t.proc.file);
    char bytes[MD_CONTROL_IO_MAX]; memset(bytes,'x',sizeof(bytes)); memcpy(bytes,"data",4);
    size_t total;
    for (unsigned vector=0;vector<2;++vector) {
        struct iovec iov[3]={{(void *)1,0},{bytes,2},{bytes+2,2}};
        t.execution.request.nr=vector ? SYS_writev : SYS_write;
        t.execution.request.args[1]=(uintptr_t)(vector ? (void *)iov : bytes);
        t.execution.request.args[2]=vector ? UINT64_C(0x100000003) : 4;
        assert(proc_write_capture(&t,&total) && total==4);
        struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
        assert(!memcmp(span.data,"data",4) && !t.proc.io.file && !t.proc.io.turn.queue);
        assert(!md_buffer_release(&t.fs.buffer));
        struct md_interception_buffer held={0};
        assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
        assert(!proc_write_capture(&t,&total) && !t.fs.buffer.pool && !t.proc.io.file);
        assert(!md_buffer_release(&held));
    }
    struct iovec iov[3]={{bytes,sizeof(bytes)},{(void *)1,10}};
    t.execution.request.args[1]=(uintptr_t)iov; t.execution.request.args[2]=2;
    /* Only the prefix accepted by control IO is copied; untouched trailing
     * vectors cannot cause a fault or change the amount offered to the OFD. */
    assert(proc_write_capture(&t,&total) && total==sizeof(bytes)+10);
    struct md_buffer_span span; assert(!md_buffer_span(&t.fs.buffer,&span));
    assert(!memcmp(span.data,bytes,sizeof(bytes)) && !md_buffer_release(&t.fs.buffer));
    for (unsigned mode=0;mode<6;++mode) {
        iov[0]=(struct iovec){bytes,2}; iov[1]=(struct iovec){bytes+2,2};
        t.execution.request.args[1]=(uintptr_t)iov; t.execution.request.args[2]=2;
        if (mode==0) iov[1].iov_base=(void *)1;
        if (mode==1) t.execution.request.args[1]=1;
        if (mode==2) t.execution.request.args[2]=1025;
        if (mode==3) iov[0].iov_len=PTRDIFF_MAX;
        if (mode==4) iov[0].iov_len=iov[1].iov_len=0;
        if (mode==5) t.debug.call_active=1;
        assert(!proc_write_capture(&t,&total) && !t.fs.buffer.pool && !t.proc.io.file);
        t.debug.call_active=0;
    }
    size_t page=(size_t)getpagesize();
    char *mapping=mmap(NULL,page*2,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(mapping!=MAP_FAILED && !mprotect(mapping+page,page,PROT_NONE));
    t.execution.request.nr=SYS_write; t.execution.request.args[1]=(uintptr_t)(mapping+page-2); t.execution.request.args[2]=4;
    assert(!proc_write_capture(&t,&total) && !t.fs.buffer.pool && !t.proc.io.file);
    assert(!munmap(mapping,page*2));
    int ready[2]; assert(!pipe(ready));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[0]); assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
        assert(write(ready[1],"x",1)==1); for (;;) pause();
    }
    close(ready[1]); char value; assert(read(ready[0],&value,1)==1); close(ready[0]);
    t.pid=child; t.execution.request.args[1]=(uintptr_t)bytes;
    struct __user_cap_data_struct saved[2];
    md_test_capabilities_suspend(UINT64_C(1)<<CAP_SYS_PTRACE,saved);
    assert(!proc_write_capture(&t,&total) && !t.fs.buffer.pool && !t.proc.io.file);
    md_test_capabilities_restore(saved);
    assert(!kill(child,SIGKILL)); int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
    md_proc_file_release(t.proc.file); md_memory_release(t.memory);
    puts("PASS write capture: scalar/vector prefix, empty vector, overflow, partial fault, protected caller and pressure without IO effects");
}
static void repair_events(void) {
    int previous=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    struct thread caller={.pid=123,.phase=OBSERVING,.memory_op.action=MEMORY_KERNEL};
    caller.execution.request.nr=SYS_mprotect;
    thread_index[caller.pid%THREAD_BUCKETS]=&caller;
    struct thread actor={.pid=456};
    struct mapping_owner mapping={.caller=actor.pid};
    struct task_action action={.actor=&actor};
    struct memory_execution memory={.actor=&actor};
    struct retained_memory robust={.creator=&actor};
    struct retained_retirement retirement={.actor=&actor};
    int status=(SIGTRAP|0x80)<<8|0x7f;
    struct rusage usage={.ru_stime.tv_usec=789};
    assert(!quiescence_repair_event(caller.pid,status,&usage));
    for (unsigned mode=1;mode<9;++mode) {
        struct md_task_quiesce **barrier;
        if (mode==1) { memory_execution=&memory; barrier=&memory_barrier; }
        else if (mode==2) { task_action_execution=&action; barrier=&task_action_barrier; }
        else if (mode<=4) {
            mapping_execution=&mapping; barrier=&mapping_barrier;
            if (mode==4) task_action_execution=&action;
        } else if (mode==5) { retained_creation=&robust; barrier=&retained_barrier; }
        else if (mode==6) { retained_retirement=&retirement; barrier=&retained_barrier; }
        else if (mode==7) { policy_installer=&actor; barrier=&policy_barrier; }
        else { task_action_releasing=1; barrier=&task_action_barrier; }
        *barrier=md_task_quiesce_new(no_trace); assert(*barrier);
        caller.execution.request.nr=SYS_mmap;
        assert(!quiescence_repair_event(caller.pid,status,&usage));
        caller.execution.request.nr=SYS_mprotect;
        assert(!quiescence_repair_event(caller.pid,(SIGUSR1<<8)|0x7f,&usage));
        assert(!quiescence_repair_event(caller.pid,(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,&usage));
        memory.actor=&caller; action.actor=&caller; mapping.caller=caller.pid;
        robust.creator=&caller; retirement.actor=&caller;
        if (mode==7) policy_installer=&caller;
        if (mode!=8) assert(!quiescence_repair_event(caller.pid,status,&usage));
        memory.actor=&actor; action.actor=&actor; mapping.caller=actor.pid;
        robust.creator=&actor; retirement.actor=&actor;
        if (mode==7) policy_installer=&actor;
        assert(quiescence_repair_event(caller.pid,status,&usage));
        assert(md_task_quiesce_contains(*barrier,caller.pid));
        assert(!md_task_quiesce_contains(*barrier,actor.pid));
        assert(md_task_quiesce_ready(*barrier));
        if (mode==5 || mode==6) assert(!retained_take(NULL,NULL));
        assert(!md_task_quiesce_release(*barrier));
        int replay=0; struct rusage replay_usage={0};
        assert(md_task_quiesce_take(*barrier,&replay,&replay_usage)==caller.pid);
        assert(replay==status && replay_usage.ru_stime.tv_usec==789);
        assert(!md_task_quiesce_take(*barrier,&replay,&replay_usage));
        md_task_quiesce_destroy(*barrier); *barrier=NULL;
        memory_execution=NULL; task_action_execution=NULL; mapping_execution=NULL;
        retained_creation=NULL; retained_retirement=NULL; policy_installer=NULL; task_action_releasing=0;
    }
    for (unsigned mode=0;mode<2;++mode) {
        retirement.stage=1;
        if (mode) retained_retirement=&retirement; else retained_creation=&robust;
        assert(quiescence_repair_event(caller.pid,status,&usage));
        int terminal=(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f;
        assert(retained_barrier_event(caller.pid,terminal,&usage));
        assert(!md_task_quiesce_release(retained_barrier));
        retained_creation=NULL; retained_retirement=NULL;
        int replay=0; struct rusage replay_usage={0};
        assert(retained_take(&replay,&replay_usage)==caller.pid);
        assert(replay==terminal && replay_usage.ru_stime.tv_usec==789);
        assert(!retained_take(&replay,&replay_usage) && !retained_barrier);
    }
    thread_index[caller.pid%THREAD_BUCKETS]=NULL;
    close(fd_ready); fd_ready=previous;
    puts("PASS supervisor repair deferral: every owner, nested mapping, exact replay and unrelated progress");
}
static void retirement_preparation_terminal(void) {
    int previous=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    const int terminal[]={
        (PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,
        (PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f,
        SIGKILL,7<<8
    };
    for (unsigned own=0;own<2;++own) for (unsigned i=0;i<sizeof(terminal)/sizeof(*terminal);++i) {
        struct thread actor={.pid=123};
        struct retained_memory memory={.retiring=1};
        struct retained_retirement *retirement=calloc(1,sizeof(*retirement)); assert(retirement);
        *retirement=(struct retained_retirement){.actor=&actor,.memory=&memory};
        retained_retirement=retirement;
        retained_barrier=md_task_quiesce_new(no_trace); assert(retained_barrier);
        assert(!md_task_quiesce_add(retained_barrier,actor.pid,1,0));
        /* The exec leader cannot acknowledge INTERRUPT until its sibling exits. */
        assert(!md_task_quiesce_add(retained_barrier,456,0,0));
        assert(!md_task_quiesce_add(retained_barrier,457,1,0));
        assert(!md_task_quiesce_ready(retained_barrier));
        struct rusage usage={.ru_stime.tv_usec=789};
        assert(!retained_barrier_event(999,terminal[i],&usage) && retained_retirement==retirement);
        pid_t subject=own ? actor.pid : 457;
        assert(retained_barrier_event(subject,terminal[i],&usage)==1 && !retained_retirement);
        assert(!memory.killed && !memory.dead && md_task_quiesce_ready(retained_barrier));
        int status=0; struct rusage replay={0};
        assert(retained_take(&status,&replay)==subject);
        assert(status==terminal[i] && replay.ru_stime.tv_usec==789);
        assert(!retained_take(&status,&replay) && !retained_barrier);
    }
    close(fd_ready); fd_ready=previous;
    puts("PASS private-child retirement: pre-kill barrier yields parent/peer exit and exec, exact replay without waiting for de_thread");
}
static void unused_retirement(void *context,int error) { (void)context; (void)error; assert(0); }
static unsigned retirement_provider_resumes;
static long retirement_provider_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==458 && !address && !data);
    assert(request==PTRACE_INTERRUPT || request==PTRACE_CONT);
    if (request==PTRACE_CONT) ++retirement_provider_resumes;
    return 0;
}
static void retirement_preparation_blocked(void) {
    int previous=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (unsigned stage=0;stage<3;++stage) {
        struct thread actor={.pid=123};
        struct retained_memory memory={.retiring=1};
        struct retained_retirement *r=calloc(1,sizeof(*r)); assert(r);
        *r=(struct retained_retirement){.actor=&actor,.memory=&memory,.stage=(int)stage};
        retained_retirement=r;
        retained_barrier=md_task_quiesce_new(retirement_provider_trace); assert(retained_barrier);
        assert(!md_task_quiesce_add(retained_barrier,actor.pid,1,0));
        assert(!md_task_quiesce_add(retained_barrier,456,0,0));
        assert(!md_task_quiesce_add(retained_barrier,458,0,PTRACE_CONT));
        assert(!md_task_quiesce_stop(retained_barrier));
        assert(!md_task_quiesce_event(retained_barrier,0,458,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
        const int signal=(SIGUSR1<<8)|0x7f;
        struct rusage usage={.ru_stime.tv_usec=789};
        assert(!md_task_quiesce_event(retained_barrier,0,457,signal,&usage));
        retirement_provider_resumes=0;
        retained_barrier_blocked(999);
        assert(retained_retirement==r && !retirement_provider_resumes);
        retained_barrier_blocked(456);
        if (stage) {
            /* Once the private child is killed, cancellation must not replay
             * the partially committed retirement as if nothing happened. */
            assert(retained_retirement==r && !retirement_provider_resumes);
            r->stage=0; retained_barrier_blocked(456);
        }
        assert(!retained_retirement && !memory.killed && !memory.dead && retirement_provider_resumes==1);
        assert(md_task_quiesce_ready(retained_barrier));
        int status=0; struct rusage replay={0};
        assert(retained_take(&status,&replay)==457);
        assert(status==signal && replay.ru_stime.tv_usec==789);
        assert(!retained_take(&status,&replay) && !retained_barrier);
    }
    close(fd_ready); fd_ready=previous;
    puts("PASS private-child retirement: pending broker operation releases pre-commit barrier, never a committed effect");
}
static void repair_preparation_terminal(void) {
    int previous=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    const int terminal[]={
        (PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,
        (PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f,
        SIGKILL,7<<8
    };
    for (unsigned own=0;own<2;++own)
      for (unsigned stage=MEMORY_WRITERS;stage<MEMORY_MAP;++stage)
        for (unsigned i=0;i<sizeof(terminal)/sizeof(*terminal);++i) {
            struct thread actor={.pid=123,.phase=OBSERVING,.memory_op.action=MEMORY_KERNEL};
            struct memory_execution *memory=calloc(1,sizeof(*memory)); assert(memory);
            *memory=(struct memory_execution){.actor=&actor,.stage=stage,
                .status=(SIGTRAP|0x80)<<8|0x7f,.usage={.ru_stime.tv_usec=456}};
            memory_execution=memory;
            memory_barrier=md_task_quiesce_new(no_trace); assert(memory_barrier);
            assert(!md_task_quiesce_add(memory_barrier,actor.pid,1,0));
            assert(!md_task_quiesce_add(memory_barrier,456,0,0));
            assert(!md_task_quiesce_add(memory_barrier,457,1,0));
            struct rusage usage={.ru_stime.tv_usec=789};
            pid_t subject=own ? actor.pid : 457;
            assert(memory_event(subject,terminal[i],&usage)==1 && !memory_execution);
            assert(actor.phase==OBSERVING && actor.memory_op.action==MEMORY_KERNEL);
            assert(!quiescence_busy(NULL));
            int status=0; struct rusage replay={0};
            assert(md_task_quiesce_take(memory_barrier,&status,&replay)==subject);
            assert(status==terminal[i] && replay.ru_stime.tv_usec==789);
            if (!own) {
                assert(md_task_quiesce_take(memory_barrier,&status,&replay)==actor.pid);
                assert(status==((SIGTRAP|0x80)<<8|0x7f) && replay.ru_stime.tv_usec==456);
            }
            assert(!md_task_quiesce_take(memory_barrier,&status,&replay));
            md_task_quiesce_destroy(memory_barrier); memory_barrier=NULL;
        }
    close(fd_ready); fd_ready=previous;
    puts("PASS memory repair preparation: actor/peer exit, exec and death replay without tracee mutation or de_thread deadlock");
}
static void repair_retirement(void) {
    int previous=fd_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (unsigned stage=MEMORY_WRITERS;stage<=MEMORY_WORKER;++stage) {
        struct thread actor={.pid=123,.phase=OBSERVING,.memory_op.action=MEMORY_KERNEL};
        struct task_action retirement={.retirement={.task=456,.complete=unused_retirement}};
        struct memory_execution *memory=calloc(1,sizeof(*memory)); assert(memory);
        *memory=(struct memory_execution){.actor=&actor,.stage=stage,
            .status=(SIGTRAP|0x80)<<8|0x7f,.usage={.ru_stime.tv_usec=789}};
        memory_execution=memory; loan_retirements=&retirement;
        memory_barrier=md_task_quiesce_new(no_trace); assert(memory_barrier);
        assert(!md_task_quiesce_add(memory_barrier,actor.pid,1,0));
        assert(!memory_yield_retirement(memory)); /* An unrelated cleanup cannot cancel this repair. */
        assert(!md_task_quiesce_add(memory_barrier,456,stage==MEMORY_WORKER,0));
        memory->stage=MEMORY_VALIDATE; assert(!memory_yield_retirement(memory));
        memory->stage=stage;
        assert(memory_yield_retirement(memory) && !memory_execution);
        assert(loan_retirements==&retirement && actor.phase==OBSERVING && actor.memory_op.action==MEMORY_KERNEL);
        assert(!quiescence_busy(NULL));
        int status=0; struct rusage usage={0};
        assert(md_task_quiesce_take(memory_barrier,&status,&usage)==actor.pid);
        assert(status==((SIGTRAP|0x80)<<8|0x7f) && usage.ru_stime.tv_usec==789);
        assert(!md_task_quiesce_take(memory_barrier,&status,&usage));
        md_task_quiesce_destroy(memory_barrier); memory_barrier=NULL; loan_retirements=NULL;
    }
    close(fd_ready); fd_ready=previous;
    repair_preparation_terminal();
    puts("PASS memory repair yields unmodified mapping to exact FD retirement, retains exit/accounting and never replays mprotect");
}
static void repair_late_terminal(void) {
    const int terminal[]={
        (PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,
        (PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f,
        SIGKILL,7<<8
    };
    for (unsigned stage=MEMORY_MAP;stage<=MEMORY_REPLACE;++stage)
      for (unsigned calling=0;calling<2;++calling)
        for (unsigned i=0;i<sizeof(terminal)/sizeof(*terminal);++i) {
            struct thread caller={.pid=123,.phase=OBSERVING,.memory_op.action=MEMORY_KERNEL};
            struct retained_memory executor={.ready=1,.retained={.actor=789}};
            struct memory_execution memory={.actor=&caller,.executor=&executor,
                .stage=stage,.calling=calling};
            memory_execution=&memory;
            memory_barrier=md_task_quiesce_new(no_trace); assert(memory_barrier);
            assert(!md_task_quiesce_add(memory_barrier,caller.pid,1,0));
            struct rusage usage={.ru_stime.tv_usec=123};
            assert(memory_event(caller.pid,terminal[i],&usage)==1);
            assert(memory_execution==&memory && memory.terminal && memory.error==-ECANCELED);
            assert(memory.calling==(int)calling && memory.replacement.cancelled);
            assert(executor.ready && !executor.retiring && !executor.dead);
            assert(caller.phase==OBSERVING && caller.memory_op.action==MEMORY_KERNEL);
            int status; struct rusage replay;
            assert(!deferred_event(&status,&replay));
            assert(!md_task_quiesce_release(memory_barrier));
            assert(md_task_quiesce_take(memory_barrier,&status,&replay)==caller.pid);
            assert(status==terminal[i] && replay.ru_stime.tv_usec==123);
            assert(!md_task_quiesce_take(memory_barrier,&status,&replay));
            md_task_quiesce_destroy(memory_barrier); memory_barrier=NULL; memory_execution=NULL;
        }
    puts("PASS late memory repair cancellation: caller death/exec retains exact event and independent mm executor through rollback");
}
static long repair_lost_trace(int request,pid_t pid,void *address,void *data) {
    assert((uintptr_t)address==NT_PRSTATUS && data);
    assert((pid==MODEL_TID && request==PTRACE_SETREGSET)
        || (pid==MODEL_TID+1 && request==PTRACE_GETREGSET));
    errno=ESRCH; return -1;
}
static void repair_lost_stop(int peer_first) {
    assert(!memory_execution && !memory_barrier);
    struct thread actor={.pid=MODEL_TID,.memory=md_memory_new(),.phase=OBSERVING,
        .memory_op.action=MEMORY_KERNEL};
    struct thread peer={.pid=MODEL_TID+1,.born=1,.memory=md_memory_new()};
    assert(actor.memory && peer.memory);
    assert(!thread_index[actor.pid%THREAD_BUCKETS] && !thread_index[peer.pid%THREAD_BUCKETS]);
    thread_index[actor.pid%THREAD_BUCKETS]=&actor; thread_index[peer.pid%THREAD_BUCKETS]=&peer;
    long (*previous)(int,pid_t,void *,void *)=checkpoints.trace;
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    checkpoints.trace=repair_lost_trace;
    memory_barrier=md_task_quiesce_new(no_trace); assert(memory_barrier);
    assert(!md_task_quiesce_add(memory_barrier,actor.pid,1,0));
    memory_execution=calloc(1,sizeof(*memory_execution)); assert(memory_execution);
    memory_execution->actor=&actor; memory_execution->stage=MEMORY_REPLACE;
    assert(md_memory_order_begin(actor.memory,&actor.memory_op.order,NULL)==1
        && !md_resource_order_start(&actor.memory_op.order));
    struct md_resource_order next={0};
    assert(!md_memory_order_begin(actor.memory,&next,NULL));
    if (peer_first) {
        int stop=(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f;
        assert(memory_event(peer.pid,stop,NULL)==1 && peer.resume_lost);
        assert(!md_task_quiesce_contains(memory_barrier,peer.pid));
        assert(!memory_event(peer.pid,SIGKILL,NULL) && !actor.resume_lost);
    }
    memory_finish(memory_execution);
    assert(actor.resume_lost && !memory_execution && !actor.memory_op.action);
    assert(!md_task_quiesce_contains(memory_barrier,actor.pid));
    assert(!md_resource_order_start(&next) && !md_resource_order_complete(&next));
    md_task_quiesce_destroy(memory_barrier); memory_barrier=NULL;
    close(fd_ready); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    checkpoints.trace=previous;
    thread_index[actor.pid%THREAD_BUCKETS]=thread_index[peer.pid%THREAD_BUCKETS]=NULL;
    md_memory_release(actor.memory); md_memory_release(peer.memory);
    puts("PASS memory repair: displaced register stop retains terminal ownership and releases mapping turn");
}
static unsigned birth_event;
static int birth_terminal;
static long birth_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_GETREGSET) {
        struct iovec *io=data;
        *(struct user_pt_regs *)io->iov_base=(struct user_pt_regs){.regs={[0]=456,[8]=SYS_clone3}};
    } else if (request==PTRACE_GETSIGINFO) {
        assert(!address);
        *(siginfo_t *)data=(siginfo_t){.si_signo=SIGTRAP,
            .si_code=SIGTRAP|((birth_terminal ? PTRACE_EVENT_EXIT : birth_event)<<8)};
    } else {
        assert(request==PTRACE_GETEVENTMSG && !address);
        *(unsigned long *)data=birth_terminal ? SIGKILL : 456;
    }
    return 0;
}
static void displaced_private_birth(void) {
    /* The kernel replaced a private clone stop by EXIT after wait returned
     * CLONE. The birth still belongs to the retained actor, not guest fork. */
    struct thread creator={.pid=123,.tgid=123,.born=1,.memory=md_memory_new()}, *saved=threads;
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    threads=&creator;
    struct retained_memory *birth=retained_memory_get(&creator);
    assert(birth && !retained_creation);
    assert(md_memory_order_begin(creator.memory,&birth->order,NULL)==1);
    assert(!md_resource_order_start(&birth->order));
    birth_event=PTRACE_EVENT_CLONE; birth_terminal=1;
    birth->retained.parent.actor=creator.pid;
    birth->retained.parent.trace=birth_trace;
    birth->retained.stage=1;
    birth->creator=&creator; retained_creation=birth;
    assert(retained_event(creator.pid,(PTRACE_EVENT_CLONE<<16)|(SIGTRAP<<8)|0x7f,NULL));
    assert(!retained_creation && !creator.memory_actor && birth->retiring && retained_actor(456)==birth);
    retained_memory_release(birth);
    md_memory_release(creator.memory); threads=saved;
    assert(!close(fd_ready)); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    puts("PASS displaced private clone belongs to retained memory, not application birth");
}
static void quiescent_birth(void) {
    displaced_private_birth();
    unsigned events[]={PTRACE_EVENT_CLONE,PTRACE_EVENT_FORK,PTRACE_EVENT_VFORK};
    struct thread child={.pid=456,.kernel_stopped=1};
    unsigned bucket=child.pid%THREAD_BUCKETS;
    assert(!thread_index[bucket]); thread_index[bucket]=&child;
    long (*saved_trace)(int,pid_t,void *,void *)=checkpoints.trace;
    checkpoints.trace=birth_trace;
    for (unsigned i=0;i<sizeof(events)/sizeof(*events);++i) for (int terminal=0;terminal<2;++terminal) {
        birth_event=events[i]; birth_terminal=terminal;
        for (int early=0;early<3;++early) {
            child.initial_stop=early==1;
            child.listening=early==2;
            child.kernel_stopped=!child.listening;
            struct md_task_quiesce *q=md_task_quiesce_new(birth_trace); assert(q);
            int status=(events[i]<<16)|(SIGTRAP<<8)|0x7f;
            struct rusage usage={.ru_maxrss=17},replayed;
            assert(!md_task_quiesce_add(q,123,1,0));
            assert(!quiesce_event(q,123,status,&usage));
            assert(md_task_quiesce_ready(q)==!!early && !md_task_quiesce_contains(q,SIGKILL));
            if (!early) assert(!quiesce_event(q,456,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
            assert(md_task_quiesce_ready(q) && !md_task_quiesce_release(q));
            int observed;
            assert(md_task_quiesce_take(q,&observed,&replayed)==123 && observed==status && replayed.ru_maxrss==17);
            if (!early) assert(md_task_quiesce_take(q,&observed,NULL)==456);
            assert(!md_task_quiesce_take(q,&observed,NULL));
            md_task_quiesce_destroy(q);
        }
    }
    checkpoints.trace=saved_trace; thread_index[bucket]=NULL;
    puts("PASS quiescent birth: initial stop or LISTEN before barrier, every birth event, late stop and exact replay");
}
static unsigned debugger_interrupts, debugger_continuations;
static long debugger_result;
static int debugger_test_group(pid_t pid) { return pid; }
static int debugger_test_parent(pid_t pid) { (void)pid; return 0; }
static int debugger_test_attachable(pid_t caller,pid_t target) { (void)caller; return target==123; }
static int debugger_test_observe(pid_t pid) { (void)pid; return 0; }
static int debugger_test_options(pid_t pid,unsigned long options) { (void)pid; (void)options; return 0; }
static uid_t debugger_test_uid(pid_t pid) { (void)pid; return 0; }
static void debugger_test_usage(pid_t pid,struct rusage *usage) {
    (void)pid;
    *usage=(struct rusage){.ru_utime={11,12},.ru_stime={13,14},.ru_maxrss=15,.ru_nivcsw=28};
}
static void debugger_test_complete(pid_t pid,long value) {
    (void)pid; debugger_result=value;
}
static int debugger_index_failure;
static unsigned debugger_index_option_calls;
static unsigned debugger_index_translations;
static unsigned debugger_index_lookups;
static int debugger_index_retired;
static unsigned long debugger_index_last_options;
static unsigned debugger_index_candidates;
static int debugger_index_children(pid_t pid,const struct seccomp_data *call,pid_t **candidates,size_t *count) {
    if (!debugger_index_candidates) return wait_test_children(pid,call,candidates,count);
    const pid_t selected[]={1000000000,1000000001,1000000520};
    *count=debugger_index_candidates;
    *candidates=malloc(*count*sizeof(**candidates)); assert(*candidates);
    memcpy(*candidates,selected,*count*sizeof(**candidates));
    return 1;
}
static pid_t debugger_index_visible(pid_t owner,pid_t pid) {
    (void)owner; ++debugger_index_translations; return pid;
}
static pid_t debugger_index_native(pid_t owner,pid_t pid) {
    (void)owner; ++debugger_index_lookups; return debugger_index_retired ? 0 : pid;
}
static int debugger_index_attachable(pid_t caller,pid_t target) {
    (void)caller; return target>=1000000000;
}
static int debugger_index_observe(pid_t pid) { (void)pid; return debugger_index_failure==1 ? -EIO : 0; }
static int debugger_index_options(pid_t pid,unsigned long options) {
    (void)pid; ++debugger_index_option_calls; debugger_index_last_options=options;
    return debugger_index_failure==2 ? -EIO : 0;
}
static int debugger_index_interrupt(pid_t pid) { (void)pid; return debugger_index_failure==3 ? -EIO : 0; }
static void debugger_index_resume(pid_t pid,int signal,const struct md_signal_origin *origin,int delivery) {
    (void)pid; (void)origin; (void)delivery; assert(!signal);
}
static void debugger_newborn_group(void) {
    struct md_debugger *saved=debugger;
    struct md_debugger_host host={.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,.options=debugger_test_options,
        .resume=debugger_index_resume,.listen=debugger_listen,.uid=debugger_test_uid,.usage=debugger_test_usage,
        .complete=debugger_test_complete};
    checkpoints.trace=newborn_trace;
    birth_resumes=0;
    for (int early=0;early<=1;++early) {
        debugger=md_debugger_create(&host); assert(debugger);
        struct seccomp_data seize={.nr=SYS_ptrace,.args={PTRACE_SEIZE,123,0,PTRACE_O_TRACECLONE}};
        assert(md_debugger_call(debugger,getpid(),seize)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        struct thread *child=thread_for_event(MODEL_TID);
        if (early) birth_stop(child,SIGSTOP);
        child->born=1;
        child->debug.birth=md_debugger_birth(debugger,123,child->pid,PTRACE_EVENT_CLONE);
        assert(child->debug.birth==1);
        /* Group death can replace the debugger-held birth stop while
         * a clone syscall-exit record is still queued in the broker. */
        struct thread actor={.pid=123,.phase=OBSERVING,.debug.options=PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXIT};
        actor.execution.request.nr=SYS_clone;
        assert(md_debugger_stop_owner(debugger,actor.pid)==getpid());
        lost_stop_reads=0;
        checkpoints.trace=lost_stop_trace;
        lost_stop_code=SIGTRAP|((early ? PTRACE_EVENT_EXEC : PTRACE_EVENT_EXIT)<<8);
        execution_syscall_event(&actor,actor.pid,(SIGTRAP|0x80)<<8|0x7f,NULL);
        assert(lost_stop_reads==1 && actor.resume_lost && actor.phase==OBSERVING && !actor.terminal_stop);
        checkpoints.trace=newborn_trace;
        if (!early) {
            birth_stop(child,SIGSTOP);
            assert(md_debugger_stop_owner(debugger,child->pid)==getpid());
            assert(child->initial_stop && !child->debug.birth);
            struct seccomp_data listen={.nr=SYS_ptrace,.args={PTRACE_LISTEN,child->pid}};
            assert(md_debugger_call(debugger,getpid(),listen)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        }
        assert(child->listening && !md_debugger_stop_owner(debugger,child->pid));
        birth_stop(child,SIGTRAP);
        assert(md_debugger_stop_owner(debugger,child->pid)==getpid());
        assert(child->initial_stop && !child->debug.birth && !child->listening && !birth_resumes);
        release_thread(child);
        md_debugger_destroy(debugger);
    }
    checkpoints.trace=checkpoint_native_trace;
    debugger=saved;
    puts("PASS newborn tracing: group stop or LISTEN wake satisfies the initial debugger stop exactly once");
}
enum { INFERIOR_THREAD=MODEL_TID+1, TRACER_THREAD=MODEL_TID+2, ORIGINAL_PARENT=MODEL_TID+3 };
static long inferior_parent;
static pid_t parent_probe;
static int terminal_notices,terminal_wakes;
long __real_md_task_parent(int tid);
long __wrap_md_task_parent(int tid) {
    return parent_probe && tid==parent_probe ? inferior_parent : __real_md_task_parent(tid);
}
static int inferior_test_group(pid_t pid) {
    if (pid==TRACER_THREAD) return getpid();
    return pid==INFERIOR_THREAD ? MODEL_TID : pid;
}
static void inferior_notice(pid_t pid) { assert(pid==TRACER_THREAD); ++terminal_notices; }
static void inferior_wake(pid_t pid) { assert(pid==getpid()); ++terminal_wakes; }
static int inferior_children(pid_t pid,const struct seccomp_data *call,pid_t **candidates,size_t *count) {
    assert(pid==getpid() && call->nr==SYS_wait4);
    if ((pid_t)call->args[0]!=-1) return 0;
    /* A sibling reaps the creator while the first filtered probe is in flight. */
    *candidates=malloc(sizeof(**candidates)); assert(*candidates);
    **candidates=inferior_parent==pid ? MODEL_TID : ORIGINAL_PARENT;
    *count=1;
    return 1;
}
static void debugger_reparent(void) {
    struct md_debugger_host host={.group=inferior_test_group,.parent=debugger_parent,
        .attachable=debugger_index_attachable,.observe=debugger_test_observe,.options=debugger_test_options,
        .uid=debugger_test_uid,.usage=debugger_test_usage,.complete=debugger_test_complete,
        .child_notice=inferior_notice,.wait=wait_test_run,.wait_wake=inferior_wake};
    struct md_debugger *saved_debugger=debugger;
    struct md_task_registry *saved_tasks=tasks;
    assert(!threads && !spare_records);
    struct thread *slot=NULL;
    unsigned saved_total=total;
    int saved_accounting=accounting_enabled, saved_collection=pid_collection_pending;
    accounting_enabled=1;
    enum { ADOPT_PARKED, ADOPT_PROBING, ADOPT_FILTERED, ADOPT_ZOMBIE, AFTER_EXEC,
        NONLEADER, REAP_GONE, REAP_ZERO, DIRECT };
    for (int mode=DIRECT;mode>=ADOPT_PARKED;--mode) {
        host.wait_children=mode==ADOPT_FILTERED ? inferior_children : NULL;
        struct md_debugger *d=md_debugger_create(&host); assert(d);
        pid_t target=mode==NONLEADER || mode==AFTER_EXEC ? INFERIOR_THREAD : MODEL_TID;
        inferior_parent=mode>=NONLEADER ? getpid() : ORIGINAL_PARENT;
        terminal_notices=terminal_wakes=0;
        struct seccomp_data seize={.nr=SYS_ptrace,.args={PTRACE_SEIZE,target}};
        assert(md_debugger_call(d,TRACER_THREAD,seize)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        if (mode==AFTER_EXEC) {
            md_debugger_rekey(d,target,MODEL_TID);
            target=MODEL_TID;
        }
        /* One thread traces; its group leader waits. The initial native probe
         * sees no child. Deliver its result before or after adoption and exit. */
        struct seccomp_data wait={.nr=SYS_wait4,.args={target,0,__WALL}};
        int waiting=mode==ADOPT_PARKED || mode==ADOPT_PROBING || mode==ADOPT_FILTERED;
        if (waiting) {
            if (mode==ADOPT_FILTERED) wait.args[0]=-1;
            assert(md_debugger_call(d,getpid(),wait)==MD_DEBUG_CALL_HANDLED);
            assert(wait_test_action==MD_DEBUG_WAIT_PROBE);
            assert((pid_t)wait_test_probe.args[0]==(mode==ADOPT_FILTERED ? ORIGINAL_PARENT : target));
        }
        if (mode==ADOPT_PARKED) {
            md_debugger_wait_complete(d,getpid(),-ECHILD,NULL);
            assert(wait_test_action==MD_DEBUG_WAIT_PARK);
        }
        /* A parent can reap concurrently with terminal observation. A final
         * status read may still succeed with PPid zero, or disappear entirely. */
        struct thread *child=initial_thread(target);
        if (!slot) slot=child;
        assert(child==slot);
        child->parent=(pid_t)inferior_parent;
        child->tgid=inferior_test_group(target);
        tasks=md_task_registry_create(); assert(tasks);
        assert(!md_task_registry_publish(tasks,target,child->tgid,&child->identity,NULL));
        if (mode!=ADOPT_ZOMBIE) inferior_parent=getpid();
        if (mode==REAP_ZERO) inferior_parent=0;
        if (mode==REAP_GONE) inferior_parent=-ENOENT;
        parent_probe=target; debugger=d;
        task_terminal_event(child,target,SIGKILL);
        parent_probe=0; debugger=saved_debugger;
        assert(terminal_notices==(mode==ADOPT_ZOMBIE || mode==NONLEADER));
        assert(md_task_registry_retired(tasks,target).parent==(mode==ADOPT_ZOMBIE ? ORIGINAL_PARENT : getpid()));
        md_task_registry_destroy(tasks); tasks=saved_tasks;
        if (mode==ADOPT_ZOMBIE) inferior_parent=getpid();
        assert(terminal_wakes==(mode==ADOPT_PARKED));
        if (waiting) {
            if (mode==ADOPT_PARKED) md_debugger_wait_resumed(d,getpid(),0);
            else md_debugger_wait_complete(d,getpid(),-ECHILD,NULL);
            assert(wait_test_action==MD_DEBUG_WAIT_REPROBE && wait_test_probe.args[0]==(unsigned)target);
            md_debugger_wait_complete(d,getpid(),target,&(union md_process_wait){.status=SIGKILL});
            assert(debugger_result==target);
        }
        wait.args[0]=target;
        wait.args[2]|=WNOHANG;
        if (mode==ADOPT_ZOMBIE || mode==NONLEADER) {
            assert(terminal_notices==1);
            siginfo_t info={0};
            struct seccomp_data peek={.nr=SYS_waitid,.args={P_PID,target,(uintptr_t)&info,WEXITED|WNOWAIT|WNOHANG}};
            assert(md_debugger_call(d,getpid(),peek)==MD_DEBUG_CALL_HANDLED && !debugger_result);
            assert(info.si_pid==target && info.si_code==CLD_KILLED && info.si_status==SIGKILL);
            assert(md_debugger_call(d,getpid(),wait)==MD_DEBUG_CALL_HANDLED && debugger_result==target);
        } else assert(!terminal_notices);
        assert(md_debugger_call(d,getpid(),wait)==MD_DEBUG_CALL_NATIVE);
        assert(!__real_md_debugger_active(d));
        md_debugger_destroy(d);
    }
    assert(!threads && spare_records==slot);
    thread_records_destroy();
    total=saved_total;
    accounting_enabled=saved_accounting; pid_collection_pending=saved_collection;
    puts("PASS debugger terminal waits: live and zombie adoption, nonleader, exec and concurrent parent reap");
}
static void debugger_index_lifetime(void) {
    enum { FIRST=1000000000, COUNT=520 };
    struct md_debugger_host host={.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_index_attachable,.observe=debugger_index_observe,.options=debugger_index_options,
        .interrupt=debugger_index_interrupt,.resume=debugger_index_resume,.visible_pid=debugger_index_visible,
        .native_pid=debugger_index_native,
        .uid=debugger_test_uid,.usage=debugger_test_usage,.complete=debugger_test_complete,
        .wait_children=debugger_index_children,.wait_admit=wait_test_admit,.wait=wait_test_run};
    struct md_debugger *d=md_debugger_create(&host); assert(d);
    pid_t owner=getpid();
    struct seccomp_data call={.nr=SYS_ptrace};
    for (unsigned i=0;i<COUNT;++i) {
        call.args[0]=PTRACE_SEIZE; call.args[1]=FIRST+i;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    }
    for (unsigned i=0;i<COUNT;++i) assert(md_debugger_traced(d,FIRST+i) && md_debugger_owner(d,FIRST+i)==owner);
    for (unsigned id=0;id<2;++id) {
        siginfo_t info; memset(&info,0x5a,sizeof(info));
        clock_t utime=info.si_utime,stime=info.si_stime;
        call=id ? (struct seccomp_data){.nr=SYS_waitid,
            .args={P_PID,FIRST,(uintptr_t)&info,WEXITED|WNOHANG,1}}
            : (struct seccomp_data){.nr=SYS_wait4,.args={FIRST,1,WNOHANG|__WALL,1}};
        debugger_index_lookups=0;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        assert(debugger_index_lookups==1);
        if (id) {
            assert(!info.si_signo && !info.si_errno && !info.si_code && !info.si_pid && !info.si_uid
                && !info.si_status && info.si_utime==utime && info.si_stime==stime);
            call.args[2]=1;
            assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && debugger_result==-EFAULT);
            call.args[2]=0;
        }
        wait_test_hidden=0; wait_test_admitted=0;
        call.args[id ? 3 : 2]|=WCONTINUED;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_CONTEXT);
        call.args[id ? 3 : 2]^=WCONTINUED|__WNOTHREAD;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_CONTEXT);
        call.args[id ? 3 : 2]=id ? WEXITED : 0;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_CONTEXT);
        wait_test_admitted=1;
    }
    for (unsigned id=0;id<2;++id) {
        siginfo_t info={0};
        struct seccomp_data probe=id ? (struct seccomp_data){.nr=SYS_waitid,
            .args={P_ALL,0,(uintptr_t)&info,WEXITED|WSTOPPED|WNOHANG}}
            : (struct seccomp_data){.nr=SYS_wait4,.args={-1,0,__WALL|WNOHANG}};
        for (unsigned count=2;count<=3;++count) {
            debugger_index_candidates=count; wait_test_probe=(struct seccomp_data){0};
            debugger_result=-1;
            assert(md_debugger_call(d,owner,probe)==MD_DEBUG_CALL_HANDLED);
            if (count==3) {
                assert(wait_test_probe.nr==probe.nr && wait_test_probe.args[id ? 1 : 0]==FIRST+COUNT);
                union md_process_wait empty={0};
                md_debugger_wait_complete(d,owner,0,&empty);
            } else assert(!wait_test_probe.nr);
            assert(!debugger_result);
        }
        const unsigned native_options[]={WCONTINUED,__WNOTHREAD};
        for (unsigned i=0;i<2;++i) {
            struct seccomp_data native=probe; native.args[id ? 3 : 2]|=native_options[i];
            assert(md_debugger_call(d,owner,native)==MD_DEBUG_CALL_HANDLED);
            for (unsigned j=0;j<3;++j) {
                assert(wait_test_probe.args[id ? 1 : 0]==(j==2 ? FIRST+COUNT : FIRST+j));
                union md_process_wait empty={0};
                md_debugger_wait_complete(d,owner,0,&empty);
            }
            assert(!debugger_result);
        }
    }
    debugger_index_candidates=0;
    puts("PASS debugger child selection: live tracees need no native probes; mixed and continued waits retain them");
    /* The native parent can be distinct from the guest ptracer, including
     * when the latter is itself another process supervisor. */
    debugger_index_candidates=2;
    for (unsigned id=0;id<2;++id) {
        struct seccomp_data probe=id ? (struct seccomp_data){.nr=SYS_waitid,.args={P_ALL,0,0,WEXITED|WNOHANG}}
            : (struct seccomp_data){.nr=SYS_wait4,.args={-1,0,__WALL|WNOHANG}};
        wait_test_probe=(struct seccomp_data){0}; debugger_result=-1;
        assert(md_debugger_call(d,owner+1,probe)==MD_DEBUG_CALL_HANDLED);
        assert(!wait_test_probe.nr && !debugger_result);
        probe.args[id ? 3 : 2]&=~WNOHANG;
        assert(md_debugger_call(d,owner+1,probe)==MD_DEBUG_CALL_HANDLED);
        assert(wait_test_action==MD_DEBUG_WAIT_PARK_INITIAL);
        md_debugger_wait_resumed(d,owner+1,-EINTR);
        assert(debugger_result==-EINTR);
        probe.args[id ? 3 : 2]|=WUNTRACED|WNOHANG;
        assert(md_debugger_call(d,owner+1,probe)==MD_DEBUG_CALL_HANDLED);
        for (unsigned j=0;j<2;++j) {
            assert(wait_test_probe.args[id ? 1 : 0]==FIRST+j);
            union md_process_wait empty={0};
            md_debugger_wait_complete(d,owner+1,0,&empty);
        }
        assert(!debugger_result);
    }
    debugger_index_candidates=0;
    call=(struct seccomp_data){.nr=SYS_ptrace};
    const pid_t ordered[]={FIRST+7,FIRST+3,FIRST+9};
    for (unsigned i=0;i<3;++i) assert(md_debugger_stop(d,ordered[i],(SIGSTOP<<8)|0x7f,NULL,0));
    siginfo_t notice={0};
    struct seccomp_data observed={.nr=SYS_waitid,.args={P_ALL,0,(uintptr_t)&notice,WSTOPPED|WNOWAIT}};
    for (unsigned i=0;i<2;++i) {
        assert(md_debugger_call(d,owner,observed)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        assert(notice.si_pid==ordered[0] && notice.si_status==SIGSTOP);
    }
    observed=(struct seccomp_data){.nr=SYS_wait4,.args={-1,1,WNOHANG|__WALL}};
    assert(md_debugger_call(d,owner,observed)==MD_DEBUG_CALL_HANDLED && debugger_result==-EFAULT);
    observed.args[0]=ordered[1]; observed.args[1]=0;
    assert(md_debugger_call(d,owner,observed)==MD_DEBUG_CALL_HANDLED && debugger_result==ordered[1]);
    /* Continuation without consuming the old notice must also unlink it. */
    call.args[0]=PTRACE_CONT; call.args[1]=ordered[0];
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    observed.args[0]=-1;
    assert(md_debugger_call(d,owner,observed)==MD_DEBUG_CALL_HANDLED && debugger_result==ordered[2]);
    for (unsigned i=0;i<3;++i) assert(md_debugger_stop(d,ordered[i],(SIGTRAP<<8)|0x7f,NULL,0));
    assert(md_debugger_stop(d,ordered[0],(SIGUSR1<<8)|0x7f,NULL,0));
    for (unsigned i=1;i<=3;++i)
        assert(md_debugger_call(d,owner,observed)==MD_DEBUG_CALL_HANDLED && debugger_result==ordered[i%3]);
    puts("PASS debugger ready queue: event order, exact removal, WNOWAIT, failed copy and replacement");
    for (unsigned i=1;i<=3;++i) {
        debugger_index_failure=(int)i;
        debugger_index_option_calls=0; debugger_index_last_options=0;
        call.args[0]=i==3 ? PTRACE_ATTACH : PTRACE_SEIZE; call.args[1]=FIRST+COUNT;
        call.args[3]=PTRACE_O_TRACEEXIT;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && debugger_result==-EIO);
        assert(!md_debugger_traced(d,FIRST+COUNT));
        assert(!debugger_index_last_options && debugger_index_option_calls==(i==1 ? 0 : 2));
    }
    call.args[3]=0;
    call.args[0]=PTRACE_INTERRUPT; call.args[1]=FIRST;
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && debugger_result==-EIO);
    assert(!md_debugger_stop_pending(d,FIRST));
    debugger_index_failure=0;
    md_debugger_rekey(d,FIRST,FIRST+1);
    assert(!md_debugger_traced(d,FIRST) && md_debugger_traced(d,FIRST+1));
    md_debugger_rekey(d,FIRST+1,FIRST);
    assert(md_debugger_traced(d,FIRST) && !md_debugger_traced(d,FIRST+1));
    assert(md_debugger_stop(d,FIRST,(SIGSTOP<<8)|0x7f,NULL,0));
    call.args[0]=PTRACE_DETACH; call.args[1]=FIRST;
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    assert(!md_debugger_traced(d,FIRST));
    call.args[0]=PTRACE_SEIZE;
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    md_debugger_exit(d,FIRST,7<<8,0);
    debugger_index_retired=1;
    debugger_index_translations=0;
    call=(struct seccomp_data){.nr=SYS_waitid,.args={P_ALL,0,0,WEXITED|WNOWAIT}};
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    assert(!debugger_index_translations);
    call=(struct seccomp_data){.nr=SYS_wait4,.args={FIRST,0,WNOHANG|__WALL}};
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && debugger_result==FIRST);
    assert(!debugger_index_translations);
    assert(!md_debugger_traced(d,FIRST));
    debugger_index_retired=0;
    for (unsigned i=2;i<COUNT;++i) assert(md_debugger_traced(d,FIRST+i));
    md_debugger_exit(d,owner,0,0);
    for (unsigned i=0;i<COUNT;++i) assert(!md_debugger_traced(d,FIRST+i));
    assert(!__real_md_debugger_active(d));
    md_debugger_destroy(d);
    puts("PASS debugger PID index: collisions, admission rollback, exec rekey, detach/reuse, terminal reap and tracer exit");
    d=md_debugger_create(&host); assert(d);
    call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_SEIZE,FIRST}};
    assert(md_debugger_call(d,FIRST+COUNT,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    debugger_index_candidates=1;
    siginfo_t empty; memset(&empty,0x5a,sizeof(empty));
    clock_t time=empty.si_utime;
    call=(struct seccomp_data){.nr=SYS_waitid,.args={P_ALL,0,(uintptr_t)&empty,WEXITED|WNOHANG}};
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
    assert(!empty.si_signo && !empty.si_pid && !empty.si_uid && !empty.si_status && empty.si_utime==time);
    call.args[2]=1;
    assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED && debugger_result==-EFAULT);
    debugger_index_candidates=0;
    md_debugger_destroy(d);
    puts("PASS debugger parent waitid: no-probe result clears defined fields and validates output");
    for (unsigned id=0;id<2;++id) {
        d=md_debugger_create(&host); assert(d);
        call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_SEIZE,FIRST}};
        assert(md_debugger_call(d,FIRST+COUNT,call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        debugger_index_candidates=1;
        siginfo_t info={0};
        call=id ? (struct seccomp_data){.nr=SYS_waitid,.args={P_ALL,0,(uintptr_t)&info,WEXITED}}
            : (struct seccomp_data){.nr=SYS_wait4,.args={-1,0,__WALL}};
        debugger_result=-1;
        assert(md_debugger_call(d,owner,call)==MD_DEBUG_CALL_HANDLED);
        assert(wait_test_action==MD_DEBUG_WAIT_PARK_INITIAL && debugger_result==-1);
        md_debugger_wait_resumed(d,owner,0);
        assert(wait_test_action==MD_DEBUG_WAIT_PARK && debugger_result==-1);
        md_debugger_exit(d,FIRST,7<<8,0);
        md_debugger_wait_resumed(d,owner,0);
        assert(wait_test_action==MD_DEBUG_WAIT_REPROBE && wait_test_probe.args[id ? 1 : 0]==FIRST);
        union md_process_wait result={0};
        if (id) {
            result.info.si_signo=SIGCHLD; result.info.si_pid=FIRST;
            result.info.si_code=CLD_EXITED; result.info.si_status=7;
        } else result.status=7<<8;
        md_debugger_wait_complete(d,owner,id ? 0 : FIRST,&result);
        assert(debugger_result==(id ? 0 : FIRST));
        if (id) assert(info.si_pid==FIRST && info.si_code==CLD_EXITED && info.si_status==7);
        md_debugger_wait_resumed(d,owner,-EINTR);
        assert(debugger_result==(id ? 0 : FIRST));
        call=(struct seccomp_data){.nr=SYS_wait4,.args={FIRST,0,WNOHANG|__WALL}};
        assert(md_debugger_call(d,FIRST+COUNT,call)==MD_DEBUG_CALL_HANDLED && debugger_result==FIRST);
        debugger_index_candidates=0;
        md_debugger_destroy(d);
    }
    puts("PASS debugger parent wait: live retry stays parked, terminal child restores native probe, independent tracer reap");
}
static long debugger_quiesce_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123 && !address && !data);
    if (request==PTRACE_INTERRUPT) ++debugger_interrupts;
    else {
        assert(request==PTRACE_CONT || request==PTRACE_SYSCALL
            || request==PTRACE_SINGLESTEP || request==PTRACE_SYSEMU);
        ++debugger_continuations;
    }
    return 0;
}
static struct ptrace_syscall_info debugger_observation;
static size_t debugger_register_size;
static unsigned debugger_register_writes;
static long debugger_register_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_GET_SYSCALL_INFO) {
        assert(pid==123 && (uintptr_t)address==sizeof(debugger_observation));
        memcpy(data,&debugger_observation,sizeof(debugger_observation));
        return offsetof(struct ptrace_syscall_info,entry)+sizeof(debugger_observation.entry);
    }
    assert(pid==123 && (uintptr_t)address==NT_PRSTATUS);
    assert(request==PTRACE_GETREGSET || request==PTRACE_SETREGSET);
    struct iovec *io=data;
    if (request==PTRACE_GETREGSET) {
        struct user_pt_regs registers={.pc=0x4004,.sp=0x8000,.regs={[7]=17}};
        assert(io->iov_len<=sizeof(registers));
        memcpy(io->iov_base,&registers,io->iov_len);
        if (io->iov_len>debugger_register_size) io->iov_len=debugger_register_size;
    } else ++debugger_register_writes;
    return 0;
}
static void debugger_register_observations(void) {
    struct md_debugger_host host={.trace=debugger_register_trace,
        .group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,.options=debugger_test_options,
        .resume=debugger_index_resume,.uid=debugger_test_uid,.usage=debugger_test_usage,
        .complete=debugger_test_complete};
    const size_t sizes[]={0,sizeof(struct user_pt_regs)-sizeof(uint64_t),sizeof(struct user_pt_regs)};
    for (unsigned i=0;i<sizeof(sizes)/sizeof(*sizes);++i) {
        struct md_debugger *d=md_debugger_create(&host); assert(d);
        struct seccomp_data call={.nr=SYS_ptrace,.args={PTRACE_SEIZE,123,0,PTRACE_O_TRACESYSGOOD}};
        assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        assert(md_debugger_stop(d,123,(SIGSTOP<<8)|0x7f,NULL,0));
        debugger_register_size=sizes[i]; debugger_register_writes=0;
        int expected=sizes[i]==sizeof(struct user_pt_regs) ? 0 : -EIO;
        struct ptrace_syscall_info info;
        memset(&info,0xa5,sizeof(info));
        struct ptrace_syscall_info untouched=info;
        call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_GET_SYSCALL_INFO,123,sizeof(info),(uintptr_t)&info}};
        assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED);
        assert(debugger_result==(expected ? expected : (long)offsetof(struct ptrace_syscall_info,entry)));
        if (expected) assert(!memcmp(&info,&untouched,sizeof(info)));
        else assert(info.op==PTRACE_SYSCALL_INFO_NONE && info.instruction_pointer==0x4004 && info.stack_pointer==0x8000);

        call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_SYSCALL,123}};
        assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,.entry.nr=SYS_getpid};
        assert(md_debugger_syscall_observed(d,123,&info));
        debugger_observation=info;
        debugger_observation.entry.args[0]=27;
        struct user_pt_regs registers={.regs={[0]=27,[7]=91}};
        struct iovec io={&registers,sizeof(registers)};
        call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_SETREGSET,123,NT_PRSTATUS,(uintptr_t)&io}};
        assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED && debugger_result==expected);
        assert(debugger_register_writes==!expected);
        struct seccomp_data retained;
        assert(md_debugger_syscall_entry(d,123,&retained) && retained.args[0]==(expected ? 0 : 27));

        /* A caller-requested prefix is valid; only our private observation
         * needs the whole frame. Do not turn short debugger IO into EIO. */
        debugger_register_size=sizeof(registers);
        for (size_t size=0;size<=sizeof(uint64_t);size+=sizeof(uint64_t)) {
            io=(struct iovec){&registers,size};
            call.args[0]=PTRACE_GETREGSET;
            assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED && !debugger_result && io.iov_len==size);
            call.args[0]=PTRACE_SETREGSET;
            assert(md_debugger_call(d,getpid(),call)==MD_DEBUG_CALL_HANDLED && !debugger_result && io.iov_len==size);
        }
        md_debugger_destroy(d);
    }
    puts("PASS debugger register custody: full internal observations, no write after incomplete read, valid guest prefixes");
}
static unsigned debugger_observed_queries,debugger_observed_peeks;
static long debugger_observed_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    if (request==PTRACE_PEEKSIGINFO) {
        ++debugger_observed_peeks; return 0;
    }
    assert(request==PTRACE_GET_SYSCALL_INFO && (uintptr_t)address==sizeof(debugger_observation));
    memcpy(data,&debugger_observation,sizeof(debugger_observation));
    ++debugger_observed_queries; return sizeof(debugger_observation);
}
static void debugger_observed_syscalls(void) {
    struct md_debugger_host host={.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,.options=debugger_test_options,
        .resume=debugger_index_resume,.uid=debugger_test_uid,.usage=debugger_test_usage,
        .complete=debugger_test_complete};
    for (int restricted=0;restricted<2;++restricted) {
        assert(!debugger);
        debugger=md_debugger_create(&host); assert(debugger);
        struct seccomp_data call={.nr=SYS_ptrace,.args={PTRACE_SEIZE,123,0,PTRACE_O_TRACESYSGOOD}};
        assert(md_debugger_call(debugger,getpid(),call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
        assert(md_debugger_stop(debugger,123,(SIGSTOP<<8)|0x7f,NULL,0));
        struct thread t={.pid=123,.entered=1,.image.process_image=1,.signals.host=restricted};
        checkpoints.trace=debugger_observed_trace;
        debugger_observed_queries=debugger_observed_peeks=0;
        for (unsigned event=0;event<2;++event) {
            call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_SYSCALL,123}};
            assert(md_debugger_call(debugger,getpid(),call)==MD_DEBUG_CALL_HANDLED && !debugger_result);
            debugger_observation=(struct ptrace_syscall_info){.op=event ? PTRACE_SYSCALL_INFO_EXIT : PTRACE_SYSCALL_INFO_ENTRY,
                .arch=AUDIT_ARCH_AARCH64,.instruction_pointer=0x4004,.stack_pointer=0x8000};
            if (event) debugger_observation.exit.rval=123;
            else {
                debugger_observation.entry.nr=SYS_getpid;
                for (unsigned i=0;i<6;++i) debugger_observation.entry.args[i]=0x100+i;
            }
            struct rusage usage={0};
            execution_syscall_event(&t,t.pid,((SIGTRAP|0x80)<<8)|0x7f,&usage);
            assert(t.debug.call_active==!event);
            struct ptrace_syscall_info result={0};
            call=(struct seccomp_data){.nr=SYS_ptrace,.args={PTRACE_GET_SYSCALL_INFO,123,sizeof(result),(uintptr_t)&result}};
            assert(md_debugger_call(debugger,getpid(),call)==MD_DEBUG_CALL_HANDLED && debugger_result>0);
            assert(!memcmp(&result,&debugger_observation,(size_t)debugger_result));
        }
        assert(debugger_observed_queries==2 && debugger_observed_peeks==(unsigned)restricted);
        md_debugger_destroy(debugger); debugger=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS debugger syscall observation: exact entry/exit metadata without GPR queries, native and host-restricted");
}
static unsigned terminal_capture_completions;
static void borrowed_action_cleanup_race(void) {
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (unsigned stopped=0;stopped<2;++stopped) for (unsigned pending=0;pending<3;++pending) {
        struct retained_memory memory={.cleaning=pending};
        struct md_pending_node cleanup={0};
        if (!pending) md_pending_append(&memory.pending,&cleanup);
        struct thread actor={.pid=123,.tgid=123,.memory_actor=&memory,.kernel_resume=PTRACE_CONT};
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
        struct task_action owner={.actor=&actor,.remote=1,.loan=loan,.loan_table=files};
        assert(!task_action_execution && !task_action_barrier);
        task_action_barrier=md_task_quiesce_new(debugger_quiesce_trace); assert(task_action_barrier);
        debugger_interrupts=debugger_continuations=0;
        assert(!quiesce_task_add(task_action_barrier,&actor,0));
        assert(!md_task_quiesce_stop(task_action_barrier));
        if (stopped) assert(!md_task_quiesce_event(task_action_barrier,0,actor.pid,
            (PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
        task_action_execution=&owner;
        task_action_call_start(&owner);
        assert(!task_action_execution && !owner.actor && !owner.native.stage);
        assert(owner.loan==loan && owner.loan_table==files);
        assert(!!memory.pending.first==(pending==0) && memory.cleaning==(int)pending);
        md_pending_cancel(&cleanup);
        assert(md_task_quiesce_ready(task_action_barrier));
        assert(debugger_interrupts==1 && debugger_continuations==stopped);
        md_task_quiesce_destroy(task_action_barrier); task_action_barrier=NULL;
        md_fd_loan_release(loan); md_fd_origins_release(files);
    }
    close(fd_ready); fd_ready=saved_fd;
    puts("PASS borrowed cleanup race: pending/active peer cleanup releases uncommitted barrier without losing FD custody");
}
static void terminal_capture_complete(struct thread *t,struct md_task_helper_result result) {
    assert(t->pid==456 && result.value==-ECANCELED && result.descriptor==-1);
    ++terminal_capture_completions;
}
static void replaced_capture(void) {
    struct capture_owner current={0},*old=calloc(1,sizeof(*old)); assert(old);
    struct thread t={.pid=456,.capture=&current};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    old->caller=t.pid; old->complete=terminal_capture_complete;
    terminal_capture_completions=0;
    int fd=eventfd(0,EFD_CLOEXEC); assert(fd>=0);
    struct md_task_helper_result result={.value=-ECANCELED,.descriptor=-1};
    assert(!md_received_fds_append(&result.received,fd,NULL));
    capture_complete(old,result);
    assert(!terminal_capture_completions && t.capture==&current && !t.kernel_stopped);
    assert(fcntl(fd,F_GETFD)<0 && errno==EBADF);
    thread_index[t.pid%THREAD_BUCKETS]=NULL;
    puts("PASS capture cancellation: a replacement caller cannot inherit the receipt or the captured FD");
}
static void borrowed_debugger_release(void) {
    const struct { long result; int event; } cases[]={
        {-ESRCH,0},{-ECANCELED,0},{-ECANCELED,PTRACE_EVENT_EXIT},{-ECANCELED,PTRACE_EVENT_EXEC}
    };
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        struct thread actor={.pid=123,.tgid=123,.born=1,.initial_stop=1,.kernel_stopped=1};
        struct thread requester={.pid=456};
        assert(!helpers && !thread_index[123%THREAD_BUCKETS] && !task_action_barrier && !task_action_execution);
        thread_index[123%THREAD_BUCKETS]=&actor;
        checkpoints.trace=debugger_quiesce_trace; debugger_continuations=0;
        task_action_barrier=md_task_quiesce_new(debugger_quiesce_trace); assert(task_action_barrier);
        assert(!quiesce_task_add(task_action_barrier,&actor,0) && !md_task_quiesce_stop(task_action_barrier));
        struct md_task_quiesce_stop stop;
        assert(!md_task_quiesce_borrow(task_action_barrier,actor.pid,&stop) && stop.kind==MD_TASK_QUIESCE_HELD);
        struct task_action *owner=task_action_new(&requester); assert(owner);
        owner->actor=&actor; owner->remote=owner->borrowed=1; actor.kernel_stopped=0;
        owner->capture=calloc(1,sizeof(*owner->capture)); assert(owner->capture);
        owner->capture->started=1; owner->capture->complete=terminal_capture_complete;
        task_action_execution=owner;
        /* The requester and tracer leave while the helper still owns the stop. */
        task_action_discard(&requester);
        resume_signal(actor.pid,0,NULL,0);
        assert(!owner->requester && owner->abandoned_stop && !debugger_continuations);
        int status=(cases[i].event<<16)|(SIGTRAP<<8)|0x7f;
        if (cases[i].event) assert(task_action_event(actor.pid,status,NULL)==1);
        capture_borrowed_complete(owner,(struct md_task_helper_result){.value=cases[i].result,.descriptor=-1});
        assert(!task_action_execution && !actor.memory_op.resume && debugger_continuations==!cases[i].event);
        int replay;
        if (cases[i].event) assert(quiesce_take_event(task_action_barrier,&replay,NULL)==actor.pid && replay==status);
        assert(!md_task_quiesce_take(task_action_barrier,&replay,NULL));
        md_task_quiesce_destroy(task_action_barrier); task_action_barrier=NULL;
        thread_index[123%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    close(fd_ready); fd_ready=saved_fd;
}
/* Advance the real executor to a chosen boundary, using synthetic kernel
 * observations. No native descriptor is closed by this fixture. */
enum close_boundary { BEFORE_ENTRY, BEFORE_TRACE, WITHDRAWN_TRACE, DISPLACED_TRACE, AFTER_TRACE, AFTER_EXIT };
static void borrowed_close_boundary(struct md_task_call *call,int number,long nr,enum close_boundary boundary,long result) {
    struct user_pt_regs saved={.pc=0x2004,.regs={[8]=SYS_getpid}};
    struct md_task_call_arguments args=loan_close_call(number,nr);
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT,.instruction_pointer=saved.pc};
    continuation_mask=0;
    assert(!md_task_call_begin(call,replay_trace,123,MD_TASK_CALL_EXIT,&saved,0x1000,0x1004,&args));
    if (boundary==BEFORE_ENTRY) return;
    int stop=((SIGTRAP|0x80)<<8)|0x7f;
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
        .instruction_pointer=0x1004,.entry={.nr=nr}};
    memcpy(continuation_info.entry.args,args.value,sizeof(args.value));
    assert(!md_task_call_event(call,stop));
    if (boundary==BEFORE_TRACE) return;
    continuation_registers.pc=0x1004;
    assert(!md_task_call_event(call,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f));
    if (boundary==WITHDRAWN_TRACE) return;
    if (boundary==DISPLACED_TRACE) { continuation_registers.pc+=4; return; }
    continuation_registers.regs[0]=result;
    if (boundary==AFTER_TRACE) return;
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT,
        .instruction_pointer=0x1004,.exit={.rval=result}};
    assert(!md_task_call_event(call,stop));
}
static __attribute__((noinline)) void borrowed_action_terminal(void) {
    const int terminal[]={(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f,
        (PTRACE_EVENT_EXEC<<16)|(SIGTRAP<<8)|0x7f,SIGKILL,7<<8};
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    const struct { enum close_boundary boundary; long nr,result; int remaining; } closes[]={
        {BEFORE_ENTRY,SYS_close,0,1},{BEFORE_TRACE,SYS_close,0,1},{AFTER_TRACE,SYS_close,0,-ESTALE},
        {AFTER_EXIT,SYS_close,0,0},{AFTER_EXIT,SYS_close,-EINTR,0},{AFTER_EXIT,SYS_close,-EIO,0},
        {AFTER_EXIT,SYS_close,-EBADF,0},{AFTER_EXIT,SYS_close,-EPERM,1},
        {AFTER_EXIT,SYS_close,-512,-ESTALE}, /* kernel restart, not a final result */
        {WITHDRAWN_TRACE,SYS_close,0,-ESTALE},{WITHDRAWN_TRACE,SYS_close_range,0,-ESTALE},
        {DISPLACED_TRACE,SYS_close,0,-ESTALE},
        {BEFORE_ENTRY,SYS_close_range,0,1},{BEFORE_TRACE,SYS_close_range,0,1},
        {AFTER_TRACE,SYS_close_range,0,-ESTALE},{AFTER_EXIT,SYS_close_range,0,0}
    };
    for (unsigned helper=0;helper<2;++helper) for (unsigned outer=0;outer<2;++outer)
        for (unsigned c=0;c<(helper ? 1 : sizeof(closes)/sizeof(*closes));++c)
        for (int zero=0;zero<=(closes[c].boundary==WITHDRAWN_TRACE);++zero)
        for (unsigned i=0;i<sizeof(terminal)/sizeof(*terminal);++i) {
        int number=zero ? 0 : 14;
        struct thread actor={.pid=123,.tgid=123,.born=1,.initial_stop=1,.kernel_resume=PTRACE_CONT};
        assert(!thread_index[123%THREAD_BUCKETS]); thread_index[123%THREAD_BUCKETS]=&actor;
        struct md_fd_origins *files=md_fd_origins_new(); assert(files);
        struct md_fd_loan *loan=md_fd_loan_new(files); assert(loan);
        struct md_task_quiesce **slot=outer ? &mapping_barrier : &task_action_barrier;
        assert(!*slot);
        *slot=md_task_quiesce_new(debugger_quiesce_trace); assert(*slot);
        debugger_interrupts=debugger_continuations=0;
        assert(!quiesce_task_add(*slot,&actor,0) && !md_task_quiesce_stop(*slot));
        assert(debugger_interrupts==1);
        assert(!md_task_quiesce_event(*slot,0,actor.pid,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
        struct md_task_quiesce_stop stop;
        assert(!md_task_quiesce_borrow(*slot,actor.pid,&stop) && stop.kind==MD_TASK_QUIESCE_SYNTHETIC);
        struct task_action loan_owner={.actor=&actor,.remote=1,.borrowed=1,.synthetic=1,
            .loan=loan,.loan_table=files,.number=number,.outer_barrier=outer ? *slot : NULL};
        struct thread requester={.pid=456};
        struct task_action *owner=&loan_owner;
        struct md_fd_order successor={0};
        if (helper) {
            assert(!helpers && !thread_index[456%THREAD_BUCKETS]);
            thread_index[456%THREAD_BUCKETS]=&requester;
            owner=task_action_new(&requester); assert(owner);
            owner->actor=&actor; owner->remote=owner->borrowed=owner->synthetic=1;
            owner->outer_barrier=outer ? *slot : NULL;
            requester.capture=calloc(1,sizeof(*requester.capture)); assert(requester.capture);
            *requester.capture=(struct capture_owner){.caller=requester.pid,.started=1,.foreign=1,
                .complete=terminal_capture_complete,.result.descriptor=-1};
            owner->capture=requester.capture;
            terminal_capture_completions=0;
        } else {
            struct md_fd_order *turn=&owner->files;
            if (outer) {
                requester.action=owner; owner->requester=&requester;
                owner->loan_turn=turn=&requester.descriptors.order;
            }
            assert(md_fd_order_begin(files,turn,NULL)==1 && !md_fd_order_start(turn));
            assert(!md_fd_order_begin(files,&successor,NULL));
            struct md_fd_origin_update update;
            assert(!md_fd_origins_prepare(files,NULL,FD_CLOEXEC,&update));
            assert(!md_fd_origins_prepare_loan(&update,loan)); md_fd_origins_finish(&update,number);
            borrowed_close_boundary(&owner->native,number,closes[c].nr,closes[c].boundary,closes[c].result);
        }
        task_action_execution=owner;
        if (!helper && outer) {
            fd_discard(&requester);
            assert(!requester.descriptors.order.table && !owner->requester && !owner->loan_turn);
            assert(md_fd_order_state(&owner->files)==MD_RESOURCE_ORDER_RUNNING);
        }
        struct rusage usage={.ru_stime.tv_usec=789};
        assert(task_action_event(actor.pid,terminal[i],&usage)==1);
        if (helper) {
            /* Model the independently reaped helper's completion. Its parent
             * already finished the call, so helper_call returns NULL. */
            assert(task_action_execution==owner && !owner->borrowed && !owner->synthetic);
            assert(!terminal_capture_completions && md_task_quiesce_pending(*slot,actor.pid,NULL));
            assert(!task_continuation_available(&actor) && !debugger_continuations);
            capture_borrowed_complete(owner,(struct md_task_helper_result){.value=-ECANCELED,.descriptor=-1});
            assert(terminal_capture_completions==1 && !requester.capture && !requester.action);
            thread_index[456%THREAD_BUCKETS]=NULL;
        } else {
            assert(!owner->actor && !owner->borrowed && !owner->synthetic);
            int remaining=closes[c].remaining;
            if (!zero && closes[c].boundary==WITHDRAWN_TRACE && (unsigned)terminal[i]>>16==PTRACE_EVENT_EXIT)
                remaining=1; /* Unchanged positive input at the exact gate, not a close result. */
            assert(md_fd_origins_loan_matches(&owner->files,number,loan)==remaining);
            requester.resources.files=files; requester.next=threads; threads=&requester;
            assert(loan_close_needed(owner,&owner->files)==remaining);
            threads=requester.next;
            if (remaining==-ESTALE) {
                actor.resources.files=files; actor.next=threads; threads=&actor;
                int exec=(unsigned)terminal[i]>>16==PTRACE_EVENT_EXEC;
                assert(loan_close_needed(owner,&owner->files)==(exec ? -ESTALE : 0));
                threads=actor.next;
            }
            assert(md_fd_order_state(&successor)==MD_RESOURCE_ORDER_QUEUED);
            assert(!owner->native.stage && !md_fd_order_complete(&owner->files));
            assert(md_fd_order_state(&successor)==MD_RESOURCE_ORDER_READY && !md_fd_order_cancel(&successor));
        }
        assert(!task_action_execution);
        assert(!debugger_continuations && md_task_quiesce_pending(*slot,actor.pid,NULL));
        assert(!task_continuation_available(&actor));
        assert(!md_task_quiesce_release(*slot) && !debugger_continuations);
        int status; struct rusage returned;
        assert(quiesce_take_event(*slot,&status,&returned)==actor.pid);
        assert(status==terminal[i] && returned.ru_stime.tv_usec==789);
        assert(!md_task_quiesce_take(*slot,&status,NULL));
        md_task_quiesce_destroy(*slot); *slot=NULL;
        md_fd_loan_release(loan); md_fd_origins_release(files);
        thread_index[123%THREAD_BUCKETS]=NULL;
    }
    close(fd_ready); fd_ready=saved_fd;
    puts("PASS borrowed action termination: EXIT/exec/reap replaces synthetic custody, including outer barriers and delayed capture completion");
}
static void quiescent_task_ownership(void) {
    /* A debugger or exit cleanup may still hold EXIT. Only the successful
     * final continuation removes the task from execution barriers. */
    struct thread exiting={.pid=123,.terminal_stop=1,.kernel_stopped=1,.born=1,.initial_stop=1,
        .kernel_resume=PTRACE_CONT,.close.terminal=MD_EXIT_CONTINUE};
    struct md_task_quiesce *exit_barrier=md_task_quiesce_new(debugger_quiesce_trace); assert(exit_barrier);
    debugger_interrupts=debugger_continuations=0;
    assert(!quiesce_task_add(exit_barrier,&exiting,0) && md_task_quiesce_contains(exit_barrier,123));
    assert(!md_task_quiesce_stop(exit_barrier) && md_task_quiesce_ready(exit_barrier));
    assert(!md_task_quiesce_release(exit_barrier));
    exiting.close.terminal=MD_EXIT_REAP; exiting.kernel_stopped=0;
    assert(!quiesce_task_add(exit_barrier,&exiting,0) && !md_task_quiesce_contains(exit_barrier,123));
    assert(!md_task_quiesce_stop(exit_barrier) && md_task_quiesce_ready(exit_barrier));
    assert(!md_task_quiesce_release(exit_barrier) && !debugger_interrupts && !debugger_continuations);
    md_task_quiesce_destroy(exit_barrier);
    const int continuations[]={PTRACE_CONT,PTRACE_SYSCALL,PTRACE_SINGLESTEP,PTRACE_SYSEMU};
    for (unsigned request=0;request<sizeof(continuations)/sizeof(*continuations);++request)
        for (unsigned mode=0;mode<7;++mode) {
            struct thread t={.pid=123,.born=1,.initial_stop=1,.kernel_resume=continuations[request]};
            t.kernel_stopped=mode==1;
            t.listening=mode==2;
            t.process_op.vfork_child=mode==3 ? 456 : 0;
            t.interrupt_pending=mode==5;
            if (mode==6) t.initial_stop=0;
            struct md_task_quiesce *barrier=md_task_quiesce_new(debugger_quiesce_trace); assert(barrier);
            debugger_interrupts=debugger_continuations=0;
            assert(!quiesce_task_add(barrier,&t,mode==4));
            assert(!md_task_quiesce_stop(barrier));
            assert(debugger_interrupts==(mode==0));
            assert(md_task_quiesce_ready(barrier)==(mode>=1 && mode<=4));
            int status=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f;
            if (!md_task_quiesce_ready(barrier))
                assert(!md_task_quiesce_event(barrier,0,t.pid,status,NULL));
            assert(md_task_quiesce_ready(barrier) && !md_task_quiesce_release(barrier));
            assert(debugger_continuations==(mode==0));
            assert(t.kernel_resume==continuations[request]);
            int observed=0;
            if (mode>=5) {
                assert(md_task_quiesce_take(barrier,&observed,NULL)==t.pid && observed==status);
            }
            assert(!md_task_quiesce_take(barrier,&observed,NULL));
            md_task_quiesce_destroy(barrier);
        }
    puts("PASS quiescent task ownership: vfork/listen/held stops, pending birth/interrupt and exact continuation");
}
static void quiescent_event_custody(void) {
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    struct md_task_quiesce **barriers[]={&retained_barrier,&policy_barrier,&memory_barrier,
        &mapping_barrier,&task_action_barrier};
    const unsigned events[]={0,PTRACE_EVENT_EXIT,PTRACE_EVENT_EXEC,PTRACE_EVENT_SECCOMP};
    struct thread t={.pid=123,.born=1,.ready=1,.initial_stop=1,.kernel_stopped=1};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=debugger_quiesce_trace;
    for (unsigned i=0;i<sizeof(barriers)/sizeof(*barriers);++i)
        for (unsigned j=0;j<sizeof(events)/sizeof(*events);++j) {
            struct md_task_quiesce **slot=barriers[i]; assert(!*slot);
            *slot=md_task_quiesce_new(no_trace); assert(*slot);
            int status=(events[j]<<16)|((events[j] ? SIGTRAP : SIGUSR1)<<8)|0x7f;
            struct rusage usage={.ru_maxrss=123};
            assert(!quiesce_event(*slot,t.pid,status,&usage));
            assert(!md_task_quiesce_release(*slot));
            assert(!md_task_quiesce_contains(*slot,t.pid));
            assert(quiescence_pending(t.pid)==*slot && !quiescence_busy(NULL));
            assert(!memory_available(t.pid) && memory_available(t.pid+1));
            assert(!task_action_borrowable(&t,NULL) && !task_continuation_available(&t));
            struct task_action owner={0}; int stopped=7;
            assert(task_action_native_borrow(&owner,&t,&stopped)==-EBUSY && stopped==7);
            debugger_continuations=0;
            resume(t.pid,0); task_action_unpark(); task_continuations_progress();
            assert(!debugger_continuations && t.memory_op.resume);
            int observed=0; struct rusage returned={0};
            assert(quiesce_take_event(*slot,&observed,&returned)==t.pid);
            assert(observed==status && returned.ru_maxrss==usage.ru_maxrss);
            assert(!debugger_continuations && t.memory_op.resume);
            assert(!quiescence_pending(t.pid) && memory_available(t.pid));
            /* Dispatch, not the queued former continuation, owns a terminal event. */
            task_continuation_discard(&t); task_continuations_progress();
            assert(!debugger_continuations);
            md_task_quiesce_destroy(*slot); *slot=NULL;
        }
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    close(fd_ready); fd_ready=saved_fd;
    puts("PASS released barrier events: no borrowing or stale resume before exact lifecycle/signal replay across every owner");
}
static void quiescent_service_waits(void) {
    const enum phase phases[]={IPC_WAIT_ENTRY,IPC_WAITING,SOCKET_WAIT_ENTRY,SOCKET_WAITING,
        EPOLL_CALL,EPOLL_WAIT,DEBUG_PARK_ENTRY,DEBUG_PARK_EXIT,DISPATCHING};
    for (unsigned i=0;i<sizeof(phases)/sizeof(*phases);++i) {
        struct md_entry_channel channel={0};
        struct readiness_owner readiness={0};
        struct thread t={.pid=123,.phase=phases[i],.kernel_resume=PTRACE_CONT};
        if (phases[i]==EPOLL_WAIT) t.readiness=&readiness;
        if (phases[i]==DISPATCHING) {
            t.entry.execution=t.entry.control=&channel; t.entry.waiting=1;
            t.entry.effect=readiness_effect_done;
        }
        assert(!thread_index[t.pid%THREAD_BUCKETS]); thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=debugger_quiesce_trace; debugger_interrupts=debugger_continuations=0;
        struct md_task_quiesce *q=md_task_quiesce_new(quiesce_trace); assert(q);
        assert(!quiesce_task_add(q,&t,0) && !md_task_quiesce_stop(q) && debugger_interrupts==1);
        int status=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,observed=0;
        assert(!quiesce_event(q,t.pid,status,NULL));
        struct md_task_quiesce_stop boundary;
        assert(!md_task_quiesce_borrow(q,t.pid,&boundary));
        assert(boundary.kind==MD_TASK_QUIESCE_INTERRUPT && boundary.status==status);
        assert(!md_task_quiesce_return(q,t.pid));
        assert(md_task_quiesce_ready(q) && !md_task_quiesce_release(q) && !debugger_continuations);
        assert(md_task_quiesce_take(q,&observed,NULL)==t.pid && observed==status);
        assert(!md_task_quiesce_take(q,&observed,NULL));
        md_task_quiesce_destroy(q); thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS barrier service waits: IPC, sockets, epoll, debugger and resident journals retain their exact wake stop");
}
static void debugger_quiescence(void) {
    for (int active=0;active<2;++active) for (int carrier=0;carrier<2;++carrier) {
        struct thread t={.pid=123,.born=1,.initial_stop=1,.entered=1,.image.process_image=1,
            .seccomp.trace.stage=GUEST_TRACE_DRAIN,.debug.call_active=active,.debug.adapter=active,
            .signals.delivery.active=carrier};
        assert(!debugger && !broker && !thread_index[t.pid%THREAD_BUCKETS]);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=debugger_quiesce_trace; debugger_continuations=0;
        resume(t.pid,0);
        assert(debugger_continuations==1 && t.kernel_resume==PTRACE_SYSCALL);
        assert(t.seccomp.trace.stage==GUEST_TRACE_DRAIN && t.debug.call_active==active && t.debug.adapter==active);
        struct ptrace_syscall_info exit={.op=PTRACE_SYSCALL_INFO_EXIT};
        assert(!guest_trace_syscall(&t,&exit,NULL));
        assert(!debug_host_policy_pending(&t,&exit) && t.seccomp.trace.stage==GUEST_TRACE_NONE);
        assert(debugger_at_boundary(&t)==!carrier);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    const long calls[]={SYS_ptrace,SYS_wait4,SYS_waitid,SYS_read};
    for (unsigned shared=0;shared<2;++shared) for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.tgid=123,.born=1,.initial_stop=1,
            .entry.control=&channel,.entry.origin=shared ? ENTRY_ADMISSION : ENTRY_ORDINARY,.execution.request.nr=calls[i]};
        assert(!threads && !thread_index[t.pid%THREAD_BUCKETS]);
        threads=&t; thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=debugger_quiesce_trace; debugger_interrupts=0;
        assert(!debugger_observe(t.pid));
        assert(debugger_interrupts==(!shared || calls[i]==SYS_wait4 || calls[i]==SYS_waitid));
        threads=NULL; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    const int continuations[]={PTRACE_CONT,PTRACE_SYSCALL,PTRACE_SINGLESTEP,PTRACE_SYSEMU};
    for (unsigned mode=0;mode<sizeof(continuations)/sizeof(*continuations);++mode) {
        struct thread t={.pid=123,.born=1,.initial_stop=1,.entered=1,.image.process_image=1};
        assert(!debugger && !thread_index[t.pid%THREAD_BUCKETS]);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=debugger_quiesce_trace;
        debugger_interrupts=debugger_continuations=0;
        struct md_task_quiesce *barrier=md_task_quiesce_new(quiesce_trace); assert(barrier);
        assert(!md_task_quiesce_add(barrier,t.pid,0,continuations[mode]));
        assert(!md_task_quiesce_stop(barrier) && debugger_interrupts==1);
        assert(!quiesce_event(barrier,t.pid,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
        assert(md_task_quiesce_ready(barrier) && !md_task_quiesce_release(barrier));
        assert(debugger_continuations==1 && !t.memory_op.resume && !t.interrupt_pending);
        assert(t.kernel_resume==continuations[mode]);
        md_task_quiesce_destroy(barrier);
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    struct md_debugger_host host={.trace=native_trace,.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,
        .options=debugger_test_options,.interrupt=debugger_interrupt,.complete=debugger_test_complete,
        .uid=debugger_test_uid,.usage=debugger_test_usage};
    for (unsigned enabled=0;enabled<2;++enabled) {
        host.seccomp_events=enabled;
        debugger=md_debugger_create(&host); assert(debugger);
        struct user_pt_regs request={.regs={[8]=SYS_ptrace,[0]=PTRACE_SEIZE,
            [1]=123,[3]=PTRACE_O_TRACESECCOMP}};
        assert(md_debugger_call(debugger,getpid(),syscall_description(&request))==MD_DEBUG_CALL_HANDLED);
        assert(debugger_result==(enabled ? 0 : -EIO));
        if (enabled) {
            struct user_pt_regs original={.regs={[8]=SYS_mount,[0]=17,[1]=19},.pc=0x4004,.sp=0x8000};
            struct seccomp_data call=syscall_description(&original);
            struct seccomp_data retained;
            assert(!md_debugger_syscall_entry(debugger,123,&retained));
            original.regs[8]=SYS_getpid;
            assert(md_debugger_seccomp(debugger,123,&call,original.sp,0x321));
            assert(md_debugger_syscall_entry(debugger,123,&retained)
                && !memcmp(&retained,&call,sizeof(call)));
            reported_trace_exit(&retained,&original);
            siginfo_t event={0};
            struct { uint64_t data[18], guard[16]; } usage;
            memset(&usage,0x5a,sizeof(usage));
            struct seccomp_data wait={.nr=SYS_waitid,.args={P_PID,123,(uintptr_t)&event,WSTOPPED|WNOWAIT,(uintptr_t)&usage}};
            assert(md_debugger_call(debugger,getpid(),wait)==MD_DEBUG_CALL_HANDLED && !debugger_result);
            assert(event.si_pid==123 && event.si_code==CLD_TRAPPED);
            for (unsigned i=0;i<16;++i) assert(usage.guard[i]==UINT64_C(0x5a5a5a5a5a5a5a5a));
            assert(usage.data[0]==11 && usage.data[1]==12 && usage.data[2]==13
                && usage.data[3]==14 && usage.data[4]==15 && usage.data[17]==28);
            memset(&usage,0x5a,sizeof(usage));
            wait=(struct seccomp_data){.nr=SYS_wait4,.args={123,1,__WALL,(uintptr_t)&usage}};
            assert(md_debugger_call(debugger,getpid(),wait)==MD_DEBUG_CALL_HANDLED && debugger_result==-EFAULT);
            int status=0; wait.args[1]=(uintptr_t)&status;
            assert(md_debugger_call(debugger,getpid(),wait)==MD_DEBUG_CALL_HANDLED && debugger_result==123);
            assert(WIFSTOPPED(status) && (unsigned)status>>16==PTRACE_EVENT_SECCOMP);
            for (unsigned i=0;i<16;++i) assert(usage.guard[i]==UINT64_C(0x5a5a5a5a5a5a5a5a));
            assert(usage.data[0]==11 && usage.data[1]==12 && usage.data[2]==13
                && usage.data[3]==14 && usage.data[4]==15 && usage.data[17]==28);
            struct ptrace_syscall_info info={0};
            request.regs[0]=PTRACE_GET_SYSCALL_INFO; request.regs[2]=sizeof(info);
            request.regs[3]=(uintptr_t)&info;
            assert(md_debugger_call(debugger,getpid(),syscall_description(&request))==MD_DEBUG_CALL_HANDLED);
            assert(debugger_result==(long)(offsetof(struct ptrace_syscall_info,seccomp.ret_data)+sizeof(info.seccomp.ret_data)));
            assert(info.op==PTRACE_SYSCALL_INFO_SECCOMP && info.seccomp.nr==SYS_mount
                && info.seccomp.ret_data==0x321 && info.seccomp.args[0]==17
                && info.instruction_pointer==original.pc && info.stack_pointer==original.sp);
            unsigned char short_info[8]; memset(short_info,0x5a,sizeof(short_info));
            request.regs[2]=1; request.regs[3]=(uintptr_t)short_info;
            assert(md_debugger_call(debugger,getpid(),syscall_description(&request))==MD_DEBUG_CALL_HANDLED);
            assert(short_info[0]==PTRACE_SYSCALL_INFO_SECCOMP && short_info[1]==0x5a);
            request.regs[0]=PTRACE_SETOPTIONS; request.regs[2]=request.regs[3]=0;
            assert(md_debugger_call(debugger,getpid(),syscall_description(&request))==MD_DEBUG_CALL_HANDLED && !debugger_result);
            assert(!md_debugger_seccomp(debugger,123,&call,original.sp,0x322));
            assert(md_debugger_stop(debugger,123,(SIGUSR1<<8)|0x7f,NULL,0));
            assert(!md_debugger_syscall_entry(debugger,123,&retained));
        }
        md_debugger_destroy(debugger); debugger=NULL;
    }
    host.seccomp_events=0;
    for (unsigned mode=0;mode<sizeof(continuations)/sizeof(*continuations);++mode) for (unsigned seized=0;seized<2;++seized) {
        struct thread t={.pid=123,.born=1,.initial_stop=1,.entered=1,.image.process_image=1};
        assert(!thread_index[t.pid%THREAD_BUCKETS]); thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=debugger_quiesce_trace;
        debugger_interrupts=debugger_continuations=0;
        debugger=md_debugger_create(&host); assert(debugger);
        struct md_task_quiesce *barrier=md_task_quiesce_new(quiesce_trace); assert(barrier);
        assert(!md_task_quiesce_add(barrier,t.pid,0,continuations[mode]));
        assert(!md_task_quiesce_stop(barrier) && debugger_interrupts==1);
        struct user_pt_regs call={.regs={[8]=SYS_ptrace,[0]=seized ? PTRACE_SEIZE : PTRACE_ATTACH,[1]=t.pid}};
        assert(md_debugger_call(debugger,getpid(),syscall_description(&call)) && !debugger_result);
        if (seized) {
            call.regs[0]=PTRACE_INTERRUPT;
            assert(md_debugger_call(debugger,getpid(),syscall_description(&call)) && !debugger_result);
        }
        assert(debugger_interrupts==2 && t.interrupt_pending);
        assert(md_debugger_stop_pending(debugger,t.pid));
        assert(entry_return_pending(&t));
        /* Both owners receive the same kernel interruption. Barrier release
         * must return to dispatcher admission before any guest continuation. */
        assert(!quiesce_event(barrier,t.pid,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f,NULL));
        assert(md_task_quiesce_ready(barrier) && !md_task_quiesce_release(barrier));
        assert(!debugger_continuations && t.memory_op.resume && t.kernel_stopped && !t.interrupt_pending);
        assert(md_debugger_boundary(debugger,t.pid));
assert(md_debugger_stop_owner(debugger,t.pid)==getpid());
        assert(!md_debugger_stop_pending(debugger,t.pid));
        assert(!entry_return_pending(&t));
        md_task_quiesce_destroy(barrier);
        md_debugger_destroy(debugger); debugger=NULL;
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS debugger quiescence: attach/seize share barrier interrupt, all continuations retain pending stop");
}
static long debugger_wait_trace(int request,pid_t pid,void *address,void *data) {
    struct thread *t=find_thread(pid); assert(t && pid==123);
    if (!readiness_interrupted_step && t->phase==EPOLL_WAIT) {
        assert(request==PTRACE_GETREGSET && (uintptr_t)address==NT_PRSTATUS);
        struct iovec *io=data; assert(io->iov_len==sizeof(struct user_pt_regs));
        *(struct user_pt_regs *)io->iov_base=(struct user_pt_regs){.pc=abi.task_return,
            .regs={[0]=(uint64_t)-514,[8]=SYS_ppoll}};
        ++readiness_interrupted_step; return 0;
    }
    return readiness_interrupted_trace(request,pid,address,data);
}
static void debugger_provider_wait(void) {
    struct md_debugger_host host={.trace=native_trace,.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,
        .options=debugger_test_options,.interrupt=debugger_interrupt,.complete=debugger_test_complete,
        .uid=debugger_test_uid,.usage=debugger_test_usage};
    for (unsigned epoll=0;epoll<2;++epoll) for (unsigned seized=0;seized<2;++seized) {
        struct thread t={.pid=123,.phase=epoll ? EPOLL_WAIT : SOCKET_WAITING,.kernel_stopped=1,
            .memory=md_memory_new(),.readiness=calloc(1,sizeof(struct readiness_owner))};
        assert(t.memory && t.readiness);
        t.readiness->detached=calloc(1,sizeof(*t.readiness->detached));
        t.readiness->poll=md_poll_wait_new(0,0);
        assert(t.readiness->detached && t.readiness->poll);
        t.execution.registers=(struct user_pt_regs){.pc=0x1004,.regs={7,0x2000,3,4000,0,8}};
        t.execution.registers.regs[8]=SYS_epoll_pwait;
        execution_capture(&t,&t.execution.registers);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=debugger_wait_trace; readiness_interrupted_step=0;
        debugger=md_debugger_create(&host); assert(debugger);
        struct seccomp_data call={.nr=SYS_ptrace,.args={seized ? PTRACE_SEIZE : PTRACE_ATTACH,t.pid}};
        assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
        if (seized) {
            call.args[0]=PTRACE_INTERRUPT;
            assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
        }
        assert(md_debugger_stop_pending(debugger,t.pid));
        int status=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f;
        assert(epoll ? readiness_native_event(&t,status) : interrupted_operation(&t));
        assert(readiness_interrupted_step==3 && t.phase==IDLE && !t.readiness);
        assert(md_debugger_boundary(debugger,t.pid) && md_debugger_stop_owner(debugger,t.pid)==getpid());
        assert(!md_debugger_stop_pending(debugger,t.pid));
        md_debugger_destroy(debugger); debugger=NULL;
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        md_memory_release(t.memory);
    }
    puts("PASS debugger provider wait: attach/seize interrupt poll and epoll without readiness or interrupt loops");
}
static unsigned debugger_shared_completions;
static void debugger_shared_cancelled(struct thread *t,long result) {
    assert(result==-EINTR && !t->entry.wait_complete && !t->entry.effect);
    ++debugger_shared_completions;
}
static void debugger_resident_wait(void) {
    struct md_debugger_host host={.trace=native_trace,.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,
        .options=debugger_test_options,.interrupt=debugger_interrupt,.complete=debugger_test_complete,
        .uid=debugger_test_uid,.usage=debugger_test_usage};
    for (unsigned seized=0;seized<2;++seized) for (unsigned before=0;before<2;++before) {
        struct md_entry_channel channel={0};
        struct thread t={.pid=123,.phase=DISPATCHING,.kernel_stopped=1,
            .entry={.control=&channel,.execution=&channel}};
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        debugger=md_debugger_create(&host); assert(debugger);
        debugger_shared_completions=0;
        if (before) assert(entry_wait_begin(&t,INT64_MAX,debugger_shared_cancelled));
        struct seccomp_data call={.nr=SYS_ptrace,.args={seized ? PTRACE_SEIZE : PTRACE_ATTACH,t.pid}};
        assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
        if (seized) {
            call.args[0]=PTRACE_INTERRUPT;
            assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
        }
        if (!before) assert(entry_wait_begin(&t,INT64_MAX,debugger_shared_cancelled));
        assert(debugger_shared_completions==1 && !t.entry.wait_complete);
        uint64_t args[6]={0};
        entry_effect(&t,SYS_ppoll,args,debugger_shared_cancelled);
        assert(debugger_shared_completions==2 && t.entry.effect_cancelled);
        md_debugger_destroy(debugger); debugger=NULL;
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS debugger resident waits: attach/seize cancel existing and future shared/native waits through their owner");
}
static int debugger_borrowed_signal,debugger_borrowed_interrupts;
static unsigned debugger_boundary_queries;
static long debugger_boundary_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123);
    ++debugger_boundary_queries;
    if (request==PTRACE_GETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS);
        struct iovec *io=data;
        assert(io->iov_len==sizeof(struct user_pt_regs));
        *(struct user_pt_regs *)io->iov_base=(struct user_pt_regs){.pc=0x1004,.sp=0x8000};
    } else if (request==PTRACE_GETSIGINFO) {
        *(siginfo_t *)data=(siginfo_t){.si_signo=SIGTRAP,.si_code=SIGTRAP|(PTRACE_EVENT_STOP<<8)};
    } else {
        assert(request==PTRACE_GET_SYSCALL_INFO);
        *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_NONE};
    }
    return 0;
}
static void debugger_boundary_demand(void) {
    struct md_debugger_host host={.trace=native_trace,.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,
        .options=debugger_test_options,.interrupt=debugger_interrupt,.complete=debugger_test_complete,
        .uid=debugger_test_uid,.usage=debugger_test_usage,.resume=debugger_index_resume};
    struct thread requester={.pid=getpid()};
    struct thread t={.pid=123,.phase=IDLE,.kernel_stopped=1,.memory=md_memory_new(),
        .born=1,.initial_stop=1,.ready=1};
    assert(t.memory);
    struct md_svc_registry *r=md_svc_registry_new(MD_SVC_POOL_SIZE,0x4000,0x5000); assert(r);
    r->disabled=1; r->pause_reasons=MD_SVC_PAUSE_DEBUGGER;
    assert(!md_memory_svc_set(t.memory,r));
    debugger=md_debugger_create(&host); assert(debugger);
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=debugger_boundary_trace; debugger_boundary_queries=0;
    struct seccomp_data call={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
    assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
    for (unsigned i=0;i<128;++i) assert(!debugger_boundary(&t));
    assert(!debugger_boundary_queries && !md_debugger_stop_pending(debugger,t.pid));
    call.args[0]=PTRACE_INTERRUPT;
    assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
    assert(md_debugger_stop_pending(debugger,t.pid));
    assert(!task_action_borrowable(&t,&requester));
    assert(debugger_boundary(&t) && debugger_boundary_queries==3);
    assert(md_debugger_stop_owner(debugger,t.pid)==getpid());
    assert(task_action_borrowable(&t,&requester));
    assert(!debugger_boundary(&t) && debugger_boundary_queries==3);
    const int stops[]={(SIGTRAP|0x80)<<8|0x7f,(SIGUSR1<<8)|0x7f,
        (PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f};
    struct seccomp_data resume={.nr=SYS_ptrace,.args={PTRACE_CONT,t.pid}};
    for (unsigned i=0;i<sizeof(stops)/sizeof(*stops);++i) {
        assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
        assert(md_debugger_stop_owner(debugger,t.pid)==getpid());
        assert(task_action_borrowable(&t,&requester));
        assert(!task_action_borrowable(&t,NULL));
        assert(!md_debugger_boundary(debugger,t.pid));
        assert(md_debugger_call(debugger,getpid(),resume) && !debugger_result);
        assert(!md_debugger_stop_owner(debugger,t.pid) && md_debugger_stop_pending(debugger,t.pid));
        assert(!task_action_borrowable(&t,&requester));
        assert(md_debugger_stop(debugger,t.pid,stops[i],NULL,0));
        assert(md_debugger_stop_owner(debugger,t.pid)==getpid());
        assert(!md_debugger_stop_pending(debugger,t.pid));
    }
    md_debugger_destroy(debugger); debugger=NULL;
    thread_index[t.pid%THREAD_BUCKETS]=NULL; checkpoints.trace=NULL;
    md_memory_release(t.memory);
    puts("PASS debugger boundary: context observation only for a demanded stop, once before publication");
}
static void debugger_resume_priority(void) {
    struct md_debugger_host host={.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,
        .options=debugger_test_options,.complete=debugger_test_complete,.resume=debugger_index_resume,
        .uid=debugger_test_uid,.usage=debugger_test_usage};
    struct thread t={.pid=123,.born=1,.initial_stop=1,.entered=1,.image.process_image=1};
    assert(!debugger && !broker && !thread_index[t.pid%THREAD_BUCKETS]);
    debugger=md_debugger_create(&host); assert(debugger);
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=debugger_quiesce_trace;
    struct seccomp_data call={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
    assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
    const int modes[]={PTRACE_SINGLESTEP,PTRACE_SYSCALL,PTRACE_SYSEMU,PTRACE_CONT};
    for (unsigned i=0;i<sizeof(modes)/sizeof(*modes);++i) {
        assert(md_debugger_stop(debugger,t.pid,(SIGTRAP<<8)|0x7f,NULL,0));
        call.args[0]=modes[i];
        assert(md_debugger_call(debugger,getpid(),call) && !debugger_result);
        debugger_continuations=0;
        /* Internal continuations must not consume the tracer's next guest step. */
        t.phase=CALL_RESTART_ENTRY; resume(t.pid,0);
        assert(t.kernel_resume==PTRACE_SYSEMU);
        t.phase=CALL_RESTART_EXIT; resume(t.pid,0);
        assert(t.kernel_resume==PTRACE_SYSCALL);
        t.phase=IDLE; t.signals.delivery.active=1; resume(t.pid,0);
        assert(t.kernel_resume==PTRACE_CONT);
        t.signals.delivery.active=0;
        t.machine.draining=1;
        assert(resume_request(&t,IDLE)==PTRACE_CONT);
        assert(resume_request(&t,OBSERVING)==PTRACE_SYSCALL);
        t.machine.draining=0; resume(t.pid,0);
        assert(t.kernel_resume==modes[i] && debugger_continuations==4);
    }
    md_debugger_destroy(debugger); debugger=NULL;
    thread_index[t.pid%THREAD_BUCKETS]=NULL; checkpoints.trace=NULL;
    puts("PASS debugger resume: restart and signal continuations preserve the guest's trace mode");
}
static void debugger_signal_delivery(void) {
    struct md_debugger_host host={.trace=native_trace,.group=debugger_test_group,.parent=debugger_test_parent,
        .attachable=debugger_test_attachable,.observe=debugger_test_observe,
        .options=debugger_test_options,.interrupt=debugger_interrupt,.complete=debugger_test_complete,
        .uid=debugger_test_uid,.usage=debugger_test_usage};
    const int signals[]={SIGSTOP,SIGUSR1,SIGTRAP};
    for (unsigned direct=0;direct<2;++direct) for (unsigned i=0;i<sizeof(signals)/sizeof(*signals);++i) {
        struct thread t={.pid=123,.phase=IDLE,.kernel_stopped=1};
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        debugger=md_debugger_create(&host); assert(debugger);
        struct seccomp_data attach={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
        assert(md_debugger_call(debugger,getpid(),attach) && !debugger_result);
        struct md_task_signal_stop stop;
        md_task_signal_stop_init(&stop,native_trace);
        stop.info=(siginfo_t){.si_signo=signals[i],.si_code=SI_TKILL,.si_pid=getpid()};
        stop.has_info=1;
        if (direct) deliver_signal(t.pid,signals[i],0,&stop);
        else signals_event(&t,t.pid,signals[i],&stop,0);
        assert(md_debugger_stop_owner(debugger,t.pid)==getpid() && t.kernel_stopped);
        md_debugger_destroy(debugger); debugger=NULL;
        thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS debugger delivery: ordinary and restored wait signals share debugger admission before native delivery");
}
static long debugger_borrowed_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_GETSIGINFO) {
        *(siginfo_t *)data=(siginfo_t){.si_signo=SIGSTOP,.si_code=SI_TKILL,.si_pid=getpid()};
        return 0;
    }
    if (request==PTRACE_INTERRUPT) { ++debugger_borrowed_interrupts; return 0; }
    if (request==PTRACE_SYSCALL) { debugger_borrowed_signal=(int)(intptr_t)data; data=NULL; }
    return borrowed_trace(request,pid,address,data);
}
static long notification_entry_trace(int request,pid_t pid,void *address,void *data) {
    if (request!=PTRACE_GET_SYSCALL_INFO) return debugger_borrowed_trace(request,pid,address,data);
    *(struct ptrace_syscall_info *)data=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
        .instruction_pointer=0x1004,.entry={.nr=SYS_gettid,.args={MD_GUEST_SECCOMP_LISTENER,1}}};
    return 0;
}
static long wait_rearm_trace(int request,pid_t pid,void *address,void *data) {
    if (request==PTRACE_INTERRUPT) {
        assert(!continuation_request); /* Arm before resuming the blocking call. */
        return debugger_borrowed_trace(request,pid,address,data);
    }
    return continuation_trace(request,pid,address,data);
}
static void native_wait_interrupt(void) {
    const struct { enum watch_operation kind; int nr,interrupt; } cases[]={
        {WATCH_BROKER_IO,SYS_read,0},{WATCH_READY_PEEK,SYS_read,0},
        {WATCH_NATIVE_IO,SYS_ppoll,0},{WATCH_NATIVE_IO,SYS_read,1}};
    struct thread t={.pid=123,.execution.mask=MD_SIGNAL_SYS_BIT,.execution.request.args={7,0x4000,16}};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=wait_rearm_trace;
    siginfo_t info={.si_signo=SIGTERM,.si_code=SI_USER};
    assert(!md_signal_delivery_hold(&t.signals.delivery,&info));
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        t.phase=WATCH_ENTRY; t.watch_op=cases[i].kind; t.execution.request.nr=cases[i].nr;
        t.kernel_stopped=1; t.signals.shielded=1; t.interrupt_pending=0;
        continuation_mask=md_signal_blockable_mask();
        continuation_request=debugger_borrowed_interrupts=0;
        execution_syscall_event(&t,t.pid,((SIGTRAP|0x80)<<8)|0x7f,NULL);
        assert(t.phase==WATCH_READ && !t.kernel_stopped && continuation_request==PTRACE_SYSCALL);
        assert(!t.signals.shielded && continuation_mask==t.execution.mask);
        assert(md_signal_delivery_pending(&t.signals.delivery) && !t.signals.delivery.active);
        assert(t.interrupt_pending==cases[i].interrupt && debugger_borrowed_interrupts==cases[i].interrupt);
        assert(task_wait_rearm(&t) && debugger_borrowed_interrupts==cases[i].interrupt);
    }
    md_signal_delivery_clear(&t.signals.delivery);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
}
static void debugger_notification_wait(const struct md_debugger_host *host) {
    for (unsigned stop=0;stop<3;++stop) {
        struct guest_notification n={.queue=md_seccomp_notify_new(NULL),.original={.nr=SYS_openat}};
        struct thread t={.pid=123,.phase=GUEST_NOTIFICATION,.resources.files=md_fd_origins_new(),
            .seccomp.notification=&n};
        assert(n.queue && t.resources.files);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        debugger=md_debugger_create(host); assert(debugger);
        struct seccomp_data attach={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
        assert(md_debugger_call(debugger,getpid(),attach) && !debugger_result);
        struct user_pt_regs original={.pc=0x2004};
        struct md_task_call_arguments args={.number=SYS_gettid,.value={MD_GUEST_SECCOMP_LISTENER,1},
            .flags=MD_TASK_CALL_INTERRUPTIBLE};
        assert(!md_task_call_begin(&n.call,debugger_borrowed_trace,t.pid,MD_TASK_CALL_EXIT,
            &original,0x1000,0x1004,&args));
        checkpoints.trace=debugger_borrowed_trace;
        debugger_borrowed_interrupts=0;
        if (stop) {
            attach.args[0]=PTRACE_INTERRUPT;
            assert(md_debugger_call(debugger,getpid(),attach) && !debugger_result);
            assert(t.interrupt_pending && debugger_borrowed_interrupts==1);
            if (stop==1) {
                /* The interrupt arrived during preparation, before the listener could answer. */
                t.kernel_stopped=1;
                assert(task_call_signal(&t,&n.call,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f));
                assert(!t.interrupt_pending && !t.kernel_stopped);
            }
        }
        n.call.trace=notification_entry_trace;
        assert(!md_task_call_event(&n.call,((SIGTRAP|0x80)<<8)|0x7f));
        struct seccomp_notif q={.id=1,.pid=t.pid,.data={.arch=AUDIT_ARCH_AARCH64,
            .instruction_pointer=0x1004,.nr=SYS_gettid,.args={MD_GUEST_SECCOMP_LISTENER,1}}};
        assert(guest_notification_kernel(&t,&q));
        assert(task_stop_pending(&t)==!!stop && t.interrupt_pending==!!stop);
        assert(debugger_borrowed_interrupts==(stop==1 ? 2 : !!stop));
        assert(n.message && !n.queue);
        md_seccomp_notification_release(n.message);
        md_fd_origins_release(t.resources.files);
        md_debugger_destroy(debugger); debugger=NULL;
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS listener wait: debugger interrupt consumed during preparation is rearmed exactly once");
}
static struct seccomp_notif admission_request(void);
static void notification_loan_wait(struct thread *t) {
    /* Keep the live kernel ID and arguments; replay_trace models the
     * waiter's TID and the address of its syscall gate. */
    struct seccomp_notif q=admission_request();
    q.pid=t->pid; q.data.instruction_pointer=0x1004;
    assert(guest_notification_kernel(t,&q));
}
static void notification_loan_exit(struct thread *actor,struct task_action *owner,
        struct md_control_file file,uint64_t id) {
    struct thread *requester=owner->requester;
    assert(!helpers && !task_action_execution && !task_action_barrier && !thread_index[456%THREAD_BUCKETS]);
    thread_index[456%THREAD_BUCKETS]=requester;
    task_action_barrier=md_task_quiesce_new(debugger_quiesce_trace); assert(task_action_barrier);
    assert(!quiesce_task_add(task_action_barrier,actor,0) && !md_task_quiesce_stop(task_action_barrier));
    struct md_task_quiesce_stop held;
    assert(!md_task_quiesce_borrow(task_action_barrier,actor->pid,&held));
    owner->actor=actor; owner->remote=owner->borrowed=1;
    owner->capture=requester->capture=calloc(1,sizeof(*owner->capture)); assert(owner->capture);
    *owner->capture=(struct capture_owner){.caller=requester->pid,.started=1,.foreign=1,
        .complete=terminal_capture_complete,.result.descriptor=-1};
    task_action_execution=owner;
    terminal_capture_completions=continuation_request=debugger_continuations=0;
    int status,exit_stop=(PTRACE_EVENT_EXIT<<16)|(SIGTRAP<<8)|0x7f;
    assert(task_action_event(actor->pid,exit_stop,NULL)==1);
    /* EXIT invalidates the public ID even before the helper is reaped. */
    assert(notify_valid(file,id)==-ENOENT && notify_send(file,(struct seccomp_notif_resp){.id=id})==-ENOENT);
    assert(!terminal_capture_completions);
    capture_borrowed_complete(owner,(struct md_task_helper_result){.value=-ECANCELED,.descriptor=-1});
    assert(terminal_capture_completions==1 && !continuation_request && !debugger_continuations);
    assert(quiesce_take_event(task_action_barrier,&status,NULL)==actor->pid && status==exit_stop);
    assert(!md_task_quiesce_take(task_action_barrier,&status,NULL));
    md_task_quiesce_destroy(task_action_barrier); task_action_barrier=NULL;
    thread_index[456%THREAD_BUCKETS]=NULL;
}
enum notification_order { DIRECT_REPLY, LENT_CONTINUE, LENT_TERMINAL };
static void debugger_notification_continue(const struct md_debugger_host *host,enum notification_order order) {
    const int stop=((SIGTRAP|0x80)<<8)|0x7f;
    struct user_pt_regs original={.pc=0x2004,.sp=0x8000,.regs={7,0x4000,16,[8]=SYS_read}};
    struct thread t={.pid=123,.phase=GUEST_NOTIFICATION};
    execution_capture(&t,&original);
    struct guest_notification *n=calloc(1,sizeof(*n)); assert(n);
    t.seccomp.notification=n; n->original=t.execution.request;
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    checkpoints.trace=wait_rearm_trace;
    debugger=md_debugger_create(host); assert(debugger);
    struct seccomp_data attach={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
    assert(md_debugger_call(debugger,getpid(),attach) && !debugger_result);

    struct md_task_call_arguments args={.number=SYS_gettid,.value={MD_GUEST_SECCOMP_LISTENER,1},
        .flags=MD_TASK_CALL_INTERRUPTIBLE};
    continuation_mask=MD_SIGNAL_SYS_BIT;
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT};
    assert(!md_task_call_begin(&n->call,replay_trace,t.pid,MD_TASK_CALL_EXIT,&original,0x1000,0x1004,&args));
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
        .instruction_pointer=0x1004,.entry={.nr=SYS_gettid,.args={MD_GUEST_SECCOMP_LISTENER,1}}};
    assert(guest_notification_event(&t,stop));
    struct md_seccomp_notify *queue=md_seccomp_notify_new(NULL); assert(queue);
    struct md_control_file file=md_seccomp_notify_control(queue);
    struct md_control_pending *pending=NULL;
    struct seccomp_notif message={0};
    if (order==DIRECT_REPLY) assert(!md_seccomp_notify_begin(queue,t.pid,NULL,&n->original,&n->message));
    else {
        n->queue=md_seccomp_notify_retain(queue);
        notification_loan_wait(&t);
    }
    assert(!notify_ioctl(file,SECCOMP_IOCTL_NOTIF_RECV,&message,sizeof(message),&pending));
    assert(message.pid==(unsigned)t.pid && message.data.nr==SYS_read);
    pending->copied(pending,0); pending->dispose(pending);
    struct seccomp_notif_resp reply={.id=message.id,.flags=SECCOMP_USER_NOTIF_FLAG_CONTINUE};
    if (order==DIRECT_REPLY) assert(!notify_send(file,reply));
    else {
        struct thread requester={.pid=456};
        struct task_action *owner=task_action_new(&requester); assert(owner);
        assert(!guest_notification_borrow(&t,owner));
        struct ptrace_syscall_info entry=continuation_info;
        continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT,.instruction_pointer=0x1004};
        t.kernel_stopped=1;
        assert(guest_notification_event(&t,stop) && guest_notification_borrow(&t,owner)==1);
        assert(!notify_valid(file,message.id));
        if (order==LENT_TERMINAL) {
            notification_loan_exit(&t,owner,file,message.id);
            goto done;
        }
        /* Commit while the borrower still holds the exit, before the
         * private wait's next entry can consume the public reply. */
        assert(!notify_send(file,reply) && notify_send(file,reply)==-EINPROGRESS);
        task_action_discard(&requester);
        continuation_info=entry;
        assert(guest_notification_event(&t,stop));
        notification_loan_wait(&t);
        assert(notify_valid(file,message.id)==-ENOENT && !file.ops->poll(file.context));
    }
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_EXIT,.instruction_pointer=0x1004};
    assert(guest_notification_event(&t,stop));

    /* CONTINUE won. Consume the debugger wake while restoring admission,
     * before the original read can block without another listener request. */
    continuation_request=debugger_borrowed_interrupts=0;
    attach.args[0]=PTRACE_INTERRUPT;
    assert(md_debugger_call(debugger,getpid(),attach) && !debugger_result);
    assert(t.interrupt_pending && debugger_borrowed_interrupts==1);
    t.kernel_stopped=1;
    assert(guest_notification_event(&t,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f));
    assert(!t.interrupt_pending && !t.kernel_stopped && task_stop_pending(&t));
    continuation_info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
        .instruction_pointer=0x1004,.entry={.nr=SYS_read,.args={7,0x4000,16}}};
    assert(guest_notification_event(&t,stop));
    t.kernel_stopped=1; continuation_request=0;
    assert(guest_notification_event(&t,(PTRACE_EVENT_SECCOMP<<16)|(SIGTRAP<<8)|0x7f));
    assert(t.interrupt_pending && debugger_borrowed_interrupts==2 && task_stop_pending(&t));
    assert(n->continuation==NOTIFY_NATIVE && !t.kernel_stopped && continuation_request==PTRACE_SYSCALL);
    assert(continuation_mask==MD_SIGNAL_SYS_BIT && continuation_registers.regs[8]==SYS_read);
    assert(!memcmp(continuation_registers.regs,n->original.args,sizeof(n->original.args)));
done:
    guest_notification_discard(&t); md_seccomp_notify_release(queue);
    md_debugger_destroy(debugger); debugger=NULL;
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    if (order==DIRECT_REPLY) puts("PASS listener CONTINUE: debugger stop rearmed before the restored native read");
}
static const struct md_debugger_host borrowed_debugger_host={
    .trace=native_trace,.group=debugger_test_group,.parent=debugger_test_parent,
    .attachable=debugger_test_attachable,.observe=debugger_test_observe,
    .options=debugger_test_options,.interrupt=debugger_interrupt,.complete=debugger_test_complete,
    .uid=debugger_test_uid,.usage=debugger_test_usage};
static long signal_wait_entry_trace(int request,pid_t pid,void *address,void *data) {
    struct md_task_call *call=&find_thread(pid)->signals.control->control.native;
    if (request==PTRACE_GET_SYSCALL_INFO) {
        struct ptrace_syscall_info *info=data;
        *info=(struct ptrace_syscall_info){.op=PTRACE_SYSCALL_INFO_ENTRY,
            .instruction_pointer=call->returned,.entry.nr=SYS_rt_sigtimedwait};
        memcpy(info->entry.args,call->arguments.value,sizeof(info->entry.args));
        return 0;
    }
    if (request==PTRACE_GETREGSET) {
        struct iovec *io=data;
        assert((uintptr_t)address==NT_PRSTATUS && io->iov_len==sizeof(struct user_pt_regs));
        memset(io->iov_base,0,io->iov_len); return 0;
    }
    return debugger_borrowed_trace(request,pid,address,data);
}
static void debugger_signal_wait_entry(void) {
    struct signal_control owner={.started=1};
    struct thread t={.pid=123,.phase=SIGNAL_CONTROL,.signals.control=&owner};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    debugger=md_debugger_create(&borrowed_debugger_host); assert(debugger);
    struct seccomp_data seize={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
    assert(md_debugger_call(debugger,getpid(),seize) && !debugger_result);
    struct md_task_signal_control *c=&owner.control;
    *c=(struct md_task_signal_control){.trace=debugger_borrowed_trace,.pid=t.pid,.boundary=MD_TASK_CALL_EXIT,
        .call=0x1000,.returned=0x1004,.original.pc=0x2004};
    struct md_signal_wait_exchange scratch;
    struct seccomp_data request={.nr=SYS_rt_sigtimedwait,.args={0x2000,0,0,8}};
    assert(!md_signal_operation_begin(&c->operation,&request,NULL,NULL,&t.signals.host_blocked,NULL,NULL,
        &scratch,0x1000,sizeof(scratch)));
    uint64_t set=UINT64_C(1)<<(SIGUSR1-1);
    memcpy(c->operation.transfer.data,&set,sizeof(set));
    assert(md_signal_operation_copy_done(&c->operation,sizeof(set))==MD_SIGNAL_WAIT_RELEASE);
    assert(!md_signal_operation_park(&c->operation,0x3000));
    assert(md_signal_operation_copy_done(&c->operation,c->operation.transfer.size)==MD_SIGNAL_WAIT_PARKED);
    assert(!md_task_signal_start_wait(c,0));
    checkpoints.trace=debugger_borrowed_trace; debugger_borrowed_interrupts=0;
    seize.args[0]=PTRACE_INTERRUPT;
    assert(md_debugger_call(debugger,getpid(),seize) && !debugger_result);
    t.kernel_stopped=1;
    assert(signal_control_event(&t,(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f));
    c->native.trace=signal_wait_entry_trace;
    t.kernel_stopped=1;
    assert(signal_control_event(&t,((SIGTRAP|0x80)<<8)|0x7f));
    assert(c->native.active_number==SYS_gettid && c->native.interrupted_entry && debugger_borrowed_interrupts==1);
    md_task_signal_control_dispose(c);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    md_debugger_destroy(debugger); debugger=NULL;
}
static void receive_test_listener(int channel) {
    char byte; unsigned count;
    /* EVENT_WAIT: wait for the child's listener packet before nonblocking receive. */
    assert(!md_event_wait_fd(channel,POLLIN,md_event_now()+3000000000LL));
    assert(md_fs_receive_fds(channel,&byte,1,&listener,1,&count)==1 && count==1 && byte=='l');
}
static void notification_loans(void) {
    int pair[2],saved=fd_ready;
    assert(listener==-1 && !socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    pid_t parent=getpid(),child=fork(); assert(child>=0);
    if (!child) {
        close(pair[0]);
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_gettid,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MD_GUEST_SECCOMP_LISTENER,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
        assert(fd>=0 && md_fs_send_fds(pair[1],"l",1,&fd,1)==1);
        close(fd);
        /* One loan and rearm, then one loan displaced by EXIT. */
        for (int i=0;i<3;++i) assert(!syscall(SYS_gettid,(long)MD_GUEST_SECCOMP_LISTENER,1L,0L,0L,0L,0L));
        _exit(0);
    }
    close(pair[1]);
    receive_test_listener(pair[0]);
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    debugger_notification_continue(&borrowed_debugger_host,LENT_CONTINUE);
    debugger_notification_continue(&borrowed_debugger_host,LENT_TERMINAL);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(pair[0]); close(listener); listener=-1; close(fd_ready); fd_ready=saved;
    puts("PASS notification loans: concurrent CONTINUE, terminal cancellation and exact exit replay");
}
static volatile sig_atomic_t terminal_caught;
static void terminal_handler(int sig) { terminal_caught=sig; }

static void terminal_stop_order(int sig,int early_continue,int caught) {
    pid_t pid=md_test_fork_seized(PTRACE_O_TRACESYSGOOD,MD_TEST_TRACE_RUNNING);
    if (!pid) {
        /* A separate, non-orphaned process group in the parent's session. */
        assert(!setpgid(0,0));
        sigset_t empty;
        sigemptyset(&empty);
        assert(!sigprocmask(SIG_SETMASK,&empty,NULL));
        assert(signal(SIGCONT,SIG_DFL)!=SIG_ERR);
        assert(signal(sig,caught ? terminal_handler : SIG_DFL)!=SIG_ERR);
        assert(!kill(getpid(),sig));
        syscall(SYS_getpid);
        assert(terminal_caught==(caught ? sig : 0));
        _exit(42);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status) && !(status>>16) && WSTOPSIG(status)==sig);
    if (early_continue) assert(!kill(pid,SIGCONT));

    struct thread t={.pid=pid,.tgid=pid,.kernel_stopped=1};
    t.signals.actions=md_signal_actions_exec(NULL);
    assert(t.signals.actions);
    if (caught) {
        struct md_kernel_action action={.handler=(uintptr_t)terminal_handler};
        assert(!md_signal_actions_commit(t.signals.actions,sig,&action));
    }
    /* Model only the borrowed call's setup. Delivery, mask changes, resume
     * and the resulting group-stop events all go through the real kernel. */
    struct md_task_call call={0};
    struct user_pt_regs original={.pc=0x2004};
    struct md_task_call_arguments args={.number=SYS_read,.flags=MD_TASK_CALL_INTERRUPTIBLE};
    assert(!md_task_call_begin(&call,borrowed_trace,123,MD_TASK_CALL_EXIT,&original,0x1000,0x1004,&args));
    call.actor=pid; call.trace=checkpoint_native_trace;
    assert(task_call_signal(&t,&call,status));
    int published=0,stops=0;
    for (;;) {
        assert(waitpid(pid,&status,0)==pid);
        if (WIFEXITED(status)) break;
        assert(WIFSTOPPED(status));
        unsigned event=(unsigned)status>>16;
        int signo=WSTOPSIG(status),deliver=0;
        if (event==PTRACE_EVENT_STOP && signo==sig) {
            assert(!early_continue && !caught && !stops++);
            assert(!ptrace(PTRACE_LISTEN,pid,NULL,NULL));
            assert(!kill(pid,SIGCONT));
            continue;
        }
        if (event) assert(event==PTRACE_EVENT_STOP && signo==SIGTRAP);
        else if (signo==(SIGTRAP|0x80)) {
            assert(!published++);
            if (caught) assert(md_signal_delivery_pending(&t.signals.delivery));
            assert(!md_signal_delivery_publish(&t.signals.delivery,pid,pid));
        } else {
            assert(signo==SIGCONT || (signo==sig && published));
            deliver=signo;
        }
        assert(!ptrace(published ? PTRACE_CONT : PTRACE_SYSCALL,pid,NULL,(void *)(intptr_t)deliver));
    }
    assert(WEXITSTATUS(status)==42 && published && stops==(!early_continue && !caught));
    assert(!md_signal_delivery_pending(&t.signals.delivery));
    md_signal_delivery_clear(&t.signals.delivery);
    md_signal_actions_release(t.signals.actions);
}
static void terminal_stops(void) {
    const int signals[]={SIGTSTP,SIGTTIN,SIGTTOU};
    for (unsigned i=0;i<sizeof(signals)/sizeof(*signals);++i) {
        terminal_stop_order(signals[i],1,0);
        terminal_stop_order(signals[i],0,0);
        terminal_stop_order(signals[i],1,1);
        terminal_stop_order(signals[i],0,1);
    }
    puts("PASS terminal stops: early CONT cancels the stop, ordinary stops and caught handlers survive");
}
static void debugger_borrowed_stop(void) {
    debugger_signal_wait_entry();
    debugger_notification_wait(&borrowed_debugger_host);
    debugger_notification_continue(&borrowed_debugger_host,DIRECT_REPLY);
    native_wait_interrupt();
    for (unsigned traced=0;traced<2;++traced) for (unsigned interruptible=0;interruptible<2;++interruptible) {
        struct thread t={.pid=123,.phase=WATCH_READ,.kernel_stopped=1};
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        debugger=md_debugger_create(&borrowed_debugger_host); assert(debugger);
        if (traced) {
            struct seccomp_data attach={.nr=SYS_ptrace,.args={PTRACE_SEIZE,t.pid}};
            assert(md_debugger_call(debugger,getpid(),attach) && !debugger_result);
        }
        struct md_task_call call={0};
        struct user_pt_regs original={.pc=0x2004};
        struct md_task_call_arguments args={.number=SYS_read,
            .flags=interruptible ? MD_TASK_CALL_INTERRUPTIBLE : 0};
        assert(!md_task_call_begin(&call,debugger_borrowed_trace,t.pid,MD_TASK_CALL_EXIT,&original,0x1000,0x1004,&args));
        checkpoints.trace=debugger_borrowed_trace;
        debugger_borrowed_signal=-1; debugger_borrowed_interrupts=0;
        assert(task_call_signal(&t,&call,(SIGSTOP<<8)|0x7f));
        assert(debugger_borrowed_signal==(traced ? 0 : SIGSTOP));
        assert(debugger_borrowed_interrupts==(int)(traced && interruptible));
        assert(call.interrupt_requested==(int)(traced && interruptible));
        assert(task_stop_pending(&t)==(int)traced);
        assert(t.signals.delivery.stopping==(int)traced);
        assert(!md_debugger_stop_pending(debugger,t.pid));
        assert(!md_debugger_boundary(debugger,t.pid));
        assert(md_debugger_stop_owner(debugger,t.pid)!=getpid());
        md_signal_delivery_clear(&t.signals.delivery);
        md_debugger_destroy(debugger); debugger=NULL;
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    puts("PASS borrowed SIGSTOP: real delivery retained, interruptible calls cancel, ordinary job control stays native");
}
static void event_completion(void) {
    int previous=signal_fd,status=0x1234;
    signal_fd=-1;
    assert(!tasks_pending());
    assert(!wait_event(&status,NULL) && status==0x1234);
    signal_fd=previous;
    puts("PASS event completion: last owner drained without an extra kernel wait");
}
static long deadline_resume(struct md_control_pending *pending,void *data,size_t size) {
    struct ioctl_publication_probe *p=(void *)pending;
    assert(data && !size && !p->disposed);
    return p->result;
}
static void busy_control_deadline(void) {
    struct md_interception_buffers *pool=NULL;
    assert(!md_buffers_create(1,4096,0,0,&pool));
    int saved_signal=signal_fd;
    struct interception_statistics *saved_statistics=statistics;
    assert(!live && wait_result>0);
    signal_fd=-1; live=1;
    for (int ready=0;ready<2;++ready) {
        struct interception_statistics stats={0};
        statistics=&stats;
        struct ioctl_publication_probe p={.pending={.resume=deadline_resume,
            .dispose=ioctl_publication_dispose,.deadline=1},.result=ready ? 73 : MD_OPERATION_PENDING};
        struct thread t={.pid=MODEL_TID,.phase=CONTROL_WAIT_ENTRY,.control.pending=&p.pending};
        assert(!md_buffers_take(pool,&t.fs.buffer));
        retry_wait(&t,RETRY_CONTROL);
        control_park(&t);
        /* Every collection returns a stop for another task. An expired
         * provider must be retried even when the loop never sleeps. */
        for (int i=0;i<64 && stats.event_polls<2;++i) {
            int status;
            assert(wait_event(&status,NULL)==wait_result);
        }
        assert(stats.event_polls==2 && !stats.event_waits);
        assert(t.control.done && t.control.result==(ready ? 73 : -ETIMEDOUT));
        assert(!t.control.pending && p.disposed==1 && !t.retries[1].mask);
        assert(!md_buffer_release(&t.fs.buffer));
    }
    statistics=saved_statistics; live=0; signal_fd=saved_signal;
    md_buffers_release(pool);
    puts("PASS active event loop: control deadline and already-ready result without sleeping");
}
static void event_accounting(void) {
    int source[2],previous_signal_fd=signal_fd;
    assert(!pipe2(source,O_NONBLOCK|O_CLOEXEC)); signal_fd=source[0];
    struct rusage usage,zero={0}; int status;
    for (unsigned round=0;round<3;++round) {
        accounting_enabled=round==1;
        memset(&usage,0xa5,sizeof(usage));
        assert(kernel_event(&status,&usage,0)==wait_result);
        assert(accounting_requested==accounting_enabled);
        if (accounting_enabled) assert(usage.ru_utime.tv_usec==123 && usage.ru_maxrss==456);
        else assert(!memcmp(&usage,&zero,sizeof(usage)));
        struct md_task_quiesce *queue=md_task_quiesce_new(no_trace); assert(queue);
        assert(!md_task_quiesce_event(queue,0,wait_result,status,&usage));
        accounting_enabled=!accounting_enabled;
        struct rusage replay;
        assert(md_task_quiesce_take(queue,&status,&replay)==wait_result);
        assert(!memcmp(&replay,&usage,sizeof(usage)));
        md_task_quiesce_destroy(queue);
    }
    accounting_enabled=0;
    assert(kernel_event(&status,NULL,0)==wait_result && !accounting_requested);
    struct signalfd_siginfo hint={.ssi_signo=SIGCHLD,.ssi_pid=456};
    assert(write(source[1],&hint,sizeof(hint))==sizeof(hint));
    task_wait.pending_count=1;
    assert(kernel_event(&status,NULL,0)==wait_result && !task_wait.count);
    task_wait.pending_count=0;
    assert(kernel_event(&status,NULL,0)==wait_result && !task_wait.count);
    struct pollfd events[EVENT_SOURCES]={0};
    progress_events(events);
    assert(!task_wait.count);
    events[SOURCE_SIGNAL].revents=POLLIN;
    progress_events(events);
    assert(task_wait.count==1
        && task_wait.hints[task_wait.first]==456);
    assert(kernel_event(&status,NULL,0)==wait_result && task_wait.count==1);
    task_wait=(struct md_task_wait){0};
    close(source[0]); close(source[1]); signal_fd=previous_signal_fd;
    puts("PASS supervisor accounting: absent, present, detach and deferred events survive debugger changes");
}
static volatile sig_atomic_t received;
static void receive_signal(int signal,siginfo_t *info,void *context) {
    (void)context;
    if ((signal!=SIGRTMAX && signal!=SIGUSR1) || info->si_code!=SI_QUEUE
            || info->si_value.sival_int!=77 || ++received!=1) _exit(92);
}
static void completed_open(unsigned mode,int signal) {
    received=0; adoption_calls=0; adoption_error=mode==1 ? -ENOMEM : mode==2 ? -ESTALE : 0;
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        struct sigaction handler={.sa_sigaction=receive_signal,.sa_flags=SA_SIGINFO};
        sigemptyset(&handler.sa_mask); assert(!sigaction(signal,&handler,NULL));
        assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
        (void)raise(SIGSTOP);
        while (!received) pause();
        _exit(received!=1);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
    assert(!ptrace(PTRACE_SETOPTIONS,pid,NULL,(void *)(uintptr_t)PTRACE_O_EXITKILL));
    union sigval value={.sival_int=77}; assert(!sigqueue(pid,signal,value));
    assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status) && WSTOPSIG(status)==signal);
    struct user_pt_regs saved;
    struct iovec io={&saved,sizeof(saved)};
    assert(!ptrace(PTRACE_GETREGSET,pid,(void *)NT_PRSTATUS,&io));
    struct thread t={.pid=pid,.tgid=pid,.phase=IDLE,.memory=md_memory_new()};
    thread_index[(unsigned)pid%THREAD_BUCKETS]=&t;
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,4096,0,0));
    struct md_interception_buffer held={0};
    if (!mode) assert(!md_buffers_take(md_memory_buffers(t.memory),&held));
    t.broker_completion=calloc(1,sizeof(*t.broker_completion)); assert(t.broker_completion);
    t.broker_completion->call=(struct seccomp_data){.nr=SYS_openat,.arch=AUDIT_ARCH_AARCH64,
        .instruction_pointer=saved.pc};
    t.broker_completion->opened.fd=open("/dev/null",O_RDONLY|O_CLOEXEC);
    assert(t.broker_completion->opened.fd>=0);
    struct rusage usage={0};
    assert(completed_notification_event(&t,status,&usage)==(mode==3));
    assert(!t.broker_completion && adoption_calls==(mode!=0));
    if (mode!=3) {
        assert(!t.broker_event.held && !t.fs.buffer.pool && !t.fs.call);
        assert(!md_signal_delivery_pending(&t.signals.delivery) && !t.signals.retained);
        struct user_pt_regs result;
        io=(struct iovec){&result,sizeof(result)};
        assert(!ptrace(PTRACE_GETREGSET,pid,(void *)NT_PRSTATUS,&io));
        assert((long)result.regs[0]==(!mode ? -EAGAIN : adoption_error));
        assert(!ptrace(PTRACE_CONT,pid,NULL,(void *)(intptr_t)signal));
    } else {
        assert(t.broker_event.held && t.fs.buffer.pool && t.fs.call);
        assert(md_signal_delivery_pending(&t.signals.delivery));
        /* Simulate worker completion at an internal checkpoint. The old
         * delivery stop is suppressed; only the queue publishes the signal. */
        assert(!md_signal_delivery_publish(&t.signals.delivery,pid,pid));
        assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
        assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status) && WSTOPSIG(status)==signal);
        int deliver=signal;
        assert(md_signal_delivery_event(&t.signals.delivery,pid,signal,&deliver)>=0);
        assert(deliver==signal && !md_signal_delivery_pending(&t.signals.delivery));
        assert(!ptrace(PTRACE_CONT,pid,NULL,(void *)(intptr_t)deliver));
        md_fs_buffer_open_release(&adopted); t.fs.call=NULL;
    }
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!md_buffer_release(&held) && !md_buffer_release(&t.fs.buffer));
    md_signal_delivery_clear(&t.signals.delivery); md_memory_release(t.memory);
    thread_index[(unsigned)pid%THREAD_BUCKETS]=NULL;
}
extern void test_wait_svc(void);
__asm__(".text\n.balign 4\ntest_wait_svc:\nsvc #0\nret\n");
static void provider_wait_restarts(void) {
    struct thread t={.execution.request={.nr=SYS_read}};
    assert(control_wait_restart(&t)==RESTART_SIGNAL);
    t.proc.io.executed=1;
    assert(!control_wait_restart(&t));
    struct md_control_pending pending={.interruption=MD_CONTROL_PREPARATION};
    for (unsigned io=0;io<2;++io) {
        t.control.pending=io ? NULL : &pending;
        t.proc.io.pending=io ? &pending : NULL;
        assert(control_wait_restart(&t)==RESTART_PREPARATION);
        pending.interruption=MD_CONTROL_INTERRUPTIBLE;
        assert(!control_wait_restart(&t));
        pending.interruption=MD_CONTROL_PREPARATION;
        t.proc.io.transferred=1;
        assert(!control_wait_restart(&t));
        t.proc.io.transferred=0;
        t.execution.request.nr=SYS_splice;
        assert(!control_wait_restart(&t));
        t.execution.request.nr=SYS_read;
        assert(control_wait_restart(&t)==RESTART_PREPARATION);
    }
    puts("PASS provider wait restart: direct/IO preparation, committed effects, partial data and splice");
}
static void provider_wait_boundaries(void) {
    const enum phase phases[]={FILE_WAIT_ENTRY,CONTROL_WAIT_ENTRY,CLOSE_WAIT_ENTRY,DEBUG_PARK_ENTRY};
    uintptr_t saved_call=abi.task_call,saved_return=abi.task_return;
    abi.task_call=(uintptr_t)test_wait_svc;
    abi.task_return=abi.task_call+4;
    for (unsigned p=0;p<sizeof(phases)/sizeof(*phases);++p) for (unsigned pending_exit=0;pending_exit<2;++pending_exit) {
        pid_t pid=fork(); assert(pid>=0);
        if (!pid) {
            pid_t expected=getpid();
            sigset_t mask; sigemptyset(&mask); sigaddset(&mask,SIGUSR1);
            assert(!sigprocmask(SIG_BLOCK,&mask,NULL));
            assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
            raise(SIGSTOP);
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,UINT32_MAX,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRAP),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getpid,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_TRACE),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
            };
            struct sock_fprog filter={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
            _exit(syscall(SYS_getpid)!=expected);
        }
        int status;
        assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
        assert(!ptrace(PTRACE_SETOPTIONS,pid,NULL,(void *)(uintptr_t)
            (PTRACE_O_EXITKILL|PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACESECCOMP)));
        assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
        assert(waitpid(pid,&status,0)==pid && (unsigned)status>>16==PTRACE_EVENT_SECCOMP);
        struct thread t={.pid=pid,.phase=phases[p],.signals.host=md_app_uid_active};
        assert(!thread_index[(unsigned)pid%THREAD_BUCKETS]);
        thread_index[(unsigned)pid%THREAD_BUCKETS]=&t;
        assert(registers(pid,&t.execution.registers));
        t.fs.registers=t.close.registers=t.execution.registers;
        int initial_park=phases[p]==DEBUG_PARK_ENTRY && pending_exit;
        if (initial_park) {
            struct seccomp_data call=syscall_description(&t.execution.registers);
            debugger_wait(pid,&call,MD_DEBUG_WAIT_PARK_INITIAL);
            assert(t.debug.wait_mask&(UINT64_C(1)<<(SIGUSR1-1)));
        } else {
            assert(skip(pid));
            if (!pending_exit) {
                assert(!ptrace(PTRACE_SYSCALL,pid,NULL,NULL));
                assert(waitpid(pid,&status,0)==pid && WSTOPSIG(status)==(SIGTRAP|0x80));
            }
            struct user_pt_regs poll=wait_poll_registers(&t,t.phase);
            assert(set_registers(pid,&poll));
            assert(!ptrace(PTRACE_SYSCALL,pid,NULL,NULL));
        }
        assert(waitpid(pid,&status,0)==pid && WSTOPSIG(status)==(SIGTRAP|0x80));
        if (pending_exit) {
            if (initial_park) {
                long result;
                assert(stopped_result(&t,&result) && result!=pid);
            }
            assert(!wait_poll_entry(&t) && t.phase==phases[p]);
            assert(!ptrace(PTRACE_SYSCALL,pid,NULL,NULL));
            assert(waitpid(pid,&status,0)==pid && WSTOPSIG(status)==(SIGTRAP|0x80));
        }
        assert(wait_poll_entry(&t)==1);
        struct user_pt_regs entered;
        assert(registers(pid,&entered));
        for (unsigned i=0;i<5;++i) assert(!entered.regs[i]);
        /* Provider completion may precede entry. Cancel only the actual poll,
         * drain its exit, then publish the application's retained result. */
        enum phase completed=phases[p]==DEBUG_PARK_ENTRY ? DEBUG_PARK_EXIT : FILE_WAITING;
        wait_cancel_entry(&t,completed);
        assert(t.phase==WAIT_CANCEL_EXIT && t.execution.wait_resume==completed);
        assert(waitpid(pid,&status,0)==pid && WSTOPSIG(status)==(SIGTRAP|0x80));
        t.execution.registers.regs[0]=pid;
        assert(set_registers(pid,&t.execution.registers));
        assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
        assert(waitpid(pid,&status,0)==pid);
        if (!WIFEXITED(status) || WEXITSTATUS(status))
            fprintf(stderr,"provider wait phase=%d pending_exit=%u status=%#x\n",phases[p],pending_exit,status);
        assert(WIFEXITED(status) && !WEXITSTATUS(status));
        thread_index[(unsigned)pid%THREAD_BUCKETS]=NULL;
    }
    abi.task_call=saved_call; abi.task_return=saved_return;
    puts("PASS provider/debugger wait: seccomp exit drain, post-exit entry, poll arguments and cancelled completion");
}
static void debugger_wait_cancellation(void) {
    struct md_debugger_host host={.wait_children=wait_test_children,.complete=wait_test_complete,.wait=wait_test_run};
    assert(!debugger);
    debugger=md_debugger_create(&host); assert(debugger);
    struct seccomp_data call={.nr=SYS_wait4,.args={(uint64_t)-1,0,__WALL}};
    wait_test_hidden=1; wait_test_last=1; wait_test_done=0;
    assert(md_debugger_call(debugger,123,call));
    md_debugger_wait_complete(debugger,123,0,NULL);
    assert(!wait_test_done && wait_test_action==MD_DEBUG_WAIT_PARK);
    struct thread t={.pid=123,.phase=WAIT_CANCEL_EXIT,.kernel_stopped=1,
        .execution.wait_resume=DEBUG_PARK_EXIT,.debug.wait_waking=1,
        .debug.wait_mask=UINT64_C(1)<<(SIGUSR1-1),.signals.shielded=1};
    continuation_registers=(struct user_pt_regs){.regs={[0]=(uint64_t)-EPERM}};
    continuation_mask=UINT64_MAX;
    checkpoints.trace=continuation_trace;
    execution_syscall_event(&t,123,((SIGTRAP|0x80)<<8)|0x7f,NULL);
    assert(t.phase==IDLE && !t.debug.wait_waking && !t.signals.shielded);
    assert(continuation_mask==t.debug.wait_mask && !wait_test_done);
    assert(wait_test_action==MD_DEBUG_WAIT_REPROBE && wait_test_probe.args[0]==1);
    md_debugger_wait_complete(debugger,123,1,NULL);
    assert(wait_test_done==1 && wait_test_result==1);
    md_debugger_destroy(debugger); debugger=NULL;
    checkpoints.trace=checkpoint_native_trace;
    puts("PASS debugger wait cancellation: exact acknowledgement ignores carrier result and reprobes once");
}
static void service_gate_admission(void) {
    struct md_interception_abi saved=abi;
    abi.adapter_native_return=0x1004; abi.buffer_admit=0x1104; abi.task_return=0x1204;
    abi.capture_gate=0x1304; abi.watch_return=0x1404; abi.code_begin=0x1000; abi.code_end=0x2000;
    abi.raw_gate=0x1504; abi.native_return=0x1604; abi.done=0x1700;
    struct md_interception_program base_code;
    md_interception_program_build(&abi,&base_code);
    struct sock_fprog base={base_code.count,base_code.code};
    const struct { uintptr_t pc; int nr; uint32_t decision; } carriers[]={
        {abi.adapter_native_return,SYS_read,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK},
        {abi.buffer_admit,SYS_gettid,SECCOMP_RET_USER_NOTIF},
        {abi.task_return,SYS_gettid,SECCOMP_RET_USER_NOTIF},
        {abi.task_return,SYS_getpid,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK},
        {abi.task_return,SYS_close,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK},
        {abi.task_return,SYS_close_range,SECCOMP_RET_TRACE|MD_INTERCEPT_TASK},
        {abi.capture_gate,SYS_openat,SECCOMP_RET_TRACE|MD_INTERCEPT_CAPTURE},
        {abi.watch_return,SYS_read,SECCOMP_RET_USER_NOTIF},
        {abi.raw_gate,SYS_read,SECCOMP_RET_ALLOW},
        {abi.native_return,SYS_openat,SECCOMP_RET_ALLOW},
        {abi.done+4,SYS_gettid,SECCOMP_RET_TRACE|MD_INTERCEPT_CHECKPOINT}};
    struct md_seccomp_gate gates[FILTER_SERVICE_GATES];
    filter_service_gates(gates);
    struct sock_filter deny[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_THREAD)};
    struct sock_filter implicit[]={BPF_STMT(BPF_LD|BPF_W|BPF_IMM,1),
        BPF_STMT(BPF_LDX|BPF_W|BPF_IMM,0),BPF_STMT(BPF_ALU|BPF_DIV|BPF_X,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog sources[]={{1,deny},{sizeof(implicit)/sizeof(*implicit),implicit}};
    for (unsigned source=0;source<2;++source) for (unsigned resident=0;resident<2;++resident) {
        struct md_seccomp_policy *policy=NULL;
        assert(!md_seccomp_policy_capture(NULL,&sources[source],&policy));
        struct md_seccomp_route route=filter_service_route(gates,FILTER_SERVICE_GATES,resident ? 7 : 0);
        struct sock_filter code[256];
        int size=md_seccomp_policy_route(policy,NULL,0,MD_INTERCEPT_TASK,code,256,&route);
        assert(size>0);
        struct sock_fprog routed={size,code};
        for (unsigned i=0;i<sizeof(carriers)/sizeof(*carriers);++i) {
            struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,.nr=carriers[i].nr,
                .instruction_pointer=carriers[i].pc};
            uint32_t original,overlay;
            assert(!md_seccomp_program_eval(&base,&call,&original) && original==carriers[i].decision);
            assert(!md_seccomp_program_eval(&routed,&call,&overlay) && overlay==SECCOMP_RET_ALLOW);
            assert(md_seccomp_policy_merge(original,overlay)==original);
        }
        for (unsigned capture=0;capture<2;++capture) {
            struct seccomp_data call={.arch=AUDIT_ARCH_AARCH64,
                .nr=capture ? SYS_openat : SYS_read,
                .instruction_pointer=capture ? abi.capture_gate : abi.watch_return};
            uint32_t value;
            assert(!md_seccomp_program_eval(&routed,&call,&value) && value==SECCOMP_RET_ALLOW);
            call.instruction_pointer+=4;
            assert(!md_seccomp_program_eval(&routed,&call,&value) && value==SECCOMP_RET_ALLOW);
            call.instruction_pointer=0x3004;
            assert(!md_seccomp_program_eval(&routed,&call,&value) && value==SECCOMP_RET_KILL_THREAD);
        }
        struct seccomp_data wrong={.arch=AUDIT_ARCH_AARCH64,.nr=SYS_read,.instruction_pointer=abi.capture_gate};
        uint32_t value;
        assert(!md_seccomp_program_eval(&routed,&wrong,&value) && value==SECCOMP_RET_ALLOW);
        md_seccomp_policy_release(policy);
    }
    abi=saved;
    puts("PASS service gate admission: Base, resident and fallback retain shared service admission before explicit/implicit guest denials");
}
static void selective_policy_admission(void) {
    struct thread *saved=threads;
    struct thread peer={.pid=124,.tgid=123};
    struct thread t={.pid=123,.tgid=123,.next=&peer};
    threads=&t;
    const long calls[]={SYS_seccomp,SYS_prctl};
    for (unsigned i=0;i<2;++i) {
        t.execution.request=(struct seccomp_data){.nr=calls[i],
            .args={i ? PR_SET_SECCOMP : SECCOMP_SET_MODE_FILTER,i ? SECCOMP_MODE_FILTER : 0}};
        assert(filter_selectors_required(&t));
        peer.pid=0; assert(!filter_selectors_required(&t)); peer.pid=124;
        peer.tgid=124; assert(!filter_selectors_required(&t)); peer.tgid=123;
        if (!i) {
            t.execution.request.args[1]=SECCOMP_FILTER_FLAG_TSYNC;
            assert(!filter_selectors_required(&t));
            t.execution.request.args[1]|=SECCOMP_FILTER_FLAG_TSYNC_ESRCH;
            assert(!filter_selectors_required(&t));
        }
    }
    t.execution.request.nr=SYS_getpid;
    assert(!filter_selectors_required(&t));
    threads=saved;
    puts("PASS selector preflight: single-threaded/TSYNC policies stay selective; thread-local divergence prepares shared FD admission");
}
static void typed_selector_admission(void) {
    struct thread *saved=threads;
    struct thread t={.pid=123,.tgid=123,.born=1}; threads=&t;
    t.descriptors.selector=md_fd_selector_new(); assert(t.descriptors.selector);
    const unsigned required=(1U<<MD_FD_SELECTOR_PROC)|(1U<<MD_FD_SELECTOR_EPOLL_TARGET)|(1U<<MD_FD_SELECTOR_POLL);
    const struct user_pt_regs continuation={.pc=0x1004,.regs={[8]=SYS_seccomp}};
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) {
        if (!(required&(1U<<kind))) continue;
        /* Retain admission behind a busy owner, then acknowledge the exact
         * requested selector without running a task-affine syscall here. */
        task_action_releasing=1;
        assert(selector_prepare(&t,required,0,MD_TASK_CALL_SECCOMP,&continuation,filter_listener_selected)==1);
        task_action_releasing=0;
        assert(t.action && t.action->kind==kind && t.action->number==0
            && t.action->boundary==MD_TASK_CALL_SECCOMP && t.action->complete==filter_listener_selected);
        assert(!memcmp(&t.action->continuation,&continuation,sizeof(continuation)));
        task_action_discard(&t); retry_clear(&t,RETRY_TASK_ACTION);
        assert(!t.action && !md_fd_selector_mark(t.descriptors.selector,kind,0));
    }
    assert(!selector_prepare(&t,required,0,MD_TASK_CALL_SECCOMP,&continuation,filter_listener_selected));
    assert(!t.action && !md_fd_selector_has_mask(t.descriptors.selector,required,-1)
        && !md_fd_selector_has_mask(t.descriptors.selector,required,1));
    md_fd_selector_release(t.descriptors.selector); threads=saved;
    puts("PASS typed selector admission: exact descriptor, retained continuation, cancellation and no all-FD preparation");
}
static void repeated_selector_admission(void) {
    const struct md_fd_filter_gates internal={.raw=0x1004,.watch=0x1104,
        .task=0x1204,.native=0x1304,.adapter=0x1404};
    for (unsigned kind=0;kind<MD_FD_SELECTOR_KINDS;++kind) for (unsigned all=0;all<2;++all) {
        struct md_fd_filter_program selector;
        assert(!md_fd_filter_build(kind,all ? -1 : 13,&internal,&selector));
        struct sock_filter code[2][512];
        struct sock_fprog previous={selector.count,selector.code};
        for (unsigned level=0;level<4;++level) {
            struct md_seccomp_policy *policy=NULL;
            assert(!md_seccomp_policy_capture(NULL,&previous,&policy));
            uintptr_t first=UINT64_C(0x123400000000)+level*0x10000;
            struct md_seccomp_gate gate={first,first+0x1000,-1,SECCOMP_RET_ALLOW};
            struct md_seccomp_route route=filter_service_route(&gate,1,0);
            int count=md_seccomp_policy_route(policy,NULL,0,MD_INTERCEPT_TASK,code[level%2],512,&route);
            assert(count>0 && (!level || count<=previous.len+6));
            struct sock_fprog current={count,code[level%2]};
            const uintptr_t sites[]={0x1004,0x2004,first-4,first,first+4,first+0x1000};
            for (unsigned nr=0;nr<=512;++nr) for (unsigned site=0;site<sizeof(sites)/sizeof(*sites);++site)
                for (unsigned fd=12;fd<=13;++fd) {
                    struct seccomp_data call={.nr=nr,.arch=AUDIT_ARCH_AARCH64,
                        .instruction_pointer=sites[site],.args={fd,fd,fd,fd,fd,fd}};
                    uint32_t original,result;
                    assert(!md_seccomp_program_eval(&previous,&call,&original));
                    if (sites[site]>=first && sites[site]<first+0x1000) original=SECCOMP_RET_ALLOW;
                    assert(!md_seccomp_program_eval(&current,&call,&result) && result==original);
                }
            md_seccomp_policy_release(policy); previous=current;
        }
    }
    puts("PASS selector policy composition: four admissions add only service ranges and preserve original FD decisions");
}
static void checkpoint_admission(void) {
    struct md_launch_entry saved=launch_entry;
    for (unsigned resident=0;resident<2;++resident) {
    struct thread t={.pid=123,.memory=md_memory_new()}; assert(t.memory);
    assert(checkpoint_restricted(t.pid));
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    assert(!checkpoint_restricted(t.pid));
    t.seccomp.guest_filter_count=1; assert(checkpoint_restricted(t.pid));
    struct md_svc_registry *r=md_svc_registry_new(0x1000000,0x4000,0x5000); assert(r);
    uint64_t image=r->image;
    if (resident) assert(!md_memory_svc_set(t.memory,r));
    else md_svc_registry_free(r);
    assert(checkpoint_restricted(t.pid));
    struct sock_filter allow[]={BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={1,allow};
    struct md_seccomp_policy *parent=NULL,*child=NULL,*grandchild=NULL;
    assert(!md_seccomp_policy_capture(NULL,&program,&parent));
    t.seccomp.policy=parent; assert(checkpoint_restricted(t.pid));
    struct md_seccomp_gate gates[FILTER_SERVICE_GATES];
    filter_service_gates(gates);
    assert(!md_seccomp_policy_bind_entry(parent,resident ? image : 0,gates,FILTER_SERVICE_GATES));
    t.execution.request.nr=SYS_openat;
    for (unsigned host=0;host<2;++host) {
        launch_entry=entry_admission(host ? SECCOMP_MODE_FILTER : SECCOMP_MODE_DISABLED,1,1);
        t.signals.host=host; assert(!checkpoint_restricted(t.pid));
        assert(!buffer_result_needs_replay(&t,0));
    }
    assert(!md_seccomp_policy_capture(parent,&program,&child));
    t.seccomp.policy=child; assert(checkpoint_restricted(t.pid));
    assert(buffer_result_needs_replay(&t,0));
    assert(!md_seccomp_policy_bind_entry(child,resident ? image+1 : 0,gates,FILTER_SERVICE_GATES));
    assert(!checkpoint_restricted(t.pid));
    assert(!buffer_result_needs_replay(&t,0));
    assert(!md_seccomp_policy_capture(child,&program,&grandchild));
    ++gates[0].first;
    assert(!md_seccomp_policy_bind_entry(grandchild,resident ? image : 0,gates,FILTER_SERVICE_GATES));
    t.seccomp.policy=grandchild;
    assert(!!md_seccomp_policy_entry_compatible(t.seccomp.policy,image)==resident && checkpoint_restricted(t.pid));
    assert(buffer_result_needs_replay(&t,0));
    md_seccomp_policy_release(grandchild); md_seccomp_policy_release(child); md_seccomp_policy_release(parent);
    md_memory_release(t.memory); thread_index[t.pid%THREAD_BUCKETS]=NULL;
    }
    launch_entry=saved;
    puts("PASS checkpoint and FD admission: stable service gates, changed and unbound chains");
}
static unsigned checkpoint_trace_calls,checkpoint_op,checkpoint_broker_resumes;
static int checkpoint_broker_observation;
void __real_md_broker_resumed(struct md_namespace_broker *,pid_t);
void __wrap_md_broker_resumed(struct md_namespace_broker *owner,pid_t pid) {
    if (checkpoint_broker_observation) {
        assert(pid==123); ++checkpoint_broker_resumes;
    }
    __real_md_broker_resumed(owner,pid);
}
static long checkpoint_barrier_trace(int request,pid_t pid,void *address,void *data) {
    assert(pid==123); ++checkpoint_trace_calls;
    if (request==PTRACE_GET_SYSCALL_INFO) {
        struct ptrace_syscall_info *info=data;
        *info=(struct ptrace_syscall_info){.op=checkpoint_op,.instruction_pointer=0x1204};
    } else if (request==PTRACE_GETREGSET) {
        assert((uintptr_t)address==NT_PRSTATUS);
        struct iovec *io=data;
        *(struct user_pt_regs *)io->iov_base=md_task_registers_entry(0x1204,0x8000,0);
    } else assert(request==PTRACE_SETREGSET || request==PTRACE_SYSCALL || request==PTRACE_SYSEMU
        || request==PTRACE_INTERRUPT || request==PTRACE_CONT);
    return 0;
}
static void checkpoint_quiescence(void) {
    checkpoint_broker_observation=1;
    struct thread t={.pid=123,.seccomp.guest_filter_count=1};
    thread_index[t.pid%THREAD_BUCKETS]=&t;
    struct md_task_checkpoints saved=checkpoints;
    checkpoints=(struct md_task_checkpoints){.trace=checkpoint_barrier_trace,
        .resumed=checkpoint_resumed,.restricted=checkpoint_restricted,
        .marker=checkpoint_marker,.begin=0x1000,.end=0x2000};
    struct memory_execution memory={0}; struct mapping_owner mapping={0}; struct task_action action={0};
    struct retained_memory robust={0}; struct retained_retirement retirement={0};
    for (unsigned mode=1;mode<7;++mode) for (unsigned stage=0;stage<3;++stage)
            for (unsigned borrowed=0;borrowed<2;++borrowed) {
        struct user_pt_regs r=md_task_registers_entry(0x1200,0x8000,0);
        t.kernel_stopped=1;
        assert(set_registers(t.pid,&r) && !native_trace(PTRACE_CONT,t.pid,NULL,NULL));
        assert(!t.kernel_stopped && t.kernel_resume==PTRACE_SYSEMU);
        int status=(SIGTRAP|0x80)<<8|0x7f;
        for (unsigned i=0;i<stage;++i) {
            checkpoint_op=i==1 ? PTRACE_SYSCALL_INFO_EXIT : PTRACE_SYSCALL_INFO_ENTRY;
            assert(checkpoint_event(t.pid,&status)==1);
            assert(t.kernel_resume==(i==2 ? PTRACE_SYSEMU : PTRACE_SYSCALL));
        }
        checkpoint_op=stage==1 ? PTRACE_SYSCALL_INFO_EXIT : PTRACE_SYSCALL_INFO_ENTRY;
        struct md_task_quiesce **barrier;
        if (mode==1) { memory_execution=&memory; barrier=&memory_barrier; }
        else if (mode==2) { mapping_execution=&mapping; barrier=&mapping_barrier; }
        else if (mode==3) { task_action_execution=&action; barrier=&task_action_barrier; }
        else if (mode==4) { policy_installer=&t; barrier=&policy_barrier; }
        else if (mode==5) { retained_creation=&robust; barrier=&retained_barrier; }
        else { retained_retirement=&retirement; barrier=&retained_barrier; }
        *barrier=md_task_quiesce_new(no_trace); assert(*barrier);
        assert(!md_task_quiesce_add(*barrier,t.pid,borrowed,PTRACE_CONT));
        unsigned before=checkpoint_trace_calls,resumes=checkpoint_broker_resumes;
        t.kernel_stopped=1;
        if (borrowed) {
            struct md_task_quiesce_stop boundary;
            assert(!md_task_quiesce_borrow(*barrier,t.pid,&boundary));
            assert(checkpoint_event(t.pid,&status)==1 && checkpoint_trace_calls>before);
            assert(checkpoint_broker_resumes==resumes+1);
            assert(!t.kernel_stopped);
            assert(t.kernel_resume==(stage==2 ? PTRACE_SYSEMU : PTRACE_SYSCALL));
            assert(!md_task_quiesce_return(*barrier,t.pid));
        } else {
            assert(checkpoint_event(t.pid,&status)==CHECKPOINT_PARKED && checkpoint_trace_calls==before);
            assert(checkpoint_broker_resumes==resumes);
            assert(t.kernel_stopped);
            assert(!md_task_quiesce_event(*barrier,0,t.pid,status,NULL));
        }
        assert(md_task_quiesce_ready(*barrier) && !md_task_quiesce_release(*barrier));
        memory_execution=NULL; mapping_execution=NULL; task_action_execution=NULL;
        policy_installer=NULL; retained_creation=NULL; retained_retirement=NULL;
        if (!borrowed) {
            assert(md_task_quiesce_take(*barrier,&status,NULL)==t.pid);
            assert(checkpoint_event(t.pid,&status)==1 && checkpoint_trace_calls>before);
            assert(checkpoint_broker_resumes==resumes+1);
            assert(!t.kernel_stopped);
            assert(t.kernel_resume==(stage==2 ? PTRACE_SYSEMU : PTRACE_SYSCALL));
        }
        assert(!md_task_quiesce_take(*barrier,&status,NULL));
        md_task_quiesce_destroy(*barrier); *barrier=NULL;
        md_task_checkpoints_clear(&checkpoints);
    }
    for (unsigned stage=0;stage<3;++stage) for (unsigned borrowed=0;borrowed<2;++borrowed) {
        struct user_pt_regs r=md_task_registers_entry(0x1200,0x8000,0);
        assert(set_registers(t.pid,&r) && !native_trace(PTRACE_CONT,t.pid,NULL,NULL));
        int status=(SIGTRAP|0x80)<<8|0x7f;
        for (unsigned i=0;i<stage;++i) {
            checkpoint_op=i==1 ? PTRACE_SYSCALL_INFO_EXIT : PTRACE_SYSCALL_INFO_ENTRY;
            assert(checkpoint_event(t.pid,&status)==1);
        }
        struct md_task_quiesce *barrier=md_task_quiesce_new(quiesce_trace); assert(barrier);
        assert(!quiesce_task_add(barrier,&t,0) && !md_task_quiesce_stop(barrier));
        status=(PTRACE_EVENT_STOP<<16)|(SIGTRAP<<8)|0x7f;
        assert(!md_task_quiesce_event(barrier,0,t.pid,status,NULL));
        t.kernel_stopped=1;
        if (borrowed) {
            struct md_task_quiesce_stop boundary;
            assert(!md_task_quiesce_borrow(barrier,t.pid,&boundary));
            assert(boundary.kind==MD_TASK_QUIESCE_SYNTHETIC);
            checkpoint_op=PTRACE_SYSCALL_INFO_NONE;
            assert(!md_task_checkpoint_suspend(&checkpoints,t.pid));
            assert(!native_trace(PTRACE_SYSCALL,t.pid,NULL,NULL));
            assert(set_registers(t.pid,&r));
            md_task_checkpoint_restore(&checkpoints,t.pid);
            assert(!md_task_quiesce_return(barrier,t.pid));
            t.kernel_stopped=1;
        }
        assert(!md_task_quiesce_release(barrier) && !t.kernel_stopped);
        assert(t.kernel_resume==(stage==0 ? PTRACE_SYSEMU : PTRACE_SYSCALL));
        status=(SIGTRAP|0x80)<<8|0x7f;
        checkpoint_op=stage==1 ? PTRACE_SYSCALL_INFO_EXIT : PTRACE_SYSCALL_INFO_ENTRY;
        assert(checkpoint_event(t.pid,&status)==1);
        assert(t.kernel_resume==(stage==2 ? PTRACE_SYSEMU : PTRACE_SYSCALL));
        md_task_quiesce_destroy(barrier);
        md_task_checkpoints_clear(&checkpoints);
    }
    checkpoint_broker_observation=0;
    checkpoints=saved; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    puts("PASS checkpoint quiescence: all barriers replay once, resumed channels wake, borrowed helpers progress");
}
static struct seccomp_notif admission_request(void) {
    assert(!md_event_wait_fd(listener,POLLIN,md_event_now()+3000000000LL));
    struct seccomp_notif q={0};
    assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&q));
    return q;
}
static int notification_stop(pid_t pid) {
    int status;
    /* EVENT_WAIT: a real notification cancellation; the suite alarm bounds failure. */
    assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
    assert((unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP);
    return status;
}
static void signal_query_fallback(void) {
    char temporary[]="signal-query-XXXXXX";
    assert(mkdtemp(temporary));
    pid_t owner=fork(); assert(owner>=0);
    if (!owner) {
        alarm(30);
        int pair[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
        uint64_t output=0;
        pid_t parent=getpid(),child=fork(); assert(child>=0);
        if (!child) {
            assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
            close(pair[0]);
            struct md_interception_abi selector={.host_policy=1};
            struct sock_filter code[MD_SIGNAL_QUERY_INSTRUCTIONS+1];
            unsigned n=md_signal_query_program(&selector,SECCOMP_RET_USER_NOTIF,code);
            code[n++]=(struct sock_filter)BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
            struct sock_fprog program={n,code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
            assert(fd>=0 && md_fs_send_fds(pair[1],"l",1,&fd,1)==1);
            close(fd);
            char go; assert(read(pair[1],&go,1)==1);
            syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&output,sizeof(output));
            _exit(91);
        }
        close(pair[1]);
        receive_test_listener(pair[0]);
        assert(!ptrace(PTRACE_SEIZE,child,NULL,(void *)(uintptr_t)PTRACE_O_EXITKILL));
        /* This listener carries one native mask query. Reject its SEND in
         * both owners; RECV, token validation and cancellation stay real. */
        struct sock_filter reject[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_ioctl,0,5),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(unsigned)listener,0,3),
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_IOCTL_NOTIF_SEND,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EINVAL),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
        struct sock_fprog policy={sizeof(reject)/sizeof(*reject),reject};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) && !syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&policy));
        char store[PATH_MAX],endpoint[80]; assert(realpath(temporary,store));
        assert(strlcat(store,"/store",sizeof(store))<sizeof(store));
        struct md_inode_store *inodes=NULL;
        assert(!md_inode_store_open(store,1,&inodes)); md_inode_store_close(inodes);
        snprintf(endpoint,sizeof(endpoint),"md-signal-query-%d",parent);
        tasks=md_task_registry_create(); assert(tasks);
        assert(!md_fs_worker_start(store,endpoint,NULL,tasks,NULL,NULL,&filesystem));
        struct thread *t=initial_thread(child);
        t->ready=t->signals.host=1;
        assert(!md_resources_init(&t->resources,md_fs_worker_mounts(filesystem)));
        assert(!md_task_registry_publish(tasks,child,child,&t->identity,&t->resources));
        broker=md_broker_create(filesystem,0,delegated_notification); assert(broker);
        assert(!md_broker_task(broker,child,MD_BROKER_READ,0,0,NULL,1));
        signal_query_publish(t); assert(t->signals.native_query);
        md_broker_listen(broker,listener);
        assert(write(pair[0],"q",1)==1);
        /* EVENT_WAIT: the worker must delegate the live query, not exit or
         * acknowledge it. The owner alarm bounds a lost handoff. */
        while (t->phase==IDLE) {
            assert(!md_event_wait_fd(md_fs_worker_fd(filesystem),POLLIN,md_event_now()+3000000000LL));
            assert(!md_fs_worker_dispatch(filesystem) && !md_fs_worker_error(filesystem));
        }
        assert(t->phase==DELEGATE_CANCEL && t->interrupt_pending);
        struct seccomp_notif q=t->notification;
        assert(q.pid==(unsigned)child && q.data.nr==SYS_rt_sigprocmask && q.data.args[0]==SIG_SETMASK
            && !q.data.args[1] && q.data.args[2]==(uintptr_t)&output && q.data.args[3]==sizeof(output));
        notification_stop(child);
        notification_interrupted(t);
        assert(t->phase==IDLE);
        close(pair[0]); cleanup(); _exit(0);
    }
    int status; assert(waitpid(owner,&status,0)==owner);
    assert(!md_private_tree_discard(AT_FDCWD,temporary));
    assert(WIFEXITED(status) && !WEXITSTATUS(status));
    puts("PASS signal query: missing CONTINUE delegates the original notification for cancellation");
}
static void notification_rejections(struct thread *t,const struct seccomp_notif *q) {
    assert(!fflush(NULL));
    for (unsigned mismatch=0;mismatch<11;++mismatch) {
        int output[2]; assert(!pipe2(output,O_CLOEXEC));
        pid_t reporter=fork(); assert(reporter>=0);
        if (!reporter) {
            close(output[0]); assert(dup2(output[1],STDERR_FILENO)==STDERR_FILENO); close(output[1]);
            struct md_broker_completion result={.call=q->data,.notification_id=q->id,
                .opened={.fd=-1}};
            t->broker_completion=&result;
            if (mismatch<6) ++result.call.args[mismatch];
            else if (mismatch==6) ++result.call.nr;
            else if (mismatch==7) result.call.arch^=1;
            else if (mismatch==8) result.call.instruction_pointer+=4;
            else if (mismatch==9) t->phase=DISPATCHING;
            else completed_notification(t->pid,&result);
            handle_notification(q);
            _exit(93);
        }
        close(output[1]);
        char report[4096]; size_t size=0; ssize_t count;
        while ((count=read(output[0],report+size,sizeof(report)-1-size))>0) {
            size+=(size_t)count; assert(size<sizeof(report)-1);
        }
        assert(!count); report[size]=0; close(output[0]);
        int status; assert(waitpid(reporter,&status,0)==reporter);
        assert(WIFEXITED(status) && WEXITSTATUS(status)==125);
        assert(strstr(report,"notification conflict reason=") && strstr(report,"completion id=")
            && strstr(report," origin=") && strstr(report," args=[") && strstr(report,"supervisor failure"));
        assert(strstr(report,mismatch==10 ? "duplicate-completion" : "completed-notification-reentry"));
        assert(!md_notification_validate(listener,q->id));
    }
}
static void pass_test_listener(int channel,int fd) {
    assert(fd>=0 && md_fs_send_fds(channel,"l",1,&fd,1)==1);
    close(fd);
    char go; assert(read(channel,&go,1)==1 && go=='x');
}
static void completed_notification_orders(unsigned order,int descriptor) {
    adoption_calls=0; adoption_error=0;
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t parent=getpid(),pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
        close(channel[0]);
        struct sock_filter code[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_openat,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog program={sizeof(code)/sizeof(*code),code};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
        pass_test_listener(channel[1],fd);
        /* One call only. The supervisor chooses the order of its kernel
         * restarts and worker callback; no scheduling sleep or stress luck. */
        errno=0;
        assert(syscall(SYS_openat,AT_FDCWD,"/dev/zero",O_RDONLY|O_CLOEXEC,0,0,0)==-1);
        _exit(errno!=(descriptor ? EINTR : EOPNOTSUPP));
    }
    close(channel[1]); receive_test_listener(channel[0]);
    assert(!ptrace(PTRACE_SEIZE,pid,NULL,(void *)(uintptr_t)PTRACE_O_EXITKILL));
    assert(write(channel[0],"x",1)==1);
    struct seccomp_notif first=admission_request(),q=first;
    struct thread t={.pid=pid,.tgid=pid,.born=1,.phase=IDLE,.memory=md_memory_new()};
    thread_index[pid%THREAD_BUCKETS]=&t;
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,4096,0,0));
    if (!order && descriptor) notification_rejections(&t,&q);
    struct md_broker_completion result={.call=first.data,.notification_id=first.id,
        .notification_live=!order,.result={.error=descriptor ? 0 : -EOPNOTSUPP},
        .opened={.fd=descriptor ? open("/dev/zero",O_RDONLY|O_CLOEXEC) : -1}};
    assert(!descriptor || result.opened.fd>=0);
    int status=0;
    if (order) {
        if (order==5) delegate_begin(&t,&q);
        else assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
        status=notification_stop(pid);
        assert(md_notification_validate(listener,first.id)==-ENOENT);
        assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
        q=admission_request();
        assert(q.id!=first.id && md_notification_same_call(&q.data,&first.data));
        if (order==5) {
            /* Rebind the exact cancelled admission before its pending stop
             * is consumed; the completed result still belongs to first. */
            handle_notification(&q);
            assert(t.phase==DELEGATE_CANCEL && t.notification.id==q.id);
            assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
        } else if (order>=2) {
            if (order==3) export_begin(&t,&q);
            else delegate_begin(&t,&q);
            if (order==4) {
                status=notification_stop(pid);
                notification_interrupted(&t);
                assert(t.phase==IDLE);
            }
        }
    }
    completed_notification(pid,&result);
    assert(result.opened.fd==-1 && t.broker_completion);
    if (order==1) handle_notification(&q);
    if (order!=4) status=notification_stop(pid);
    struct rusage usage={0};
    assert(completed_notification_event(&t,status,&usage)==descriptor);
    assert(!t.broker_completion && adoption_calls==descriptor);
    assert(!completed_notification_event(&t,status,&usage));
    assert(adoption_calls==descriptor);
    struct user_pt_regs regs; assert(registers(pid,&regs));
    if (descriptor) {
        assert(t.phase==DISPATCHING && t.broker_event.held && t.fs.call && adopted.fd>=0);
        char byte=1; assert(read(adopted.fd,&byte,1)==1 && !byte);
        md_fs_buffer_open_release(&adopted); t.fs.call=NULL;
        /* FD installation has its own result-custody suite. End this fixture
         * at the proven single adoption without executing its fake adapter. */
        regs=t.execution.registers; regs.regs[0]=-EINTR; assert(set_registers(pid,&regs));
    } else assert(t.phase==IDLE && (long)regs.regs[0]==-EOPNOTSUPP);
    assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!md_buffer_release(&t.fs.buffer)); md_memory_release(t.memory);
    thread_index[pid%THREAD_BUCKETS]=NULL;
    close(channel[0]); close(listener); listener=-1;
}
static int notification_bind_dispatch(uint64_t *saved,void *unused) {
    (void)unused;
    assert(saved[8]==SYS_openat);
    assert(md_guest_buffer_admit(MD_ENTRY_BIND)==-EAGAIN);
    return 0;
}
static void completed_notification_bind(unsigned order,int descriptor) {
    /* 0/1: retained result, without/with private interruption. 2/3: pending
     * delegation/export. 4/5 and 6/7: interrupt those admissions inside the
     * entry before/after completion; both use the production resume owner. */
    extern char md_guest_buffer_admitted[];
    tasks=md_task_registry_create(); assert(tasks);
    debugger=md_debugger_create(&(struct md_debugger_host){0}); assert(debugger);
    uintptr_t previous_admit=abi.buffer_admit;
    abi.buffer_admit=(uintptr_t)md_guest_buffer_admitted;
    size_t frame_bytes=MD_SVC_POOL_SIZE+MD_SVC_PAYLOAD_SIZE;
    void *frames=mmap((void *)MD_SVC_POOL_BASE,frame_bytes,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(frames==(void *)MD_SVC_POOL_BASE);
    /* The branch needs a nearby aligned pool, not two fixed addresses
     * which can collide with the randomized heap of a static executable. */
    size_t code_bytes=2*MD_SVC_CODE_BYTES;
    uint32_t *code=mmap(NULL,code_bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(code!=MAP_FAILED);
    void *pool=(void *)(((uintptr_t)code+MD_SVC_CODE_BYTES)&~(uintptr_t)(MD_SVC_CODE_BYTES-1));
    code[0]=0xd2800008|(SYS_openat<<5); code[1]=0xd4000001; code[2]=0xd65f03c0;
    __builtin___clear_cache((char *)code,(char *)(code+3));
    assert(!mprotect(code,code_bytes,PROT_READ|PROT_EXEC));
    int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    pid_t parent=getpid(),pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
        close(channel[0]);
        struct sock_filter filter[]={
            BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_openat,1,0),
            BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_gettid,0,1),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
        };
        struct sock_fprog program={sizeof(filter)/sizeof(*filter),filter};
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
        pass_test_listener(channel[1],fd);
        long (*call)(long,const char *,long,long,long,long)=(void *)code;
        assert(call(AT_FDCWD,"/dev/zero",O_RDONLY|O_CLOEXEC,0,0,0)
            ==(descriptor ? -EINTR : -EOPNOTSUPP));
        for (unsigned i=0;i<MD_SVC_SLOT_COUNT;++i)
            assert(!*(uint64_t *)((char *)frames+i*MD_SVC_SLOT_SIZE));
        _exit(0);
    }
    close(channel[1]); receive_test_listener(channel[0]);
    assert(!ptrace(PTRACE_SEIZE,pid,NULL,(void *)(uintptr_t)PTRACE_O_EXITKILL));
    assert(write(channel[0],"x",1)==1);
    struct seccomp_notif first=admission_request();
    assert(first.data.instruction_pointer==(uintptr_t)(code+2));
    struct thread t={.pid=pid,.tgid=pid,.born=1,.ready=1,.entered=1,.phase=IDLE,.memory=md_memory_new()};
    thread_index[pid%THREAD_BUCKETS]=&t;
    if (order>=2) {
        if (order&1) export_begin(&t,&first);
        else delegate_begin(&t,&first);
    } else assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
    notification_stop(pid);
    struct user_pt_regs original;
    assert(registers(pid,&original));
    assert(t.memory && !md_memory_buffers_prepare(t.memory,1,4096,0,0));
    struct md_svc_registry *r=md_svc_registry_new((uintptr_t)frames,(uintptr_t)notification_bind_dispatch,
        (uintptr_t)md_svc_signal_checkpoint);
    assert(r && !md_memory_svc_set(t.memory,r) && !md_svc_registry_pool(r,(uintptr_t)pool));
    assert(md_svc_registry_direct(r,pid,-1,(uintptr_t)(code+1),SYS_openat)==1);
    struct md_broker_completion result={.call=first.data,.notification_id=first.id,
        .result={.error=descriptor ? 0 : -EOPNOTSUPP},
        .opened={.fd=descriptor ? open("/dev/zero",O_RDONLY|O_CLOEXEC) : -1}};
    assert(!descriptor || result.opened.fd>=0);
    adoption_calls=0; adoption_error=0;
    if (order<2 || order>=6) completed_notification(pid,&result);
    assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
    struct seccomp_notif bind=admission_request();
    assert(bind.data.nr==SYS_gettid && bind.data.args[0]==MD_ENTRY_BIND);
    if (order==1 || order>=4) {
        assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
        int status=notification_stop(pid);
        struct user_pt_regs before,after; assert(registers(pid,&before));
        assert(md_svc_registry_context(r,before.pc,before.sp));
        assert(!completed_notification_event(&t,status,NULL));
        assert(!!t.broker_completion==(order==1 || order>=6) && !adoption_calls && registers(pid,&after));
        assert(!memcmp(&before,&after,sizeof(before)));
        if (order>=4) {
            assert(notification_unexecuted(&t));
            assert(interrupted_operation(&t) && t.phase==IDLE && !t.signals.shielded);
        } else assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
        bind=admission_request();
        if (order==4 || order==5) completed_notification(pid,&result);
    }
    handle_notification(&bind);
    assert(!!t.broker_completion==(order<2 || order>=4) && !t.entry.buffer.pool && !adoption_calls);
    struct seccomp_notif retry=admission_request();
    assert(notification_same_call(&t,&first.data,&retry.data));
    handle_notification(&retry);
    if (order==2 || order==3) {
        completed_notification(pid,&result);
        assert(!ptrace(PTRACE_INTERRUPT,pid,NULL,NULL));
    }
    int status=notification_stop(pid);
    assert(completed_notification_event(&t,status,NULL)==descriptor);
    assert(!t.broker_completion && adoption_calls==descriptor);
    struct user_pt_regs returned; assert(registers(pid,&returned));
    if (descriptor) {
        assert(t.phase==DISPATCHING && t.fs.call && adopted.fd>=0);
        char byte=1; assert(read(adopted.fd,&byte,1)==1 && !byte);
        md_fs_buffer_open_release(&adopted); t.fs.call=NULL;
        returned=t.execution.registers; returned.regs[0]=-EINTR; assert(set_registers(pid,&returned));
    }
    assert(returned.sp==original.sp && returned.pc==first.data.instruction_pointer);
    assert(!memcmp(returned.regs+1,original.regs+1,30*sizeof(original.regs[0])));
    assert(returned.pstate==original.pstate);
    assert(!ptrace(PTRACE_CONT,pid,NULL,NULL));
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!md_buffer_release(&t.fs.buffer)); md_memory_release(t.memory);
    md_task_registry_destroy(tasks); tasks=NULL;
    md_debugger_destroy(debugger); debugger=NULL;
    thread_index[pid%THREAD_BUCKETS]=NULL;
    close(channel[0]); close(listener); listener=-1; abi.buffer_admit=previous_admit;
    assert(!munmap(code,code_bytes) && !munmap(frames,frame_bytes));
}
static void admission_quiescence(void) {
    extern char md_guest_buffer_admitted[];
    uintptr_t saved=abi.buffer_admit;
    abi.buffer_admit=(uintptr_t)md_guest_buffer_admitted;
    for (unsigned early=0;early<2;++early) {
        int channel[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
        pid_t parent=getpid(),pid=fork(); assert(pid>=0);
        if (!pid) {
            assert(!prctl(PR_SET_PDEATHSIG,SIGKILL) && getppid()==parent);
            close(channel[0]);
            struct sock_filter code[]={
                BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
                BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_gettid,0,1),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
                BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
            };
            struct sock_fprog program={sizeof(code)/sizeof(*code),code};
            assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
            int fd=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER,&program);
            assert(fd>=0);
            uint64_t mask=UINT64_MAX;
            assert(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,&mask,NULL,sizeof(mask)));
            pass_test_listener(channel[1],fd);
            assert(md_guest_buffer_admit(42)==-EINTR);
            fd=(int)md_guest_buffer_admit(43);
            if (fd==MD_FD_INBOX_REQUIRED)
                fd=(int)md_private_fd_receive(MD_GUEST_TASK_HELPER,MD_HELPER_FD_RECEIVER,43);
            char byte=1; assert(fd>=0 && read(fd,&byte,1)==1 && !byte);
            assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
            assert(!close(fd)); _exit(0);
        }
        close(channel[1]); receive_test_listener(channel[0]);
        assert(!ptrace(PTRACE_SEIZE,pid,NULL,(void *)(uintptr_t)PTRACE_O_EXITKILL));
        assert(write(channel[0],"x",1)==1);
        struct seccomp_notif q=admission_request();
        assert(q.pid==(unsigned)pid && q.data.instruction_pointer==abi.buffer_admit && q.data.args[0]==42);
        struct thread t={.pid=pid,.born=1,.ready=1,.phase=DISPATCHING};
        thread_index[pid%THREAD_BUCKETS]=&t;
        struct mapping_owner execution={0}; mapping_execution=&execution;
        mapping_barrier=md_task_quiesce_new(quiesce_trace); assert(mapping_barrier);
        assert(!md_task_quiesce_add(mapping_barrier,pid,0,PTRACE_CONT));
        if (early) { handle_notification(&q); assert(t.memory_op.notification); }
        assert(!md_task_quiesce_stop(mapping_barrier));
        if (!early) handle_notification(&q);
        assert(!t.memory_op.notification && !t.fs.admission_pending);
        int status;
        /* EVENT_WAIT: the real kernel interrupt; the suite alarm bounds failure. */
        assert(waitpid(pid,&status,0)==pid && WIFSTOPPED(status));
        assert((unsigned)status>>16==PTRACE_EVENT_STOP && WSTOPSIG(status)==SIGTRAP);
        assert(!md_task_quiesce_event(mapping_barrier,0,pid,status,NULL));
        assert(md_task_quiesce_ready(mapping_barrier));
        assert(!md_task_quiesce_release(mapping_barrier));
        q=admission_request();
        assert(q.data.args[0]==42 && q.data.instruction_pointer==abi.buffer_admit);
        struct seccomp_notif_resp reply={.id=q.id,.error=-EINTR};
        assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply));
        q=admission_request(); assert(q.data.args[0]==43);
        int source=open("/dev/zero",O_RDONLY|O_CLOEXEC); assert(source>=0);
        struct seccomp_notif_addfd add={.id=q.id,.srcfd=source,
            .flags=SECCOMP_ADDFD_FLAG_SEND,.newfd_flags=O_CLOEXEC};
        struct md_private_fd_delivery delivery={0};
        int split=0;
        int published=md_private_fd_publish(&delivery,&split,43,listener,add);
        if (md_private_fd_absent(published) && !split && !delivery.step) {
            reply=(struct seccomp_notif_resp){.id=q.id,.val=MD_FD_INBOX_REQUIRED};
            assert(!ioctl(listener,SECCOMP_IOCTL_NOTIF_SEND,&reply));
            q=admission_request();
            assert(q.pid==(unsigned)pid && q.data.instruction_pointer==abi.buffer_admit &&
                q.data.args[0]==MD_GUEST_TASK_HELPER && q.data.args[1]==MD_HELPER_FD_RECEIVER &&
                q.data.args[2]==43 && q.data.args[3]);
            add.id=q.id;
            published=md_private_fd_offer(&delivery,43,listener,add,pid,q.data.args[3],q.data.args[4]);
        }
        assert(published>=0 && !delivery.step);
        close(source);
        t.fs.admission_id=q.id; t.fs.admission_pending=1;
        buffer_admission_yield(&t); /* Expired publication cannot be replayed. */
        assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
        close(channel[0]); close(listener); listener=-1;
        md_task_quiesce_destroy(mapping_barrier); mapping_barrier=NULL; mapping_execution=NULL;
        thread_index[pid%THREAD_BUCKETS]=NULL;
    }
    abi.buffer_admit=saved;
    puts("PASS internal admission: shielded quiescence before/after notification, exact retry, EINTR and one FD publication");
}
static void relocated_service_sites(void) {
    const uintptr_t deltas[]={0,0xfffffec0,0xfffffffc,0x1fffffe40};
    for (unsigned host=0;host<2;++host) for (unsigned d=0;d<sizeof(deltas)/sizeof(*deltas);++d) {
        struct md_interception_abi original={.host_policy=host},relocated={.host_policy=host};
        uintptr_t sites[64],at=UINT64_C(0x2000000000);
        unsigned count=0;
#define SITE(field,adjust) \
        original.field=at; relocated.field=at+deltas[d]; sites[count++]=at+(adjust); at+=16;
#define CHECKPOINT(field,symbol) SITE(field,4)
        MD_CHECKPOINT_SITES(CHECKPOINT)
#undef CHECKPOINT
#define INBOX(name) SITE(inbox_##name,0)
        MD_INBOX_SITES(INBOX)
#undef INBOX
        SITE(raw_gate,0) SITE(watch_return,0) SITE(capture_gate,0)
        SITE(task_return,0) SITE(task_abort_return,0) SITE(buffer_admit,0)
        SITE(native_return,0) SITE(adapter_native_return,0)
#undef SITE
        struct md_interception_program first,second;
        md_interception_program_build(&original,&first);
        md_interception_program_build(&relocated,&second);
        struct sock_fprog a={first.count,first.code},b={second.count,second.code};
        for (unsigned site=0;site<count;++site) for (unsigned alias=0;alias<3;++alias)
        for (int nr=0;nr<=460;++nr) {
            struct seccomp_data call={.nr=nr,.arch=AUDIT_ARCH_AARCH64,.args={[3]=(uint64_t)-1}};
            call.instruction_pointer=sites[site]+(alias==1 ? 4 : alias==2 ? UINT64_C(3)<<32 : 0);
            uint32_t expected,actual;
            assert(!md_seccomp_program_eval(&a,&call,&expected));
            call.instruction_pointer+=deltas[d];
            assert(!md_seccomp_program_eval(&b,&call,&actual));
            assert(actual==expected);
        }
    }
    puts("PASS relocated service sites: full addresses across 4 GiB boundaries, syscall selectors and nonmatching aliases");
}
static void descriptor_command_selection(void) {
    const unsigned commands[]={FIOCLEX,FIONCLEX};
    struct md_interception_abi abi={.raw_gate=0x2000000040,.task_return=0x2000000080};
    struct md_interception_program program;
    for (unsigned host=0;host<2;++host) {
        abi.host_policy=host;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        for (unsigned command=0;command<2;++command) for (unsigned high=0;high<2;++high) {
            struct seccomp_data call={.nr=SYS_ioctl,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=0x1000,.args={17,commands[command]|((uint64_t)high<<32),~0UL}};
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_FD));
            assert(md_domain_native_call(&call));
            struct thread t={0};
            struct user_pt_regs regs={.regs={[8]=SYS_ioctl,[0]=17,[1]=call.args[1],[2]=call.args[2]}};
            struct seccomp_data request=syscall_description(&regs);
            assert(!domain_call(&t,&request,&regs,MD_INTERCEPT_FD));
        }
    }
    for (unsigned ordered=0;ordered<2;++ordered) {
        abi.range_fallback=ordered ? MD_INTERCEPTION_RANGE_MARK : 0;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        for (unsigned high=0;high<2;++high) for (unsigned site=0;site<3;++site) {
            struct seccomp_data call={.nr=SYS_fcntl,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=site==0 ? abi.raw_gate : site==1 ? abi.raw_gate+4
                    : abi.raw_gate+(UINT64_C(1)<<32),
                .args={17,F_GETFD|((uint64_t)high<<32),0}};
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            if (ordered && site) assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_FD));
            else assert(result==SECCOMP_RET_ALLOW);
            call.args[1]=F_GETFL;
            assert(!md_seccomp_program_eval(&filter,&call,&result) && result==SECCOMP_RET_ALLOW);
        }
    }
    puts("PASS descriptor command selection: unsigned commands, range flag ordering and native service reads");
}
static void file_lock_selection(void) {
    const unsigned commands[]={F_SETLK,F_SETLKW,F_OFD_SETLK,F_OFD_SETLKW};
    struct md_interception_abi abi={.raw_gate=0x2000000040};
    for (unsigned host=0;host<2;++host) {
        abi.host_policy=host;
        struct md_interception_program program;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        for (unsigned site=0;site<2;++site) for (unsigned i=0;i<4;++i) for (unsigned high=0;high<2;++high) {
            struct seccomp_data call={.nr=SYS_fcntl,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=site ? abi.raw_gate : 0x1000,
                .args={17,commands[i]|((uint64_t)high<<32),~0UL}};
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert(result==SECCOMP_RET_ALLOW);
            assert(md_domain_native_call(&call));
            /* Lock queries can return a PID; descriptor mutations retain
             * their publication owner instead of borrowing this fast path. */
            call.args[1]=F_GETLK|((uint64_t)high<<32);
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE));
            call.args[1]=F_DUPFD_CLOEXEC|((uint64_t)high<<32);
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_FD));
            call.nr=SYS_flock;
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert(result==SECCOMP_RET_ALLOW);
            assert(md_domain_native_call(&call));
        }
    }
    puts("PASS file lock selection: native POSIX/OFD locks and flock, retained query/mutation owners");
}
static void native_scalar_selection(void) {
    char name[16],wide_name[16];
    struct rlimit limit,wide_limit;
    const unsigned long high=1UL<<32;
    /* Native ABI controls: these commands consume an int, not a register. */
    assert(!syscall(SYS_prctl,PR_GET_NAME,name,0UL,0UL,0UL));
    assert(!syscall(SYS_prctl,PR_GET_NAME|high,wide_name,0UL,0UL,0UL));
    assert(!strcmp(name,wide_name));
    assert(!syscall(SYS_prlimit64,0UL,RLIMIT_STACK,NULL,&limit));
    assert(!syscall(SYS_prlimit64,high,RLIMIT_STACK,NULL,&wide_limit));
    assert(limit.rlim_cur==wide_limit.rlim_cur && limit.rlim_max==wide_limit.rlim_max);
    int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);
    assert(fd>=0);
    const long flags=syscall(SYS_fcntl,fd,F_GETFL,0UL);
    assert(flags>=0 && syscall(SYS_fcntl,fd,F_GETFL|high,0UL)==flags);
    assert(!close(fd));

    struct md_interception_abi abi={.raw_gate=0x2000000040};
    struct md_interception_program program;
    for (unsigned host=0;host<2;++host) {
        abi.host_policy=host;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        struct seccomp_data calls[]={
            {.nr=SYS_prctl,.args={PR_GET_NAME|high}},
            {.nr=SYS_prctl,.args={PR_SET_NAME|high}},
            {.nr=SYS_prctl,.args={MD_PR_SET_VMA|high}},
            {.nr=SYS_prlimit64,.args={high,RLIMIT_STACK}},
            {.nr=SYS_fcntl,.args={17,F_GETFL|high}},
            {.nr=SYS_fcntl,.args={17,F_SETFL|high}},
        };
        for (size_t i=0;i<sizeof(calls)/sizeof(*calls);++i) {
            struct seccomp_data *call=&calls[i];
            call->arch=AUDIT_ARCH_AARCH64;
            call->instruction_pointer=0x1000;
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,call,&result));
            assert(result==SECCOMP_RET_ALLOW && md_domain_native_call(call));
        }
        /* Logical resource overrides and pointer comparisons keep their width. */
        struct seccomp_data call={.nr=SYS_prlimit64,.arch=AUDIT_ARCH_AARCH64,
            .instruction_pointer=0x1000,.args={high,RLIMIT_NOFILE}};
        uint32_t result;
        assert(!md_seccomp_program_eval(&filter,&call,&result));
        assert(result==(SECCOMP_RET_TRACE|MD_INTERCEPT_IDENTITY));
        call.nr=SYS_sendto; call.args[4]=high;
        assert(!md_seccomp_program_eval(&filter,&call,&result));
        assert(result!=SECCOMP_RET_ALLOW);
    }
    puts("PASS native scalar selection: kernel int width, logical limit override and full pointer width");
}
static void file_effect_selection(void) {
    struct md_interception_abi abi={.raw_gate=0x2000000040};
    const long numbers[]={SYS_fchmod,SYS_fchmodat,SYS_fchmodat2,SYS_fchown,SYS_fchownat,
        SYS_utimensat,SYS_fsync,SYS_fdatasync,SYS_syncfs};
    for (unsigned host=0;host<2;++host) {
        abi.host_policy=host;
        struct md_interception_program program;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        for (unsigned n=0;n<sizeof(numbers)/sizeof(*numbers);++n) for (unsigned site=0;site<4;++site) {
            struct seccomp_data call={.nr=numbers[n],.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=site==0 ? abi.raw_gate : site==1 ? abi.raw_gate+4
                    : site==2 ? abi.raw_gate+(UINT64_C(1)<<32) : 0x1000};
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert(result==(site ? SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH : SECCOMP_RET_ALLOW));
        }
    }
    puts("PASS admitted file effects: exact native gate only; original calls retain filesystem policy");
}
static void retained_child_selection(void) {
    struct thread parent={.pid=123,.tgid=100},caller={.pid=101,.tgid=100};
    struct retained_memory retained={.ready=1,.retained.actor=456};
    unsigned bucket=456%RETAINED_ACTOR_BUCKETS;
    assert(!retained_actors[bucket] && !retained_memories);
    retained_insert(&retained_memories,&retained,RETAINED_ALL);
    retained_parent(&retained,&parent,0);
    retained_track_actor(&retained);
    struct private_child_selection selection={.caller=&caller};
    assert(!private_child_matches(&selection,456));
    selection.options=__WALL;
    assert(private_child_matches(&selection,456)==1);
    selection.options=__WCLONE;
    assert(private_child_matches(&selection,456)==1);
    selection.grouped=1;
    assert(!private_child_matches(&selection,456));
    selection.group=456;
    assert(private_child_matches(&selection,456)==1);
    selection.group=100;
    assert(!private_child_matches(&selection,456));
    selection.grouped=0; retained.parent_exit_signal=SIGCHLD;
    assert(!private_child_matches(&selection,456));
    selection.options=__WALL;
    assert(private_child_matches(&selection,456)==1);
    selection.options=0;
    assert(private_child_matches(&selection,456)==1);
    retained.parent_exit_signal=0;
    assert(!private_child_matches(&selection,456));
    selection.group=0; caller.tgid=200;
    assert(!private_child_matches(&selection,456));
    pid_t p,g; int signal;
    parent.terminal_stop=1;
    assert(!retained_child_identity(&retained,&p,&g,&signal));
    parent.terminal_stop=0; parent.resume_lost=1;
    assert(!retained_child_identity(&retained,&p,&g,&signal));
    parent.resume_lost=0; retained.ready=0;
    assert(!retained_child_identity(&retained,&p,&g,&signal));
    retained.ready=1;
    retained_detach(&parent);
    assert(!retained.parent);
    parent.pid=789; parent.tgid=789;
    assert(!retained_child_identity(&retained,&p,&g,&signal));
    retained_unregister(&retained,0);
    struct thread child={.pid=1000000000,.tgid=1000000000,.parent=100,.born=1};
    unsigned indexed=(unsigned)child.pid%THREAD_BUCKETS;
    struct thread *saved=thread_index[indexed];
    child.indexed=saved; thread_index[indexed]=&child;
    caller.tgid=100; selection.options=__WALL; selection.group=0;
    assert(private_child_matches(&selection,child.pid)==1);
    caller.tgid=200;
    assert(!private_child_matches(&selection,child.pid));
    caller.tgid=100; child.born=0;
    assert(!private_child_matches(&selection,child.pid));
    thread_index[indexed]=saved;
    puts("PASS retained child identity: native/adopted clone class, process group, parent lifetime and slot reuse");
}
static void descriptor_service_queries(void) {
#define QUERY(name,value) {SYS_##name,value},
    const struct { int number; unsigned command; } queries[]={MD_DESCRIPTOR_SERVICE_QUERIES(QUERY)};
#undef QUERY
    struct md_interception_abi abi={.raw_gate=0x2000000040,.task_return=0x2000000080};
    uintptr_t pc=abi.task_return;
#define INBOX(name) abi.inbox_##name=(pc+=16);
    MD_INBOX_SITES(INBOX)
#undef INBOX
#define INBOX(name) {abi.inbox_##name,SYS_##name},
    const struct { uintptr_t site; int nr; } inbox[]={MD_INBOX_SITES(INBOX)};
#undef INBOX
    for (unsigned host=0;host<2;++host) {
        abi.host_policy=host;
        struct md_interception_program program;
        md_interception_program_build(&abi,&program);
        struct sock_fprog filter={program.count,program.code};
        for (unsigned i=0;i<sizeof(inbox)/sizeof(*inbox);++i) {
            struct seccomp_data call={.nr=inbox[i].nr,.arch=AUDIT_ARCH_AARCH64,
                .args={17,SOL_SOCKET,SO_PEERCRED}};
            uint32_t result;
            for (unsigned j=0;j<sizeof(inbox)/sizeof(*inbox);++j) {
                call.instruction_pointer=inbox[j].site;
                assert(!md_seccomp_program_eval(&filter,&call,&result));
                assert((result==SECCOMP_RET_ALLOW)==(i==j));
            }
            call.instruction_pointer=0x1000;
            assert(!md_seccomp_program_eval(&filter,&call,&result) && result!=SECCOMP_RET_ALLOW);
        }
        for (unsigned i=0;i<sizeof(queries)/sizeof(*queries);++i)
            for (unsigned high=0;high<2;++high) for (unsigned site=0;site<4;++site) {
                struct seccomp_data call={.nr=queries[i].number,.arch=AUDIT_ARCH_AARCH64,
                    .instruction_pointer=site==0 ? abi.raw_gate : site==1 ? abi.raw_gate+4
                        : site==2 ? abi.raw_gate+(UINT64_C(1)<<32) : 0x1000,
                    .args={17,queries[i].command|((uint64_t)high<<32),~0UL}};
                uint32_t result;
                assert(!md_seccomp_program_eval(&filter,&call,&result));
                int native=!site || (queries[i].number==SYS_fcntl
                    && (queries[i].command==F_GETFD || queries[i].command==F_GETFL));
                assert((result==SECCOMP_RET_ALLOW)==native);
            }
        const int options[]={SO_DOMAIN,SO_TYPE,SO_COOKIE,SO_ERROR,SO_PEERCRED};
        for (unsigned i=0;i<sizeof(options)/sizeof(*options);++i)
            for (unsigned site=0;site<4;++site) for (unsigned level=0;level<2;++level)
                for (unsigned high=0;high<2;++high) {
                    uint64_t extra=(uint64_t)high<<32;
                    struct seccomp_data call={.nr=SYS_getsockopt,.arch=AUDIT_ARCH_AARCH64,
                        .instruction_pointer=site==0 ? abi.raw_gate : site==1 ? abi.raw_gate+4
                            : site==2 ? abi.raw_gate+(UINT64_C(1)<<32) : 0x1000,
                        .args={17,(level ? IPPROTO_IP : SOL_SOCKET)|extra,options[i]|extra}};
                    uint32_t result;
                    assert(!md_seccomp_program_eval(&filter,&call,&result));
                    int carrier=options[i]==SO_DOMAIN || options[i]==SO_TYPE || options[i]==SO_COOKIE;
                    uint32_t expected=site ? SECCOMP_RET_TRACE|MD_INTERCEPT_DISPATCH
                        : level || !carrier ? SECCOMP_RET_TRACE|MD_INTERCEPT_NATIVE : SECCOMP_RET_ALLOW;
                    assert(result==expected);
                }
        const struct { int nr; unsigned command; } mutations[]={
            {SYS_fcntl,F_SETFD},{SYS_fcntl,F_DUPFD},{SYS_fcntl,F_DUPFD_CLOEXEC},
            {SYS_ioctl,FIOCLEX},{SYS_ioctl,FIONCLEX},
            {SYS_ioctl,TCSETS},{SYS_ioctl,TCSETS2},{SYS_ioctl,FIONBIO}};
        for (unsigned i=0;i<sizeof(mutations)/sizeof(*mutations);++i) {
            struct seccomp_data call={.nr=mutations[i].nr,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=abi.raw_gate,.args={17,mutations[i].command,~0UL}};
            uint32_t result;
            assert(!md_seccomp_program_eval(&filter,&call,&result));
            assert((result&SECCOMP_RET_ACTION_FULL)==SECCOMP_RET_TRACE);
        }
    }
    puts("PASS descriptor service queries: exact native gate, command width, guest interception and mutation ownership");
}
static void signal_operation_masks(void) {
    for (unsigned how=SIG_BLOCK;how<=SIG_SETMASK;++how) for (unsigned blocked=0;blocked<2;++blocked) {
        struct md_signal_operation op;
        uint64_t scratch[32]={0},input=MD_SIGNAL_SYS_BIT|(UINT64_C(1)<<(SIGUSR2-1)),output=0;
        uint64_t native=UINT64_C(1)<<(SIGUSR1-1),before=native|(blocked ? MD_SIGNAL_SYS_BIT : 0),expected;
        int logical=(int)blocked;
        struct seccomp_data call={.nr=SYS_rt_sigprocmask,
            .args={how,(uintptr_t)&input,(uintptr_t)&output,8}};
        assert(!md_signal_view_update(before,how,input,&expected));
        assert(!md_signal_operation_begin(&op,&call,NULL,NULL,&logical,NULL,NULL,
            scratch,(uintptr_t)scratch,sizeof(scratch)));
        assert(op.copying && !op.invoking && op.transfer.address==(uintptr_t)&input);
        memcpy(op.transfer.data,&input,8);
        assert(!md_signal_operation_copy_done(&op,8));
        assert(op.invoking && !op.copying && op.effect.number==SYS_rt_sigprocmask);
        assert(*(uint64_t *)op.effect.value[1]==(input&~MD_SIGNAL_SYS_BIT));
        *(uint64_t *)op.effect.value[2]=native;
        assert(!md_signal_operation_effect_done(&op,0));
        assert(logical==!!(expected&MD_SIGNAL_SYS_BIT) && op.copying && op.transfer.writing);
        memcpy(&output,op.transfer.data,8);
        assert(output==before && md_signal_operation_copy_done(&op,8)==1 && !op.result);
        assert(!md_signal_operation_begin(&op,&call,NULL,NULL,&logical,NULL,NULL,
            scratch,(uintptr_t)scratch,sizeof(scratch)));
        assert(md_signal_operation_copy_done(&op,-EFAULT)==1 && op.result==-EFAULT && !op.invoking);
    }
    puts("PASS signal operation: transport-independent mask effects, logical state, output and failed input");
}
static void signal_descriptor_readiness(void) {
    const unsigned poll=(1U<<MD_FD_SELECTOR_EPOLL_TARGET)|(1U<<MD_FD_SELECTOR_POLL);
    for (int logical=0;logical<2;++logical) {
        struct md_signal_fd *file=md_signal_fd_new(logical);
        struct md_fd_object *object=md_signal_fd_object(file);
        assert(object);
        uint64_t masks[]={0,MD_SIGNAL_SYS_BIT,UINT64_C(1)<<(SIGUSR1-1)};
        for (unsigned i=0;i<sizeof(masks)/sizeof(*masks);++i) {
            md_signal_fd_update(file,masks[i]);
            assert(md_signal_fd_from_object(object)==file && md_signal_fd_mask(file)==masks[i]);
            assert(object->type->selectors==((1U<<MD_FD_SELECTOR_PROC)|(logical ? poll : 0)));
            assert(!!object->type->task_poll==logical && !!object->type->task_poll_epoch==logical);
        }
        md_fd_object_release(object);
    }
}
static void signal_immediate_waits(void) {
    uint64_t set=UINT64_C(1)<<(SIGUSR1-1),scratch[64];
    struct md_signal_fd *file=md_signal_fd_new(1); assert(file);
    md_signal_fd_update(file,set);
    for (unsigned vector=0;vector<2;++vector) for (unsigned empty=0;empty<2;++empty) {
        struct md_signal_operation op;
        struct signalfd_siginfo output[2]={0};
        struct iovec vectors[]={{output,17},{(char *)output+17,sizeof(output)-17}};
        struct seccomp_data call={.nr=vector ? SYS_readv : SYS_read,
            .args={12,vector ? (uintptr_t)vectors : (uintptr_t)output,vector ? 2 : sizeof(output)}};
        int blocked=0;
        assert(md_signal_operation_begin(&op,&call,NULL,NULL,&blocked,NULL,NULL,
            scratch,(uintptr_t)scratch,sizeof(scratch))==MD_SIGNAL_FD_ACQUIRE);
        assert(!md_signal_operation_descriptor_admit(&op,file));
        int state=0;
        if (vector) {
            assert(op.effect.number==SYS_fcntl && op.effect.value[1]==F_GETFL);
            assert(md_signal_operation_effect_done(&op,O_NONBLOCK)==MD_SIGNAL_FD_RELEASE);
            state=md_signal_operation_continue(&op);
            assert(!state && op.copying && !op.transfer.writing);
            memcpy(op.transfer.data,vectors,sizeof(vectors));
            state=md_signal_operation_copy_done(&op,sizeof(vectors));
        }
        assert(!state && op.invoking && op.effect.number==SYS_rt_sigtimedwait);
        assert(!op.wait_native && !op.wait_peer && !op.effect.flags);
        assert(*(uint64_t *)op.effect.value[0]==set);
        struct timespec *timeout=(void *)op.effect.value[2];
        assert(timeout && !timeout->tv_sec && !timeout->tv_nsec);
        if (!empty) {
            *(siginfo_t *)op.effect.value[1]=(siginfo_t){.si_signo=SIGUSR1,.si_code=SI_USER};
            state=md_signal_operation_effect_done(&op,SIGUSR1);
            if (!vector) {
                assert(state==MD_SIGNAL_FD_RELEASE);
                state=md_signal_operation_continue(&op);
            }
            while (!state && op.copying) {
                assert(op.transfer.writing);
                memcpy((void *)op.transfer.address,op.transfer.data,op.transfer.size);
                state=md_signal_operation_copy_done(&op,op.transfer.size);
            }
            assert(!state && op.invoking && !op.wait_native && !op.wait_peer);
            assert(output[0].ssi_signo==SIGUSR1 && !output[1].ssi_signo);
        }
        state=md_signal_operation_effect_done(&op,-EAGAIN);
        if (!vector && empty) {
            assert(!state && op.invoking && op.effect.number==SYS_fcntl && op.effect.value[1]==F_GETFL);
            assert(md_signal_operation_effect_done(&op,O_NONBLOCK)==MD_SIGNAL_FD_RELEASE);
            state=md_signal_operation_continue(&op);
        }
        assert(state==1);
        assert(op.result==(empty ? -EAGAIN : (long)sizeof(*output)));
        md_signal_operation_dispose(&op);
    }
    for (unsigned mode=0;mode<4;++mode) {
        struct md_signal_operation op;
        struct signalfd_siginfo output;
        struct seccomp_data call={.nr=SYS_read,.args={12,(uintptr_t)&output,sizeof(output)}};
        int blocked=0;
        md_signal_fd_update(file,mode==3 ? MD_SIGNAL_SYS_BIT : set);
        assert(md_signal_operation_begin(&op,&call,NULL,NULL,&blocked,NULL,NULL,
            scratch,(uintptr_t)scratch,sizeof(scratch))==MD_SIGNAL_FD_ACQUIRE);
        assert(!md_signal_operation_descriptor_admit(&op,file));
        if (mode==3) {
            assert(op.effect.number==SYS_fcntl && op.effect.value[1]==F_GETFL);
            assert(md_signal_operation_effect_done(&op,-EBADF)==MD_SIGNAL_FD_RELEASE);
            assert(md_signal_operation_continue(&op)==1 && op.result==-EBADF);
        } else {
            assert(op.effect.number==SYS_rt_sigtimedwait);
            int state=md_signal_operation_effect_done(&op,mode==1 ? -EINTR : -EAGAIN);
            if (mode==1) {
                assert(state==MD_SIGNAL_FD_RELEASE);
                assert(md_signal_operation_continue(&op)==1 && op.result==-EINTR);
            } else {
                assert(!state && op.effect.number==SYS_fcntl && op.effect.value[1]==F_GETFL);
                assert(md_signal_operation_effect_done(&op,mode==2 ? -EBADF : 0)==MD_SIGNAL_FD_RELEASE);
                state=md_signal_operation_continue(&op);
                if (mode==2) assert(state==1 && op.result==-EBADF);
                else assert(state==MD_SIGNAL_WAIT_RELEASE && op.wait_native);
            }
        }
        md_signal_operation_dispose(&op);
    }
    for (unsigned timed=0;timed<3;++timed) {
        struct md_signal_operation op;
        struct timespec timeout={.tv_nsec=timed==2};
        struct seccomp_data call={.nr=SYS_rt_sigtimedwait,
            .args={(uintptr_t)&set,0,timed ? (uintptr_t)&timeout : 0,8}};
        int blocked=0;
        assert(!md_signal_operation_begin(&op,&call,NULL,NULL,&blocked,NULL,NULL,
            scratch,(uintptr_t)scratch,sizeof(scratch)));
        memcpy(op.transfer.data,&set,8);
        int state=md_signal_operation_copy_done(&op,8);
        if (timed) {
            assert(!state && op.copying);
            memcpy(op.transfer.data,&timeout,sizeof(timeout));
            state=md_signal_operation_copy_done(&op,sizeof(timeout));
        }
        if (timed==1) {
            assert(!state && op.invoking && !op.wait_native && !op.wait_peer);
            assert(md_signal_operation_effect_done(&op,-EAGAIN)==1 && op.result==-EAGAIN);
        } else assert(state==MD_SIGNAL_WAIT_RELEASE && op.wait_native);
        md_signal_operation_dispose(&op);
    }
    md_fd_object_release(md_signal_fd_object(file));
    puts("PASS immediate signals: zero-time waits, nonblocking scalar/vector reads and partial results without parking");
}
static void signal_wait_selection(void) {
    struct md_interception_abi abi={.raw_gate=0x2000000040,.task_return=0x2000000080,
        .native_return=0x20000000c0,.adapter_native_return=0x2000000100};
    const uintptr_t sites[]={0x1000,abi.raw_gate,abi.task_return,abi.native_return,abi.adapter_native_return};
    struct md_interception_program program;
    for (unsigned host=0;host<2;++host) {
        abi.host_policy=host;
        for (unsigned input=0;input<3;++input) for (unsigned site=0;site<5;++site) {
            struct seccomp_data query={.nr=SYS_rt_sigprocmask,.arch=AUDIT_ARCH_AARCH64,
                .instruction_pointer=sites[site]};
            query.args[1]=input==2 ? UINT64_C(1)<<32 : input;
            uint32_t result;
            md_interception_program_build(&abi,&program);
            struct sock_fprog base={program.count,program.code};
            assert(!md_seccomp_program_eval(&base,&query,&result));
            assert((result==SECCOMP_RET_USER_NOTIF)==(host && !input && !site));
            query.arch=0;
            assert(!md_seccomp_program_eval(&base,&query,&result) && result==SECCOMP_RET_KILL_PROCESS);
            query.arch=AUDIT_ARCH_AARCH64;
            md_signal_program_build(&abi,&program);
            struct sock_fprog signals={program.count,program.code};
            assert(!md_seccomp_program_eval(&signals,&query,&result));
            assert(result==((site || (host && !input)) ? SECCOMP_RET_ALLOW
                : SECCOMP_RET_TRACE|MD_INTERCEPT_SIGNAL));
        }
    }
    abi.host_policy=0;
    for (unsigned resident=0;resident<2;++resident) for (unsigned blocked=0;blocked<2;++blocked) {
        struct md_entry_channel channel={0};
        uint64_t native=UINT64_C(1)<<(SIGUSR1-1),saved=UINT64_C(1)<<(SIGUSR2-1);
        struct thread t={.signals.host_blocked=blocked,.execution.mask=saved,.signals.host=1,
            .entry.execution=resident ? &channel : NULL,.signals.pending=md_signal_pending_new()};
        assert(t.signals.pending);
        assert(!signal_return_pending(&t));
        uint64_t logical=blocked ? MD_SIGNAL_SYS_BIT : 0;
        assert(signal_query_value(&t,SYS_rt_sigprocmask,native)==((resident ? native : saved)|logical));
        assert(signal_query_value(&t,SYS_rt_sigpending,native|saved|MD_SIGNAL_SYS_BIT)
            ==((resident ? native : 0)|saved));
        siginfo_t info={.si_signo=SIGSYS};
        assert(md_signal_pending_put(t.signals.pending,MD_SIGNAL_PRIVATE,&info)==1);
        assert(signal_return_pending(&t)==!blocked);
        assert(signal_query_value(&t,SYS_rt_sigpending,native|saved)==((resident ? native : 0)|saved|logical));
        md_signal_pending_clear(t.signals.pending,1);
        assert(md_signal_pending_put(t.signals.pending,MD_SIGNAL_SHARED,&info)==1);
        assert(signal_return_pending(&t)==!blocked);
        assert(signal_query_value(&t,SYS_rt_sigpending,0)==logical);
        t.signals.delivery.active=1; t.signals.delivery.mask=native|saved;
        assert(signal_query_value(&t,SYS_rt_sigprocmask,0)==(native|saved|logical));
        t.signals.host=0;
        assert(signal_query_value(&t,SYS_rt_sigpending,native|MD_SIGNAL_SYS_BIT)==(native|MD_SIGNAL_SYS_BIT));
        assert(signal_query_value(&t,SYS_rt_sigprocmask,saved|MD_SIGNAL_SYS_BIT)==(saved|MD_SIGNAL_SYS_BIT));
        md_signal_pending_release(t.signals.pending);
    }
    md_signal_program_build(&abi,&program);
    struct sock_fprog filter={program.count,program.code};
    struct md_seccomp_policy *policy=NULL;
    assert(!md_seccomp_policy_capture(NULL,&filter,&policy));
    const long calls[]={SYS_ppoll,SYS_pselect6,SYS_epoll_pwait,SYS_epoll_pwait2};
    const unsigned args[]={3,5,4,4};
    for (unsigned i=0;i<4;++i) for (unsigned high=0;high<2;++high) {
        struct seccomp_data call={.nr=calls[i],.instruction_pointer=0x1000};
        uint32_t result;
        assert(!md_seccomp_policy_eval(policy,&call,&result) && result==SECCOMP_RET_ALLOW);
        call.args[args[i]]=UINT64_C(1)<<(high ? 32 : 0);
        assert(!md_seccomp_policy_eval(policy,&call,&result) && result==(SECCOMP_RET_TRACE|MD_INTERCEPT_SIGNAL));
        call.instruction_pointer=abi.task_return;
        assert(!md_seccomp_policy_eval(policy,&call,&result) && result==SECCOMP_RET_ALLOW);
    }
    md_seccomp_policy_release(policy);
    struct md_signal_wait_view view={.saved=MD_SIGNAL_SYS_BIT|(UINT64_C(1)<<(SIGUSR1-1)),
        .temporary=UINT64_C(1)<<(SIGUSR2-1),.active=1};
    uint64_t saved=0;
    struct md_kernel_action action={0};
    uint64_t active=md_signal_view_enter(SIGSYS,&action,0,&view,&saved);
    assert(saved==view.saved && active==(view.temporary|MD_SIGNAL_SYS_BIT));
    struct md_signal_actions *actions=md_signal_actions_new(); assert(actions);
    const int signals[]={SIGALRM,SIGSYS};
    for (unsigned i=0;i<2;++i) for (unsigned defer=0;defer<2;++defer) {
        struct md_task_signal_control control;
        ucontext_t frame={0};
        uint64_t before=view.saved&~MD_SIGNAL_SYS_BIT,saved=0;
        memcpy(&frame.uc_sigmask,&before,sizeof(before));
        struct user_pt_regs regs={.regs={signals[i],0,(uintptr_t)&frame}};
        action=(struct md_kernel_action){.handler=0x1234,.flags=defer ? SA_NODEFER : 0,
            .mask=UINT64_C(1)<<(SIGTRAP-1)};
        int blocked=0;
        uint64_t expected=view.temporary|action.mask;
        if (!defer) expected|=UINT64_C(1)<<(signals[i]-1);
        unsigned char scratch[sizeof(struct md_task_copy_scratch)+sizeof(uint64_t)];
        assert(md_task_signal_wait_entry_begin(&control,no_trace,getpid(),&regs,0x1000,0x2000,
            actions,&blocked,&action,&view,scratch,(uintptr_t)scratch,sizeof(scratch))==1);
        memcpy(&saved,&frame.uc_sigmask,sizeof(saved));
        assert(!control.operation.result && !control.operation.copying && !control.operation.invoking
            && saved==view.saved && control.operation.previous_mask==view.saved
            && control.operation.next_mask==expected && blocked==!!(expected&MD_SIGNAL_SYS_BIT));
    }
    md_signal_actions_release(actions);
    puts("PASS signal wait selection: null/high pointers, service gates and distinct saved/active masks");
}
static void signal_descriptor_rollback(void) {
    assert(!loan_retirements && !task_action_calls);
    int previous=fd_ready; fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    struct thread t={.pid=123};
    t.resources.files=md_fd_origins_new(); assert(t.resources.files);
    struct signal_control *owner=calloc(1,sizeof(*owner)); assert(owner); t.signals.control=owner;
    assert(md_fd_order_begin(t.resources.files,&owner->files,NULL)==1);
    assert(!md_fd_order_start(&owner->files));
    owner->descriptor=md_signal_fd_object(md_signal_fd_new(1)); assert(owner->descriptor);
    assert(!md_fd_origins_prepare_object(t.resources.files,owner->descriptor,0,&owner->publication));
    assert(!loan_prepare_custody(&owner->publication,&owner->files,&owner->loan));
    owner->loan->number=17;
    signal_descriptor_selected(&t,-ENOMEM);
    assert(owner->retiring && owner->retire_error==-ENOMEM && !owner->loan && !owner->publication.table);
    struct task_action *action=t.action;
    assert(action && action==loan_retirements && action->number==17 && action->loan_turn==&owner->files);
    assert(md_fd_order_state(&owner->files)==MD_RESOURCE_ORDER_RUNNING);
    assert(md_fd_origins_loan_matches(&owner->files,17,action->loan)==1);
    unsigned flags=FD_CLOEXEC;
    struct md_fd_object *object=md_fd_origins_object(t.resources.files,17,&flags);
    assert(object==owner->descriptor && !flags); md_fd_object_release(object);
    assert(!md_fd_origins_close_range(t.resources.files,17,17,0));
    t.action=NULL; task_action_release(action);
    signal_control_discard(&t); assert(!t.signals.control && !loan_retirements && !task_action_calls);
    md_fd_origins_release(t.resources.files); close(fd_ready); fd_ready=previous;
    puts("PASS signalfd rollback: exact provisional slot, retained table turn, real flags and shared retirement owner");
}
static struct user_pt_regs pair_stop;
static long pair_exit_trace(int request,pid_t pid,void *address,void *data) {
    struct iovec *iov=data;
    assert(request==PTRACE_GETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS);
    assert(iov->iov_len==sizeof(pair_stop));
    memcpy(iov->iov_base,&pair_stop,sizeof(pair_stop));
    return 0;
}
static void pair_terminal_receipt(void) {
    struct md_interception_abi saved=abi;
    abi.native_begin=0x1000; abi.native_call=0x1020; abi.native_end=0x1030; abi.pair_stored=0x2020;
    struct thread t={.pid=123,.phase=DISPATCHING,.memory=md_memory_new(),.resources.files=md_fd_origins_new()};
    assert(t.memory && t.resources.files && !thread_index[t.pid%THREAD_BUCKETS]);
    struct md_fd_origins *peer=md_fd_origins_fork(t.resources.files,1);
    assert(peer==t.resources.files);
    assert(!md_memory_buffers_prepare(t.memory,1,sizeof(struct md_pair_receipt),0,0));
    assert(!md_memory_buffers_mapped(t.memory,0x500000,md_buffers_size(md_memory_buffers(t.memory))));
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=pair_exit_trace;
    enum { ABSENT, RETIRE, PUBLISH };
    const struct { unsigned state; long result; uintptr_t pc; long x0; int copied,expected; } cases[]={
        {MD_NATIVE_READY,0,0,0,0,ABSENT},
        {MD_NATIVE_RUNNING,0,abi.native_call,0,0,ABSENT},
        {MD_NATIVE_RUNNING,0,abi.native_call+4,-EINVAL,0,ABSENT},
        {MD_NATIVE_DONE,-EPROTONOSUPPORT,0,0,0,ABSENT},
        {MD_NATIVE_RUNNING,-EINTR,abi.native_call+4,0,0,RETIRE},
        {MD_NATIVE_DONE,0,abi.pair_stored-4,0,0,RETIRE},
        {MD_NATIVE_DONE,0,abi.pair_stored,0,0,PUBLISH},
        {MD_NATIVE_DONE,0,0,0,1,PUBLISH},
    };
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        int fds[2];
        assert(!pipe2(fds,O_CLOEXEC));
        t.execution.request=(struct seccomp_data){.nr=SYS_pipe2,.args={0,O_CLOEXEC}};
        t.descriptors.job=MD_FD_PAIR_BEGIN;
        assert(pair_order(&t)==1 && !md_fd_order_start(&t.descriptors.order));
        assert(!pair_prepare(&t));
        struct supervisor_pair *pair=&t.descriptors.pair;
        struct md_pair_receipt *frame=pair_frame(pair);
        memcpy(frame->ends,fds,sizeof(fds));
        frame->create.result=cases[i].result;
        atomic_store(&frame->create.state,cases[i].state);
        atomic_store(&frame->delivered,cases[i].copied);
        pair_stop=(struct user_pt_regs){.pc=cases[i].pc,.regs={cases[i].x0}};
        fd_pair_terminal(&t);
        for (unsigned j=0;j<2;++j) {
            unsigned flags=0;
            struct md_fd_object *object=md_fd_origins_object(peer,fds[j],&flags);
            if (cases[i].expected==PUBLISH) {
                assert(!pair->loans[j] && md_descriptor_inode_is(object) && flags==FD_CLOEXEC);
                assert(!md_fd_origins_close_range(peer,fds[j],fds[j],0));
            } else {
                assert(!object && pair->loans[j]);
                assert(pair->loans[j]->number==(cases[i].expected==RETIRE ? fds[j] : -1));
                /* The independent replacement test drives actual retirement. */
                loan_release_reserved(pair->loans+j);
            }
            md_fd_object_release(object);
            assert(!close(fds[j]));
        }
        fd_discard(&t);
        assert(!pair->buffer.pool && !md_fd_origins_has_loans(peer));
    }
    md_memory_release(t.memory); md_fd_origins_release(peer); md_fd_origins_release(t.resources.files);
    thread_index[t.pid%THREAD_BUCKETS]=NULL; checkpoints.trace=checkpoint_native_trace; abi=saved;
    puts("PASS pair terminal receipt: reserved, installed, partial copy, delivered before and after acknowledgment");
}
static void pair_identity_turn_admission(void) {
    struct thread t={.pid=123,.phase=DISPATCHING,.endpoint={'x'}};
    assert(!md_resources_init(&t.resources,NULL));
    t.execution.request.nr=SYS_socketpair;
    t.execution.request.args[0]=AF_UNIX;
    assert(dispatch_policy(&t)&MD_DISPATCH_PRIVATE_PAIR);
    assert(pair_ready(&t,NULL,MD_FD_PAIR_IDENTITY,MD_PAIR_CAPTURE));
    assert(pair_ready(&t,NULL,MD_FD_PAIR_IDENTITY,MD_PAIR_COOKIES));
    assert(!pair_ready(&t,NULL,MD_FD_PAIR_ABORT,0));
    assert(!pair_ready(&t,NULL,MD_FD_PAIR_IDENTITY,UINT64_MAX));
    t.execution.request.args[0]=AF_INET;
    assert(!pair_ready(&t,NULL,MD_FD_PAIR_IDENTITY,MD_PAIR_CAPTURE));
    t.execution.request.args[0]=AF_UNIX;
    struct md_task_resources peer;
    assert(!md_resources_fork(&t.resources,CLONE_THREAD|CLONE_VM|CLONE_SIGHAND|CLONE_FILES,NULL,&peer));
    assert(peer.files==t.resources.files && !(dispatch_policy(&t)&MD_DISPATCH_PRIVATE_PAIR));
    assert(!pair_ready(&t,NULL,MD_FD_PAIR_IDENTITY,MD_PAIR_CAPTURE));
    struct md_pair_receipt frame={.ends={5,6}};
    atomic_store(&frame.create.state,MD_NATIVE_DONE);
    assert(!pair_ready(&t,&frame,MD_FD_PAIR_IDENTITY,MD_PAIR_CAPTURE));
    t.descriptors.job=MD_FD_PAIR_BEGIN;
    assert(md_fd_order_begin(t.resources.files,&t.descriptors.order,NULL)==1);
    assert(!md_fd_order_start(&t.descriptors.order));
    assert(pair_ready(&t,&frame,MD_FD_PAIR_IDENTITY,MD_PAIR_CAPTURE));
    assert(pair_ready(&t,&frame,MD_FD_PAIR_ABORT,0));
    atomic_store(&frame.delivered,1);
    assert(!pair_ready(&t,&frame,MD_FD_PAIR_ABORT,0));
    assert(!md_fd_order_complete(&t.descriptors.order));
    t.descriptors.job=0;
    assert(!md_resources_release(&peer));
    assert(dispatch_policy(&t)&MD_DISPATCH_PRIVATE_PAIR);
    assert(!md_resources_release(&t.resources));
    puts("PASS socketpair: CLONE_FILES disables private publication until the last peer leaves");
}
static void pair_rollback_custody(void) {
    pair_identity_turn_admission();
    pair_terminal_receipt();
    assert(!loan_retirements && !task_action_calls);
    int saved=fd_ready; fd_ready=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK); assert(fd_ready>=0);
    struct md_fd_origins *files=md_fd_origins_new(); assert(files);
    struct md_fd_channel *marker=NULL; assert(!md_fd_channel_new(&marker));
    for (unsigned replaced=0;replaced<2;++replaced) {
        int fds[2],guard[2]; assert(!pipe2(fds,O_CLOEXEC) && !pipe2(guard,O_CLOEXEC));
        struct md_fd_order producer={0},successor={0};
        struct task_action *slots[2]={0};
        struct md_fd_origin_update updates[2]={0};
        assert(md_fd_order_begin(files,&producer,NULL)==1 && !md_fd_order_start(&producer));
        for (unsigned i=0;i<2;++i) {
            assert(!md_fd_origins_prepare_channel(files,marker,FD_CLOEXEC,updates+i));
            assert(!loan_prepare_custody(updates+i,&producer,slots+i));
            slots[i]->number=fds[i];
        }
        /* A mutation already waiting at creator exit precedes both queued
         * retirements. Replacing just one slot must invalidate only its loan. */
        assert(!md_fd_order_begin(files,&successor,NULL));
        for (unsigned i=0;i<2;++i) {
            loan_discard_custody(updates+i,slots+i);
            assert(!slots[i] && !updates[i].table);
        }
        assert(!md_fd_order_complete(&producer) && !md_fd_order_start(&successor));
        assert(dup3(guard[0],fds[replaced],O_CLOEXEC)==fds[replaced]);
        assert(!md_fd_origins_close_range(files,fds[replaced],fds[replaced],0));
        assert(!md_fd_order_complete(&successor));
        for (unsigned i=0;i<2;++i) {
            struct task_action *o=loan_retirements;
            while (o && o->number!=fds[i]) o=o->next;
            assert(o && !md_fd_order_start(&o->files));
            int needed=loan_close_needed(o,&o->files);
            assert(needed==(i!=replaced));
            if (needed) {
                o->native.arguments=(struct md_task_call_arguments){.number=SYS_close,.value={o->number}};
                assert(!close(o->number) && !loan_close_finish(o,0));
            }
            task_action_release(o);
        }
        char byte;
        assert(!loan_retirements && !task_action_calls && !md_fd_origins_has_loans(files));
        assert(write(guard[1],"r",1)==1 && read(fds[replaced],&byte,1)==1 && byte=='r');
        assert(fcntl(fds[!replaced],F_GETFD)==-1 && errno==EBADF);
        assert(!close(guard[0]) && !close(guard[1]) && !close(fds[replaced]));
    }
    md_fd_channel_release(marker); md_fd_origins_release(files); close(fd_ready); fd_ready=saved;
    puts("PASS two provisional FDs: independent rollback after slot replacement, replacement still usable");
}
static void signal_frame_records(void) {
    struct md_signal_frame frame={0};
    unsigned char *data=(unsigned char *)frame.context.uc_mcontext.__reserved;
    assert(md_signal_frame_relocatable(&frame));
    uint32_t header[]={0x46508001,528};
    memcpy(data,header,sizeof(header));
    assert(md_signal_frame_relocatable(&frame));
    const uint32_t rejected[][2]={{0x45585401,32},{0xdeadbeef,16},
        {0x46508001,0},{0x46508001,8},{0x46508001,17},
        {0x46508001,UINT32_MAX},{0,16},{0x46508001,sizeof(frame.context.uc_mcontext.__reserved)}};
    for (unsigned i=0;i<sizeof(rejected)/sizeof(*rejected);++i) {
        memcpy(data,rejected[i],sizeof(*rejected));
        assert(!md_signal_frame_relocatable(&frame));
    }
    puts("PASS signal frame records: bounded relocation, terminator, EXTRA/unknown fallback and malformed lengths");
}
static void socket_wait_selection(void) {
    const long calls[]={SYS_recvfrom,SYS_sendto,SYS_recvmmsg,SYS_sendmmsg,SYS_recvmsg,SYS_sendmsg};
    for (unsigned i=0;i<sizeof(calls)/sizeof(*calls);++i) {
        unsigned flags=calls[i]==SYS_recvmsg || calls[i]==SYS_sendmsg ? 2 : 3;
        unsigned long args[6]={0};
        assert(md_socket_wait_call(calls[i],args[2],args[3]));
        args[flags]=MSG_PEEK|MSG_WAITALL;
        assert(md_socket_wait_call(calls[i],args[2],args[3]));
        args[flags]|=MSG_DONTWAIT;
        assert(!md_socket_wait_call(calls[i],args[2],args[3]));
    }
    unsigned long args[6]={0,0,0,SOCK_NONBLOCK|SOCK_CLOEXEC};
    /* accept4 flags affect the returned descriptor, not the listener's wait. */
    assert(md_socket_wait_call(SYS_accept,args[2],args[3]));
    assert(md_socket_wait_call(SYS_accept4,args[2],args[3]));
    assert(md_socket_wait_call(SYS_connect,args[2],args[3]));
    assert(!md_socket_wait_call(SYS_getsockname,args[2],args[3]));
    assert(!md_socket_wait_call(SYS_bind,args[2],args[3]));
    assert(md_socket_payload_native(SYS_sendto,0) && !md_socket_payload_native(SYS_sendto,1));
    assert(md_socket_payload_native(SYS_recvfrom,0) && !md_socket_payload_native(SYS_recvfrom,1));
    assert(!md_socket_payload_native(SYS_accept4,0) && !md_socket_payload_native(SYS_sendmsg,0));
    puts("PASS native socket waits: per-call nonblocking flags and independent accept4 flags");
}
static unsigned control_continuations;
static void svc_fence_cycles(struct thread *owner,struct md_svc_registry *r) {
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    assert(!entry_fence.memory && !entry_fence_waiters && !entry_fence_owner);
    r->sites[0]=(struct md_svc_site){.state=MD_SVC_RETIRED}; r->count=1;
    for (unsigned round=0;round<2;++round) {
        assert(!md_svc_registry_pause(r,owner->pid,MD_SVC_PAUSE_FILTER));
        owner->entry.fence_waiting=1; ++entry_fence_waiters;
        entry_fence_progress();
        int status;
        if (round) {
            uint64_t busy=1;
            assert(!md_svc_registry_write(owner->pid,r->frames,&busy,sizeof(busy)));
            assert(!entry_fence_take(&status,NULL) && entry_fence.retry_at && !r->entry_fence_drained);
            busy=0;
            assert(!md_svc_registry_write(owner->pid,r->frames,&busy,sizeof(busy)));
            entry_fence.retry_at=0;
        }
        assert(entry_fence_take(&status,NULL)==owner->pid && r->entry_fence_drained);
        assert(!owner->entry.fence_result && entry_fence_owner==owner);
        assert(!md_svc_registry_rearm(r,owner->pid,MD_SVC_PAUSE_FILTER));
        entry_fence_owner=NULL;
        assert(!entry_fence_take(&status,NULL) && !entry_fence.memory);
        assert(!r->entry_fence_drained);
    }
    close(fd_ready); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    puts("PASS successive SVC fences: each admission drains its own live slots before rearm");
}
static void svc_fence_lost_reader(void) {
    int saved_fd=fd_ready,saved_ready=task_continuations_ready;
    fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    struct thread caller={.pid=MODEL_TID,.memory=md_memory_new()};
    struct md_svc_registry *r=md_svc_registry_new(MD_SVC_POOL_SIZE,0x4000,0x5000);
    assert(caller.memory && r && !md_memory_svc_set(caller.memory,r));
    r->disabled=1; r->count=1; r->sites[0]=(struct md_svc_site){.state=MD_SVC_RETIRED};
    assert(!threads && !entry_fence.memory && !entry_fence_waiters);
    threads=&caller;
    for (int cancel=0;cancel<2;++cancel) {
        caller.entry.fence_waiting=1; ++entry_fence_waiters;
        entry_fence_progress();
        int status;
        if (cancel) entry_fence_cancel(&caller);
        else {
            assert(entry_fence_take(&status,NULL)==caller.pid && caller.entry.fence_result<0);
            entry_fence_owner=NULL;
        }
        assert(!entry_fence_take(&status,NULL) && !entry_fence.memory);
        assert(!r->entry_fence_drained);
    }
    md_memory_release(caller.memory); threads=NULL;
    close(fd_ready); fd_ready=saved_fd; task_continuations_ready=saved_ready;
    puts("PASS SVC fence: cancelled or unreadable caller cannot certify an empty frame pool");
}
static void svc_debugger_ownership(void) {
    assert(!threads && !debugger);
    size_t size=2*MD_SVC_POOL_SIZE+MD_SVC_PAYLOAD_SIZE;
    void *allocation=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(allocation!=MAP_FAILED);
    uintptr_t frames=((uintptr_t)allocation+MD_SVC_POOL_SIZE-1)&~(uintptr_t)(MD_SVC_POOL_SIZE-1);
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
        raise(SIGSTOP);
        _exit(0);
    }
    int status; assert(waitpid(child,&status,0)==child && WIFSTOPPED(status));
    struct thread owner={.pid=child,.memory=md_memory_new(),.debug.options=PTRACE_O_TRACEEXIT};
    struct thread peer={.pid=123,.memory=owner.memory,.debug.options=PTRACE_O_TRACEEXIT};
    struct thread other={.pid=124,.memory=md_memory_new(),.debug.options=PTRACE_O_TRACEEXIT};
    assert(owner.memory && other.memory);
    struct md_svc_registry *r=md_svc_registry_new(frames,0x4000,0x5000); assert(r);
    assert(!md_memory_svc_set(owner.memory,r));
    threads=&owner; owner.next=&peer; peer.next=&other;
    svc_fence_cycles(&owner,r);
    assert(svc_entry_observe(&owner) && r->disabled && r->pause_reasons==MD_SVC_PAUSE_DEBUGGER);
    owner.debug.options=0;
    assert(svc_entry_observe(&owner) && r->disabled);
    peer.pid=0;
    assert(svc_entry_observe(&owner) && !r->disabled && !r->pause_reasons);
    peer.pid=123; owner.debug.options=PTRACE_O_TRACEEXIT;
    assert(svc_entry_observe(&owner) && r->disabled);
    owner.debug.options=peer.debug.options=0;
    assert(svc_entry_observe(&owner) && !r->disabled);
    owner.debug.options=PTRACE_O_TRACEEXIT;
    assert(svc_entry_observe(&owner) && svc_revoke_entry(&owner));
    owner.debug.options=0;
    assert(svc_entry_observe(&owner) && r->disabled && !r->pause_reasons);
    threads=NULL;
    md_memory_release(other.memory); md_memory_release(owner.memory);
    assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!munmap(allocation,size));
    puts("PASS SVC debugger ownership: last shared-mm owner, retired peer, unrelated mm and permanent revocation");
}
static void filter_registration_ownership(void) {
    assert(!threads);
    struct thread owner={.pid=123,.memory=md_memory_new()},peer={.pid=124},other={.pid=125};
    assert(owner.memory);
    peer.memory=owner.memory; other.memory=md_memory_new(); assert(other.memory);
    struct filter_install first={0},second={0};
    owner.seccomp.install=&first; other.seccomp.install=&second;
    threads=&owner; owner.next=&peer; peer.next=&other;
    int filtered=-1;
    assert(filter_entry_shared_policy(&owner,&filtered) && !filtered);
    peer.entry.fence_waiting=1;
    assert(!filter_entry_shared_policy(&owner,&filtered));
    peer.entry.fence_waiting=0; peer.seccomp.install=&second;
    assert(!filter_entry_shared_policy(&owner,&filtered));
    peer.seccomp.install=NULL;
    assert(filter_entry_shared_policy(&owner,&filtered));
    peer.pid=0; peer.seccomp.install=&second;
    assert(filter_entry_shared_policy(&owner,&filtered));
    threads=NULL;
    md_memory_release(other.memory); md_memory_release(owner.memory);
    puts("PASS filter registration: shared policy waits for queued/active installers, not unrelated or retired tasks");
}
static void descriptor_checkpoint_resume(struct thread *t) {
    assert(!t->entry.stop.resume && t->entry.stop.reason==MD_CONTEXT_COUNT);
    assert(t->phase==DISPATCHING && t->entry.execution && !t->entry.control);
    assert(t->descriptors.job==t->descriptors.request.command);
    assert(t->descriptors.registers.pc==0x4004 && t->fs.registers.pc==0x8004);
    assert(md_fd_order_state(&t->descriptors.order)==MD_RESOURCE_ORDER_RUNNING);
    ++control_continuations;
}
static void descriptor_checkpoint(void) {
    for (unsigned range=0;range<2;++range) {
        unsigned command=range ? MD_FD_USE : MD_FD_DUPLICATE_BEGIN;
        struct user_pt_regs regs={.pc=0x4004,.regs={command}};
        struct supervisor_control_request control=control_description(&regs);
        struct md_entry_channel channel={.call.reserved=MD_ENTRY_FD_CONTROL,.call.number=command};
        struct thread t={.pid=123,.phase=DISPATCHING};
        t.resources.files=md_fd_origins_new(); assert(t.resources.files);
        t.execution.request.nr=range ? SYS_close_range : SYS_dup3;
        t.entry.execution=t.entry.control=&channel;
        t.entry.origin=ENTRY_DESCRIPTOR;
        t.descriptors.request=control; t.descriptors.job=command;
        t.fs.registers.pc=0x8004;
        assert(md_fd_order_begin(t.resources.files,&t.descriptors.order,NULL)==1);
        assert(!md_fd_order_start(&t.descriptors.order));
        debug_stop_reply=&channel; debug_reply_outcome=MD_ENTRY_NEEDS_STOP; debug_reply_value=0;
        control_continuations=0;
        assert(entry_require_stop(&t,MD_CONTEXT_DESCRIPTOR,0,descriptor_checkpoint_resume));
        assert(!debug_stop_reply && !t.entry.control);
        thread_index[t.pid%THREAD_BUCKETS]=&t;
        checkpoints.trace=duplicate_return_trace; duplicate_reply=-EINVAL;
        fd_control(&t,&control,&regs);
        checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
        assert(control_continuations==1 && !t.resume_lost);
        assert(!md_fd_order_complete(&t.descriptors.order));
        md_fd_origins_release(t.resources.files);
    }
    puts("PASS descriptor checkpoint: resume the admitted mutation once under its original turn");
}
static void control_checkpoint_resume(struct thread *t) {
    assert(!t->entry.stop.resume && t->entry.stop.reason==MD_CONTEXT_COUNT);
    assert(t->phase==DISPATCHING && t->control.result==123);
    assert(t->fs.request.command==MD_BUFFER_EPOLL_BEGIN && t->fs.registers.pc==0x4004);
    ++control_continuations;
}
static long control_completed_checkpoint(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_SETREGSET && pid==123 && (uintptr_t)address==NT_PRSTATUS);
    const struct iovec *io=data;
    const struct user_pt_regs *regs=io->iov_base;
    assert(io->iov_len==sizeof(*regs) && regs->pc==0x4004 && regs->regs[0]==37);
    ++control_continuations;
    errno=ESRCH; return -1;
}
static void execution_request_boundary(void) {
    struct user_pt_regs registers={.pc=0x1004,.sp=0x2000,.pstate=0xa0000000};
    for (unsigned i=0;i<31;++i) registers.regs[i]=UINT64_C(0xf000000000000000)+i;
    registers.regs[8]=SYS_umask;
    struct thread t={0};
    execution_capture(&t,&registers);
    assert(!memcmp(&t.execution.registers,&registers,sizeof(registers)));
    assert(t.execution.request.nr==SYS_umask && t.execution.request.arch==AUDIT_ARCH_AARCH64);
    assert(t.execution.request.instruction_pointer==registers.pc);
    for (unsigned i=0;i<6;++i) assert(t.execution.request.args[i]==registers.regs[i]);
    struct seccomp_data admitted=t.execution.request;
    struct user_pt_regs continuation=registers;
    continuation.regs[8]=SYS_gettid; continuation.regs[0]=123; continuation.pc+=16;
    execution_retain(&t,&admitted,&continuation);
    assert(!memcmp(&t.execution.request,&admitted,sizeof(admitted)));
    assert(!memcmp(&t.execution.registers,&continuation,sizeof(continuation)));
    execution_retain(&t,&admitted,NULL);
    assert(!memcmp(&t.execution.registers,&continuation,sizeof(continuation)));
    descriptor_retain(&t,&admitted,&continuation);
    descriptor_retain(&t,&admitted,NULL);
    assert(!memcmp(&t.descriptors.call,&admitted,sizeof(admitted)));
    assert(!memcmp(&t.descriptors.registers,&continuation,sizeof(continuation)));
    /* A resident request has no machine frame. Poison the retained frame to
     * ensure common execution reads only the admitted description. */
    memset(&t.execution.registers,0xa5,sizeof(t.execution.registers));
    struct md_guest_execution call=execution_prepare(&t);
    assert(call.number==SYS_umask && call.control==-1 && !call.prepared);
    for (unsigned i=0;i<6;++i) assert(call.args[i]==registers.regs[i]);
    t.phase=DISPATCHING; t.control.result=123;
    registers.pc=0x4004; registers.regs[0]=MD_BUFFER_EPOLL_BEGIN;
    struct supervisor_control_request control=control_description(&registers);
    t.fs.request=control;
    t.entry.stop.reason=MD_CONTEXT_WAIT; t.entry.stop.resume=control_checkpoint_resume;
    control_continuations=0;
    buffer_control(&t,&control,&registers);
    assert(control_continuations==1 && t.control.result==123);
    t.entry.stop.reason=MD_CONTEXT_DESCRIPTOR; t.entry.stop.resume=control_checkpoint_resume;
    cooperative_buffer_release(&t);
    assert(!t.entry.stop.resume && t.entry.stop.reason==MD_CONTEXT_COUNT && control_continuations==1);
    t.pid=123; t.entry.stop.reason=MD_CONTEXT_WAIT; t.entry.stop.resume=control_park;
    t.fs.request.command=control.command=MD_BUFFER_PROC_IO;
    registers.regs[0]=MD_BUFFER_PROC_IO;
    control_park(&t);
    control_reply(&t,37);
    control_park(&t);
    assert(t.control.done && t.control.result==37 && t.entry.stop.resume==control_park);
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=control_completed_checkpoint;
    buffer_control(&t,&control,&registers);
    assert(control_continuations==2 && !t.control.done && !t.entry.stop.resume && t.resume_lost);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    puts("PASS execution request: transport-neutral arguments, exact checkpoint continuation and cancellation");
}
static void execution_completion(void) {
    const struct { long value; enum execution_continuation next; } cases[]={
        {0,EXECUTION_RETURN},{123,EXECUTION_RETURN},{-EFAULT,EXECUTION_RETURN},
        {RESTART_SIGNAL,EXECUTION_RESTART},{RESTART_PREPARATION,EXECUTION_RESTART},
        {MD_IPC_WAIT,EXECUTION_IPC_WAIT},{MD_WATCH_WAIT,EXECUTION_WATCH_WAIT},
        {MD_CALL_NATIVE,EXECUTION_NATIVE}};
    for (unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        struct thread t={.pid=123,.phase=DISPATCHING,.execution.stack=0x8000,.execution.mask=0x400,
            .execution.registers={.pc=0x1004,.sp=0x2000,.regs={[8]=SYS_uname}},.execution.epoll_started=1};
        execution_capture(&t,&t.execution.registers);
        struct user_pt_regs original=t.execution.registers;
        long value=cases[i].value;
        assert(execution_complete(&t,&value)==cases[i].next && value==cases[i].value);
        assert(!t.execution.epoll_started && !t.resume_lost && t.phase==DISPATCHING);
        assert(t.execution.stack==0x8000 && t.execution.mask==0x400);
        assert(!memcmp(&original,&t.execution.registers,sizeof(original)));
    }
    for (int filter=0;filter<2;++filter) for (int error=0;error<2;++error) for (int traced=0;traced<2;++traced) {
        struct thread t={.pid=123,.phase=DISPATCHING,.process_op.preflight=!filter,.seccomp.preflight=filter,
            .debug.call_active=1,.debug.adapter=1,.execution.stack=0x8000};
        t.seccomp.trace.stage=traced ? GUEST_TRACE_ADMISSION : GUEST_TRACE_NONE;
        assert(guest_trace_recheck(&t,&t.execution.request)==traced);
        long value=error ? -EINVAL : 0;
        assert(execution_complete(&t,&value)
            ==(error ? EXECUTION_PREFLIGHT_RETURN : EXECUTION_PREFLIGHT_REPLAY));
        assert(t.seccomp.trace.stage==(!traced ? GUEST_TRACE_NONE : error ? GUEST_TRACE_DISPATCH : GUEST_TRACE_ADMISSION));
        assert(!t.process_op.preflight && !t.seccomp.preflight && t.entry.registration_revoked==filter);
        assert(t.debug.replay_entry==!error && t.debug.adapter==error);
        assert(!t.resume_lost && t.phase==DISPATCHING && t.execution.stack==0x8000);
    }
    struct thread clone={.pid=123,.phase=DISPATCHING,.execution.request={.nr=SYS_clone3},
        .memory=md_memory_new(),.execution.stack=0x8000};
    assert(clone.memory && !md_memory_buffers_prepare(clone.memory,1,4096,0,0));
    assert(!md_buffers_take(md_memory_buffers(clone.memory),&clone.fs.buffer));
    long value=MD_CALL_CLONE;
    assert(execution_complete(&clone,&value)==EXECUTION_CLONE);
    assert(clone.process_op.clone_prepared && clone.fs.buffer.pool && clone.execution.stack==0x8000 && !clone.resume_lost);
    assert(!md_buffer_release(&clone.fs.buffer)); md_memory_release(clone.memory);
    for (int installed=0;installed<=1;++installed) {
        int source=dup(STDERR_FILENO); assert(source>=0);
        struct thread t={.phase=DISPATCHING,.proc.image_fd=source,.execution.request.nr=SYS_openat};
        assert(!md_notification_result_status(&t.proc.delivery,&t.execution.request,42));
        t.proc.delivery.installed=installed;
        value=-EINTR;
        assert(execution_complete(&t,&value)==EXECUTION_RETURN && value==(installed ? 42 : -EINTR));
        assert(!t.proc.delivery.active && t.proc.image_fd==-1 && fcntl(source,F_GETFD)<0 && errno==EBADF);
    }
    puts("PASS execution completion: resource retirement and continuations without register or resume transport");
}
static void execution_register_boundary(void) {
    struct thread t={.execution.stack=0x8000,.execution.registers={.pc=0x1004,.sp=0x2000,.pstate=0xa0000000}};
    for (unsigned i=0;i<31;++i) t.execution.registers.regs[i]=UINT64_C(0xf000000000000000)+i;
    struct user_pt_regs replay;
    t.execution.request=(struct seccomp_data){.nr=SYS_openat,.instruction_pointer=0x3004};
    for (unsigned i=0;i<6;++i) t.execution.request.args[i]=UINT64_C(0xc000000000000000)+i;
    struct user_pt_regs visible=t.execution.registers;
    buffer_replay_request(&t,0x4000,&replay);
    assert(replay.regs[8]==SYS_openat && replay.pc==0x4000);
    assert(replay.sp==visible.sp && replay.pstate==visible.pstate);
    for (unsigned i=0;i<31;++i) if (i!=8)
        assert(replay.regs[i]==(i<6 ? t.execution.request.args[i] : visible.regs[i]));
    assert(buffer_replay_visible(&t,&replay)==&t.execution.registers);
    assert(!memcmp(&visible,&t.execution.registers,sizeof(visible)));
    struct md_entry_channel channel={0};
    t.entry.execution=&channel;
    t.fs.registers=(struct user_pt_regs){.pc=0x7004,.sp=0xb000,.pstate=0x40000000};
    for (unsigned i=0;i<31;++i) t.fs.registers.regs[i]=UINT64_C(0xd000000000000000)+i;
    assert(buffer_replay_visible(&t,&replay)==&replay);
    assert(replay.pc==t.execution.request.instruction_pointer && replay.regs[8]==SYS_openat);
    assert(replay.sp==t.fs.registers.sp && replay.pstate==t.fs.registers.pstate);
    for (unsigned i=0;i<31;++i) if (i!=8)
        assert(replay.regs[i]==(i<6 ? t.execution.request.args[i] : t.fs.registers.regs[i]));
    t.entry.execution=NULL;
    struct md_interception_abi saved=abi;
    abi.dispatch=0x4000; abi.done_entry=0x5000;
    struct md_guest_execution call={.number=SYS_recvmsg,.policy=MD_DISPATCH_PATHS|MD_DISPATCH_NETWORK_SCOPED,
        .prepared=0x9000};
    for (unsigned i=0;i<6;++i) call.args[i]=UINT64_C(0xe000000000000000)+i;
    for (int kind=-1;kind<8;++kind) {
        call.control=kind;
        struct user_pt_regs r=dispatch_registers(&t,&call);
        assert(r.pc==abi.dispatch && r.sp==t.execution.stack && r.regs[30]==abi.done_entry);
        assert(r.regs[0]==(unsigned long)call.number && r.regs[11]==call.prepared);
        assert((int32_t)r.regs[10]==kind && r.regs[9]==call.policy);
        for (unsigned i=0;i<6;++i) assert(r.regs[i+1]==call.args[i]);
        assert(r.regs[7]==t.execution.registers.regs[7] && r.regs[8]==t.execution.registers.regs[8]);
        for (unsigned i=12;i<30;++i) assert(r.regs[i]==t.execution.registers.regs[i]);
        assert(r.pstate==t.execution.registers.pstate && t.execution.registers.pc==0x1004 && t.execution.registers.sp==0x2000);
    }
    abi=saved;
    puts("PASS execution register boundary: full-width arguments, typed control, prepared input and preserved caller");
}
static void descriptor_capture_admission(void) {
    struct md_interception_abi saved=abi;
    abi.capture_gate=0x1004;
    struct thread t={.memory=md_memory_new()}; assert(t.memory);
    assert(!md_memory_buffers_prepare(t.memory,1,sizeof(struct md_fs_buffer_frame),0,0));
    assert(!md_buffers_take(md_memory_buffers(t.memory),&t.fs.buffer));
    uintptr_t path=md_memory_buffer_address(t.memory,&t.fs.buffer)+offsetof(struct md_fs_buffer_frame,source);
    struct seccomp_data r={.instruction_pointer=abi.capture_gate,.nr=SYS_openat,
        .args={(unsigned long)AT_FDCWD,path,O_PATH|O_CLOEXEC}};
    const int origins[]={0,17,AT_FDCWD};
    for (unsigned i=0;i<sizeof(origins)/sizeof(*origins);++i) for (unsigned directory=0;directory<2;++directory) {
        r.args[4]=(unsigned long)origins[i];
        r.args[2]=O_PATH|O_CLOEXEC|(directory ? O_DIRECTORY : 0);
        assert(fd_capture_valid(&t,&r));
        for (unsigned invalid=0;invalid<7;++invalid) {
            struct seccomp_data bad=r;
            if (invalid==0) bad.instruction_pointer+=4;
            if (invalid==1) bad.nr=SYS_openat2;
            if (invalid==2) bad.args[0]=17;
            if (invalid==3) bad.args[3]=0600;
            if (invalid==4) bad.args[2]|=O_TRUNC;
            if (invalid==5) bad.args[2]&=~O_CLOEXEC;
            if (invalid==6) bad.args[4]=(unsigned long)-1;
            assert(!fd_capture_valid(&t,&bad));
        }
    }
    r.args[4]=(unsigned long)MD_FS_BUFFER_SOURCE;
    for (unsigned caller=0;caller<2;++caller) for (unsigned append=0;append<2;++append)
            for (unsigned directory=0;directory<2;++directory) {
        t.fs.open.fd=17;
        t.fs.open.flags=O_RDWR|O_CLOEXEC|O_NOFOLLOW|(append ? O_APPEND : 0)|(directory ? O_DIRECTORY : 0);
        t.fs.open.completion.kind=caller ? MD_OPEN_CALLER : MD_OPEN_READY;
        r.args[2]=caller ? t.fs.open.flags
            : O_PATH|(t.fs.open.flags&(O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW));
        assert(fd_capture_valid(&t,&r));
        for (unsigned invalid=0;invalid<4;++invalid) {
            struct seccomp_data bad=r;
            if (invalid==0) ++bad.args[1];
            if (invalid==1) bad.args[2]|=O_TRUNC;
            if (invalid==2) bad.args[2]^=O_CLOEXEC;
            if (invalid==3) t.fs.open.fd=-1;
            assert(!fd_capture_valid(&t,&bad));
            t.fs.open.fd=17;
        }
        if (caller && append) { r.args[2]&=~O_APPEND; assert(fd_capture_valid(&t,&r)); }
    }
    assert(!md_buffer_release(&t.fs.buffer)); md_memory_release(t.memory); abi=saved;
    puts("PASS descriptor capture: exact carrier, ordinary and pinned paths, O_PATH flags and caller append retry");
}
static unsigned deferred_resumes;
static long deferred_trace(int request,pid_t pid,void *address,void *data) {
    assert(request==PTRACE_CONT && pid==(deferred_resumes ? 124 : 123) && !address && !data);
    struct thread *t=find_thread(pid); assert(t);
    if (!deferred_resumes++) {
        struct thread *peer=find_thread(124); assert(peer);
        peer->memory_op.resume=1; task_continuation_defer(peer);
        t->memory_op.resume=1;
        task_continuation_defer(t);
        /* Nested release cannot recurse through or lose this continuation. */
        task_action_unpark();
    }
    return 0;
}
static void deferred_continuations(void) {
    assert(!task_continuations.lists[0].first && !task_continuations.lists[1].first);
    struct thread t={.pid=123,.terminal_stop=1,.kernel_stopped=1};
    struct thread peer={.pid=124,.terminal_stop=1,.kernel_stopped=1};
    struct thread unrelated={.pid=456,.resume_lost=1,.memory_op.resume=1};
    struct thread *saved=threads;
    threads=&unrelated;
    int saved_fd=fd_ready; fd_ready=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd_ready>=0);
    thread_index[t.pid%THREAD_BUCKETS]=&t; checkpoints.trace=deferred_trace;
    thread_index[peer.pid%THREAD_BUCKETS]=&peer;
    deferred_resumes=0; t.memory_op.resume=1;
    task_continuation_defer(&t); task_continuation_defer(&t);
    task_action_unpark();
    assert(!deferred_resumes && t.memory_op.resume && task_continuations_ready);
    task_continuations_progress();
    assert(deferred_resumes==1 && t.memory_op.resume && t.memory_op.continuation.list);
    assert(task_exit_resumed(&t) && peer.memory_op.resume && peer.memory_op.continuation.list);
    assert(task_continuations_ready && unrelated.memory_op.resume);
    task_continuations_progress();
    assert(deferred_resumes==2 && !t.memory_op.resume && !t.memory_op.continuation.list);
    assert(task_exit_resumed(&peer) && !peer.memory_op.resume && !peer.memory_op.continuation.list);
    assert(!task_continuations_ready && unrelated.memory_op.resume);
    task_continuations_progress(); assert(deferred_resumes==2);
    t.memory_op.resume=1; t.memory_op.signal=SIGUSR1;
    t.memory_op.notification=calloc(1,sizeof(*t.memory_op.notification)); assert(t.memory_op.notification);
    task_continuation_defer(&t); task_continuation_discard(&t);
    task_action_unpark(); task_continuations_progress();
    assert(deferred_resumes==2 && !t.memory_op.resume && !t.memory_op.signal
        && !t.memory_op.notification && !t.memory_op.continuation.list);
    checkpoints.trace=checkpoint_native_trace; thread_index[t.pid%THREAD_BUCKETS]=NULL;
    thread_index[peer.pid%THREAD_BUCKETS]=NULL;
    threads=saved; close(fd_ready); fd_ready=saved_fd;
    puts("PASS deferred continuations: queued owners only, deduplication, nested release and terminal cancellation");
}
static void entry_mapping_cancellation(void) {
    for (unsigned clients=0;clients<2;++clients) for (unsigned ready=0;ready<2;++ready) {
        struct thread t={.pid=123,.memory=md_memory_new()}; assert(t.memory);
        struct md_resource_order preceding={0},following={0};
        assert(md_memory_order_begin(t.memory,&preceding,NULL)==1);
        assert(!md_resource_order_start(&preceding));
        struct buffer_mapping *owner=calloc(1,sizeof(*owner)); assert(owner);
        owner->caller=t.pid; owner->clients=clients; owner->channels=!clients;
        owner->memory=md_memory_fork(t.memory,1); assert(owner->memory);
        assert(!md_memory_order_begin(t.memory,&owner->turn,NULL));
        t.memory_op.buffer_mapping=owner;
        entry_mapping_progress(&t);
        assert(!owner->started && t.retries[1].mask==RETRY_ENTRY_MAPPING && t.retries[1].node.list);
        assert(!md_memory_order_begin(t.memory,&following,NULL));
        if (ready) assert(!md_resource_order_complete(&preceding));
        memory_buffers_discard(&t);
        assert(!t.memory_op.buffer_mapping && !t.retries[1].mask && !t.retries[1].node.list);
        if (!ready) {
            assert(md_resource_order_state(&following)==MD_RESOURCE_ORDER_QUEUED);
            assert(!md_resource_order_complete(&preceding));
        }
        assert(md_resource_order_state(&following)==MD_RESOURCE_ORDER_READY);
        assert(!md_resource_order_cancel(&following));
        memory_buffers_discard(&t);
        md_memory_release(t.memory);
    }
    puts("PASS entry mapping: queued channel/client expansion, ready cancellation and successor progress without a helper");
}
static void signal_sender_credentials(void) {
    struct thread sender={.pid=123,.born=1,.identity=md_identity_new(1234,1234)};
    struct thread observer={.identity=md_identity_new(0,0)};
    unsigned bucket=sender.pid%THREAD_BUCKETS;
    assert(!thread_index[bucket]); thread_index[bucket]=&sender;
    uid_t supplied=native_uid==54321 ? 54322 : 54321;
    assert(process_signal_uid(&observer,sender.pid,native_uid)==1234);
    assert(process_signal_uid(&observer,sender.pid,supplied)==supplied);
    const int codes[]={SI_USER,SI_TKILL,CLD_EXITED};
    for (unsigned i=0;i<sizeof(codes)/sizeof(*codes);++i) {
        siginfo_t info={.si_signo=i==2 ? SIGCHLD : SIGUSR1,.si_code=codes[i]};
        info.si_pid=sender.pid; info.si_uid=supplied;
        signal_wait_info(&observer,&info);
        assert(info.si_uid==supplied && info.si_pid==sender.pid);
        info.si_uid=native_uid;
        signal_wait_info(&observer,&info);
        assert(info.si_uid==1234);
    }
    thread_index[bucket]=NULL;
    md_identity_release(&sender.identity); md_identity_release(&observer.identity);
    puts("PASS signal sender credentials: native substitution and explicit debugger UID retained for live PID");
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IOLBF,0);
    launch_entry=entry_admission(SECCOMP_MODE_DISABLED,1,1);
    native_uid=getuid();
    md_page_size=(size_t)sysconf(_SC_PAGESIZE);
    if (argc==3 && !strcmp(argv[1],"--case")) {
        if (!strcmp(argv[2],"terminal-stop")) terminal_stops();
        else if (!strcmp(argv[2],"seccomp-notify")) md_test_seccomp_notify();
        else if (!strcmp(argv[2],"signalfd-information")) signalfd_information();
        else if (!strcmp(argv[2],"pid-collection")) pid_collection_waiters();
        else if (!strcmp(argv[2],"pair-rollback")) pair_rollback_custody();
        else if (!strcmp(argv[2],"resident-receive")) resident_receive_admission();
        else if (!strcmp(argv[2],"freezer-entry")) freezer_entry_return();
        else if (!strcmp(argv[2],"private-descriptors")) private_descriptor_table();
        else if (!strcmp(argv[2],"task-membership")) task_membership();
        else if (!strcmp(argv[2],"newborn-group")) { newborn_group_wake(); debugger_newborn_group(); birth_stop_replacement(); }
        else if (!strcmp(argv[2],"newborn-barrier")) quiescent_birth();
        else if (!strcmp(argv[2],"retire-shm")) terminal_cleanup_shm();
        else if (!strcmp(argv[2],"retained-registration")) retained_registration_cancel();
        else if (!strcmp(argv[2],"retained-final")) retained_early_final();
        else if (!strcmp(argv[2],"loan-terminal")) {
            service_gate_admission(); borrowed_close_release_receipt(); borrowed_close_gate();
            borrowed_action_terminal(); uncertain_loan_with_survivor();
        }
        else if (!strcmp(argv[2],"loan-cancel")) readiness_loan_cancellation(0);
        else if (!strcmp(argv[2],"loan-replace")) readiness_loan_cancellation(1);
        else if (!strcmp(argv[2],"loan-handoff")) readiness_loan_handoff();
        else if (!strcmp(argv[2],"loan-inbox")) readiness_inbox_order();
        else if (!strcmp(argv[2],"loan-control")) descriptor_checkpoint();
        else if (!strcmp(argv[2],"loan-stop")) { readiness_cancel_entry(); readiness_terminal_replacement(); readiness_return_replacement(); }
        else if (!strcmp(argv[2],"loan-wake")) readiness_revoke_during_resample();
        else if (!strcmp(argv[2],"loan-export")) queued_loan_retirement(1);
        else if (!strcmp(argv[2],"capture-replace")) replaced_capture();
        else if (!strcmp(argv[2],"epoll-admission")) { readiness_deferred_peer(); readiness_private_capture_receipt(); }
        else if (!strcmp(argv[2],"fork-mapping")) { filter_birth_order(); fork_mapping_order(); }
        else if (!strcmp(argv[2],"mapping-lost")) mapping_lost_before_call();
        else if (!strcmp(argv[2],"mapping-admission")) mapping_shared_admission();
        else if (!strcmp(argv[2],"repair-lost")) repair_lost_stop(0);
        else if (!strcmp(argv[2],"repair-peer-lost")) repair_lost_stop(1);
        else if (!strcmp(argv[2],"fence-lost")) svc_fence_lost_reader();
        else if (!strcmp(argv[2],"fence-expiry")) entry_fence_ownership();
        else if (!strcmp(argv[2],"control-busy")) { busy_control_deadline(); control_deadlines(); entry_wait_ownership(); }
        else if (!strcmp(argv[2],"fence-cycles")) svc_debugger_ownership();
        else if (!strcmp(argv[2],"readiness-transport")) {
            with_buffer_wakeup(readiness_transport_pressure); readiness_restore_failure();
        }
        else if (!strcmp(argv[2],"signal-group")) signal_group_resource();
        else if (!strcmp(argv[2],"signal-query")) signal_query_fallback();
        else if (!strcmp(argv[2],"notification-loan")) notification_loans();
        else if (!strcmp(argv[2],"debugger-reparent")) debugger_reparent();
        else if (!strcmp(argv[2],"debugger-signal-wait")) debugger_signal_wait_entry();
        else if (!strcmp(argv[2],"debugger-release")) borrowed_debugger_release();
        else if (!strcmp(argv[2],"debugger-registers")) debugger_register_observations();
        else if (!strcmp(argv[2],"wait-observation")) private_wait_observation();
        else if (!strcmp(argv[2],"bootstrap")) bootstrap_reservation();
        else if (!strcmp(argv[2],"udp-connect")) udp_connect_immediate();
        else if (!strcmp(argv[2],"socket-control")) {
            socket_control_lengths(); inet_send_custody(); descriptor_service_queries();
        }
        else return 2;
        return 0;
    }
    statistics_record_boundary();
    signal_sender_credentials();
    child_notice_order();
    child_notice_selectors();
    terminal_cleanup_broker();
    terminal_cleanup_shm();
    signal_query_fallback();
    deferred_continuations();
    entry_mapping_cancellation();
    execution_request_boundary();
    descriptor_checkpoint();
    filter_registration_ownership();
    svc_fence_lost_reader();
    svc_debugger_ownership();
    execution_completion();
    execution_register_boundary();
    descriptor_capture_admission();
    retained_continuation_custody();
    borrowed_action_cleanup_race();
    resident_file_waiter_custody();
    repair_late_terminal();
    repair_lost_stop(1);
    socket_wait_selection();
    signal_frame_records();
    filesystem_control_metadata();
    borrowed_interrupt();
    borrowed_replay_pstate();
    borrowed_close_release_receipt();
    borrowed_close_gate();
    borrowed_continuations();
    native_child_membership();
    retained_replacement();
    retained_early_final();
    retained_registration_cancel();
    retained_actor_lifetimes();
    retained_retirement_shared_parent();
    retained_retirement_already_stopped();
    retained_retirement_notice();
    private_wait_selection();
    with_buffer_wakeup(private_wait_buffer_cancel);
    parked_checkpoint_ownership();
    native_signal_entry();
    signal_execution_admission();
    pending_signal_wakeup(); signal_wait_preparation(); signal_wait_cancellation();
    exclusive_signal_entry();
    native_signal_query();
    logical_signal_frame();
    direct_signal_query();
    with_buffer_wakeup(signal_buffer_pressure);
    external_signal_target();
    debugger_delivery_mask();
    policy_signal_observation();
    signal_descriptor_rollback();
    relocated_service_sites();
    descriptor_command_selection();
    file_lock_selection();
    native_scalar_selection();
    file_effect_selection();
    descriptor_service_queries();
    retained_child_selection();
    signal_operation_masks();
    signal_descriptor_readiness();
    signal_immediate_waits();
    debugger_boundary_demand();
    debugger_resume_priority();
    debugger_index_lifetime();
    debugger_reparent();
    group_listen_publication();
    newborn_group_wake();
    birth_stop_replacement();
    debugger_newborn_group();
    native_terminal_journal();
    debugger_observed_syscalls();
    debugger_register_observations();
    private_wait_observation();
    signal_wait_selection();
    pending_queue_scan(); pending_signal_ownership(); debugger_pending_queues(); signalfd_information();
    debug_host_exit();
    cancel_stopped_child();
    cancellation_owner_boundary();
    filter_publication();
    filter_listener_ownership();
    trace_policy_admission();
    filter_birth_order();
    fork_mapping_order();
    filter_unobserved_peer();
    filter_preflight_order();
    filter_replay_ownership();
    receive_error_queue();
    nonblocking_socket_admission();
    udp_connect_immediate();
    socket_control_lengths();
    inet_send_custody();
    resident_receive_admission();
    event_completion();
    busy_control_deadline();
    lost_stop_delivery();
    pair_rollback_custody();
    orphan_loan_retirement();
    readiness_loan_cancellation(0); readiness_loan_cancellation(1);
    readiness_revoke_during_resample();
    readiness_loan_handoff();
    readiness_inbox_order();
    queued_loan_retirement(0); queued_loan_retirement(1);
    provisional_retirement_identity(); loan_pending_lifecycle(); uncertain_loan_with_survivor();
    resident_loan_retirement();
    resident_loan_abandonment();
    readiness_local_duplicate();
    readiness_resident_native();
    with_buffer_wakeup(readiness_transport_pressure);
    readiness_restore_failure();
    signal_shield_ownership();
    typed_transfer_ownership();
    denied_domain_path();
    metadata_mask_mutation();
    metadata_policy_wait();
    metadata_replay_completion();
    metadata_policy_delivery();
    readiness_publication_eviction();
    readiness_terminal_replacement();
    readiness_return_replacement();
    process_snapshot();
    memory_context_capture();
    memory_shared_mutations();
    memory_observation_routes();
    entry_revocation_lost_stop();
    stopped_path_admission();
    exec_peer_discovery();
    machine_context_admission();
    native_alias_routing();
    execution_context_contract();
    entry_wait_ownership();
    processor_controls();
    svc_client_lifetime();
    receive_layouts();
    single_capture();
    native_capture();
    duplicate_retirement_order();
    host_view_transitions();
    host_file_admission();
    fd_native_admission();
    fd_native_retirement();
    scalar_activation_order();
    pair_selector_scope();
    selector_actor_scope();
    duplicate_admission(0); duplicate_admission(1);
    fd_shared_mutations(); private_descriptor_table(); pidfd_shared_birth();
    process_shared_waits(); process_remote_repair(); close_shared_completion();
    process_signal_admission();
    duplicate_close_transport();
    native_ioctl_route();
    readiness_ignored_effect();
    queued_actions();
    readiness_deferred_peer();
    readiness_private_capture_receipt();
    barrier_admission(); readiness_admission_order(); readiness_entry_interrupt(); readiness_signal_return(); readiness_parked_signal_return(); readiness_cancel_entry(); readiness_pending_signal_cancel(); readiness_admission_identity(); entry_fence_ownership(); control_deadlines(); pid_collection_waiters(); terminal_buffer_completion(); ioctl_publication_completion(); notification_queue(); virtual_listener_lifetime(); notification_policy_binding(); md_test_seccomp_notify(); with_buffer_wakeup(buffered_io_pressure); prepared_input(); captured_writes(); repair_events(); repair_retirement(); quiescent_birth(); event_accounting();
    for (unsigned mode=0;mode<4;++mode) {
        completed_open(mode,SIGUSR1); completed_open(mode,SIGRTMAX);
    }
    handshake_waits(); readiness_poll_observers();
    provider_wait_restarts(); provider_wait_boundaries(); wait_admission_wakeup(); readiness_wait_retirement(); readiness_expired_observer(); readiness_timespec_compat(); debugger_wait_cancellation(); debugger_shared_waits();
    process_wait_signal_receipts();
    memory_shared_detach();
    freezer_entry_return();
    adapter_native_receipts();
    duplicate_entry_receipts();
    mapping_shared_provider();
    mapping_lost_before_call();
    mapping_shared_admission();
    scalar_stopped_transport();
    bootstrap_reservation();
    signal_stop_after_exit();
    signal_group_resource();
    thread_exit_target();
    stopped_call_context();
    allocation_terminal_journal();
    allocation_during_table_copy();
    proc_call_context();
    image_entry_identity();
    for (unsigned order=0;order<6;++order) for (int descriptor=0;descriptor<2;++descriptor)
        completed_notification_orders(order,descriptor);
    puts("PASS notification completion: six kernel cancellation/reentry orders, FD/error custody and conflict rejection");
    for (unsigned order=0;order<8;++order) for (int descriptor=0;descriptor<2;++descriptor)
        completed_notification_bind(order,descriptor);
    puts("PASS notification bind: live lazy patch, private-stack interruption and single retained FD/error delivery");
    terminal_cleanup_custody();
    terminal_observation_idempotent();
    terminal_observation_inheritance();
    replaced_capture(); borrowed_debugger_release();
    borrowed_action_terminal();
    native_wait_custody(0,0);
    native_wait_custody(0,1);
    native_wait_custody(1,0);
    native_wait_custody(1,1);
    puts("PASS native wait: direct private IO, shared completion and intact terminal event after displacement");
    borrowed_terminal_replacement();
    retirement_preparation_terminal();
    retirement_preparation_blocked();
    admission_quiescence();
    service_gate_admission();
    selective_policy_admission();
    repeated_selector_admission();
    typed_selector_admission();
    checkpoint_admission();
    checkpoint_quiescence();
    quiescent_task_ownership(); quiescent_event_custody(); quiescent_service_waits();
    debugger_quiescence();
    debugger_provider_wait();
    debugger_resident_wait();
    debugger_signal_delivery();
    notification_loans();
    terminal_stops();
    debugger_borrowed_stop();
    md_task_checkpoints_clear(&checkpoints);
    puts("PASS supervisor completed open: exhausted buffer, failed adoption and single standard/realtime delivery");
    return 0;
}
