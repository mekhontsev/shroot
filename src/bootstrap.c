#define _GNU_SOURCE
#include "bootstrap.h"
#include "bootstrap_arguments.h"
#include "elf_entry.h"
#include "elf_auxv.h"
#include "namespace.h"
#include "raw.h"
#include "launch_identity.h"
#include "socket_routes.h"
#include "linux_abi.h"
#include "proc_paths.h"
#include "interception.h"
#include "adapter_buffer.h"
#include "fs_buffer.h"
#include "cooperative_entry.h"
#include "svc_runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <signal.h>

struct md_fs md_files;
char md_bootstrap[PATH_MAX];
char md_executable[PATH_MAX];
static struct md_process_image process_image;
static struct md_socket_routes connections;

static int install_route(unsigned kind,const char *source,const char *target) {
    return md_socket_route_add(&connections,kind,source,target);
}

static void publish_guest_image(const struct md_command *command, const struct md_elf_entry *entry) {
    process_image.executable_path = md_executable;
    memcpy(process_image.executable_object,command->object,sizeof(command->object));
    md_proc_image_init(&process_image,entry->arguments,entry->argument_bytes,entry->environment_bytes,
        entry->auxv,(entry->auxc+1)*sizeof(*entry->auxv));
    md_files.image = &process_image;
    md_files.connections = &connections;
}

void md_boot(uintptr_t *kernel_stack) {
    struct md_elf_launch launch;
    if (md_elf_launch_init(&launch,kernel_stack)) md_die("invalid page size", -EINVAL);
    size_t argc = launch.argc;
    char **argv = launch.argv;
    if (!md_launch_identity(RAW0(getuid), RAW0(geteuid), RAW0(getgid), RAW0(getegid)))
        md_die("unsupported host identity or capabilities", -EACCES);
    if (argc == 2 && md_equal(argv[1], "--probe")) {
        long process = RAW2(pidfd_open, RAW0(getpid), 0);
        if (process < 0) md_die("probe pidfd_open", process);
        long check = RAW4(pidfd_send_signal, process, 0, 0, 0);
        RAW1(close, process);
        if (check < 0) md_die("probe pidfd_send_signal", check);
        check = RAW2(prctl, PR_SET_CHILD_SUBREAPER, 1);
        if (check < 0) md_die("probe child subreaper", check);
        check = RAW4(faccessat2, AT_FDCWD, "/proc/self/exe", 1, MD_AT_EACCESS);
        if (check < 0) md_die("probe executable access", check);
        long memory = RAW6(mmap, 0, md_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (memory < 0) md_die("probe memory", memory);
        check = RAW3(mprotect, memory, md_page_size, PROT_READ | PROT_EXEC);
        RAW2(munmap, memory, md_page_size);
        if (check < 0) md_die("probe executable mappings", check);
        check = md_interception_install(0,0);
        if (check < 0) md_die("probe syscall adapter", check);
        register long number __asm__("x8") = SYS_fstat;
        register long result __asm__("x0") = -1;
        register long output __asm__("x1") = 0;
        __asm__ volatile("svc #0" : "+r"(result) : "r"(number), "r"(output) : "memory", "cc");
        if (result != -EBADF) md_die("probe external syscall dispatch", -EIO);
        long frame=md_adapter_buffer_take();
        if (frame<0) md_die("probe mapped request lease",frame);
        check=md_guest_buffer_control(MD_BUFFER_PROBE,0,0);
        long published=check<0 ? check : md_adapter_receive_fd((void *)frame,O_CLOEXEC);
        long released=md_adapter_buffer_release();
        if (check<0) md_die("probe private-table helper",check);
        if (published<0) md_die("probe application descriptor publication",published);
        if (released<0) md_die("probe mapped request release",released);
        struct stat st;
        check=RAW2(fstat,published,&st);
        if (check<0 || !S_ISDIR(st.st_mode)) md_die("probe published directory",check<0 ? check : -ENOTDIR);
        check=RAW3(fcntl,published,F_GETFD,0);
        if (check!=FD_CLOEXEC) md_die("probe published descriptor flags",check<0 ? check : -EIO);
        check=RAW1(close,published);
        if (check<0) md_die("probe close published descriptor",check);
        const char message[] = "shroot: aarch64 syscall adapter ready\nmachine-entry=1\n";
        RAW3(write, 1, message, sizeof(message) - 1);
        RAW1(exit_group, 0);
    }
    int inherited = argc > 1 && md_equal(argv[1], "--resume");
    unsigned root_arg = inherited ? 2 : 1;
    int retained_loader=0, retained_execfd=0;
    const char *mapped_loader=NULL;
    const char *execfn = NULL;
    const char *object = "";
    if (inherited && root_arg + 1 < argc && md_equal(argv[root_arg], "--program-object")) {
        object = argv[root_arg + 1];
        if (md_length(object) != 32) md_die("invalid image identity", -EINVAL);
        for (unsigned i = 0; i < 32; i++)
            if (!((object[i] >= '0' && object[i] <= '9') || (object[i] >= 'a' && object[i] <= 'f')))
                md_die("invalid image identity", -EINVAL);
        root_arg += 2;
    }
    if (inherited && root_arg<argc && md_equal(argv[root_arg],"--retained-loader")) {
        retained_loader=1; ++root_arg;
    } else if (inherited && root_arg+1<argc && md_equal(argv[root_arg],"--mapped-loader")) {
        retained_loader=1;
        mapped_loader=argv[root_arg+1];
        root_arg+=2;
    }
    if (inherited && root_arg<argc && md_equal(argv[root_arg],"--retained-execfd")) {
        retained_execfd=1; ++root_arg;
    }
    if (inherited && root_arg + 1 < argc && md_equal(argv[root_arg], "--execfn")) {
        execfn = argv[root_arg + 1];
        if (!*execfn) md_die("missing executable invocation", -EINVAL);
        root_arg += 2;
    }
    static struct md_bootstrap_arguments plan;
    long r=md_bootstrap_arguments(&plan,argv+root_arg,inherited,install_route);
    if (r<0) md_die("invalid bootstrap arguments",r);
    if (mapped_loader && (!plan.interpreters.count || mapped_loader[0]!='/'))
        md_die("invalid interpreter origin",-EINVAL);
    int namespace=plan.namespaced;
    r = RAW4(readlinkat, AT_FDCWD, "/proc/self/exe", md_bootstrap, sizeof(md_bootstrap) - 1);
    if (r < 0) md_die("read bootstrap identity", r);
    md_bootstrap[r] = 0;
    if (!plan.root) {
        md_files.host_files=plan.host;
        if (plan.interpreters.count) md_files.interpreters=&plan.interpreters;
    } else if (namespace) {
        if (md_copy(md_files.endpoint,sizeof(md_files.endpoint),plan.root) || !md_files.endpoint[0])
            md_die("invalid namespace endpoint",-EINVAL);
    } else {
        if (plan.root[0] != '/' || md_copy(md_files.root, sizeof(md_files.root), plan.root))
            md_die("rootfs must be an absolute path", -EINVAL);
        size_t root_len = md_length(md_files.root);
        while (root_len > 1 && md_files.root[root_len - 1] == '/') md_files.root[--root_len] = 0;
        if (root_len == 1) md_die("host root is not a guest rootfs", -EINVAL);
        if (!inherited) {
            if ((r = RAW1(chdir, md_files.root)) < 0) md_die("enter rootfs", r);
            /* Relative paths and proc-FD links use the kernel's canonical path.
             * Retain that same identity through later exec without moving cwd. */
            r = RAW2(getcwd, md_files.root, sizeof(md_files.root));
            if (r < 0) md_die("resolve rootfs", r);
            if (md_equal(md_files.root,"/")) md_die("host root is not a guest rootfs", -EINVAL);
        }
    }
    r = md_interception_install(inherited,plan.observe_code_writes);
    if (r < 0) md_die("install syscall adapter", r);
    int machine_admitted=!!(r&MD_INTERCEPTION_MACHINE);
    int cooperative=!!(r&MD_INTERCEPTION_COOPERATIVE);
    int statistics=!!(r&MD_INTERCEPTION_STATISTICS);
    if (namespace && !inherited) {
        /* Initial placement uses the same authenticated descriptor publication
         * and native cwd completion as later chdir, before loading guest code. */
        long root=md_namespace_open(&md_files,AT_FDCWD,plan.cwd,O_PATH|O_DIRECTORY|O_CLOEXEC,0);
        if(root<0) md_die("open namespace root",root);
        r=RAW1(fchdir,root); RAW1(close,root);
        if(r<0) md_die("enter namespace root",r);
    }
    static struct md_command command;
    if (!execfn) execfn = plan.command[0];
    r=md_command_arguments(&command,plan.command[0],plan.command+(inherited || !plan.root));
    if (r<0) md_die("guest arguments",r);
    if (inherited) {
        if (!namespace && *object) md_die("unexpected prepared object identity", -EINVAL);
        memset(command.object, 0, sizeof(command.object));
        md_copy(command.object, sizeof(command.object), object);
        r=md_command_take_images(&command,retained_loader,retained_execfd);
    } else if (namespace) r=md_command_initial(&md_files,&command);
    else r=md_command_direct(&md_files,&command,AT_FDCWD,command.path,0,0);
    if (r < 0) { md_command_close(&command); md_die("prepare guest program", r); }
    r = md_copy(md_executable, sizeof(md_executable), command.path);
    if (r < 0) md_die("guest identity", r);
    const char *name = md_executable;
    for (const char *p = name; *p; ++p) if (*p == '/') name = p + 1;
    r = RAW2(prctl, PR_SET_NAME, name);
    if (r < 0) md_die("guest process name", r);
    if (!namespace && !inherited) {
        r = md_interception_map_image(command.fd);
        if (r<0) md_die("admit guest program",r);
    }
    if (command.mapped_loader[0]) mapped_loader=command.mapped_loader;
    Elf64_auxv_t extra[3];
    size_t extra_count=0;
    if (cooperative) extra[extra_count++]=(Elf64_auxv_t){
        .a_type=MD_AT_COOPERATIVE, .a_un.a_val=(uintptr_t)&md_cooperative_entry};
    if (command.execfd>=0) extra[extra_count++]=(Elf64_auxv_t){
        .a_type=AT_EXECFD, .a_un.a_val=(unsigned)command.execfd};
    if (mapped_loader) extra[extra_count++]=(Elf64_auxv_t){
        .a_type=MD_AT_INTERPRETER, .a_un.a_val=(uintptr_t)mapped_loader};
    launch.argv = command.args.values;
    launch.argc = command.args.count;
    launch.execfn = execfn;
    launch.extra = extra;
    launch.extra_count = extra_count;
    struct md_elf_entry entry;
    struct md_elf_layout program;
    r = md_elf_layout_read(command.fd,0,&program);
    if (!r) r = md_elf_prepare(&launch,&program,command.interpreter_fd,&entry);
    if (r<0) md_die("prepare guest ELF",r);
    publish_guest_image(&command,&entry);
    command.execfd=-1; /* AT_EXECFD transfers ownership to the interpreter. */
    md_command_close(&command);
    if (namespace && machine_admitted)
        md_svc_runtime_prepare(entry.program,entry.entry,launch.hwcap,statistics);
    md_interception_enter_image(entry.entry,entry.stack,&process_image,entry.auxv,(unsigned)entry.auxc,
        md_svc_runtime.frames!=0);
}
