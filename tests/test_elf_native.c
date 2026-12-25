#define _GNU_SOURCE
#include "elf_entry.h"
#include "elf_auxv.h"
#include "path_number.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/prctl.h>

/* The only input image is this installed static PIE. A second entry must
 * start from its own data, not return to the first image's C runtime. */
static volatile int entered;
extern void _start(void);

void md_boot(uintptr_t *stack) {
    struct md_elf_launch launch;
    if (md_elf_launch_init(&launch,stack) || entered || ((uintptr_t)stack & 15))
        md_die("native initial stack",-EINVAL);
    entered = 1;
    char pid[32], uid[32], mode[32], count[32];
    md_decimal(pid,RAW0(getpid));
    md_decimal(uid,RAW0(getuid));
    md_decimal(mode,RAW1(prctl,PR_GET_SECCOMP));
    size_t expected=launch.auxc;
    for (size_t i=0;i<launch.auxc;++i)
        if (launch.auxv[i].a_type==AT_EXECFD || launch.auxv[i].a_type==MD_AT_COOPERATIVE
                || launch.auxv[i].a_type==MD_AT_INTERPRETER) --expected;
    md_decimal(count,expected);
    if (launch.argc!=1) {
        if (launch.auxc!=expected || launch.argc!=6 || !md_equal(launch.argv[0],"native entry") || *launch.argv[1]
                || !md_equal(launch.argv[2],pid) || !md_equal(launch.argv[3],uid)
                || !md_equal(launch.argv[4],mode) || !md_equal(launch.argv[5],count)
                || launch.argv[6] || launch.envc!=1 || !md_equal(launch.env[0],"KEY=a b")
                || !launch.execfn || !md_equal(launch.execfn,"original spelling"))
            md_die("native entry state",-EINVAL);
        static const char pass[] = "PASS independent ELF entry: fresh PIE, argv, env, auxv, PID, UID and seccomp mode\n";
        RAW3(write,1,pass,sizeof(pass)-1);
        RAW1(exit_group,0);
    }

    long fd = RAW4(openat,AT_FDCWD,"/proc/self/exe",O_RDONLY|O_CLOEXEC,0);
    if (fd<0) md_die("open own executable",fd);
    char *args[] = {"native entry","",pid,uid,mode,count,NULL};
    char *env[] = {"KEY=a b",NULL};
    launch.argv = args;
    launch.argc = 6;
    launch.env = env;
    launch.envc = 1;
    launch.execfn = "original spelling";
    struct md_elf_entry entry;
    struct md_elf_layout program;
    int error = md_elf_layout_read((int)fd,0,&program);
    if (!error) error = md_elf_prepare(&launch,&program,-1,&entry);
    if (error) md_die("prepare own executable",error);
    if (RAW1(close,fd) || entry.program!=entry.entry || entry.entry==(uintptr_t)_start
            || entry.auxc!=expected || entry.auxv[entry.auxc].a_type!=AT_NULL)
        md_die("native image identity",-EINVAL);
    md_elf_enter_native(entry.entry,entry.stack);
}
