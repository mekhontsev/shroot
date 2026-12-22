#define _GNU_SOURCE
#include "elf_entry.h"
#include "launch_identity.h"
#include "linux_abi.h"
#include "path_number.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static void print(int fd,const char *s) {
    RAW3(write,fd,s,md_length(s));
}

static _Noreturn void fail(const char *path,int error) {
    print(2,"shroot-native: ");
    print(2,path);
    print(2,": ");
    switch (-error) {
    case EACCES: case EPERM: print(2,"permission denied"); break;
    case ENOENT: print(2,"file not found"); break;
    case ENOEXEC: print(2,"unsupported or invalid ARM64 ELF"); break;
    default: {
        char number[32];
        md_decimal(number,(unsigned)-error);
        print(2,"errno="); print(2,number);
    }
    }
    print(2,"\n");
    RAW1(exit_group,error==-ENOENT ? 127 : 126);
    __builtin_unreachable();
}

static int executable(const char *path) {
    long fd=RAW4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC|O_NOCTTY|O_NONBLOCK,0);
    if (fd<0) fail(path,fd);
    /* Check the same file we will map, including after a rename. */
    long access=RAW4(faccessat2,fd,"",X_OK,AT_EMPTY_PATH|MD_AT_EACCESS);
    if (access<0) fail(path,access);
    return (int)fd;
}

void md_boot(uintptr_t *stack) {
    struct md_elf_launch launch;
    if (md_elf_launch_init(&launch,stack)) fail("initial stack",-EINVAL);
    if (launch.argc<2 || md_equal(launch.argv[1],"--help")) {
        int help=launch.argc>=2;
        print(help ? 1 : 2,"Usage: shroot-native FILE [ARG...]\n"
            "Run a trusted ARM64 ELF as the current user, without a guest or sandbox.\n");
        RAW1(exit_group,help ? 0 : 2);
        __builtin_unreachable();
    }
    if (!md_launch_identity(RAW0(getuid),RAW0(geteuid),RAW0(getgid),RAW0(getegid)))
        fail("host identity",-EACCES);
    for (size_t i=0;i<launch.auxc;++i)
        if (launch.auxv[i].a_type==AT_SECURE && launch.auxv[i].a_un.a_val)
            fail("secure execution",-EACCES);

    ++launch.argv;
    --launch.argc;
    launch.execfn=launch.argv[0];
    int fd=executable(launch.execfn);
    struct md_elf_layout program;
    int error=md_elf_layout_read(fd,0,&program);
    if (error) fail(launch.execfn,error);
    int interpreter=program.interpreter[0] ? executable(program.interpreter) : -1;
    struct md_elf_entry entry;
    error=md_elf_prepare(&launch,&program,interpreter,&entry);
    if (error) fail(launch.execfn,error);
    RAW1(close,fd);
    if (interpreter>=0) RAW1(close,interpreter);
    md_elf_enter_native(entry.entry,entry.stack);
}
