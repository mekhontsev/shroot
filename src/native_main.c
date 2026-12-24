#define _GNU_SOURCE
#include "client_protocol.h"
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

static _Noreturn void fail(int client,const char *path,int error) {
    if (client) md_client_complete(error);
    print(2,"shroot: native loader: ");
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

static int executable(int client,const char *path) {
    long fd=RAW4(openat,AT_FDCWD,path,O_RDONLY|O_CLOEXEC|O_NOCTTY|O_NONBLOCK,0);
    if (fd<0) fail(client,path,fd);
    /* Check the same file we will map, including after a rename. */
    long access=RAW4(faccessat2,fd,"",X_OK,AT_EMPTY_PATH|MD_AT_EACCESS);
    if (access<0) fail(client,path,access);
    return (int)fd;
}

void md_boot(uintptr_t *stack) {
    struct md_elf_launch launch;
    if (md_elf_launch_init(&launch,stack)) fail(0,"initial stack",-EINVAL);
    int client=launch.argc>1 && md_equal(launch.argv[1],SHROOT_CLIENT_OPTION);
    size_t prefix=client ? 3 : 2;
    if (launch.argc<=prefix || (client ? !md_equal(launch.argv[2],"0") : !md_equal(launch.argv[1],"--")))
        fail(0,"arguments",-EINVAL);
    if (client && md_client_admit(0)) fail(0,"client admission",-EPROTO);
    if (!md_launch_identity(RAW0(getuid),RAW0(geteuid),RAW0(getgid),RAW0(getegid)))
        fail(client,"host identity",-EACCES);
    for (size_t i=0;i<launch.auxc;++i)
        if (launch.auxv[i].a_type==AT_SECURE && launch.auxv[i].a_un.a_val)
            fail(client,"secure execution",-EACCES);

    launch.argv+=prefix;
    launch.argc-=prefix;
    launch.execfn=launch.argv[0];
    int fd=executable(client,launch.execfn);
    struct md_elf_layout program;
    int error=md_elf_layout_read(fd,0,&program);
    if (error) fail(client,launch.execfn,error);
    int interpreter=program.interpreter[0] ? executable(client,program.interpreter) : -1;
    struct md_elf_entry entry;
    error=md_elf_prepare(&launch,&program,interpreter,&entry);
    if (error) fail(client,launch.execfn,error);
    RAW1(close,fd);
    if (interpreter>=0) RAW1(close,interpreter);
    /* Direct entry does not perform a kernel exec to drop the control FD. */
    if (client) RAW1(close,SHROOT_CLIENT_FD);
    md_elf_enter_native(entry.entry,entry.stack);
}
