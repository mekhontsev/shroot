#define _GNU_SOURCE
#include "elf_entry.h"
#include "elf_auxv.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>

/* A tiny test interpreter, independent of the host's libc and ld.so.
 * Replacing the environment must neither discard nor duplicate the rule. */
void md_boot(uintptr_t *stack) {
    struct md_elf_launch in;
    if (md_elf_launch_init(&in,stack) || in.argc!=4 || !md_equal(in.argv[0],"alias"))
        md_die("interpreter argv",-EINVAL);
    unsigned origins=0;
    for (size_t i=0;i<in.auxc;++i) {
        if (in.auxv[i].a_type!=MD_AT_INTERPRETER) continue;
        if (!md_equal((char *)in.auxv[i].a_un.a_val,in.argv[2]))
            md_die("interpreter origin",-EINVAL);
        ++origins;
    }
    char *file=in.argv[1], *phase=in.argv[3];
    if (origins!=1 || !in.execfn) md_die("interpreter handoff",-EINVAL);
    if (md_equal(phase,"descriptor")) {
        if (!md_prefix(in.execfn,"/dev/fd/") || in.envc) md_die("descriptor exec",-EINVAL);
        RAW1(exit_group,42);
    }
    if (!md_equal(in.execfn,file)) md_die("program invocation",-EINVAL);
    char *env[]={NULL};
    if (md_equal(phase,"start")) {
        in.argv[3]="path";
        md_die("host execve",RAW3(execve,file,in.argv,env));
    }
    if (!md_equal(phase,"path") || in.envc) md_die("path exec",-EINVAL);
    long fd=RAW4(openat,AT_FDCWD,file,O_RDONLY|O_CLOEXEC,0);
    if (fd<0) md_die("host executable",fd);
    in.argv[3]="descriptor";
    md_die("host execveat",RAW5(execveat,fd,"",in.argv,env,AT_EMPTY_PATH));
}
