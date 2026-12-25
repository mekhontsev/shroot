#define _GNU_SOURCE
#include "shroot.h"
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQUESTED "/absent/ld-test.so"

/* Only the interpreter runs. No host library or toolchain default loader
 * should be able to satisfy this image's PT_INTERP. */
static void program(const char *path) {
    struct image { Elf64_Ehdr header; Elf64_Phdr ph[2]; char name[sizeof(REQUESTED)]; };
    const struct image image={
        .header={.e_ident={ELFMAG0,ELFMAG1,ELFMAG2,ELFMAG3,ELFCLASS64,ELFDATA2LSB,EV_CURRENT},
            .e_type=ET_DYN,.e_machine=EM_AARCH64,.e_version=EV_CURRENT,.e_entry=8,
            .e_ehsize=sizeof(Elf64_Ehdr),.e_phoff=offsetof(struct image,ph),
            .e_phnum=2,.e_phentsize=sizeof(Elf64_Phdr)},
        .ph={{.p_type=PT_LOAD,.p_flags=PF_R|PF_X,.p_filesz=sizeof(image),.p_memsz=sizeof(image)},
            {.p_type=PT_INTERP,.p_offset=offsetof(struct image,name),.p_filesz=sizeof(REQUESTED)}},
        .name=REQUESTED
    };
    int fd=open(path,O_CREAT|O_EXCL|O_WRONLY,0700);
    assert(fd>=0 && write(fd,&image,sizeof(image))==(ssize_t)sizeof(image) && !close(fd));
}

int main(int argc,char **argv) {
    assert(argc==5);
    const char *runtime=argv[2], *cli=argv[4];
    char loader[PATH_MAX],file[PATH_MAX],link[PATH_MAX];
    assert(realpath(argv[3],loader));
    assert(snprintf(file,sizeof(file),"%s/program file",argv[1])<(int)sizeof(file));
    assert(snprintf(link,sizeof(link),"%s/loader link",argv[1])<(int)sizeof(link));
    program(file);
    assert(!symlink(loader,link));
    shroot_context *context;
    assert(!shroot_context_open(runtime,&context));
    const char *args[]={"alias",file,loader,"start",NULL};
    struct shroot_interpreter entries[]={{REQUESTED ".other","/absent/other"},{REQUESTED,link}};
    struct shroot_host_options options={.program=file,.interpreters=entries,.interpreter_count=2};
    shroot_job *job=NULL;
    for (int full=0;full<=1;++full) {
        options.profile=full ? SHROOT_HOST_FULL : SHROOT_HOST_NATIVE;
        for (size_t n=1;n<=2;++n) {
            options.interpreter_count=n;
            assert(!shroot_host_launch(context,&options,args,NULL,&job));
            struct shroot_result result;
            assert(!shroot_job_wait(job,0,&result) && !shroot_job_close(job));
            assert(!result.signal && !result.error && result.exit_code==(n==1 ? 127 : 42));
        }
        pid_t pid=fork();
        assert(pid>=0);
        if (!pid) {
            execl(cli,cli,"--runtime",runtime,"exec",full ? "--host=full" : "--host",
                "--interpreter",REQUESTED,link,"--argv0","alias","--",file,file,loader,"start",(char *)NULL);
            _exit(126);
        }
        int status;
        assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==42);
    }
    entries[0].requested=REQUESTED;
    assert(shroot_host_launch(context,&options,args,NULL,&job)==-EINVAL && !job);
    entries[0].requested="relative";
    assert(shroot_host_launch(context,&options,args,NULL,&job)==-EINVAL && !job);
    shroot_context_close(context);
    assert(!unlink(link) && !unlink(file));
    puts("PASS mapped interpreter: CLI and library, exact name, origin, argv, execve and execveat");
    return 0;
}
