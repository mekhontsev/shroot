#define _GNU_SOURCE
#include "bootstrap.h"
#include "host_open.h"
#include "raw.h"
#include "test_host_fifo.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

struct md_fs md_files;
char md_bootstrap[PATH_MAX], md_executable[PATH_MAX];
char md_hostname[MD_HOSTNAME_SIZE];

static void image(int directory, const char *name, int interpreted) {
    unsigned char bytes[4096] = {0};
    Elf64_Ehdr *header = (void *)bytes;
    *header = (Elf64_Ehdr){.e_type = ET_DYN, .e_machine = EM_AARCH64, .e_version = EV_CURRENT,
        .e_entry = 256, .e_phoff = sizeof(*header), .e_ehsize = sizeof(*header),
        .e_phentsize = sizeof(Elf64_Phdr), .e_phnum = interpreted ? 2 : 1};
    memcpy(header->e_ident, ELFMAG, SELFMAG);
    header->e_ident[EI_CLASS] = ELFCLASS64; header->e_ident[EI_DATA] = ELFDATA2LSB;
    header->e_ident[EI_VERSION] = EV_CURRENT;
    Elf64_Phdr *segment = (void *)(bytes + sizeof(*header));
    segment[0] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R | PF_X,
        .p_filesz = sizeof(bytes), .p_memsz = sizeof(bytes)};
    if (interpreted) {
        strcpy((char *)bytes + 512, "/loader");
        segment[1] = (Elf64_Phdr){.p_type = PT_INTERP, .p_offset = 512, .p_filesz = 8};
    }
    int fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL, 0700); assert(fd >= 0);
    assert(write(fd, bytes, sizeof(bytes)) == sizeof(bytes) && !close(fd));
}
static void reject_nonregular(int base,const char *path) {
    struct md_command command;
    char *args[]={"nonregular",NULL};
    assert(!md_command_arguments(&command,*path ? path : "/dev/fd/123",args));
    assert(md_command_direct(&md_files,&command,base,path,0,0)==-EACCES);
    assert(command.fd==-1 && command.interpreter_fd==-1 && command.execfd==-1);
    md_command_close(&command);
}
int main(int argc, char **argv) {
    md_page_size = (size_t)sysconf(_SC_PAGESIZE);
    assert(argc == 2 && !mkdir(argv[1], 0700));
    assert(realpath(argv[1], md_files.root));
    int directory = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC); assert(directory >= 0);
    image(directory, "program", 1); image(directory, "loader", 0);
    assert(!symlinkat("program", directory, "alias"));
    struct md_command command;
    char *args[] = {"custom-argv-zero", "argument", NULL};
    struct rlimit saved;
    assert(!getrlimit(RLIMIT_NOFILE, &saved));
    int slot = dup(directory), last = dup(directory);
    assert(slot >= 0 && last > slot);
    assert(!close(slot) && !close(last));
    struct rlimit limit = saved;
    limit.rlim_cur = last+1;
    assert(!setrlimit(RLIMIT_NOFILE, &limit));
    assert(!md_command_arguments(&command,"/alias",args));
    int status = md_command_direct(&md_files,&command,AT_FDCWD,command.path,0,0);
    assert(!setrlimit(RLIMIT_NOFILE, &saved));
    if (status) fprintf(stderr, "prepare: %s (%d)\n", strerror(-status), status);
    assert(!status);
    assert(command.fd >= 0 && command.interpreter_fd >= 0 && command.fd != command.interpreter_fd);
    assert(!strcmp(command.path, "/program") && command.args.count == 2);
    assert(!strcmp(command.args.values[0], args[0]) && !strcmp(command.args.values[1], args[1]));
    assert(fcntl(command.fd, F_GETFD) == FD_CLOEXEC && fcntl(command.interpreter_fd, F_GETFD) == FD_CLOEXEC);
    struct md_command relative;
    assert(!md_command_arguments(&relative,"alias",args));
    assert(!md_command_direct(&md_files,&relative,directory,"alias",0,0));
    assert(!strcmp(relative.path, "/program"));
    md_command_close(&relative);
    assert(!unlinkat(directory, "loader", 0));
    int replacement = openat(directory, "loader", O_WRONLY | O_CREAT | O_EXCL, 0700);
    assert(replacement >= 0 && write(replacement, "invalid", 7) == 7 && !close(replacement));
    assert(!md_elf_validate(command.interpreter_fd, 1));
    int program = command.fd, loader = command.interpreter_fd;
    md_command_close(&command); md_command_close(&command);
    assert(fcntl(program, F_GETFD) == -1 && errno == EBADF);
    assert(fcntl(loader, F_GETFD) == -1 && errno == EBADF);
    assert(!md_command_arguments(&command,"/program",args));
    assert(md_command_direct(&md_files,&command,AT_FDCWD,command.path,0,0) == -ENOEXEC);
    assert(command.fd == -1 && command.interpreter_fd == -1);
    md_command_close(&command);
    assert(!unlinkat(directory, "loader", 0)); image(directory, "loader", 0);
    reject_nonregular(AT_FDCWD,"/");
    int channel[2];
    assert(!pipe2(channel,O_CLOEXEC) && !close(channel[1]));
    reject_nonregular(channel[0],"");
    assert(fcntl(channel[0],F_GETFD)==FD_CLOEXEC && !close(channel[0]));
    if (md_test_host_fifo(directory,"pipe",0700)) {
        reject_nonregular(AT_FDCWD,"/pipe");
        assert(!unlinkat(directory,"pipe",0));
    }
    program = openat(directory, "program", O_RDONLY | O_CLOEXEC); assert(program >= 0);
    int pin = openat(directory, "program", O_PATH | O_CLOEXEC); assert(pin >= 0);
    assert(!md_host_anonymous_file(program,NULL));
    int sealable=fcntl(program,F_GET_SEALS)>=0;
    assert(!unlinkat(directory, "program", 0));
    struct stat unlinked;
    assert(!fstat(program,&unlinked) && !unlinked.st_nlink);
    assert(md_host_anonymous_file(program,&unlinked)==sealable);
    assert(!md_host_anonymous_file(pin,NULL));
    int inputs[]={program,pin};
    for (unsigned i=0;i<2;++i) {
        int input=inputs[i];
        assert(!md_command_arguments(&command,"/dev/fd/123",args));
        assert(!md_command_direct(&md_files,&command,input,"",0,0));
        assert(command.fd>=0 && command.fd!=input && command.interpreter_fd>=0);
        assert(!strcmp(command.path, "/dev/fd/123"));
        md_command_close(&command);
        assert(fcntl(input,F_GETFD)==FD_CLOEXEC && !close(input));
    }
    assert(!unlinkat(directory, "alias", 0) && !unlinkat(directory, "loader", 0));
    assert(!close(directory) && !rmdir(argv[1]));
    puts("PASS prepared command: pinned loader replacement, borrowed/unlinked ELF, argv, identity and descriptor cleanup");
}
