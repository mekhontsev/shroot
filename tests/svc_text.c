#define _GNU_SOURCE
#include "svc_text.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

extern unsigned char md_svc_lab_call[];

static int prepare(int backing,uintptr_t address,size_t page,uint32_t branch) {
    if (ftruncate(backing,(off_t)page)) return -errno;
    int source=open("/proc/self/mem",O_RDONLY|O_CLOEXEC);
    if (source<0) return -errno;
    char *writer=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED,backing,0);
    int error=writer==MAP_FAILED ? -errno : 0;
    for (size_t done=0;!error && done<page;) {
        ssize_t n=pread(source,writer+done,page-done,(off_t)(address+done));
        if (n<0 && errno==EINTR) continue;
        if (n<=0) error=n ? -errno : -EIO;
        else done+=(size_t)n;
    }
    close(source);
    if (writer==MAP_FAILED) return error;
    if (!error) {
        uint32_t *site=(void *)(writer+((uintptr_t)md_svc_lab_call-address));
        if (*site!=UINT32_C(0xd4000001)) error=-EINVAL;
        else {
            *site=branch;
            __builtin___clear_cache(writer,writer+page);
        }
    }
    if (munmap(writer,page) && !error) error=-errno;
    return error;
}

int md_test_svc_install_branch(uint32_t branch) {
    size_t page=(size_t)getpagesize();
    uintptr_t address=(uintptr_t)md_svc_lab_call&~(uintptr_t)(page-1);
    if (((uintptr_t)md_svc_lab_call&3) || (branch&UINT32_C(0xfc000000))!=UINT32_C(0x14000000)) return -EINVAL;
    int fd=memfd_create("svc-text",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    if (fd<0) return -errno;
    int error=prepare(fd,address,page,branch);
    if (!error && fcntl(fd,F_ADD_SEALS,F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_WRITE|F_SEAL_SEAL)) error=-errno;
    if (!error) {
        /* Admit an immutable executable mapping before replacing our fixture
         * page. No writer or backing descriptor survives installation. */
        char *rx=mmap(NULL,page,PROT_READ|PROT_EXEC,MAP_PRIVATE,fd,0);
        if (rx==MAP_FAILED) error=-errno;
        else if (mremap(rx,page,page,MREMAP_MAYMOVE|MREMAP_FIXED,(void *)address)==MAP_FAILED) {
            error=-errno; munmap(rx,page);
        } else __builtin___clear_cache((char *)address,(char *)address+page);
    }
    close(fd);
    return error;
}
