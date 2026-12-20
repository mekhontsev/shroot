#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
extern long faulting_call(const void *,uint64_t *,long);
extern char faulting_load[];
__asm__(".text\n.global faulting_call\nfaulting_call:\nmov x9,x0\nmov x5,xzr\nmov x8,x2\n"
    ".global faulting_load\nfaulting_load:\nldr x5,[x9]\nsvc #0\nstr x5,[x1]\nret\n");
static volatile sig_atomic_t faults;
static uint64_t good=42;
static void *bad;
static void fault(int signal,siginfo_t *info,void *context) {
    ucontext_t *u=context;
    if (signal!=SIGSEGV || info->si_addr!=bad || u->uc_mcontext.pc!=(uintptr_t)faulting_load) _exit(70);
    ++faults; u->uc_mcontext.regs[9]=(uintptr_t)&good;
}
int main(int argc,char **argv) {
    int patched=argc==2 && !strcmp(argv[1],"patched");
    assert(argc==1 || patched || (argc==2 && !strcmp(argv[1],"original")));
    struct sigaction action={.sa_sigaction=fault,.sa_flags=SA_SIGINFO};
    sigemptyset(&action.sa_mask); assert(!sigaction(SIGSEGV,&action,NULL));
    bad=mmap(NULL,4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); assert(bad!=MAP_FAILED);
    uint64_t loaded=0;
    for (unsigned i=0;i<512;++i) assert(faulting_call(&good,&loaded,SYS_getpid)==getpid() && loaded==good);
    loaded=0;
    assert(faulting_call(bad,&loaded,SYS_getpid)==getpid() && faults==1 && loaded==good);
    /* A native PID query need not cause a discovery stop. Warm the same
     * instruction with a guest identity query before testing lazy resume. */
    for (unsigned i=0;i<32;++i) assert(faulting_call(&good,&loaded,SYS_getuid)==getuid() && loaded==good);
    uintptr_t site=(uintptr_t)faulting_load+4;
    uint32_t instruction=*(const volatile uint32_t *)site;
    assert(patched ? (instruction&0xfc000000)==0x14000000 : instruction==0xd4000001);
    loaded=0;
    assert(faulting_call(bad,&loaded,SYS_getuid)==getuid() && faults==2 && loaded==good);
    assert(!munmap(bad,4096));
    puts("PASS SVC fault: original instruction PC, fault address and handler-edited resume");
    printf("SVC_FAULT {\"pc\":\"%#" PRIxPTR "\",\"instruction\":%" PRIu32 ",\"faults\":%d}\n",
        site,instruction,faults);
}
