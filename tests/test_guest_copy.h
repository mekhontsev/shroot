#ifndef SHROOT_TEST_GUEST_COPY_H
#define SHROOT_TEST_GUEST_COPY_H
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <ucontext.h>

/* Standalone adapter fixtures do not have a supervisor to complete a copy
 * fault. Only synchronous faults in the production copy range are EFAULT. */
extern char md_guest_copy_begin[],md_guest_copy_end[];
static volatile sig_atomic_t md_test_copy_faults;
static void md_test_copy_fault(int signal,siginfo_t *info,void *context) {
    ucontext_t *uc=context;
    assert((signal==SIGSEGV || signal==SIGBUS) && info->si_code>0);
    assert(uc->uc_mcontext.pc>=(uintptr_t)md_guest_copy_begin
        && uc->uc_mcontext.pc<(uintptr_t)md_guest_copy_end);
    ++md_test_copy_faults;
    uc->uc_mcontext.regs[0]=(uint64_t)-EFAULT;
    uc->uc_mcontext.pc=uc->uc_mcontext.regs[30];
}
static inline void md_test_guest_copy_init(void) {
    struct sigaction action={.sa_sigaction=md_test_copy_fault,.sa_flags=SA_SIGINFO};
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGSEGV,&action,NULL) && !sigaction(SIGBUS,&action,NULL));
}
#endif
