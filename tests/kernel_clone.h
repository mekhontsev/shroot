#ifndef MD_TEST_KERNEL_CLONE_H
#define MD_TEST_KERNEL_CLONE_H
#include <assert.h>
#include <errno.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdarg.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

/* Kernel-ABI fixtures deliberately create tasks without libc thread state.
 * musl's public clone wrapper rejects that contract before entering the kernel.
 * The child must not use pthread/TLS services or share libc state concurrently. */
extern long md_test_clone_kernel(int (*)(void *),void *,unsigned,void *,pid_t *,void *,pid_t *);
__asm__(".pushsection .text\n.local md_test_clone_kernel\n.type md_test_clone_kernel,%function\n"
    "md_test_clone_kernel:\nstp x19,x20,[sp,#-32]!\nstr x30,[sp,#16]\n"
    "mov x19,x0\nmov x20,x3\nmov w0,w2\nmov x2,x4\nmov x3,x5\nmov x4,x6\n"
    "and x1,x1,#-16\nmov x8,#220\nsvc #0\ncbnz x0,1f\n"
    "mov x0,x20\nblr x19\nmov x8,#93\nsvc #0\nbrk #0\n"
    "1: ldr x30,[sp,#16]\nldp x19,x20,[sp],#32\nret\n"
    ".size md_test_clone_kernel,.-md_test_clone_kernel\n.popsection\n");
static inline int md_test_clone(int (*entry)(void *),void *stack,int flags,void *argument,...) {
    pid_t *parent=NULL,*child=NULL; void *tls=NULL;
    if (flags&(CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|CLONE_SETTLS|CLONE_PIDFD)) {
        va_list args; va_start(args,argument);
        parent=va_arg(args,pid_t *); tls=va_arg(args,void *); child=va_arg(args,pid_t *);
        va_end(args);
    }
    if (!(flags&(CLONE_THREAD|CLONE_SETTLS|CLONE_CHILD_CLEARTID)))
        return clone(entry,stack,flags,argument,parent,tls,child);
    long result=md_test_clone_kernel(entry,stack,(unsigned)flags,argument,parent,tls,child);
    if (result<0) { errno=(int)-result; return -1; }
    return (int)result;
}

/* EVENT_WAIT: clear_child_tid releases the stack, not necessarily every
 * task resource. The fixture watchdog bounds a missing exit. With only
 * CHILD_SETTID the initial marker may still be visible to the parent. */
static inline void md_test_wait_tid(pid_t *address,pid_t expected) {
    int current;
    while ((current=__atomic_load_n(address,__ATOMIC_ACQUIRE))) {
        assert(current>0 && (!expected || current==expected));
        long result=syscall(SYS_futex,address,FUTEX_WAIT,current,NULL,NULL,0);
        assert(!result || (result==-1 && (errno==EINTR || errno==EAGAIN)));
    }
}

/* Same TGID with an independent file table. As for md_test_clone, the
 * callback has no libc thread state. The caller waits before using it again. */
static inline void md_test_private_files(int (*entry)(void *),void *arg) {
    size_t size=65536;
    void *stack=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(stack!=MAP_FAILED);
    int flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID;
    pid_t tid=-1;
    int child=md_test_clone(entry,(char *)stack+size,flags,arg,&tid,NULL,&tid);
    assert(child>0);
    md_test_wait_tid(&tid,child);
    assert(!munmap(stack,size));
}
#endif
