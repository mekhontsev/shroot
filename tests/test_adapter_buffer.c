#define _GNU_SOURCE
#include "adapter_buffer.h"
#include "interception.h"
#include "raw.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

size_t md_page_size=4096;
static atomic_uint calls;
static int admitted;

long md_bootstrap_fd(unsigned operation,unsigned long size,unsigned kind) {
    assert(operation==MD_GUEST_BUFFER && size && kind==MD_STARTUP_READONLY);
    return -EMFILE;
}
long md_raw(long n,long a,long b,long c,long d,long e,long f) {
    (void)n; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    assert(!"unexpected native operation"); return -EIO;
}
long md_guest_buffer_control(unsigned command,unsigned long a,unsigned long b) {
    assert(command==MD_BUFFER_READONLY_INSTALL && !a && !b);
    atomic_fetch_add_explicit(&calls,1,memory_order_relaxed);
    return admitted ? 0 : -EACCES;
}
struct md_adapter_input md_guest_buffer_start(unsigned command,unsigned long a,unsigned long b) {
    (void)command; (void)a; (void)b; assert(!"unexpected buffer start");
    return (struct md_adapter_input){.value=-EIO};
}
long md_guest_buffer_finish(long copied,long result) {
    (void)copied; (void)result; assert(!"unexpected buffer finish"); return -EIO;
}
static void *require_buffer(void *unused) {
    (void)unused;
    for (unsigned i=0;i<1000;++i) assert(!md_adapter_readonly_require());
    return NULL;
}
int main(void) {
    struct md_adapter_input cold=md_adapter_buffer_begin(MD_BUFFER_IDENTITY_QUERY,1,2);
    assert(!cold.buffer && cold.value==-ENOTSUP && md_adapter_buffer_take()==-ENOTSUP);
    assert(md_adapter_readonly_install()==-EMFILE);
    assert(md_adapter_readonly_require()==-EACCES);
    assert(md_adapter_readonly_require()==-EACCES);
    assert(atomic_load(&calls)==2);
    /* Cold preparation is serialized by the supervisor's memory turn. */
    admitted=1;
    assert(!md_adapter_readonly_require() && atomic_load(&calls)==3);
    pthread_t threads[2];
    for (unsigned i=0;i<2;++i) assert(!pthread_create(&threads[i],NULL,require_buffer,NULL));
    for (unsigned i=0;i<2;++i) assert(!pthread_join(threads[i],NULL));
    assert(atomic_load(&calls)==3 && !md_adapter_readonly_install());
    assert(!md_adapter_readonly_require() && atomic_load(&calls)==3);
    puts("PASS adapter readonly admission: retry errors and no service calls after preparation");
}
