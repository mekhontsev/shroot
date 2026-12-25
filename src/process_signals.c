#define _GNU_SOURCE
#include "process_owner.h"
#include "raw.h"
#include <errno.h>
#include <signal.h>
#include <sys/signalfd.h>

static const int watched[] = {SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT};
enum { WATCH_COUNT = sizeof(watched)/sizeof(*watched) };
_Static_assert(sizeof(((struct md_process_signals *)0)->previous) ==
    WATCH_COUNT*sizeof(struct md_kernel_action), "saved signal actions");

/* Finish restoring every changed disposition before unblocking the signals. */
static long restore(const int *numbers, unsigned count, const struct md_kernel_action *saved,
        const uint64_t *mask) {
    long error=0;
    while (count) {
        --count;
        long r=RAW4(rt_sigaction,numbers[count],&saved[count],0,sizeof(*mask));
        if (r<0 && !error) error=r;
    }
    long r=RAW4(rt_sigprocmask,SIG_SETMASK,mask,0,sizeof(*mask));
    return error ? error : r;
}

static long watch(const int *numbers, unsigned count, struct md_kernel_action *saved, uint64_t *previous) {
    uint64_t mask=0;
    for (unsigned i=0;i<count;++i) mask|=UINT64_C(1)<<(numbers[i]-1);
    long r=RAW4(rt_sigprocmask,SIG_BLOCK,&mask,previous,sizeof(mask));
    if (r<0) return r;
    struct md_kernel_action action={0};
    unsigned changed=0;
    for (;changed<count;++changed) {
        r=RAW4(rt_sigaction,numbers[changed],&action,&saved[changed],sizeof(mask));
        if (r<0) break;
    }
    if (r>=0) r=RAW4(signalfd4,-1,&mask,sizeof(mask),SFD_CLOEXEC|SFD_NONBLOCK);
    if (r<0) restore(numbers,changed,saved,previous);
    return r;
}
long md_process_signals_open(struct md_process_signals *state) {
    long r=watch(watched,WATCH_COUNT,state->previous,&state->previous_mask);
    state->fd=r<0 ? -1 : (int)r;
    return r;
}
long md_process_signals_restore(const struct md_process_signals *state) {
    return restore(watched,WATCH_COUNT,state->previous,&state->previous_mask);
}
int md_process_signal_reserve(const int *numbers, unsigned count) {
    if (!count || count>WATCH_COUNT) return -EINVAL;
    for (unsigned i=0;i<count;++i) if (numbers[i]<1 || numbers[i]>64) return -EINVAL;
    struct md_kernel_action saved[WATCH_COUNT];
    uint64_t previous;
    return (int)watch(numbers,count,saved,&previous);
}
int md_process_signal_batch(int fd,struct signalfd_siginfo *records,unsigned capacity) {
    if (!capacity) return -EINVAL;
    long bytes;
    do { bytes=RAW3(read,fd,records,capacity*sizeof(*records)); } while (bytes==-EINTR);
    if (bytes==-EAGAIN) return 0;
    if (bytes<0) return (int)bytes;
    if (!bytes || bytes%sizeof(*records)) return -EIO;
    return (int)(bytes/sizeof(*records));
}
int md_process_cancellation(int fd) {
    struct signalfd_siginfo records[WATCH_COUNT];
    int count=md_process_signal_batch(fd,records,WATCH_COUNT);
    if (count<0) return count;
    for (int i=0;i<count;++i)
        if (records[i].ssi_signo!=SIGCHLD) return (int)records[i].ssi_signo;
    return 0;
}
