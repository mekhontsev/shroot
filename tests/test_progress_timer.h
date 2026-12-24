#ifndef MD_TEST_PROGRESS_TIMER_H
#define MD_TEST_PROGRESS_TIMER_H

#include <assert.h>
#include <signal.h>
#include <sys/time.h>

/* A periodic alarm can preempt every sigreturn before the next operation.
 * Keep one alarm in flight and rearm it from the work loop, never the handler. */
static inline void test_progress_alarm(sig_atomic_t *armed, sig_atomic_t delivered) {
    if (*armed!=delivered) return;
    const struct itimerval next={.it_value={0,100}};
    assert(!setitimer(ITIMER_REAL,&next,NULL));
    ++*armed;
}

#endif
