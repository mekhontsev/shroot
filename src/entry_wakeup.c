#define _GNU_SOURCE
#include "entry_wakeup.h"
#include "launch_observer.h"
#include "process_owner.h"
#include <sys/signalfd.h>

int md_entry_wakeup_open(void) {
    const int wakes[]={MD_ENTRY_WAKE_SIGNAL, MD_OBSERVER_WAKE};
    return md_process_signal_reserve(wakes,sizeof(wakes)/sizeof(*wakes));
}
int md_entry_wakeup_read(int fd,int *callers,unsigned capacity,int *observer) {
    struct signalfd_siginfo records[32];
    if (capacity>sizeof(records)/sizeof(*records)) capacity=sizeof(records)/sizeof(*records);
    int n=md_process_signal_batch(fd,records,capacity);
    if (n<0) return n;
    int count=0;
    for (int i=0;i<n;++i) {
        if (records[i].ssi_signo==MD_ENTRY_WAKE_SIGNAL && (int)records[i].ssi_code==SI_QUEUE
                && records[i].ssi_int==MD_ENTRY_WAKE_CODE && records[i].ssi_pid)
            callers[count++]=(int)records[i].ssi_pid;
        else if (observer && records[i].ssi_signo==MD_OBSERVER_WAKE && records[i].ssi_code==SI_USER)
            *observer=(int)records[i].ssi_pid;
    }
    return count;
}
