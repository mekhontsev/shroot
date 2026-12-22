#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>

static volatile sig_atomic_t delivered;

static void alarm_handler(int signo) {
    (void)signo;
    delivered=1;
}

int main(int argc,char **argv) {
    assert(argc==2 && !mkdir(argv[1],0700));
    char *other=NULL;
    assert(asprintf(&other,"%s-other",argv[1])>0 && !mkdir(other,0700));
    const char *target[]={argv[1],other};
    char *match[2];
    for (unsigned i=0;i<2;i++) assert(asprintf(&match[i]," %s ",target[i])>0);
    FILE *stream=fopen("/proc/self/mountinfo","re");
    assert(stream);
    sigset_t alarms;
    assert(!sigemptyset(&alarms) && !sigaddset(&alarms,SIGALRM));
    assert(!sigprocmask(SIG_BLOCK,&alarms,NULL));
    struct sigaction action={.sa_handler=alarm_handler};
    assert(!sigemptyset(&action.sa_mask) && !sigaction(SIGALRM,&action,NULL));
    struct itimerval timer={.it_interval={0,500},.it_value={0,500}};
    assert(!setitimer(ITIMER_REAL,&timer,NULL));
    char *line=NULL;
    size_t capacity=0;
    for (unsigned i=0;i<32;i++) {
        /* A complete but stale table must not satisfy the next read. */
        unsigned current=i%2;
        assert(!mount("tmpfs",target[current],"tmpfs",0,NULL));
        rewind(stream);
        unsigned hits[2]={0};
        /* No SA_RESTART or EINTR retry: refresh must finish in the guest libc. */
        assert(!sigprocmask(SIG_UNBLOCK,&alarms,NULL));
        while (getline(&line,&capacity,stream)>=0) {
            assert(strstr(line," - "));
            for (unsigned j=0;j<2;j++) hits[j]+=strstr(line,match[j])!=NULL;
        }
        assert(!sigprocmask(SIG_BLOCK,&alarms,NULL));
        assert(hits[current]==1 && !hits[1-current] && feof(stream) && !ferror(stream));
        assert(!umount2(target[current],MNT_DETACH));
    }
    assert(!setitimer(ITIMER_REAL,&(struct itimerval){0},NULL));
    free(line);
    free(match[0]); free(match[1]); free(other);
    assert(delivered && !fclose(stream));
    puts("PASS libc mountinfo refresh under signals without SA_RESTART");
    return 0;
}
