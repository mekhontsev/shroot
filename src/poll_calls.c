#include "poll_calls.h"
#include "adapter_buffer.h"
#include "raw.h"
#include "interception.h"
#include <errno.h>
#include <limits.h>

static long input(struct md_poll_frame *f,const unsigned long *a) {
    if (!f->count) return 0;
    if (!f->select) {
        long error=md_read_memory(f->items,(void *)(a[0]+f->offset*sizeof(struct pollfd)),
            f->count*sizeof(struct pollfd));
        if (error) return error;
    } else {
        _Static_assert(MD_POLL_CHUNK%64==0,"select chunks start on a mask word");
        unsigned long bits[3][MD_POLL_CHUNK/64]={0};
        size_t bytes=((f->count+63)/64)*sizeof(unsigned long);
        for (unsigned set=0;set<3;++set) if (a[1+set]) {
            long error=md_read_memory(bits[set],(void *)(a[1+set]+f->offset/8),bytes);
            if (error) return error;
        }
        for (unsigned i=0;i<f->count;++i) {
            unsigned long bit=1UL<<(i%64);
            short events=(bits[0][i/64]&bit ? POLLIN|POLLRDNORM|POLLRDBAND : 0)
                |(bits[1][i/64]&bit ? POLLOUT|POLLWRNORM|POLLWRBAND : 0)
                |(bits[2][i/64]&bit ? POLLPRI : 0);
            f->items[i]=(struct pollfd){events ? (int)(f->offset+i) : -1,events,0};
        }
        return 0;
    }
    for (unsigned i=0;i<f->count;++i) f->items[i].revents=0;
    return 0;
}
static long output(struct md_poll_frame *f,const unsigned long *a,long *selected) {
    if (!f->select) {
        for (unsigned i=0;i<f->count;++i) {
            long error=md_write_memory((void *)(a[0]+(f->offset+i)*sizeof(struct pollfd)
                +offsetof(struct pollfd,revents)),&f->items[i].revents,sizeof(short));
            if (error) return error;
        }
        return 0;
    }
    for (unsigned set=0;set<3;++set) if (a[set+1]) {
        unsigned long bits[MD_POLL_CHUNK/64]={0};
        for (unsigned i=0;i<f->count;++i) {
            short asked=f->items[i].events,ready=f->items[i].revents;
            int match=set==0 ? (asked&POLLIN) && (ready&(POLLIN|POLLRDNORM|POLLRDBAND|POLLHUP|POLLERR))
                : set==1 ? (asked&POLLOUT) && (ready&(POLLOUT|POLLWRNORM|POLLWRBAND|POLLERR))
                : (asked&POLLPRI) && (ready&POLLPRI);
            if (match) { bits[i/64]|=1UL<<(i%64); ++*selected; }
        }
        long error=md_write_memory((void *)(a[set+1]+f->offset/8),bits,((f->count+63)/64)*sizeof(*bits));
        if (error) return error;
    }
    return 0;
}
/* Only a blocking mixed wait needs private kernel operands. The kernel writes
 * the results here while the shared transport slot serves another caller. */
static __attribute__((noinline)) long parked_wait(struct md_poll_frame **frame,unsigned count,int select) {
    _Alignas(struct md_poll_park) unsigned char local[MD_POLL_PARK_BYTES(MD_POLL_CHUNK,1)];
    struct md_poll_park *park=count<=MD_POLL_CHUNK ? (void *)local : (void *)(*frame)->park_address;
    if (!park) {
        long address=md_guest_buffer_control(MD_BUFFER_READINESS_WAIT,0,MD_POLL_ALLOCATE);
        if (address<=0) return address ? address : -EPROTO;
        park=(void *)address;
    }
    size_t bytes=MD_POLL_PARK_BYTES(count,select)-sizeof(*park);
    long result=MD_EPOLL_PARK;
    do {
        struct md_poll_frame *f=*frame;
        if (result==MD_EPOLL_PARK) {
            park->timeout=f->wait.timeout; park->mask=f->wait.mask;
            park->signal[0]=(uintptr_t)&park->mask; park->signal[1]=sizeof(park->mask);
            memcpy(park->native,md_poll_native(f),bytes);
        } else {
            memcpy(md_poll_native(f),park->native,bytes);
        }
        struct md_adapter_input reply=md_guest_buffer_start(MD_BUFFER_READINESS_WAIT,
            result==MD_EPOLL_PARK ? (uintptr_t)park : 0,result);
        result=reply.value; *frame=reply.buffer;
    } while (result==MD_EPOLL_PARK || result==MD_POLL_COLLECT);
    return result;
}
long md_poll_call(long nr,const unsigned long *a,unsigned long prepared) {
    int select=nr==SYS_pselect6;
    int suspend=nr==SYS_rt_sigsuspend;
    unsigned long count=suspend ? 0 : select ? a[0] : a[1];
    if (count>INT_MAX) return -EINVAL;
    long result=0;
    long memory=prepared ? (long)prepared : md_guest_buffer_control(MD_BUFFER_TAKE,md_poll_bytes(count),0);
    if (memory<0) return memory;
    struct md_poll_frame *f=(void *)memory;
    md_epoll_frame_begin(&f->wait);
    f->offset=0; f->elapsed=0; f->select=select; f->total=count;
    unsigned long timeout=suspend ? 0 : select ? a[4] : a[2];
    unsigned long mask=suspend ? a[0] : select ? 0 : a[3],size=suspend ? a[1] : select ? 0 : a[4];
    if (suspend && size!=8) result=-EINVAL;
    if (suspend && !mask) result=-EFAULT;
    if (select && a[5]) {
        struct { unsigned long mask,size; } sig;
        result=md_read_memory(&sig,(void *)a[5],sizeof(sig));
        if (!result) { mask=sig.mask; size=sig.size; }
    }
    if (!result && mask) {
        if (size!=8) result=-EINVAL;
        else result=md_read_memory(&f->wait.mask,(void *)mask,8);
        f->wait.masked=1;
    }
    if (!result && timeout) {
        result=md_read_memory(&f->wait.timeout,(void *)timeout,sizeof(f->wait.timeout));
        f->wait.timed=1;
        if (!result && (f->wait.timeout.tv_sec<0 || f->wait.timeout.tv_nsec<0
                || f->wait.timeout.tv_nsec>=1000000000)) result=-EINVAL;
    }
    struct timespec original=f->wait.timeout;
    f->count=count>MD_POLL_CHUNK ? MD_POLL_CHUNK : count;
    if (!result) result=input(f,a);
    if (!result) result=md_guest_buffer_control(MD_BUFFER_POLL_BEGIN,0,0);
    while (result==MD_POLL_LOAD) {
        result=input(f,a);
        if (!result) result=md_guest_buffer_control(MD_BUFFER_POLL_LOAD,0,0);
    }
    if (result==MD_EPOLL_PARK) result=parked_wait(&f,(unsigned)count,select);
    if (result>=0 && result!=MD_EPOLL_NATIVE) {
        long selected=0;
        for (unsigned offset=0;offset<count;offset+=MD_POLL_CHUNK) {
            long error=offset ? md_guest_buffer_control(MD_BUFFER_POLL_COPY,offset,0) : 0;
            if (!error) error=output(f,a,&selected);
            if (error) { result=error; break; }
        }
        if (select && result>=0) result=selected;
    }
    if (result!=MD_EPOLL_NATIVE && (result>=0 || result==-EINTR) && timeout) {
        int64_t elapsed=f->elapsed;
        struct timespec remaining=original;
        remaining.tv_sec-=elapsed/1000000000LL; remaining.tv_nsec-=elapsed%1000000000LL;
        if (remaining.tv_nsec<0) { --remaining.tv_sec; remaining.tv_nsec+=1000000000; }
        if (remaining.tv_sec<0) remaining=(struct timespec){0};
        /* Like the native syscall, an unwritable timeout does not lose ready events. */
        md_write_memory((void *)timeout,&remaining,sizeof(remaining));
    }
    return md_adapter_buffer_finish(0,result==MD_EPOLL_NATIVE ? MD_CALL_NATIVE : result);
}
