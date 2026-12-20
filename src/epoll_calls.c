#include "epoll_calls.h"
#include "adapter_buffer.h"
#include "fs_buffer.h"
#include "fd_inbox.h"
#include "raw.h"
#include "descriptor_capture.h"
#include "interception.h"
#include <errno.h>
#include <limits.h>

void md_epoll_frame_begin(struct md_epoll_frame *f) {
    /* The header is input. Task events and park arguments are filled by the
     * producer; only the public output slice can expose event padding. */
    memset(f,0,offsetof(struct md_epoll_frame,events));
}
static long accept_loan(struct md_epoll_frame *f) {
    int inbox=-1;
    if (f->inbox) {
        inbox=md_fd_inbox_open(&f->name);
        if (inbox<0) return inbox;
    }
    long result=f->admission.number ? md_guest_buffer_replay(&f->admission)
        : md_guest_buffer_admit(MD_FS_BUFFER_EPOLL_LOAN);
    if (inbox<0) return result;
    if (result<0) { md_fd_inbox_close(inbox); return result; }
    return md_fd_inbox_receive(inbox,(pid_t)result,(void *)f->receipt);
}
long md_epoll_call(long nr,const unsigned long *a) {
    long memory=md_adapter_buffer_take();
    if (memory<0) return memory;
    struct md_epoll_frame *f=(void *)memory;
    struct md_epoll_park parked;
    md_epoll_frame_begin(f);
    long result=0;
    if (nr==SYS_epoll_ctl) {
        if ((int)a[1]!=EPOLL_CTL_DEL) result=md_read_memory(&f->event,(void *)a[3],sizeof(f->event));
    } else {
        f->output=a[1];
        int count=(int)a[2];
        if (nr==SYS_epoll_pwait2 && a[3]) {
            result=md_read_memory(&f->timeout,(void *)a[3],sizeof(f->timeout));
            f->timed=1;
            if (!result && (f->timeout.tv_sec<0 || f->timeout.tv_nsec<0 || f->timeout.tv_nsec>=1000000000)) result=-EINVAL;
        } else if (nr==SYS_epoll_pwait && (int)a[3]>=0) {
            f->timed=1; f->timeout=(struct timespec){(int)a[3]/1000,((int)a[3]%1000)*1000000L};
        }
        if (!result && (count<=0 || (unsigned)count>INT_MAX/sizeof(struct epoll_event))) result=-EINVAL;
        f->capacity=count>MD_EPOLL_EVENTS ? MD_EPOLL_EVENTS : count;
        if (!result) memset(f->events,0,(size_t)f->capacity*sizeof(*f->events));
        if (!result && a[4]) {
            if (a[5]!=sizeof(f->mask)) result=-EINVAL;
            else result=md_read_memory(&f->mask,(void *)a[4],sizeof(f->mask));
            f->masked=1;
        }
    }
    if (!result) {
        struct md_adapter_input reply=md_guest_buffer_start(MD_BUFFER_EPOLL_BEGIN,0,0);
        result=reply.value;
        f=reply.buffer;
    }
    if (result>=MD_FD_CAPTURE_SEND && result<=MD_FD_CAPTURE_CHECK) {
        int fd=(int)a[nr==SYS_epoll_ctl ? 2 : 0];
        const struct md_descriptor_capture_protocol p={MD_FS_BUFFER_EPOLL_ADMIT,MD_BUFFER_EPOLL_CAPTURE_READY,
            MD_BUFFER_EPOLL_CAPTURE_SENT,MD_BUFFER_EPOLL_CAPTURE_OBSERVED,nr==SYS_epoll_ctl ? MD_EPOLL_DONE : MD_EPOLL_LOAN,
            f->admission.number ? &f->admission : NULL};
        result=md_descriptor_capture_inputs(result,&f->capture,&fd,1,&p);
    }
    while (result==MD_EPOLL_LOAN || result==MD_EPOLL_PARK || result==MD_EPOLL_COPY || result==MD_EPOLL_FINAL_COPY) {
        int loan=result==MD_EPOLL_LOAN;
        int park=result==MD_EPOLL_PARK;
        int copying=result==MD_EPOLL_COPY || result==MD_EPOLL_FINAL_COPY;
        long copied=0;
        if (loan) {
            long raw=accept_loan(f);
            copied=raw<0 ? raw : 0;
        }
        if (copying) {
            size_t size=(size_t)f->copy_count*sizeof(*f->events);
            struct epoll_event *output=(void *)(a[1]+(size_t)f->copy_offset*sizeof(*f->events));
            if (f->copy_read) copied=md_read_memory(f->task_events,output,size);
            else {
                while (copied<f->copy_count && !md_write_memory(output+copied,f->events+copied,sizeof(*output)))
                    ++copied;
                if (!copied) copied=-EFAULT;
                if (result==MD_EPOLL_FINAL_COPY) {
                    result=copied>0 ? f->copy_offset+copied : f->copy_offset ? f->copy_offset : copied;
                    break;
                }
            }
        }
        if (park) parked=f->park;
        struct md_adapter_input reply=md_guest_buffer_start(MD_BUFFER_READINESS_WAIT,
            park ? (uintptr_t)&parked : (uintptr_t)copied,result);
        result=reply.value;
        f=reply.buffer;
    }
    if (result>=MD_EPOLL_DONE && result<=MD_EPOLL_DONE+MD_EPOLL_EVENTS) result-=MD_EPOLL_DONE;
    if (result>0 && result!=MD_EPOLL_NATIVE && nr!=SYS_epoll_ctl && result>(int)a[2]) result=-EPROTO;
    return md_adapter_buffer_finish(0,result==MD_EPOLL_NATIVE ? MD_CALL_NATIVE : result);
}
