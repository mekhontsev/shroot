#define _GNU_SOURCE
#include "epoll_wait.h"
#include "event_wait.h"
#include <errno.h>
#include <limits.h>
#include <sys/syscall.h>

int md_epoll_wait_initialize(struct md_epoll_wait *w,const struct md_epoll_frame *frame,int64_t started) {
    w->deadline=INT64_MAX;
    if (!frame->timed) return 0;
    if (!frame->timeout.tv_sec && !frame->timeout.tv_nsec) { w->deadline=0; return 0; }
    w->started=started ? started : md_event_now();
    if (w->started<0) return (int)w->started;
    int64_t room=INT64_MAX-frame->timeout.tv_nsec;
    if (w->started<=room && frame->timeout.tv_sec<=(room-w->started)/1000000000LL)
        w->deadline=w->started+frame->timeout.tv_sec*1000000000LL+frame->timeout.tv_nsec;
    return 0;
}
int64_t md_epoll_wait_remaining(const struct md_epoll_wait *w) {
    if (!w->deadline || w->deadline==INT64_MAX) return w->deadline;
    int64_t now=md_event_now();
    if (now<0) return now;
    return now<w->deadline ? w->deadline-now : 0;
}
void md_epoll_wait_cancel(struct md_epoll_wait *w) {
    if (w->job.started) md_ipc_io_job_cancel(&w->job);
}
int md_epoll_wait_observe(struct md_epoll_wait *w,struct md_control_epoll *q) {
    int descriptor=md_control_epoll_descriptor(q);
    if (!w->blocking || w->job.started || descriptor<0) return 0;
    w->sources[0]=(struct pollfd){descriptor,POLLIN,0};
    long args[5]={(long)w->sources,1,0,0,8};
    return md_ipc_io_job_start(&w->job,SYS_ppoll,args);
}
static int park_queues(struct md_epoll_wait *w,struct md_control_epoll *q,struct md_epoll_frame *frame,
        uintptr_t address,int descriptor,int task_descriptor,int64_t remaining,
        struct md_task_call_arguments *call,long *out) {
    frame->park=(struct md_epoll_park){.timeout={remaining/1000000000LL,remaining%1000000000LL},
        .queues={{descriptor,POLLIN,0},{task_descriptor,POLLIN,0}},.mask=frame->mask};
    uintptr_t park=address+offsetof(struct md_epoll_frame,park);
    *call=(struct md_task_call_arguments){.number=SYS_ppoll,.value={
        park+offsetof(struct md_epoll_park,queues),task_descriptor<0 ? 1U : 2U,
        remaining==INT64_MAX ? 0 : park+offsetof(struct md_epoll_park,timeout),
        frame->masked ? park+offsetof(struct md_epoll_park,mask) : 0,8}};
    w->blocking=remaining!=0;
    int error=md_epoll_wait_observe(w,q);
    if (error) { *out=error; return 0; }
    return 1;
}
enum { TASK_QUEUE=1, NATIVE_QUEUE, QUEUES_WAIT, TASK_READ, TASK_WRITE, PROVIDER_WRITE, PROVIDER_LAST };
static int task_output(struct md_epoll_wait *w,struct md_epoll_frame *frame,int count,int reading) {
    w->offered=count;
    frame->copy_count=count; frame->copy_offset=w->delivered; frame->copy_read=reading;
    return 2;
}
int md_epoll_wait_provider_offer(struct md_epoll_wait *w,struct md_control_epoll *q,
        struct md_epoll_frame *frame,int capacity,int last) {
    if (capacity<=0 || capacity>MD_EPOLL_EVENTS-w->delivered) return -EINVAL;
    int count=md_control_epoll_collect(q,&w->delivery,frame->events,capacity);
    if (count<=0) return count;
    w->task_phase=last || count==frame->capacity-w->delivered ? PROVIDER_LAST : PROVIDER_WRITE;
    w->blocking=0;
    return task_output(w,frame,count,0);
}
int md_epoll_wait_final_copy(const struct md_epoll_wait *w) {
    return w->task_phase==PROVIDER_LAST;
}
/* A short copy consumes only whole events. A fault after another source
 * succeeded must return the already published prefix, not its errno. */
static int finish_copy(struct md_epoll_wait *w,struct md_control_epoll *q,long value,long *out) {
    if (value>w->offered || !value) value=-EPROTO;
    int copied=value>0 ? (int)value : 0;
    if (w->task_phase==TASK_WRITE) {
        md_control_epoll_task_delivery_finish(q,copied); w->task_copied=1;
    } else md_control_epoll_finish(q,&w->delivery,copied);
    w->delivered+=copied;
    int done=copied<w->offered || w->task_phase==PROVIDER_LAST;
    w->task_phase=0; w->offered=0;
    if (done) *out=w->delivered ? w->delivered : value;
    return done;
}
int md_epoll_wait_task(struct md_epoll_wait *w,struct md_control_epoll *q,
        struct md_epoll_frame *frame,uintptr_t address,long number,int descriptor,
        int completed,long native_result,struct md_task_call_arguments *call,long *out) {
    int capacity=frame->capacity;
    if (capacity<=0 || capacity>MD_EPOLL_EVENTS) { *out=-EINVAL; return 0; }
    int sampled=0;
    if (completed && w->offered) {
        if (finish_copy(w,q,native_result,out)) return 0;
        if (w->delivered==capacity) { *out=w->delivered; return 0; }
    } else if (completed && w->polling_native) {
        md_epoll_wait_cancel(w);
        w->polling_native=0;
        if (native_result<0) { *out=native_result; return 0; }
        /* Poll never consumes an epoll event. Sample even on timeout: a
         * virtual wake, a racing reader or an expired deadline can coincide. */
        w->blocking=0;
    } else if (completed) {
        md_epoll_wait_cancel(w);
        if (native_result<0) { *out=w->delivered ? w->delivered : native_result; return 0; }
        if (native_result>capacity-w->delivered) { *out=-EPROTO; return 0; }
        if (w->delivered) { *out=w->delivered+native_result; return 0; }
        w->delivered=(int)native_result;
        if (md_control_epoll_descriptor(q)>=0 && w->delivered<capacity) {
            int n=md_epoll_wait_provider_offer(w,q,frame,capacity-w->delivered,1);
            if (n>0) return n;
            if (n<0 && !w->delivered) { *out=n; return 0; }
        }
        if (w->delivered) { *out=w->delivered; return 0; }
        w->blocking=1; sampled=1;
    } else if (!w->task_started) {
        w->task_started=1;
        if (md_control_epoll_descriptor(q)<0) w->blocking=1;
        else if (md_control_epoll_turn(q,0)==MD_EPOLL_PROVIDER) {
            int n=md_epoll_wait_provider_offer(w,q,frame,(capacity+1)/2,0);
            if (n<0) { *out=n; return 0; }
            if (n) return n;
        }
    }
    int64_t remaining=w->blocking ? md_epoll_wait_remaining(w) : 0;
    if (remaining<0 || (sampled && !remaining)) { *out=remaining; return 0; }
    w->blocking=remaining!=0;
    frame->timeout=(struct timespec){remaining/1000000000LL,remaining%1000000000LL};
    int count=capacity-w->delivered;
    if (md_control_epoll_descriptor(q)>=0 && !w->delivered && count>1) count=(capacity+1)/2;
    if (w->scalar_timeout_only && number==SYS_epoll_pwait2) {
        if (remaining && remaining!=INT64_MAX && sampled) {
            w->polling_native=1;
            return park_queues(w,q,frame,address,descriptor,-1,remaining,call,out);
        }
        /* Sample with the actual epoll FD before sleeping: poll alone would
         * accept a non-epoll FD and lose the kernel's validation/errno. */
        if (remaining!=INT64_MAX) { remaining=0; w->blocking=0; }
        number=SYS_epoll_pwait;
    }
    unsigned long timeout=number==SYS_epoll_pwait2 ? (remaining==INT64_MAX ? 0
        : address+offsetof(struct md_epoll_frame,timeout))
        : remaining==INT64_MAX ? (unsigned long)-1
        : remaining/1000000>=INT_MAX ? INT_MAX : (unsigned long)((remaining+999999)/1000000);
    *call=(struct md_task_call_arguments){.number=number,.value={(unsigned long)descriptor,
        frame->output+w->delivered*sizeof(struct epoll_event),
        (unsigned long)count,timeout,frame->masked ? address+offsetof(struct md_epoll_frame,mask) : 0,8}};
    int error=md_epoll_wait_observe(w,q);
    if (error) { *out=error; return 0; }
    return 1;
}
int md_epoll_wait_collecting(const struct md_epoll_wait *w) {
    return w->task_phase==TASK_QUEUE || w->task_phase==TASK_READ || w->task_phase==TASK_WRITE;
}
void md_epoll_wait_resample(struct md_epoll_wait *w) {
    w->task_phase=QUEUES_WAIT;
    w->task_sampled=0; w->delivered=0;
}
int md_epoll_wait_task_offer(struct md_epoll_wait *w,struct md_control_epoll *q,
        const struct md_control_actor *actor,struct md_epoll_frame *frame,int native_count) {
    if (frame->capacity<=w->delivered || frame->capacity>MD_EPOLL_EVENTS
            || native_count>frame->capacity-w->delivered) return -EPROTO;
    /* A consuming kernel read validated exactly its returned output slice. */
    int count=md_control_epoll_task_collect(q,actor,frame->task_events,native_count,
        frame->events,native_count ? native_count : frame->capacity-w->delivered);
    if (count<=0) return count;
    w->task_phase=TASK_WRITE;
    return task_output(w,frame,count,0);
}
int md_epoll_wait_task_affine(struct md_epoll_wait *w,struct md_control_epoll *q,
        const struct md_control_actor *actor,struct md_epoll_frame *frame,uintptr_t address,
        int descriptor,int task_descriptor,int completed,long value,
        struct md_task_call_arguments *call,long *out) {
    int capacity=frame->capacity;
    if (capacity<=0 || capacity>MD_EPOLL_EVENTS) { *out=-EINVAL; return 0; }
    w->task_copied=0;
    if (completed) {
        md_epoll_wait_cancel(w);
        if (w->offered && w->task_phase!=TASK_READ) {
            if (finish_copy(w,q,value,out)) return 0;
        } else if (value<0) {
            *out=w->delivered ? w->delivered : value; return 0;
        } else if (w->task_phase==QUEUES_WAIT) {
            w->task_sampled=w->delivered=0;
        } else {
            if (value>capacity-w->delivered) { *out=-EPROTO; return 0; }
            if (w->task_phase==TASK_QUEUE && value>0) {
                w->task_phase=TASK_READ;
                return task_output(w,frame,(int)value,1);
            }
            if (w->task_phase==TASK_QUEUE || w->task_phase==TASK_READ) {
                int native=w->task_phase==TASK_READ ? w->offered : 0;
                w->offered=0;
                value=md_epoll_wait_task_offer(w,q,actor,frame,native);
                if (value<0) { *out=w->delivered ? w->delivered : value; return 0; }
                if (value) return (int)value;
                md_control_epoll_task_delivery_finish(q,0); w->task_copied=1;
            }
            w->delivered+=(int)value;
        }
    }
    if (!w->task_sampled) w->task_first=md_control_epoll_turn(q,1);
    while (w->delivered<capacity && w->task_sampled<MD_EPOLL_SOURCE_COUNT) {
        enum md_epoll_source next=(w->task_first+w->task_sampled++)%MD_EPOLL_SOURCE_COUNT;
        w->blocking=0;
        if (next==MD_EPOLL_PROVIDER) {
            int n=md_epoll_wait_provider_offer(w,q,frame,capacity-w->delivered,0);
            if (n<0) { *out=w->delivered ? w->delivered : n; return 0; }
            if (n) return n;
            continue;
        }
        w->task_phase=next==MD_EPOLL_TASK ? TASK_QUEUE : NATIVE_QUEUE;
        *call=(struct md_task_call_arguments){.number=SYS_epoll_pwait,.value={
            next==MD_EPOLL_TASK ? task_descriptor : descriptor,
            frame->output+w->delivered*sizeof(struct epoll_event),
            capacity-w->delivered,0,frame->masked ? address+offsetof(struct md_epoll_frame,mask) : 0,8}};
        return 1;
    }
    if (w->delivered) { *out=w->delivered; return 0; }
    int64_t remaining=md_epoll_wait_remaining(w);
    if (remaining<=0) { *out=remaining; return 0; }
    w->task_phase=QUEUES_WAIT;
    return park_queues(w,q,frame,address,descriptor,task_descriptor,remaining,call,out);
}
