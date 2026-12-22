#define _GNU_SOURCE
#include "fd_range.h"
#include "adapter_buffer.h"
#include "fd_client.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/sched.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

enum mark_operation { MARK_JOURNAL, MARK_ADMIT_SPLIT, MARK_PRIVATE_COPY, CLOSE_INSTALLED };
struct mark_list {
    enum mark_operation operation;
    int committed; /* Split or close: the original table cannot be restored. */
    int local[32],*fds;
    size_t count,capacity,archived,cache;
    struct md_fd_range_page *window;
};

static long archive_batch(struct mark_list *list) {
    size_t at=0,block=sizeof(list->window->numbers)/sizeof(int);
    while (at<list->count) {
        size_t n=list->count-at;
        if (n>block) n=block;
        if (list->fds!=list->window->numbers)
            memcpy(list->window->numbers,list->fds+at,n*sizeof(int));
        list->window->count=(unsigned)n;
        long error=md_guest_buffer_control(MD_BUFFER_FD_RANGE,list->archived,MD_RANGE_APPEND);
        if (error) return error<0 ? error : -EPROTO;
        list->archived+=n; at+=n;
    }
    list->count=0;
    return 0;
}

static long mark_number(struct mark_list *list,size_t index) {
    if (index>=list->archived) return list->fds[index-list->archived];
    size_t block=sizeof(list->window->numbers)/sizeof(int),start=index-index%block;
    if (list->cache!=start) {
        size_t n=list->archived-start;
        if (n>block) n=block;
        /* A failed transfer need not preserve the previous page. */
        list->cache=SIZE_MAX;
        long loaded;
        do loaded=md_guest_buffer_control(MD_BUFFER_FD_RANGE,start,MD_RANGE_LOAD);
        while (loaded==-EINTR);
        if (loaded!=(long)n) return loaded<0 ? loaded : -EPROTO;
        list->cache=start;
    }
    int fd=list->window->numbers[index-start];
    return fd<0 ? -EPROTO : fd;
}

static long grow_journal(struct mark_list *list) {
    if (list->archived || list->fds==list->window->numbers) return archive_batch(list);
    size_t bytes=list->fds==list->local ? md_page_size : list->capacity*2*sizeof(int);
    long memory=RAW6(mmap,0,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (memory==-ENOMEM) return archive_batch(list);
    if (memory<0) return memory;
    memcpy((void *)memory,list->fds,list->count*sizeof(int));
    if (list->fds!=list->local) RAW2(munmap,list->fds,list->capacity*sizeof(int));
    list->fds=(int *)memory; list->capacity=bytes/sizeof(int);
    return 0;
}

static long append(struct mark_list *list,int fd) {
    if (list->count==list->capacity) {
        long error=grow_journal(list);
        if (error) return error;
    }
    list->fds[list->count++]=fd;
    return 0;
}

/* These are internal probes or idempotent flag assignments, including
 * restoration under the same table turn. Never retry a close this way. */
static long slot_flags(int fd,int command,int flags) {
    long result;
    do result=RAW3(fcntl,fd,command,flags); while (result==-EINTR);
    return result;
}

static long visit_slot(struct mark_list *list,int fd,int *installed) {
    if (list->operation==CLOSE_INSTALLED) {
        /* Each close is its own ordered mutation. Never retry a number after
         * consumption: the kernel may already have reused that slot. */
        long result=RAW1(close,fd);
        if (installed) *installed=result!=-EBADF;
        if (result==-EBADF) return 0;
        if (!md_fd_close_committed(result)) return result;
        list->committed=1;
        return 0;
    }
    long flags=slot_flags(fd,F_GETFD,0);
    if (installed) {
        *installed=flags>=0;
        if (flags==-EBADF) return 0;
    }
    if (flags<0) return flags;
    if (flags&FD_CLOEXEC) return 0;
    if (list->operation==MARK_JOURNAL) return append(list,fd);
    /* Check setter admission without modifying the shared table. A
     * reservation has no installed file and is not part of this walk. */
    return slot_flags(fd,F_SETFD,list->operation==MARK_PRIVATE_COPY ? FD_CLOEXEC : 0);
}

static long visit_pages(struct mark_list *list,unsigned *remaining,unsigned last,unsigned *slots,long error) {
    unsigned first=*remaining;
    int64_t cursor=0;
    int previous=-1;
    while (!error) {
        struct md_fd_range_page page;
        memcpy(&page,list->window,offsetof(struct md_fd_range_page,allocation));
        if (page.count>sizeof(page.numbers)/sizeof(*page.numbers)
                || page.next<0 || (page.next && (!page.count || cursor==page.next))) return -EPROTO;
        for (unsigned i=0;i<page.count;++i) {
            int fd=page.numbers[i];
            if (fd<=previous || (unsigned)fd<first || (unsigned)fd>last) return -EPROTO;
            error=visit_slot(list,fd,NULL);
            if (error) return error;
            previous=fd;
        }
        cursor=page.next;
        if (!cursor) return 0;
        error=md_guest_buffer_control(MD_BUFFER_FD_RANGE,cursor,0);
    }
    if (error==MD_FD_RANGE_SHARED) return -EAGAIN;
    if (error==MD_FD_RANGE_NO_DIRECTORY) *slots=list->window->slots;
    else {
        /* Only an observation failed. After an irreversible effect, finish
         * locally without revisiting a slot that may already be reused. */
        if (!list->committed || (error!=-EIO && error!=-ENOMEM && error!=-EINTR && error!=-ETOOMANYREFS))
            return error;
        long capacity=md_guest_buffer_control(MD_BUFFER_FD_CAPACITY,0,0);
        if (capacity>0) *slots=(unsigned)capacity;
    }
    if (previous>=0) *remaining=(unsigned)previous+1;
    return MD_FD_RANGE_NO_DIRECTORY;
}

struct range_probe {
    unsigned long *set;
    size_t bytes;
    int mapped;
    unsigned needed; /* Nonzero for a reservation census, not staging. */
};

static void probe_release(struct range_probe *probe) {
    if (probe->mapped) RAW2(munmap,probe->set,probe->bytes);
}

/* F_GETFD/F_SETFD require an installed file. Linux pselect's validation
 * instead tests the allocation bitmap, which also includes a pending open
 * or accept. Above the fdtable limit the kernel leaves entire words alone.
 * Probe from a small set so an arbitrary high number does not require
 * memory proportional to that number when the actual table is small. */
static long probe_slot(struct range_probe *probe,unsigned fd,int test_allocation) {
    if (!md_fd_number_possible(fd)) return 0;
    enum { BITS=sizeof(unsigned long)*CHAR_BIT };
    if (!test_allocation && fd<BITS) return 1; /* embedded first word */
    size_t limit=test_allocation ? (size_t)fd+1 : ((size_t)fd/BITS+1)*BITS,n=probe->bytes*CHAR_BIT;
    for (;;) {
        if (n>limit) n=limit;
        size_t word=(n-1)/BITS;
        if (word>=probe->bytes/sizeof(*probe->set)) {
            size_t bytes=probe->mapped ? probe->bytes*2 : md_page_size;
            long memory=RAW6(mmap,0,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            if (memory<0) return memory;
            probe_release(probe);
            probe->set=(unsigned long *)memory;
            probe->bytes=bytes;
            probe->mapped=1;
        }
        unsigned long *set=probe->set,bit=1UL<<((n-1)%BITS);
        /* Capacity probes place their sentinel in the copied word's padding:
         * no unrelated file's poll method is called. Only the final probe
         * includes the actual descriptor in its interest set. */
        int examining=test_allocation && n==limit;
        long result;
        do {
            /* Signal interruption belongs to the probe, not the range mark. */
            set[word]=bit;
            struct timespec timeout={0};
            result=RAW6(pselect6,examining ? n : n-1,0,0,set,&timeout,0);
        } while (result==-EINTR);
        int outside=!result && (set[word]&bit);
        /* EBADF leaves the input bit set. Never include a previous hole
         * in the next query, even when the kernel copied nothing back. */
        set[word]=0;
        if (result<0 && (!examining || result!=-EBADF)) return result;
        if (outside) return 0;
        if (n==limit) return result!=-EBADF;
        n=probe->bytes*CHAR_BIT*2;
    }
}

static long table_has(unsigned fd,int test_allocation) {
    unsigned long local[16]={0};
    struct range_probe probe={.set=local,.bytes=sizeof(local)};
    long result=probe_slot(&probe,fd,test_allocation);
    probe_release(&probe);
    return result;
}

void md_guest_allocation_finish(long fd) {
    long receipt=md_fd_control(MD_FD_ATTEMPT_END,0,fd<0 ? -1 : fd,0);
    if (receipt<0) md_die("descriptor allocation receipt",receipt);
    if (!receipt) return;
    if (fd<0) {
        /* Cancellation gives us no FD number. Distinguish a free slot
         * from a surviving reservation before a handler or restart can
         * reuse it. A live file or a failed probe is inconclusive. */
        while (receipt>0) {
            long allocated=table_has((unsigned)receipt-1,1);
            enum md_fd_mark_evidence evidence=MD_FD_MARK_UNKNOWN;
            if (!allocated) evidence=MD_FD_MARK_FREE;
            else if (allocated>0 && slot_flags((int)receipt-1,F_GETFD,0)==-EBADF) evidence=MD_FD_MARK_RESERVED;
            receipt=md_fd_control(MD_FD_MARK_RECHECK,(uint64_t)receipt,evidence,0);
        }
    } else {
        receipt=slot_flags((int)fd,F_SETFD,FD_CLOEXEC);
        if (receipt==-EBADF) receipt=0;
    }
    long released=md_fd_control(MD_FD_RELEASE,0,0,0);
    if (released) md_die("descriptor allocation release",released);
    if (receipt) md_die("descriptor allocation flags",receipt);
}

static long observed_table_has(struct range_probe *probe,unsigned fd,int test_allocation) {
    long result=probe ? probe_slot(probe,fd,test_allocation) : table_has(fd,test_allocation);
    if (result>=0) return result;
    long slots=md_guest_buffer_control(MD_BUFFER_FD_CAPACITY,0,0);
    if (slots>0 && fd>=(unsigned long)slots) return 0;
    /* Capacity cannot distinguish a free slot from a pending allocation. */
    return slots>0 && !test_allocation ? 1 : result;
}

/* An allocator can die between observing its reservation and staging
 * the mark. Check the allocation and file again after admission. A changed
 * slot invalidates the scan before any setter, even if a different attempt
 * let the supervisor accept the mark. An unowned reservation is an error. */
static long stage_reservation(struct range_probe *probe,unsigned fd) {
    long pending=md_fd_control(MD_FD_MARK_PENDING,0,fd,0);
    if (pending && pending!=-EOPNOTSUPP) return pending;
    long allocated=probe_slot(probe,fd,1);
    if (allocated<=0) return allocated<0 ? allocated : 1;
    long flags=slot_flags((int)fd,F_GETFD,0);
    if (flags==-EBADF) return pending;
    return flags<0 ? flags : 1;
}

/* Grow scan blocks geometrically when proc is unavailable: UINT_MAX is a
 * common endpoint, not a reason to probe every possible FD or trust a
 * lowered RLIMIT_NOFILE. A second walk with no journal verifies a shared
 * snapshot, including reservations absent from the installed-file list. */
static long scan_slots(struct mark_list *list,unsigned first,unsigned last,unsigned slots,unsigned *occupied,
        struct range_probe *verify) {
    size_t width=sizeof(unsigned long)*CHAR_BIT,stop=md_fd_number_possible(last) ? (size_t)last+1 : INT_MAX;
    if (slots && stop>slots) stop=slots;
    for (size_t at=first;at<stop;width*=2) {
        size_t count=stop-at;
        size_t end=at+(count>width ? width : count);
        for (size_t start=at;at<end;++at) {
            int installed=0;
            if (!verify) {
                long error=visit_slot(list,(int)at,&installed);
                if (error) return error;
            } else {
                long flags=slot_flags((int)at,F_GETFD,0);
                if (flags==-EBADF) {
                    long allocated=probe_slot(verify,(unsigned)at,1);
                    if (allocated<0) return allocated;
                    if (allocated && !verify->needed) {
                        long staged=stage_reservation(verify,(unsigned)at);
                        if (staged) return staged;
                    } else if (allocated) {
                        flags=slot_flags((int)at,F_GETFD,0);
                        if (flags==-EBADF && !--verify->needed) return 0;
                    }
                }
                if (flags<0 && flags!=-EBADF) return flags;
                installed=flags>=0;
            }
            if (occupied) *occupied+=installed;
            if (!slots && !installed && at==start && count>width) {
                /* Only a hole leaves it ambiguous whether this block starts
                 * beyond the table. An installed FD already answers that. */
                long inside=table_has((unsigned)at,0);
                if (!inside) return 0;
                if (inside<0) {
                    if (!list || !list->committed) return inside;
                    /* A finite suffix can still be completed. For a close
                     * through the end of the table, never replace a failed
                     * bound with INT_MAX destructive calls or a guessed EOF. */
                    long current=md_guest_buffer_control(MD_BUFFER_FD_CAPACITY,0,0);
                    if (current>0) {
                        slots=(unsigned)current;
                        if (stop>slots) stop=slots;
                        if (end>stop) end=stop;
                    } else if (list->operation==CLOSE_INSTALLED && stop==INT_MAX) return inside;
                }
            }
        }
    }
    return 0;
}

long md_guest_ordered_flags(int fd,unsigned command,unsigned plan) {
    long result=RAW2(fcntl,fd,command);
    int reused=0;
    if (command==F_GETFD && !result && plan>1) {
        /* Starting with a live slot excludes it from this census. If all
         * remaining attempts have other reservations, this file cannot be
         * their result. A free slot, failed probe or partial walk cannot
         * supply that evidence. Stop as soon as the count is met. */
        unsigned long local[16]={0};
        struct range_probe probe={.set=local,.bytes=sizeof(local),.needed=plan-1};
        reused=!scan_slots(NULL,0,UINT_MAX,0,NULL,&probe) && !probe.needed;
        probe_release(&probe);
    }
    long released=md_fd_control(MD_FD_RELEASE,0,reused,0);
    if (released) md_die("descriptor observation release",released);
    if (command==F_GETFL) return result<0 ? result : result^plan;
    return !result && !reused ? FD_CLOEXEC : result;
}

static long collect_shared(struct mark_list *list,unsigned first,unsigned last,int *retry,struct range_probe *probe) {
    /* Close/replacement, flag mutations and copies are ordered. Native
     * producers can still fill holes. Under that turn an installed slot
     * cannot go away, so matching populations bracket one complete snapshot.
     * Never hold a turn waiting for an unpublished file. */
    long capacity=md_guest_buffer_control(MD_BUFFER_FD_CAPACITY,0,0);
    unsigned slots=capacity>0 ? (unsigned)capacity : 0;
    unsigned before=0,after=0;
    long error=scan_slots(list,first,last,slots,&before,NULL);
    if (error || before==last-first+1UL) return error;
    if (slots && last>=slots) {
        capacity=md_guest_buffer_control(MD_BUFFER_FD_CAPACITY,0,0);
        slots=capacity>0 ? (unsigned)capacity : 0;
    }
    error=scan_slots(NULL,first,last,slots,&after,probe);
    if (error<0) return error;
    if (error || before!=after) *retry=1;
    return 0;
}

static long visit_range(struct mark_list *list,unsigned first,unsigned last,long initial) {
    unsigned remaining=first,slots=0;
    long error=visit_pages(list,&remaining,last,&slots,initial);
    if (error==MD_FD_RANGE_NO_DIRECTORY)
        error=scan_slots(list,remaining,last,slots,NULL,NULL);
    return error;
}

static long split_table(enum md_range_split split) {
    if (split==MD_RANGE_SPLIT_NATIVE) {
        long result=RAW3(close_range,UINT_MAX,UINT_MAX,CLOSE_RANGE_UNSHARE);
        if (result!=-ENOSYS) return result;
    }
    return RAW1(unshare,CLONE_FILES);
}

long md_guest_range_close(unsigned first,unsigned last,int detach) {
    struct mark_list list={.operation=CLOSE_INSTALLED};
    if (detach) {
        /* Reserve only the buffer. A page sampled before the split could
         * miss a file installed by a peer up to the instant of the copy. */
        if (md_fd_number_possible(first) && first!=last) {
            long memory=md_adapter_buffer_take();
            if (memory<=0) return memory ? memory : -EPROTO;
            list.window=(void *)memory;
        }
        long error=split_table(MD_RANGE_SPLIT_FILES);
        if (error) {
            if (list.window) md_adapter_buffer_release();
            return error;
        }
        list.committed=1;
    }
    if (!md_fd_number_possible(first)) return 0;
    if (first==last) return visit_slot(&list,(int)first,NULL);
    long initial;
    if (detach) initial=md_guest_buffer_control(MD_BUFFER_FD_RANGE,0,MD_RANGE_ENUMERATE);
    else {
        struct md_adapter_input input=md_adapter_buffer_begin(MD_BUFFER_FD_RANGE,0,0);
        if (!input.buffer) return input.value ? input.value : -EPROTO;
        list.window=input.buffer;
        initial=input.value;
    }
    long result=visit_range(&list,first,last,initial);
    long released=md_adapter_buffer_release();
    return result ? result : released;
}

static long split_mark(struct mark_list *list,unsigned first,unsigned last,enum md_range_split split) {
    long error=md_fd_control(MD_FD_USE,0,0,0);
    if (error) return error;
    list->operation=MARK_ADMIT_SPLIT;
    error=visit_range(list,first,last,md_guest_buffer_control(MD_BUFFER_FD_RANGE,0,MD_RANGE_ENUMERATE));
    /* The normal unshare owner evicts loans, prepares the metadata copy
     * and commits it only on success. Never copy a list of FD numbers
     * sampled before that point: a native producer can publish meanwhile. */
    if (!error) error=split_table(split);
    long released=md_fd_control(MD_FD_RELEASE,0,0,0);
    if (error) return error;
    if (released) md_die("release original file table",released);
    list->operation=MARK_PRIVATE_COPY;
    list->committed=1;
    error=visit_range(list,first,last,md_guest_buffer_control(MD_BUFFER_FD_RANGE,0,MD_RANGE_ENUMERATE));
    if (error) md_die("private descriptor flags after unshare",error);
    return 0;
}

static long mark_batch(unsigned first,unsigned last,enum md_range_split split,int *retry) {
    struct md_adapter_input input=md_adapter_buffer_begin(MD_BUFFER_FD_RANGE,0,0);
    if (!input.buffer) return input.value ? input.value : -EPROTO;
    struct mark_list list={.capacity=sizeof(list.local)/sizeof(*list.local),.cache=SIZE_MAX,.window=input.buffer};
    list.fds=list.local;
    int ordered=0;
    long error;
    if (input.value==MD_FD_RANGE_SHARED) {
        if (split) {
            error=split_mark(&list,first,last,split);
            long released=md_adapter_buffer_release();
            if (!error && released) md_die("release private range buffer",released);
            return error;
        }
        struct range_probe probe={.set=list.window->allocation,.bytes=sizeof(list.window->allocation)};
        memset(probe.set,0,probe.bytes);
        error=observed_table_has(&probe,first,0);
        if (error>0) {
            error=md_fd_control(MD_FD_USE,0,0,0);
            if (!error) {
                ordered=1;
                /* The first setter also admits the complete journal. Keep
                 * small lists in the lease; spill whole pages only on growth. */
                list.fds=list.window->numbers;
                list.capacity=sizeof(list.window->numbers)/sizeof(int);
                error=collect_shared(&list,first,last,retry,&probe);
                if (!error && !*retry) {
                    if (list.archived) error=archive_batch(&list);
                    else list.window->count=(unsigned)list.count;
                }
            }
        }
        probe_release(&probe);
    } else {
        error=visit_range(&list,first,last,input.value);
    }
    /* Only a private local journal can give the buffer back before mutation. */
    int leased=1;
    if ((!ordered && !list.archived) || error || *retry) {
        long released=md_adapter_buffer_release(); leased=0;
        if (!error) error=released;
    }
    size_t applied=0;
    while (!error && !*retry && applied<list.archived+list.count) {
        long fd=mark_number(&list,applied);
        error=fd<0 ? fd : slot_flags((int)fd,F_SETFD,FD_CLOEXEC);
        if (!error) ++applied;
    }
    if (!error && split) error=split_table(split);
    if (!error && leased) {
        error=md_adapter_buffer_release();
        if (!error) leased=0;
    }
    if (error) while (applied) {
        long fd=mark_number(&list,--applied);
        long restored=fd<0 ? fd : slot_flags((int)fd,F_SETFD,0);
        if (restored<0) error=restored;
    }
    if (leased) md_adapter_buffer_release();
    if (ordered) {
        long released=md_fd_control(MD_FD_RELEASE,0,!!error || *retry,0);
        if (!error) error=released;
    }
    if (!ordered && list.fds!=list.local) RAW2(munmap,list.fds,list.capacity*sizeof(int));
    return error;
}

long md_guest_range_mark(unsigned first,unsigned last,enum md_range_split split) {
    if (!md_fd_number_possible(first)) return split ? split_table(split) : 0;
    if (first==last && !split) {
        long result=slot_flags((int)first,F_SETFD,FD_CLOEXEC);
        if (result!=-EBADF) return result;
        result=observed_table_has(NULL,first,1);
        if (result<=0) return result;
        /* Installation or cancellation may have won the race. A free
         * slot needs no mark; a still reserved one can survive exec. */
        result=slot_flags((int)first,F_SETFD,FD_CLOEXEC);
        if (result!=-EBADF) return result;
        result=observed_table_has(NULL,first,1);
        if (result<=0) return result;
        /* Stage a surviving reservation under the same ordered turn
         * and with the same revalidation as a wider range. */
    }
    for (;;) {
        int retry=0;
        long error=mark_batch(first,last,split,&retry);
        if (error || !retry) return error;
    }
}
