#define _GNU_SOURCE
#include "fd_table_observation.h"
#include "task_descriptor.h"
#include "task_status.h"
#include "directory_record.h"
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

void md_fd_range_archive_release(struct md_fd_range_archive **owner) {
    free(*owner); *owner=NULL;
}
int md_fd_range_archive_page(struct md_fd_range_archive **owner,unsigned action,unsigned long offset,
        unsigned first,unsigned last,struct md_fd_range_page *page) {
    struct md_fd_range_archive *log=*owner;
    unsigned used=log ? log->count : 0,block=sizeof(page->numbers)/sizeof(*page->numbers);
    if (action==MD_RANGE_LOAD) {
        if (offset>=used) return -EINVAL;
        unsigned n=used-(unsigned)offset;
        if (n>block) n=block;
        memcpy(page->numbers,log->fds+offset,n*sizeof(int));
        return (int)n;
    }
    if (action!=MD_RANGE_APPEND || offset!=used) return -EINVAL;
    unsigned count=page->count;
    if (!count || count>block || count>(unsigned)INT_MAX-used) return -EINVAL;
    int numbers[sizeof(page->numbers)/sizeof(int)];
    memcpy(numbers,page->numbers,count*sizeof(int));
    int previous=used ? log->fds[used-1] : -1;
    for (unsigned i=0;i<count;i++) {
        int fd=numbers[i];
        if (fd<=previous || !md_fd_number_possible((unsigned)fd) || (unsigned)fd<first || (unsigned)fd>last)
            return -EINVAL;
        previous=fd;
    }
    unsigned need=used+count;
    if (!log || need>log->capacity) {
        unsigned cap=log ? (log->capacity>(unsigned)INT_MAX/2 ? (unsigned)INT_MAX : log->capacity*2) : block;
        if (cap<need) cap=need;
        struct md_fd_range_archive *grown=realloc(log,sizeof(*log)+(size_t)cap*sizeof(int));
        if (!grown) return -ENOMEM;
        *owner=log=grown; log->capacity=cap;
    }
    memcpy(log->fds+used,numbers,count*sizeof(int)); log->count=need;
    return 0;
}

static int entry_number(const char *name) {
    if (!strcmp(name,".") || !strcmp(name,"..")) return -1;
    unsigned value=0;
    if (!*name) return -EPROTO;
    for (;*name;++name) {
        if (*name<'0' || *name>'9' || value>((unsigned)INT_MAX-(*name-'0'))/10) return -EPROTO;
        value=value*10+(*name-'0');
    }
    return md_fd_number_possible(value) ? (int)value : -EPROTO;
}
static int64_t range_page(int directory,unsigned first,unsigned last,int64_t cursor,struct md_fd_range_page *page) {
    if (cursor && lseek(directory,cursor,SEEK_SET)<0) return -errno;
    unsigned used=0;
    char buffer[4096];
    for (;;) {
        ssize_t size;
        do { size=syscall(SYS_getdents64,directory,buffer,sizeof(buffer)); } while (size<0 && errno==EINTR);
        if (size<=0) { page->count=used; return size<0 ? -errno : 0; }
        for (size_t at=0;at<(size_t)size;) {
            struct md_directory_entry entry;
            if (!md_directory_record_read(buffer+at,(size_t)size-at,&entry)) return -EPROTO;
            int fd=entry_number(buffer+at+offsetof(struct md_directory_entry,name));
            at+=entry.size;
            if (fd==-1) continue;
            if (fd<0) return fd;
            if ((unsigned)fd>last) { page->count=used; return 0; }
            if ((unsigned)fd<first) continue;
            page->numbers[used++]=fd;
            if ((unsigned)fd==last) { page->count=used; return 0; }
            if (used==sizeof(page->numbers)/sizeof(*page->numbers)) {
                if (entry.next<=0 || entry.next==cursor) return -EPROTO;
                page->count=used; return entry.next;
            }
        }
    }
}
void md_fd_range_reader_close(struct md_fd_range_reader *reader) {
    if (!reader->actor) return;
    close(reader->directory);
    *reader=(struct md_fd_range_reader){0};
}
int md_fd_range_reader_read(struct md_fd_range_reader *reader,pid_t actor,unsigned first,unsigned last,
        int64_t cursor,struct md_fd_range_page *page) {
    int error=0;
    if (actor<=0 || first>last || cursor<0 || !page) error=-EINVAL;
    else if (cursor!=reader->next || (reader->actor && actor!=reader->actor)) error=-EPROTO;
    else if (!reader->actor) {
        int fd=md_task_descriptor_directory(actor,O_RDONLY);
        if (fd<0) error=fd;
        else { reader->actor=actor; reader->directory=fd; }
    }
    /* Only the payload is shared. Never read a continuation or a lifetime
     * decision back from the guest-writable result. */
    int64_t next=error ? error : range_page(reader->directory,first,last,cursor,page);
    if (next<=0) md_fd_range_reader_close(reader);
    else reader->next=next;
    /* A hidden task directory can look absent even while its owner is alive.
     * Do not infer an empty table or retry access through another identity. */
    if (next==-ENOENT || next==-EACCES || next==-EPERM || next==-EMFILE || next==-ENFILE)
        return MD_FD_RANGE_NO_DIRECTORY;
    if (next<0) return (int)next;
    page->next=next; return 0;
}
int md_fd_private_cleanup_page(pid_t actor,unsigned first,struct md_fd_range_page *page) {
    /* Closing slots may invalidate ordinal proc cookies. Never reuse the
     * previous offset after mutation, even when some low slots are retained. */
    struct md_fd_range_reader reader={0};
    int error=md_fd_range_reader_read(&reader,actor,first,UINT_MAX,0,page);
    md_fd_range_reader_close(&reader);
    if (error!=MD_FD_RANGE_NO_DIRECTORY) return error;
    long capacity=md_task_fd_capacity(actor);
    if (capacity<0) return (int)capacity;
    page->slots=(unsigned)capacity;
    return 0;
}
/* Proc emits numeric entries in allocation order. A receive installs the
 * lowest available slots in that same order; control/header faults can leave
 * only a prefix. Bounded storage depends on parcel size, not RLIMIT_NOFILE. */
static int scan(const struct md_fd_table_observation *o, int *candidates,unsigned *visible) {
    if (lseek(o->directory,0,SEEK_SET)<0) return -errno;
    char buffer[4096];
    unsigned index=0, installed=0, total=0;
    long next=0, previous=-1;
    for (;;) {
        ssize_t size;
        do { size=syscall(SYS_getdents64,o->directory,buffer,sizeof(buffer)); } while (size<0 && errno==EINTR);
        if (size<0) return -errno;
        if (!size) break;
        for (size_t at=0;at<(size_t)size;) {
            struct md_directory_entry entry;
            if (!md_directory_record_read(buffer+at,(size_t)size-at,&entry)) return -EPROTO;
            int number=entry_number(buffer+at+offsetof(struct md_directory_entry,name));
            if (number<0 && number!=-1) return number;
            at+=entry.size;
            if (number<0) continue;
            if (number<=previous) return -EPROTO;
            previous=number;
            ++total;
            if (index==o->capacity) continue;
            if (candidates) {
                while (next<number && index<o->capacity) candidates[index++]=(int)next++;
                next=(long)number+1;
            } else {
                while (index<o->capacity && o->candidates[index]<number) ++index;
                if (index<o->capacity && o->candidates[index]==number) {
                    if (installed!=index) return -EPROTO;
                    ++installed; ++index;
                }
            }
        }
    }
    *visible=total;
    if (!candidates) return (int)installed;
    while (index<o->capacity) {
        if (!md_fd_number_possible(next)) return -EOVERFLOW;
        candidates[index++]=(int)next++;
    }
    return 0;
}
int md_fd_table_observation_begin(struct md_fd_table_observation *o, int directory, unsigned capacity) {
    if (!o || directory<0 || !capacity || capacity>MD_FD_RECEIPT_MAX) return -EINVAL;
    if (o->capacity) return -EBUSY;
    o->directory=directory; o->capacity=capacity;
    int error=scan(o,o->candidates,&o->visible);
    if (error) *o=(struct md_fd_table_observation){0};
    return error;
}
int md_fd_table_observation_read(const struct md_fd_table_observation *o, int *numbers) {
    if (!o || !o->capacity || !numbers) return -EINVAL;
    unsigned visible;
    int count=scan(o,NULL,&visible);
    if (count>=0 && (visible<o->visible || visible-o->visible!=(unsigned)count)) return -EPROTO;
    if (count>0) memcpy(numbers,o->candidates,(unsigned)count*sizeof(*numbers));
    return count;
}
