#ifndef MD_PROCESS_ARGUMENTS_H
#define MD_PROCESS_ARGUMENTS_H
#include "proc_paths.h"
#include "arguments.h"
#include <errno.h>
#include <stdint.h>

struct md_image_stream {
    long (*read)(void *,uintptr_t,void *,size_t);
    void *context;
    uintptr_t next;
    size_t remaining, title_page;
};

/* Linux's setproctitle convention: a replaced final argv NUL selects one
 * string, bounded by one page and the contiguous startup argument/environment
 * area. Select once per snapshot, even if the transfer takes several reads. */
static inline int md_process_arguments_begin(struct md_image_stream *s,
        const struct md_process_image *image,size_t page_size) {
    size_t arguments=image->argument_bytes, environment=image->environment_bytes;
    uintptr_t start=(uintptr_t)image->arguments;
    if (arguments>MD_EXEC_BYTES || environment>MD_EXEC_BYTES
            || arguments>SIZE_MAX-environment || start>UINTPTR_MAX-arguments-environment) return -EPROTO;
    s->next=start;
    s->remaining=arguments;
    s->title_page=0;
    char last=0;
    if (arguments && s->read(s->context,start+arguments-1,&last,1)==1 && last) {
        s->title_page=page_size;
        s->remaining=arguments+environment;
        if (s->remaining>page_size) s->remaining=page_size;
    }
    return 0;
}

static inline long md_image_stream_read(void *context,void *out,size_t capacity) {
    struct md_image_stream *s=context;
    if (capacity>s->remaining) capacity=s->remaining;
    if (!capacity) return 0;
    if (!s->title_page) {
        long n=s->read(s->context,s->next,out,capacity);
        if (n<=0) return n;
        if ((size_t)n>capacity) return -EIO;
        s->next+=(size_t)n;
        s->remaining-=(size_t)n;
        return n;
    }
    /* Never put environment bytes past the first NUL into a shared slot. */
    size_t copied=0;
    while (copied<capacity) {
        char bytes[256];
        size_t count=s->title_page-s->next%s->title_page;
        if (count>capacity-copied) count=capacity-copied;
        if (count>sizeof(bytes)) count=sizeof(bytes);
        long result=s->read(s->context,s->next,bytes,count);
        if (result<0) return result;
        if (!result) { s->remaining=0; break; }
        if ((size_t)result>count) return -EIO;
        s->next+=(size_t)result;
        s->remaining-=(size_t)result;
        for (long i=0;i<result;++i) {
            ((char *)out)[copied++]=bytes[i];
            if (!bytes[i]) { s->remaining=0; return (long)copied; }
        }
    }
    return (long)copied;
}
#endif
