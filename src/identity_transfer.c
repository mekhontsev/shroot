#include "identity_transfer.h"
#include "adapter_buffer.h"
#include "interception.h"
#include "raw.h"
#include <errno.h>
#include <linux/capability.h>

static long finish(long result) {
    long released=md_adapter_buffer_release();
    return result<0 ? result : released<0 ? released : result;
}

static long capabilities(long nr,const unsigned long *args) {
    /* The version probe does not require the PID field to be readable. */
    uint32_t version;
    long result=md_read_memory(&version,(void *)args[0],sizeof(version));
    if (result) return result;
    unsigned words=md_identity_cap_words(version);
    int probe=nr==SYS_capget && !args[1];
    if (!words) {
        uint32_t supported=_LINUX_CAPABILITY_VERSION_3;
        result=md_write_memory((void *)args[0],&supported,sizeof(supported));
        if (result) return result;
        return probe ? 0 : -EINVAL;
    }
    if (probe) return 0;
    int32_t pid;
    result=md_read_memory(&pid,(void *)(args[0]+sizeof(version)),sizeof(pid));
    if (result) return result;
    struct md_adapter_input input=md_adapter_buffer_begin(MD_BUFFER_IDENTITY_QUERY,version,(uint32_t)pid);
    if (!input.buffer) return input.value;
    union md_identity_transfer *p=input.buffer;
    result=input.value;
    if (!result) {
        size_t bytes=words*sizeof(*p->caps);
        if (nr==SYS_capget) result=md_write_memory((void *)args[1],p->caps,bytes);
        else {
            result=md_read_memory(p->caps,(void *)args[1],bytes);
            if (!result) result=md_guest_buffer_control(MD_BUFFER_IDENTITY,version,(uint32_t)pid);
        }
    }
    return finish(result);
}

static long groups(long nr,uintptr_t address,unsigned count,union md_identity_transfer *p) {
    for (unsigned offset=0;offset<count;) {
        unsigned n=md_identity_group_chunk(count-offset);
        size_t bytes=n*sizeof(*p->words);
        if (address>UINTPTR_MAX-bytes) return -EFAULT;
        long result=0;
        if (nr==SYS_setgroups) {
            result=md_read_memory(p->words,(void *)address,bytes);
            if (!result) result=md_guest_buffer_control(MD_BUFFER_IDENTITY,offset,0);
        } else {
            /* The initial query returned the count and the first chunk. */
            if (offset) result=md_guest_buffer_control(MD_BUFFER_IDENTITY,offset,0);
            if (!result) result=md_write_memory((void *)address,p->words,bytes);
        }
        if (result) return result;
        address+=bytes;
        offset+=n;
    }
    return nr==SYS_setgroups ? 0 : count;
}

long md_identity_dispatch(long nr,const unsigned long *args) {
    if (nr==SYS_capget || nr==SYS_capset) return capabilities(nr,args);
    int writing=nr==SYS_setgroups || md_identity_limit_write(nr,args[2]);
    union md_identity_transfer *p;
    long result=0;
    if (writing) {
        long address=md_adapter_buffer_take();
        if (address<0) return address;
        p=(void *)address;
    } else {
        struct md_adapter_input input=md_adapter_buffer_begin(MD_BUFFER_IDENTITY_QUERY,0,0);
        if (!input.buffer) return input.value;
        if (input.value<0) return finish(input.value);
        p=input.buffer;
        result=input.value;
    }
    if (nr==SYS_getgroups || nr==SYS_setgroups)
        result=groups(nr,args[1],writing ? (unsigned)args[0] : (unsigned)result,p);
    else if (nr==SYS_getresuid || nr==SYS_getresgid) {
        for (unsigned i=0;!result && i<3;++i)
            result=md_write_memory((void *)args[i],p->words+i,sizeof(uint32_t));
    } else {
        if (writing) {
            uintptr_t input=nr==SYS_prlimit64 ? args[2] : args[1];
            result=md_read_memory(&p->limit,(void *)input,sizeof(p->limit));
            if (!result) result=md_guest_buffer_control(MD_BUFFER_IDENTITY,0,0);
        }
        uintptr_t output=nr==SYS_prlimit64 ? args[3] : nr==SYS_getrlimit ? args[1] : 0;
        if (!result && (output || nr==SYS_getrlimit))
            result=md_write_memory((void *)output,&p->limit,sizeof(p->limit));
    }
    return finish(result);
}
