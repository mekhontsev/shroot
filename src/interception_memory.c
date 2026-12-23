#define _GNU_SOURCE
#include "host_open.h"
#include "linux_abi.h"
#include "mapping_reader.h"
#include "interception_memory.h"
#include "svc_registry.h"
#include "memory_admission.h"
#include "task_stack.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

struct md_stack_slot { uintptr_t top; int used; struct md_stack_slot *next; };
struct md_wait_storage { uintptr_t address; size_t size; unsigned leases; struct md_wait_storage *next; };
struct policy_range {
    uintptr_t first, end;
    unsigned restrictions;
    struct md_mapping_lease *lease;
};
static struct md_mapping_lease *lease_retain(struct md_mapping_lease *lease) {
    if (lease) ++lease->references;
    return lease;
}
static void lease_release(struct md_mapping_lease *lease) {
    if (lease && !--lease->references) lease->destroy(lease);
}
struct entry_snapshot {
    uint64_t identity;
    uintptr_t base;
    struct md_interception_buffers *buffers;
    struct entry_snapshot *next;
};
struct channel_block {
    uintptr_t base;
    struct md_interception_buffers *buffers;
    struct channel_block *next;
};
enum { BACKING_BUCKETS = 127 };
struct backing_pool {
    size_t references;
    struct md_memory_backing *buckets[BACKING_BUCKETS];
};
struct md_memory_backing {
    size_t references;
    int fd, indexed;
    dev_t device;
    ino_t inode;
    struct backing_pool *pool;
    struct md_memory_backing *next;
};
struct md_memory_file_range {
    uintptr_t first, end;
    uint64_t offset;
    struct md_memory_backing *backing;
};
struct md_interception_memory {
    unsigned references;
    struct md_stack_slot *slots;
    struct md_wait_storage *wait_storage;
    struct md_interception_buffers *buffers;
    uintptr_t buffer_base;
    struct channel_block *channels;
    struct md_interception_buffers *readonly_buffers;
    uintptr_t readonly_base;
    struct entry_snapshot *snapshots;
    int snapshots_invalid;
    struct md_resource_queue mappings;
    struct policy_range *restrictions;
    size_t ranges, capacity;
    int policy_unknown;
    struct md_memory_file_range *files;
    size_t file_count, file_capacity;
    struct md_private_memory_access access;
    int access_ready;
    int exposed;
    unsigned exposures;
    struct backing_pool *backings;
    struct md_svc_registry *svc;
    struct md_memory_admission *admission;
    enum { ADMISSION_STALE, ADMISSION_READY, ADMISSION_TOO_LARGE } admission_state;
    uint64_t admission_revision;
};
static unsigned backing_bucket(dev_t device, ino_t inode) {
    return ((uint64_t)device ^ (uint64_t)inode) % BACKING_BUCKETS;
}
static struct backing_pool *pool_retain(struct backing_pool *p) {
    assert(p->references<SIZE_MAX); ++p->references; return p;
}
static void pool_release(struct backing_pool *p) {
    if (p && !--p->references) {
        for (unsigned i=0;i<BACKING_BUCKETS;++i) assert(!p->buckets[i]);
        free(p);
    }
}
static struct md_memory_backing *backing_retain(struct md_memory_backing *b) {
    if (b) { assert(b->references<SIZE_MAX); ++b->references; }
    return b;
}
static void backing_release(struct md_memory_backing *b) {
    if (b && !--b->references) {
        struct backing_pool *p=b->pool;
        if (b->indexed) {
            struct md_memory_backing **slot=&p->buckets[backing_bucket(b->device,b->inode)];
            while (*slot && *slot!=b) slot=&(*slot)->next;
            assert(*slot==b); *slot=b->next;
        }
        close(b->fd); free(b); pool_release(p);
    }
}
static void file_ranges_release(struct md_memory_file_range *ranges, size_t count) {
    for (size_t i=0;i<count;++i) backing_release(ranges[i].backing);
    free(ranges);
}
static void files_forget(struct md_interception_memory *s) {
    s->admission_state=ADMISSION_STALE;
    file_ranges_release(s->files,s->file_count);
    s->files=NULL; s->file_count=s->file_capacity=0;
}

static struct md_interception_memory *memory_new(struct backing_pool *pool) {
    struct md_interception_memory *s = calloc(1, sizeof(*s));
    if (s) {
        if (md_resource_queue_init(&s->mappings)) { free(s); return NULL; }
        if (pool) s->backings=pool_retain(pool);
        else {
            s->backings=calloc(1,sizeof(*s->backings));
            if (!s->backings) { md_resource_queue_destroy(&s->mappings); free(s); return NULL; }
            s->backings->references=1;
        }
        s->references=1;
    }
    return s;
}
struct md_interception_memory *md_memory_new(void) { return memory_new(NULL); }
struct md_svc_registry *md_memory_svc(const struct md_interception_memory *s) { return s ? s->svc : NULL; }
int md_memory_svc_set(struct md_interception_memory *s,struct md_svc_registry *registry) {
    if (!s || s->svc) return -EBUSY;
    s->svc=registry; s->admission_state=ADMISSION_STALE; return 0;
}
int md_memory_exposure_begin(struct md_interception_memory *s,struct md_interception_memory **lease) {
    if (!lease || *lease) return -EINVAL;
    if (!s) return 0;
    if (s->exposures==UINT_MAX) return -EOVERFLOW;
    *lease=md_memory_fork(s,1);
    if (!*lease) return -ENOMEM;
    ++s->exposures;
    return 0;
}
void md_memory_exposure_end(struct md_interception_memory **lease,int published) {
    struct md_interception_memory *s=*lease;
    if (!s) return;
    *lease=NULL;
    assert(s->exposures); --s->exposures;
    if (published) s->exposed=1;
    md_memory_release(s);
}
int md_memory_exposed(const struct md_interception_memory *s) { return s && (s->exposed || s->exposures); }
struct md_interception_memory *md_memory_new_image(struct md_interception_memory *s) {
    return memory_new(s->backings);
}
int md_memory_sole_owner(const struct md_interception_memory *s) { return s && s->references==1; }
struct md_memory_birth md_memory_birth_prepare(struct md_interception_memory *s,int shared) {
    /* Stack mappings are prepended even outside the mapping turn. Only this
     * suffix is known to exist before the kernel copies the address space. */
    return (struct md_memory_birth){.parent=s,.stacks=shared ? NULL : s->slots,.shared=shared};
}
struct md_interception_memory *md_memory_fork(struct md_interception_memory *s,int shared) {
    return md_memory_birth_publish(md_memory_birth_prepare(s,shared));
}
struct md_interception_memory *md_memory_birth_publish(struct md_memory_birth birth) {
    struct md_interception_memory *s=birth.parent;
    if (birth.shared) {
        if (s->references==UINT_MAX) return NULL;
        if (s->admission) atomic_store_explicit(&s->admission->enabled,0,memory_order_release);
        s->references++; return s;
    }
    struct md_interception_memory *copy = memory_new(s->backings);
    if (!copy) return NULL;
    /* fork inherits mappings, but not other threads or active continuations. */
    for (const struct md_stack_slot *p=birth.stacks;p;p=p->next) {
        if (md_memory_stack_add(copy, p->top)) { md_memory_release(copy); return NULL; }
        md_memory_stack_return(copy, p->top);
    }
    for (struct md_wait_storage *p=s->wait_storage;p;p=p->next) if (p->address) {
        struct md_wait_storage *entry=malloc(sizeof(*entry));
        if (!entry) { md_memory_release(copy); return NULL; }
        *entry=(struct md_wait_storage){.address=p->address,.size=p->size,.next=copy->wait_storage};
        copy->wait_storage=entry;
    }
    if (s->buffers && !(copy->buffers=md_buffers_retain(s->buffers))) {
        md_memory_release(copy); return NULL;
    }
    copy->buffer_base=s->buffer_base;
    for (const struct channel_block *p=s->channels;p;p=p->next) {
        if (md_memory_channels_publish(copy,p->buffers,p->base)) {
            md_memory_release(copy); return NULL;
        }
    }
    if (s->readonly_buffers && !(copy->readonly_buffers=md_buffers_retain(s->readonly_buffers))) {
        md_memory_release(copy); return NULL;
    }
    copy->readonly_base=s->readonly_base;
    for (const struct entry_snapshot *p=s->snapshots;p;p=p->next) {
        struct entry_snapshot *node=malloc(sizeof(*node));
        if (!node) { md_memory_release(copy); return NULL; }
        *node=*p; node->buffers=md_buffers_retain(p->buffers);
        if (!node->buffers) { free(node); md_memory_release(copy); return NULL; }
        node->next=copy->snapshots; copy->snapshots=node;
    }
    copy->snapshots_invalid=s->snapshots_invalid;
    if (s->ranges) {
        copy->restrictions=malloc(s->ranges*sizeof(*copy->restrictions));
        if (!copy->restrictions) { md_memory_release(copy); return NULL; }
        for (size_t i=0;i<s->ranges;++i) {
            copy->restrictions[i]=s->restrictions[i];
            lease_retain(copy->restrictions[i].lease);
        }
        copy->ranges=copy->capacity=s->ranges;
    }
    copy->policy_unknown=s->policy_unknown;
    if (s->svc && !(copy->svc=md_svc_registry_copy(s->svc))) { md_memory_release(copy); return NULL; }
    if (s->file_count) {
        copy->files=malloc(s->file_count*sizeof(*copy->files));
        if (!copy->files) { md_memory_release(copy); return NULL; }
        memcpy(copy->files,s->files,s->file_count*sizeof(*copy->files));
        copy->file_count=copy->file_capacity=s->file_count;
        for (size_t i=0;i<copy->file_count;++i) backing_retain(copy->files[i].backing);
    }
    return copy;
}
void md_memory_release(struct md_interception_memory *s) {
    if (!s || --s->references) return;
    assert(!s->admission);
    while (s->slots) { struct md_stack_slot *next = s->slots->next; free(s->slots); s->slots = next; }
    while (s->wait_storage) { struct md_wait_storage *next=s->wait_storage->next; free(s->wait_storage); s->wait_storage=next; }
    for (size_t i=0;i<s->ranges;++i) lease_release(s->restrictions[i].lease);
    md_buffers_release(s->buffers); md_resource_queue_destroy(&s->mappings); free(s->restrictions);
    md_buffers_release(s->readonly_buffers);
    while (s->channels) {
        struct channel_block *next=s->channels->next;
        md_buffers_release(s->channels->buffers); free(s->channels); s->channels=next;
    }
    while (s->snapshots) {
        struct entry_snapshot *next=s->snapshots->next;
        md_buffers_release(s->snapshots->buffers); free(s->snapshots); s->snapshots=next;
    }
    if (s->access_ready) { close(s->access.maps); close(s->access.memory); close(s->access.pagemap); }
    file_ranges_release(s->files,s->file_count); pool_release(s->backings); md_svc_registry_free(s->svc); free(s);
}
uintptr_t md_memory_stack_take(struct md_interception_memory *s) {
    for (struct md_stack_slot *p = s->slots; p; p = p->next)
        if (!p->used) { p->used = 1; return p->top; }
    return 0;
}
int md_memory_stack_add(struct md_interception_memory *s, uintptr_t top) {
    if (!top) return -EINVAL;
    struct md_stack_slot *p = malloc(sizeof(*p));
    if (!p) return -ENOMEM;
    *p = (struct md_stack_slot){.top = top, .used = 1, .next = s->slots}; s->slots = p;
    return 0;
}
void md_memory_stack_return(struct md_interception_memory *s, uintptr_t top) {
    if (!top) return;
    for (struct md_stack_slot *p = s->slots; p; p = p->next)
        if (p->top == top) { p->used = 0; return; }
}
struct md_wait_storage *md_wait_storage_acquire(struct md_interception_memory *s,size_t bytes) {
    size_t size=(size_t)getpagesize();
    if (!bytes || bytes>PTRDIFF_MAX) return NULL;
    while (size<bytes) {
        if (size>PTRDIFF_MAX/2) return NULL;
        size*=2;
    }
    struct md_wait_storage *fit=NULL,*empty=NULL;
    for (struct md_wait_storage *p=s->wait_storage;p;p=p->next) {
        if (p->leases) continue;
        if (!p->address) empty=p;
        else if (p->size>=size && (!fit || p->size<fit->size)) {
            fit=p;
            if (p->size==size) break;
        }
    }
    if (!fit) {
        if (!(fit=empty)) {
            fit=calloc(1,sizeof(*fit));
            if (!fit) return NULL;
            fit->next=s->wait_storage; s->wait_storage=fit;
        }
        fit->size=size;
    }
    fit->leases=1; return fit;
}
struct md_wait_storage *md_wait_storage_retain(struct md_wait_storage *p) {
    assert(p && p->leases && p->leases<UINT_MAX);
    ++p->leases; return p;
}
size_t md_wait_storage_size(const struct md_wait_storage *p) { return p->size; }
uintptr_t md_wait_storage_address(const struct md_wait_storage *p) { return p ? p->address : 0; }
void md_wait_storage_publish(struct md_wait_storage *p,uintptr_t address) {
    assert(p && p->leases && !p->address && address); p->address=address;
}
void md_wait_storage_release(struct md_wait_storage *p) { if (p) { assert(p->leases); --p->leases; } }
int md_memory_buffers_prepare(struct md_interception_memory *s, unsigned slots, size_t capacity,
        size_t clear_prefix, unsigned reserved) {
    if (!s) return -EINVAL;
    if (s->buffers) return -EALREADY;
    return md_buffers_create(slots,capacity,clear_prefix,reserved,&s->buffers);
}
struct md_interception_buffers *md_memory_buffers(struct md_interception_memory *s) {
    return s ? s->buffers : NULL;
}
int md_memory_readonly_prepare(struct md_interception_memory *s,unsigned slots,size_t capacity) {
    if (!s) return -EINVAL;
    if (s->readonly_buffers) return -EALREADY;
    return md_buffers_create_readonly(slots,capacity,&s->readonly_buffers);
}
struct md_interception_buffers *md_memory_readonly_buffers(struct md_interception_memory *s) {
    return s ? s->readonly_buffers : NULL;
}
int md_memory_readonly_mapped(struct md_interception_memory *s,uintptr_t base,size_t size) {
    if (!s || !s->readonly_buffers || !base || base%(size_t)getpagesize()
            || size!=md_buffers_size(s->readonly_buffers) || base>UINTPTR_MAX-size) return -EINVAL;
    if (s->readonly_base) return -EALREADY;
    s->readonly_base=base; s->admission_state=ADMISSION_STALE; return 0;
}
uintptr_t md_memory_readonly_base(const struct md_interception_memory *s) {
    return s ? s->readonly_base : 0;
}
uintptr_t md_memory_snapshot_address(const struct md_interception_memory *s,uint64_t identity) {
    if (!s || !identity || s->snapshots_invalid) return 0;
    for (const struct entry_snapshot *p=s->snapshots;p;p=p->next)
        if (p->identity==identity) return p->base;
    return 0;
}
int md_memory_snapshots_valid(const struct md_interception_memory *s) {
    return s && !s->snapshots_invalid;
}
void md_memory_snapshots_invalidate(struct md_interception_memory *s) {
    if (s) { s->snapshots_invalid=1; s->admission_state=ADMISSION_STALE; }
}
int md_memory_snapshot_publish(struct md_interception_memory *s,uint64_t identity,
        struct md_interception_buffers *buffers,uintptr_t base) {
    size_t size=md_buffers_size(buffers);
    if (!s || !identity || !base || base%(size_t)getpagesize() || !size
            || base>UINTPTR_MAX-size || !md_buffers_peer_readonly(buffers)) return -EINVAL;
    if (s->snapshots_invalid) return -ESTALE;
    if (md_memory_snapshot_address(s,identity)) return -EALREADY;
    if (md_memory_readonly_intersects(s,base,size)) return -EEXIST;
    struct entry_snapshot *node=malloc(sizeof(*node));
    if (!node) return -ENOMEM;
    struct md_interception_buffers *retained=md_buffers_retain(buffers);
    if (!retained) { free(node); return -ENOMEM; }
    *node=(struct entry_snapshot){identity,base,retained,s->snapshots};
    s->snapshots=node; s->admission_state=ADMISSION_STALE;
    return 0;
}
static int range_intersects(uintptr_t base,size_t length,uintptr_t first,size_t size) {
    return size && first<base+length && (size>UINTPTR_MAX-first || first+size>base);
}
int md_memory_snapshot_intersects(const struct md_interception_memory *s,uintptr_t first,size_t size) {
    for (const struct entry_snapshot *p=s ? s->snapshots : NULL;p;p=p->next)
        if (range_intersects(p->base,md_buffers_size(p->buffers),first,size)) return 1;
    return 0;
}
int md_memory_readonly_intersects(const struct md_interception_memory *s,uintptr_t first,size_t size) {
    if (!s) return 0;
    return (s->readonly_base && range_intersects(s->readonly_base,md_buffers_size(s->readonly_buffers),first,size))
        || md_memory_snapshot_intersects(s,first,size);
}
void md_memory_readonly_invalidate(struct md_interception_memory *s,uintptr_t first,size_t size) {
    if (!s) return;
    if (s->readonly_base && range_intersects(s->readonly_base,md_buffers_size(s->readonly_buffers),first,size)) {
        s->readonly_base=0; s->admission_state=ADMISSION_STALE;
    }
    if (md_memory_snapshot_intersects(s,first,size)) {
        s->snapshots_invalid=1; s->admission_state=ADMISSION_STALE;
    }
}
int md_memory_buffers_mapped(struct md_interception_memory *s, uintptr_t base, size_t size) {
    if (!s || !s->buffers || !base || base%(size_t)getpagesize()
            || size!=md_buffers_size(s->buffers) || base>UINTPTR_MAX-size) return -EINVAL;
    if (s->buffer_base) return -EALREADY;
    s->buffer_base=base; s->admission_state=ADMISSION_STALE; return 0;
}
uintptr_t md_memory_buffer_address(struct md_interception_memory *s, const struct md_interception_buffer *b) {
    struct md_buffer_span span;
    if (!s || md_buffer_span(b,&span)) return 0;
    if (b->pool==s->buffers) return s->buffer_base ? s->buffer_base+span.offset : 0;
    if (b->pool==md_memory_readonly_buffers(s)) {
        uintptr_t base=md_memory_readonly_base(s);
        return base ? base+span.offset : 0;
    }
    for (const struct channel_block *p=s->channels;p;p=p->next)
        if (p->buffers==b->pool) return p->base+span.offset;
    return 0;
}
int md_memory_channel_take(struct md_interception_memory *s,struct md_interception_buffer *out) {
    if (!s || !s->buffer_base) return -EINVAL;
    int error=md_buffers_take_channel(s->buffers,out);
    for (const struct channel_block *p=s->channels;error==-EAGAIN && p;p=p->next)
        error=md_buffers_take(p->buffers,out);
    return error;
}
int md_memory_channels_publish(struct md_interception_memory *s,
        struct md_interception_buffers *buffers,uintptr_t base) {
    size_t size=md_buffers_size(buffers);
    if (!s || !size || !base || base%(size_t)getpagesize() || base>UINTPTR_MAX-size
            || md_buffers_peer_readonly(buffers)) return -EINVAL;
    for (const struct channel_block *p=s->channels;p;p=p->next)
        if (p->buffers==buffers || range_intersects(p->base,md_buffers_size(p->buffers),base,size)) return -EEXIST;
    struct channel_block *node=malloc(sizeof(*node));
    if (!node) return -ENOMEM;
    struct md_interception_buffers *retained=md_buffers_retain(buffers);
    if (!retained) { free(node); return -ENOMEM; }
    *node=(struct channel_block){base,retained,s->channels}; s->channels=node;
    s->admission_state=ADMISSION_STALE;
    return 0;
}
int md_memory_order_begin(struct md_interception_memory *s, struct md_resource_order *order,
        struct md_resource_wakeup *wake) {
    return s ? md_resource_order_begin(&s->mappings,order,wake) : -EINVAL;
}
int md_memory_private_access_set(struct md_interception_memory *s, const struct md_private_memory_access *access) {
    if (s->access_ready) return -EALREADY;
    int inputs[]={access->maps,access->memory,access->pagemap}, retained[3];
    for (unsigned i=0;i<3;++i) {
        retained[i]=fcntl(inputs[i],F_DUPFD_CLOEXEC,0);
        if (retained[i]<0) {
            int error=-errno;
            while (i) close(retained[--i]);
            return error;
        }
    }
    s->access=(struct md_private_memory_access){retained[0],retained[1],retained[2]};
    s->access_ready=1; return 0;
}
const struct md_private_memory_access *md_memory_private_access(const struct md_interception_memory *s) {
    return s->access_ready ? &s->access : NULL;
}
int md_memory_private_access_capture(struct md_interception_memory *s, pid_t task) {
    if (!s || task<=0) return -EINVAL;
    if (s->access_ready) return -EALREADY;
    char path[64];
    snprintf(path,sizeof(path),"/proc/%d",task);
    int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (directory<0) return -errno;
    const char *names[]={"smaps","mem","pagemap"};
    int fds[3], error=0;
    unsigned count=0;
    for (;count<3;++count) {
        fds[count]=openat(directory,names[count],(count==1 ? O_RDWR : O_RDONLY)|O_CLOEXEC);
        if (fds[count]<0) { error=-errno; break; }
    }
    close(directory);
    if (error) { while (count) close(fds[--count]); return error; }
    s->access=(struct md_private_memory_access){fds[0],fds[1],fds[2]};
    s->access_ready=1; return 0;
}
int md_memory_has_policy(const struct md_interception_memory *s) {
    return s->ranges || s->policy_unknown || s->file_count || s->readonly_base || s->snapshots;
}
static int rounded(size_t length, size_t *out) {
    size_t page=(size_t)getpagesize();
    if (length>SIZE_MAX-(page-1)) return -ENOMEM;
    *out=(length+page-1)&~(page-1); return 0;
}
static int intersects(const struct md_interception_memory *s, uintptr_t first, size_t length) {
    unsigned restrictions=0;
    for (size_t i=0;i<s->ranges && s->restrictions[i].first<first+length;++i)
        if (s->restrictions[i].end>first) restrictions|=s->restrictions[i].restrictions;
    return (int)restrictions;
}
int md_memory_mapping_observe(const struct md_interception_memory *s,uintptr_t first,size_t length) {
    if (s->references!=1 || s->policy_unknown) return 1;
    size_t size;
    if (rounded(length,&size) || first>UINTPTR_MAX-size) return 1;
    if (!size) return 0;
    if (md_memory_readonly_intersects(s,first,size)) return 1;
    if (intersects(s,first,size)) return 1;
    for (size_t i=0;i<s->file_count && s->files[i].first<first+size;++i)
        if (s->files[i].end>first) return 1;
    return 0;
}
static int admission_range(struct md_memory_admission *p,uintptr_t first,uintptr_t end) {
    if (first>=end) return 0;
    unsigned at=0;
    while (at<p->count && p->ranges[at].end<first) ++at;
    if (at<p->count && p->ranges[at].first<=first && end<=p->ranges[at].end) return 0;
    unsigned last=at;
    while (last<p->count && p->ranges[last].first<=end) {
        if (p->ranges[last].first<first) first=p->ranges[last].first;
        if (p->ranges[last].end>end) end=p->ranges[last].end;
        ++last;
    }
    if (last==at && p->count==MD_MEMORY_ADMISSION_RANGES) return -ENOSPC;
    memmove(p->ranges+at+1,p->ranges+last,(p->count-last)*sizeof(*p->ranges));
    p->count=p->count-(last-at)+1;
    p->ranges[at].first=first; p->ranges[at].end=end;
    return 0;
}
/* The same resident mappings are excluded from direct guest admission and
 * checked before a helper may replace a guest range. */
static inline int runtime_range(struct md_memory_admission *out,uintptr_t first,size_t size,
        uintptr_t base,size_t length) {
    if (!base || !length) return 0;
    return out ? admission_range(out,base,base+length) : range_intersects(base,length,first,size);
}
static inline int runtime_ranges(const struct md_interception_memory *s,
        struct md_memory_admission *out,uintptr_t first,size_t size) {
    if (s->buffer_base && runtime_range(out,first,size,s->buffer_base,md_buffers_size(s->buffers))) return 1;
    for (const struct channel_block *block=s->channels;block;block=block->next)
        if (runtime_range(out,first,size,block->base,md_buffers_size(block->buffers))) return 1;
    if (s->readonly_base && runtime_range(out,first,size,s->readonly_base,md_buffers_size(s->readonly_buffers))) return 1;
    for (const struct entry_snapshot *view=s->snapshots;view;view=view->next)
        if (runtime_range(out,first,size,view->base,md_buffers_size(view->buffers))) return 1;
    const struct md_svc_registry *r=s->svc;
    if (!r) return 0;
    if (runtime_range(out,first,size,r->native_begin,r->native_end-r->native_begin)
            || runtime_range(out,first,size,r->frames,MD_SVC_POOL_SIZE+MD_SVC_PAYLOAD_SIZE)) return 1;
    for (unsigned i=0;i<r->pool_count;++i)
        if (runtime_range(out,first,size,r->pools[i].address,MD_SVC_CODE_BYTES)) return 1;
    for (size_t i=0;i<r->client_count;++i)
        if (runtime_range(out,first,size,r->client_blocks[i].address,(size_t)getpagesize())) return 1;
    return 0;
}
int md_memory_runtime_intersects(const struct md_interception_memory *s,uintptr_t first,size_t size) {
    if (!size) return 0;
    if (first>UINTPTR_MAX-size || runtime_ranges(s,NULL,first,size)) return 1;
    size_t page=(size_t)getpagesize();
    for (const struct md_stack_slot *p=s->slots;p;p=p->next)
        if (range_intersects(p->top-MD_TASK_STACK_SIZE-page,MD_TASK_STACK_SIZE+2*page,first,size)) return 1;
    for (const struct md_wait_storage *p=s->wait_storage;p;p=p->next)
        if (p->address && range_intersects(p->address,p->size,first,size)) return 1;
    return 0;
}
static int admission_source(struct md_memory_admission *p,uintptr_t svc,size_t page) {
    /* Each native mapping operation covers whole pages. All instructions
     * on one page therefore impose exactly the same exclusion. */
    uintptr_t base=svc&~(uintptr_t)(page-1);
    return base>UINTPTR_MAX-page ? -EOVERFLOW : admission_range(p,base,base+page);
}
void md_memory_admission_detach(struct md_interception_memory *s,struct md_memory_admission *p) {
    atomic_store_explicit(&p->enabled,0,memory_order_release);
    if (s && s->admission==p) { s->admission=NULL; s->admission_state=ADMISSION_STALE; }
}
void md_memory_admission_publish(struct md_interception_memory *s,struct md_memory_admission *p,int eligible) {
    atomic_store_explicit(&p->enabled,0,memory_order_release);
    if (!s || !eligible || s->references!=1 || s->policy_unknown || md_memory_exposed(s)) return;
    if (s->admission && s->admission!=p) return;
    const struct md_svc_registry *r=s->svc;
    if (!r || r->disabled) return;
    /* The registry versions its source, pool and client ranges. Mapping
     * commits invalidate the other exclusions. Eligibility is never
     * cached: sharing, exposure and filter fences still revoke each publish. */
    if (s->admission==p && s->admission_state!=ADMISSION_STALE
            && s->admission_revision==r->mapping_revision) {
        if (s->admission_state==ADMISSION_READY)
            atomic_store_explicit(&p->enabled,1,memory_order_release);
        return;
    }
    s->admission=p; s->admission_revision=r->mapping_revision;
    s->admission_state=ADMISSION_TOO_LARGE; p->count=0;
    for (size_t i=0;i<s->ranges;++i)
        if (admission_range(p,s->restrictions[i].first,s->restrictions[i].end)) return;
    for (size_t i=0;i<s->file_count;++i)
        if (admission_range(p,s->files[i].first,s->files[i].end)) return;
    if (runtime_ranges(s,p,0,0)) return;
    size_t page=(size_t)getpagesize();
    for (unsigned i=0;i<r->count;++i)
        if (admission_source(p,r->sites[i].direct.svc,page)) return;
    for (unsigned i=0;i<r->deferred_count;++i)
        if (admission_source(p,r->deferred[i],page)) return;
    s->admission_state=ADMISSION_READY;
    atomic_store_explicit(&p->enabled,1,memory_order_release);
}
int md_memory_protect_check(const struct md_interception_memory *s, uintptr_t first, size_t length,unsigned protection) {
    if (first%(size_t)getpagesize()) return -EINVAL;
    size_t size;
    int error=rounded(length,&size);
    if (error || first>UINTPTR_MAX-size) return -ENOMEM;
    if (!size) return 0;
    unsigned requested=((protection&PROT_EXEC) ? MD_MAPPING_NOEXEC : 0)
        | ((protection&PROT_WRITE) ? MD_MAPPING_NOWRITE : 0);
    if (requested && s->policy_unknown) return -EIO;
    return intersects(s,first,size)&requested ? -EACCES : 0;
}
static void remove_range(struct md_interception_memory *s, uintptr_t first, size_t size) {
    uintptr_t end=first+size;
    for (size_t i=0;size && i<s->ranges;) {
        struct policy_range *r=s->restrictions+i;
        if (r->first>=end) break;
        if (r->end<=first) { ++i; continue; }
        if (r->first<first && r->end>end) {
            assert(s->ranges<s->capacity);
            memmove(r+2,r+1,(s->ranges-i-1)*sizeof(*r));
            r[1]=(struct policy_range){end,r->end,r->restrictions,lease_retain(r->lease)};
            r->end=first; ++s->ranges; break;
        }
        if (r->first<first) { r->end=first; ++i; }
        else if (r->end>end) { r->first=end; break; }
        else {
            lease_release(r->lease);
            memmove(r,r+1,(s->ranges-i-1)*sizeof(*r)); --s->ranges;
        }
    }
}
static void insert_range(struct md_interception_memory *s, uintptr_t first, size_t size,
        unsigned restrictions,struct md_mapping_lease *lease) {
    if (!size) return;
    uintptr_t end=first+size;
    size_t begin=0;
    while (begin<s->ranges && (s->restrictions[begin].end<first
            || (s->restrictions[begin].end==first && (lease || s->restrictions[begin].lease
                || s->restrictions[begin].restrictions!=restrictions)))) ++begin;
    size_t after=begin;
    while (!lease && after<s->ranges && s->restrictions[after].first<=end
            && !s->restrictions[after].lease && s->restrictions[after].restrictions==restrictions) {
        if (s->restrictions[after].first<first) first=s->restrictions[after].first;
        if (s->restrictions[after].end>end) end=s->restrictions[after].end;
        ++after;
    }
    assert(s->ranges-(after-begin)<s->capacity);
    memmove(s->restrictions+begin+1,s->restrictions+after,(s->ranges-after)*sizeof(*s->restrictions));
    s->restrictions[begin]=(struct policy_range){first,end,restrictions,lease_retain(lease)};
    s->ranges=s->ranges-(after-begin)+1;
}
static int file_ranges_reserve(struct md_memory_file_range **ranges,size_t *capacity,
        size_t count,size_t extra) {
    if (extra>SIZE_MAX/sizeof(**ranges)-count) return -ENOMEM;
    size_t needed=count+extra;
    if (needed<=*capacity) return 0;
    size_t next=needed<=SIZE_MAX/2/sizeof(**ranges) ? needed*2 : needed;
    if (next<8) next=8;
    void *files=realloc(*ranges,next*sizeof(**ranges));
    if (!files) return -ENOMEM;
    *ranges=files; *capacity=next; return 0;
}
static int files_reserve(struct md_interception_memory *s, size_t extra) {
    return file_ranges_reserve(&s->files,&s->file_capacity,s->file_count,extra);
}
static void files_remove(struct md_interception_memory *s, uintptr_t first, size_t size) {
    uintptr_t end=first+size;
    for (size_t i=0;size && i<s->file_count;) {
        struct md_memory_file_range *r=s->files+i;
        if (r->first>=end) break;
        if (r->end<=first) { ++i; continue; }
        if (r->first<first && r->end>end) {
            assert(s->file_count<s->file_capacity);
            memmove(r+2,r+1,(s->file_count-i-1)*sizeof(*r));
            r[1]=(struct md_memory_file_range){end,r->end,r->offset+end-r->first,backing_retain(r->backing)};
            r->end=first; ++s->file_count; break;
        }
        if (r->first<first) { r->end=first; ++i; }
        else if (r->end>end) { r->offset+=end-r->first; r->first=end; break; }
        else {
            backing_release(r->backing);
            memmove(r,r+1,(s->file_count-i-1)*sizeof(*r)); --s->file_count;
        }
    }
}
static void files_insert(struct md_interception_memory *s, struct md_memory_file_range r) {
    if (r.first==r.end) return;
    size_t i=0;
    while (i<s->file_count && s->files[i].first<r.first) ++i;
    assert(s->file_count<s->file_capacity);
    memmove(s->files+i+1,s->files+i,(s->file_count-i)*sizeof(*s->files));
    r.backing=backing_retain(r.backing); s->files[i]=r; ++s->file_count;
}
static int backing_extent(uint64_t offset,size_t length) {
    if (offset%(size_t)getpagesize() || length>INT64_MAX
            || offset>(uint64_t)INT64_MAX-length) return -EINVAL;
    return 0;
}
enum backing_origin { BACKING_DESCRIPTION, BACKING_PIN };
/* A pin authenticates the inode but cannot itself supply bytes. A readable
 * description can also be retained privately if an independent open fails.
 * Only independent descriptions enter the pool, isolated from guest F_SETFL. */
static int backing_acquire(struct backing_pool *pool,int fd,const struct stat *st,
        enum backing_origin origin,struct md_memory_backing **out) {
    if (origin==BACKING_DESCRIPTION) {
        int flags=fcntl(fd,F_GETFL);
        if (flags<0) return -errno;
        if ((flags&O_PATH) || (flags&MD_O_ACCMODE)==O_WRONLY) return 0;
    }
    unsigned bucket=backing_bucket(st->st_dev,st->st_ino);
    for (struct md_memory_backing *b=pool->buckets[bucket];b;b=b->next) {
        if (b->device!=st->st_dev || b->inode!=st->st_ino) continue;
        *out=backing_retain(b); return 1;
    }
    char path[64]; md_descriptor_path(path,0,fd);
    int retained=open(path,O_RDONLY|O_CLOEXEC|(origin==BACKING_PIN ? O_NONBLOCK : 0));
    int indexed=retained>=0;
    if (retained<0 && origin==BACKING_DESCRIPTION) retained=fcntl(fd,F_DUPFD_CLOEXEC,0);
    if (retained<0) return -errno;
    struct md_memory_backing *b=malloc(sizeof(*b));
    if (!b) { close(retained); return -ENOMEM; }
    *b=(struct md_memory_backing){.references=1,.fd=retained,.indexed=indexed,
        .device=st->st_dev,.inode=st->st_ino,.pool=pool_retain(pool),
        .next=pool->buckets[bucket]};
    if (indexed) pool->buckets[bucket]=b;
    *out=b; return 1;
}
static int mapping_source(struct md_interception_memory *s,struct md_mapping_change *c,
        int fd,uint64_t offset,enum backing_origin origin) {
    if (!c->prepared || c->operation!=MD_MAPPING_MAP || c->backing
            || (c->flags&MAP_TYPE)!=MAP_PRIVATE || (c->flags&MAP_ANONYMOUS)) return -EINVAL;
    int error=backing_extent(offset,c->length);
    if (error) return error;
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    if (!S_ISREG(st.st_mode)) return 0;
    struct md_memory_backing *backing;
    int captured=backing_acquire(s->backings,fd,&st,origin,&backing);
    if (captured<=0) return captured;
    error=files_reserve(s,4);
    if (error) { backing_release(backing); return error; }
    c->backing=backing; c->offset=offset;
    return 1;
}
int md_memory_mapping_pin(struct md_interception_memory *s,struct md_mapping_change *c,int pin,uint64_t offset) {
    return mapping_source(s,c,pin,offset,BACKING_PIN);
}
int md_memory_mapping_backing(struct md_interception_memory *s,struct md_mapping_change *c,int fd,uint64_t offset) {
    int result=mapping_source(s,c,fd,offset,BACKING_DESCRIPTION);
    return result<0 ? result : 0;
}
int md_memory_file_view(const struct md_interception_memory *s, uintptr_t first, size_t size,
        int *fd, uint64_t *offset) {
    if (!size || first>UINTPTR_MAX-size || s->policy_unknown) return 0;
    uintptr_t cursor=first, end=first+size;
    const struct md_memory_backing *backing=NULL; uint64_t position=0;
    for (size_t i=0;i<s->file_count && cursor<end;++i) {
        const struct md_memory_file_range *r=s->files+i;
        if (r->end<=cursor) continue;
        if (r->first>cursor) return 0;
        uint64_t at=r->offset+cursor-r->first;
        if (!backing) { backing=r->backing; position=at; }
        else if (r->backing->device!=backing->device || r->backing->inode!=backing->inode
                || at!=position+cursor-first) return 0;
        cursor=r->end<end ? r->end : end;
    }
    if (cursor!=end) return 0;
    *fd=backing->fd; *offset=position; return 1;
}
/* This is an observation of existing VMAs, not mmap completion. No policy
 * or runtime mapping changes, even when a file range already covers a VMA. */
static int image_observe(struct md_interception_memory *s,int maps,
        struct md_memory_backing *const *sources,unsigned count) {
    struct md_mapping_reader reader={.fd=maps};
    struct md_mapping_record v;
    struct md_memory_file_range *ranges=NULL;
    size_t used=0,capacity=0;
    unsigned matched=0;
    int result;
    while ((result=md_mapping_next(&reader,&v))>0) {
        if (v.shared) continue;
        struct md_memory_backing *source=NULL;
        for (unsigned i=0;i<count;++i) {
            if (v.inode!=sources[i]->inode || makedev(v.major,v.minor)!=sources[i]->device) continue;
            matched|=1u<<i;
            source=sources[i];
        }
        if (!source) continue;
        if (used && v.first<ranges[used-1].end) { result=-EPROTO; break; }
        result=backing_extent(v.offset,v.end-v.first);
        if (!result) result=file_ranges_reserve(&ranges,&capacity,used,1);
        if (result) break;
        ranges[used++]=(struct md_memory_file_range){v.first,v.end,v.offset,backing_retain(source)};
    }
    if (!result && matched!=(1u<<count)-1) result=-ENOENT;
    if (!result && !s->file_count) {
        /* Fresh exec: adopt the already sorted observation without a copy. */
        free(s->files);
        s->files=ranges; s->file_count=used; s->file_capacity=capacity;
        s->admission_state=ADMISSION_STALE;
        return 0;
    }
    /* Each replacement can split one existing interval and add one new
     * interval. Finish every fallible step before publishing any of them. */
    if (!result) result=files_reserve(s,2*used);
    if (!result) {
        for (size_t i=0;i<used;++i) {
            files_remove(s,ranges[i].first,ranges[i].end-ranges[i].first);
            files_insert(s,ranges[i]);
        }
        s->admission_state=ADMISSION_STALE;
    }
    file_ranges_release(ranges,used);
    return result;
}
int md_memory_image_backings(struct md_interception_memory *s,pid_t pid,const int *fds,unsigned count) {
    if (!fds || !count || count>2) return -EINVAL;
    struct stat identity[2];
    for (unsigned i=0;i<count;++i) {
        if (fstat(fds[i],identity+i)) return -errno;
        if (!S_ISREG(identity[i].st_mode)) return -EINVAL;
    }
    char path[64]; snprintf(path,sizeof(path),"/proc/%d/maps",pid);
    int maps=open(path,O_RDONLY|O_CLOEXEC);
    if (maps<0) return -errno;
    struct md_memory_backing *sources[2]={0};
    int error=0;
    for (unsigned i=0;i<count;++i) {
        int captured=backing_acquire(s->backings,fds[i],identity+i,BACKING_DESCRIPTION,sources+i);
        if (captured<=0) { error=captured ? captured : -EACCES; break; }
    }
    if (!error) error=image_observe(s,maps,sources,count);
    for (unsigned i=0;i<count;++i) backing_release(sources[i]);
    close(maps);
    return error;
}
static void change_release(struct md_mapping_change *c) {
    lease_release(c->lease);
    backing_release(c->backing); file_ranges_release(c->moving,c->moving_count);
    *c=(struct md_mapping_change){0};
}
static int files_prepare(struct md_interception_memory *s, struct md_mapping_change *c) {
    if (!s->file_count) return 0;
    uintptr_t address=c->address;
    size_t size=c->length, next=c->new_length;
    if (c->operation==MD_MAPPING_REMAP && size) {
        size_t count=0;
        for (size_t i=0;i<s->file_count;++i)
            if (s->files[i].first<address+size && s->files[i].end>address) ++count;
        if (count) {
            c->moving=malloc(count*sizeof(*c->moving));
            if (!c->moving) return -ENOMEM;
            for (size_t i=0;i<s->file_count;++i) {
                struct md_memory_file_range r=s->files[i];
                if (r.first>=address+size || r.end<=address) continue;
                if (r.first<address) { r.offset+=address-r.first; r.first=address; }
                if (r.end>address+size) r.end=address+size;
                r.first-=address; r.end-=address;
                if (r.first>=next) continue;
                if (r.end>next || r.end==size) r.end=next;
                if (r.end-r.first>INT64_MAX || r.offset>(uint64_t)INT64_MAX-(r.end-r.first)) return -EOVERFLOW;
                r.backing=backing_retain(r.backing);
                c->moving[c->moving_count++]=r;
            }
        }
    }
    return files_reserve(s,4+c->moving_count);
}
int md_memory_mapping_prepare(struct md_interception_memory *s, struct md_mapping_change *c,
        enum md_mapping_operation operation, uintptr_t address, size_t length,
        size_t new_length, unsigned flags, int restrictions) {
    if (c->prepared || operation<MD_MAPPING_MAP || operation>MD_MAPPING_REMAP) return -EINVAL;
    size_t size, next;
    int error=rounded(length,&size);
    if (!error) error=rounded(new_length,&next);
    if (error) return error;
    if (operation!=MD_MAPPING_MAP && address>UINTPTR_MAX-size) return -ENOMEM;
    struct md_mapping_lease *lease=NULL;
    if (operation==MD_MAPPING_REMAP) {
        if (address==UINTPTR_MAX) return -EINVAL;
        restrictions=0;
        for (size_t i=0;i<s->ranges && s->restrictions[i].first<address+(size ? size : 1);++i) {
            struct policy_range *r=s->restrictions+i;
            if (r->end<=address) continue;
            restrictions|=r->restrictions;
            if (!r->lease) continue;
            /* Device mappings may move but cannot grow beyond the provider's
             * storage. A zero old length aliases the existing mapping. */
            if (r->first>address || size>r->end-address) return -EFAULT;
            if (next>(size ? size : r->end-address)) return -EFAULT;
            lease=r->lease;
        }
    }
    if (s->ranges || restrictions) {
        if (s->ranges>SIZE_MAX/sizeof(*s->restrictions)-4) return -ENOMEM;
        size_t needed=s->ranges+4;
        if (needed>s->capacity) {
            size_t capacity=needed<=SIZE_MAX/2/sizeof(*s->restrictions) ? needed*2 : needed;
            void *ranges=realloc(s->restrictions,capacity*sizeof(*s->restrictions));
            if (!ranges) return -ENOMEM;
            s->restrictions=ranges; s->capacity=capacity;
        }
    }
    struct md_mapping_change candidate={.operation=operation,.address=address,.length=size,
        .new_length=next,.flags=flags,.restrictions=restrictions,.prepared=1,.lease=lease_retain(lease)};
    if (files_prepare(s,&candidate)) {
        /* File repair is optional. Memory pressure discards its authority,
         * without failing native mapping or dropping mandatory protections. */
        files_forget(s);
        file_ranges_release(candidate.moving,candidate.moving_count);
        candidate.moving=NULL; candidate.moving_count=0;
    }
    *c=candidate;
    return 0;
}
void md_memory_mapping_finish(struct md_interception_memory *s, struct md_mapping_change *c, long result) {
    if (!c->prepared) return;
    if (result>=0) {
        s->admission_state=ADMISSION_STALE;
        if (c->operation==MD_MAPPING_UNMAP) {
            md_memory_readonly_invalidate(s,c->address,c->length);
            remove_range(s,c->address,c->length); files_remove(s,c->address,c->length);
        }
        else {
            uintptr_t address=(uintptr_t)result;
            size_t size=c->operation==MD_MAPPING_MAP ? c->length : c->new_length;
            if (c->operation==MD_MAPPING_REMAP) md_memory_readonly_invalidate(s,c->address,c->length);
            if (c->operation==MD_MAPPING_REMAP && !(c->flags&MREMAP_DONTUNMAP)) {
                remove_range(s,c->address,c->length); files_remove(s,c->address,c->length);
            }
            remove_range(s,address,size);
            md_memory_readonly_invalidate(s,address,size);
            files_remove(s,address,size);
            if (c->restrictions) insert_range(s,address,size,c->restrictions,c->lease);
            if (c->backing) files_insert(s,(struct md_memory_file_range){address,address+size,c->offset,c->backing});
            for (size_t i=0;i<c->moving_count;++i) {
                struct md_memory_file_range r=c->moving[i];
                r.first+=address; r.end+=address; files_insert(s,r);
            }
        }
    }
    change_release(c);
}
void md_memory_mapping_abandon(struct md_interception_memory *s, struct md_mapping_change *c) {
    /* A lost mapping result is not proof that the kernel did nothing. Keep
     * surviving CLONE_VM users from upgrading rights to an unknown VMA. */
    if (c->prepared) {
        md_memory_readonly_invalidate(s,c->address,c->length);
        if (c->operation==MD_MAPPING_REMAP && (c->flags&MREMAP_FIXED)) s->readonly_base=0;
        if (c->restrictions || s->ranges) s->policy_unknown=1;
        /* Optional repair provenance must not revoke otherwise native execute
         * permission. Losing it disables repair, not the kernel's own check. */
        files_forget(s);
    }
    change_release(c);
}
