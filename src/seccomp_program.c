#include "seccomp_program.h"
#include "classic_program.h"
#include <errno.h>
#include <linux/audit.h>
#include <string.h>

enum known_inputs { ALL_INPUTS, NUMBER_AND_ARCH, NO_INPUTS };
static inline int load_input(const void *data,uint32_t length,unsigned code,
        uint32_t offset,uint32_t x,unsigned known,uint32_t *value) {
    (void)x;
    if (BPF_MODE(code)!=BPF_ABS) return -EOPNOTSUPP;
    if (code!=(BPF_LD|BPF_W|BPF_ABS) || offset%4 || offset>length-4) return -EINVAL;
    if (known==NO_INPUTS || (known==NUMBER_AND_ARCH && offset!=offsetof(struct seccomp_data,nr)
            && offset!=offsetof(struct seccomp_data,arch))) return -EAGAIN;
    __builtin_memcpy(value,(const char *)data+offset,sizeof(*value));
    return 0;
}
static __attribute__((always_inline)) inline int evaluate(const struct sock_fprog *p,
        const struct seccomp_data *call,uint32_t *result,enum known_inputs known) {
    if (!call && known!=NO_INPUTS) return -EINVAL;
    return md_classic_evaluate(p,call,sizeof(*call),result,0,known,load_input);
}
int md_seccomp_program_eval(const struct sock_fprog *p,const struct seccomp_data *call,uint32_t *result) {
    return evaluate(p,call,result,ALL_INPUTS);
}
int md_seccomp_program_constant(const struct sock_fprog *p,int number,uint32_t arch,uint32_t *result) {
    struct seccomp_data call={.nr=number,.arch=arch};
    return evaluate(p,&call,result,NUMBER_AND_ARCH);
}
int md_seccomp_cache_allows(const struct md_seccomp_cache *cache,const struct seccomp_data *call) {
    unsigned number=(unsigned)call->nr;
    return call->arch==AUDIT_ARCH_AARCH64 && number<64*MD_SECCOMP_CACHE_WORDS
        && !!(cache->allow[number/64]&(UINT64_C(1)<<(number%64)));
}
int md_seccomp_cache_build(struct md_seccomp_cache *cache,const struct sock_fprog *program,
        const struct md_seccomp_cache *parent) {
    uint32_t invariant;
    if (!evaluate(program,NULL,&invariant,NO_INPUTS)) {
        int allow=(invariant&SECCOMP_RET_ACTION_FULL)==SECCOMP_RET_ALLOW;
        if (allow && parent) *cache=*parent;
        else memset(cache,allow ? 0xff : 0,sizeof(*cache));
        return invariant==SECCOMP_RET_ALLOW;
    }
    *cache=(struct md_seccomp_cache){0};
    for (unsigned number=0;number<64*MD_SECCOMP_CACHE_WORDS;++number) {
        uint64_t bit=UINT64_C(1)<<(number%64);
        if (parent && !(parent->allow[number/64]&bit)) continue;
        uint32_t result;
        if (!md_seccomp_program_constant(program,(int)number,AUDIT_ARCH_AARCH64,&result)
                && (result&SECCOMP_RET_ACTION_FULL)==SECCOMP_RET_ALLOW) cache->allow[number/64]|=bit;
    }
    return 0;
}

uint32_t md_seccomp_policy_merge(uint32_t older, uint32_t newer) {
    /* Linux compares signed actions; KILL_PROCESS sorts before KILL_THREAD.
     * With equal precedence the most recently installed filter supplies data. */
    return (int32_t)(newer & SECCOMP_RET_ACTION_FULL) <= (int32_t)(older & SECCOMP_RET_ACTION_FULL)
        ? newer : older;
}

int md_seccomp_view_eval(const struct md_seccomp_view *view,const struct seccomp_data *call,uint32_t *result) {
    if (!call || !result) return -EINVAL;
    if (view && md_seccomp_cache_allows(&view->cache,call)) { *result=SECCOMP_RET_ALLOW; return 0; }
    uint32_t decision=SECCOMP_RET_ALLOW;
    for (;view;view=view->parent) {
        struct sock_fprog program={.len=view->count,.filter=(struct sock_filter *)view->code};
        uint32_t next;
        int error=md_seccomp_program_eval(&program,call,&next);
        if (error) return error;
        /* Walk newest first; equal actions keep the newest filter's data. */
        decision=md_seccomp_policy_merge(next,decision);
    }
    *result=decision;
    return 0;
}
