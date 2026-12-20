#ifndef MD_INTERCEPTION_SITES_H
#define MD_INTERCEPTION_SITES_H
#include "interception.h"
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

struct md_interception_site { uintptr_t pc; int number; uint32_t result; };
/* Group exact sites by their high word. PIE may cross a 4 GiB boundary;
 * the usual single-group layout still rejects ordinary PCs with one check. */
static inline unsigned md_interception_sites(const struct md_interception_site *sites,
        unsigned count,struct sock_filter *out) {
    unsigned used=0;
    for (unsigned i=0;i<count;++i) {
        uint32_t high=(uint32_t)(sites[i].pc>>32);
        unsigned prior=0;
        while (prior<i && (uint32_t)(sites[prior].pc>>32)!=high) ++prior;
        if (prior<i) continue;
        out[used++]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_W|BPF_ABS,
            offsetof(struct seccomp_data,instruction_pointer)+4);
        unsigned branch=used++;
        int low_loaded=0;
        for (unsigned j=i;j<count;++j) {
            const struct md_interception_site *s=sites+j;
            if ((uint32_t)(s->pc>>32)!=high) continue;
            if (!low_loaded) out[used++]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_W|BPF_ABS,
                offsetof(struct seccomp_data,instruction_pointer));
            out[used++]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,
                (uint32_t)s->pc,0,s->number<0 ? 1 : 3);
            if (s->number>=0) {
                out[used++]=(struct sock_filter)BPF_STMT(BPF_LD|BPF_W|BPF_ABS,
                    offsetof(struct seccomp_data,nr));
                out[used++]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,s->number,0,1);
            }
            out[used++]=(struct sock_filter)BPF_STMT(BPF_RET|BPF_K,s->result);
            low_loaded=s->number<0;
        }
        out[branch]=(struct sock_filter)BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,high,0,used-branch-1);
    }
    return used;
}

/* PID and signal selectors defer these four exact return sites to the base
 * program. An already translated task/effect keeps its completion cookie. */
enum { MD_SERVICE_RETURN_MAX=4*5+1 };
static inline unsigned md_service_return_program(const struct md_interception_abi *abi,
        uint32_t fallback,struct sock_filter *out) {
    const struct md_interception_site sites[]={
        {abi->raw_gate,-1,SECCOMP_RET_ALLOW},{abi->task_return,-1,SECCOMP_RET_ALLOW},
        {abi->native_return,-1,SECCOMP_RET_ALLOW},{abi->adapter_native_return,-1,SECCOMP_RET_ALLOW}};
    enum { count=sizeof(sites)/sizeof(*sites) };
    _Static_assert(count*5+1<=MD_SERVICE_RETURN_MAX,"service return capacity");
    unsigned used=md_interception_sites(sites,count,out);
    out[used++]=(struct sock_filter)BPF_STMT(BPF_RET|BPF_K,fallback);
    return used;
}
#endif
