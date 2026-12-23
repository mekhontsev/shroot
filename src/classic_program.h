#ifndef MD_CLASSIC_PROGRAM_H
#define MD_CLASSIC_PROGRAM_H
#include "classic_filter.h"
#include <errno.h>
#include <stdint.h>

/* The instruction loop is specialized at the call site. Each ABI owns its
 * input addressing, byte order, admissible operations and missing data. */
typedef int (*md_classic_load)(const void *,uint32_t,unsigned,uint32_t,uint32_t,unsigned,uint32_t *);
static __attribute__((always_inline)) inline int md_classic_evaluate(const struct sock_fprog *p,
        const void *data,uint32_t length,uint32_t *result,int packet,unsigned domain,md_classic_load load) {
    if (!md_classic_filter_has_code(p) || !result) return -EINVAL;
    uint32_t a = 0, x = 0, memory[BPF_MEMWORDS];
    /* The per-slot initialization mask rejects reads before writes; clearing
     * all scratch words on every admission would do no useful work. */
    unsigned initialized = 0;
    for (unsigned pc = 0; pc < p->len; ++pc) {
        struct sock_filter i = p->filter[pc];
        uint32_t operand = BPF_SRC(i.code) == BPF_X ? x : i.k;
        unsigned jump = 0;
        switch (BPF_CLASS(i.code)) {
        case BPF_LD:
        case BPF_LDX: {
            uint32_t value;
            switch (BPF_MODE(i.code)) {
            case BPF_IMM: value = i.k; break;
            case BPF_MEM:
                if (i.k >= BPF_MEMWORDS || !(initialized & (1U << i.k))) return -EINVAL;
                value = memory[i.k]; break;
            case BPF_LEN: value = length; break;
            default: {
                int error=load(data,length,i.code,i.k,x,domain,&value);
                if (error) return error;
                break;
            }
            }
            if (BPF_CLASS(i.code) == BPF_LD) a = value; else x = value;
            break;
        }
        case BPF_ST:
        case BPF_STX:
            if (i.k >= BPF_MEMWORDS) return -EINVAL;
            memory[i.k] = BPF_CLASS(i.code) == BPF_ST ? a : x;
            initialized |= 1U << i.k; break;
        case BPF_ALU:
            switch (BPF_OP(i.code)) {
            case BPF_ADD: a += operand; break;
            case BPF_SUB: a -= operand; break;
            case BPF_MUL: a *= operand; break;
            case BPF_DIV:
                if (!operand) { *result = 0; return 0; }
                a /= operand; break;
            case BPF_MOD:
                if (!packet) return -EOPNOTSUPP;
                if (!operand) { *result = 0; return 0; }
                a %= operand; break;
            case BPF_OR: a |= operand; break;
            case BPF_AND: a &= operand; break;
            case BPF_XOR: a ^= operand; break;
            case BPF_LSH: a <<= operand & 31; break;
            case BPF_RSH: a >>= operand & 31; break;
            case BPF_NEG: a = 0U - a; break;
            default: return -EOPNOTSUPP;
            }
            break;
        case BPF_JMP: {
            int yes;
            switch (BPF_OP(i.code)) {
            case BPF_JA: jump = i.k; goto branch;
            case BPF_JEQ: yes = a == operand; break;
            case BPF_JGT: yes = a > operand; break;
            case BPF_JGE: yes = a >= operand; break;
            case BPF_JSET: yes = !!(a & operand); break;
            default: return -EOPNOTSUPP;
            }
            jump = yes ? i.jt : i.jf;
        branch:
            if (jump >= (unsigned)p->len - pc - 1) return -EINVAL;
            pc += jump; break;
        }
        case BPF_RET:
            if (i.code != (BPF_RET | BPF_K) && i.code != (BPF_RET | BPF_A)) return -EINVAL;
            *result = BPF_RVAL(i.code) == BPF_A ? a : i.k; return 0;
        case BPF_MISC:
            if (i.code == (BPF_MISC | BPF_TAX)) x = a;
            else if (i.code == (BPF_MISC | BPF_TXA)) a = x;
            else return -EOPNOTSUPP;
            break;
        default: return -EOPNOTSUPP;
        }
    }
    return -EINVAL;
}
#endif
