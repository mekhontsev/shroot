#ifndef MD_CLASSIC_FILTER_H
#define MD_CLASSIC_FILTER_H
#include <linux/filter.h>

static inline int md_classic_filter_has_code(const struct sock_fprog *program) {
    return program && program->filter && program->len && program->len<=BPF_MAXINSNS;
}
#endif
