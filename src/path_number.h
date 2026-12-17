#ifndef MD_PATH_NUMBER_H
#define MD_PATH_NUMBER_H
#include <limits.h>

static inline unsigned md_decimal(char *out, unsigned long value) {
    char digits[32]; unsigned n = 0;
    do { digits[n++] = (char)('0' + value % 10); value /= 10; } while (value);
    unsigned i = 0; while (n) out[i++] = digits[--n];
    out[i] = 0;
    return i;
}

/* Numeric path entries are canonical decimals. With a tail, consume exactly
 * one path component; a directory entry must instead end at the last digit. */
static inline int md_path_number(const char *p,const char **tail) {
    if (*p<'0' || *p>'9' || (*p=='0' && p[1]>='0' && p[1]<='9')) return -1;
    unsigned long value=0;
    do {
        value=value*10+(unsigned)(*p++-'0');
        if (value>INT_MAX) return -1;
    } while (*p>='0' && *p<='9');
    if (*p && (!tail || *p!='/')) return -1;
    if (tail) *tail=p;
    return (int)value;
}
static inline int md_proc_pid(const char *p,const char **tail) {
    int number=md_path_number(p,tail);
    return number>0 ? number : 0;
}
#endif
