#define _GNU_SOURCE
#include "raw.h"
#include "path_number.h"
#include <errno.h>

size_t md_page_size;
size_t md_length(const char *s) { size_t n = 0; while (s[n]) ++n; return n; }
int md_equal(const char *a, const char *b) {
    size_t i = 0; while (a[i] && a[i] == b[i]) ++i;
    return a[i] == b[i];
}
int md_prefix(const char *a, const char *b) {
    size_t i = 0; while (b[i] && a[i] == b[i]) ++i;
    return !b[i];
}
int md_copy(char *out, size_t size, const char *in) {
    size_t n = md_length(in);
    if (n >= size) return -ENAMETOOLONG;
    memcpy(out, in, n + 1);
    return 0;
}
int md_append(char *out, size_t size, const char *in) {
    size_t n = md_length(out);
    return md_copy(out + n, size - n, in);
}
void md_error(const char *reason, long error) {
    char code[32]; md_decimal(code, (unsigned long)(error < 0 ? -error : error));
    RAW3(write, 2, "md-bootstrap: ", 14);
    RAW3(write, 2, reason, md_length(reason));
    RAW3(write, 2, " errno=", 7);
    RAW3(write, 2, code, md_length(code));
    RAW3(write, 2, "\n", 1);
}
void md_die(const char *reason, long error) {
    md_error(reason, error);
    RAW1(exit_group, error == -ENOENT ? 127 : 126);
    __builtin_unreachable();
}
