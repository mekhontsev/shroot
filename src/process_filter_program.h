#ifndef MD_PROCESS_FILTER_PROGRAM_H
#define MD_PROCESS_FILTER_PROGRAM_H
#include <linux/filter.h>
#include <stdint.h>

#define MD_PROCESS_FILTER_INSTRUCTIONS 128
struct md_process_filter_program {
    unsigned count;
    struct sock_filter code[MD_PROCESS_FILTER_INSTRUCTIONS];
};
struct md_interception_abi;
void md_pid_filter_build(const struct md_interception_abi *,struct md_process_filter_program *);
void md_view_filter_build(const struct md_interception_abi *,struct md_process_filter_program *);
#endif
