#ifndef SHROOT_COMMAND_OUTPUT_H
#define SHROOT_COMMAND_OUTPUT_H
#include <errno.h>
#include <stdio.h>

/* Finish buffered output before reporting success to the submitting process. */
static inline int md_command_output(void) {
    if (fflush(stdout) == EOF) return errno ? -errno : -EIO;
    return ferror(stdout) ? -EIO : 0;
}
#endif
