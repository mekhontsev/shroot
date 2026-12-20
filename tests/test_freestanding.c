#define _GNU_SOURCE
#include "../src/raw.h"
#include <elf.h>
#include <fcntl.h>

/* No interpreter or CRT has run. The kernel's saved vector must still
 * match the initial stack exactly, including hardware capabilities. */
static int initial_auxv(const uintptr_t *stack) {
    const uintptr_t *env = stack + 1 + stack[0] + 1;
    while (*env) ++env;
    const Elf64_auxv_t *initial = (const void *)(env + 1);
    Elf64_auxv_t saved[128];
    long fd = RAW3(openat, AT_FDCWD, "/proc/self/auxv", O_RDONLY);
    if (fd < 0) return 0;
    long bytes = RAW3(read, fd, saved, sizeof(saved));
    long end = RAW3(read, fd, saved, 1);
    if (RAW1(close, fd) || end || bytes <= 0 || bytes % sizeof(*saved)) return 0;
    size_t count = (size_t)bytes / sizeof(*saved);
    for (size_t i = 0; i < count; ++i) {
        if (saved[i].a_type != initial[i].a_type || saved[i].a_un.a_val != initial[i].a_un.a_val
                || (saved[i].a_type == AT_NULL) != (i + 1 == count)) return 0;
    }
    return count > 1;
}

void md_boot(const uintptr_t *stack) {
    static const char message[] =
        "PASS freestanding ELF: no libc, interpreter or mapped headers; raw SVC and initial auxv\n";
    long fd = RAW3(openat, AT_FDCWD, "/etc/passwd", O_RDONLY);
    int ok = fd >= 0 && !RAW1(close, fd) && initial_auxv(stack)
        && RAW3(write, 1, message, sizeof(message) - 1) == sizeof(message) - 1;
    RAW1(exit_group, !ok);
}
