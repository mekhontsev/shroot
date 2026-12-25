#ifndef MD_ELF_ENTRY_H
#define MD_ELF_ENTRY_H
#include "elf.h"
#include <stddef.h>
#include <stdint.h>

/* A startup process owns the original stack, including the storage referenced
 * by inherited auxv entries such as AT_RANDOM. The caller supplies unique
 * extra ABI keys for this image, replacing any inherited values. AT_EXECFD
 * and private image handoffs are never inherited. The caller may replace
 * argv and invocation spelling. */
struct md_elf_launch {
    char **argv, **env;
    size_t argc, envc;
    const char *execfn;
    const Elf64_auxv_t *auxv, *extra;
    size_t auxc, extra_count;
    unsigned long hwcap;
};
struct md_elf_entry {
    uintptr_t program, entry, stack;
    const char *arguments;
    size_t argument_bytes, environment_bytes;
    Elf64_auxv_t *auxv;
    size_t auxc;
};
int md_elf_launch_init(struct md_elf_launch *, uintptr_t *kernel_stack);
/* Borrow already admitted files; interpreter is -1 for a static program.
 * On success the new process owns the mappings. On failure none are retained. */
int md_elf_prepare(const struct md_elf_launch *, const struct md_elf_layout *program,
        int interpreter, struct md_elf_entry *);
/* Only for a fresh freestanding process. This is a branch, not execve:
 * kernel-owned process identity, policies and open files do not change. */
__attribute__((noreturn)) void md_elf_enter_native(uintptr_t entry, uintptr_t stack);
#endif
