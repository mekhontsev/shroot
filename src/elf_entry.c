#define _GNU_SOURCE
#include "elf_entry.h"
#include "elf_auxv.h"
#include "arguments.h"
#include "raw.h"
#include <errno.h>
#include <sys/mman.h>

int md_elf_launch_init(struct md_elf_launch *launch, uintptr_t *stack) {
    struct md_elf_launch input = {.argc=stack[0], .argv=(char **)(stack+1)};
    input.env = input.argv + input.argc + 1;
    while (input.env[input.envc]) ++input.envc;
    input.auxv = (const Elf64_auxv_t *)(input.env + input.envc + 1);
    size_t page = 0;
    for (const Elf64_auxv_t *a=input.auxv; a->a_type!=AT_NULL; ++a) {
        if (a->a_type==AT_PAGESZ) page = a->a_un.a_val;
        if (a->a_type==AT_HWCAP) input.hwcap = a->a_un.a_val;
        if (a->a_type==AT_EXECFN) input.execfn = (const char *)a->a_un.a_val;
        ++input.auxc;
    }
    if (page<4096 || page>65536 || (page & (page-1))) return -EINVAL;
    md_page_size = page;
    *launch = input;
    return 0;
}

static int string_bytes(char *const *values, size_t count, size_t *out) {
    size_t total = 0;
    for (size_t i=0; i<count; ++i) {
        size_t bytes = md_length(values[i])+1;
        if (bytes>MD_EXEC_BYTES-total) return -E2BIG;
        total += bytes;
    }
    *out = total;
    return 0;
}

static uintptr_t *copy_vector(uintptr_t *p, char *dest, char *const *values, size_t count) {
    for (size_t i=0; i<count; ++i) {
        size_t bytes = md_length(values[i])+1;
        *p++ = (uintptr_t)dest;
        memcpy(dest,values[i],bytes);
        dest += bytes;
    }
    *p++ = 0;
    return p;
}

static int inherited_auxiliary(const struct md_elf_launch *in,uintptr_t type) {
    /* Image-local handoffs expire even when there is no replacement.
     * Remove every inherited copy: libc may return the first occurrence. */
    if (type==AT_EXECFD || type==MD_AT_COOPERATIVE || type==MD_AT_INTERPRETER) return 0;
    for (size_t i=0;i<in->extra_count;++i)
        if (in->extra[i].a_type==type) return 0;
    return 1;
}

static int initial_stack(const struct md_elf_launch *in, const struct md_image *program,
        const struct md_image *loader, struct md_elf_entry *out) {
    const size_t stack_size = 8 * 1024 * 1024;
    if (!in->execfn || (in->extra_count && !in->extra)) return -EINVAL;
    if (in->argc>MD_EXEC_POINTERS || in->envc>MD_EXEC_POINTERS ||
            in->auxc>MD_EXEC_POINTERS || in->extra_count>MD_EXEC_POINTERS) return -E2BIG;
    size_t args, env;
    int error = string_bytes(in->argv,in->argc,&args);
    if (!error) error = string_bytes(in->env,in->envc,&env);
    if (error) return error;
    size_t invocation = md_length(in->execfn)+1;
    size_t capacity = in->auxc + in->extra_count;
    size_t vectors = (in->argc+in->envc+3)*sizeof(uintptr_t) + (capacity+1)*sizeof(Elf64_auxv_t);
    if (invocation>MD_EXEC_BYTES || vectors+args+env+invocation+md_page_size>stack_size) return -E2BIG;

    /* Keep a guard page at each end so libc can discover the stack boundary
     * even after a later reservation immediately next to the mapping. */
    size_t reserved = stack_size + 2*md_page_size;
    long mapping = RAW6(mmap,0,reserved,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_GROWSDOWN,-1,0);
    if (mapping<0) return (int)mapping;
    uintptr_t start = (uintptr_t)mapping+md_page_size;
    error = (int)RAW3(mprotect,start,stack_size,PROT_READ|PROT_WRITE);
    if (error<0) {
        RAW2(munmap,mapping,reserved);
        return error;
    }

    /* Keep argv strings, environment and execfn contiguous in Linux order.
     * The original string span remains observable after argv is overwritten. */
    char *strings = (char *)(start+stack_size-sizeof(uintptr_t)-args-env-invocation);
    uintptr_t sp = ((uintptr_t)strings-vectors) & ~(uintptr_t)15;
    uintptr_t *p = (uintptr_t *)sp;
    *p++ = in->argc;
    p = copy_vector(p,strings,in->argv,in->argc);
    p = copy_vector(p,strings+args,in->env,in->envc);
    char *execfn = strings+args+env;
    memcpy(execfn,in->execfn,invocation);
    Elf64_auxv_t *auxv = (Elf64_auxv_t *)p;
    size_t auxc=0;
    for (size_t i=0; i<in->auxc; ++i) {
        Elf64_auxv_t entry=in->auxv[i];
        if (!inherited_auxiliary(in,entry.a_type)) continue;
        switch (entry.a_type) {
        case AT_PHDR: entry.a_un.a_val = program->phdr; break;
        case AT_PHNUM: entry.a_un.a_val = program->phnum; break;
        case AT_PHENT: entry.a_un.a_val = sizeof(Elf64_Phdr); break;
        case AT_ENTRY: entry.a_un.a_val = program->entry; break;
        case AT_BASE: entry.a_un.a_val = loader->base; break;
        case AT_EXECFN: entry.a_un.a_val = (uintptr_t)execfn; break;
        }
        auxv[auxc++]=entry;
    }
    if (in->extra_count) memcpy(auxv+auxc,in->extra,in->extra_count*sizeof(*auxv));
    auxc+=in->extra_count;
    auxv[auxc] = (Elf64_auxv_t){0};
    *out = (struct md_elf_entry){.program=program->entry, .entry=loader->entry, .stack=sp,
        .arguments=strings, .argument_bytes=args, .environment_bytes=env, .auxv=auxv, .auxc=auxc};
    return 0;
}

int md_elf_prepare(const struct md_elf_launch *in, const struct md_elf_layout *layout,
        int interpreter, struct md_elf_entry *out) {
    if (!!layout->interpreter[0]!=(interpreter>=0)) return -ENOEXEC;
    struct md_image program;
    int error = md_elf_map(layout,&program);
    if (error) return error;
    struct md_image loader = {.entry=program.entry};
    if (interpreter>=0) error = md_elf_load(interpreter,1,&loader);
    if (!error) error = initial_stack(in,&program,&loader,out);
    if (error) {
        if (loader.size) RAW2(munmap,loader.start,loader.size);
        RAW2(munmap,program.start,program.size);
    }
    return error;
}
