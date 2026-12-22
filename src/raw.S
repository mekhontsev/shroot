#include <asm/unistd.h>
#ifdef MD_BOOTSTRAP_PIE
#include "bootstrap_entry.h"
#endif
.text
#ifndef MD_NO_START
.global _start
.type _start, %function
_start:
#ifdef MD_BOOTSTRAP_PIE
    mov x8, #__NR_gettid
    svc #0
    .if . - _start != MD_BOOTSTRAP_ENTRY_BYTES
    .error "bootstrap entry boundary changed"
    .endif
#endif
#ifdef MD_STATIC_PIE
    adrp x0, __ehdr_start
    add x0, x0, :lo12:__ehdr_start
    adrp x1, _DYNAMIC
    add x1, x1, :lo12:_DYNAMIC
    mov x2, sp
    bl md_boot_relocate
#endif
    mov x0, sp
    bl md_boot
    brk #0
.size _start, .-_start
#endif

.global md_raw
.type md_raw, %function
md_raw:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
.global md_raw_syscall
md_raw_syscall:
    svc #0
.global md_raw_return
md_raw_return:
    ret
.size md_raw, .-md_raw
.section .note.GNU-stack,"",%progbits
