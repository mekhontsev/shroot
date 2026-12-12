#include <asm/unistd.h>
#include "bootstrap_entry.h"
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

/* The transport retires only its temporary sockets. In particular it must
 * not reacquire the table turn held by the operation receiving a channel. */
.global md_fd_inbox_close
.type md_fd_inbox_close, %function
md_fd_inbox_close:
    mov x8, #__NR_close
    svc #0
.global md_fd_inbox_closed
md_fd_inbox_closed:
    ret
.size md_fd_inbox_close, .-md_fd_inbox_close

.global md_guest_native_call_kernel
.type md_guest_native_call_kernel, %function
md_guest_native_call_kernel:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0
.global md_guest_native_return
md_guest_native_return:
    ret
.size md_guest_native_call_kernel, .-md_guest_native_call_kernel

.global md_enter
.type md_enter, %function
md_enter:
    mov x8, #__NR_gettid
.global md_enter_checkpoint
md_enter_checkpoint:
    svc #0
    ret
.size md_enter, .-md_enter
.section .note.GNU-stack,"",%progbits
