.text
.global md_elf_enter_native
.type md_elf_enter_native, %function
md_elf_enter_native:
    /* No interpreter finalizer at initial entry. Preserve platform x18. */
    mov x16, x0
    mov sp, x1
    mov x0, xzr
    mov x29, xzr
    mov x30, xzr
    br x16
.size md_elf_enter_native, .-md_elf_enter_native
.section .note.GNU-stack,"",%progbits
