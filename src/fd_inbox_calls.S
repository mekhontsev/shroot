#include <asm/unistd.h>
#include "interception.h"
.text
/* The transport owns its temporary sockets through close. Never reacquire
 * the file-table turn of the operation carrying the description. */
.macro inbox_call name, number
.global md_fd_inbox_\name
.type md_fd_inbox_\name, %function
md_fd_inbox_\name:
    mov x8, #\number
    svc #0
.global md_fd_inbox_\name\()_return
md_fd_inbox_\name\()_return:
    ret
.size md_fd_inbox_\name, .-md_fd_inbox_\name
.endm
#define INBOX(name) inbox_call name, __NR_##name ;
MD_INBOX_SITES(INBOX)
#undef INBOX
.section .note.GNU-stack,"",%progbits
