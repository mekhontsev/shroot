#ifndef MD_ELF_AUXV_H
#define MD_ELF_AUXV_H

/* Private initial-stack ABI. Only the image publishing this entry owns
 * the channel it points to. */
#define MD_AT_COOPERATIVE 0x4d440001UL
/* Absolute descriptor name of an explicitly substituted ELF interpreter. */
#define MD_AT_INTERPRETER 0x4d440002UL

#endif
