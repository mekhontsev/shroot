#ifndef MD_ELF_AUXV_H
#define MD_ELF_AUXV_H

/* Private initial-stack ABI. Only the image publishing this entry owns
 * the channel it points to. */
#define MD_AT_COOPERATIVE 0x4d440001UL

#endif
