#ifndef MD_ELF_H
#define MD_ELF_H
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <linux/limits.h>
#define MD_INTERPRETER_MAX PATH_MAX
struct md_image {
    uintptr_t base, entry, phdr;
    unsigned phnum;
    /* Load bias is not the start of the reservation for a nonzero first VA. */
    uintptr_t start;
    size_t size;
};
enum { MD_ELF_PHDR_LIMIT=128 };
/* The loader additionally validates program headers, mapping and entry.
 * Borrowed sealed descriptors still have to identify the native ABI. */
static inline int md_elf_native_header(const Elf64_Ehdr *h) {
    return h->e_ident[EI_MAG0]==ELFMAG0 && h->e_ident[EI_MAG1]==ELFMAG1
        && h->e_ident[EI_MAG2]==ELFMAG2 && h->e_ident[EI_MAG3]==ELFMAG3
        && h->e_ident[EI_CLASS]==ELFCLASS64 && h->e_ident[EI_DATA]==ELFDATA2LSB
        && h->e_ident[EI_VERSION]==EV_CURRENT && h->e_machine==EM_AARCH64
        && h->e_version==EV_CURRENT && h->e_ehsize==sizeof(*h)
        && (h->e_type==ET_EXEC || h->e_type==ET_DYN);
}
/* Page boundaries of a validated, nonempty PT_LOAD. A segment with no
 * file bytes is entirely anonymous, even when p_vaddr is not aligned. */
struct md_elf_pages { uintptr_t start,file_end,end; };
struct md_elf_pages md_elf_segment_pages(const Elf64_Phdr *);
struct md_elf_layout {
    Elf64_Ehdr header;
    Elf64_Phdr segments[MD_ELF_PHDR_LIMIT];
    uintptr_t low,high,alignment,phdr;
    char interpreter[MD_INTERPRETER_MAX];
    int fd;
};
/* The validated layout borrows the open file through mapping. */
int md_elf_layout_read(int fd,int loader,struct md_elf_layout *);
int md_elf_map(const struct md_elf_layout *,struct md_image *);
int md_elf_interpreter(int fd, char interpreter[MD_INTERPRETER_MAX]);
int md_elf_validate(int fd, int loader);
int md_elf_load(int fd, int loader, struct md_image *image);
#endif
