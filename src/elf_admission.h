#ifndef MD_GUEST_ADMISSION_H
#define MD_GUEST_ADMISSION_H
#include "guest_identity.h"
#include <sys/stat.h>

/* One explicit, trusted launch admission. No guest may
 * choose this record's logical owner or mode. */
struct md_admission {
    int source;
    struct stat source_stat;
    struct md_exec_image *image;
    char object[33];
};
int md_admission_open(struct md_admission *, const char *endpoint, const char *guest_path);
/* Borrow source. Return an owned, sealed and validated native ELF or -errno.
 * The optional physical observation belongs to the source, not the copy. */
int md_elf_snapshot(int source,struct stat *physical);
/* Compare an independently sealed file with a known snapshot of this size.
 * The reference is borrowed; neither file offset changes. */
int md_elf_snapshot_check(int candidate,int reference,off_t expected);
/* Borrow the exact filesystem-selected image; retain immutable content with
 * logical ownership. Interpreted input requires an admitted binfmt rule. */
int md_exec_image_snapshot(int source, uint32_t uid, uint32_t gid, mode_t mode,
    const struct md_file_capabilities *,int native_elf,struct md_exec_image **out);
int md_admission_match(const struct md_admission *, const char *endpoint, int fd);
void md_admission_close(struct md_admission *);
#endif
