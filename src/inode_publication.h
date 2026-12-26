#ifndef MD_INODE_PUBLICATION_H
#define MD_INODE_PUBLICATION_H
#include <stdint.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>

struct md_inode_store;
struct mdi_node;
/* One publication at a time under the store gate. Kernel data events use
 * the flat backing names; a direct watch uses the retained inode instead. */
struct mdi_publication_watch {
    char parent[33],object[33],name[NAME_MAX+1];
    ino_t directory,child;
    /* A path preflight retains its verified directory across one marker. */
    ino_t ancestor;
    char parent_name[NAME_MAX+1];
};
int mdi_publication_marker(struct mdi_publication_watch *,const char *);
int mdi_publication_pin_marker(const char *,char object[33],ino_t *inode);
/* A private scan of a catalogue directory is not a guest getdents. */
int mdi_publication_scan(struct md_inode_store *,const struct mdi_node *,
        int (*)(const char *,void *),void *);
/* These operations borrow the store gate. Recovery runs before a SQLite
 * snapshot; admission and namespace operations use the same owner. */
int mdi_publication_open(struct md_inode_store *,int prepare,int exclusive);
void mdi_publication_close(struct md_inode_store *);
int mdi_publication_pending(const struct md_inode_store *);
unsigned mdi_directory_generation(const struct md_inode_store *);
unsigned mdi_directory_read_ahead(struct md_inode_store *,ino_t parent);
void mdi_membership_changing(struct md_inode_store *,ino_t parent);
void mdi_directory_changing(struct md_inode_store *);
int mdi_publication_recover(struct md_inode_store *);
/* Sole maintenance owner. Each entry has the same ID and attributes in
 * either representation, with no remaining catalogue users or child rows.
 * The batch is returned grouped by parent. */
struct mdi_publication_entry {
    char object[33],parent[33],name[NAME_MAX+1];
    dev_t device; ino_t inode;
    uint32_t uid,gid; mode_t mode,kind;
    struct timespec parent_mtime,child_mtime;
};
enum { MDI_PUBLICATION_BATCH=64 };
int mdi_publication_compact(struct md_inode_store *,struct mdi_publication_entry *,size_t);
/* Names are one directory's closed enumeration. Returns stable identities
 * in the same order so descendants can be visited after the commit. */
int mdi_publication_children(struct md_inode_store *,const struct mdi_node *,
        struct mdi_publication_entry *,size_t);
/* Admit a native path below a catalogue anchor without copying any
 * body. Requires the sole, unchanged operation snapshot. A durable intent may
 * survive failure: do not replay the enclosing guest mutation on an error.
 * Metadata is captured from the validated leaf, not supplied by the caller. */
int mdi_publication_promote(struct md_inode_store *, const struct mdi_node *parent,
        const char *path, const struct stat *expected, struct mdi_node *out);
#endif
