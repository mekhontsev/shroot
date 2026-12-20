#ifndef MD_RECEIVED_FDS_H
#define MD_RECEIVED_FDS_H

/* Supervisor-owned custody. The helper builds the vector before sharing it;
 * worker requests pin the fixed vector without duplicating its FDs.
 * Reference changes run on the supervisor, after worker completion or join. */
struct md_fd_object;
struct md_received_fds {
    unsigned references, count, capacity;
    /* A complete message with a kernel-discarded rights suffix. Never a
     * substitute for missing descriptors in a private runtime operation. */
    int truncated;
    struct md_fd_object **origins;
    int fds[];
};
int md_received_fds_reserve(struct md_received_fds **, unsigned capacity);
/* Exclusive append takes fd and retains the optional origin only on success. */
int md_received_fds_append(struct md_received_fds **, int fd, struct md_fd_object *origin);
/* Move any truncation marker to the message before joining its descriptors.
 * Join two exclusively owned custody vectors, including annotations. Success
 * consumes the tail; failure changes neither vector nor descriptor ownership.
 * Exclusive accumulation reuses geometric capacity, including annotations. */
int md_received_fds_join(struct md_received_fds **, struct md_received_fds **);
/* Move a complete private export into its final owner. No origin may be
 * discarded. The caller still releases the (now empty) vector. */
int md_received_fds_take_raw(struct md_received_fds *,int *fds,unsigned count);
/* Bind a complete, authenticated vector before sharing. NULL entries remain
 * unknown. Known origins reject raw reserve (exclusive join transfers them)
 * and are retained independently of their importer; an all-unknown vector
 * allocates nothing. */
int md_received_fds_annotate(struct md_received_fds *, struct md_fd_object *const *, unsigned count);
/* The sole inspector may fill an unknown origin before publication. Other
 * pins must be passive; neither the vector nor its FDs move. */
int md_received_fds_identify(struct md_received_fds *,unsigned index,struct md_fd_object *);
/* Borrow a selected, ordered vector until custody release. The caller owns an
 * immutable index array. Validate it completely before writing output.
 * A consumer without origin support must not
 * silently discard known provenance: NULL origins then returns EOPNOTSUPP. */
int md_received_fds_select(const struct md_received_fds *, const int *indices, unsigned count,
        int *fds, struct md_fd_object **origins);
struct md_received_fds *md_received_fds_retain(struct md_received_fds *);
void md_received_fds_release(struct md_received_fds *);

#endif
