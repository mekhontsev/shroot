#ifndef MD_FD_ORIGINS_H
#define MD_FD_ORIGINS_H
#include "fs_anchor.h"
#include "resource_order.h"

/* Application provenance retains no data open description or offset.
 * Typed infrastructure entries own their transport, not application files.
 * Task-owner operations run on the supervisor; pins do not count as owners. */
struct md_fd_origins;
struct md_fd_channel;
struct md_fd_origin_entry;
struct md_control_actor;
struct md_control_pending;
struct md_fd_closed { struct md_fd_origin_entry *first; };
/* Allocation-free retirement of confirmed kernel closures. Progress consumes
 * one retained authority outside the table turn, returning its provider result.
 * Empty batches return zero without invoking a provider. */
long md_fd_closed_next(struct md_fd_closed *,const struct md_control_actor *,struct md_control_pending **);
struct md_fd_observation;
struct md_fd_loan;
struct md_fd_origin_update {
    struct md_fd_origins *table;
    struct md_fd_origin_entry *entry;
};

/* Zero-initialized, intrusive, caller-owned request. Each record belongs to one
 * event loop; the shared table serializes admission across event loops.
 * Records remain alive until cancellation removes them or completion retires
 * them. A RUNNING cancellation still needs the exact kernel terminal event. */
struct md_fd_order {
    struct md_fd_origins *table;
    struct md_resource_order order;
};
/* Short FD capture/publication only, never blocking receive/FIFO readiness.
 * Begin returns 1 when ready, 0 when queued, or a negative errno. No allocation,
 * waits or callbacks. Each accepted record pins its shared file-table owner. */
/* NULL wakeup is for a synchronous owner. Readiness is a hint; the owning loop
 * rechecks through state(). The caller owns each record until its retirement. */
int md_fd_order_begin(struct md_fd_origins *, struct md_fd_order *, struct md_resource_wakeup *);
enum md_resource_order_state md_fd_order_state(const struct md_fd_order *);
int md_fd_order_start(struct md_fd_order *);
int md_fd_order_move(struct md_fd_order *from,struct md_fd_order *to);
/* Cancel returns 1 if kernel completion is still required, otherwise 0.
 * A newly ready successor wakes its owner without exposing its request pointer.
 * Complete follows the kernel result AND its metadata publication, except an
 * exclusive metadata-neutral operation admitted for unobserved native execution. */
int md_fd_order_cancel(struct md_fd_order *);
int md_fd_order_complete(struct md_fd_order *);
int md_fd_order_release(struct md_fd_order *);

/* A result still needing task-local setup keeps the original table turn.
 * The number is authoritative only while that turn is held. */
struct md_fd_activation {
    struct md_fd_order files;
    int number;
};
int md_fd_activation_take(struct md_fd_activation *,struct md_fd_order *,int number);

/* A native allocator may hold a number while blocked outside a table
 * turn. Its receipt, not the task or FD number, ends that attempt.
 * A positive finish requests F_SETFD: the installed bit remains owned by
 * the table until the setter commits, even if the allocator dies first. */
struct md_fd_attempt {
    struct md_fd_origins *table;
    struct md_fd_attempt *previous,*next;
    uint64_t epoch;
    /* A stopped exit publishes here. A resident caller can instead leave
     * the result in its single-use journal until the attempt retires. */
    atomic_int published;
    const int64_t *journal;
};
struct md_fd_pending_mark;
int md_fd_attempt_begin(const struct md_fd_order *,struct md_fd_attempt *);
int md_fd_attempt_finish(const struct md_fd_order *,struct md_fd_attempt *,int fd);
void md_fd_attempt_terminal(struct md_fd_attempt *,int fd);
/* Only the running turn can stage or finish a batch. A terminal receipt
 * can resolve a staged reservation without publishing it before commit. */
int md_fd_mark_prepare(const struct md_fd_order *,int fd);
void md_fd_marks_finish(const struct md_fd_order *,int commit);
/* Reserve recovery before the first physical write. A completed rollback
 * leaves old metadata intact; terminal publication cannot allocate. */
enum md_fd_journal_result { MD_FD_ROLLED_BACK, MD_FD_APPLIED, MD_FD_INTERRUPTED };
int md_fd_journal_prepare(struct md_fd_pending_mark **,const int *numbers,unsigned count,
        unsigned first,unsigned last);
void md_fd_journal_finish(const struct md_fd_order *,struct md_fd_pending_mark **,enum md_fd_journal_result);
/* Zero for a native read. A pending mark returns one plus the number
 * of other reservations needed to disprove ownership (zero if impossible). */
unsigned md_fd_mark_read(const struct md_fd_order *,int fd);
int md_fd_flags_direct(struct md_fd_origins *,int fd);
/* A syscall exit can resolve an ambiguous mark between sizing and copy.
 * The upper bound includes all candidates under the source turn. */
size_t md_fd_copy_capacity(const struct md_fd_order *);
size_t md_fd_copy_marks(const struct md_fd_order *,int *numbers,size_t capacity);
void md_fd_mark_replaced(const struct md_fd_order *,int fd);
/* The channel retains this table pin until detach, independently of task
 * ownership changes. A close can consume the exact untracked slot once. */
struct md_fd_close_ticket { struct md_fd_origins *table; atomic_uint *word; };
void md_fd_close_ticket_offer(struct md_fd_close_ticket *,struct md_fd_order *,atomic_uint *,int fd);
int md_fd_close_ticket_detach(struct md_fd_close_ticket *);

struct md_fd_origins *md_fd_origins_new(void);
struct md_fd_origins *md_fd_origins_fork(struct md_fd_origins *, int shared);
struct md_fd_origins *md_fd_origins_unshare_prepare(struct md_fd_origins *);
void md_fd_origins_release(struct md_fd_origins *);
struct md_fd_origins *md_fd_origins_pin(struct md_fd_origins *);
void md_fd_origins_unpin(struct md_fd_origins *);
/* A retained origin, or NULL for an untracked descriptor, not proof of EBADF. */
struct md_fs_anchor *md_fd_origins_get(struct md_fd_origins *, int fd, unsigned *flags);
struct md_fd_object *md_fd_origins_object(struct md_fd_origins *, int fd, unsigned *flags);
/* For a stopped sole owner only. The kernel can answer a host metadata
 * query on the original slot without a provider or pending publication. */
int md_fd_origins_untracked(struct md_fd_origins *,int fd);
/* Optimistic discovery outside a table turn. Before using provider discovery
 * made from this snapshot, acquire the turn and validate its generation.
 * Metadata-free replacement and uncertain terminal mutations also invalidate
 * it. This is not an FD identity or a count of operations. */
int md_fd_origins_observe(struct md_fd_origins *,int fd,struct md_fd_observation *);
int md_fd_origins_validate(const struct md_fd_order *,uint64_t generation);
/* Caller-owned vector of retained origins, captured under one metadata lock.
 * -1 and unannotated FDs produce NULL, not a guessed mount. Repeated source
 * numbers retain independent references. The caller holds the source table
 * turn through actual kernel FD capture; these anchors retain no data OFDs. */
int md_fd_origins_capture(struct md_fd_origins *, const int *fds, unsigned count,
        struct md_fs_anchor **origins);
int md_fd_origins_capture_objects(struct md_fd_origins *, const int *fds, unsigned count,
        struct md_fd_object **);
/* Cold snapshot of one authority's tracked aliases. Requires a running table
 * turn through use of the result. No allocation, retained kernel descriptors,
 * callbacks or assumed global owner. Count-only calls use capacity zero/NULL;
 * ENOSPC reports the required count without writing a partial vector. */
int md_fd_origins_aliases(const struct md_fd_order *,const struct md_fd_object *,
        int *numbers,unsigned capacity,unsigned *count);
/* Prepare before a kernel mutation; finish is allocation-free. A negative
 * result discards it. NULL origin removes any prior destination annotation.
 * The caller orders kernel mutations; this lock alone cannot order syscalls. */
int md_fd_origins_prepare(struct md_fd_origins *, struct md_fs_anchor *, unsigned flags,
        struct md_fd_origin_update *);
int md_fd_origins_prepare_object(struct md_fd_origins *, struct md_fd_object *, unsigned flags,
        struct md_fd_origin_update *);
/* The same publication/mutation path owns both origins and infrastructure.
 * These operations require the table turn, just like ordinary descriptor dup. */
int md_fd_origins_prepare_copy(struct md_fd_origins *, int source, unsigned flags,
        struct md_fd_origin_update *);
int md_fd_origins_prepare_channel(struct md_fd_origins *, struct md_fd_channel *, unsigned flags,
        struct md_fd_origin_update *);
void md_fd_origins_channel_pending(struct md_fd_origin_update *,int slot);
/* Operation-owned CLOEXEC slots. A loan owns no kernel FD or table reference;
 * the operation retains its home table through end(). Fork-copied slots are
 * immediately collectable in the child; explicit dup creates an application
 * alias without loan ownership. Kernel receipts publish loans like any origin. */
struct md_fd_loan *md_fd_loan_new(struct md_fd_origins *);
int md_fd_loan_active_in(const struct md_fd_loan *,const struct md_fd_origins *);
void md_fd_loan_end(struct md_fd_loan *);
void md_fd_loan_release(struct md_fd_loan *);
/* A metadata-free prepared update becomes a native CLOEXEC loan. */
int md_fd_origins_prepare_loan(struct md_fd_origin_update *,struct md_fd_loan *);
/* Reserve rollback metadata for an otherwise unannotated application FD. */
int md_fd_origins_reserve_slot(struct md_fd_origin_update *,unsigned flags);
/* Provisional application slot, with its real CLOEXEC flag. Its RUNNING turn
 * must remain held until publication or verified native retirement. */
int md_fd_origins_prepare_custody(struct md_fd_origin_update *,struct md_fd_loan *,const struct md_fd_order *);
/* Prepared (not yet published) custody becomes an ordinary application FD. */
void md_fd_origins_release_custody(struct md_fd_origin_update *);
/* Under a RUNNING table turn: 1 selects an expired loan, 0 means none.
 * Keep that turn through native close and close_range metadata retirement.
 * Ambiguous terminal mutations return ESTALE, never an assumed identity. */
int md_fd_origins_loan_next(const struct md_fd_order *,int *number);
/* A retained operation owner for a slot in this range. The RUNNING turn must
 * cover any decision made from this result. No kernel FD is captured here.
 * Only loan entries are visited; ordinary origin inventory is not scanned.
 * A replaced slot no longer belongs to its previous operation. */
int md_fd_origins_loan_range(const struct md_fd_order *,unsigned first,unsigned last,
        int *number,struct md_fd_loan **);
int md_fd_origins_loan_matches(const struct md_fd_order *,int number,const struct md_fd_loan *);
int md_fd_origins_has_loans(struct md_fd_origins *);
/* Supervisor-only snapshot for omitting a peer walk, not a mutation turn. */
int md_fd_origins_sole_owner(const struct md_fd_origins *);
/* A supervisor or broker turn excludes new sharers, not peer exit. A sole
 * sleeping owner cannot create another CLONE_FILES holder or replace a slot. */
int md_fd_origins_exclusive(const struct md_fd_order *);
/* Admit an unobserved native close only in an exclusive table with no slot
 * metadata. Invalidates optimistic discovery; does not claim kernel success
 * or remove an origin. Filters and the kernel retain the actual result. */
int md_fd_origins_close_untracked(const struct md_fd_order *,int number);
/* Inspect both actual slots under exclusive ownership, after duplication. */
struct md_fd_absence;
int md_fd_origins_absence(const struct md_fd_order *,int source,int destination,struct md_fd_absence *);
int md_fd_origins_recheck(const struct md_fd_order *,pid_t actor,int number);
/* Borrow value-only native authority under a RUNNING turn. Unknown,
 * provisional and uncertain slots, including typed objects with path origins,
 * are not native authority. Does not retain an object or capture a data OFD.
 * The anchor is borrowed until this running file-table turn completes. No
 * slot mutation can invalidate it while the caller retains that turn. */
struct md_fd_native { unsigned kind, flags; struct md_fs_anchor *origin; };
/* Confirmed slot flags. A non-null origin also proves carrier identity, not
 * permission to discard status projection on F_GETFL or duplication. */
int md_fd_origins_describe(const struct md_fd_order *,int number,struct md_fd_native *);
int md_fd_origins_native(const struct md_fd_order *,int number,struct md_fd_native *);
/* Compare a completed kernel observation's provenance, without borrowing a
 * slot or exposing a descriptor. An uncertain or wrapped slot cannot match. */
int md_fd_origins_matches_native(struct md_fd_origins *,int number,const struct md_fs_anchor *);
/* Direct IO requires an exclusive running turn and a regular data file,
 * metadata-only anonymous pipe or proven anonymous kernel description.
 * Only an unannotated slot can be probed via the stopped actor (0: no probe).
 * Cache only IO classification, never filesystem authority or flags. An
 * optional slot observation borrows a regular origin only until turn end. */
int md_fd_origins_native_io(const struct md_fd_order *,pid_t actor,int number,struct md_fd_native *slot);
/* When the table is the complete set of IO providers, an unpublished,
 * unmarked slot needs no kernel probe. Same turn and borrowing rules. */
int md_fd_origins_table_io(const struct md_fd_order *,int number,struct md_fd_native *slot);
/* No published object can supply virtual readiness. Requires a RUNNING turn;
 * counts potential providers, not their mutable current readiness. */
int md_fd_origins_native_poll(const struct md_fd_order *);
struct pollfd;
/* Same conservative proof for a captured vector: unrelated providers do not
 * require adaptation. The running table turn protects slot classification. */
int md_fd_origins_native_poll_vector(const struct md_fd_order *,const struct pollfd *,size_t);
/* No entry yields NULL/-1; ambiguous terminal mutations fail with ESTALE,
 * rather than creating another potentially orphaned infrastructure slot. */
int md_fd_origins_channel(struct md_fd_origins *, int *number, struct md_fd_channel **);
/* Only used after ESTALE, under the same table turn. A retained candidate is
 * not usable until an actual kernel observation resolves its identity/flags. */
int md_fd_origins_channel_candidate(struct md_fd_origins *, int *number, struct md_fd_channel **);
/* same==0 retires metadata only, never the guest slot. No allocations. */
int md_fd_origins_channel_resolve(struct md_fd_origins *, int number, struct md_fd_channel *, int same, unsigned flags);
/* Finish a kernel allocation (or discard a failed preparation). Only a
 * kernel-selected free number proves that the previous slot was vacant. */
void md_fd_origins_finish(struct md_fd_origin_update *,int result_fd);
/* An explicit target can replace a live file. Adoption only annotates an
 * existing file: neither its identity nor its pending flags changed. */
void md_fd_origins_finish_closed(struct md_fd_origin_update *,int result_fd,struct md_fd_closed *);
void md_fd_origins_adopt(struct md_fd_origin_update *,int fd,unsigned flags);
enum md_fd_destination { MD_FD_SELECTED, MD_FD_ALLOCATED, MD_FD_EXISTING };
void md_fd_origins_commit(struct md_fd_origin_update *,int result_fd,enum md_fd_destination,struct md_fd_closed *,
        const struct md_fd_order *,int source,struct md_fd_absence *);
/* Terminal mutation with no trustworthy result may have installed an alias.
 * Notify inventory-dependent owners before discarding unpublished metadata. */
void md_fd_origins_abandon(struct md_fd_origin_update *);
/* Prepare a complete delivery before the kernel receive. Failure cancels all
 * prepared entries. A retained origin vector can prepare several independent
 * deliveries (MSG_PEEK); it is never consumed by preparation or publication. */
int md_fd_origins_prepare_batch(struct md_fd_origins *, struct md_fd_object *const *origins,
        unsigned flags, unsigned count, struct md_fd_origin_update *updates);
/* Publish an installed prefix in one metadata transaction, discard the rest.
 * The destination table turn must cover kernel installation and publication.
 * All numbers/owners are validated first; failure changes nothing. Zero received
 * discards the prepared delivery, not the source snapshot. No allocation;
 * retired anchors are released outside the metadata lock. */
int md_fd_origins_finish_batch(struct md_fd_origin_update *, unsigned count,
        const int *received_fds, unsigned received);
int md_fd_origins_set_flags(struct md_fd_origins *, int fd, unsigned flags);
/* Confirmed removal or replacement of a live slot, not just a successful
 * close_range (which skips uninstalled reservations). */
int md_fd_origins_retire_slot(struct md_fd_origins *,int fd,struct md_fd_closed *);
int md_fd_origins_close_range(struct md_fd_origins *, unsigned first, unsigned last, int cloexec);
int md_fd_origins_close_collect(struct md_fd_origins *,unsigned first,unsigned last,int cloexec,struct md_fd_closed *);
int md_fd_origins_abandon_range(struct md_fd_origins *, unsigned first, unsigned last);
int md_fd_origins_abandon_flags(struct md_fd_origins *,unsigned first,unsigned last,unsigned requested);
void md_fd_origins_exec(struct md_fd_origins *);
void md_fd_origins_exec_collect(struct md_fd_origins *,struct md_fd_closed *);
/* Only the last real task owner closes a shared table. Aborted copies and pins
 * are released normally and must never manufacture descriptor-close events. */
void md_fd_origins_exit_collect(struct md_fd_origins *,struct md_fd_closed *);
#endif
