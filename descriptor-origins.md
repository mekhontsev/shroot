# Descriptor Origins And Publication

[Native architecture](architecture.md) | [Resource model](process-resources.md)

File-table annotations and the publication boundary between kernel descriptors and logical filesystem state.

- [Descriptor annotations and direct IO](#descriptor-and-cwd-annotations)
- [Capturing and transferring origins](#origin-capture)
- [Working directories and proc aliases](#working-directory-origins)
- [Publication order](#publication-ordering) and [kernel boundaries](#kernel-publication-boundaries)

## Descriptor And Cwd Annotations

`fd_origins` is a sparse metadata table keyed by guest FD number. It retains
anchors and descriptor flags, not a second data stream or a copy of the
kernel offset. [Path origins](mount-views.md#path-origins) describes when
an anchor pins the open directory description itself.
The owner follows CLONE_FILES independently of both CLONE_FS and mount-view
ownership. A fork without CLONE_FILES copies annotations; shared owners see one
table. Registry and in-flight request pins keep it alive without counting as
task owners. An absent entry means unknown provenance, not EBADF.

Only the supervisor changes the task-owner count. A broker holding the
table turn can still observe a peer exiting, so it reads the count atomically.
The turn excludes new sharers: while the requesting task remains stopped,
an exclusive table stays exclusive. The count alone neither pins the table
nor orders descriptor publication.

`md_fd_origins_native_io` requires a running table turn and sole task
ownership. One allocation-free lookup handles known slots. A regular file
must carry the actual anchor, not a provider exposing a path origin. Anonymous
pipes with metadata-only annotations also use native IO. Virtual FIFOs retain
their data provider. Loan custody and uncertain slots decline. Base and channel
ingress share the classifier and release the table turn before IO.

Only a missing slot can trigger a probe. With the sole task stopped,
`stat` and `readlink` on its proc FD entry identify anonymous kernel
descriptors without opening a path pin or retaining the application's data OFD.
Positive and negative classifications reuse the sparse table without retaining
data descriptors, fabricating filesystem authority or guessing FD flags. Close,
replacement and uncertain mutations retire them; exec discards them regardless
of CLOEXEC, and descriptor copies rediscover them. Fork copies the classification
with its actual table snapshot. Debugger event options do not forbid this native
continuation; active syscall and single-step observation retain their owner.

The owner is small; buckets and entries are allocated only for explicit
annotations. A prepared update reserves memory and retains its origin before a
kernel mutation. Publication after success needs no allocation; cancellation
leaves the old entry intact. Replacing a destination with an unknown origin
clears its previous annotation. Range closure, close-on-exec marking and exec
cleanup operate on existing entries without per-FD allocation. Locks cover only
metadata; removed anchors are released outside them.
Single-FD retirement and short close/mark/abandon ranges visit only the hash
buckets intersecting that range. Collisions still check the full descriptor
number; wide ranges and exec scan the table. Publication generations, loans,
uncertain channels and last-reference callbacks use the same retirement path.
If the completion of a flag-only change is lost, an origin with the requested
flag already set (or already clear) remains valid: success and failure agree.
Other affected flags remain uncertain; this rule does not apply to closure or
replacement of the slot.
Base and resident entry need no completion receipt for a close proven to have
no slot metadata in a privately owned table. In a shared table, a resident
duplicate can grant one local close of its exact unannotated result if no
successor is queued. A competing table request either revokes the unused grant
or waits for the claimed close to finish. Only contention needs an extra
receipt; other shared closes retain their ordinary ordering. The kernel
performs the close and supplies its result in every case.

For an annotated `pipe2` or Unix `socketpair` in a privately owned table, the
kernel writes the numbers into an adapter-owned pair. Origin publication,
socket identity and error cleanup use those numbers, not a second read of
the application buffer. Reserved numbers written by a failing syscall are
output only; they do not authorize a close. Rollback closes installed slots
after releasing the creation turn. Ordinary IO on the pair stays native.

A shared table can outlive the creator. Its creation turn retains the kernel's
result separately from application memory. Unix peer identities are registered
before the adapter delivers both numbers. A surviving holder keeps the delivered
endpoints even if the creator dies before returning. If delivery faults or the
creator dies before the second store, rollback retires only the installed slots
the operation still owns. Neither publication nor rollback rereads the output
buffer: another thread can overwrite it as soon as it sees the numbers.

### Origin Capture

Origin vectors separate source capture from destination publication. Capture
retains the exact ordered origins under one metadata lock, including repeated
source FDs and explicit unknown entries. It uses caller-owned storage and retains
neither the source table nor data open-file descriptions. Source replacement or
owner exit does not change the captured vector. The source table turn must still
cover actual kernel descriptor capture; a metadata snapshot alone is not that
capture or a message-to-origin association.

`MD_TASK_HELPER_EXPORT` captures an explicit ordered vector of 1..254 descriptor
numbers in the existing private-table helper. It copies the vector before
acceptance, preserving duplicates; only the inherited keep-set is sorted and
deduplicated. The caller holds its source-table turn while taking the origin
snapshot and until the helper's exact clone callback. That callback releases
the turn before descriptor export, so later shared-table close/dup cannot
retarget the captured inputs. A failure before clone leaves that turn with its
caller until completion/cancellation.

The helper clears unrelated inherited descriptions, then uses the existing
authenticated FD channel and bounded 253-right packets. The result vector is
reserved once before helper creation; partial export stays private until full
completion and reaping. Cancellation or a rejected syscall releases partial
custody through the same owner as receive. No endpoint enters the caller's
table, and application filters and native quotas remain effective. Full caller
tables can succeed after unrelated helper slots are cleared; no available helper
slot returns EMFILE. Results preserve kernel OFDs, access flags, O_PATH, ordering
and shared offsets. Origins come from the ordered snapshot, not inode matching.
The helper does not negotiate a transport, send application bytes or enable
guest framing; those are the enclosing operation's responsibilities.

Batch preparation reserves the destination annotations before delivery and rolls
back every prepared entry on allocation failure. One retained source vector may
prepare independent deliveries, including peek copies. Completion validates all
FD numbers and table owners before changing anything, then publishes the installed
prefix in one metadata transaction and discards the undelivered suffix. Unknown
origins clear previous destination annotations. Publication allocates no memory;
retired anchors are released outside the lock. Internal filesystem RPC uses these
same primitives with its existing two-FD wire limit, without another allocation,
syscall or protocol phase.

### Working Directory Origins

The filesystem context retains an optional cwd anchor. CLONE_FS
shares it, an independent context copies the reference, and exec retains it.
Root selection and cwd are independent: changing the root does not move cwd,
and cwd provenance alone does not activate the scoped-root adapter. The special
proc-root chdir clears ordinary cwd provenance.

Ordinary chdir resolves its directory through the filesystem transport and then
performs native fchdir. The supervisor captures that descriptor's origin and
publishes cwd provenance only after kernel success. A failed change retains the
previous origin; an unconfirmed change at task death clears it. A native host
chdir without a known origin also clears it after success. The kernel remains
the cwd owner; no pathname cache or synthetic cwd replaces it.

Relative requests capture the retained cwd anchor under the filesystem-context
turn. Direct requests duplicate its O_PATH reference in the worker; RPC exchanges
pin the same anchor without opening or sending a temporary guest descriptor.
The wire marks cwd inputs separately from SCM_RIGHTS inputs, and the service
validates that mask against the authenticated exchange. Both transports pass an
actual captured descriptor to the engine, never the worker's cwd.
Authenticated descriptor exchanges also distinguish a typed provider's carrier
from its retained filesystem anchor. Path operations use the anchor; data
operations retain the actual open description. This rule is shared by RPC and
mapped requests and does not substitute pathname reopening for descriptor IO.

An unknown origin retains native capture: `/proc/TID/cwd` for direct requests,
or `.` through the private-table task helper for mapped requests. The helper
copies the caller's FS context while both resource turns remain held, captures
the kernel directory and transfers it directly to the supervisor. No temporary
descriptor enters a surviving CLONE_FILES peer, including with a full table or
nondumpable caller. Cancellation retains the request until exact helper reaping;
failed clone/open/export does not execute or replay the filesystem operation.
Native host RPC still reports uncaptured cwd before send.
Application filters remain in force. Initial namespace cwd uses these publication and
native-fchdir completion paths after interception is ready and before guest code
loads. Exec retains the existing cwd. Direct-rootfs bootstrap cwd and
unannotated native descriptors have unknown provenance.

Capture fixtures distinguish these paths. A directory opened by the guest
retains its origin and must work when helper syscalls are denied. An inherited
native directory on stdin has no path authority; it exercises clone, table
isolation and export failure under a full descriptor table. Both preserve all
descriptors in surviving CLONE_FILES peers.

Proc aliases of the current thread's descriptor table borrow the original input
for metadata, readlink, reopen, watch registration and directory suffix traversal.
The mapped request captures its identity under the file-table turn, without a
temporary guest anchor. Current-thread cwd suffixes use the retained filesystem
context; proc-root paths resolve through the selected guest root. `/proc/self`
selects the group leader, while `/proc/thread-self` selects the calling thread.
An open proc task directory retains the selected inode: the top-level TID
and the task-group alias can have different inodes for the same live task.
Reopening uses that directory and the registered task generation, not a path
reconstructed from the PID. A recycled PID does not revive the old handle.
An alias of a different thread's resources retains native lookup with unknown
provenance; it never borrows the caller's annotations, even when the owners
happen to be shared.
The mapped request describes that kernel path as a typed operand. `thread-self`
is bound to the requester before helper creation; `self` still selects the group
leader. The helper's copied file table cannot change which task the alias selects.

Filesystem opens from the direct broker and task-affine service publish their
origins automatically. Native dup/dup3, F_DUPFD/F_DUPFD_CLOEXEC, F_SETFD, close
and close_range update annotations from their actual kernel results. Fork,
unshare and exec use the same ordered ownership transition. The seccomp filter
and restricted-domain policy share the descriptor-operation list; observation
does not remove native descriptor capabilities after a proc-root restriction.

`pidfd_getfd` uses the same duplication and selector-publication owner. It retains
the selected process's table and acquires source/destination turns in a stable
order, then publishes the copied object's provenance only after native success.
Same-table copies use one turn. An unmanaged target retains native permission
checks and unknown provenance. Ordinary data IO gains no additional interception.
Foreign proc-FD opens classify typed process controls before native capture;
ordinary objects use the existing filesystem reopen path, not descriptor-number
borrowing from the caller. Foreign FD directory suffixes use a captured directory
as their lookup base and retain the guest root. Plain and suffixed opens are
covered separately; constrained openat2 variants still need dedicated coverage.

Duplicate admission is transport-independent. A selector for an unrelated
object can also dispatch duplication. Base and resident entries use the
ordered native mutation when all selectors are installed or an immediately
available turn proves the source needs none. The latter turn stays held
through the effect and publication. Otherwise the adapter rechecks the source
table for the object's selector requirements under its mutation turn.
The turn covers the native duplicate, selector
activation and any rollback close. No filesystem discovery is needed to duplicate
an ordinary FD or a watch. Resident controls and
native-effect receipts use the shared channel without fetching application
registers. A cancelled effect does not publish descriptor changes; a completed
close retains Linux's descriptor-retirement semantics even when it returns EINTR.

Listener `CONTINUE` retains the admission of the original call across a
concurrent TSYNC. A restored notification stop cannot use the ordinary
native duplicate or compact close shortcut. The notification owns the
ordered effect for simple slots; selector-aware duplication and range
fallback use the adapter. The next guest call sees the new policy.

Selector coverage is not descriptor identity. Isolated numbers stay exact;
dense runs share aligned windows within one 64-slot inventory word to bound
growth of permanent kernel filters. A new requirement next to a fully covered
byte in the same word can extend the window immediately. Coverage alone never
spills into the next word. A call matched by a wider window still uses the
actual descriptor's owner.

After a resident duplicate of an unannotated FD commits in a private table,
the owner publishes its two exact unannotated slots and a mask of slot groups
containing metadata, including IO hints, loans and pending flag marks.
Proven unannotated slots allow local close and `F_SETFD` across successive
duplicates. These are actual kernel calls, not predictions of the slot's
existence or its current flags. Local duplication requires either an
FD-bookkeeping-only route for the original call or fully armed provider
selectors. A fixed-target duplicate requires both slots to be unannotated.
An allocating duplicate goes straight to the kernel if its entire destination
range is unannotated. If the only possible conflicts are exact, plain physical
anchors that the preceding allocation skipped as occupied, the resident caller
can execute the original duplicate once and check the actual result. The source
must match the device and inode that the supervisor could inspect, with a
different kernel file type from the anchors. This proves neither OFD identity
nor permission to perform IO. Before the application resumes, a collision needs
an independent type check under the private table turn. Only a mismatch retires
the old anchor. A live anchor, virtual provider or loan cannot be discarded by
reporting its FD number. If an already committed collision cannot be reconciled,
the resident entry fails closed instead of replaying the allocation.
The kernel still selects the FD and sets its flags.
Grouping high numbers can decline a shortcut, never grant one on a collision.
No group is reserved. A stop, borrowed execution or new owner request revokes
the view; ordinary guest policy admission still precedes each operation.

Application SCM_RIGHTS transfers on negotiated `ORIGINS_V1` connections carry
authenticated origin capsules through the receive adapter. Unannotated inherited
descriptors and native transports retain unknown provenance; see
[Unix transport negotiation](ipc-credentials.md). An unconfirmed native mutation
at task death forgets any known affected destination instead of claiming rollback or retaining
a potentially stale origin. An automatically assigned dup result is then unknown.
The dedicated O_PATH capture is narrower: at its exact openat return gate,
terminal registers identify a delivered FD or no delivery. Both ABI spellings of
the original AT_FDCWD argument are distinguished from descriptor numbers when
the kernel kills the call before executing it. Prepared provenance is published
under the retained table turn, before a surviving CLONE_FILES peer may mutate
that table. Unknown PC/syscall/results retain conservative abandonment; this
decoder is not applied to arbitrary native producers. The runtime requests exit
observation once on a task's first capture and retains it across clone/exec,
independently of nested debugger options. There is no cleanup syscall injection
at the terminal event and no extra per-read/write observation.
Complete provenance, including those terminal cases, is required before copied
guest namespaces can be published.

### Publication Ordering

Inherited descriptors 0-2 may retain O_PATH identity pins through
`fd_native_pin`. They provide metadata for a protected, filtered caller without
exporting an extra data description through a forbidden helper syscall. Pins
do not hold a pipe writer/reader open, retain a data offset or create guest
filesystem provenance. Capture failure leaves ordinary fallback available.
Close/dup/fork use the same file-table publication rules as other origins.
Anonymous inherited pipes also retain `descriptor_inode` guest ownership and
mode bits. Aliases share this metadata; guest chmod/chown never changes the
Android pipe. The identity pin neither delays EOF nor intercepts ordinary IO.

A caller-side native open gets file-table admission from the kernel. Before a
service-side open can create a name or truncate data, it must first check the
opening task's capacity, not the worker's. A task's FDSize below its soft
NOFILE limit proves headroom. Otherwise the task checks for a hole below the
limit before dispatch; neither FDSize nor the highest descriptor is an open
count. A full table returns EMFILE without a filesystem effect. This preflight
is not a kernel slot reservation: concurrent changes to the limit or table
can still race publication. A late delivery failure never retries the open.

After an application filter is installed, a completed filesystem result may
require task-affine FD delivery. The result owner retains that completion while
the supervisor admits the original syscall PC and six arguments through the
kernel filter. A permitted replay publishes the existing result exactly once;
it does not execute open/create again. Group-stop cancellation retains the open
description and repeats only admission on kernel-internal restart results, not
on a final errno such as EINTR. A denied replay retains the filter's action.
Optional mapping-backing capture is omitted when its clone/sendmsg
helpers would introduce additional calls after a guest filter installation.
An inherited launcher filter does not by itself prevent this fallback when
direct descriptor capture is unavailable. The helper remains subject to it.

The destination of a publication is part of the evidence. A kernel-assigned
number (open, allocating dup, delivery without a fixed target) proves that
the previous reservation no longer occupies the slot. A caller-selected
target can replace a live file and gives no such proof. Annotating an
existing file, including an inherited stream or an existing signal FD,
does not replace it or consume a pending close-on-exec bit.

`resource_order` provides an intrusive queue embedded independently in each
file-table and filesystem-context owner. Typed adapters pin their resource through
completion, including after its last task owner exits. The supervisor and
filesystem worker share the synchronized queues, while each record retains one
event-loop owner. Mutexes cover metadata changes, never kernel calls or event
waits. CLONE_FILES shares the file queue; CLONE_FS shares the filesystem queue.
Independent resource copies start with empty queues.

Operations needing both acquire files before filesystem context and release in
reverse order. Shared-cwd peers with independent file tables still serialize on
the same filesystem context. Cwd capture releases that turn once its directory
identity and origin are retained, before filesystem execution or RPC send. Fork captures both
resources at the kernel birth event; filesystem unshare holds both through its
kernel result. Neither waits for child completion while retaining a turn.

Without native `CLOSE_RANGE_CLOEXEC`, a shared multi-slot mark orders
application `F_GETFD` against the entire journal, not just individual
flag changes. The adapter borrows its existing use turn for each bounded
`F_SETFD`, including restoration. Before the first write the table owner
reserves a sparse recovery bitmap from the validated journal. A successful
batch publishes its flags once; rollback keeps the prior metadata. If the
writer dies during application, the table retains the flags until physical
confirmation, replacement or close. Such slots cannot be delegated as
untracked by a local close or duplicate view. For a split, the same turn spans validation
and the kernel copy. Only a successful split releases the adapter to mark
the new private table; the original never receives temporary marks.
If another task is allocating a descriptor, the source owns that attempt.
The running turn stages reservation marks in that table. A terminal receipt
can identify an installed file even during staging; the mark is still
invisible until commit and is discarded on rollback.
The attempt also owns a single native result until retirement. After
another allocator dies, an observed return can identify the surviving
file before its adapter queues the final receipt. This is evidence for
reads and copies, not permission to change a replaced slot. Waiting for
the receipt while holding the table turn would block its delivery.
The source turn spans the kernel copy. Reserve capacity before the copy,
then select confirmed close-on-exec bits on successful completion, so
allocator returns and deaths during the copy are visible. Apply the bits
only to installed files in the private table; a hole must stay reusable
without a stale flag.
The [kernel contract](kernel-compatibility.md)
describes the separate allocation checks and remaining restrictions.

A zero-initialized caller-owned record is queued or immediately ready, then
explicitly started. Completion follows the exact kernel result and its metadata
publication, and signals the newly ready successor's retained wake token.
No successor pointer crosses event-loop ownership. Once per loop, not per
request, the token duplicates its nonblocking eventfd or both ends of the
filesystem worker's wake pipe. Loop shutdown or FD reuse cannot redirect a
later wake or leave a pipe writer without a reader. A saturated channel
already has a wake pending.
Cancelling a queued or ready record removes it; cancelling a running record
only records intent. It continues to own its turn until the kernel operation
is confirmed complete. Cancellation or a timeout does not prove that a descriptor
was never installed. Requests perform no queue allocation, callbacks or blocking
waits, and unrelated resource owners can progress independently.

Retirement can outlive its requester. Its task-affine close may borrow a peer
at an exact kernel boundary, including a readiness waiter queued behind that
same table turn. A guest debugger's running inferior remains eligible through
the common task-call/quiescence owner; tracing alone is not a published stop.
Debugger-held stops and pending interrupts remain excluded, except for the
existing stopped inferior explicitly owned by the requesting debugger. The
borrow restores the exact continuation without executing application code or
consuming a guest debugger event. Excluding all traced peers would let orphan
retirement retain a table turn while every peer waits for it.

Both filesystem transports and the observed native mutations use this ordering.
A blocking receive or FIFO rendezvous waits outside the queue; only its short
descriptor capture/publication phase belongs inside it. A cancelled queued
notification is validated again before use. Unordered native producers and
readers of live FD numbers do not gain a kernel barrier from the metadata mutex
or this queue's existence. Close and replacement can release a native description
with blocking cleanup; complete peer-dependent progress for such native resources
is not established by the short-operation fixtures.

A kernel `accept4` can reserve a number in a shared table before installing
the socket. An independent thread group must still get `EBUSY` from `dup3`
into that number; a private fork must be able to reuse it. Preparing a newly
published FD must not interrupt that accept. The shared table determines which
groups need selector coverage. A compatible thread in the same group can
install coverage even if it has a private file table. A task whose return
is already owned can instead retain the missing requirements: the supervisor
applies them at its observed kernel exit or the resident C adapter's next
control message, before application code or a signal handler can use the FD.
The adapter synchronizes only on demand and resubmits the unconsumed message,
not the original operation. A released native continuation does not promise a
receipt and is not eligible for this deferral.

The `range-fork-*` cases distinguish a reserved slot from a published file,
including copies of a shared table, a compatible sibling and reuse of a
previously typed number. The signal and restart cases check the new FD
inside the handler, before the interrupted or restarted accept returns.

### Kernel Publication Boundaries

`ADDFD_FLAG_SEND` makes FD installation and the notification response atomic
against cancellation. It does not keep the receiver stopped until subsequent
supervisor metadata writes. A CLONE_FILES peer can replace that slot even when
installation and response are separated. Replacement with another open
description of the same inode is not detected by device/inode validation.

Guest listener ADDFD uses the destination table's ordered publication turn.
For a private table, the receiver cannot run guest code until its owned
return. It records the actual installed number and admits any missing
selectors there, before returning a value or continuing the original call.
For a shared table another task can use the FD before the reply. All holders
must therefore have coverage before installation: the requested slot for
SETFD, or the required selector classes for an unknown destination. A parked
holder can defer this work only to a guaranteed return before guest execution.
Neither path needs selector work for an untyped file. The same rules apply
when the receiver performs the installation on a host without ADDFD.

A split ADDFD followed by a cancelled notification can leave an installed FD
while the caller receives EINTR. A failed SEND is therefore not proof that no
descriptor was installed, and rollback cannot blindly close a reusable FD number.
For managed filesystem results with an exit checkpoint, the table owner
publishes the annotation when ADDFD succeeds. It retains the number to
return, never an obligation to reinstall the FD. A failed gate
can query that result before returning to guest code, even if a peer has
already reused the slot. An unobserved notification has no such guarantee;
the broker delegates the open before performing its filesystem effects.

When a scalar result needs selector installation or a caller-side identity
check, the adapter retains the original table turn through that work. Rollback
uses the normal close operation on the installed slot before admitting a
replacement. An SCM_RIGHTS channel is free for other tables once the kernel
receipt is consumed. Results needing no post-installation work release the
table turn at publication.
SCM_RIGHTS similarly installs received FDs before an application acknowledgement;
the acknowledgement is not a shared-table publication barrier.

Cold descriptor channels use the same distinction. Where atomic delivery is
available, installing the endpoint and replying costs one ioctl. Otherwise
the operation publishes the endpoint under its file-table turn before replying.
A restart resends only the number; an interrupted caller can recover it only
from that operation's confirmed installation, not from a channel cached in the
table. If the table has no free slot, installation returns EMFILE.

Without ADDFD a cold channel normally needs an extra slot for accept. When
only the listener fits, an input operation can connect from the single free
slot instead. The supervisor accepts and authenticates the peer and the exact
connected description; that socket becomes the channel, with no change to
the caller's limit. An existing capture keeps its original packet token.
Scalar returns reuse an established channel but never allocate a persistent
slot to deliver an output. With an exclusive table, the receiver sends one
end of a private seqpacket pair to the result owner's one-shot datagram
mailbox. The owner checks sender credentials, peer identity and the socket
cookie from the active request before sending the file on that pair. The
datagram never carries the application file. Both lower temporary slots are
released before receipt, so the kernel selects the lowest free number, also
for O_PATH. The kernel-written receipt records it; close-on-exec is set at
installation when requested.

With a shared table, or if the temporary endpoints cannot fit, the table
owner lends its running turn and prepared annotation to a helper. An exiting
caller cannot strand private transport sockets in a peer's table. The helper
connects to a supervisor listener. For a single right and a spare slot,
the helper duplicates the socket and frees the lower number before receiving.
If the receiver already has the last number below its limit, it need not
attempt the duplicate. With no spare slot, or for a longer vector, a marker
consumed inside recvmmsg proves the kernel holds the socket; only then may a second helper release its
number. Both paths queue the retained description only after the close
completes. The receiver's kernel-written
receipt, inspected through reaping, publishes the actual result even when
the caller exits with CLONE_FILES peers. No limit changes, second open or
persistent channel are needed.

Ancillary returns reuse a table channel when available. They never reserve
a new channel slot: it could displace a descriptor in this or a later
message. Without a channel, one unannotated non-O_PATH right can use ADDFD
under an exclusive table turn, retaining the confirmed number (including zero) across
split replies. Other cold returns use the one-shot handoff for a whole vector,
including O_PATH. The kernel selects the numbers and reports the installed
prefix; mapped annotations survive caller exit. Neither direct result needs a
queued packet or channel token to acknowledge.

In the private bootstrap and helper tables, an unconstrained transfer consumes
the FD number actually returned by SCM_RIGHTS. Closing the listener before
receipt does not reserve its former slot. Only an explicit replacement requests
a particular destination; an already published AT_EXECFD must match its
registered slot without replacing an unrelated descriptor. Shared-table
channel publication still verifies both the registered slot and socket cookie.

The direct broker prepares the annotation before atomic ADDFD_SEND, publishes
the returned FD number, then releases its table turn. An observed shared-table
mutation cannot overtake that publication. Failed atomic delivery discards the
prepared annotation, not a guessed descriptor number. Notification ADDFD rejects
O_PATH. An eligible caller-side native open can acquire its own descriptor.
O_PATH|O_NOFOLLOW directories use the retained `fd/.` target, with a native
search-permission check before offering the plan; their F_GETFL flags remain
unchanged. Non-directories retain exact descriptor custody: reopening a procfs
magic link would either open the link itself or lose NOFOLLOW. They keep the
task-affine route, as do directories that cannot admit the extra search.
A per-open origin can duplicate a known O_PATH result: dropping the origin
while the guest still holds its FD does not close a second description.
For a regular file or directory, the mount registry instead needs an independent
path description. It can outlive the guest FD and must not postpone the guest's
last close or retain its data locks.

Task-affine RPC captures input origins under a short send turn. A launch-local
exchange ID binds them to the authenticated actor and exact table; wire values
are not pointers. The worker retains the exchange independently of its initiating
task. Metadata-only replies need no receiving table turn. FD replies first send
a sealed-size shared receipt, then a separate payload-FD parcel. The receiver
waits for readiness outside the table turn and executes nonblocking recvmsg
inside it. The kernel writes the installed FD numbers into the retained receipt.
Normal completion or the receiving task's terminal event publishes those numbers
before releasing the turn; no post-receive guest ACK is needed. Truncated delivery
publishes exactly the installed prefix before client-side error cleanup.

`fd_delivery` owns prepared destination annotations and the retained receipt,
independently of RPC actor authentication. The caller retains its operation and
capacity-sized scratch arrays; filesystem exchanges embed the two-entry arrays
in their existing allocation. Preparation pins the target table and origins,
not the sender or data descriptions. Failed preparation releases every acquired
resource. Kernel completion publishes the exact installed prefix once; an empty
receipt may be retried after readiness or disposed on final zero delivery.
Disposal releases metadata and the receipt, never installed application FDs.
The owner serializes access and retains the destination turn through publication;
the component does not acquire a queue turn or infer syscall completion itself.

Only FD-producing RPC exchanges allocate a receipt mapping. Publication needs no
allocation. Transport readiness, peer lifetime and syscall completion remain
distinct from cancellation intent.
The shared `fd_receipt` layout supports one rights parcel of 1-253 descriptors;
capacity is retained by the operation, not read from writable guest memory.
Mappings are sized to the offered capacity, so ordinary filesystem RPC retains
its one/two-FD allocation and wire limit. The kernel receives the exact control
length, not aligned spare room that could admit an extra FD. Parsing ignores
foreign pointer fields, bounds all lengths and validates every descriptor before
copying any output. Invalid or duplicate numbers leave the output unchanged.
The shared mapping is a lifetime mechanism, not protection against a malicious
guest modifying its own memory. `fd_delivery` does not authenticate source/message
association; that belongs to the transport, while retained anchors own backing
custody. Application SCM_RIGHTS provenance uses the negotiated capsule transport
described in [self-contained origin custody](mount-views.md#self-contained-origin-custody),
not `fd_delivery` alone.
See the kernel's [userspace notification contract](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html#userspace-notification).
