# Filesystem Service

The filesystem service exposes the [inode model](inode-store.md) through explicit
local RPC and direct seccomp notifications. It is owned by a native supervisor
worker, not an Android service, mount or container manager.
The explicit [namespace executor](namespace-execution.md)
routes selected guest syscalls here. Direct-backend hard-link controls remain
separate from successful namespace package-lifecycle checks.

- [Ownership](#ownership)
- [Requests And Descriptors](#requests-and-descriptors)
- [Outcomes And Cancellation](#outcomes-and-cancellation)
- [Verification](#verification)
- [Limits](#limits)

## Ownership

- `fs_operation.h` defines borrowed requests, operation results and caller-owned
  output independently of transport framing. `fs_engine.c` dispatches these
  operations without guest pointers or transport IO. A metadata-only operation
  needs no byte buffer. Directory publication uses an optional synchronous
  callback before cursor advancement; returned size never exceeds supplied capacity.
  `fs_worker.c` owns the store and image catalogue on one thread; `fs_service.c`
  multiplexes RPC, notification and stop readiness. A client cannot
  shut down the service or acquire a different execution identity.
- `md_fs_service_open` activates the bound listener after allocating the service
  resources. The worker and standalone service report startup success only then.
  The standalone service checks both inherited channels before opening storage.
  It writes one native `int` (zero or negative errno) to the ready channel;
  EOF without that record is not success. Stop-channel hangup requests shutdown.
  `md_fs_service_run` drives the prepare/dispatch loop; the owner closes the
  service after stop or error. A prepared poll snapshot is
  borrowed until dispatch or the next preparation. Its monotonic deadline stays
  absolute across preparation and interrupted waits; only readiness fields are
  filled by the caller's wait. A confirmed pause exposes only control and stop
  readiness. Preparation can advance deferred filesystem work and is not a
  nonblocking-IO guarantee. The supervisor and filesystem worker remain separate
  threads; this lifecycle does not add a new scheduler or inline execution mode.
  Worker runtime open/close and pending-work retirement are separate from its
  pthread entry. Only the ready event publishes startup completion. A startup
  stage with no progress for 30 seconds fails; completed stages do not spend
  the next stage's budget. Building the device and proc trees reports completed
  preparation steps, not retries or timer ticks. Teardown joins the worker
  before releasing its state.
- `fs_client.c` validates replies and delivers payloads for both transports.
  The freestanding guest uses a mapped frame; native clients reuse one
  invocation-local wire buffer for request and reply. A copy callback consumes
  the validated bytes directly, before acknowledging a directory or watch read.
  For mapped reads this acknowledgement also releases the caller's frame.
  The worker keeps its own reference until commit or rollback finishes.
  Host path redirects stay in the response for the caller. Guest-pointer
  validation remains the adapter's responsibility.
- `fs_wire.c` owns bounded packets, native FD transfer, peer checks and deadline
  waits. `fs_rpc.h` is the typed client contract; `fs_wire.h` is the internal
  same-build ARM64 wire format. Unknown versions are rejected, not migrated.
  Delivery state belongs to the RPC response, not the common operation result.
  The service writes directly into its retained reply buffer. Notifications use
  one reusable 64 KiB worker buffer, so directory batches are not limited by the
  RPC directory reply's 4 KiB limit. Larger typed values have separate wire
  bounds. Neither path allocates an output buffer per operation.
  Image-open replies additionally carry a bounded object ID and canonical path,
  captured with the descriptor in one namespace transaction.

Stopped-task unlink/rename/link/mkdir use request-owned operands and a scalar
receipt in `fs_buffer_service`, without a guest-mapped reply or FD-publication
protocol. They share the existing context capture, worker dispatch and
cancellation owners. The task remains stopped until the supervisor writes the
completed result. Missing capture authority delegates before execution; accepted
mutations are never replayed after cancellation or signals.

Exclusive creation rejects a final symlink through `O_CREAT|O_EXCL`, without
adding an observable `O_NOFOLLOW` to the caller's file description. When the
caller requests that flag, creation retains the original data description.
For a directory a trailing slash preserves the flag on the pinned alias.
For an existing regular file, reopening a verified pin can require following
the private proc link. Conversely, [watched opens](watches.md#namespace-events)
can use a guarded data open that adds `O_NOFOLLOW` to avoid an observable
private pin. The origin records the difference, so `F_GETFL` and `fdinfo`
report the requested lookup bit in both cases. Mutable flags remain live.
A narrow selector leaves data IO native. Reopening never resolves the original
name a second time to obtain this flag.

Metadata-only descriptor delivery uses the already admitted object's native
flags, not a second interpretation of the original pathname flags. Native
providers can normalize `O_NOFOLLOW` when reopening a non-link pin. Such results
reopen the exact retained `/proc/<supervisor>/fd/<n>` object instead of requiring
`SCM_RIGHTS`: Android may allow an `O_PATH` metadata open while denying receipt
of that device through a socket. The buffer publishes internal reopen flags;
the supervisor validates them against its own result custody. Symlink pins keep
their no-follow delivery, and neither device data permissions nor mount policy
are relaxed. This adds no work to ordinary data IO or direct regular-file opens.

For descriptor inspection, a proc-FD reopen is not always invisible to inotify.
When direct capture is unavailable, the service tests this property on a private
inode before substituting an `O_PATH` pin for the caller's description. If the
pin can produce a close event, or the probe is inconclusive, inspection uses the
original description instead. [Watch queue queries](watches.md) can use identity
alone while the blocked caller keeps the reader open.
When an open needs one input FD and the table has no transfer channel,
the handoff is temporary: only the new file occupies a guest slot on return.

`file_metadata.h` owns conversion between native stat, fixed-width metadata and
guest stat/statx, including device identity, allocated blocks and timestamps.
Only known mount IDs are advertised. The worker selects filesystem credentials
for the entire access check, including directory search and resumed providers.
Real-ID probes use a borrowed `md_identity_access` value; effective-ID probes
keep the request's filesystem IDs. Neither mutates the retained identity.
Virtual metadata alone can establish a mount denial but cannot grant access
without an actor. Native probes retain the original syscall flags.
`file_permissions.h` supplies common mode-bit
and DAC capability rules for inode storage, virtual providers and descriptor
metadata. Inode ACLs and provider-specific restrictions remain with their owners.

Landlock's inode matcher owns local dentry ancestry. `fs_landlock` supplies
operation-scoped ancestor grants across retained mount placements, one catalogue
transaction at a time; `fs_storage` installs and restores that scope around the
selected inode engine. Grants stay separate per policy layer, and a bind source
root bounds local ancestry. Detached mounts cannot inherit their former parent's
grants. Scope allocation and ancestor queries require an active Landlock policy;
unconfined calls and ordinary data IO do not acquire this work.

Both transports accept the same operation set from `fs_operation.h`. Path and
descriptor dispatch use one ordered virtual-provider selection. `fs_control`
prepares the carrier before publishing typed behavior and origin: a failed open
cannot leave a registered control object, and every failure closes its carrier.
Anonymous Landlock/BPF/fscontext descriptors and proc fdinfo use the same
publication contract without a mount origin. `fs_handle` takes ownership of
each Landlock ruleset, BPF program or map reference, including on failure.
Duplicates retain the handle; lookup borrows only from a matching logical
type, never from a carrier name. Filesystem contexts and other providers
retain their own access, readonly and IO semantics.

`MD_FS_SYNC` carries a validated real data/directory FD and an explicit
file/data/filesystem barrier mode. Origin metadata still selects the owning
mount/store, but never replaces a data operand with its path-only anchor.
Inode providers synchronize data before checkpointing committed namespace
metadata; native attachments delegate to the original syscall. Virtual control
files reject file/data barriers with EINVAL and have no persistent filesystem
state to synchronize. Ordinary reads, writes and mappings retain native IO.

Host readiness uses nonblocking eventfds for state signals and `queue_signal.h`
pipe pairs for the filesystem worker's request/completion queues. The latter
retain ordinary pipe wakeup scheduling without CPU affinity or spinning.
Acknowledgements are bounded; queue/state remains authoritative, not the signal
count. EINTR retries the same syscall; an empty acknowledgement or saturated
signal is harmless. Cross-owner resource wakeups retain both pipe ends, so a late
retirement after loop shutdown cannot signal a reused FD or raise SIGPIPE.
Startup/shutdown controls remain eventfds. Socket payloads and semaphore counters
do not use this contract.

Deferred open completion retains one request owner. If a helper result is
already queued while task admission is held, an intervening task checkpoint
only requests result delivery; it cannot bypass that queue and retire its
request. Queue dispatch publishes the result once, or discards it after
cancellation. Unqueued completions retain their direct delivery path.

Control providers and filesystem continuations return `MD_OPERATION_PENDING`
only while retaining an owned operation. This internal status is outside the
Linux errno range and never becomes a completed guest result. Terminal errors,
including `EINPROGRESS`, retire the operation normally. Provider and transport
boundaries validate errors before publication; cancellation retains the same
request owner until retirement.

Path resolution distinguishes a completed provider error from an unexecuted
handoff. A native path travels in the explicit host-path reply; only a resolved
proc executable can request task-side image capture. Neither is inferred from
`EREMOTE`. A native open plan can be declined before an endpoint is opened.
Only that explicit decline permits retrying the open without the plan.
A named plan can resolve an existing object without a creation owner:
`O_CREAT|O_EXCL` still reports `EEXIST`. Only actual creation requires a
staged birth. Ordinary `openat` drops ignored `O_PATH` flags before lookup;
`openat2` validates the original combination before entering the same walker.
A named lookup returning `EXDEV` is final: its directory FD is not the object
being queried. On a descriptor operation, only an explicit native-FD handoff
authorizes the caller to act on its description. An error from the provider
that owns the description never authorizes a retry on its carrier.

An empty pathname is not an implicit request to use a descriptor. The syscall
adapter checks the original operand and flags before resolving the directory.
For a pathless `readlinkat` on a pinned proc magic link, the worker can return
the exact link and its proc namespace for task-side resolution. A proc directory
read cannot use a pathname instead of the original stream: an unfiltered native
read can fall back to that FD, while filtered or merged views retain their cursor.

Reopening an unclaimed native descriptor does not attach it to the guest root
mount. Read-only state follows the selected mount or verified store membership.
Landlock can rule out an unhandled request using the union of handled rights,
but each handling layer must grant its own rights independently.

Private-memory repair drains an in-flight guest-output copy, not the filesystem
worker. Notification validation and `process_vm_writev` share one copy interval
for file results and inotify, including `FIONREAD`. After participant stops have
cancelled their notifications and drained admitted cooperative operations, the
supervisor waits only for the interval observed by its fence. Later copies into
other address spaces cannot prolong it. Disk synchronization, namespace queues
and idle worker polling remain independent; native guest IO and detached
cooperative metadata output do not acquire this fence.

The abstract Unix SOCK_SEQPACKET endpoint has no filesystem path to translate.
Both ends check SO_PEERCRED against their effective UID. Device fixtures retain
the selected app or shell executor; build-host tests use the host UID. This is
not authorization between mutually hostile processes sharing a UID, and the
executor remains unsuitable as a security sandbox.

The supervisor's credential registry publishes guest IDs and immutable groups by
TID. Direct requests use the kernel notification's TID; RPC includes an actor TID
and verifies that the kernel peer owns its thread group. The supervisor can act
on behalf of its tracee. The worker borrows one retained snapshot per operation
and releases the registry lock before IO. It never accepts caller-supplied UID/GID
as authorization. Offline fixture serving without a registry uses native authority.

Unix IPC requests use that same authenticated actor and a separate lazy
[credential authority](ipc-credentials.md). They borrow socket FDs, capture
connection identities and issue/validate sealed explicit-message capabilities.
The transient IPC database and its lock are separate from inode transactions;
guest connect/accept/data IO never run while that lock is held.

A client's seccomp filter does not restrict operations performed by this
separate service. A same-UID caller able to reach the endpoint can request an
open even if its own openat is denied. There is no per-caller browser policy
enforcement; see the [sandbox boundary controls](tests/sandbox-research.md).

The namespace worker uses native host code whose storage IO reaches the host
filesystem directly. The standalone image worker supplies offline
import and fixture serving. Their infrastructure is not
served through its own RPC endpoint. Preserve that nonrecursive boundary when
extending the guest syscall adapter; service bootstrap must not depend on the
namespace service it is starting.

## Requests And Descriptors

Each RPC request owns a fresh CLOEXEC, nonblocking connection, one packet and one
reply. There is no inherited persistent client connection to repair after fork
or exec, no cross-thread reply matching and no client lock that a nested signal
can deadlock. Per-call connection setup is an explicit cost of this ownership
model; ordinary brokered open/stat, data IO and regular-file seeks do not need a
filesystem RPC. Both request transports execute through the same engine and
catalogue. Queue locks only transfer ownership; they do not cover filesystem IO.

The server retains a successfully sent reply's connection until the client
closes it. Request, pending-reply and client-release are distinct event-loop
states. A nonblocking send interrupted or backpressured before delivery retries
the retained reply, never dispatches the operation again. Reply buffers and FD
ownership occupy one fixed-capacity pool allocated at service startup; no
per-request heap allocation is required. Shutdown, peer failure and deadline
expiry release retained FDs. A client that never reads or closes cannot retain
a slot indefinitely or block unrelated requests.

The service exposes create/open, mkdir, symlink/readlink, link/unlink/rename,
path stat, FD stat, guest chmod/chown/access/timestamps, directory-path reconstruction, paged directory read/seek and
socket bind/address/name operations. Bind borrows the caller's socket via
SCM_RIGHTS, preserving its open-file description; data traffic never uses RPC.
A request carries at most
two borrowed base FDs via SCM_RIGHTS; -1 explicitly denotes the namespace root.
There is no implicit service cwd. Create/open replies transfer a native file
description to the caller, received with CLOEXEC. For ordinary native-backed
files, data IO, mmap and file locks operate on the shared kernel object.
Controlled descriptions such as [FUSE handles](fuse.md) retain their own
IO and mapping contracts.
Image preparation uses a read-only open operation that returns both the exact
descriptor and its logical identity. A sealed catalogue image retains its original
namespace object ID. Sealing fixes the bytes, not the right to execute them:
opening the image by name, through a mount alias or from a retained descriptor
checks the source inode's current execute permission. It does not require the
guest to have read permission. The selected mount still owns execution policy.
Xattrs use bounded captured values through the shared filesystem operation
contract. Inode-backed attributes retain guest metadata and permissions; native
attachments retain their real xattrs and kernel access checks. Both paths hide
Android's `security.selinux` label and Shroot's physical backing attributes.
List size queries and data reads use the same filtered names. Hidden physical
attributes read as ENODATA; writes to Android labels or private attributes on
native attachments return EOPNOTSUPP. Inode-backed files retain same-named guest
`user.shroot.` attributes separately in their catalogue, without exposing or
changing physical backing markers. Ordinary user attributes remain accessible. This
keeps guest copy/patch tools from trying to reproduce Android labels in Linux.

Directory reads return bounded Linux getdents64 records. Explicit capacity and
offset fields are validated, as are returned record boundaries, cookies and names.
The native directory open-file-description offset supplies shared position across
dup/fork/exec/SCM_RIGHTS and service restart. The filesystem worker admits
reads and seeks on that description immediately before execution, across
buffered requests, RPC and notifications. A read awaiting delivery retains
its turn through acknowledgement. A seek with no conflicting turn executes
without a reservation. Raw kernel directory reads or another service must not
operate on that same description. Independent opens have independent positions
even when the host only supports ordering by inode. A provider may
skip hidden entries even when it returns no bytes: commit its exact next cookie
on successful delivery, and restore the original position on read or copy failure.

When a directory cursor needs guest-side FD export, a proven inode-store
directory can establish a reusable channel. Later seeks and reads work even
when the FD table fills up. Without that proof and without an existing channel,
use a one-shot transfer: a cursor may enumerate its own descriptor table and
must not keep finding a new channel after closing the previous one.

Filesystem capture supplies the caller's running table turn to the common
descriptor owner. A nonleader can use the leader's pidfd only while the
same table is held, and only when thread pidfds are unsupported.
When descriptor copying is unavailable, a regular-file identity lookup can
pin a proc alias only if the host does not emit open/close events for that
pin. Otherwise the worker imports the descriptor under the same table turn.
Without an existing channel, a single identity pin uses a one-shot transfer
so a metadata query does not occupy a guest slot needed by a later open.
If the table is full, a private table can export the original descriptions
under the same turn. This also covers a cursor's first seek without a channel.
Only the input transfer moves; the caller still needs room for any result FD.

Import is an offline store operation, not a blocking request on this event loop.

The wire contains fixed-width metadata rather than a libc-specific stat layout.
Descriptor masks, lengths, terminating NULs, operation arguments and packet
versions are validated before dispatch. Truncated packets or ancillary data are
protocol errors. The first reply packet is bounded by both the operation's payload
limit and the wire chunk size; an impossible length does not start a continuation
wait. Every received descriptor is either transferred to the caller
or closed, including error and malformed-message paths.

The service owns at most 32 active connections. Each readiness turn services
existing peers before accepting one new connection. At capacity the listener
leaves additional connections in the kernel backlog until a slot becomes free. An idle
peer cannot block other peers: readiness is event-driven, and each accepted
connection has a failure deadline. Store metadata operations serialize through
the inode model's kernel-lock gate before entering SQLite, including when
independent launches use the same store. External SQLite contention bypassing
that gate is returned as EAGAIN, without automatic replay. Kernel lock admission
and synchronous filesystem IO can still stall the service thread; the client
deadline does not cancel a sent request or promise bounded kernel IO completion.

## Outcomes And Cancellation

Transport status and remote operation status are separate:

- `NOT_SENT`: no request packet was accepted by the socket transport.
- `UNCONFIRMED`: a packet was sent, but no valid reply was received. A mutation
  may already have committed, or a directory cursor advanced; a timeout or
  disconnect does not cancel the operation.
- `REPLIED`: a validated reply supplies the remote result and any owned FD.
  A remote EIO at a commit boundary can itself have an unknown outcome, as
  documented by the inode model. A reply alone is not proof of commit success.

There is no automatic reconnect-and-replay. A failed response delivery cannot
roll back a committed operation. The caller must inspect state before deciding
what to do after an uncertain outcome. Automatic retry, exactly-once operation
IDs and broker restart discovery are not implemented. The namespace runner owns
process-tree supervision separately from this transport.

Client waits use the shared freestanding `event_wait.c` monotonic absolute
deadline primitive, including EINTR handling. Server
waits observe listener, request/reply, client-close and stop-FD readiness, with peer expiry. These
are event waits with failure bounds, not readiness polling or settling delays.
Submitting the request and receiving the reply have separate bounds. A
blocked delivery starts one deadline for the reply, including all chunks and
descriptors; an interrupted wait does not renew it. A ready phase does not
need a clock read. Directory and watch reads that require a copy acknowledgement
have a separate bounded receipt exchange after delivery. Time spent obtaining the record
does not exhaust the confirmation budget. Retries do not renew either
deadline, and a missing confirmation never authorizes replay.

A validated socket request that may need the unopened IPC credential registry
receives the existing pending-admission record before dispatch. Another
live owner's gate or SQLite setup can take longer than the
transport handshake. The client then waits for the operation or peer closure.
An already-open registry needs no extra message.

Startup reserves the local socket address before touching the store. The socket
accepts no connections until the namespace is ready. A failed startup releases
the reservation and joins the worker before returning the service error.

In namespace execution, the supervisor retains the worker until the complete
guest tree has ended. Frontend lifetime and initial guest exit do not determine
namespace lifetime. See [process ownership](process-lifetime.md).

## Verification

The [native suite](tests/README.md#standalone-native-checks) covers the client,
wire protocol and worker lifecycle. Host and shell-UID Debian fixtures check:

- Shared native inode/data/FD/mmap/flock identity, link counts, open-unlinked
  lifetime, symlinks and directory moves with retained FDs.
- An inherited native FD used by an independently exec'd client.
- Directory paging/types/inodes, dup/fork/exec cursor sharing, independent opens,
  service restart with retained FDs, nonreused cookies, deleted directories,
  invalid capacities/seek requests and eight concurrent readers without duplicates.
- Common-engine directory output larger than an RPC payload, exact record counts,
  capacity guards, rejected publication without cursor advancement, metadata-only
  calls without output and bounded object-identity strings.
- Service death exactly after directory read advances its offset: the lost reply
  is unconfirmed, and reopening the service observes the retained position.
- 256 calls from eight threads and eight deterministic nested signal-handler
  calls while the outer RPC is pending; client errno remains unchanged.
- An external SQLite writer bypassing the store gate and holding a real transaction: an RPC reports EAGAIN without
  changing the requested name, and remains usable after the writer commits.
- Invalid lengths, versions, strings, FD masks, oversized messages and excess
  SCM_RIGHTS. Namespace and service FD counts are checked after rejection.
- Image-open replies retain one exact descriptor and its object/path identity;
  short payloads, invalid IDs, unterminated or relative paths, interior NULs and
  missing descriptors fail explicitly without leaking transferred FDs.
- An idle peer alongside a working client; reply timeout; malformed-reply FD
  cleanup; failure before sending; and service death exactly after commit.
- Explicit service lifecycle: shared-work readiness, callback order, pause
  exclusion, stop priority, partial-open cleanup and restoration of borrowed
  filesystem state without closing caller-owned listener/stop descriptors.
- A delayed reader receives its reply and FD while other clients make progress;
  the server does not close the connection ahead of the reader. Repeated FD
  metadata exchanges exercise response lifetime under load.
- Reopening the namespace after service death verifies the already-committed
  operation. The lost reply remains unconfirmed rather than being replayed.

Test checkpoint hooks are compile-time-only. Pipes identify exact checkpoints;
waitpid observes termination. The outer runner timeout cancels stuck fixtures.
No APK install, root switch, SELinux change or Desktop self-test is involved.

## Limits

The namespace adapter covers cwd, directory read/seek, stat/statx, atomic
open/create and exec. Its native owner uses umask zero after guest fork; requests
carry the guest mode and creation mask. Open/create and mkdir can request authenticated
actor-mask capture in the worker, avoiding a preliminary umask RPC; unauthenticated
requests cannot select it. The underlying model API itself retains
normal calling-process umask semantics. Real identity is unchanged; guest inode
permissions use the supervisor's explicit credential model. The offline prepared-rootfs
import does not implement live promotion, object reclamation or notifications.

Keep SQLite and its locks outside the guest process. Preserve the direct kernel data path
and truthful failure/commit outcomes as syscall coverage expands. A real fixture
install/update/purge workflow and distribution package-manager checks pass;
see [application coverage](tests/validation-matrix.md).
Those workflows do not establish a complete Linux ABI, live storage reclamation
or security isolation.

References: [Unix sockets and SCM_RIGHTS](https://man7.org/linux/man-pages/man7/unix.7.html),
[recvmsg truncation and CLOEXEC](https://man7.org/linux/man-pages/man2/recvmsg.2.html),
[ppoll](https://man7.org/linux/man-pages/man2/poll.2.html).
