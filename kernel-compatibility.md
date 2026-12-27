# Kernel Compatibility

Use this register when adding a syscall, flag or behavior newer than the
supported baseline. Each entry identifies its owner, fallback or explicit
failure, and the checks that exercise it.

| Looking for | Start here |
| --- | --- |
| Required behavior on Linux 5.4 | [Baseline](#baseline) |
| A newer operation and its fallback | [Newer interfaces](#newer-interfaces) |
| ARM64 kernel qualification | [VM checks](#arm64-kernel-vm-checks), [test evidence](tests/README.md), [validation limits](#validation-limits) |
| Address-space and process interfaces | [Task-affine calls](#task-affine-calls-and-checkpoints), [process birth](#process-birth-and-proc-views), [memory and JIT](#memory-and-jit-repair) |
| Guest filesystem and network interfaces | [Mount policies](#mount-policies-and-graphs), [network configuration](#network-configuration), [cgroups](#cgroups-and-device-policy) |
| Profile masking versus real hardware coverage | [Host kernel profiles](#host-kernel-profiles), [validation limits](#validation-limits) |

## Baseline

Shroot's minimum supported host kernel is **Linux 5.4**. The kernel version
alone does not guarantee the required operations. Check capabilities at guest
launch under the selected executor, independently of other host services.
Guest ABI versions do not set the host minimum.

### Bootstrap Placement

`supervisor_image.c` retains a launch's first bootstrap placement across exec
using baseline mmap with `MAP_FIXED_NOREPLACE`, mremap and munmap. It uses the
existing ARM64 syscall-regset and syscall-stop contract before guest entry;
rejected placement terminates and reaps that task rather than running a partial
image. ELF layout assertions cover 4/16 KiB preflight, while the nested runtime
fixture covers repeated exec and mixed Base/lazy entry on the tested 4 KiB host.

Guest `PR_GET_AUXV` (Linux 6.4) reads the same saved ELF image as guest
`/proc/self/auxv`; it does not call the host prctl. `test_exec` checks guest
identity across exec, short reads and the prctl size query in Base and Lazy.

### Guest FUSE

Guest FUSE advertises protocol 7.31, with older daemon negotiation, through a
typed guest `/dev/fuse` and the existing descriptor transport. It does not open
the host FUSE device, mount a kernel filesystem or require CONFIG_FUSE_FS.
Requests use baseline event notification, private sealed memfd snapshots and
O_TMPFILE-backed read-only shared mappings with ordinary pwrite/ftruncate.
`test_fuse_transport`, `test_fuse_device`, `test_fuse_filesystem` and the stock
rofiles/portal/squashfuse fixtures cover protocol, cancellation, publication
and teardown. See [FUSE limits](fuse.md).
`fuse_snapshot` reuses sealed images across exec/mmap with baseline F_DUPFD_CLOEXEC,
FOPEN_KEEP_CACHE and explicit inode invalidation. Its bounded cache adds no host
kernel dependency or work to ordinary native-backed IO.

### Native Storage

Directory cursor ordering in `ofd_order` optionally uses `fcntl(F_DUPFD_QUERY)`
(Linux 6.10+) for exact local open-description comparison. Only `EINVAL`,
`ENOSYS`, `EPERM` or `EACCES` on the initial probe select inode ordering.
Errors during subsequent exact comparisons propagate. Shroot does not probe
`kcmp`: a guest-visible unfiltered state cannot establish permission to issue
that syscall. With inode ordering, active operations on the same native inode
share a queue but retain independent descriptors and offsets. This adds no
work to ordinary data reads/writes or to a synchronous directory operation
when no asynchronous reservation exists.
`test_ofd_order` covers native and forced-conservative admission, aliasing,
cancellation and FD reuse. `fs_dispatch` checks both comparison modes with a
queued seek, an outstanding read and independent opens. The 5.15 profile
rejects `F_DUPFD_QUERY` explicitly.

Native-leaf storage uses baseline openat/fstat/fchmod, user xattrs, proc FD magic
links and fsync. `inode_native.c` uses the retained proc alias for O_PATH metadata,
not fchmodat2/AT_EMPTY_PATH. `inode_publication.c` uses renameat2 with
RENAME_NOREPLACE and a shared lock-free 32-bit atomic hint; unsupported native
filesystem operations return their errors. These primitives add no post-5.4
dependency or shared startup probe. Store admission tests O_TMPFILE and user
xattrs before enabling eligible native creation; denial keeps the catalogue
allocator. Mixed directory enumeration uses getdents64 and bounded OFD cookies,
with persistent mappings for large filesystem cookies. None requires a newer
kernel. `test_native_leaf`, `test_publication` and the stores
runner cover UID-2000 operations, process interruption, error propagation and
portable backup/restore; they do not establish physical power-cut durability.

Unpublished ordinary native births may use baseline `mknodat(S_IFREG)` plus
O_PATH instead of a temporary data-open description. This creates no device and
requires no CAP_MKNOD. `inode_native` returns pre-effect EOPNOTSUPP on host
EPERM/EACCES/ENOSYS/EOPNOTSUPP; `inode_leaf` retains ordinary prepare/open for
that case and for exceptional metadata/ACLs. Other errors are not retried.
`test_native_leaf` covers injected denials, exact native events, one-slot FD
capacity and EMFILE cleanup; the cooperative runtime covers guest admission,
publication, cancellation and watches. No kernel minimum or storage change.

### Input And Network Providers

Guest TUN/TAP uses namespace-owned lwIP and the typed device provider, not
host `/dev/net/tun`, Android VPN APIs or host `CAP_NET_ADMIN`. Its advertised
ioctls predate 5.15. Socketpairs, eventfd, timerfd and epoll drive bounded IO on
the existing network loop; no newer kernel primitive is required. Virtio-net
headers, endian/size controls, checksum completion and TCPv4/TCPv6 segmentation
are implemented in the packet adapter, not delegated to a host TUN driver.
Legacy bridge, interface-list and ARP ioctls also predate 5.15. Unsupported
offloads and device options fail explicitly. Coverage: `test_lwip_context`,
`test_network_tun`, `test_network_ethernet.py`, rootless Docker/Podman with stock
slirp4netns, OpenVPN and a libvirt-managed VM network.

Guest AF_PACKET receive rings use a size-sealed memfd and shared mmap, not
a host packet socket. V3 block retirement uses a monotonic timerfd on the
network reactor. These primitives predate 5.4. Unavailable backing storage,
seals, mappings or timers fail ring setup rather than changing capture mode.
`test_packet_ring.c` covers V2/V3 ownership and mapping lifetime.
The common socket IO owner treats `MSG_ERRQUEUE` as an immediate query, including
on blocking sockets; an empty error queue returns `EAGAIN` without an IO waiter.
`supervisor_state` covers IPv4/IPv6 error-queue admission.

Linux kernels differ in whether they write the socket address or its length
first. Overlapping outputs and a fault in either buffer expose the order.
The supervisor checks it once with `getsockname` on the unnamed startup
socketpair. The ready reply carries the result across exec. If the probe
is denied, projected addresses use address-first copying. Direct socket IO
is unchanged. `ipc-paths` compares the native control with both entry modes
for name queries and datagram receives, including message batches.

The optional gamepad bus uses baseline Unix stream/datagram socketpairs,
eventfd, poll/epoll, SCM credentials and the existing typed descriptor transport.
Evdev/joydev/uinput and udev discovery are guest providers; no native uinput
permission, input-driver module, device-node creation or global kernel uevent
subscription is required. The exported input ioctls predate 5.15. Unsupported
device classes fail explicitly. `test_input_devices`, `test_input_uinput`,
`fs_dispatch --input` and the guest/SDL fixtures cover these boundaries.

The namespace-local nftables adapter implements a supported subset of the
[Linux 5.15 nfnetlink ABI](https://github.com/torvalds/linux/blob/v5.15/include/uapi/linux/netfilter/nfnetlink.h)
over the existing Unix datagram carrier. Generation, tables/chains/rules/sets and
atomic batches require neither host NETLINK_NETFILTER permission nor CONFIG_NF_TABLES.
`network_flow` and `network_forward` apply IPv4 TCP/UDP flow filtering and NAT
using ordinary sockets, epoll, eventfd and nonblocking IO, all predating 5.10.
Unsupported expressions fail before publication; direct-flow revocation returns
`EBUSY`, and native backing ports are not kernel-firewall isolated.
`test_network_nft` covers protocol framing, atomicity and nonblocking reply
delivery. With stock nft, check that each echoed rule has a handle. With
Podman and Docker, verify traffic and rule cleanup after container removal.
Verdict maps, rule/base-chain logical counters, revision-zero xt TCP/UDP and
DNAT/SNAT adapters, bridge hairpin control, netlink credential snapshots and
IPv4 IP_PKTINFO use baseline userspace wire formats
and existing socket/relay owners. They introduce no newer host dependency.

### Clock And Capability Admission

Cooperative-entry callers use iteration-bounded spinning followed by the existing
futex handshake, without a borrowed clock mapping or hardware timer dependency.
The separate worker retains its monotonic clock and time-bounded service budget.
These mechanisms predate 5.10. Cooperative runtime/libc fixtures cover execution,
cancellation and filter fallback; the debugger fixture also runs stock Callgrind,
whose loader removes the initial vDSO mapping. No shared-service prerequisite is
added.

Admission uses actual operations under the selected executor identity, not an
Android-version inference or `uname`-only capability check. Kernel configuration,
SELinux, application filters and vendor backports affect availability. Headers
merely allow compiling an operation; they do not make it available at runtime.

Run `shroot --probe` as the intended executor. `bootstrap.c` accepts power-of-two
page sizes from 4 to 64 KiB; that check does not qualify every size.
`host_policy.c` requires matching real and effective UIDs and GIDs. Ordinary
Linux users and Android app IDs 10000-19999 must have empty effective,
permitted and inheritable capability sets. UID 0 and Android Shell (UID 2000)
have separate admission rules. Shroot neither requires root nor changes the
executor's identity.
See [probe coverage and limits](#validation-limits).

### Limits, Cancellation And Landlock

`process_limits` implements launch-local `RLIMIT_NPROC` accounting using the
existing clone/identity/exit events, task-affine ABI copies and typed proc files.
Its user-namespace accounting follows Linux 5.15 semantics and introduces no new
host syscall, kernel feature or shared-startup probe. `test_nproc.py` covers
native and PID-scoped guest views, protected copies, quota/reaping and seccomp.
The same owner virtualizes `RLIMIT_NOFILE`, applying native soft-limit changes
with baseline `prlimit64` while retaining the inherited executor hard ceiling.
Foreign-limit reads may be denied by Android SELinux and are not required.
Native write failures propagate without publishing the logical update. A
read-only guest `fs.nr_open` describes the logical ceiling, not host capacity.
The fixture also covers lower/re-raise, foreign protected targets, exec/thread
inheritance, FD exhaustion and received-rights truncation in both entry modes.
Dedicated services use the same baseline syscall once to expand their soft FD
budget to the inherited hard ceiling, after preserving the initial guest's
limits. `test_process_limits` covers idempotence/denial and `client_runtime`
checks both entry modes with a low caller limit and many managed descriptors.
Native real-time scheduling and other host resource ceilings remain authoritative;
the packaged RTKit fixture records scheduler `EPERM` rather than masking it.

Launch cancellation uses baseline `timerfd_create(CLOCK_MONOTONIC)` and
`timerfd_settime` in the supervisor's existing poll loop. The descriptor is lazy
for unbounded launches; admission errors fail that launch, never shared services.
`test_resources.py --case launch-cancel` covers idle/busy, dumpable/protected
groups, ignored TERM, exact reaping and the distinction from cleanup failure.

`namespace_landlock.c` answers the guest filesystem ABI query with version 1.
`landlock_policy`, the task resource owners and the filesystem worker enforce
those rights and reject unknown rights. This guest ABI does not require
`CONFIG_SECURITY_LANDLOCK` or provide native host confinement. See
[guest policy](architecture.md#guest-policy) for provider limits.

Record the native `landlock_guest --probe` result
separately from the guest filesystem and mount assertions. A native query
reports the host ABI or error, not Shroot's ABI. Neither that query nor
`--setup-only` tests enforcement. The native ABI 1 control under UID 1000
in a Linux 6.18 QEMU VM is not evidence of native Landlock on 5.10.

### Syscall Entry And FD Publication

The adapter needs pidfds, selective ptrace, seccomp notifications and
shared/sealed memfds. Availability of native `openat2` and
`faccessat2` depends on the [executor](#host-opens-and-filter-admission).
The native read provider uses `openat2(RESOLVE_NO_SYMLINKS, O_PATH|O_NOFOLLOW)` to pin admitted
task-independent paths. A missing or denied operation retains task-affine
dispatch; self aliases and private PID views do not use this optimization.
Both implicit proc paths and mounted native-PID views use it after logical
mount/access admission; a namespace inode alone does not imply PID translation.

The initial adapter probes `CLOSE_RANGE_CLOEXEC` on the unallocatable
number `UINT_MAX`. Exec inherits the result. The guest operation tries
the native call first. A valid marking request returning `EINVAL` needs
only flag emulation. `ENOSYS` means the entire syscall is absent:
`guest_fd_range.c` visits installed slots for close as well as marking,
and uses `unshare(CLONE_FILES)` for a requested split. In that case it
enumerates the private table after the split, not a stale copy of the old
table. Invalid ranges, unknown flags and permission errors are not an
invitation to retry. Hosts with the flag keep native range operations and flag reads.
Without it, a single-slot mark without `UNSHARE` uses
task-local `F_SETFD`. On `EBADF`, a zero-timeout `pselect6` distinguishes a
free slot from one already allocated to an unfinished operation: Linux
[validates the allocation bitmap](https://github.com/torvalds/linux/blob/v5.10/fs/select.c#L390-L421)
and truncates the user sets to the table capacity. A free slot succeeds.
If an observed reservation publishes, the task can mark the installed FD.
If the mark still finds no file, it rechecks allocation: cancellation can
have freed the slot without ever publishing a file.
An interrupted internal probe is retried. If the probe fails, the supervisor
can still establish that the slot lies outside the table using the calling
task's `FDSize`. Within the table, capacity says nothing about an unfinished
allocation; the original allocation-probe error is preserved.
If the file is still unpublished, the operation joins the ordered
shared-table path below. For a table with one owner, Shroot
pages through the caller's open slots without allocating a guest FD or
using `RLIMIT_NOFILE` as a bound. One supervisor-owned proc directory
serves the whole scan and closes on completion or cancellation. It
identifies the exact task, not a frozen table: after that task detaches,
the same directory enumerates its new slots. The mark operation records
only previously clear flags for rollback. Small journals fit on the stack;
larger ones normally grow in the caller. If that growth returns `ENOMEM`,
the supervisor stores the journal prefix for the lifetime of the existing
buffer lease. No extra guest mapping or FD is required. If the observer cannot allocate
or read the task's proc directory, the sole owner continues that journal
with local `F_GETFD` calls after the last completed page. If the calling
task's `/proc/<tid>/status` is readable, `FDSize` bounds this scan even
when the task has lowered its hard limit to zero. It is the number of slots
in the allocated table, not a count of open files. Without this observation,
only a hole at the start of a nonfinal block needs a separate capacity
probe. A missing proc entry is not proof
that a live task has no descriptors. Errors from the task's own operations
and errors decoding a directory page are not treated as missing visibility.
This does not require either process to have a free slot. When requested,
the kernel detaches the table before the
operation returns. On a shared table a mark starting beyond its current
capacity is a no-op at the instant capacity is observed. That observation
alone does not authorize detaching the table: another task could grow it
before the copy. A range starting at or above `INT_MAX` can detach without
modifying any slot, regardless of concurrent growth.

For a shared mark with `UNSHARE`, the adapter checks installed clear flags
with a no-change setter under the original table's turn. The same turn
covers loan retirement and the native, empty-range split. A rejected split
leaves the table and flags unchanged. On success the adapter walks the
caller's **new** table, not a journal of numbers from the old one.
This includes files installed up to the kernel copy and excludes pending
reservations. The old table no longer needs to wait for this private walk.
After the split, loss of a directory page or a capacity probe can only slow
the walk: neither a stale size nor the hard limit bounds the new table.
This requires stable host permission for the adapter's flag operations.

On a shared table, a multi-slot mark without `UNSHARE` takes one file-table
turn for collection, application and rollback. Flag reads, replacements,
copies and exec use the same order. Only the adapter's own queries remain
direct inside the turn. The turn alone does not stop native producers:
they can still fill holes. With removal and replacement excluded, a second
walk checks that the installed population did not grow and tests holes
for pending allocations. A changed population discards the journal before
any mutation. A completely populated range needs no second walk. The
allocation check uses scratch space alongside the journal in the same
leased buffer; larger probes reuse one growing mapping.

The shared journal holds up to 128 slot numbers in that buffer and
spills larger batches to the existing supervisor archive. The first
setter admits the whole ordered list and reserves a sparse recovery
bitmap before any flag changes. This costs no extra message per slot.
If the writer dies before admission there is nothing to publish. After
admission, terminal cleanup publishes the whole batch under the turn,
without allocating or rescanning a range that can now contain new files.
The table owns outstanding close-on-exec bits for flag reads, fdinfo,
private copies and exec. Closing or replacing one slot retires only its
own bit. Normal completion needs no deferred copy, and a completed
rollback leaves the previous metadata intact.

For a native `accept` or `accept4` the adapter registers the allocation
attempt before the wait and reports its result afterwards. Neither registration
nor receipt holds the file-table turn while blocked in the kernel.
An ordered range operation stages marks for allocated but unpublished
numbers. The marks commit together with the installed-file journal.
The caller rechecks each reservation after staging. A slot that became
free or acquired a file during admission restarts collection before
the first write. A still unowned reservation is not a successful mark.
An attempt admitted after that commit, including a restart, cannot inherit
it. A successful `F_GETFD` can observe the pending bit before the accepting
task sets it in the kernel; an uninstalled slot still reports `EBADF`.
Cancellation rechecks outstanding numbers against the allocation bitmap
before the signal handler can reuse them. An attempt can invalidate only
marks committed after its admission. A slot still reserved but not yet
installed confirms a surviving mark only when no newer attempt could
have taken it and no competing cancellation invalidated the check.

Before a private table copy, the descriptor owner reserves space for
every possible pending mark. No new mark can start under the source turn,
but a native allocator can finish or die during the copy. The owner selects
the confirmed marks after kernel success, before releasing the source turn.
The private table then determines which files actually crossed the boundary:
an installed file receives its bit on fork or unshare, or is closed on
successful exec before the new program starts. A hole carries no bit
to its next user. The private table inherits neither the original
attempts nor a wait for them. A failed operation discards its plan.
Native range support needs no plan or additional descriptor calls.

An allocator killed during the wait cannot report the released number.
If the kernel has returned a file, terminal observation uses the receipt,
the observed syscall exit or the resident native journal. Each admission
invalidates the previous result. Only a stop at the adapter's own return
can supply a result before its first store; an unchanged argument at the
return instruction is not proof of installation. A confirmed publication
retains the mark independently of the remaining attempts, even if the
range owner is still staging the batch.
Otherwise a confirmed vacancy can account for one lost reservation in
that batch. Kernel selection of a free number supplies this evidence;
replacement at a caller-selected number does not.
On the fallback path an ordered flag read of a live, unflagged slot
with a mark exposed to cancellation first checks the results of live
allocators. A syscall can have returned a number before its adapter
reports it. The descriptor owner uses that evidence for flag reads,
fdinfo and table copies without waiting for the receipt or tracing
unrelated native allocations. Only unresolved attempts
contribute to the remaining reservation count.
The same bitmap walk counts allocated but uninstalled slots, including
those outside the original range. When every remaining registered
attempt is accounted for elsewhere, the observed file is a replacement.
The walk stops at that count and does not run on ordinary flag reads.
A confirmed single-file close also retires a mark before any late receipt;
`EBADF` or a successful `close_range` cannot establish removal of that file.

`allocation_during_table_copy` in `component_supervisor_state` interleaves
publication and cancellation with successful and failed copies at fork,
unshare, close-range unshare and exec, for both native result sources.
`range-slot`, `range-sparse`, `range-batch` and `range-detach` in
`resource_guest` cover shared O_PATH and exec, reuse of holes, private
multi-page ranges above a zero hard limit, and detachment from a live peer.
`range-origin` replaces a typed descriptor at the same slot after a valid
or rejected detach. The peer must retain its original namespace handle on
success and see the replacement on rejection.
`range-origin-exec` checks that closing a marked slot at exec removes its
type even when the kernel reuses the number without an explicit dup.
`range-private-budget` checks all 320 descriptor flags in a private table
and in its parent with no guest address space available for journal growth.
`test_fd_range` also distinguishes a thread's private table from its
leader's and covers an exhausted observer and failures during enumeration,
marking, journal transfer and detach. `range-capacity` marks an empty range and a single slot
above an expanded shared table with the caller's address-space budget at zero.
`range-shared` and `range-shared-detach` check what
a peer inherits at exec, including that rejection neither splits the table
nor partially marks the range. `range-snapshot` checks flags on a private copy made by
a competing `fork`. It also reads two bits in one bitmap word through
the live shared table. After the first bit becomes set, the other must
already be set; the reverse observation could straddle a successful mark.
CTest's `guest_fd_range_*` groups (or `tests/test_resources.py BUILD --case fd-range`
for a selected executor) exercises the private batch, shared ranges and
pending `accept4` reservations in both Base and Lazy. Admission is checked
per launch; the component test covers the journal, not guest execution.
`range-reserved` requires the flag on the eventual descriptor, not just
success from the mark. Its cancellation variant requires the reused number
to start unmarked. Its detach variant brackets the pending slot with two
installed descriptors: only the caller's copies acquire the flag, and the
pending accept publishes only in the peer's original table.
`range-interleaved` marks two pending reservations together, cancels and
reuses one number, then checks flags and executes a new image: the surviving
accept must close on exec, while the replacement directory must remain open.
`range-restart` interrupts a marked reservation with `SA_RESTART` and
checks that the restarted accept can acquire the same number without the
old mark. The allocating task, syscall and FD number alone do not identify
the allocation.
`range-restart-pair` leaves a second marked accept active during restart.
`range-native-reuse` immediately allocates an eventfd in the cancelled
slot, without a duplicate or flag setter to clear stale state.
`range-terminal`, `range-terminal-socket` and `range-terminal-single`
kill one of two blocked acceptors sharing a table. They check the first
flag read on a replacement eventfd or stream socket, then the flags on
both files after the other accept returns, inside or outside the range.
`range-live-receipt` checks the peer's first successful flag read without
waiting for the accepting task to acknowledge the new descriptor.
`range-copy` isolates plain `UNSHARE`: the copy reuses the pending
number before the original accept completes, and each table retains its own flags.
On a shared table, waiting for publication inside
the mark can deadlock: the marking task may itself have to connect the client.
`range-live-copy` checks fork and unshare after a first successful flag
read. `range-racing-fork`, `range-racing-unshare` and `range-racing-exec`
race a copy against publication without a prior flag read or receipt.
`range-copy-holes` copies two still-blocked reservations and reuses both
numbers. `range-copy-cancel` and `range-copy-cancel-pair` check a surviving
reservation after cancellation in a later or the same marking batch.
`range-copy-terminal`, `range-copy-terminal-open` and
`range-copy-terminal-event` check reuse by allocating dup, open and
native eventfd after fatal cancellation of one allocator. The eventfd
case observes socket publication without first reading either flag.
`range-published-death` checks a live socket after its
allocator dies. `range-writer-death` terminates a shared-table writer
after a visible mark or completion and checks the full word, exec,
fdinfo and slot reuse. The component ownership test independently forces
interrupted publication with no allocation budget, sparse slots and
partial retirement across bitmap boundaries.

On ARM64 Linux 5.10.223, controlled interruptions exercise copies after
one allocator dies and another has returned a file but not yet reported it.
A separate control kills the writer after its first successful setter and
checks the complete mark, including fdinfo and exec. An ordinary writer run
can finish before signal delivery. These controls do not establish ownership
between kernel installation and syscall return, after death without a
recoverable result or vacancy, or with simultaneous unregistered allocators.

The [5.15 range implementation](https://github.com/torvalds/linux/blob/v5.15/fs/file.c#L617-L629)
updates the bitmap under the file-table lock. Iterating visible descriptors
while peers can allocate, replace or copy the table is not equivalent.
For a shared-table split, the kernel
[marks the copy before publishing it](https://github.com/torvalds/linux/blob/v5.15/fs/file.c#L687-L712).
Detaching first and returning an error from a later marking step would leave
the caller on a different table despite the failed call.
Interrupting a peer blocked in `accept4` is not a transparent way to stop
those changes: its reserved slot can become free before the accept restarts.

Service cleanup closes descriptors in a private table, distinct from guest
range marking. Unflagged `close_range` closes gaps around retained descriptors
without allocating a slot, even when a full table prevents opening
`/proc/thread-self/fd`. The task helper and the
[stackless retained actor](process-lifetime.md#robust-mutex-ownership) try
this first. Only `ENOSYS` selects supervisor enumeration of the clone's own
`/proc/<tid>/fd`. If the directory is unavailable, the supervisor uses that
task's `FDSize`, never the creator's table or `RLIMIT_NOFILE`.

If visibility or resource limits also prevent observing capacity, the clone
probes its stable private table with zero-timeout `pselect6`. For a word-aligned
candidate ceiling `n`, the only set bit is bit `n+1`, outside `nfds = n+1`.
No descriptor is polled. A copied final word clears the bit and the probe
doubles `n`; truncation leaves it untouched, establishing an upper bound.
With either bound, only `F_GETFD` returning `EBADF` identifies a hole.
Malformed observations and errors from probing or closing are not evidence
of an empty table.
See the [seccomp notification contract](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
and [close_range flags](https://man7.org/linux/man-pages/man2/close_range.2.html).

The host listener and a listener created by a guest are separate interfaces.
`notification_id.h` uses the [original ID_VALID encoding](https://github.com/torvalds/linux/blob/v5.4/include/uapi/linux/seccomp.h)
on every host. Guest listeners accept both ioctl directions. A cancelled
request is not live merely because the host rejected a response flag.
If the host rejects `CONTINUE`, the owner delegates an unexecuted operation
to the calling task or returns an already known scalar result. It never
replays a completed effect.

There are three ways to deliver a descriptor. With host
`SECCOMP_IOCTL_NOTIF_ADDFD`, the optional `SECCOMP_ADDFD_FLAG_SEND`
flag installs the FD and answers its notification atomically.
A signal can cancel a separate reply after installation succeeds.
Only a receiver that can account for the installed FD may split these steps.
In `notification_addfd.h`, `md_owned_addfd` retries without SEND only on
`EINVAL` and remembers split delivery only after that installation succeeds.
Permission errors propagate. A cancelled reply does not authorize repeating
the open or closing a possibly reused slot.

If plain ADDFD itself is absent, the receiver takes the open description
over an authenticated Unix socket. Only an unsupported command on the
bootstrap's first buffer transfer (`EINVAL`, `ENOTTY` or `ENOSYS`) selects
this transport. That transfer has a live source and no replacement target.
The receipt determines the actual FD, not the listener's former number.
Returning a file without an established channel does not reserve a guest
descriptor for future transfers. This also applies to O_PATH results that
cannot use ADDFD on newer kernels.
For a cold scalar return in an exclusive table, a Unix datagram transfers
only a temporary seqpacket endpoint. SCM_CREDENTIALS, SO_PEERCRED and
SO_COOKIE identify its sender and endpoint before the result is queued.
The mailbox ends with the request. Shared tables and receivers without room
for three temporary sockets use the publication helper instead. For one
right it uses F_DUPFD_CLOEXEC to move its receive socket out of the lowest
free slot. A receiver already at the soft ceiling goes straight to the
two-packet last-slot transfer. If a duplicate returns EMFILE it selects
the same transfer; other errors propagate. A multi-right vector never loses
a slot to this optimization.
Only explicit replacement targets a fixed slot. For a cold input channel
with room for just one endpoint, the receiver connects to a supervisor
listener instead of allocating an additional accepted socket. Peer identity,
the connection and the endpoint cookie are checked before publication.
This does not raise the sender's quota for application `SCM_RIGHTS`.

Two receivers have private tables: the short-lived task helper and the bootstrap
after kernel exec unshares the table and before guest entry. On kernels without
atomic SEND they can retain the installed FD across a cancelled reply and
return it to the same step without another installation. Executable identity
and backing are committed at installation, not reconstructed on replay.
The loader may not enter guest code with an unacknowledged installation.

For managed filesystem opens, the destination-table owner commits the FD
and its origin together. If atomic installation is unavailable,
non-native opens use a receiver that can reconcile an interrupted return
with that committed result. An ordinary notification cannot do this alone.
Where the broker owns the open, it resolves the path once: a final error
is a scalar reply, while a successful open transfers the retained result
to the checked receiver. This applies to managed file opens and filesystem
contexts; it never reopens a path to deliver an already executed effect.
An open relative to a retained directory borrows the export's existing table
turn. Its return checkpoint reports the installed descriptor even if delivery
of the separate reply was interrupted. `retained-root-open /tmp` checks the
directory identity, close-on-exec flag and lookup failure under a direct root.
The startup probe returns a captured proc directory through the ordinary
application FD channel and checks its type and close-on-exec flag. It tests
publication in the caller's table, not a particular ioctl flag. Passing the
probe and managed-open tests does not qualify every FD producer.

Virtual listener installation and task-local file mappings hold the destination
table turn and reserve a descriptor loan before admission. On a host without
atomic SEND the loan records the installed number before the separate reply
or the caller acknowledges the result through its descriptor inbox.
Re-delivery returns that number; cancellation retires the loan rather than
installing another FD or closing a slot whose owner is unknown.

An application using `ADDFD|SEND` on a guest listener has a different
receiver: its interrupted syscall returns through the notification owner.
On hosts without atomic SEND, that owner commits the installed number before
waking the receiver. Cancellation cannot turn a committed installation into
a second one. Hosts with atomic SEND still use one ioctl. The
`listener-addfd-send` and `listener-addfd-fixed-send` guest cases exercise
both fresh and replaced slots; the `seccomp-notify` component case interrupts
delivery after installation and checks the FD, flags and retained reply. The
ioctl caller may be interrupted during preparation, but once the receiver
owns the transfer, its wait retains the pending result through a signal;
only task teardown abandons that caller's receipt.
When the initial receive endpoint occupies the only free slot, a verified
truncated transfer with no installed FD can release that endpoint. The
destination-table owner then publishes into the last slot using the same
helper as a managed open, retaining the listener request until settlement.
The cold-slot case is covered by `listener-addfd-last-cold`.

### ARM64 Kernel VM Checks

With a static ARM64 build, `tests/test_kernel_vm.py BUILD --kernel ARM64_KERNEL`
accepts `--runtime-probe` for admission, `--fixture ELF` for a native control,
or `--runtime-guest ELF` to import and execute a fixture in a disposable store.
For example, use `--runtime-guest BUILD/libshroot_guest_resource_guest.so
--guest-args exec-custody /tmp` to check re-exec with a surviving shared-table
peer. Add `--base` before `--guest-args` for Base entry. Add `--outer base`
or `--outer lazy` to execute the same fixture inside an independent enclosing
Shroot store. Use `--fixture` with the same `--guest-args` for the native
control, with no Shroot layer. The runner records the arguments and, for
store-backed runs, checks the initial admissions against the requested modes
in outer-to-inner order. The `machine-entry=1` line from `--runtime-probe`
is not an entry receipt. `SHROOT_ENTRY_ADMISSION` distinguishes requested
and admitted mode at each layer; a Lazy-specific assertion also needs
evidence of completed Lazy calls.

Runtime guest runs use summary statistics by default. Before `--guest-args`,
add `--trace` for per-event serial output or, with a test build, use
`--admission-only` for a store-backed run without per-operation statistics.
The harness keeps logs and hashes but deletes its temporary boot image unless
given `--keep-initramfs`.
TCG uses QEMU's `max` CPU by default. On 5.4, use `--cpu cortex-a72` to
exercise fallback without LSE atomics or `--cpu cortex-a76` to exercise Lazy
publication. The VM serial log shows the kernel's page size, HWCAP and atomics
bit; check completed calls separately. KVM and HVF always use `host`. Reports retain the exact
QEMU command and hashes of the staged runtime, fixture, init and modules.
To test a distribution, use a guest rootfs archive instead of a static fixture:

```sh
python3 tests/test_kernel_vm.py BUILD --kernel ARM64_KERNEL \
  --host-initramfs HOST_LIBC.cpio --runtime-rootfs DEBIAN_ROOTFS.tar.gz \
  --guest-args /usr/bin/dpkg-query -W libc6
```

The host initramfs is a trusted uncompressed newc archive containing the
interpreter and shared libraries of the Linux **image helper**, at their
host paths. It need not match the guest libc. Import and instance creation
run as UID 1000 inside the VM, before the requested guest entry. `--outer`
adds an enclosing runtime without changing the guest command. By default the
VM keeps its input archive, image and instance in RAM. For storage tests,
pass `--store-disk-mib 1536` to create a fresh ext4 filesystem for `/tmp`
(`mke2fs` on the host PATH). The 5.10 and 5.15 reference initramfs filesystems
reject `user.*` xattrs even before Shroot starts. If virtio block or ext4 is
modular, supply matching uncompressed modules with repeated `--store-module`
arguments in dependency order. Alternatively, `--store-snapshot FILE` uses a
temporary QEMU overlay on a prepared raw ext4 disk. The driver records the
base image digest and discards writes on exit. Only VM init loads the modules: the importer and
runtime remain unprivileged. A native `--fixture` can use the same disk.
The VM brings up loopback but has no external NIC. Use `--memory-mib` for
larger boot archives. `--timeout` is the external watchdog, not a guest assertion.
On expiry the report remains failed and retains the observed admissions and
watchdog duration; the serial log shows which workload actually started.
For an isolated suite using [external observation](tests/README.md), add
`--idle-timeout 300` with a longer `--timeout`. VM init samples userspace
processes and their CPU clocks outside the runtimes. An unchanged sample
over the interval fails the workload even if kernel messages are printing.
Choose an interval longer than legitimate idle waits. CPU activity alone
cannot distinguish a busy loop from useful work; the independent VM deadline
still bounds that case. No sampling is done without `--idle-timeout`.

For serial CTest qualification of a staged build, replace `--guest-args ...`
with `--ctest '.*'` (or a test name regex) and supply `--idle-timeout`. The
rootfs must contain the same source and build trees at the same absolute
paths, their dependencies and `/usr/bin/ctest`. Host CTest selects non-benchmark
tests. Ordinary failures advance inside the guest. On inactivity, init logs
thread wait states and powers off the VM. If a boot ends during a known test,
the driver records that test as interrupted and boots a clean VM for the
unstarted names. Ambiguous serial records or a boot without progress stop
the run. Each boot retains its report and log; `suite.json` distinguishes
results from pending tests. Interruptions always fail qualification.
The host also bounds each started case independently (`--case-timeout`, default
600 seconds), so a busy loop cannot hold the whole suite until the VM deadline.
An expired case is interrupted, not retried or treated as a passing skip.

The default accelerator is TCG. Use `--accel kvm` on ARM64 Linux with access
to `/dev/kvm` or `--accel hvf` on Apple silicon. Both run the same ARM64
Linux kernel and Linux-built fixtures with the host CPU model. The runner
records the accelerator and does not fall back silently. In particular,
wall-clock limits on nested CTest commands can expire under TCG even when
the same fixture and runtime pass on KVM.

On ARM64 QEMU with Debian 5.10.223 (`5.10.0-32-arm64`) and Ubuntu 5.15.225
(`5.15.0-208-generic`), the Alpine 3.23 minirootfs runs `apk info -e musl`,
a shell pipeline and a copy/compare, in both Base and
Lazy and in Lazy inside Base. Debian trixie-slim runs `dpkg-query -W libc6`
and a GNU tar create/delete/extract/content check in both modes and in Base
inside Lazy. These are distribution smoke tests, not the full nested suite
or Android firmware measurements.

The same L1 CTest selection passed 305/305 on each kernel
(ARM64 QEMU/HVF, 4 KiB pages, UID 1000, ext4 snapshot, Lazy admitted,
`-j 1 -LE 'benchmark|recursive'`). The reports identify the fixture and
supervisor by SHA-256 prefixes `15a4c8fcc26a` and `1684ff378871`. They record
admission, not per-call statistics.

The full L2 runs (outer Base, inner Lazy) had failures on both kernels.
Every failing case passed in a later full or focused run. Those runs used
different builds and do not establish a full L2 pass on one build. See the
[test guide](tests/README.md#arm64-kernel-comparison) for checks and evidence.

A passing exec test alone does not qualify application FD publication.
`proc-custody /tmp` checks self and foreign image opens, including readable
snapshots after the target is reaped. The same fixture passes on ARM64 5.10.223
and 5.15.30 with Base, Lazy and direct-root entry. `proc-open-slots /tmp`
checks foreign opens with zero or one available descriptor.

On 5.10.223 and 5.15.30, `buffer-return /tmp` and `buffer-export /tmp` exercise cold
descriptor-channel installation in Base and Lazy. For the former, pass
`--run-arg=--bind --run-arg=/dev --run-arg=/attached`; for the latter,
pass `--run-arg=--env --run-arg=SHROOT_TEST_CAPTURE_FALLBACK=1` before
`--guest-args` to exercise capture without host descriptor copying. These
check full-table errors, descriptor reuse and cancellation, not just startup.

### Host Opens And Filter Admission

`host_policy.c` uses native `faccessat2` when available. On `ENOSYS`, or
when the executor cannot issue that call, it uses `faccessat` and compatible
pinned-object checks. An effective-access check needs equivalent credentials
and capability sets; otherwise it returns `ENOSYS`. A native access denial
is final. The Android app adapter reports `ENOSYS` for wrapped `openat2`
and `fchmodat2` to their respective owners. These are host operations,
not guest permission decisions.

`host_open.c` keeps native `openat2` when available. Only `ENOSYS` selects
the fallback. It can walk `RESOLVE_NO_SYMLINKS` paths using pinned no-follow
components or open the retained directory itself atomically. For a non-creating
leaf the fallback reopens a pin only when necessary to preserve the caller's
status flags. Nonexclusive `O_CREAT` must check and create at the original
name in one operation; on that fallback `F_GETFL` can include `O_NOFOLLOW`.
A scoped single-leaf open is possible under restricted no-follow conditions; a walk
requiring unavailable containment checks fails explicitly. No permission
denial authorizes a weaker lookup. `file_calls.c` returns `EAGAIN` for an
otherwise valid guest `RESOLVE_CACHED` request. See `test_host_policy`
and `test_host_open`.

Application-filter capture uses `interception_buffers` with
`F_SEAL_FUTURE_WRITE` plus grow/shrink/seal seals, all within the 5.4 baseline.
The supervisor creates its shared writer before sealing; later guest mappings
are shared/read-only. The writer must not be inherited by guest code. A denied
memfd or seal fails preparation explicitly, never falling back to mutable guest
storage. Seals do not prevent MAP_FIXED replacement: the caller retains the
existing `interception_memory` turn through native installation, and
`seccomp_capture` retains the slot through completion or confirmed task death.
`test_seccomp_policy` covers seals, pinning, failure and reuse; the app-UID
`filter-study` also covers concurrent source mutation, mapping replacement,
CLONE_VM sharing and death during installation. These native component tests
on Linux 6.12 do not establish full app-only admission or device support on
5.4, 5.10 or 5.15. Ordinary writable request pools do not use these seals.
UID-2000 execution does not enable host-SIGSYS translation.
The combined `signal-study` uses baseline rt_sigaction/procmask/pending,
process_vm_readv/writev and the same ptrace events. It verifies native TSYNC
publication ordering, partial-size pending masks and EFAULT-after-commit
behavior. In `test_signal_shadow.c`, scenario 22 probes `SA_UNSUPPORTED` on
an ignored disposition before checking native flag preservation or normalization
on caught signals. Scenario 41 requires atomic `ADDFD|SEND` for its native
control, not for guest launch. Native component
fixtures retain real dumpable=0 to exercise the `task_call` owner's fault-aware
process_vm self-copy. Supervised guests use logical dumpability instead. The fixture uses baseline
PTRACE_SEIZE/SYSEMU at handler-entry checkpoints and observes rt_sigreturn exit;
nonlocal exits do not depend on a veneer return hook.
Production handler admission retains the application's original handler address.
Shared disposition tables and translated frames use the baseline PTRACE_INTERRUPT
frame-commit boundary. A sole application owner whose frame needs no translation
continues directly to its native handler: no peer can replace that disposition
before kernel selection. The kernel applies the application's handler mask,
excluding only the virtual SIGSYS bit; admission does not install an all-signals
mask or rewrite the unchanged native mask afterward. A frame
whose saved mask needs no translation acquires no shared copy buffer. Ordinary
handlers without a logical mask change need no register read or rewrite. Borrowed
copies still shield their temporary register context and restore the native
handler mask on completion. The shared signal suite covers all
128 Base/lazy cases under app UID on Linux 6.12, including protected copying,
nested handlers, nonlocal exits, application filters and temporary wait masks.
These results do not qualify physical devices on 5.4, 5.10 or 5.15.

Fatal seccomp can terminate directly at the kernel exit event (ARM64
5.10.223) or first report syscall exit (5.15.30). The [guest debugger](debugging.md)
completes only a still-outstanding observation of the matching fatal call.
`component_signal_checkpoint` accepts either native exit ordering while
requiring irreversible SIGSYS, with and without TRACEEXIT, including protected
tasks. A bare host control does not provide debugger normalization.

The native notification protocol fixture retains a real kernel listener. Its exact-PC
getpid carrier selects the winning captured filter, while other captured filters
admit that carrier. RECV restores original call data; SEND retains an immutable
input and publishes CONTINUE only after native acceptance. Kernel ownership
retains IDs, cancellation, descriptor transfer and listener closure. TRACE uses
the shared guest-debugger owner, including GET_SYSCALL_INFO, cancellation and
post-debugger policy evaluation on the edited operands. ARM64 kernels differ in
how register writes at syscall entry affect the first argument reported by the
kernel. For a replaced entry, Shroot reads back the kernel syscall information
when that argument changes and matches the notification to that exact value.
Current app-UID evidence for this fixture is on 6.12 only.

Production original-filter capture, lifecycle publication, signal waits and
cold-denial/TSYNC admission ordering have focused app-UID coverage.
`signal_pending`, `signal_fd` and task-affine epoll combine
logical SIGSYS with native signal queues using signalfd4, rt_sigtimedwait,
PTRACE_PEEKSIGINFO, ppoll/pselect6 and epoll_pwait. Managed waits do not
require native [epoll_pwait2](#namespace-events-and-readiness). Blocking waits release
shared transport capacity; private argument pages reuse the existing memory
owner. Native epoll validates caller output before consumption, and logical
ET/ONESHOT publication waits for copy acknowledgement. No post-5.4 primitive,
per-IO observation or new shared-service prerequisite is introduced. These
app-UID tests do not establish physical device compatibility on 5.4, 5.10 or 5.15.

For a queued `SIGSYS` with `si_code=SYS_USER_DISPATCH`, the guest signalfd
record carries the call address, syscall number and architecture. The
`signal-descriptors` and `signal-descriptors-filtered` guest cases check the
entire record on ARM64 5.10.223 and 5.15.30. Native signalfd on 5.10.223 uses the
poll layout for that code; its raw output is not the guest ABI oracle here.

Linux rejects a second native NEW_LISTENER in an existing listener chain. The
failure is reproduced inside Shroot under both app UID and UID 2000. The
`seccomp_notify` virtual provider covers the baseline RECV/SEND/ID_VALID ABI,
copy acknowledgement, receiver PID views, readiness and closure using the shared control-file and
descriptor owners, without another kernel listener or a newer syscall. Its
concurrent coordinator tests complement the production app-UID notifications
suite: installation, original-call replay, native interruption/restart and
guest ADDFD use the existing task-call and FD-publication owners.
`seccomp_notify.c` preserves guest `ADDFD|SEND` semantics for both new and
`SETFD` slots through [checked delivery](#syscall-entry-and-fd-publication)
when the host lacks atomic SEND. Filter admission rejects the newer
`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` with `EOPNOTSUPP` rather than
changing signal behavior. When a flagged filter install cannot read the
program, the caller's kernel validates the flags with an inaccessible pointer.
This preserves `EINVAL` versus `EFAULT` for probes such as
`SECCOMP_FILTER_FLAG_TSYNC_ESRCH` without retrying mutable guest memory.
An accessible program header with no instructions is invalid; it is not a
failed read of the header or of a non-null instruction address.
The `filter-flags` guest case checks the subsequent TSYNC installation and
its effect with and without direct access to task memory. No per-native-IO
interception is introduced.
Metadata-only O_PATH reopening uses the existing descriptor host and does not
retain listener authority; a native-kernel lifetime oracle and coordinator
tests cover this distinction. Task attachments separately drive last-user HUP;
retaining a listener FD or captured policy does not keep a guest task alive.
Neither mechanism requires a post-5.4 primitive.

Optional `cooperative_entry.c` / `namespace_broker.c` communication uses the
existing shared memfd, ordinary shared `FUTEX_WAIT`/`FUTEX_WAKE`, monotonic clock,
checked process-memory copying and notification wake gate. It adds no post-5.4
kernel primitive. Runtime admission failure selects the caller-owned SVC
continuation; installed application filters do not acquire an unfiltered direct
route. Kernel-carried `openat`/`fsopen` records retire at exact notification
admission. Eligible native-leaf and host-permission catalogue births use an
unpublished backing and baseline `renameat2(RENAME_NOREPLACE)` after the caller's
data-open effect; catalogue publication also uses its existing SQLite commit.
Other providers retain their original carrier. Storage format 17 is unchanged.
Existing regular-file plans, including writable/append/truncate opens, retain
one engine-owned O_PATH pin and use
a native guest `openat` through `/proc/SUPERVISOR/fd/PIN`, with exact-PC admission
in Shroot's filter. `close`, duplication, regular-file seeks and FD flags use the
same file-table owner and native result journal. Stop recovery uses existing
GET/SETREGSET on AArch64; cancellation preflight invokes libc's own check in the
caller-owned action driver, without a synthetic syscall. None requires a post-5.4 kernel
operation. Denied native reopens return their real errno; unsupported providers
decline before a data-open effect, not after it. A 112-boundary instruction-stop
fixture checks actual open/close/flag results under shell UID 2000. Deferred
FIFO completion uses the existing `ppoll`, ptrace interruption/restart and
owned-child reaping, not a new cancellation syscall or polling timer.
Its host helper shares the `interruptible_call` entry gate with native IO jobs:
baseline SIGUSR2/rt_sigaction, shared anonymous mappings and futexes close the
check/SVC race and preserve peer admission. `test_open_job` covers cancellation
before entry, while unpaired and after the peer has opened; no guest signal
disposition or per-read/write interception is added.
`test_cooperative_runtime.py` covers admission, exhausted pools, signals,
fork/exec, protected pointers, namespace changes, signal-handler memory
abandonment, argument/IP filter policy and TSYNC revocation. The isolated musl
integration additionally checks real libc threads, cancellation and exec,
cwd/dirfd replacement, FIFO signals/restarts and exact FD retirement.
The [internal entry boundary](cooperative-entry.md) uses a bounded userspace
offer-table lookup, a fixed opaque handle and caller-compiled actions with
ordinary unwind metadata.
Runtime progress/feedback reuse the existing channel;
there is no new allocation syscall, loader dependency or kernel capability.

Notification read-window batching relies on the baseline listener poll and
RECV cancellation contract, not on O_NONBLOCK (RECV does not honor that flag).
`namespace_broker.c` is the sole receiver and checks zero-time POLLIN before each
additional receive. On cancellation after readiness, Linux 5.10 and 5.15 consume the
pending request count and returns ENOENT when no INIT notification remains;
it does not wait for a future guest call. The native notification-lifecycle
fixture repeats that exact readiness/cancellation/receive ordering 32 times,
holding the child before its next syscall, and checks readiness is then clear.
The guest `listener-interrupt` case in `native_suite` exercises the same
ordering before testing cancellation after RECV. The virtual listener
preserves one receive admission per unread withdrawal, independently of
POLLIN. A ready request always takes priority over an empty admission.
Batch limits, provider changes and every handoff release the same bounded store
scope as cooperative calls. No WAIT_KILLABLE_RECV or newer-kernel behavior is
required. Full watch, buffer, signal and continuous-reader/writer fixtures cover
the shared worker's cancellation and fairness paths.

Ready open results may reuse a ptrace-stopped syscall through the existing fstat
notification route without changing application registers or its return PC.
The owner is `supervisor_fs.c`, with `namespace_broker.c`
and `fd_install.c` retaining FD custody. This uses the
[5.15 post-TRACE seccomp recheck](https://github.com/torvalds/linux/blob/v5.15/kernel/seccomp.c),
NT_ARM_SYSTEM_CALL and syscall-exit observation, not a newer notification flag.
The broker matches the complete original call context, including ARM64's
preserved orig_x0, before normal fstat decoding. Confirmed replies avoid another
register read at the retained syscall-exit stop. Interrupted notification delivery
retains the completed result and uses the existing shielded task-affine gate;
protected inputs, application filters and debuggers keep their existing route.
`test_resources.py --case fs-buffer` covers these branches, masks, CLOEXEC,
mutation signals, preserved registers/NZCV, file-table pressure and group termination.
`--case fs-signals` runs the signal and shared-memory portion independently.
`--case fs-dispatch` also checks both carriers' exact argument matching, rejected
replay, confirmed results and FD cleanup.

The direct `openat` reply in `namespace_broker.c` requires atomic
`ADDFD|SEND` and reports an installation error without retrying it as a
split operation. When bootstrap selects split delivery, broker admission
routes eligible non-native opens to the [checked receiver](#syscall-entry-and-fd-publication)
or declines direct handling. Cancellation can report ENOENT, or ESRCH after the receiver
discards an already queued ADDFD. ESRCH counts as cancellation only after
ID_VALID confirms expiry.
`notification_result.c` retains the result; `namespace_broker.c` prevents another
execution during supervisor handoff, including kernel restarts without a delivered
signal. Nonblocking metadata recovery in `supervisor_notifications.c` uses baseline ptrace
register/signal-mask access and GET_SYSCALL_INFO (5.3), not WAIT_KILLABLE_RECV
(5.19). It rechecks the original SVC through kernel seccomp before completing
the read and restoring the real signal. `--case fs-signals` compares native and
guest shared-memory creation under frequent signals, with and without SA_RESTART,
protected callers, preserved registers/NZCV and masks, application ERRNO/TRAP
filters, and concurrent SIGSTOP/SIGCONT cycles. A retained job-control delivery
resumes after its completed instruction check; native redelivery does not start
another protected code-read operation for the same interrupted context.
ARM64's temporary x7 marker at
syscall stops is never copied back into the application context.

### Cross-Process Rendezvous

Private launch rendezvous reuses the registry's flags-zero pidfd, proc-descriptor
identity and file locks, plus Unix seqpacket/SO_PEERCRED and nonblocking IO. It
adds no newer-kernel primitive or shared-startup requirement. Discovery failure
does not grant an alternative identity or enable application FD framing.
Candidate message routing uses a fixed header, `SO_COOKIE`, descriptor-free
`recvmsg(MSG_PEEK | MSG_DONTWAIT)` and a `getrandom` nonce. Scope retention shares
existing flock leases. These operations also fit the baseline; no new pidfd
flags, socket diagnostics or per-IO capability probe is required.
Creation-time ancillary-format selection uses the existing IPC metadata gate,
SQLite transaction and cookie binding. It adds no kernel primitive or probe;
ordinary read/write remain kernel-owned.

### Mount Policies And Graphs

Shared mount policy uses memfd size seals plus `F_SEAL_FUTURE_WRITE`, present in
the [Linux 5.15 seal ABI](https://github.com/torvalds/linux/blob/v5.15/include/uapi/linux/fcntl.h#L29-L41),
and lock-free ARM64 shared-memory flag loads/stores. Publication is lazy and
explicit: unavailable memfd/sealing returns an error while retaining local
policy. It adds no shared-startup requirement and never substitutes a stale copy
for the requested live policy. `--case mount-policy` checks rejected memfd,
mapping and sealing operations, including a native seccomp-injected seal denial.
Guest `MS_NOSYMFOLLOW` and `MOUNT_ATTR_NOSYMFOLLOW` use the common mount policy and
component walker, not a host mount. Their semantics and the distinct
`ST_NOSYMFOLLOW` statfs bit exist in the
[Linux 5.15 ABI](https://github.com/torvalds/linux/blob/v5.15/include/linux/statfs.h).
`test_mount_api.py` covers detached tmpfs, native attachments, proc links, bind
aliases, remount and namespace copies; `--case mount-policy` also checks a bare
inode root with no attachments. Ordinary data IO needs no additional interception.
Native `/proc/self/mountinfo` snapshots use its baseline namespace-generation
`poll(POLLPRI)` notification, with a zero timeout for observation, not a wait.
The namespace owner retains the source descriptor and invalidates cached native
entries on change or observation failure. Changes during construction prevent
reuse. Guest visibility is evaluated per request; the native-ID map belongs
to the guest namespace, not to the captured rows.
Each refresh rewinds the retained description and uses a fresh buffered reader;
libc cannot replay bytes from the preceding snapshot. Cached queries acquire no
additional descriptor or input buffer.
`test_native_mounts` covers reuse, invalidation, interrupted/failed observation,
changes during reading, escaped paths, incomplete rows and descriptor release,
plus a real kernel-source read.
It is included in `test_resources.py --case stores`; no newer kernel primitive
or startup probe is required.
Portable attachment graphs use the same baseline memfd interface with immutable
`F_SEAL_WRITE` manifests, O_PATH directory rights and CLOEXEC duplication. They
add no newer-kernel requirement or startup probe. Graph publication/import fails
explicitly if those operations are unavailable; no pathname-reopening fallback
substitutes for retained directory identity.
Live graph publication adds nonblocking Unix seqpacket queues and the existing
bounded SCM_RIGHTS bundles. Mounted-origin lifetime uses one `O_TMPFILE` carrier
per exported graph and independent `F_OFD_SETLK` byte-range leases, all available
within the 5.4 baseline. Retirement and normal unmount acquire exclusive leases
without waiting; imported origins refresh their generation under a shared lease.
These operations run only on explicit graph publication/transfer or mount changes.
Failure does not change the selected identity or require them for other services.
Base-root relocation uses that same userspace graph, O_PATH custody and origin
leases. Guest pivot_root does not issue a privileged host mount/pivot syscall or
add a kernel capability requirement.

### Namespace Events And Readiness

Guest UTS and SysV IPC namespaces also use supervisor-owned resources, not host
namespace privileges. Their clone/unshare adapters remove only the implemented
namespace flags before the ordinary kernel transition and commit on its exact
success event. UTS argument copies reuse the mapped-buffer transport; IPC uses
the existing store locks, getrandom identities and owner leases. These add no
post-5.4 dependency. Guest CLONE_NEWUSER and typed proc map writes follow the
5.15 UID/GID mapping and CAP_SETFCAP rules without requiring host CONFIG_USER_NS.
UTS sysctl files use the same lazy descriptor-selector mechanism as map files.
Their internal notification model uses baseline eventfd, epoll, atomic references
and a source mutex. Independent opens
own generation cursors and lazy wake descriptors. The virtual-interest collector
is connected to selected guest epoll queues.

For `epoll_pwait2` (Linux 5.11),
`supervisor_readiness.c` checks the host ABI once with an invalid descriptor.
Where inherited Android policy can trap the probe, only a real kernel
admission permits it. Until then (including an actual host trap), or on
`ENOSYS`, the readiness owner uses the scalar ABI. Guest policy still
applies to the original request; errors from the scalar wait propagate.
For finite waits,
`epoll_wait.c` samples the actual epoll FD with zero-time `epoll_pwait`
before sleeping. This preserves kernel validation and event consumption.
`ppoll` waits for the remaining time without consuming events, then the
caller samples again. Both calls carry the requested temporary mask.
A competing reader cannot reset the original deadline; no private event
is inserted into the application's queue. Independently of host ABI,
`cooperative_entry.c` can sample eligible unmasked zero-time or infinite
waits with a zero-time `epoll_pwait` after guest policy admission.
`test_supervisor_state` checks the fallback sequence. In `--case wait-fast-paths`
only the native control may lack `epoll_pwait2`; guest readiness is required.
The mixed-epoll fixture covers ready events, signals, mask restoration and
cross-owner wakeups on ARM64 5.10 and 5.15. Pure native waits allocate no
notification helper; virtual sources use the existing cancellable IO job
without sampling.
Weak descriptor authorities use lazy eventfd notifications and userspace mutexes
within the same baseline. Subscriptions borrow a strong reference only while
accessing the provider; final release publishes expiry before destruction.
`control-event` covers acquisition/retirement races and failed admission;
`ofd-order` covers table and queued-transfer custody. No native epoll nesting,
kernel OFD reference-count inspection or newer syscall is required for this
internal lifetime mechanism.
Epoll creation custody and optional native-export reservations reuse the
existing file-table terminal observation, SCM_RIGHTS and userspace atomics.
They add no post-5.4 dependency, retained native epoll duplicate or kernel
nesting level. `control-event` requires zero interception of unfiltered native
zero-time waits with lazy entry (creation alone is observed); Base blocking
waits retain supervision for cold virtual admission. `ofd-order` covers export rollback
and activation races, and `ipc-origins` covers independent receiver custody.
Selector construction and staged epoll activation add no kernel API. The cold
remote-admission fixture uses baseline ptrace register/signal-mask access and
seccomp TSYNC, preserving the application's filter decision. It compares native
interrupt/restart behavior under dumpable and protected tasks; production
cross-owner admission also has guest coverage with protected foreign readers.

### Task-Affine Calls And Checkpoints

The common task-call executor also uses baseline `PTRACE_GET_SYSCALL_INFO` and
`NT_ARM_SYSTEM_CALL` to restore syscall entry/seccomp/exit boundaries without
repeating side effects. On replay to a seccomp stop, a context switch can
change ARM64 PSTATE (notably SSBS) without executing a user instruction.
`task_call.c` compares PSTATE in the existing final register read. Ordinary
replay restores the saved registers only on a difference; admitted-entry
replay still restores them unconditionally. `test_supervisor_state.c` checks
both restoration and the unchanged case without a redundant register write.

Restart-code exits use the kernel-restarted entry to recover the private
original argument, then rearm baseline PTRACE_INTERRUPT when
restoring the exit. This preserves restart processing without a pending real
signal. Native UID-2000 fixtures cover both dumpable and protected tasks,
signal-induced and synthetic-interrupt restarts, and IP-scoped TRACE filters.
Native-call completion uses SYSCALL exit rather than executing a return BRK.
A baseline PTRACE_INTERRUPT yields a non-syscall boundary before restoring USER
registers, including ARM64's hidden-at-syscall-stop x7. The executor owns these
interrupts and its resume mode across foreign interrupts and group-stop wakes.
When borrowing an interrupted user computation, the executor preserves live
scalable registers via `NT_ARM_SVE` (or `NT_ARM_SSVE` in streaming mode) on
hosts advertising the corresponding HWCAP. A service syscall must not clear
predicates, FFR or upper vector lanes between guest instructions. FPSIMD-only
state needs no writeback; ordinary syscall stops need no vector query.
`component_fd_filter_remote` compares a suspended SVE computation with and
without a borrowed call on SVE hosts.

Injected ERESTART results wait for the kernel's restarted entry, including
restart_block via restart_syscall; they are not completed results or userspace
retries. Tests retain blocked SIGTRAP/SIG_IGN, masks, pending signalfd readiness,
original event types and STOP/LISTEN/CONT across read, ppoll and timer restarts.
EXIT reconstruction uses baseline ARM64 PTRACE_SYSEMU to recreate the original
entry/exit without executing a synthetic syscall through the filter. The
combined fixture retains KILL(-1) at every boundary. Injected native calls
remain subject to the filter. A forced SIGSYS unblock at their exit retains
native KILL_THREAD termination rather than restoring a saved blocking mask
over it; a syscall-exit stop alone does not establish successful admission.
These calls do not lend the signal-mask syscalls themselves. See the common
checkpoint owner below for SYSEMU admission and device coverage.
Borrowing a stopped checkpoint retains its decoder state. An emulated entry
drains the kernel's skipped exit before injection and returns through SYSEMU;
an ordinary entry still executes its replacement directly. Native fixtures
cover every checkpoint stage, repeated borrowing, protected tasks, filter
denials and exact-once guest IO. No newer kernel primitive is required.
The bootstrap's classic seccomp program can encode an ordinary close's low-int
FD in TRACE's 16-bit data, read through baseline PTRACE_GETEVENTMSG. Large and
negative descriptors retain full capture. Ordinary close skips an entry register
read but retains actual syscall-exit observation and table ownership. Scalar
filesystem receipts use the existing stopped-task result publication, with no
new seccomp flag, ioctl or post-5.4 dependency.
Sandbox-wide ordinary-IO admission uses that same GET_SYSCALL_INFO interface
to read the real call/arguments and resume it unchanged. It retains the installed
selectors and application filters. `test_cooperative_libc.py --sandbox` covers
valid-FD seccomp denial, EFAULT and ordinary scalar/vector IO; resource models
reject typed, unknown, provisional and shared-table shortcuts.
Production proc/watch selector installation uses this task-affine owner through
the mapped adapter frame, without guest FDs or ptrace writes to application
memory. Its payload uses reserved control capacity in the same mapping so IO
pool exhaustion cannot create a table-turn dependency cycle.
Guest selector/proc, Chromium sandbox, private-memory and native-wait fixtures
exercise that path. Single-task admission can fall back from denied seccomp
TSYNC to baseline PR_SET_SECCOMP, only after excluding siblings and private
helpers. Native fixtures cover that application-filtered path at all supported
continuation boundaries. The inventory/admission modules add no kernel API.

### Native Wait Context

Mixed-queue native waiting preserves the caller's signalfd and temporary
signal-mask context when the caller exclusively owns its file table. This uses
the existing ptrace syscall boundary and exact native descriptor, not a new
kernel operation or a guest FD. Guest tests cover pending/process signals,
virtual wakeups, simultaneous ready events/signals, equal event data and filtered
cross-owner queue activation.
Shared-table waits use the same caller context with a temporary descriptor
for the exact queue. Resident waits can duplicate it locally. Displacing a
local duplicate preserves the queue with ordered capture or private export.
For imported descriptors, ADDFD orders installation at notification. The
inbox transport acquires the turn before the caller opens the receiver socket
so a pending replacement cannot overwrite it. Without atomic ADDFD_SEND, the
table owner records the installed loan before replying; the wait handshake
consumes its confirmed number, including after an interrupted reply. A rejected installation
does not create a loan. Loan retirement reuses baseline close/close_range and the
common short-call/quiescence owner. Regression coverage includes exact-number
reuse, close_range, fork/unshare while waiting, retained CLOEXEC, denied close,
policy-rejected retirement and terminal cleanup through a surviving owner. No new kernel API, nested epoll
or post-5.4 dependency is introduced.
PTRACE_SETSIGMASK clears pending kernel saved-mask restoration,
so it cannot be used blindly at an interrupted epoll/ppoll exit. This semantic
requirement is part of the 5.4 baseline.

When `PTRACE_O_TRACEEXIT` is active, a fatal signal can replace a collected
native-wait syscall exit with a pending `PTRACE_EVENT_EXIT`. Continuing the
old stop could consume the event. Before resuming from `NATIVE_WAIT`,
`supervisor_execution.c` uses `md_task_stop_displaced` to check
`PTRACE_GETSIGINFO`. An EXIT or EXEC replacement, or `ESRCH`, leaves the
task owned until its actual event arrives. `test_supervisor_state.c` checks
that a displaced wait leaves the exit event available to its owner.

Named-FIFO readiness uses baseline epoll, shared read-only mappings and the
existing rendezvous generation file. Poll/select native waits reuse that
task-affine ptrace boundary even for shared file tables; provider helpers never
wait on the application's ordinary descriptors. Channel rejoining uses existing
O_PATH pins, flock leases and authenticated origin parcels. These paths add no
post-5.4 requirement. `test_fifo_runtime.py` covers initial hangup suppression,
signalfd, temporary masks/EINTR and transfer across sender exit and receiver exec;
`fs-buffer` covers contiguous mapped loans and terminal cleanup.
The live inventory fixture combines those baseline operations with CLONE_FILES
and fork, covering distinct thread groups over shared/copied tables and rollback
after one group's application filter denies seccomp. Quiescence loans retain
existing ptrace event/rusage and resume ownership without another kernel API.
Logical IPv4 sysctls, including forwarding policy, use the shared typed-control transport and retained mount
anchors; numeric values and permissions are launch-owned state, not host sysctl
writes. They add no post-5.4 interface. Foreign proc executable selection reuses
the existing process-image inspection, worker preparation and anonymous-image
custody; it does not add a kernel exec or proc-FD capability requirement.
Local typed SCM_RIGHTS custody adds a pipe EOF to the existing worker event loop;
it needs no newer kernel API, polling loop or additional worker thread.

### Process Birth And Proc Views

Managed robust-list cleanup uses baseline clone(CLONE_VM), ptrace lifecycle
events, atomic AArch64 owner-word updates and native futex wakes. It requires
neither host `set_robust_list` permission nor a kernel PID namespace. User and
logical PID namespaces use the shared managed owner; Shell otherwise retains
native registration. Private-child selection uses the existing task registry
and `/proc/PID/stat`/status, not the optional `/proc/PID/task/TID/children` file.
Exact reaping and signal preservation use wait4, rt_sigtimedwait and
PTRACE_PEEKSIGINFO, all available before 5.10. `--case robust-futex` tests the
component lifecycle; `test_thread_identity_runtime.py --case robust` checks
stock glibc/musl mutexes, exec, SIGKILL, wait selection and private SIGCHLD
exclusion. `--native-control` isolates kernel behavior from Shroot. A passing
6.12 device run does not qualify physical devices on 5.4, 5.10 or 5.15.

PI futex words contain owner TIDs and cannot use native PI state inside a
logical PID namespace. The PID selector leaves ordinary futex waits and wakes
native, but rejects PI acquisition/requeue with EOPNOTSUPP and PI unlock with
ENOSYS. The distinct unlock result preserves glibc's capability probe; musl
propagates the acquisition result from `pthread_mutexattr_setprotocol`.
Neither path changes the futex word or claims priority inheritance. The
`test_thread_identity` fixture covers both libc probes, ordinary mutex fallback
and protected tasks. This does not require host support newer than 5.4.
The installer configures PipeWire clients, servers and WirePlumber with
`context.data-loops` and `loop.prio-inherit = false`, including the private
Android-audio graph and NixOS activation. This retains the data thread and
ordinary mutex synchronization, not priority inheritance or guaranteed realtime
scheduling. Guest packages remain unmodified.

Guest PID namespaces likewise use retained userspace identities, not native
CLONE_NEWPID authority. `pid_namespace` and the supervisor use baseline clone,
wait4/waitid, flags-zero pidfd_open/pidfd_send_signal, ptrace birth/exec/exit
events and PR_SET_CHILD_SUBREAPER (since 3.4) for PID 1 orphan adoption. A denied
subreaper admission fails that child namespace explicitly. Signal disposition
observation reads native proc status on demand. Logical proc mounts reuse
O_PATH/native directory cookies and typed snapshots; their creation does not
issue a host mount. No PIDFD_THREAD, PIDFD_SIGNAL_THREAD or newer pidfd ioctl is
required. `--case mount-namespace`, stock Bubblewrap/GDB and Chromium's automatic
user/PID route cover these paths under actual UID 2000; the APK's other services
do not acquire these prerequisites.
Logical PID-namespace `reboot` uses baseline kill/SIGKILL and the same exit,
descendant teardown and wait translation owners. HALT/POWER_OFF and RESTART
reasons are retained in userspace; no host reboot permission or newer kernel
operation is required. `test_pid_namespace` and `--case mount-namespace` cover
capability/magic admission, init and child requests, blocked/ignored signals,
descendant cleanup, protected wait output and sigtimedwait in Base and lazy
entry. Native-only signal payload limits remain in [PID views](namespace-providers.md#pid-and-proc-views).
Child-notification ownership uses baseline PTRACE_PEEKSIGINFO (3.10), including
its shared-queue flag, at existing lifecycle stops before releasing sender
metadata. It adds no native wait4 interception. On an interrupted translated
`wait4`, the guest PID or process group must also be restored in the kernel's
restart argument, not just the visible registers. The regular signal
boundary applies `SA_RESTART`; a completed wait is never replayed. Under
quota pressure a confirmed reap can release namespace references while
retaining sender values for pending wait results and signals.
Shared `pid-namespace` fixtures
cover SIGCHLD after waitpid/waitid and automatic reaping, coalescing, another
thread's wait, nonleader exec, handlers, signalfd and guest debugger delivery in
App UID and Shell, Base and lazy entry. Arbitrary SI_QUEUE payloads remain
application-owned. Debugger checks include GETSIGINFO/SETSIGINFO round trips,
metadata edits and detach with signal delivery. `supervisor-state` covers
shared/private snapshot ownership and preserving collection barriers when the
inspected task disappears.

An inherited Android `clone3` TRAP selects the baseline `clone` birth ABI.
Guest filters still decide the original request; host policy decides the
actual syscall. Both paths share argument capture, PID and cgroup admission,
and birth publication. When both a pidfd and a parent TID are requested,
the kernel supplies the pidfd and the existing TID owner publishes the PID.
An interrupted translated birth restarts with the original argument pointer.
The baseline ABI cannot select a native ancestor PID (`ENOSYS`).
`guest_clone3_host_abi` runs the same Base and Lazy checks on every host.
The [restricted-host run](tests/process-workflows.md) additionally forces an
inherited TRAP independently of the host's native control.

`clone_call` captures the versioned `clone3` ABI in the caller. Ordinary births
remain kernel-owned; `pid_namespace` reserves `set_tid` numbers in logical PID
views (including ancestor permissions), and `cgroup` reserves a v2 placement
before `CLONE_INTO_CGROUP` birth. Failed births release both reservations without
publishing membership. An explicitly requested native ancestor PID remains
subject to the host kernel's permission and ABI support. Only fields that the
host consumes are forwarded; guest cgroup placement needs no host cgroup field.
`CLONE_CLEAR_SIGHAND` stays native when available. On hosts lacking the flag,
the stopped newborn resets its private kernel dispositions before guest entry,
preserving ignored signals and the inherited mask, including under vfork.
`test_clone3.py` compares native
fork/thread/vfork behavior and tests logical PID reuse, placement, namespace
capture, rollback, protected callers and pidfd permissions in both entry modes.
It also checks versioned read-only argument structures ending at a guard page,
kernel-compatible admission errors, CLONE_SETTLS and CLONE_CLEAR_SIGHAND.
Pidfds obtained outside `pidfd_open` are admitted on use from an exact captured
description under the existing file-table turn. The common SCM_RIGHTS capture
transport preserves kernel object identity without a helper clone or an
application-side proc open, including protected callers with filtered
`openat`/`clone`. Capture does not require `pidfd_getfd` or reading protected
caller memory from the supervisor. Retained logical identities do not block
reuse of a reaped PID.
`setns(pidfd, namespace_mask)` (Linux 5.8) uses this capture path and prepares
one logical resource/credential transaction. It does not call native setns or
require newer pidfd ioctls. In a host-file tree, user admission uses the
target's credentials even for the initial user namespace. A selected
kernel-owned non-user namespace rejects the entire transaction: EPERM
without authority in its owner, EOPNOTSUPP if a native join would be needed.
The client fixture checks rollback, retry and retained UTS descriptors.
`test_resources.py --case mount-namespace` covers
native and tracked pidfds, duplication, descendant authority, dead targets and
multi-namespace rollback in Base and lazy modes. Stock RootlessKit's `nsenter`
setup is covered by the rootless Docker probe.
Nested debugger waits use baseline ppoll, PTRACE_INTERRUPT and ptrace register/
signal-mask operations. Kernel-owned syscall restart is shared with socket IO;
there is no new kernel requirement or permanent helper. Native-versus-guest
wait4/waitid signal tests and stock strace's 41-thread SIGINT detach cover it.
Mounted proc visibility policies use the Linux 5.15 `hidepid`/`gid`/`subset`
semantics in `procfs_view`, without host mount authority or newer syscalls.
Live peer inspection uses `/proc/PID/io`'s READ_FSCREDS check, including native
dumpability and LSM policy. Missing `/proc/self/io` (CONFIG_TASK_IO_ACCOUNTING)
rejects a restricted proc mount with EOPNOTSUPP; permission/resource failures
remain explicit. Guest credentials and capabilities never elevate native file
access. `test_proc_policy.py` checks credentials, groups, protected/live/zombie
tasks, retained FDs, bind/copy and both mount APIs under shell.
Shared clone-TID publication uses the existing ptrace birth stop and task-affine
memory adapter. Proc-root capture and live fdinfo use retained O_PATH/proc
descriptions and that same private-table helper. None adds a post-5.4 runtime
requirement; `test_thread_identity_runtime.py` and `test_proc_root_runtime.py`
cover ordinary/protected tasks, PID namespaces and debugger ownership.

For projected `/proc/PID/fdinfo/N`, `proc_fdinfo.c` uses the inode in the
kernel record when present. On hosts needing ordered descriptor flags,
the same table turn projects a confirmed close-on-exec bit into the
kernel flags. Regular-file origins project the caller's `O_NOFOLLOW` bit
whether a private pin consumed it or a guarded data open supplied it.
Mutable flags still come from the live OFD.
For managed proc files only the slot's close-on-exec bit comes from the
carrier. The exact live proc description supplies its own position, flags,
mount and inode; a second open of the same name is not that description.
When procfs supplies only the mount ID (as on
5.10), the filesystem adapter identifies the slot from the caller's matching
proc operands. Reading a managed task's record and confirming its live origin
or carrier share one FD-table turn. A held view cannot combine a replacement
file's flags with a previously captured inode. This does not require a second
proc lookup for kernels that supply the inode or for a confirmed ordinary
origin. The mount-namespace guest fixture covers same-mount slot reuse, guest
bind aliases for both local and foreign slots, native directory carriers,
eventfd fields and a closed descriptor. Even a kernel that supplies both
native IDs cannot distinguish two guest binds of the same inode: a confirmed
guest origin must still match when refreshing the record.

### Memory And JIT Repair

Noexec mapping policy uses the existing seccomp/ptrace observation and
CLONE_VM ownership, not MFD_NOEXEC_SEAL or a host mount. `MREMAP_DONTUNMAP`
is a native operation (5.7 for private anonymous mappings, 5.13 for additional
mapping types). On success, `interception_memory.c` retains the source
restrictions and tracks the destination. Unsupported mappings keep the
kernel error; the adapter does not emulate the extended operation.
Focused tests cover execution admission, mmap/mprotect, remap, fork and failed
metadata allocation. This adds no requirement for newer memfd execution flags.
Private-memory preparation uses retained smaps/mem/pagemap descriptions, ordinary
private file mappings and pagemap's present/swap/file/soft-dirty bits, all within 5.4.
Candidate admission reads bit 55 from its untouched mapping: both populated and
absent entries include the VMA's soft-dirty flag, as implemented in
[Linux 5.15 pagemap](https://github.com/torvalds/linux/blob/v5.15/fs/proc/task_mmu.c).
This avoids a second smaps walk without requiring PROCMAP_QUERY or soft-dirty
tracking to be enabled. An unreadable entry remains a preparation failure.
It neither reads PFNs nor requires CAP_SYS_ADMIN. Proc access is captured before
nondumpable state and cannot be reused for a forked address space. Missing
access, unknown VMA flags and unsupported mapping types fail preparation without
replacing the original mapping. The kernel retains COW, truncation and DONTNEED
semantics. `test_resources.py --case private-memory` covers the memory owner and
native/guest preparation under User and Shell, including retained access after
PR_SET_DUMPABLE=0, supervisor source capture, exact child-mm ownership and partial
proc-capture FD exhaustion. Direct source capture uses the existing task-descriptor
adapter. An authenticated regular-file O_PATH pin can instead reopen the exact
inode through `/proc/self/fd`, even after unlink; repair needs positional reads,
not the application's OFD offset or status flags. Existing backing custody is
reused before opening another description. Denied access falls back to the
existing private-table SCM_RIGHTS capture. Denied
capture leaves native mmap intact without reopening a source by pathname or
changing dumpability. The namespace
worker's acknowledged pause uses its pipe-backed queue signals and pthread synchronization,
with no newer kernel dependency. The replacement transaction uses baseline mmap/munmap and
fixed mremap, retaining the original VMA separately through commit or rollback.
Its private executor uses the same baseline clone(CLONE_VM) and exact-child
retirement as managed robust cleanup. Caller death cannot invalidate that mm
before replacement cleanup completes; no PIDFD_THREAD or newer clone semantics
are required.
A failed fixed move does not prove that its destination remains mapped; see
[Linux 5.15 mremap](https://github.com/torvalds/linux/blob/v5.15/mm/mremap.c).
Focused checks cover cancellation, destructive-destination failures, failed
restoration/cleanup and lost syscall observation. Automatic repair additionally
uses baseline PTRACE_INTERRUPT, wait4 and original CONT/SYSCALL/SINGLESTEP
continuations to quiesce launch-owned writers. Existing group stops stay stopped;
real events and rusage return to the normal dispatcher. Pending syscall/debugger
interrupts retain their original event owner across nested barriers. The helper and worker
barriers add no post-5.4 dependency. A `vfork` parent remains kernel-blocked
until the baseline PTRACE_EVENT_VFORK_DONE stop; child exit/exec and concurrent
JIT compilation exercise this ordering without waiting for another interrupt.
Concurrent ordinary/protected JIT writers
with namespace IO and stock SteamOS Plasma QML exercise the integrated path.
Repair validates request geometry before acquiring a barrier. Its default
scope is the exact address space and retained remote-memory users. An admitted
`/proc/PID/mem` open temporarily widens the scope to launch-owned tasks;
confirmed failure releases that reservation. Success or lost completion keeps
the conservative scope, including O_PATH descriptors that can be reopened after
transfer. The lease pins the target mm across exit/exec. Failed openat/openat2
and transferred O_PATH/read-write descriptors have live regression coverage.
The opt-in `test_jit_memory.c` experiment uses ordinary mmap/mprotect,
`MREMAP_FIXED`, memfds and fork; these fit the baseline. Its optional
userfaultfd probe separately tests full kernel-fault handling and
`UFFD_USER_MODE_ONLY` (since 5.11), without requiring either for production
Shroot or the private-view prototype. Available user-mode faults do not imply
permission to service kernel accesses to missing pages. The experiment does not
use newer userfaultfd move/poison ioctls or change SELinux/sysctl policy.

### Executable And Descriptor Custody

Anonymous ELF custody uses baseline `F_GET_SEALS`, CLOEXEC duplication, pread
and backed mappings. It does not require `MFD_EXEC` or `MFD_NOEXEC_SEAL`.
`md_task_mapping_safe` accepts read-only regular files; for read-write
backing it requires size seals and either `F_SEAL_WRITE` or
`F_SEAL_FUTURE_WRITE`. Task-local controlled mappings use atomic ADDFD+SEND
when available and otherwise retain the [descriptor loan](#syscall-entry-and-fd-publication)
across the reply. The optional `MFD_NOEXEC_SEAL` variant in
`test_memfd_views.c` requires Linux 6.3 and skips
that variant on EINVAL; its ordinary memfd tests and production path remain
independent of this flag.
`test_anonymous_exec.py` checks ordinary/sealed images and process-image lifetime;
firmware execution-policy rejection remains an error, not an implicit elevation.
Direct-root execution retains the program and loader under one descriptor-table
turn. Without `pidfd_getfd`, positioned ELF reads can use the pinned regular
file. If a fresh proc open is unavailable, the task exports its already opened
descriptions. `test_svc_patch.py --section images` covers replacement, unlink
and re-execution of a sealed memfd through `/proc/self/exe`.

Portable backing custody uses the same sealed-manifest primitive and transfers
existing root/lower directory descriptions through SCM_RIGHTS. CLOEXEC duplication
and queued rights preserve their existing flock leases; import never relocks
them. These semantics fit the 5.4 baseline and add no startup requirement.
`--case inode-custody` covers malformed/partial imports, allocation/FD exhaustion,
sender exit, receiver death, queued-right discard, exclusive-lock preservation
and bounded transfer of all 512 rights. Native FD/in-flight quotas remain errors.
Message-origin parcels compose these same descriptors and seals with the existing
message-route contract. Per-worker graph interning and FD-table publication add
no kernel primitive. `--case origin-transfer` checks mixed/copy/alias views,
route/store rejection, allocation rollback, exact descriptor balance and queued
transfer after an independent exec sender exits.
Self-contained `ipc_capsule` custody uses those same baseline primitives plus
SO_COOKIE, getrandom, flock and renameat. Its HMAC is userspace Mbed TLS, not a
kernel crypto API. Single-packet queue trees use MSG_PEEK without SO_PEEK_OFF;
native descriptor, in-flight and Unix graph-depth limits remain errors.
`--case origin-transfer` covers independent sender exit, fresh receiving owner,
repeated/concurrent peeks, authentication rejection, partial FD limits and final
queue/epoch/backing release. It adds no post-5.4 dependency.

The `ipc_origins` service uses the same capsule primitives and existing pipe-backed
worker queue. It adds no kernel interface, private listener or live-source RPC.
`--case ipc-origins` covers exact captured sockets after slot reuse, worker
cancellation/join, bounded admission, allocation/in-flight quota failures,
source exit before receiver creation and receiver exit with untaken custody.
Actual data capture uses baseline `recvmsg(MSG_PEEK | MSG_CMSG_CLOEXEC)`
and `fstat` through the shared bounded ancillary parser; incomplete custody
never becomes success.

Captured-send helpers use private-table FD delivery only for their
import channel and application socket. The same bounded SCM_RIGHTS
queue imports 0..253 rights, including O_PATH, which ADDFD rejects with EBADF.
Closing the import channel before socket admission preserves the 254-slot bound
for 253 outgoing rights. No pidfd-getfd or post-5.4 primitive is needed.
`--case fd-observation` covers protected/full callers, zero/one helper slot,
exact/partial import capacity, receive/close/send filters, SIGPIPE, clone
rejection and cancellation before/after import and native send.
The native control-memory fault check confirms MSG_CTRUNC rather than EFAULT;
incomplete private import fails before send and reaping closes the imported prefix.
The outgoing guest sender composes these helpers with worker preparation
and the same mapped-buffer controls. `--case ipc-ancillary` checks actual guest
sendmsg/sendmmsg/sendto, explicit credentials, mixed headers, captured pathname
anchors, binary abstract addresses, protected/full tables, 253 rights, source exit
before import, blocked-send cancellation and shared-table slot replacement. It adds no
kernel interface or capability requirement beyond the existing helper path.
Native anchors use O_PATH, SCM_RIGHTS and task-local proc FD aliases; they require
one extra private slot, never an extra application right. The import channel
occupies the original application socket number so fixed-slot delivery preserves
FD-specific filters without overwriting imported rights. A shell SELinux policy
may forbid fixture socket-file creation; retained native-path rejection and
cleanup are checked separately from successful virtual/abstract delivery.
The optional `--native-anchor` helper fixture verifies successful native-path
delivery under the Termux app UID, including protected callers and 253 O_PATH/mixed
rights; it does not bypass the production executor or prove shell permission.
Imported origin custody and annotated-vector return reuse the existing shared
kernel receipt, SCM_RIGHTS and destination-table ordering. They require no new
syscall, flag or startup capability. Protected terminal-receiver, truncation and
peek checks run in `--case ipc-origins`; `--case ipc-ancillary` exercises the
native application-control-memory publication with the actual guest adapter,
including imported capsule origins. Message expansion adds no kernel primitive.
Capsule queues count against native per-UID in-flight rights; an export helper
with a reduced RLIMIT_NOFILE can fail with ETOOMANYREFS despite free slots.
The receive path can retry acquisition of the socket in a private helper
before consuming data. It does not retry application rights sends with the
helper's reserved capacity. Guest checks cover a rejected send and successful
truncated receipt under the same UID-wide pressure.
For internal mapping verification the supervisor copies the stopped helper's
already opened maps descriptor with `md_task_descriptor_copy` when permitted.
Otherwise the helper transfers that same open description over its private
channel. Neither route changes the quota on application `SCM_RIGHTS` sends.
`fd_table_observation` uses task-captured proc-FD directory iteration, `lseek`,
`getdents64` and the existing `PTRACE_EVENT_EXIT` stop. It observes the table before
`exit_files`, not after reaping. For examples of this baseline behavior, see
Linux 5.15 [proc iteration](https://github.com/torvalds/linux/blob/v5.15/fs/proc/fd.c)
and [exit ordering](https://github.com/torvalds/linux/blob/v5.15/kernel/exit.c).
Denied capture/iteration remains an explicit guest-operation failure, not an
empty receipt or a shared-service prerequisite. `--case fd-observation` covers
the device policy, production private-table capture and cancellation, partial
control faults, protected/shared-table receivers, quotas and fatal exit. The
typed capture request reuses the same helper lifecycle, clone flags, private
channel and [private-table delivery](#syscall-entry-and-fd-publication);
it adds no kernel primitive or startup probe.
O_PATH capture can retain the stopped private helper's object through
`/proc/<tid>/fd/<n>` with O_PATH, available in 5.4. Restricted proc access falls
back to SCM_RIGHTS; nofollow and stateful descriptions retain exact transfer.
`--case fd-observation` checks regular/directory/nofollow objects, protected
callers, filters, full tables, cancellation, name replacement and `/dev/full`
custody. `test_device_bind.py` checks guest device binding independently of
that native probe. Guest mount IDs come from the retained attachment, not
the host carrier. No post-5.4 primitive or privilege change is required.
This is an alternative observation fixture, not the guest annotated-return path.
Production annotated return uses the existing mapped kernel receipt and
SCM_RIGHTS, including O_PATH, without proc-table capture or ADDFD_SETFD. Filtered
input capture uses ADDFD only for admission of a table-owned channel.
On output, a sole table owner receiving one unannotated non-O_PATH right without a reusable channel
can use the same ADDFD installation as an open result (atomic SEND or a
confirmed installation and separate reply). Without ADDFD the one-shot
SCM_RIGHTS receiver handles that case as well as vectors and O_PATH.
`rights-receiver-zero` checks FD 0 followed by truncation at the descriptor
limit; `rights-receiver-batch-reset` and `rights-receiver-pair-reset` check
slot order across messages after a table sweep.
`fd_channel.c` uses atomic SEND when available. With checked delivery it
records the installed endpoint before replying and reuses that endpoint
on retry. The exact gettid notification gate still evaluates application
filters. Mapped export-channel admission, task-affine ADDFD results and private-helper
admissions use the same gettid mechanism rather than depending on application
prctl policy. A protected PID-namespace fixture denies prctl and verifies cold
metadata export, a returned mount-table FD and bidirectional native-peer
credentials. Unix PID snapshots use the existing logical process identities and
SCM transport; no kernel PID namespace or newer credential API is required.
None of these operations adds a post-5.4 dependency.
Shielded internal FD admission uses NOTIF_SEND plus PTRACE_INTERRUPT to yield
to an active task barrier. Its reserved userspace retry result is not a Linux
errno; an application seccomp denial is returned unchanged. `supervisor-state`
exercises the production gate and coordinator against real kernel notifications
arriving before/after interruption, normal EINTR and a single private-table
FD publication using the available delivery mode.
This uses baseline interfaces; the live device coverage is Linux 6.12.23,
not a substitute for a minimum-kernel run.
Epoll wait capture/loans reuse the same notification gate with the original
syscall number and arguments, validated against the retained owner. They do not
depend on application permission for `gettid`. `test_svc_mapping` covers
post-TSYNC epoll_pwait/epoll_pwait2 with gettid set to KILL_PROCESS, plus native
poll/select and inotify waits spanning installation. `supervisor-state` checks
replay identity and ownership; the stock Go sandbox fixture exercises concurrent
runtime waits. This changes no required kernel primitive.
Filtered socket waits use ppoll, epoll and the existing ptrace signal-mask and
syscall-register interfaces. Native WAITALL/batch jobs use pthreads, eventfd and
a supervisor-local signal with an ARM64 syscall-entry cancellation gate. These
are baseline interfaces; no newer pidfd, io_uring or kernel page-fault mediation
is required. `--case ipc-ancillary` compares signal restart, socket timeouts,
SIGPIPE, Unix/TCP peeks, large messages and batch completion under UID 2000.
Explicit source-vector export uses the same private-table clone, close_range,
private FD delivery and authenticated SCM_RIGHTS channel, without pidfd_getfd or
new proc operations. Its 254-input bound allows a socket plus 253 data rights;
export splits into existing 253-right packets. `--case fd-observation` checks
protected callers, source-table replacement, quotas, filter denial and partial
export cancellation. It adds no post-5.4 requirement or startup probe.

Scalar receive capture optionally uses pidfd_open/pidfd_getfd in
`fd_capture.c`. The exact thread identity and file-table turn select the
OFD; EPERM/EACCES/ENOSYS and unsupported forms retain task-affine export. Partial
capture closes every duplicate. The task owner retains the exact pidfd until
exec or retirement; every pidfd_getfd still checks access and the current slot.
`supervisor-state` covers shared OFD offsets, duplicate slots, EBADF rollback,
denied-copy fallback, retained acquisition, slot replacement, changed access,
FD pressure and terminal handle release. `test_anonymous_exec.py` covers
nonleader exec and subsequent descriptor access. The IPC-origin suite exercises
both native capture and forced protected/export custody. Without thread pidfds,
ordered supervisor captures can use a leader owning the same table. An
unshared table, an unavailable leader or a native permission denial retains
the export path. No guest descriptor slot is reserved for this lookup.
Early nonblocking receive preparation uses the existing process_vm_readv and
pidfd_getfd facilities opportunistically. Failed snapshots/capture retain the
task-affine adapter without performing IO; this adds no kernel minimum or probe.
`receive-entry` and `receive-vectors` compare native results and protected fallback.
Native-only poll admission, input-buffer handoff and combined FINISH add no
kernel dependency. Readiness tests cover application clock denial, mixed vectors,
NOFILE and signal delivery; limits come from the existing process owner.

### Network Configuration

`network_tc` implements the pre-5.15 RTM_*QDISC/TFILTER ABI for interface-owned
HTB direct queues and fixed-offset IPv4 u32/csum actions. It uses the existing
managed Ethernet fabric, not host qdiscs, raw sockets or newer kernel APIs.
Bandwidth classes and unsupported classifiers/actions fail with EOPNOTSUPP;
native endpoint IO is unchanged. `test_network_tc.c` covers ownership,
publication rollback, namespaces and packet repair; `test_network_ethernet.py`
checks stock tc in Base/lazy modes. For libvirt, verify DHCP, DNS and VM
packet traffic through the installed network backend.

Offline network namespaces, private devpts views and logical cgroups require
no post-5.4 interface or host namespace/cgroup privilege. Their owners use the
existing resource transactions, socketpair/SCM_RIGHTS, native PTY ioctls and
mapped control-file transport. Native terminal permission denials remain errors.
Anonymous-pipe metadata carriers use O_TMPFILE and OFD locks, also within the
baseline; no reader/writer endpoint is retained. `--case mount-namespace`,
`--case origin-transfer`, `test_descriptor_metadata.py`, stock sandbox-enabled
Chromium and glycin cover these paths under shell identity.
Native statx may return mount ID zero for anonymous objects; the adapter retains
that result instead of treating it as a failed mount lookup.
The logical v2 freezer uses existing PTRACE_INTERRUPT stops and eventfd wakeups,
not host cgroup permissions or injected SIGSTOP. `test_cgroup_guest` covers
freeze/thaw, nested membership and newborn tasks; stock CUPS exercises Snap's
freezer workflow. No post-5.4 interface is added.

`cgroup_resources` reads baseline per-thread proc stat/status and
`sched_getaffinity` only for requested accounting or machine-set discovery.
CPU/memory policies and sampled `memory.peak` are userspace interfaces, not
dependencies on host cgroup controller files. Hierarchical `pids.max` uses existing
birth reservations and reap ownership. `test_resources.py --case cgroup` covers
Base/lazy entry, controller replacement, policy validation, RSS deduplication,
terminal CPU accounting, threads, clone3, quota failures, watches and zombies;
the same suite runs with `--kernel-profile linux-5.15`. No host cgroup access or
new kernel facility is required.

Managed `/proc/net/route` and `/proc/net/ipv6_route` snapshots use the existing
network namespace model and baseline proc formats. `/proc/swaps` describes an
empty guest swap-device inventory, not Android's swap configuration. These add no
kernel dependency; network model and mounted-proc tests cover the adapters.

Opt-in routed networking uses the Linux 5.15 NETLINK_ROUTE wire contract in
`network_route`, retained namespace/interface/endpoint owners in `network_model`
and `network_endpoint`, and the existing baseline capture/cancellable IO path
in `network_io`. Its native sockets, accept4, eventfd and SCM_RIGHTS introduce
no post-5.4 dependency or privileged Android network operation. Unsupported
protocols return explicit errors. `test_network_{model,route,endpoint}.c`,
`test_routed_network.py` and routed Docker traffic cover mutation
rollback, namespace moves, TCP/UDP, independent port observation, outbound
DNS/HTTP and cleanup under actual UID 2000.
`SO_BINDTODEVICE` uses the Linux 5.15 name/length and namespace-capability
contract against the logical endpoint/interface catalogue. It never binds an
Android interface. Unit and routed guest tests cover dup, accepted inheritance,
route/ingress restrictions, rename/removal and transactional idle rebind;
active-flow retargeting fails explicitly with `EBUSY`.

IPv6 endpoints use baseline AF_INET6, IPV6_V6ONLY and packet-information socket
options. Address lifetimes, route preference and single nexthop objects are
guest rtnetlink ABI implemented by `network_route_ip`/`network_nexthop`, not
host route mutations. `network_raw6` implements guest raw ICMPv6 and UDPv6 on
existing logical Ethernet queues, including the baseline `IPV6_CHECKSUM` ABI,
without host raw-socket privileges. `network_raw4` uses the same queues for
IPv4; raw UDP and multicast reuse native UDP relay sockets. DHCP and multicast
fixtures check both families and namespace boundaries without changing Android
routes or requesting newer kernel operations. IPv6 lifetime and
temporary-address maintenance reuse the forwarding owner's monotonic timerfd
and baseline getrandom; no newer kernel dependency is introduced. Unsupported
control modes fail explicitly. `test_network_ipv6.c` and the resource tests
cover the native model. For stock networkd, verify dual-stack traffic.
Internet checks (IPv6 DNS, HTTPS and container egress) require
an IPv6 uplink allowed by Android; a kernel version alone does not prove it.
`network_transport` uses baseline IPV6_MTU, IPV6_UNICAST_HOPS and TCP_MAXSEG
to apply supported route/interface policy to captured native sockets and relays.
No Android route mutation, capability elevation or post-5.4 option is required.
Native tests verify UDP EMSGSIZE, received hop-limit ancillary data, explicit
application overrides/reset and TCP MSS; stock networkd boot tests verify the
effective route and connected socket values.

Managed netlink control also implements the baseline nlctrl family catalogue,
strict route query validation, kernel-peer connect, policy-rule transactions and
SO_PASSCRED/NETLINK_PKTINFO reply metadata. These are userspace protocol owners;
they do not open privileged host netlink sockets or require newer kernel APIs.
The ipset/NFLOG adapters, TCP tracking records and timeout controls also implement
guest baseline ABI without host netfilter access. Large control replies use the
existing epoll/AF_UNIX transport, not newer syscalls. Native resource tests and
stock ipset and nft cover transactional publication, queued
multipart replies, namespace ownership and TCP deletion/expiry without transport
closure. `proc_static` supplies the guest module catalogue; it is not an Android
module or kernel-version probe.
`--case mount-namespace` and `--case ofd-order` cover validation, duplication,
ancillary metadata, membership and unsupported operations. Default systemd boot
and the Podman probe exercise stock NetworkManager and netavark clients.

`network_policy` owns guest IPv4/IPv6 tables, source/destination prefixes,
masked marks, inversion and terminal denial rules. `SO_MARK` checks guest
CAP_NET_ADMIN (the 5.15 contract), without setting an Android socket mark.
CONNMARK and `src_valid_mark` share the filter/route owners. IPv6 legacy address
and route ioctls use their family-specific wire sizes before copying guest data.
These add no host dependency. `test_network_route`, `test_network_nft` and
IPv6 traffic checks cover admission, rollback, isolation and marked routing;
real VPN fixtures exercise the same owners with stock userspace.

Classic socket filters use baseline `SO_ATTACH_FILTER`, `SO_GET_FILTER`,
`SO_DETACH_FILTER` and `SO_LOCK_FILTER` on private AF_UNIX queues. `socket_filter`
validates and translates their payload offsets once, retaining kernel execution
and permission errors. On a virtual control socket, a failed instruction
copy obtains the host's socket-specific errno without replacing the live filter.
The `socket-filter-copy` C case compares the failure with a native socket and
checks the retained program. Packet sockets in `network_ethernet` use the same queues
and virtual interface model; no host AF_PACKET or CAP_NET_RAW is acquired.
`PACKET_IGNORE_OUTGOING` is a guest setting (introduced upstream before 5.15),
not a newer host requirement. `test_socket_filter.c`, `test_netlink_filter.c`
and `test_network_ethernet.{c,py}` exercise admission, filtering, descriptor
lifetime, virtual delivery and negative namespace/capability cases. Queue buffer
force options retain the host kernel's capability checks, including EPERM under
shell identity; an emulated guest capability cannot enlarge the host limit.

Namespace-handle bind mounts use retained typed providers, baseline sealed
memfd carriers, O_PATH and descriptor duplication. They do not call host mount
or setns and introduce no post-5.4 dependency. Carrier reads are never reopened
through proc: the retained description supplies the descriptor, as for anonymous
ELF images. `--case mount-namespace` covers path/FD aliases, owner exit, recursive
bind, copy-cycle prevention, authority and repeated lazy retirement.

### Cgroups And Device Policy

Logical `CLONE_NEWCGROUP`, namespace handles/ioctls and `setns` use the same
resource transactions and control-file carriers. Captured hierarchy roots and
user-namespace authority follow the Linux 5.15 contract; no host cgroup namespace
or newer syscall is required. `--case mount-namespace` covers relative proc paths,
mounted proc, clone/unshare/setns, retained handles, removed roots, owner checks
and `fsopen` capture under UID 2000.

Named v1 membership hierarchies (`none,name=NAME`) use the same `cgroup` owner,
typed controls and pre-5.15 mount/fsconfig ABI. They require no host cgroup
mount or newer kernel. The guest cgroup tests cover name validation, independent
memberships, repeated legacy/FD mounts, fork, namespace-root capture and retired
controls. Release agents and unsupported controller combinations fail explicitly.

Logical cgroup-device BPF uses the userspace ABI available before 5.15, sealed
memfd carriers and the existing control-FD delivery/ownership contract. It never
calls host bpf or requires CAP_BPF, native cgroup hooks, BTF or a newer kernel.
`cgroup_program`, `bpf_map`, `fs_handle`, `namespace_bpf` and `fs_bpf` own this permissive bookkeeping.
Hash-map CRUD, key iteration, map-ID lookup and program-held map references use
the pre-5.15 BPF ABI. Bounded map memory belongs to the launch's cgroup registry;
descriptor duplication and SCM_RIGHTS use the same sealed control carriers as
programs. Map lookups and stack instructions are admitted as program metadata,
not executed in Android or advertised as device-policy enforcement.
Instruction queries retain the admitted bytecode with map IDs rather than host
pointers; variable-length replies copy only the requested prefix. Metadata-only
queries do not transfer instructions. This uses the pre-5.15 program-info ABI,
not host JIT or BTF support.
Unsupported commands/features fail explicitly rather than falling through to
the host. The `guest_cgroup_bpf` CTest and `test_cgroup_bpf.py` store runner use
the same native fixture for program/attachment lifetime, protected exec,
SCM_RIGHTS, readonly policy, failed FD publication, invalid attributes and exact
warmed descriptor cleanup, plus map capacity/flags, key iteration,
bad-pointer returns, shared descriptor identity, program-held map lifetime and
two-stage instruction queries with short buffers, short ABI and invalid pointers.

### Mount API And Transient Filesystems

The descriptor mount API (`fsopen`, `fspick`, `fsconfig`, `fsmount`, `move_mount`,
`mount_setattr`) follows
the Linux 5.15 userspace contract through `fs_context`, `mount_source` and the
existing mount graph. It does not issue these privileged syscalls on the host.
Context carriers use sealed memfds; mount FDs use O_PATH and the common retained
origin/ADDFD/SCM_RIGHTS delivery mechanisms. No newer kernel interface is needed.
`fspick` (5.2) selects a retained mount root, with empty-path and symlink policy,
for inode-backed filesystems, proc, sysfs, devpts and binfmt_misc. Read-only
reconfiguration affects the superblock, not a separate `MOUNT_ATTR_RDONLY`
placement. A sealed lower-only overlay cannot become writable. Persistent
inode stores deny future writes without revoking existing
writable descriptions or shared mappings (see namespace-providers.md).
It never forwards privileged mount operations to Android. Other filesystem
reconfiguration is explicitly unsupported.
Provider superblock read-only policy follows aliases, namespace copies, live
control descriptors and exported host projections through the existing sealed
policy mapping. The imported mapping grants observation, not remount authority.
This is an ephemeral mount-graph protocol change, not a persistent store revision.
`test_mount_api.py` covers stock util-linux callers under UID 2000, and the
transient-store fixture covers detached graph custody and exact FD retirement.
Attribute changes use the existing single-writer policy, including recursive
preflight and locked-policy rejection; no host mount_setattr call is required.
Tmpfs/ramfs read-only reconfiguration uses baseline `F_SETLEASE/F_RDLCK` under the
existing store gate to detect native writers and shared writable mappings.
`inode_super.c` releases each probe lease before policy publication; native
unsupported/permission errors fail the requested reconfiguration only. Lease
break signals target the worker TID through baseline `F_SETOWN_EX`, with scoped
blocking and pending-signal preservation. Policy lives in the retained store,
not a new per-write syscall adapter. `test_mount_api.py` and the native
transient-store fixture cover writers, unlinked files, mappings, aliases,
cross-process snapshots and release. This does not require a post-5.4 kernel.
Native-leaf temporary-store writer discovery uses this same lease probe before unlink or
overwrite; a busy leaf is promoted so an unlinked writer still blocks read-only
remount until its description/mapping is released. Persistent-store mutation
does not acquire this temporary-store-only probe. Its readonly policy is cached
by the existing catalogue generation, shared within the retained store scope,
and cleared by cold admission after the last root lease. It adds no kernel
dependency or ordinary read/write interception. `test_fs_context.c` covers peer
visibility, retained writers/mappings, cold reset and fail-fast maintenance.

For watched private catalogue files, the watch owner uses the same scoped
lease mechanism with `F_WRLCK` to check for readers as well as writers after
the last name disappears. Close events drive rechecks. Unavailable leases
retain logical deletion timing; no host permission or kernel version is
required for ordinary file IO. `test_watch_store.c` exercises retained opens,
rename-over and late registration. See [watch limits](watches.md#limits).
`test_inode_view.c` covers upper-policy propagation into writable overlays,
denied upper acquisition/activation and independently scoped overlay remounts.
Both temporary kinds are disk-backed, not memory-only implementations. The guest
`noswap` mount option is handled by `fs_temporary` and `fs_context`, independently
of native tmpfs option availability: file data uses ordinary backing files, not
swap. It neither requests a newer host mount API nor prevents disk writes or
swapping process memory. `test_mount_api.py` covers flag/string validation and
both descriptor and legacy mount entry points.

Guest `kmsg_device` uses baseline eventfd/poll and the typed-control dispatcher;
it does not open Android's kernel log or infer OOM events. `test_kmsg.py` covers
cursors, short reads, blocking readiness, overrun and permissions. Launch-local
kernel-policy files and `memory.events` use existing proc/control/watch owners,
without a newer kernel resource-control dependency.

### Rejection And Auxiliary Providers

TCP REJECT uses baseline SO_LINGER with zero linger on relay-owned stream FDs
(`network_forward.c`), not host netfilter or raw packet injection. Local
connection admission returns ECONNREFUSED. `test_network_nft.c` covers nft/xt
wire validation and `test_network_launch.c` checks IPv4/IPv6 native RST for new
and established peers. ICMP/ICMPv6 REJECT shares `network_reject` for nft and
xtables, including `inet` raw-code and `icmpx` translation. Managed socket
admission reports the family-specific errno; TUN/TAP uses packet-owned ICMP
replies. `test_network_nft.c` checks encoding and policy, and
`test_network_tun.c` checks wire replies and pending-connection errors. No host
ICMP permission or newer kernel capability is assumed; native UDP has no
synthetic asynchronous error queue.

Protected proc final-link capture uses caller-side O_PATH|O_NOFOLLOW and the
existing exact-description transport. The filesystem walker verifies the captured
link and retains its original mount policy; it never changes dumpability or
requires pidfd_getfd permission. `test_proc_policy.py` covers protected metadata,
reopening, directory reads and no-follow link identity. Signal delivery after
guest ptrace uses the existing GETSIGINFO/SETSIGINFO primitives and target PID
view; `test_thread_identity_runtime.py --debuggers` covers libc's set-ID signal
handshake across debugger/target namespace boundaries.

`open_tree` and `STATX_ATTR_MOUNT_ROOT` use the same logical mount identity and
detached-origin lifetime; neither requires host mount privilege. A mount-root
attribute probe is independent of the `STATX_MNT_ID` field request.
`test_tmpfs_guest.c` checks a zero field mask before and after unmount and
an `AT_EMPTY_PATH` descriptor query with only `STATX_BASIC_STATS`. Mounted proc
directories retain PID selection and typed UTS controls. `test_mount_api.py`
and `--case mount-namespace` cover these paths under shell identity.

Live mount tables use a private AF_UNIX pair when it accepts urgent data.
Without AF_UNIX OOB, `fs_mount_table.c` uses a private packet-mode PTY
(`TIOCGPTPEER`, `TIOCPKT`, `TCFLSH`). Both supply a readable edge for
nested epoll monitors and priority readiness until a fresh snapshot is read.
Neither transports file contents. If devpts is also unavailable, reads stay
live but the regular descriptor rejects epoll registration. PRI readiness
does not implement the complete procfs ERR/poll contract.
`component_fs_control` covers both carriers and notification failure;
`mount-monitor` checks guest-visible descriptors and nested event delivery.

`terminal_calls.c` first tries native termios2 on the original task/FD. Firmware
EACCES or ENOTTY falls back to legacy termios for representable standard baud
rates only; arbitrary BOTHER rates return EOPNOTSUPP when native termios2 is
unavailable. The kernel still checks the descriptor and terminal job control
before a failed input conversion can be reported. TIOCSPGRP translates the
caller's PID view without passing unknown guest IDs to host process groups.
`--case devpts` covers error ordering, background setters and both PID views.
`test_terminal_attributes.py` exercises the extended ABI through CPython.

`sysfs_view` retains the existing logical network owner and exposes its loopback
state through typed control files, O_PATH provenance and a private native name
tree. Legacy mount and fsopen share this provider; no host sysfs mount or
post-5.4 API is used. `test_sysfs.py` covers namespace authority and capture,
live netlink updates, retained/bound files, cgroup nesting, unsupported mutations,
stock util-linux mounting and repeated detached retirement under UID 2000.

`mqueue_view` implements a limited IPC-owned directory provider through the same
mount APIs, without CONFIG_POSIX_MQUEUE or a host mount. POSIX message calls
explicitly return ENOSYS; their absence must not fall through to Android queues
on kernels which enable them. No post-5.4 API is required. `test_mqueue_mount.py`
checks both mount APIs, IPC capture and authority, bind/copy/readonly behavior
and unsupported operations. The resource-owner fixture checks final namespace
release, private-tree removal and exact native FD baseline over 40 iterations.

## Newer Interfaces

Record every owned dependency newer than Linux 5.4 here, including optional
optimizations and experimental fixtures. A guest ABI alone does not imply a
matching host requirement. Unadapted guest syscalls retain native errors.

| Interface | Owner and checks | Behavior without host support |
| --- | --- | --- |
| `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (5.5) | Notification, namespace and watch brokers; `test_notification_result` and guest listener tests. | A rejected continuation has executed no IO. Revalidate the live request and delegate, or finish a known scalar query. |
| `openat2` and resolve flags (5.6) | `host_open.c`, native read provider; host-open and guest resolver tests. | [Pinned path resolution](#host-opens-and-filter-admission) or task-affine dispatch. Never turn a denied constrained open into an unconstrained one. |
| `pidfd_getfd` (5.6) | `task_descriptor.c`, descriptor and task owners; capture, debugger and quota tests. | Transfer the same open description through the owning table when authorized. A pidfd alone grants no access. |
| `MREMAP_DONTUNMAP` (5.7) | `interception_memory.c` and memory admission tests. | Native errors propagate; track both addresses only on success. |
| `faccessat2` (5.8) | `host_policy.c`; host-policy and capability tests. | [Equivalent-credential access](#host-opens-and-filter-admission) or an explicit error. |
| `STATX_MNT_ID` (5.8) | `pinned_mount.h`; bind, native anchor and proc FD fixtures. | When the kernel omits the field, read `mnt_id` from the pinned descriptor's fdinfo. A reported zero is not a missing field. When proc getattr returns ENOENT on a retained FD directory, identity-only checks can use `mnt_id` and `ino` from fdinfo; an absent field is not proof of identity. |
| `SECCOMP_IOCTL_NOTIF_ADDFD` (5.9) | `private_fd_delivery.h`, `fd_inbox.c`, `fd_channel.c`, `task_inbox.c`; FD inbox, capability and guest listener tests. | [Receiver-owned transfer](#syscall-entry-and-fd-publication) with explicit receipt and lifetime tracking. |
| `close_range`, `CLOSE_RANGE_UNSHARE` (5.9) and `CLOSE_RANGE_CLOEXEC` (5.11) | `interception.c`, `guest_execution.c`, `guest_fd_range.c` and the file-table owner; `test_fd_range`, `guest_fd_range_*`. | [Ordered slot operations](#syscall-entry-and-fd-publication) on `ENOSYS`; only marking needs emulation on a valid flag rejection. |
| `epoll_pwait2` (5.11) | `supervisor_readiness.c` and `epoll_wait.c`; `test_supervisor_state`, mixed epoll and `--case wait-fast-paths`. | Until a probe is safe, or if it returns `ENOSYS`, [caller-context waits](#namespace-events-and-readiness) use `epoll_pwait` and `ppoll` with the original deadline and mask. |
| `SECCOMP_ADDFD_FLAG_SEND` (5.14) | `notification_addfd.h` and the receiving owners; `test_notification_result`, `test_seccomp_notify`, guest listener cases. | [Owned installations](#syscall-entry-and-fd-publication) retain the FD across a separate reply. Direct atomic replies cannot split. |
| `mount_setattr` | `namespace_mount_fd.c`, `fs_mount_change.c` and `mount_policy.c`; `test_mount_api.py`. | The [guest mount graph](#mount-api-and-transient-filesystems) needs no host mount syscall. Clearing a locked bit returns `EPERM`. Setting `MOUNT_ATTR_IDMAP` returns `EOPNOTSUPP`; clearing it returns `EINVAL`. |
| Landlock filesystem ABI 1 | `namespace_landlock.c`, `landlock_policy` and the filesystem worker; `test_landlock_guest.c`. | [Guest filesystem checks](#limits-cancellation-and-landlock) do not require host Landlock. Native queries retain the host result. |
| `SYS_USER_DISPATCH` in a SIGSYS signalfd record | `signal_fd.c`; `signal-descriptors` and its filtered variant. | The guest encodes the call address, number and architecture even when native signalfd uses the poll layout. This is record translation, not a requirement for host user dispatch. |
| `MREMAP_DONTUNMAP` for additional mapping types (5.13) | `interception_memory.c`; `test_interception_memory` and `test_interception_buffers` check tracking and admission. | The [observed remap](#memory-and-jit-repair) retains native mapping errors. Shroot does not emulate unsupported mapping types. |
| `UFFD_USER_MODE_ONLY` (5.11) | Optional `test_jit_memory.c` userfaultfd probe. | Reports the native error separately from the kernel-fault probe. Neither is required for production. |

Linux 6.8 `statmount` and `listmount` currently have no guest query provider.
The shared syscall catalogue returns ENOSYS for both executors, allowing callers
such as libfuse to use the virtual proc mount views without exposing Android's
topology. The `unavailable-calls` fixture covers admission and guest seccomp
precedence; availability of these syscalls on the host does not change this policy.

| Interface | First upstream kernel | Owner and purpose | Behavior without it |
| --- | --- | --- | --- |
| `F_DUPFD_QUERY` | 6.10 | `ofd_order.c` compares open descriptions for [directory cursor ordering](#native-storage). `test_ofd_order` covers exact and conservative ordering. | Only initial `EINVAL`, `ENOSYS`, `EPERM` or `EACCES` select inode ordering without `kcmp` or merged offsets. Later exact-comparison errors propagate. |
| `DMA_BUF_IOCTL_EXPORT_SYNC_FILE` / `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` | 6.0 | Graphics DMA-BUF fence bridge; `render_device.c` probes allocation/export/poll/import once per Turnip-enabled launch. Check strict and completion-owned admission separately from GPU ordering, idle release and cancellation under Wayland. | `turnip-completion-v1` permits Mesa completion plus compositor-held read leases only after successful allocation and `ENOTTY`/`ENOSYS` on sync-file export. Legacy DMA-BUF validation and readiness are still required; `EPERM` is not absence. The older `turnip` profile remains bridge-only. Modern ioctls retain the native GPU dependency path. Neither profile is a Shroot startup prerequisite. |
| `PIDFD_THREAD` | 6.9 | `task_descriptor.c` owns pidfd acquisition; `supervisor_descriptors.c` owns ordered table capture; `task_lifetime.c` owns exact-thread liveness. | Without the flag, capture can use a leader's pidfd only under a running turn on the identical file table; otherwise export from the caller. Exact-task clients without that proof never use another task. Liveness retains `/proc/<tid>/stat`: a process pidfd observes group death, not exact-thread death. |
| `pidfs` filesystem identity | 6.9 | `fd_filesystem.c` supplies statfs metadata for an actual retained pidfd when Android denies native fstatfs. It identifies the kernel object and compares its superblock with anon_inodefs; it does not grant process access. `test_kernel_baseline.c` compares native and denial-injected results; `test_proc_root_guest.py` covers proc aliases, duplicates, peer pidfds and protected callers. | For anon_inodefs pidfds, a reference FD on the same mount supplies the actual statfs. If access to that mount is also denied, use baseline simple_statfs with zero FSID. Non-pidfd denials remain errors. |
| `SECCOMP_IOCTL_NOTIF_SET_FLAGS` / `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` | 6.6 | `namespace_broker.c`: optional notification scheduling hint. | Failed ioctl leaves normal notification wakeups enabled; no permission or affinity change. Success does not guarantee CPU co-location: the scheduler still owns placement, and not every FD-install completion uses this hint. |
| `fchmodat2` | 6.5; `AT_EMPTY_PATH` in 6.6 | `namespace.c` translates store metadata through the worker. `host_file.c` owns chmod of retained native objects for proc aliases and native mounts. `file_calls.c` also has a native direct-backend path. | Logical metadata and retained native objects use baseline primitives; O_PATH remains valid and retained symlinks are rejected without following their targets. Direct native syscall passthrough retains ENOSYS/flag errors. `test_host_open` and the native-metadata guest fixture cover retained-object behavior. |
| `setxattrat`, `getxattrat`, `listxattrat`, `removexattrat` | 6.13 | `file_calls.c` decodes the versioned guest arguments and dirfd/empty-path selection into the shared xattr provider. `test_resources.py --case xattr` covers store metadata, native attachments, direct execution and original guest seccomp selectors. | No new host syscall is used: existing namespace metadata and legacy native xattr calls serve both ABI generations. Ordinary legacy calls retain their existing worker path. |
| `open_tree_attr` | 6.15 | `namespace_mount_fd.c` and `fs_mount_change.c` extend the shared tree-open operation with mount attributes committed before FD publication. `test_mount_api.py` covers detached/attached trees, recursive policy, validation and failed-clone cleanup. | The logical mount provider uses baseline descriptor operations, not the new host syscall. Existing mount attribute restrictions, including unsupported ID mapping, remain explicit. |
| `SO_PEERPIDFD` | 6.5 | `test_proc_root_guest.py`: optional coverage of native peer-pidfd fields in logical fdinfo. | ENOPROTOOPT/EINVAL/ENOSYS skips only this optional acquisition; baseline pidfd_open and fdinfo assertions still run. This is not a runtime prerequisite. |
| `SO_PASSPIDFD` / `SCM_PIDFD` | 6.5 | `socket_control.h`, `ipc_io_host.c`, `task_receive.c`, `socket_ancillary.c` and `fs_wire.c`: receive, custody, CLOEXEC publication and cleanup of kernel-generated pidfds. An authenticated brokered sender carries its original flags-zero pidfd (baseline 5.3), never substitutes the broker's PIDFD. `ipc-peer` checks cleanup on rejected private packet reads and peeks; `ipc-ancillary` compares native/guest scalar, batch, peek, truncation, filtered receives and exact sender identity; with systemd, verify notification delivery and FD-store recovery after restart. | The socket option retains native ENOPROTOOPT/EINVAL when unavailable; no synthetic support or startup requirement. The optional pidfd fixture reports that absence; ordinary credential and rights tests still run. Negative pidfd payloads remain errno values, not owned descriptors. |
| `PIDFD_GET_*_NAMESPACE` | 6.11 | `pid_calls.c`, `supervisor_descriptors.c` and `namespace_proc.c`: guest pidfds return retained logical namespace handles through the common FD-publication path. `--case mount-namespace` and systemd directory setup cover the ABI. | No host namespace ioctl is required for managed pidfds. Time namespaces remain EOPNOTSUPP; unowned native pidfds retain native errors. |
| `STATX_MNT_ID_UNIQUE` | 6.8 | `namespace_proc.c`: distinguishes globally unique mount IDs from the runtime's ordinary mount-ID namespace. | The adapter strips the UNIQUE request and asks for `STATX_MNT_ID` (5.8); returned masks do not claim UNIQUE support. |
| `PROCMAP_QUERY` | 6.11 | `test_mapping_task.c`: optional binary mapping-observation control, with its own ABI declaration for older build headers. | Production `mapping_observation.c` reads a retained maps file. The fixture records unavailable ioctl access separately and verifies the text path; newer headers cross-check the declared ABI. |
| `MFD_EXEC` | 6.3 | `test_exec_policy.c`: explicit executable-memfd policy experiment. | This experiment reports failure; production image admission does not require this flag. |
| `MFD_NOEXEC_SEAL` | 6.3 | `test_memfd_views.c`: optional sealed non-executable memfd variant. | EINVAL skips only this variant; ordinary memfd coverage and production mapping remain available. |
| `AT_EXECVE_CHECK` | 6.14 | Execution-policy boundary, not an enabled host dependency. | The adapter rejects unsupported execveat flags rather than treating an X_OK check as equivalent. |

Version references: [pidfd_open flags](https://man7.org/linux/man-pages/man2/pidfd_open.2.html),
[Linux 6.0 DMA-BUF ABI](https://github.com/torvalds/linux/blob/v6.0/include/uapi/linux/dma-buf.h),
[Linux 6.6 seccomp ABI](https://github.com/torvalds/linux/blob/v6.6/include/uapi/linux/seccomp.h),
[Linux 6.5 socket options](https://github.com/torvalds/linux/blob/v6.5/include/uapi/asm-generic/socket.h),
[chmod flags](https://man7.org/linux/man-pages/man2/chmod.2.html),
[statx masks](https://man7.org/linux/man-pages/man2/statx.2.html),
[Linux 6.11 proc API](https://www.kernel.org/doc/html/v6.11/filesystems/proc.html),
[Linux 6.3 memfd ABI](https://github.com/torvalds/linux/blob/v6.3/include/uapi/linux/memfd.h),
and [Linux 6.14 exec flags](https://github.com/torvalds/linux/blob/v6.14/include/uapi/linux/fcntl.h).

## Validation Limits

Android device coverage includes MagicDesk User and Shell (UID 2000) on
RM11/NX809J, Linux 6.12.23, API 36, 4 KiB pages. Standalone native/runtime and package coverage additionally
includes Raspberry Pi 5, Debian 13, UID 1000 without capabilities and 16 KiB pages;
see [qualified hosts](tests/README.md#qualified-hosts) for the kernel and exact scope.

The [ARM64 VM checks](#arm64-kernel-vm-checks) boot the target kernel.
Capability profiles only mask operations on the running kernel.
Compare results by kernel
build, accelerator, page size, executor, storage, runtime and fixture hashes,
test name, timeout bounds and admitted entry modes. Distribution receipts
cover only the workload and configuration run. Results from different builds
do not establish a single suite pass. Neither VM execution nor a profile
qualifies Android firmware on the corresponding kernel or guest execution through an
API 34 APK.

On ARM64 ext4, a temporary regular-file `O_PATH` pin can emit `IN_OPEN`
and `IN_CLOSE_NOWRITE` on 5.4.0-216. In separate controls 5.15.30 also
reports these events when pinning a directory or reopening a file through
`/proc/self/fd` with `O_PATH`. The same operations on 5.10.223 and Ubuntu
5.15.225 produce no such events.
[Watch registration](watches.md#namespace-events) uses the resolved
logical inode without a temporary pin. A private probe selects the regular-file
open path when local subscribers request these events. The same probe lets an
eligible native-mount data open avoid a temporary final `O_PATH` pin; its
opened FD is checked against the selected dentry. The
[native name checks](tests/filesystem-workflows.md#native-names-and-publication)
on 5.15.30 show extra directory events during intermediate lookups and an
extra close after successful creation. A pass on a different 5.15 build
does not cover this limitation. Masking newer operations does not reproduce
the host filesystem's notification semantics.

`shroot --probe` runs the supervisor and bootstrap as the selected executor.
It checks a self pidfd with signal 0, child subreaper setup, effective execute
access to `/proc/self/exe`, an RW-to-RX mapping, ptrace and seccomp notification
dispatch. The [access check](#host-opens-and-filter-admission) need not issue
native `faccessat2`. A mapped request lease exercises the private-table helper:
clone, inherited-FD removal, channel publication, capture of `/proc/thread-self`,
descriptor export and helper reaping. The application receiver verifies that
the FD is a directory with `FD_CLOEXEC` and closes it before reporting readiness.

A mandatory failure rejects the probe for that executor. Success checks this
handoff, not all FD producers, store operations, workloads, graphics or Lazy
paths. The probe does not initialize the filesystem worker or gate independent
shell services.

### Host Kernel Profiles

Fixture builds (`SHROOT_BUILD_TESTS=ON`) support `linux-5.4`, `linux-5.10` and `linux-5.15` through
`tests/kernel_profile.c`. Release builds contain neither the
profile implementation nor the supervisor startup hooks. The profile does not
change the storage format, APK requirements, guest uname or selected executor.

The supervisor consumes the test selection before forking the guest, then
installs a seccomp filter only in its parent branch, before starting host worker
threads. All those native owners inherit the ceiling. The guest inherits neither
this filter nor its `no_new_privs`; lazy SVC, emulated operations, application
filters and guest credential transitions retain their ordinary admission paths.
Applying an ERRNO filter around the whole Shroot command would instead outrank
guest TRACE/USER_NOTIF and invalidate that test.

IPC and filesystem custody fixtures use the same host-only admission point to
deny `pidfd_getfd` for their selected descriptors. This exercises private
capture and channel admission without changing guest dumpability, filters or
`no_new_privs`, and composes with each ceiling. Release helpers contain
neither this fault selector nor its filter.

The ARM64 syscall ceiling starts at 436 for `linux-5.4`, [441 for
`linux-5.10`](https://github.com/torvalds/linux/blob/v5.10/include/uapi/asm-generic/unistd.h#L804-L815)
and 449 for `linux-5.15`. Calls at or above the ceiling return `ENOSYS`.
The 5.4 profile rejects the entire ADDFD ioctl and the newer write-direction
ID_VALID encoding. The 5.10 profile keeps plain `close_range` and `UNSHARE`,
but rejects `CLOEXEC` on the host. A syscall filter cannot inspect a pointed-to
payload. The test supervisor therefore rejects only `SECCOMP_ADDFD_FLAG_SEND`
at its typed ADDFD boundary, leaving plain ADDFD and SETFD to the host.
Admission checks the listener before and after applying those restrictions.
The runner checks the reported flag mask at probe time and on each launch.
The payload restriction does not follow a standalone `--host` exec. It does
not affect guest listener calls or simulate missing NOTIF_SEND `CONTINUE`.

All three profiles selectively mask PIDFD_THREAD, notification synchronous wake, newer notification
flags, DMA-BUF fence export/import, pidfd namespace ioctls, PROCMAP_QUERY,
executable/non-executable memfd flags, AT_EXECVE_CHECK and socket pidfd options.
The table supplies each interface's expected errno, not a generic permission
denial. Baseline pidfd_open, memfd, socket options and ordinary ioctl remain
available. The syscall ceiling follows the
[5.15 ARM64/generic syscall table](https://github.com/torvalds/linux/blob/v5.15/include/uapi/asm-generic/unistd.h).

Profile admission checks the actual selectors in a disposable child using
distinct probe-only error values, so existing host errors cannot masquerade as
a working filter. The probe carries the selected syscall number in an unused
`getppid` argument and reuses the filter's argument predicates and error paths;
it never executes a new syscall which inherited Android seccomp could kill.
Each supervised launch installs the real syscall-number filter, checks baseline
operations and emits `SHROOT_KERNEL_PROFILE` with the real host kernel. Test runners
retain this evidence separately from guest output and reject missing admission.
The probe-only errors never enter a supervised workload.

`kernel_profile.py` owns runner selection, launch arguments and receipt validation.
`--kernel-profile` is available on the resources, watches, systemd,
OCI services and render runners. Other runners using `test_oci_services.Suite`
can select it with `SHROOT_TEST_KERNEL_PROFILE=linux-5.15`. They require an
explicit fixture build; installed APK helpers are not silently substituted.
Native controls and standalone component tests remain unmodified unless
explicitly run with `kernel_baseline --host NATIVE-FIXTURE`.

This is a host capability ceiling, not a kernel emulator. Existing syscall
semantics, pidfs identity, statx result masks, scheduling, SELinux and guest-native
passthrough still come from the actual kernel. It does not certify a real
device or emulate every newer flag. Structured-result behavior needs focused
owner tests rather than a blanket syscall denial. Add newly owned dependencies
to the inventory and extend this profile or their focused tests as appropriate.
Profile timings include the test filter and measure fallback costs on the actual
host, not predicted performance on an older kernel.

`test_resources.py --case kernel-baseline` compares native capabilities and this
profile, with both Base and lazy SVC. It executes the resource model plus
production private-thread proc capture and mapped descriptor/data/import
workflows. Exact-task handle cases include
ordinary/nondumpable tasks, independent non-leader file tables, retained handle
copies and dead-task observation after reaping. The resource model checks
restricted proc roots belonging to live non-leaders and copies of those roots.
Fallback proc handles are opened once and inspected on demand, not periodically.
Read capture also covers non-leader inotify IO and a native stream reusing a
watch-selected descriptor, with lazy SVC enabled and disabled. Missing capture
support selects the existing task-affine path; genuine descriptor errors remain
errors. Ordinary native IO does not gain a new interception path.
The guest contract checks fchmodat2, pidfd namespace handles, ordinary versus
unique statx mount IDs, independent no_new_privs across exec, removal of the test
environment variable, and measured lazy SVC completions. The optional render
fixture checks that missing host fences leave discovery absent for a bridge-only
profile, while the completion-owned recipe admits real DMA-BUF allocations.
Neither result blocks unrelated guest startup.

The Alpine/Debian [distribution profile matrix](tests/validation-matrix.md#linux-515-capability-profile)
records init, containers, graphics, browsers and editor coverage separately from
real-kernel acceptance. Focused epoll admission tests combine shared FD tables,
different filter groups, queued file/mapping/metadata/IPC operations and
already-cancelled syscall entries. Protected proc exports exercise exact open
flags and full-table behavior in Base and lazy SVC. Mount graph tests retain
proc visibility and PSI policy across exec peers and publisher exit.

`test_capabilities.c` injects missing pidfd, ptrace, seccomp, close_range,
private clone and ADDFD operations, plus `EINVAL` and `EACCES` for ADDFD.
The probe must work without `pidfd_getfd`, `faccessat2`, `close_range` or
ADDFD, but still reject mandatory failures and permission denials. It checks
independent shell execution separately from guest admission.

### Optional Probe Coverage

`test_resources.py --case pidfd-table` is a separate 6.9+ feasibility check,
not part of the baseline suite or production adapter. Sixteen cases cover
same-group private-table getfd with ordinary/nondumpable tasks, zero to three
available result slots, shared file offset, O_PATH, helper filter death and
pipe EOF. Its fixture-owned pidfd consumes an infrastructure slot. This does
not establish descriptor publication, interruption or cancellation semantics
for production ancillary IO.

The audit covers owned runtime syscall dispatch, raw/assembly calls, pidfd and
ptrace flags, seccomp ioctls, proc observation and metadata operations. Recognizing
a guest syscall is not the same as requiring the host implementation: worker-owned
chmod handles logical objects, native attachments and borrowed proc-FD targets without fchmodat2, whereas
direct passthrough preserves the host error. It does not certify arbitrary guest
libraries or replace execution on physical devices running 5.4, 5.10 or 5.15.

`test_resources.py --case fd-messages` includes an optional exact Unix-socket
diagnostic probe. The request and inode/cookie validation are already present in
[Linux 5.15](https://github.com/torvalds/linux/blob/v5.15/net/unix/diag.c#L243-L305),
but the tested shell policy returns EACCES. This probe is not a runtime dependency;
denial remains unknown liveness, never permission to discard provenance. The
separate queued-pipe lifetime candidate uses baseline pipe/socket and poll/epoll
operations and does not depend on socket diagnostics.

The [entry/runtime fixtures](tests/cooperative-entry.md) exercise
the production shared-memory channel, FD publication and cancellation owners.
They add no post-5.4 dependency or separate transport implementation.
An ordinary proc FD link is not a generic descriptor-transfer mechanism.

### Signal And Checkpoint Coverage

For ordinary deferred standard signals, `signal_delivery.c` uses `tkill`
with the retained signal's own number and restores its metadata at a real
ptrace delivery stop. Chained stops remain inside kernel signal processing,
preserving native EINTR/SA_RESTART and exactly-once IO.

Job-control signals retained under a temporary mask stay in the kernel
queue. For an already deferred job-control stop, the owner instead borrows
another signal number to avoid repeating generation-time STOP/CONT effects.
It scans the task's private pending queue with `PTRACE_PEEKSIGINFO` and
prefers an unused SIGURG, SIGWINCH or SIGCHLD. If an application signal
wins the race to that number, the owner requeues it blocked and switches
carriers when a spare exists; otherwise it retains the observed signal for
later delivery. `test_signal_delivery` covers occupied preferred numbers
and a competing private SIGURG. Realtime signals retain kernel queue order.
Fixtures cover sigwait/signalfd, ignored/blocked SIGTRAP, original metadata,
private/shared pending signals, altstack, interrupted calls, group stops and
RLIMIT_SIGPENDING exhaustion. The kernel can lose metadata under exhaustion;
the runtime does not claim otherwise.
Recovery readers share a snapshot of one signal-delivery stop, never across
resumes or register changes. Instruction inspection reuses the address-space
owner's retained proc memory descriptor when direct reads are denied; absent
authority retains task-affine reading. Neither path caches executable bytes or
changes dumpability. Mask queries and updates retain kernel pointer validation
and error/commit ordering. With logical SIGSYS blocked they lend the kernel that
bit after seccomp admission; the owned syscall-exit stop publishes the logical
result and removes the native bit before any application instruction or handler
executes. Pure queries with no mask translation need no exit stop.
This shares the native sigreturn exit owner and adds no kernel
dependency or ordinary-IO interception.
Signal-frame construction uses the same bounded mask loan outside atomic waits;
its commit stop restores the native handler mask without copying the frame or
changing application registers. Temporary waits retain their kernel saved-mask
restoration and the fault-aware frame adapter.

`task_checkpoint` owns exact bootstrap SVC sites and emits an internal typed
event. Unfiltered service markers and exact-image helper gates admitted by every
installed filter use selective seccomp TRACE. Other filtered domains scope
PTRACE_SYSEMU to lent bootstrap execution. The policy owner caches the chain's
exact gate identity independently of portable lazy-entry compatibility; neither
exec nor a partially bound filter chain can inherit this exemption. SYSEMU skips
only registered markers before filter evaluation. Ordinary calls in that scope
re-enter natively with their original IP and arguments and remain subject to
seccomp. A synthetic PTRACE_INTERRUPT exposes the real x7 before publishing a
marker, because ARM64 syscall stops borrow that register. Application handlers
and guest debugger execution never inherit this service scope.
Group stops retain the current task-call/checkpoint owner through PTRACE_LISTEN;
they are neither completion nor failure of the injected operation. If STOP
consumes a pending checkpoint interrupt, its continuation rearms that interrupt
before leaving the marker. A private helper whose first stop precedes its birth
publication follows the same job-control lifetime and waits for CONT.
These paths use baseline ptrace operations, without extra ordinary-call probes.
The C-reply classifiers in `adapter_buffer.h`, `fs_buffer.h` and `fd_client.h`
admit entry-only completion for buffer acquisition, metadata/identity queries,
descriptor queries, completed descriptor exchanges and IPC payload preparation/copy.
Their C ABI does not
retain x7; x0/x1 results remain intact. FINISH, full-context operations and
task-call injection still require the post-syscall interrupt. Checkpoint fixtures
cover both return registers, TRACE/SYSEMU, dumpability and blocked SIGTRAP
for both forms. Supervisor-state covers clone/fork/vfork stops already consumed
before a cold barrier begins, including exact event and rusage replay.
The shared C-facing assembly gates explicitly supply gettid as the skipped
number. An inherited x8=-1 would overwrite x0 before tracing even on 5.15;
saving registers after that stop cannot recover the argument. Gate entry and
marker addresses are published separately. The production-gate fixture checks
invalid incoming x8, positive/negative x0, protected tasks and strict filters;
the live memfd poll/epoll/mmap sequence covers adapter cleanup after native IO.
Register-copy and native-completion markers use the same fixed number, with
separate native-return and marker addresses. Native waits and execution-state
calls can therefore precede the IP checks in the base filter without consuming
a completion as an ordinary syscall. Mixed epoll retirement validates a captured
FD generation before retiring a borrowed slot; only an uninterrupted table turn
can refresh that generation after its own close. Shared-table replacement and
filtered/unfiltered native-wait fixtures cover these paths.

ARM64 PTRACE_SYSEMU and its pre-seccomp ordering exist in Android common 5.15;
PTRACE_INTERRUPT/SEIZE and GET_SYSCALL_INFO predate the 5.4 minimum.
The guest-only startup private-helper probe exercises
the restricted owner; rejection is a native runtime failure, never a reason to
disable an unrelated host service or silently fall back to signal-forcing BRKs.
UID-2000 device coverage is Linux 6.12 on 4 KiB pages. The shared checkpoint
controls also pass on Raspberry Pi 5 with Linux 6.18 and 16 KiB pages.
These results do not qualify physical devices on 5.4, 5.10 or 5.15.
Strict IP/number KILL, TSYNC, protected
tasks, full register payloads, clone/exec, cancellation and actual GDB/strace
workflows have focused fixtures.

Channel registration uses the existing `gettid` USER_NOTIF gate instead of BRK,
preserving blocked SIGTRAP and its handler. A per-image hint revokes fresh
registration before application filters, including TSYNC and inherited policy
after exec; it adds no per-call syscall. Existing channels retain per-task
eligibility. The shared-memory and cooperative fixtures cover this admission.
The guest's existing filter preflight owns the local hint write; image startup
receives inherited policy through its register handshake. Protected forks do
not require PTRACE_POKEDATA or a retained writable memory descriptor for this
step. The direct and managed `fs-export` fixtures cover this boundary.

The filesystem-signal suite checks SIGTRAP disposition with ignored, blocked,
seccomp and protected variants. Actual guest
debugger single-step remains native; terminal BRKs after impossible bootstrap
or exit returns are not normal protocol markers. A separate invalid-pointer
limitation remains: fallback userspace LDR/STR faults can reset ignored/blocked
SIGSEGV before the tracer receives the fault. The checkpoint fixture retains
explicit negative controls against native EFAULT behavior; replacing completion
markers is not a fix for faulting memory access.

### Lazy SVC And Publication Coverage

The default [lazy-entry owner](tests/svc-rewriting.md)
(`SHROOT_MACHINE_ENTRY=0` selects Base) uses no hardware-breakpoint experiment. `svc_runtime.c` prepares private frames and nearby RX pools;
`svc_registry.c` publishes a single SVC replacement through baseline
PTRACE_POKETEXT after actual syscall execution. It requires HWCAP_ATOMICS,
4/16/64 KiB-aligned frame/guard layout, MAP_FIXED_NOREPLACE (4.17) and firmware permission
for private executable memory. Resource/preparation failure leaves Base entry
available. Android has 4 KiB coverage; native runtime and stock Alpine/Debian
launches also exercise 16 KiB pages on Raspberry Pi 5. Publication does not borrow
hardware breakpoints or stop peer threads; no extra filter is installed per
pool or exec.

`svc_registry` stages unreachable gate code with one write through the address
space owner's retained `/proc/PID/mem` descriptor, without reopening it per site,
falling back to word-sized ptrace writes if the firmware denies that access.
The original SVC is still published separately through the existing word
writer, only after the complete gate is written. Partial staging is never
published. Linux 5.15 already routes [proc memory writes](https://github.com/torvalds/linux/blob/v5.15/fs/proc/base.c)
through remote-page access and [ARM64 executable-page cache maintenance](https://github.com/torvalds/linux/blob/v5.15/arch/arm64/mm/flush.c).
This adds no newer-kernel requirement. `test_svc_patch` covers RX staging and
borrowed-FD lifetime and the denied-access fallback; the runtime SVC suite covers execution, signals,
fork and protection transitions.

Private untracked memory admission uses ordinary `munmap`, `mprotect`, anonymous
private `MAP_FIXED` and nonfixed `mremap`, plus shared atomic
state, with no new host primitive. `interception_memory` owns the excluded
ranges and revokes admission on sharing/exposure; only the resident SVC driver
may use the native effect, under its existing deferred-signal contract.
Tracked/shared ranges and unsupported admission retain the ordered supervisor
path. `test_interception_buffers` checks range publication and revocation;
`test_svc_patch.py` checks accelerated completion, page rounding, invalid
addresses, resize/content preservation, forced kernel relocation, file-backed
fallback, signal reentry and filter denial. Remapping accepts only flags zero
or baseline `MREMAP_MAYMOVE`; fixed destinations and cloning keep the observed
path.

`svc_machine.c` uses the existing seccomp TRACE/USER_NOTIF routing and baseline
register/siginfo APIs to recover logical contexts. Deferred standard and realtime
signals use the same `signal_delivery` owner as shielded Base operations. Realtime
signals use rt_tgsigqueueinfo (2.6.31) with supervisor-authenticated carriers and
restored original siginfo to preserve FIFO against later kernel arrivals.
Carrier identity survives a queue handoff to the leader during exec; deterministic
tests also cover repeated custody of the oldest event before delivery.
A caller-owned getuid checkpoint handles pending signals; its syscall must exit
before delivery installs the recovered guest registers. It is not a service
SIGTRAP. This mechanism adds no post-5.4 dependency.
Cold cooperative controls can also use `rt_tgsigqueueinfo` (2.6.31), directed
only at the native supervisor, with `signalfd4` (2.6.27) for bounded consumption.
`entry_wakeup` owns this optional endpoint; `namespace_broker` validates its
task hints. Guest signal state is unchanged. Failed endpoint creation restores
native mask/disposition; unavailable service admission and failed sends retain
the existing notification transport. The broker fixture covers rollback,
queued identities, duplicate/stale hints, dead targets and queue exhaustion.
The descriptor view uses baseline `fcntl`, regular-file `lseek`/`FIONREAD`, and
the existing admitted native-effect gates. It is issued under the exclusive file-table turn and revoked by
task stops, ordinary notifications, new requests and borrowed execution. The
resident private frame retains signals through the call; the explicit entry API
and shared tables keep ordinary admission. `test_cooperative_runtime.py` checks
repeated relative seeks, live size/status queries, invalid offsets and pointers,
directory cursors, pipe replacement, CLONE_FILES replacement, asynchronous
signals and seccomp revocation. Typed immutable ioctl values use the same
provider schema and protected copy path in Base and resident execution.

The integrated cooperative suite, stock Go with and without seccomp, glibc
signal/churn fixtures and deterministic instruction-boundary fixture cover it.
Application filters fence admission before publication. Eligible calls then
evaluate a read-only policy view; original-site fallback retains other actions.
The views use the existing sealed memfd/private-table mapping owner and add no
post-5.4 dependency. Passing fallback tests alone does not prove acceleration;
the policy-cost and SVC filter fixtures separately assert direct completions.

Interrupted native aliases use baseline PTRACE_INTERRUPT at a signal-delivery
stop. `svc_machine` translates the continuation only after ARM64 `do_signal`
has made its restart/EINTR decision and constructed the signal frame, before
the handler executes. Early PC replacement would bypass the kernel's restart-PC
comparison, including on [Linux 5.15](https://github.com/torvalds/linux/blob/v5.15/arch/arm64/kernel/signal.c#L849-L917).
`test_svc_machine_signal` covers read/futex restart classes, SA_RESTART,
altstack, filters, ignored/suppressed delivery, longjmp, a concurrent entry
drain and a native alias returning without signal delivery. Known unfiltered
aliases keep their resident return branch instead of another SETREGSET; filter
barriers also reconcile a quiet return at the next ordinary guest boundary.
Stock glibc/musl signal storms and real document-portal shutdown exercise
the integrated owner. Device coverage here is limited to Linux 6.12/4 KiB.
Launch mode is independent of inherited `no_new_privs`. A reported filter is
a supported launch environment on either platform; it is not evidence that
a native operation is permitted. After guest policy admission, published
scalar identities need no host syscall. Required native operations retain
their host errors.
An unreadable mode retains restricted admission. Guest mode and filter count
describe only the current guest's chain, including after a nested launch.
They do not identify the launcher or authorize optional native probes.
`test_native_suite.py` checks both no_new_privs alone and inherited denials.
`test_capabilities` verifies denied required syscalls
produce admission errors instead of falling through a rejected marker.

Bootstrap supplies both exact program/interpreter FDs in one admission before
closing them. `interception_memory` validates each identity against the same
`/proc/PID/maps` observation and retains one backing per file across its private
segments, including initially inaccessible ones; shared mappings are excluded.
Initial ELF text therefore uses the
same retained-file repair as intercepted mmap when a later NONE/R to RX change
is denied after ptrace COW. No pathname reopen, new kernel operation or weakened
protection is required. The native/Base/machine mapping fixture covers repeated
restoration and fork inheritance.

Application filter installation revokes and drains resident machine entries
before the original syscall commits, including TSYNC. Already admitted native
waits remain runnable; publication does not stop peers. Failure to drain within
the bound returns EBUSY without applying the filter; acceleration stays revoked.
Guest dumpability is mm-scoped userspace policy in `process_access`, independently
of the executor. Its transitions need no native prctl, text restoration or
peer-stop barrier. Both interfaces are within the 5.4 baseline. Common policy
fixtures cover fork/exec, shared state, guest-filter denial and foreign inspection.
Arbitrary externally mutable backing and untested architectures remain outside
this coverage. Entry admission falls back to Base.

The deterministic instruction-boundary fixture alone uses `svc_text.c` to
prepare its single branch before forking. The writable view is removed and
the memfd is sealed against writes before RX mapping. It uses operations
available by 5.4, with explicit failure
when the firmware denies preparation. This is test scaffolding, not the
production loader, a global permission workaround or a startup prerequisite.
