# Namespace Providers

[Native architecture](architecture.md) | [Resource model](process-resources.md)

UTS, IPC, PID/proc, logical filesystems, terminals and cgroups. These userspace contracts do not grant host kernel namespace authority.

- [UTS And IPC Ownership](#uts-and-ipc-ownership)
- [Poll And Epoll](#poll-and-epoll)
- [SysV IPC And User Namespaces](#sysv-ipc-and-user-namespaces)
- [PID and Proc Views](#pid-and-proc-views)
- [USB Device Provider](#usb-device-provider)
- [Logical Filesystems](#logical-filesystems)
- [Limited Mqueue Mounts](#limited-mqueue-mounts)
- [Private Terminal Views](#private-terminal-views)
- [Cgroups](#cgroups)

## UTS And IPC Ownership

`uts_namespace` owns the guest hostname and domain name. `--hostname` initializes
that owner once; fork and exec retain it. `uname`, `sethostname` and
`setdomainname` use the same owner, including nondumpable callers through the
shared adapter-buffer lease. Mutations require CAP_SYS_ADMIN in the owner's user
namespace. Android's hostname and domain name are not modified. The hostname,
domainname, ostype, osrelease and version proc sysctls use typed control files.
Each IO selects the caller's current UTS owner, including an FD inherited before
unshare. Sysctl DAC uses canonical global IDs; namespace CAP_SYS_ADMIN does not
override that check. Hostname and domainname support partial reads. A write
at a valid offset keeps the current prefix and replaces the suffix as one
update, including when another descriptor writes concurrently. The other
fields are read-only.
The same sysctl provider exposes the read-only UID/GID overflow values used by
namespace consumers; it does not read Android's global sysctl as guest policy.

UTS providers retain a `control_event` generation source with an independent
cursor for each open. Dup references share consumption; namespace copies share
the notification sources while retaining distinct names. Reading does not
acknowledge a change: provider readiness does, following
[Linux proc_sys_poll](https://github.com/torvalds/linux/blob/v5.15/fs/proc/proc_sysctl.c#L580-L625).
Wake eventfds are allocated only when observed. Publication, acknowledgement
and subscriber retirement use one source lock; pending generations coalesce
without per-event allocation. Sysctl placements and unopened provider prototypes
have no carrier FD. Concurrent captures of one open publish a single sealed
carrier, while independent opens retain different carrier identities.

### Poll And Epoll

`control_epoll` is a typed open-description authority and virtual-interest
collector used by selected guest queues. Existing file tables, duplication, copied/shared tables and queued
local message vectors retain that same authority; it has no parallel alias
registry and retains no duplicate of the application's native epoll descriptor.
Its constructor allocates metadata only. The first successful virtual ADD
publishes its wake transport, whose descriptor remains stable through an empty
interest set until final authority release. Failed cold admission releases the
unpublished transport. The owner keys registrations by
retained open-description identity plus registering FD. Native kernel epoll
registrations and application event data remain untouched, including equal data
values. Virtual events are collected into a separate result slice through a
bounded ready queue. Level, edge and one-shot interests share provider readiness.
Exclusive ADD applies the kernel's source-wakeup policy; invalid event masks and
MOD of an exclusive interest return `EINVAL`, and DEL permits a fresh ADD.
For layered TCP/FIFO readiness, `control_subscription` owns an independent kernel
registration on a cold-captured original descriptor, not on the internal epoll
transport. It retains no data FD and revalidates the provider after each wake.
FIFO poll callers can share a wake source, but each epoll interest maintains
its own edge history across delivery faults and retries. TCP handshake
completion has a separate notification gate. Native queues do not allocate
this subscription or capture an extra FD.
Task-affine sources use the same flag validation and registration lifetime;
their native registration executes in the caller and retains `EPOLLEXCLUSIVE`,
while logical readiness is evaluated in that caller's signal domain.
A queue received without an authority, or committed to native-only operation
by export, delegates task-source registration to the kernel. Its native
signalfd readiness, aliases and kernel errors remain usable; it cannot acquire
a separate logical-signal supplement. A cold locally owned queue is different:
registration reserves that supplement even when the current signal mask does
not select SIGSYS, because an alias can change the mask later.
When the output cannot hold all ready events, successive waits rotate the
first source among provider, native and task queues. Within the task queue
native and logical events take turns. Only a successful copy advances the
selected registrations or commits their edge and one-shot state. Observing
an object's lifetime needs no wake FD until a kernel wait watches it.
As with Linux, exclusive notification means one or more observers, not an exact
one-worker scheduling guarantee. Suspend-inhibiting `EPOLLWAKEUP` remains unsupported.
The enclosing descriptor custodian supplies confirmed OFD retirement, including
aliases and queued transfers. Registration references alone cannot determine it.
Cross-owner admission installs the selected queue's filters before activating
virtual interests. It releases unrelated file tables after capturing aliases;
later descriptor transfers admit the reserved selectors through their ordinary
publication owner. Only tables containing existing aliases remain held through
selector installation. No file-table turn spans a blocking readiness wait.
An owner may borrow a receiver awaiting queued FD publication: the operation's
completed result stays retained across notification cancellation. The worker
announces this admission change through its existing completion event source,
so a table owner never waits for delivery that requires its own turn to finish.

Blocking epoll and selected FIFO poll/select reuse the task-affine native-wait
owner, including signal delivery and cancellation. Shared-table epoll captures
the exact queue and borrows a caller descriptor for the wait; native readiness
is still evaluated in the calling task. A provider helper observes only virtual
wake descriptors and starts only when such a transport exists. Cold virtual
admission interrupts already-blocked waits on that exact queue, preserving their
original deadlines and temporary masks. Pure native queues need no helper or
wake descriptor. The kernel writes their results directly to the application,
preserving output-fault and one-shot consumption semantics. Task-dependent
targets under restricted host access use a separate native epoll queue, with
caller-side token translation and logical readiness. Its nonblocking publication
retains the address-space turn until copying completes; logical ET/ONESHOT state
commits only on acknowledgement. Blocking waits release that turn and shared
transport capacity. These registrations follow the target's sighand wait domain,
not a supervisor-side poll of another task's signals.
In mixed queues the kernel still writes native events directly to the caller.
Provider events commit edge and one-shot delivery only for complete output
records. A fault after a nonempty prefix returns its length; undelivered
registrations remain eligible if still ready. A concurrent MOD or DEL
invalidates the old offer without changing its replacement.

Zero-time native epoll probes retain kernel handling. Lazy entry can complete an
infinite unmasked wait with an immediate filtered probe; an empty result enters
owned blocking admission. Base retains supervisor stops for blocking epoll,
including an immediate-result probe where arguments and filter policy permit.
Poll vectors borrow contiguous slots from the existing mapped-buffer pool.
An interrupted caller-context wait collects already-ready virtual events before
returning EINTR. Collected events are delivered once; if none exist, signal
delivery retains the kernel-owned temporary mask without a ptrace mask rewrite.
Mixed poll and select preserve consumed virtual events across the native
probe. A pending logical signal prevents sleeping, not the zero-time probe:
the same call reports every ready descriptor in the vector. The
nofile check runs during existing buffer admission, outside the application's
seccomp domain: an internal prlimit must not invoke a guest SIGSYS handler
inside an unfinished poll adapter. The supervisor queries the current real
limit, falling back to native proc limits when cross-task prlimit is denied;
the limit is not cached and application prlimit calls retain their own filter.
The [FIFO contract](fifos.md) covers initial hangup suppression and transfer.

### SysV IPC And User Namespaces

`ipc_namespace` independently owns lazy SysV semaphore/message and shared-memory
authorities. The initial namespace is store-scoped across launches; NEWIPC has a
fresh identity with separate keys and object lookup. Namespace destruction
retires its unremoved objects. A forked task shares the selected namespace;
NEWIPC and CLONE_SYSVSEM cannot be combined in clone. Unshare separates undo
ownership and releases old adjustments against the old authority.

Shared-memory mappings retain the authority that admitted them, independently of
the task's current IPC namespace. Unshare does not detach those mappings. Fork,
partial unmap, shmdt and address-space retirement account against each mapping's
original authority. Fork and exit batch database updates per authority, not per
mapping. No mapping copy or extra data path is introduced. See
[shared memory](shared-memory.md#system-v) for attachment and locking semantics.

Namespace candidates are prepared before clone/unshare executes. A confirmed
kernel birth/exit event publishes them; failure retires only the candidates.
UTS and IPC owners retain their user-namespace authority. Internal identities
and IPC metadata use canonical IDs; ABI reads translate them into the caller's
view. `CLONE_NEWUSER` prepares a nested owner with immutable UID/GID maps,
irreversible setgroups denial and scoped capabilities. UID/GID map files retain
their target and opening credentials; write validates synchronously, including
parent authority and CAP_SETFCAP for mapping parent UID zero. Stat, ownership,
ACL, SysV and Unix peer/message credential boundaries translate canonical IDs.
Inherited mounts retain placement and readonly locks in a less privileged owner.

`user_namespace` owns per-creator namespace counts across the complete ancestor
chain. Creation reserves all charges atomically; failure rolls them back, and
final namespace release returns them, including references retained by namespace
FDs, mounts and sysctl files. `/proc/sys/user/max_user_namespaces` selects the
caller's user namespace at open. `user_sysctl` retains that owner and checks
`CAP_SYS_RESOURCE` there on both open and write; an inherited ancestor FD cannot
be used to evade authority. Lowering a limit does not destroy existing namespaces,
but further creation fails with `ENOSPC`. Ordinary filesystem IO does not inspect
these counters. Read-only imported policy pages do not acquire independent quota
charges or grant namespace creation authority.
If a native fast wait reaps after exit-time registry collection, quota admission
rechecks retired tasks only on `ENOSPC`. The existing PID-observation barrier
protects in-flight wait translations. Ordinary creation and native waits gain no
periodic scans or extra completion interception.

The proc provider publishes writable launch-local inotify limits under
`/proc/sys/fs/inotify`. Instance and watch quotas share `user_namespace`'s
per-canonical-UID accounting and ancestor-creator charging, across filesystem
workers. Each descriptor retains its original account through credential changes
and descriptor transfers. Registration failure, removal, one-shot retirement and
last close release their charges. The default limits are 128 instances and 8192
watches per UID; lowering either limit affects new admissions, not live objects.
Queue capacity (default 16384 events) is captured when an instance is created;
zero capacity emits overflow notifications. The three limits accept the same
unsigned decimal syntax for scalar and vectored writes; a rejected value
leaves the limit unchanged. Global-root DAC protects sysctl
writes, independently of UTS/mount namespaces. Neither ordinary file IO nor
event delivery takes the quota lock. Host resource exhaustion remains an error.

Proc control files share descriptor ownership, offsets, copying and cancellation
through `proc_file`. Their lazy selector is armed only in tables receiving those
objects. Local SCM_RIGHTS custody retains the same live object, including a
nondumpable receiver; queue discard releases it through worker-owned pipe EOF
observation. Cross-supervisor control-file transfer returns EXDEV, and an
unframed native peer is rejected before transfer. Ordinary filesystem origins
continue to use portable capsules that survive their publishing supervisor.
Exporting a graph does not prevent its owner from subsequently adding local
typed mounts. Such a change publishes an explicit unavailable revision:
foreign views return `EOPNOTSUPP` rather than traverse stale topology or a
provider's physical carrier. Local operations continue. Removing those providers
and publishing a complete portable graph restores foreign synchronization with
the same surviving mount identities. This is an explicit transport limitation,
not cross-supervisor support for private providers.
Selector collisions and the pre-sandbox all-FD selector preserve the original
syscall owner: ordinary `lseek`, `getdents64` and `fstatfs` return to the filesystem
adapter rather than bypassing directory cursors or mount metadata. Native data
IO remains native when no typed provider owns it.

User, mount, PID, UTS, IPC, network and cgroup namespace descriptors retain typed resource ownership,
not a process number or an Android proc-directory handle. Stat/statfs, readlink,
dup/reopen, `NS_GET_NSTYPE`, `NS_GET_OWNER_UID`, `NS_GET_USERNS` and `NS_GET_PARENT`
use that identity. Related user namespaces must lie within the caller's user
namespace; the initial user namespace has no parent. Related-FD publication
uses the same ordered descriptor installation as ordinary proc control files.
Proc opens, reopens and namespace ioctls use typed adapter checkpoints, not
private guest `prctl` calls. Managed launches adopt their prepared descriptors
through the ordinary file-result owner; direct-rootfs launches retain the same
SCM_RIGHTS publication used by network providers. Cancellation and receiving
file-table ownership remain common to both paths. Internal native PID/TID
queries also use a task-owned scalar checkpoint, so an application's filter
need not permit identity or path-discovery syscalls solely for the adapter.
Local SCM_RIGHTS keeps namespace owners alive after the creating task exits.
The namespace directory enumerates the implemented user/mount/UTS/IPC/pid/pid_for_children/net/cgroup entries,
independently of the host's CONFIG_USER_NS. Directory positions belong to a
retained open description; dup/fork share it and rejected output copying does
not advance it. A directory whose process has exited returns ENOENT, while
already opened namespace handles remain usable.
Namespace files support path and descriptor bind mounts through the same mount
engine. `control_file` supplies the typed namespace reference and placement;
the supervisor captures proc sources without installing a temporary guest FD.
Mounts retain unplaced providers, while opened files retain their exact mount
origin. Stat/statfs, related-namespace ioctls, proc-FD reopening and `setns`
preserve authority after owner exit, move or lazy detach. Recursive binds retain
providers; ordinary unmount rejects live opens. A namespace copy omits mounted
mount-namespace files and their descendants. Binding a reference to the same or
an older mount namespace returns EINVAL, preventing reference cycles. Cross-
supervisor graph export rejects these live providers rather than flattening them
into native carrier files. Other control-file kinds are not implicitly mountable.
Process directories retain native entries and expose exactly one `uid_map`,
`gid_map`, `setgroups` and `cgroup` entry each. Their inode identities match
both path and open-file metadata.
Enumeration builds a bounded lazy snapshot on that open description; ordinary
file IO and directory opens that are never enumerated do not allocate it.
Unmanaged host-process directories retain native handling.

`setns` selects these namespace kinds under the caller's file-table and FS
turns. User entry requires a single-threaded process with an unshared FS context;
reentry cannot replenish capabilities. Namespace-scoped authority is checked
before preparing a candidate. Mount entry resolves the selected namespace's
effective root and cwd on the filesystem worker, then publishes both with the
selected view. Failure discards the candidate. Old dirfds retain their original
view. IPC entry separates SEM_UNDO and releases adjustments against the old
authority. A pidfd plus a nonzero namespace mask selects a live task's resources
through the shared exact-descriptor capture path, including duplicated or
previously unannotated pidfds. Credentials and all selected namespaces form one
candidate: user entry is prepared first, subsequent checks use that authority,
and mount resolution completes before any part is published. Invalid masks,
dead targets or denied entry leave the caller unchanged. Time namespaces remain
unsupported. The same admission and rollback owners serve namespace FDs and
pidfds; ordinary filesystem IO does not participate.

## PID and Proc Views

`pid_namespace` owns nested number spaces and process/thread identities.
Each namespace indexes both visible numbers and native PIDs through the same
retained identity nodes. Publication adds the reverse link; reap removes that
exact node, so native PID reuse cannot retire a replacement identity. Translation
does not scan unrelated namespace entries. The shared namespaces fixture checks
nested visibility, hash collisions, zombies and repeated retirement.
The executor's native view is represented by NULL: ordinary launches allocate
no PID identity or PID-specific syscall filter. First namespace use installs a
thread-group filter through the existing adapter; inherited filters do not
change an ancestor's native PID view.

Clone reserves numbers before the kernel transition and publishes them at the
confirmed birth event without allocating. Failed clone retires its reservation.
For shared-memory clone, the stopped newborn publishes both parent- and child-TID
fields before either task returns to guest code. The parent remains event-parked
until publication or newborn death; it cannot rewrite a field after the kernel
has cleared it on child exit. Protected memory uses the existing task-affine
store adapter. Nonshared parent output stays with the parent. The same birth
boundary precedes guest-debugger notification.
Each task retains its TID identity, its TGID identity and the namespace selected
for future children. Unshare/setns only changes the last of these; the caller
does not move into its children's namespace. Entry is limited to the current
namespace and descendants, with user-namespace authority checks.

`CLONE_PARENT` may create a new PID namespace: the newborn is PID 1 there,
but remains waitable by the caller's parent in the ancestor namespace. The
calling namespace's PID 1 cannot create siblings. This restriction is checked
against the caller, not imposed on every `CLONE_PARENT | CLONE_NEWPID` request.

The kernel still owns process lifetime, process groups, sessions, signal queues
and child wait events. ABI translation covers PID/TID/PPID, parent-TID output,
wait4/waitid, signals, process groups, sessions, affinity/scheduling and selected
process-addressed operations. PID 1 uses an owned native child-subreaper to adopt
orphans. The guest-visible subreaper setting is independent of that requirement.
Admission fails explicitly if the required native operation is denied. The last
live thread of PID 1 closes the namespace and terminates its descendants;
another child cannot silently recreate PID 1 in that namespace.

Single-target signal delivery distinguishes invalid IDs from missing tasks.
Queued signals retain payload validation even if delivery is denied. A logical
send rechecks the recipient after reading the payload, not on the uninterrupted
direct path. Ordinary and debugger-assisted waits translate explicit groups
alike, including negative `wait4` selectors. Group waits use the live process
group, which may change after the debugger attaches.

`reboot` is admitted by the PID namespace owner with guest `CAP_SYS_BOOT`,
validated magic values and the four namespace commands. HALT/POWER_OFF end the
namespace with SIGINT status; RESTART/RESTART2 use SIGHUP, without automatically
starting another init. The supervisor terminates its owned init and reuses the
ordinary descendant teardown. No request reaches Android's reboot syscall;
the initial native PID view returns EPERM. The exit reason stays with the
retained PID identity for translated wait4/waitid, SIGCHLD, sigtimedwait and
selected signalfd reads, including protected output memory. Native-only wait4
consumers without the PID selector retain the host SIGKILL status; no global
wait4 or read interception is installed for that distinction.

PI futex commands are explicitly unavailable inside a logical PID
namespace: their userspace owner words contain guest TIDs, which cannot safely
be passed to the kernel's priority-inheritance state. This includes PI lock,
unlock, trylock and PI requeue variants. Acquisition and requeue return
EOPNOTSUPP; unlock returns ENOSYS for glibc's capability probe. Libc can reject
PI mutex creation with ENOTSUP, allowing applications to choose ordinary mutexes. Already initialized
PI mutexes do not become supported by entering a namespace. Native PID views
retain kernel PI behavior, including a parent which only selected a namespace
for future children. Ordinary futex waits, wakes and requeues are not trapped.

Init signal policy preserves caught and blocked signals while ignoring ordinary
default-action signals. Same-namespace SIGKILL/SIGSTOP cannot terminate init;
an ancestor can. Group delivery runs in the actual sender, preserving kernel
credentials and pending-signal behavior. Wait/signal output maps sender numbers
and known guest UIDs; arbitrary SI_QUEUE payloads are not reinterpreted as host
identities. Protected output uses the existing task-affine memory access.

`task_registry` owns live and retired task records. Exit releases filesystem,
file-table and namespace execution resources, retaining only credentials, PID
identity and cgroup membership in the existing record. Retired records cannot
authenticate new worker requests. Proc observation distinguishes a retired guest
from an external native process, including without a virtual PID namespace;
native fast paths must not substitute Android credentials or cgroups.
Retirement and reaping allocate no objects. A separate intrusive retired list
avoids scanning live tasks during collection. PID-number ownership itself does
not retain credentials or filesystem resources.

Signal group selection includes unreaped process leaders from that retired list,
with the same guest credential checks as live processes. Kernel delivery still
runs in the sender; an exited but unreaped process is not an absent PID. Positive
PID signals also retain those credential checks until reaping. The focused
namespace fixture compares the zombie/group lifecycle with a native control.

Reaping removes lookup visibility independently of open pidfds.
Automatically reaped children are collected only when no pending native wait
result still needs translation and the parent's pending SIGCHLD has been
observed. Collection is lifecycle-triggered, not polling. Pending child notices
retain immutable PID mappings, guest UID and namespace-exit reason independently
of process lookup visibility. Private and shared slots follow kernel coalescing;
same-group threads share the latter, exec retains them and fork starts empty.
Deferred delivery and debugger stops carry the same snapshot. Neither a pending
notice nor a debugger notification keeps the child addressable after reaping.
Debugger notifications do not reap a child's real-parent result.
Typed pidfds retain the process object through dup, fork and local SCM_RIGHTS;
they add no duplicate host descriptor. Signal checks and execution share the
file-table turn, so close/reuse cannot replace the checked target. Kernel
pidfd wait/poll semantics remain native. Nonleader exec retains the TGID and
publishes the former visible TID to the guest debugger before retiring it.

Unix connection and explicit-message credentials capture immutable TGID-number
snapshots using the same PID owner. They translate into the receiver's namespace
without consulting a potentially reused native PID. Unrelated namespaces see
zero; the native view keeps the actual PID. Native endpoints retain kernel
UID/GID checks. Tests cover connection/message snapshots after reaping and native
PID reuse, a threaded sender, inherited connections, and an external shell peer
with a nondumpable guest whose filter denies prctl.

A logical `proc` mount retains its selected PID namespace alongside mount
identity and policy. The filesystem walker resolves numeric process/thread
components, self and thread-self in that view. Enumeration filters native
entries and repacks names without assuming equal numeric widths. Native
directory cookies and the shared OFD turn retain seek and rejected-copy behavior.
The proc provider owns immutable `hidepid`, canonical exception GID and `subset`
options. Both mount APIs create it; bind and mount-namespace copies retain it.
`hidepid=1` keeps directory metadata but denies another process's contents;
`2` hides those directories, while `4` always requires inspection permission,
including for the exception group. `subset=pid` omits non-task root entries.
Traversal, directory reads and descriptor operations share the same policy.
An open task directory retains its mount and cursor, not the opener's right
to enumerate it. Each reader must qualify even for previously buffered entries.
A denied read leaves the shared position unchanged.
Inspection captures only group identity, credentials and retirement state from
the registry, without allocations or unrelated resource pins. It checks fs IDs,
namespace-scoped CAP_SYS_PTRACE and effective capability coverage. Unprivileged
live peers also pass the native proc IO READ_FSCREDS check; retired guest tasks
use their retained credentials without reusing a dead native PID. Unknown host
processes do not acquire guest credentials. Policy-free proc views skip these
checks, and native file-data IO is unchanged. Filesystem-option remounts fail
explicitly; per-mount bind flags retain their separate contract.

Provider trees capture the identities of their retained roots at creation and
import. Within one operation, lookup, mount-root recognition and anchor creation
can share the walk's physical metadata for the same pinned object. Guest-visible
attributes never replace that identity. A mount crossing or a provider refresh
that replaces the object requires a fresh observation. Directory paths remain
live across renames; no mutable pathname or guest permission is cached.
The same retained identities classify provider filesystem types without
repeated root stats. A provider also owns traversal of its native lower
descriptors: their physical proc paths cannot bypass its visibility policy.
Unowned native proc descriptors retain caller-side delegation.

Mounted proc admits optional PSI once, during provider creation, by opening and
reading `pressure/cpu`, `pressure/memory` and `pressure/io` under the real
executor identity. If any component is absent, disabled or access-denied,
lookup and enumeration both omit `pressure`. Other errors fail preparation;
no zero-valued statistics are fabricated. A readable interface retains native
host-wide samples, not invented guest-cgroup accounting. Bind, detached mount
and namespace copies retain the capability snapshot without syscall-path probes.
The initial unmounted host-proc passthrough retains native PSI access behavior.
`test_fs_context.c` covers complete/partial/denied/error admission, and
`test_proc_policy.py` checks both mount APIs, listing, lookup, bind and copy.

The proc provider retains native `uptime` and `stat` independently when Android
permits opening them. Otherwise read-only fallbacks sample `CLOCK_BOOTTIME`,
including suspend, and retain each sample for partial reads. `uptime` has no
host-wide CPU idle accounting; its second field is zero, not a measured idle
counter. Restricted `stat` supplies aggregate CPU user/system ticks from the
launch's existing cgroup accounting owner, without requiring a cgroup mount.
Its idle field is elapsed configured CPU capacity not charged to this launch, not Android
physical idle time; other CPU categories are zero and per-CPU, interrupt and
process counters are omitted. `btime` uses realtime and boot clocks. Task samples
share the existing 100 ms on-demand accounting cache and terminal-exit owner;
there is no periodic scan or additional syscall interception. Tasks gone before
accounting was first observed cannot contribute historical CPU usage.
Admission occurs once per proc view, not on file IO. The shared proc-exec fixture
checks CPU syntax, boot epoch and rewind through initial and nested proc mounts.

The read-only proc catalogue belongs to the guest, not the reading task.
`cgroups` reports live controller and hierarchy counts, independently of
the membership shown by `/proc/PID/cgroup`. `devices` describes
the guest driver families, and `cmdline` contains only a newline because a
userspace guest does not boot its own kernel. Android boot arguments must not
drive guest init policy. Both the initial proc view and explicit proc mounts
use this provider, with the same inode identity in enumeration/stat,
descriptor-relative opens, seek/pread and namespace ownership.
`subset=pid` hides these non-task entries. This does
not change `/proc/PID/cmdline`, which reports that process's arguments.

Status/stat use typed per-open snapshots with guest IDs, credentials and debugger
relationships; seeking to zero or starting a new read at offset zero refreshes
the snapshot, including positional reads. Continuation chunks retain the same
snapshot. A zombie remains visible
until wait consumes it. Namespace handles retain their owners after task exit;
opening pid_for_children before its first child returns ENOENT.
Zombie cgroup v2 observations retain the last membership and mark a removed
group with ` (deleted)`; v1 reports the hierarchy root. Exited members do not
populate `cgroup.procs` or prevent removal. Already-open membership files retain
the same provider independently of the task record.

Foreign `/proc/PID/root` and `/proc/PID/cwd` access captures the selected task's
retained path and mount view after the process-access check. Traversal uses that
placement with the caller's credentials; no temporary path FD enters the guest
table. Readlink describes the guest placement, including private tmpfs mounts,
not its Android storage path. Opened directories survive target exit and retain
their view rather than resolving a reused PID. Same-process access preserves
Linux's dumpable=0 allowance; a different process still requires authorization.
Status/stat snapshots also apply to supervised processes in the implicit proc
provider, without requiring an explicit proc mount.

Foreign `mounts` and `mountinfo` capture the caller-opened native proc inode
before delegation, then select the target's retained guest root and mount view.
The inode is checked against PID reuse; Android's mount contents are never
returned as a substitute. The existing live mount-table provider owns reads,
poll notifications and lifetime after target exit. Self observations retain
their direct path without another process capture. Readable and O_PATH opens
hold the selected proc inode, so stat, fstat and the descriptor name agree
even under cache pressure. O_PATH does not subscribe to mount changes.
Constrained openat2 first
checks the original dirfd/path/resolve request in the caller.
Logical mount entries follow public mount-ID order, independently of reusable
internal slots. A newly attached mount follows the existing entries; a table
opened before the change but not yet read observes the new snapshot. This
supports consumers which identify recursive bind additions by their table suffix.
Mount changes signal pollers and mark open tables dirty without rendering them.
A new read snapshot is prepared on the existing filesystem worker, using the
open description's retained root and namespace. Partial reads keep their captured
snapshot; rewinding observes subsequent changes. Snapshot preparation is
repeatable after signal delivery, so its internal wait does not expose EINTR
to a table reader without SA_RESTART. Cancellation retains no new guest
authority, and ordinary file IO does not use this refresh path.

Ordinary inode storage reports its backing filesystem type in mount tables,
consistent with its native `statfs` capacity and type. The worker's existing
event-invalidated native mount snapshot owns the device/type map; guest entries
never disclose Android storage paths or block-device source names. Backing
devices have stable `guest:major:minor` source labels, separate from logical
tmpfs/ramfs/overlay sources. Logical providers retain their own types. An unknown
backing remains `guestfs`, not a guessed ext4 filesystem. This is backing-space
inventory, not per-guest quotas or block IO accounting; ordinary file operations
do not consult this map.

Foreign FD/cwd metadata and readlink use the same process-access policy. Native
magic-link capture retains the selected object across worker execution; socket
metadata is read from that FD rather than by replaying a reusable proc spelling.
Typed proc descriptors keep their logical provider metadata. Foreign executable
stat retains the guest image description for worker resolution, not the Android
bootstrap or a temporary descriptor installed in the caller.
Readlink resolves retained logical targets before consulting native carriers.
Both paths retain their process-access checks.
For descriptor types whose anonymous link name belongs to the kernel, readlink
uses the pinned proc link under the target's descriptor-table turn. This also
applies to `readlinkat(fd, "", ...)` on a retained link: it observes the current
occupant of the slot, not the object that occupied it at open. Explicit proc
mounts and the implicit proc view share this admission. Reading the name does
not capture or reopen the target, and never authorizes following the link.
Native path names, restricted views and busy tables retain their existing
resolution path; no untranslated storage path reaches the caller's buffer.
Typed metadata uses the common `md_fs_info` representation. Providers with a
retained filesystem origin add its mount ID and mount-root attribute without
restatting their inert carrier or resolving a path. This applies to ordinary and
O_PATH descriptions, including dup and local SCM_RIGHTS transfer.

`O_NOATIME` on typed proc/control files is checked against the guest inode owner
or logical CAP_FOWNER, not the owner of an inert native descriptor. Open, reopen,
and F_SETFL retain that check; F_GETFL exposes the logical flags. Process
directories in explicit proc mounts use the same guest identity. Native attached
files retain native access checks. No additional ownership lookup is performed
for ordinary opens without O_NOATIME. `test_proc_policy.py` covers own/foreign
processes, inherited descriptors, mounted proc, and flag changes; this also
permits procps-ng versions that request O_NOATIME for ordinary process scans.

`fdinfo` captures the actual proc file in a private-table helper.
An alias selecting another thread or process also pins that target's descriptor;
it never borrows the caller's coincidentally numbered slot. Thread groups may
have independent descriptor tables. Seeking to zero refreshes native
position, flags and close/reuse state. PID fields translate through the selected
logical proc namespace; a host without CONFIG_PID_NS can still supply logical
NSpid from the runtime's retained identities. Unknown native fields are preserved.
The typed read-only provider shares offsets across dup and preserves positional
reads. Native capture enforces access to foreign targets; typed provider metadata
and the target's native identity remain separate.

An open proc FD directory keeps its kernel cursor when its task exits. Seeking
and reading the descriptor's name do not require a successful getattr on the
departed task. An identity-only check can compare the pinned mount and inode
from fdinfo; it does not supply missing stat data or revive directory entries.

Following a supervised task's proc-FD link retains the selected object's logical
origin after the common process-inspection check. Directory captures preserve
their mount and provider, including when the path continues below that FD;
the physical carrier alone cannot represent a merged directory. Untracked host
descriptors retain caller-affine native capture. No per-read/write lookup is added.

Explicit mounts override the initial root's implicit proc/dev providers. Bind
source resolution can retain those providers through old-root descriptors after
pivot_root; unrelated directory aliases remain ordinary guest dentries. Nested
Bubblewrap can therefore construct a new root with `--proc /proc` and
`--dev-bind /dev /dev`, without borrowing host mount authority. `/dev` uses the
selected native devices and their real permissions, not a private device manager.
Recursive binds of the implicit `/dev` retain guest `/dev/shm` and its nested
mounts. `host_fs_view` supplies a portable device projection with guest-owned
`shm` and `pts` attachment points; ordinary binds omit the shared-memory child.
Both device projections provide `fd`, `stdin`, `stdout` and `stderr` as links
through the guest's `/proc/self/fd`, even on a bare devtmpfs host.
Detached `open_tree` clones use the same composition and mount ownership.
Guest device-node creation requires logical CAP_MKNOD and stores type/rdev in
the inode provider without native mknod. Supported character numbers use explicit
native endpoints, except `1:7` (`/dev/full`): `full_device` supplies zero reads,
ENOSPC writes and device seek semantics through the existing typed IO owner.
This does not depend on Android granting access to its own `/dev/full`, and
does not intercept ordinary file IO. Unknown numbers remain metadata-only and
return ENXIO on data open. Native attached directories reject device creation
with EPERM.
The origin retains the logical carrier separately from endpoint identity, so
fstat, chmod/chown, reopen and transferred descriptors use guest metadata.
Startup attaches the standard device nodes and retained `/dev/shm` in one atomic mount-graph publication.
The shared attachment owner prepares every sibling before publication and releases
the entire candidate on failure; ordinary mount propagation keeps its own contract.
Callers may bind an existing native device onto a regular placeholder, including
through a retained proc-FD target. Native rdev, IO and access checks are preserved;
nodev rejects new opens without invalidating already-open descriptions.
Typed devices retain the same mount authority through an O_PATH descriptor or
its proc-FD alias. Bind and remount select that dentry rather than an anonymous
data-IO carrier; namespace handles keep their separate typed bind identity.
Read-only checks use provider metadata, not the carrier's regular-file type.

## DRM Render Node

A graphics stack opts in with one exact newline-terminated line in the
regular guest file `/etc/shroot/render-node`. The line specifies how the
producer and consumer synchronize shared DMA-BUFs, not a GPU driver:

| Profile | Required behavior |
| --- | --- |
| `dma-buf-sync-file-v1` | The host must support exporting and importing DMA-BUF sync files. |
| `dma-buf-completion-v1` | Prefer the same bridge. If export is unsupported, the producer must finish writes before handoff and the consumer must retain the buffer until reads complete. |

The second contract must be established by the integrating stack. Polling
alone cannot observe unpublished GPU work. A permission denial is not a
missing ioctl. Installed `turnip` and `turnip-completion-v1` profiles retain
their additional KGSL access requirement and select the first and second
contract respectively.

At launch Shroot checks a real system-heap allocation and the selected
[synchronization contract](kernel-compatibility.md). It publishes a free
`/dev/dri/renderD*` character device (major 226) and matching sysfs identity.
Discover it by `DRM_IOCTL_VERSION` name `shroot`, never a fixed minor. It does
not replace a native device or implement GPU command submission. A missing
or unknown profile or missing host capability leaves this node absent without
preventing launch.

`--render-provider NAME` optionally enables the queue ABI in
[`shroot_render.h`](include/shroot_render.h) on an admitted node. NAME is a
nonempty abstract Unix `SOCK_SEQPACKET` name without its leading NUL. Use a
fresh name per authorization scope. If the allocated DMA-BUF's filesystem
identity cannot be established, discovery remains available (version 1.0)
but the queue is not advertised (version 1.1). Queue support does not imply
that a provider is listening or supports a particular operation.

Discovery-only nodes (1.0) use the platform bus. A queue-capable node (1.1)
has one virtual PCI display adapter instead. Its guest-local ID
`5348:5254` identifies neither a physical GPU nor its vendor. The PCI bus,
driver (`shroot`), DRM class and character-device links resolve to the same
adapter and render minor across sysfs mounts. This is device discovery only:
there are no PCI registers, host bus pass-through or display outputs.
The adapter is selected at launch, not when a client first uses the queue.

Each command queue connects on allocation to a same-UID peer. Its memory FD
is shared once; attachments carry captured DMA-BUF descriptors. Submissions
notify the provider without copying or interpreting the command stream.
Aliases retain the queue independently of the original render FD. The
provider owns the command format and completion protocol.

## USB Device Provider

`--usb-provider NAME` attaches a set of usbfs character devices to a
launch. NAME is an abstract Unix stream endpoint without the leading NUL,
not a device path. The launcher owns permission and authenticates the
connecting executor. Use a fresh unpredictable name for each authorization
scope. Concurrent launches need independent connections, device IDs and
open requests. Retiring the listener need not disconnect existing clients.
No service or USB support is required for ordinary launches.

One connection carries the initial snapshot, subsequent changes and serialized
open requests. A frame is one opcode byte followed by an unsigned 32-bit
little-endian value. Send each FD as a single `SCM_RIGHTS` on its frame.

| Opcode | Sender | Value | FD |
| --- | --- | --- | --- |
| 1 Add | Provider | New, strictly increasing, nonzero ID | Read-only or read/write probe |
| 2 Remove | Provider | Active ID | None |
| 3 Ready | Provider | 0 | None |
| 4 Result | Provider | 0 or positive Linux errno | One on success only |
| 5 Open read/write | Shroot | Active ID | None |
| 6 Open read-only | Shroot | Active ID | None |

Send Ready once after the initial set, which may be empty. Add and Remove
may also arrive during an open. Send exactly one Result per request, even
if the requested ID was withdrawn in the meantime. A replacement at the same
USB address gets a new ID. Close the sender's copy after sending. Each open
requires a new open file description at offset zero, not a duplicate of the
probe or another client's FD. Reject unsupported access with `EACCES`;
never substitute a stronger mode. An incomplete exchange, protocol error or
five-second response timeout retires the channel without replay.

Shroot derives the bus and address from each probed device number, publishes
only the supplied devices under the initial `/dev/bus/usb` and projects discovery
attributes into the initial `/sys`. The location is virtual, not a physical
port topology. Descriptors come from usbfs; active configuration is read on
attribute open from a pinned sysfs attribute or a USB GET_CONFIGURATION request.
Device input and USB share the launch's `/run/udev` view and netlink events.
The control marker enables monitoring, not udev daemon commands.

The attachment is for **all processes in this launch**, not just the login UID.
`stat` and `O_PATH` do not ask for another device FD. A data open checks mount
policy, device identity and access mode. The returned FD supports native IO
and ioctls subject to the host's own restrictions. There is no packet proxy.
Remove withdraws just that device; closing the connection withdraws the
whole set. Shroot removes discovery entries before announcing removal.
This does not revoke existing FDs; physical removal is enforced by the host kernel.

## Logical Filesystems

Merged `provider_tree` directories keep ordinal cookies in the shared open
description. Bounded hints keyed by directory and ordinal let interleaved
readers resume at their own native positions, including after the last page.
An EOF read still consults the backing directory; it is not a cached empty
result. Layer identity and metadata changes invalidate these hints.
Hints retain no descriptors and are not transferred. Cold imports, eviction and
arbitrary seeks replay the ordinal without changing cursor or visibility rules.

Sysfs uses `provider_tree` to compose guest-owned nodes with a filtered native
lower tree. Every launch prepares the initial `/sys`, independently of gamepad
transport. `sysfs_view` owns the shared CPU/NUMA visibility policy used by both
guest mounts and this initial projection. Directory lookup and enumeration
admit the CPU/node branches and their ancestors; other Android device and network
trees are not imported. Lower attributes are read-only even on a writable guest
sysfs mount. Opens retain native descriptors, offsets and IO; no attribute
snapshots or per-read proxy is added. Virtual network attributes keep their typed
provider, live namespace state and existing errors. Node classification is shared
by metadata and open handling rather than repeated for each dispatch stage.
For managed device `uevent` attributes, stat, access and `O_PATH` do not open
the payload for reading. Data operations on a retained control check that the
device is still present and return `ENODEV` after removal.

Managed bridges expose `brif` membership, each port's `master` and
`brport/bridge` links, and read-only `brport/state`. The state comes from live
link carrier and bridge administrative state; the supported non-STP bridge is
either disabled or forwarding. Renames preserve open port attributes; detach,
reattach and link removal retire their old controls. Topology revisions update
dentries, while reads use the retained namespace model, not Android sysfs.

An unchanged initial sysfs mount preserves the inode fast path and bounded
metadata operation windows. A cold namespace proof identifies its covered
logical inode; the inode walker falls back before crossing that boundary,
including aliases and renamed dentries. Additional mounts or restricted roots
retain the complete mount walker. This adds no per-operation mount scan.

Host projection roots cross supervisor boundaries as typed mount graph entries
with retained temporary-tree leases, not flattened native directories. CPU
read-only policy and proc mount options (`hidepid`, canonical `gid`, `subset`)
survive import and publisher exit. Proc transfers retain the captured PSI
availability and PID namespace; the receiver does not reprobe or flatten them
into host paths. Private device/control
owners, projection subroot sources and attachment points in the native lower
tree remain explicitly nonportable. Such local mounts publish an unavailable
revision before queuing restricted Android descriptors; removing them restores
portable publication. This prevents a locally usable but nontransferable host
directory from corrupting the graph stream.

Logical tmpfs and ramfs share a private transient inode store, not Android's
kernel memory filesystems. They retain distinct filesystem names/statfs magic
and default root modes (01777 for tmpfs, 0755 for ramfs).
They support mode/uid/gid, ordinary file operations, shared native mappings,
namespace copies, bind policy and retained detached descriptors. Backing files
consume the store's disk space. `size`, `nr_blocks` and `nr_inodes` accept validated
numeric requests, including binary suffixes and percentages for size, under a
permissive allocation policy. They do not impose quotas or alter statfs capacity.
Legacy remount and `FSCONFIG_CMD_RECONFIGURE` use the same parameter validation.
As on Linux, remount accepts `mode`, `uid` and `gid` without changing the existing
root inode; capacity parameters retain the allocation policy above. Invalid
parameters fail before readonly policy changes, and successful contexts clear
their parameter list before reuse. This is compatibility for the filesystem
operations, not memory-only storage. `noswap` is accepted by both mount APIs:
file contents use ordinary backing files rather than swap. It does not prevent
disk writes or Android swapping process memory. In particular, ramfs at
`/run/keys` is not a secret-storage guarantee.
Writes, truncation and shared mappings retain native IO and backing-space errors.
Atime flags in legacy and descriptor mount APIs are compatibility hints: timestamps
follow the backing filesystem, not a new per-mount IO observer. Memory accounting
and strict timestamp policy are not provided. Nosuid, nodev and noexec are per-mount policies, independently retained
by aliases and frozen by less-privileged namespace copies.
For `access(W_OK)` and `faccessat2`, a read-only bind denies an otherwise
permitted write to a file or directory with EROFS. An already denied probe
keeps its permission error. The selected mount matters even for a retained
descriptor or a cached FUSE lookup. Use the guest-visible node type: writes
to devices, pipes and sockets address endpoints, not mounted storage.
This exception does not grant access or bypass a host or provider denial.
Existing-name creation errors precede readonly rejection: mkdir on an existing
directory returns EEXIST, and a read-only O_CREAT open can select an existing
file without gaining write authority.
Read-only temporary superblock reconfiguration checks writers in both promoted
objects and native-leaf directories. Removing or overwriting a native leaf with
an open writer promotes its retained backing before unlink, so a later remount
cannot overlook it. This lease-based check is confined to tmpfs/ramfs stores;
persistent-file deletion keeps its native fast path.

`fspick` retains the superblock of an inode-backed mount, proc, sysfs, devpts
or binfmt_misc independently of its placement and the original `fsopen`
descriptor. It requires a mount root, honors
nofollow/empty-path selection, and checks the superblock's user namespace when
reconfiguring. Read-only provider policy is separate from each mount's flags:
bind aliases and namespace copies observe it, including already-open typed
controls. A new binfmt_misc registry takes its initial policy from its first
mount; subsequent mounts in that user namespace do not reset it. Portable
host projections carry the same live sealed policy to peers;
an imported observer cannot change it. Ordinary inode-backed paths do not acquire
a provider-policy mapping or an additional syscall. Unsupported filesystem
options and other reconfiguration providers still fail explicitly.

Persistent inode superblocks accept `remount,ro` with a deliberately narrower
contract than Linux: subsequent writable opens and metadata/namespace mutations
fail with EROFS, but already acquired writable native descriptions and shared
mappings retain write access. Remount does not scan writers or add interception
to read/write or ordinary unlink. It is not a revocation/security barrier.
The policy is shared by aliases and independent owners of that store scope;
the existing catalogue generation invalidates its cache. `remount,rw` clears
only this runtime policy, not immutable-source or per-mount restrictions, and
does not authorize a child user namespace. The last root lease ends its lifetime:
the next cold opener clears the flags under the existing store gate, including
after a crash. Image copies do not inherit them. No storage format change or
per-syscall schema upgrade is required.
Writable overlay views also consult their upper store's policy through that
generation cache. Making an overlay writable cannot clear its upper's readonly
policy; making the overlay readonly does not change unrelated upper aliases.

Bind operands can be exact retained files or directories, including proc-FD
aliases. Their mount provenance survives detach/rebind; selecting a regular
file does not substitute its parent directory. Named readlink on a non-link
returns EINVAL, including bind roots; empty-path descriptor readlink retains
ENOENT. A mount-root path is reconstructed from its covered dentry, independently
of ambiguous hardlink names in the backing store. Path reconstruction walks
ancestors iteratively with fixed scratch space, prepending only each local
suffix; mount depth does not consume worker stack. Retained-root boundaries,
detached children and the caller's pathname capacity remain enforced.
Mount reconciliation retires targets whose inode is unlinked or whose retained
native descriptor returns ENOENT, including proc task dentries after process
exit. Mount tables omit unreachable placements without failing the remaining
inventory; already-open descriptors retain their mount and data access.
Native proc/dev sources use the
task-local capture path. `mount_propagation` owns weak namespace-family
membership and retained peer/master ancestry. `fs_mount_propagation` prepares
attach/detach/move changes across peers and downstream slaves before publishing
them through the common topology stream transaction. Private changes do not
propagate upstream; unbindable mounts reject bind cloning. Namespace copies
retain or downgrade relationships according to user-namespace authority.
Local mountinfo resolves live masters through family membership. Foreign graph
snapshots can retain a stale master after the last peer disappears.
Bind dispatch ignores unrelated mount flags rather than interpreting them as a
second propagation/remount operation; bind policy derives from the source.
New filesystem mounts and legacy remounts discard `MS_REC` at the syscall boundary; recursive
semantics remain specific to bind and propagation operations.

Overlay builds an unpublished merged metadata index bottom-to-top.
Regular-file bodies retain source custody without copying. Names, hardlinks,
directory precedence and user/trusted whiteout/opaque markers select the merged
tree. Directory attributes come from the highest layer rather than a union of
attributes; overlay control xattrs are hidden through the merged view without
modifying lower bodies. Lower trees must remain unchanged while mounted.
Without an upper layer the resulting store is read-only and rejects writable
remounts. A writable mount reserves disjoint upper/work directories in the same
inode filesystem and retains them for the view's lifetime, including detached
FDs. The view and upper use a single SQLite transaction: name changes, copy-up
metadata, whiteout/opaque publication and rollback are not separate journals.
The upper namespace shares promoted regular-file bodies; old lower descriptors
retain their original contents. Channel identities preserve FIFO/socket traffic
through copy-up and remount. Lower/merged directory rename returns EXDEV;
pure-upper directories can be renamed. Upper namespace observers receive
committed create/delete events. External mutation of the lower or upper while
mounted is not a supported synchronization mechanism. An overlay view as the
upper filesystem is rejected; ordinary and transient inode stores are supported.
Mounting credentials are retained with the view and checked alongside current
caller permissions, including ACLs, metadata changes and upper sticky directories.
Custody transfer and worker reconnection preserve this snapshot and its namespace.
Denied publication rolls back merged/upper metadata together. Data IO through
already admitted native descriptors retains its existing kernel behavior.

Noexec admission applies to each executable, script interpreter and ELF loader,
including descriptor-based execution and mount aliases. X_OK on regular files
observes the same policy; directory traversal remains permitted. File-backed
mmap captures live mount policy under the file-table turn. PROT_EXEC is rejected
on a noexec mount, while a non-executable mapping retains its missing VM_MAYEXEC
permission independently of FD closure or later remount. Mprotect cannot restore
that permission. An earlier mapping from an executable mount keeps its original
rights, matching the kernel's per-VMA policy rather than a retroactive remount.

The noexec policy tracks only restricted intervals. Split/replacement, unmap,
remap and fork share its existing resource turn; successful kernel results
publish preallocated metadata. Failed calls preserve the old intervals. Ordinary
read/write and non-replacing anonymous mmap remain native, with no policy record.
File mmap is observed for live mount policy; executable mprotect and destructive
mapping calls enter the supervisor, but unrelated calls need no syscall-exit
observation. Adapter mappings use their admitted source through the existing raw
gate. If a task loses an unobserved noexec mapping result, surviving CLONE_VM
users receive EIO for subsequent executable mprotect rather than permission
based on an assumed rollback. A fresh exec owns a fresh address space.

## Limited Mqueue Mounts

`mqueue_view` is a lazy, worker-owned filesystem held by the task's IPC namespace.
Legacy mount and fsopen check CAP_SYS_ADMIN in that namespace's user owner;
fsopen captures it before later unshare/setns. Repeated mounts of the same IPC
owner share root inode identity and logical mode/ownership. Different IPC owners
have distinct instances. Mount copies, bind aliases and retained directory
descriptors keep the whole IPC namespace alive after the task leaves it.

The supported surface is directory enumeration, stat/statfs, chmod/chown,
mountinfo and ordinary readonly mount policy. POSIX queue creation and message
delivery are not implemented: all six mq syscalls report ENOSYS, regardless of
the host kernel's mqueue configuration. File creation through the mount reports
EOPNOTSUPP; no regular file or Android queue substitutes for a guest queue.
Cross-supervisor export is rejected. The initial namespace's mount metadata is
launch-local, not a shared POSIX queue service across independent launches.

The IPC namespace's atomic lifetime is independent of its lazy SysV services.
The shared task registry publishes retained IPC snapshots; services retain their
supervisor-side implementation and release callback. Mounting does not open a
SysV database. Final namespace release removes the private directory and its
native descriptors. Focused checks cover both mount APIs, namespace authority,
retained/copy/bind behavior and exact native FD cleanup.

## Private Terminal Views

`devpts_view` owns each mounted devpts directory and its logical uid/gid/mode
policy. A store-backed launch has `/dev/pts` before its first program runs;
`/dev/ptmx` is a relative link to `pts/ptmx`, including after a guest remount.
New slaves start at mode 0600. The launch mount also names terminal slaves
inherited on standard input, output or error; fresh guest mounts start empty.
Bind aliases and copied mount views retain the instance. Kernel slave
identity, not just its number, guards against index reuse. Closed terminals
disappear from directory results; the view retains no master/slave data FD.

Legacy remount and `fspick`/`fsconfig` reconfigure that same retained instance
under its creating user namespace's authority. Both APIs share option validation.
As in Linux, omitted options reset to defaults; mode/uid/gid affect future slave
allocation, while `ptmxmode` changes the existing ptmx node. Existing slaves keep
their metadata and descriptors. The shared superblock read-only policy applies
through bind aliases and namespace copies. Invalid options leave both parameters
and policy unchanged. A zero `max` permits the mount but prevents new allocation.

Data, termios, readiness, EOF and terminal sessions remain kernel operations.
Once the view has checked slave membership and access, a cooperative data
open without `O_APPEND` can use the retained pin directly in the calling
task. A cancelled plan emits no open event. Allocating a master stays with
the view because it must also register the new slave.

Outside that plan, opens that may acquire a controlling terminal or request
`O_APPEND` finish in the caller. A successful append open in the worker does
not imply that the description can be transferred. Ordinary non-append
`O_NOCTTY` opens can return a ready description. PID namespace terminal
group/session ioctls translate through the common PID owner; native permission
errors are preserved.

If Android rejects an append open on a pinned native PTY, `file_open` retries
ordinary write admission and sets the actual OFD's `O_APPEND` flag before
publication. This fallback requires both character-device and devpts identity;
regular-file denials are unchanged. Terminal reads and writes stay native.

This is a private name/membership view over native PTYs, not a kernel devpts
mount or a separate index allocator. It does not hide already inherited terminal
descriptions or explicit native `/dev` attachments. TIOCGPTPEER-created slave
descriptors retain the master's devpts mount provenance through the common
descriptor-publication owner, including masters received through SCM_RIGHTS
after replacing the receiver's mount namespace. The kernel selects the peer;
logical chmod/chown still applies to that original instance. Creation without
O_NOCTTY uses the same caller-completed open as a named slave. Ordinary terminal
IO is not forwarded through the filesystem worker. A mount graph can transfer
the devpts root in the initial user namespace: its directory lease retains shared
metadata, not terminal data FDs. A slave-only bind or a devpts instance owned
by another user namespace remains local.

`pty_events` checks a private PTY pair once using the same pinned subscription
and event mask as the native watch backend. Native observation must ignore
`O_PATH` pins and report opening and closing a `TIOCGPTPEER` slave.
If that contract is unavailable, successful descriptor publication and final retained
open-description release supply OPEN/CLOSE events; the last master retires the
slave watch. O_PATH and failed publications do not produce data-open events.
Dup, fork, exec and exit use the shared descriptor lifetime. The observer retains
only inode pins, never master/slave data FDs, and does not intercept terminal IO.
Guest devpts read permissions apply to both native and supplemental watches.
When the probe succeeds, the kernel supplies all events.

The supplement covers OPEN, CLOSE and DELETE_SELF for launch-owned PTYs, not
inherited host terminals. Additional interests such as ACCESS/MODIFY require
native observation of the slave and share the same watch descriptor and quota.
An unobserved alias change or
SCM_RIGHTS export invalidates the local observation with IN_IGNORED rather than
fabricating final-close events. Export keeps native descriptor behavior and
ordinary portable provenance where the mount permits it. No polling or promise
of observing unrelated host processes is introduced.

## Cgroups

`cgroup` owns a launch-local world with a cgroup2 hierarchy and a cgroup v1
`devices` hierarchy, plus independently named v1 membership hierarchies
(`none,name=NAME`). Both legacy mount and fsopen/fsconfig use the same owner;
remounting a name shares its groups, not another name's membership. Named
hierarchies expose procs/tasks and release controls, not fictitious resource
controllers. Their slots are allocated only when such a hierarchy is used;
unified-only launches retain the small inline membership representation.
Tasks retain membership independently of mount views;
fork inherits it, exec preserves it, exit removes live membership. Proc cgroup
paths use the reader's cgroup namespace; control-file PID lists use the caller's
PID namespace. Mounting the same hierarchy again retains its existing state.

`md_cgroup_namespace` separately retains a captured root for each hierarchy and
its creating user namespace. `CLONE_NEWCGROUP` snapshots the caller's membership;
`setns` changes the view without moving any member. Proc handles, namespace
ioctls, dup/fork/reopen and owner permissions use the common typed namespace
contract. A retained handle outlives its creating task. `/proc/PID/cgroup` paths
are relative to the reader's current namespace, including `/..` for members
outside its root. Existing mounts retain their roots; new mounts select the
captured group. `fsopen` retains the opener's cgroup namespace through later
configuration and descriptor transfer. Mounting requires CAP_SYS_ADMIN in that
namespace's owning user namespace. Removed roots cannot be mounted again.

`fs_cgroup` supplies directory operations and typed `control_file` objects.
The shared proc-control transport owns descriptor identity, IO ordering,
dup/fork/SCM_RIGHTS, shared offsets and reopen behavior. Live readonly mount
policy is enforced even through an already opened control. No cgroup data-file
daemon or periodic task scan is involved. Removal rejects populated groups and
releases backing directory descriptors; retired logical metadata remains until
the launch world is released, allowing open controls to return ENODEV.

Directories and individual controls retain logical owner/group/mode metadata.
Changing a directory's owner does not change all its controls implicitly.
Path, FD and followed `/proc/self/fd` attribute operations use the same VFS owner,
including readonly mount checks. Directory traversal, creation and removal use
the logical DAC permissions; opening a control checks its own attributes.
Retained controls see attribute changes and keep their last metadata after
removal or controller replacement. The regression covers unprivileged guest
ownership, denied changes, readonly views and retired FDs. This allows stock
`user@UID.service` to prepare its delegated subtree without host cgroup access.

`cgroup.events` publishes recursive `populated` transitions. Inotify receives
IN_MODIFY through the typed watch source. Poll and epoll track the control's
generation without queueing records: each open description reports POLLPRI and
POLLERR until it reads the state. A newly opened description
also starts ready, as kernfs does; dup aliases share that observation, while
independent opens do not. An unchanged thaw does not manufacture another event.
Membership, task birth and
exit update only affected ancestor branches. Moving between sibling groups does
not publish a false empty parent. Birth publishes the child before the parent
resumes, including children held at their first stop by a debugger. Removed
controls emit deletion and retire their watches; reused directory names get
independent event identities. Poll listeners
are allocated only for observed controls. Ordinary file IO does not consult this
accounting. This lets systemd retire completed scopes without a periodic scan.

The v2 hierarchy advertises cpu, cpuset, memory and pids. Subtree control creates
child controls transactionally, respects the domain no-internal-process rule and refuses
disabling a controller still enabled below. Removed controls invalidate retained
FDs even after re-enabling; replacement policies start with defaults.

Threaded subtrees use the same per-task membership owner. `cgroup.threads` moves
one thread only within its resource domain; `cgroup.procs` moves the whole process
and enumerates it once at the domain root. Threaded descendants reject procs
reads. Type transitions validate topology, pending births and domain controllers;
invalid domains cannot accept tasks. CPU, cpuset and pids can be distributed
among threads, while sampled process memory belongs to the shared domain.
Converting a group retires its domain-only controls. Membership and child-type
counters keep type observation independent of a task scan; topology admission
and explicit process-list reads may inspect the retained registry. No ordinary
file IO, scheduling or native data path acquires a new cgroup hook.

`pids.max` enforces a hierarchical thread limit before native fork/clone, including
clone3's target group. A reservation is either published with the newborn or
released on failure. Migration may exceed a limit, but subsequent births fail
with EAGAIN. `pids.current` includes unreaped zombies; `pids.events` reports failed
admissions and uses the same watch/poll mechanism as `cgroup.events`. Native waits
remain native: explicit count reads and quota-exhaustion checks reconcile departed
tasks when the registry has not observed their reap. Ordinary successful births
update ancestor counters without scanning tasks or reading proc.

`cgroup_resources` owns policy parsing and sampled accounting. CPU and memory
snapshots are independently refreshed on demand, with a 100 ms reuse bound; there
is no background sampler. CPU uses per-thread native ticks and retains final
usage at existing exit stops once accounting has been requested. Moving or
exiting a task settles its CPU usage in the old group without forcing an
early resample of unrelated tasks. Migration checks permissions for all selected
threads but samples only those changing groups. Membership changes invalidate RSS.
Processes which
finished before accounting began are not reconstructed. RSS and swap are sampled
once per process, not once per thread; shared pages between processes may still be
counted more than once, and these values are not kernel memory-cgroup charges.
`memory.peak` is the highest sampled RSS. Partial reads of an open resource file
retain one snapshot; seeking to the beginning refreshes it.

CPU weights/quotas, cpuset masks, memory protection/limits and OOM-group policy
are validated and retained, but do not enforce host scheduling, page charging or
OOM kills. A cpuset retains its request independently of its parent's grant.
Each effective set is the nonempty intersection with the parent's effective
set, or the whole parent grant if the intersection is empty. The root grant
uses the executor's available CPUs and online memory nodes at mount time.
Reading or changing a cpuset does not change native thread affinity. No throttling
or OOM events are fabricated. `memory.events` and `memory.events.local` expose
zero counters and use the same per-open watch/poll protocol as `pids.events`.
Reading clears initial readiness; changing an advisory limit does not invent an
OOM notification. Group removal or controller disable retires their watches and
open controls. IO control remains unavailable. The v1
devices list is always `a *:* rwm`; all-device allowance is accepted, restrictive
rules are rejected. Unsupported controller enabling and release agents
return EOPNOTSUPP. This interface never accesses Android's cgroup hierarchy and
is not a complete resource/security boundary. Ownership delegation is supported, but
full kernel cgroup delegation containment and independent-supervisor hierarchy
transfer are not implemented.

The v2 freezer prevents return to application code without sending SIGSTOP.
`cgroup.events` reports frozen when every member is stopped or has an in-flight
operation with a mandatory return through the supervisor. Such an operation can
finish while frozen. Its result and pending signals reach the application only
after thaw. A resident adapter checks for a freeze before handing a native call
back to the guest: the call itself need not report completion.

Membership changes, fork/clone and nested groups share this rule. An empty
frozen group still gates new children. Changes to effective freezing wake the
supervisor; after the last request is cleared or removed, ordinary returns no
longer query membership. Snap uses these controls without touching Android cgroups.

`cgroup_program` owns launch-local logical BPF program IDs, descriptors and
cgroup2 device attachments. `namespace_bpf` captures the bounded syscall ABI;
`fs_bpf` executes through the existing filesystem worker and typed control-FD
transport. Loading, lookup by ID, information queries, multi-attach, detach and
direct/effective queries share the cgroup owner. Descriptor and attachment
references independently retain a program; the registry is weak, so closing
the final FD after detach removes its ID. Removing a group releases its
attachments. Retained targets respect live readonly mount policy.

Admission accepts at most 4096 forward-only instructions from a limited
arithmetic/branch subset, with device-context field reads for CGROUP_DEVICE.
CGROUP_SKB accepts the same arithmetic subset without packet access, but
network attachment returns EOPNOTSUPP. Loading is separate from attaching;
neither action installs a host BPF program. Hash maps support keyed operations,
iteration and lookup by ID. A device program can retain maps and describe
a map lookup; instruction queries expose the retained map ID in place of
the loading task's FD. Other map types and helpers, loops, JIT/BTF exports,
pinning, replacement and other attachment types are unavailable.
Unavailable bpf commands return EINVAL, as for Linux command feature probes;
unsupported operations within recognized commands fail explicitly.

Device attachments are bookkeeping in the cgroup provider, not an
executed predicate or enforced device restriction. Native Android access
denials remain unchanged. No per-IO accounting, host BPF capability, background
worker or runtime dependency is added. Programs and attachment arrays are
allocated only when requested, with limits of 4096 live programs per launch
and 64 direct attachments per group.
