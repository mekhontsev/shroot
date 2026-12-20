# Namespace And Sandbox Fixtures

[Fixture guide](README.md) | [Native architecture](../architecture.md)

Stock namespace clients and credential workflows. Logical namespace success must not be reported as native kernel confinement.

- [Namespace Clients](#namespace-clients)
- [Guest Credential Checks](#guest-credential-checks)

## Namespace Clients

### Init And Proc Visibility

`test_proc_policy.py BUILD STORE` checks mounted proc visibility with stock
Python/util-linux: all four hidepid modes, primary/supplementary exception groups,
fsuid, native dumpability, retained directory FDs, zombies, subset filtering,
fsconfig, bind aliases and namespace copies. Invalid creation options and
unsupported option remounts must fail, not silently relax a policy. The native
resource-owner fixture checks allocation-free credential snapshots before and
after task retirement, with exact descriptor cleanup.

### Control Events And Descriptor Lifetime

`test_resources.py BUILD --case control-event` runs source and virtual-interest
model fixtures as UID 2000. They cover generation coalescing, concurrent
publication/subscription/retirement, duplicate event data, open-description
identity, level/edge/one-shot delivery, bounded fairness and failed admission.
Weak authority checks race final release against temporary acquisition for
10,000 rounds. Expiry remains observable without retaining the target, and
disabled one-shot interests retire without inventing an application event.
Mixed native/virtual collection performs 100,000 rounds with allocation guards
and exact FD cleanup. This is an internal collector test, not a guest epoll
notification test. The same case runs real native and Shroot wait loops and
requires zero interception counters for `ppoll`, `pselect6`, `epoll_pwait`,
`epoll_pwait2` and registration, both before and after an application
filter denies further seccomp installation. Timings are diagnostic, not a
stable performance benchmark. Native and guest runs also retain epoll identity
through dup, forked registration changes and queued SCM_RIGHTS after all source
aliases close; both received aliases observe the same kernel interest set.
Epoll creation alone retains its expected observation count. A BPF interpreter
checks selector classes, FD argument positions, collisions, gate addresses and
native wait decisions. The native remote-admission fixture installs that same
filter through a stopped task and compares its continuation with an unmodified
ptrace-interrupt baseline, for dumpable/protected processes and allowed/denied
seccomp. Pipe reads restart; epoll reports the kernel's EINTR. Signal masks and
application filter errors must survive either outcome. This proves the cold
syscall mechanism, not guest readiness or admission across all owners. Two-thread
checks require successful TSYNC to reach both callers, and an incompatible
sibling to reject synchronization without changing either caller's filter.
The same task-filter module additionally runs at syscall-entry, seccomp and
completed-exit stops: the original pipe write must execute exactly once, with
the restored syscall-info boundary. Restart-code exits must reject admission
without changing registers or signal masks, then complete native signal restart.
Real task-filter calls borrow their stop from the common quiescence owner;
synthetic interruption and deferred syscall events retain separate resume
ownership. Model checks reject premature release, event replay and double return,
and preserve the original event's rusage.
Production proc/watch installation also uses this supervisor-owned task-filter
call. The buffer fixture fills its IO pool while admitting a reserved control
loan in the same mapping. Filter construction leaves delivery bytes unchanged;
pin/release and reuse allocate no memory or extra guest descriptor. Guest selector
regressions exercise this path through opens, dup and prepared sandbox filters.
The `ofd-order` case checks typed sysctl masks, read independence, independent
opens/shared references, UTS copies, constant providers and concurrent lazy
carrier publication. It also exercises the typed epoll authority through the
actual file-table and queued-message owners: publication failure, dup/reuse,
fork/unshare, exec CLOEXEC, transfer after source-table teardown and final
transport cleanup. Empty authorities have no wake FDs; completion and retirement
run under allocation-failure guards. Watched targets also traverse dup/fork,
queued transfer and final CLOEXEC release without manual collector retirement.
The cold admission inventory checks shared/copied tables and thread groups,
masked-selector collisions, late owners from an in-flight fork, queued table
mutations, allocation failure, positive TSYNC rejection and partial-installation
retry. Unobserved close/dup outcomes must invalidate virtual admission, including
unknown duplicate numbers, and wake a retained collector with an explicit error.
The live fixture joins that inventory to the task-filter and quiescence modules:
three real processes share one epoll through two aliases, with CLONE_FILES and
forked tables. Dumpable and protected variants require installation in every
holder. Partial application denial must abort virtual activation, retain only
confirmed selectors and allow native waits through those residual filters.
These checks do not whitelist default-boot
failures or establish guest virtual-subscription admission.

The native `fd-lifecycle` case checks `KCMP_EPOLL_TFD` identity across duplicate
descriptors and queued SCM_RIGHTS, automatic removal after final release and FD
reuse. Its private observer does not retain the target OFD, but adds a nesting
level: a valid maximally nested application epoll rejects it with ELOOP. This
is a diagnostic boundary, not a production ownership mechanism. The fixture
discovers the native depth rather than requiring a particular kernel's limit.

### Namespace Lifecycles

`test_resources.py BUILD --case mount-namespace` includes offline network
namespace identity/authority, inherited IPC, private devpts membership and
controlling terminals, logical cgroup membership/readonly policy and native
anonymous-memfd statx. Cgroup namespace cases exercise captured roots for both
hierarchies, relative paths through existing and mounted proc, clone/setns,
retained namespace handles, removal, user-namespace authority and fsopen capture.
Namespace-file binds cover path and O_PATH sources, nsfs metadata, setns and
related ioctls, exited owners, recursive binds, independent namespace copies,
mount-cycle rejection, readonly controls and repeated lazy-unmount retirement.
The remaining mount/user/PID/UTS/IPC cases run in the same suite. Open and detached
mount descriptors also compare fdinfo mount/inode fields with statx.
`test_mount_api.py` covers tmpfs superblock reconfiguration with live/unlinked
writers, retained shared mappings, bind aliases, namespace copies and separate
per-mount restrictions. The transient-store native fixture checks independent
process connections and policy invalidation, as well as exact descriptor cleanup.
The mount-API fixture also checks nosymfollow on detached/native/proc mounts,
per-alias remount, retained origins and namespace copies. Initial-root remount
and propagation use identical pathname/proc-FD assertions; a chroot into an
ordinary directory must not turn that directory into a mount root.
Removed-mountpoint cases synchronize independent namespace views, remove and
recreate a covered directory, then read mountinfo, recursively clone or copy the
namespace. Nested mounts disappear while retained root/child FDs remain usable.
Graph tests also check native/logical deletion, rename, independent store writers,
foreign-reader authority, published revisions and exact descriptor cleanup.
Storage fixtures exhaust the native FD table during database open, journal
creation and mount copying; they require EMFILE, rollback and recovery after
descriptors are released, not a generic IO error or a partially published view.
Filesystem-attribute ioctl checks cover regular files, directories, bind aliases,
detached tmpfs, dup/fork/SCM_RIGHTS and a seccomp-filtered caller, without exposing
Android storage attributes. Native readonly attachments and pipe ioctls retain
their distinct semantics. Mount-graph checks cover local provider publication,
explicit foreign rejection, restored synchronization and allocation rollback.
File binds cover non-link readlink errors and exact mount-root paths for
hardlinked sources. Proc directory suffix tests exercise two-path rename/link,
nofollow and followed symlinks, mixed dirfd/path operands, readonly and EXDEV
rejection through direct, symlinked and bind-mounted proc views.
Pivoted non-base roots retain proc/dev providers across namespace copies.
Mounted-store image tests retain exact hardlink and symlink names alongside
per-mount executable identities.
Native storage tests bind both names of a hardlinked file, recursively and
non-recursively, with an unrelated locked mount present. They check shared
contents, independent readonly policy and exact descriptor cleanup.
Socket binds retain the selected endpoint through hardlink aliases and unlink;
readonly mounts allow connections while socket write permissions remain enforced.
Tmpfs cases cover permissive capacity requests, malformed options, native writes
and shared mappings, aliases and detached ownership. Key-service absence checks
cover protected callers, fork/exec, namespaces, chroot and application filters.

### Mount And Device Providers

`test_mount_api.py BUILD STORE` checks descriptor-based mounts with stock
util-linux consumers. It covers filesystem-context lifetime and authority,
SCM_RIGHTS, detached IO, recursive mount attributes and all-or-nothing rejection
of locked policies. ABI checks include empty paths, nofollow, versioned
structures, shared openat2 validation, protected callers and explicit errors
for unsupported attributes. The prepared store needs Python and util-linux.

`test_mount_capacity.py BUILD STORE` checks 192 simultaneous guest bind mounts,
distinct mountinfo identities, namespace-copy isolation, detached directory FDs
and slot reuse. The native mount-graph fixture also checks all 512 slots, copies,
exact FD cleanup and graph transport beyond one SCM_RIGHTS message.

`test_mqueue_mount.py BUILD STORE` checks the limited IPC-owned mqueue filesystem:
mount/fsopen capture, shared metadata, isolated owners, setns, copied/bound mounts,
readonly policy, detached descriptors and explicit unsupported queue operations.
It requires Python, util-linux and strace, but no compiler or host mqueue support.
The native resource-owner fixture separately checks final-owner tree/FD cleanup.

`test_device_bind.py BUILD STORE` checks logical character/block-device creation,
proc-FD bind targets, native rdev/IO, nodev and detached FD lifetime.
Regular-file/FIFO creation and non-root denial remain covered. It requires
Python and util-linux. `/dev/full` binding and metadata are required even when
Android denies data access; the bound path must preserve that denial.
Native `/dev/full` IO is conditional on Android shell
access; a denied source is reported separately, not counted as successful IO.

`test_cgroup_bpf.py BUILD STORE` checks permissive cgroup2 device-program
load/info/ID lookup, multi-attach, detach, inherited queries and removed-group
lifetime. Coverage includes dup/fork/protected exec, SCM_RIGHTS, readonly
targets, full FD tables, ENOSPC/EFAULT, versioned attributes and repeated exact
warmed FD cleanup. It verifies that return-zero programs do not enforce device
restrictions and that network hooks/maps/BTF remain unavailable. The store
needs Python and util-linux, not host BPF permission or a compiler.

### Networking

The namespace suite exercises classic socket filters on a guest netlink
socket, including truncated replies, replacement through aliases, rejected
updates and locking. `test_netlink_filter.py BUILD STORE` runs the same C
fixture in a prepared store without a guest interpreter.

`test_network_sysctl.py BUILD STORE` checks namespace-owned IPv4 parameters,
bounded parsing, coordinated port ranges, namespace isolation and writer
authority. It includes retained FDs across unshare, shared dup offsets, positional
IO, O_PATH metadata and readonly remount/detach enforcement. Host sysctls are not
written. The prepared store needs Python and util-linux.

`test_routed_network.py BUILD STORE` exercises opt-in routed IPv4 with stock
iproute2: bridge/veth topology, namespace-FD moves, routes, TCP/UDP, addressed
messages and teardown. The native resource-owner tests cover atomic netlink
mutation/ACK rollback, port conflicts, credentials and endpoint ownership.

### Proc, Sysfs And Desktop Services

`test_proc_mount_policy.py BUILD STORE` checks omission of unsupported host-kernel
controls in namespace-mounted proc, consistent lookup/enumeration, ordinary proc
binds and readonly remounts. It never writes host control files.

`test_sysfs.py BUILD STORE` checks the logical offline sysfs provider through
legacy mount and stock util-linux's descriptor API. Coverage includes live
netlink/ioctl agreement, namespace capture and authority, namespace copying,
file/directory binds, detached descriptors, cgroup nesting, metadata and
unsupported mutation errors. It also checks that native truncate cannot modify
the carriers of sysfs or cgroup controls. The prepared store needs Python,
util-linux and strace.

`test_proc_root_runtime.py BUILD STORE` checks foreign proc-root traversal,
retained roots after target exit, credential rejection, protected readers,
live fdinfo position/flags/close state and logical pidfd fields. Foreign FD
stat/statx/readlink cover sockets, pipes, deleted files, namespace handles,
close/reuse and target exit; cwd and executable metadata select guest objects.
It runs with
implicit proc and with stock `unshare --pid --fork --mount-proc`.
Foreign mount-table checks use a different root and mount namespace, verify
openat2 constraints, O_PATH/error behavior, POLLPRI changes and retained reads
after target exit. The workflow uses stock libraries and the default lazy entry.
Its selector fixture checks proc/watch/native reuse in both filter orders,
fork/exec retention, and typed netlink duplication through dup, dup3 and both
fcntl commands. Independent child cases check flags, source closure, inherited
aliases, native-width command decoding and actual netlink response readiness.

`test_thread_identity_runtime.py BUILD STORE FIXTURE --debuggers` uses the glibc
`md-thread_identity-fixture` built by `build-libc-fixtures.sh`. Ordinary and
nondumpable callers exercise recursive pthread mutexes, shared-memory clone
parent/child TID fields and kernel child clearing. Optional installed strace/GDB
must observe normal completion inside a PID namespace.
The fixture also checks explicit PI-futex rejection in a logical PID namespace,
libc's PI-mutex admission and ordinary-mutex fallback, with private/shared and
clock flags and nondumpable callers. The native PID view retains working PI
mutexes. Both workflows use stock distribution libraries.

`browser/test_browser.py --build BUILD --store STORE` checks stock Chromium's
sandbox-enabled user/PID route and JavaScript execution. These application
checks do not certify kernel-equivalent confinement or Docker Engine support.

`test_native_reads_runtime.py BUILD STORE` checks inode, bind and native reads
under the selected executor, including protected callers and managed proc-FD
observations. Use `--metadata` or `--lsof` for measurements and
`--executor shell --compare-installed` to include the installed runtime.
`--profile` enables counters on both sides of a comparison.
Bind aliases retain the opened descriptor's exact mount provenance.
Process credentials, kernel dumpability and logical namespace handles retain
their respective access rules. The filesystem directory suite also checks
direct worker observations against FD reuse, occupied table turns and typed
provider fallback, including exact descriptor cleanup. Authenticated native
service owners use native inspection rather than guest-table admission;
nondumpable owners retain the caller-side permission check.

## Guest Credential Checks

CMake's `SHROOT_BUILD_TESTS` builds `test_credentials` for the identity,
account resolution, registry and inode contracts, plus `credentials_guest` for
intercepted calls. The device runner accepts a prepared device-side OCI layout:

```sh
python tests/test_credentials_runtime.py BUILD LOCAL_LAYOUT --packages debian
python tests/test_credentials_runtime.py BUILD LOCAL_LAYOUT --packages alpine
```

The runner accepts `--executor app|shell` or `SHROOT_TEST_EXECUTOR` and creates
its own preserved-ownership image and instance under that identity. It checks independent root/non-root launches, chmod/chown/access,
hardlinks, group copying and EFAULT, nondumpable processes, per-thread raw IDs,
libc set-ID coordination, fork/exec, auxv and irreversible credential drops.
Signal checks run without a PID namespace: foreign launch/guardian targets are
rejected, including pidfds, and kill/tkill/tgkill/queued sends enforce guest IDs.
A Nix-style `setuid` plus broadcast `SIGKILL` must terminate only the matching
guest user; harmless permission probes precede it so an unfixed runtime fails
without broadcasting a destructive host signal. Same-process sends remain valid
during libc's per-thread set-ID coordination. The `signals` fixture argument
runs this subset independently of the filesystem checks.
Access checks include real/effective IDs across the whole path, empty-path
descriptor/current-directory access, fchdir and inotify registration permissions.
`--fixture ELF` additionally runs a glibc/musl build of `test_credentials_guest.c`
against the matching image. Bionic's raw set-ID wrappers are intentionally
thread-local; glibc/musl coordinate the same calls between threads.
`--packages` exercises ordinary package install/reinstall/remove scripts without
force-not-root flags. Kernel privilege remains separate from virtual guest root.
Reports retain every command and exact image/build.

`test_ipc_credentials_runtime.py BUILD DEVICE_STORE` stages the native helpers
and exercises connection/group snapshots, queued SCM_CREDENTIALS, credential
drops, forgery rejection, MSG_PEEK, recvmmsg, truncation, FD passing and an external
native endpoint. Peer queries cover full ordinary/protected FD tables, empty
and maximum 65536-group snapshots, short buffers and output-copy faults.
The native RPC fixture separately checks large segmented replies, rejected
delivery and malformed/missing continuation packets without leaking FDs.
The selected prepared store supplies stock D-Bus and a root NSS
entry. Independent root clients share its bus; a different guest user is rejected.
`--installed` uses the APK's CLI/bundle instead of staging execution helpers;
only the test programs are uploaded. `--gdbus` adds a stock GIO client.
`--custody` selects native/guest comparisons for caller termination with
a surviving CLONE_FILES peer, both ordinary and nondumpable. Send, receive and
batched receive must complete permitted operations without inheriting denials
of internal export operations. Each case checks received rights, caller exit
and the surviving descriptor table. This is separate from the outstanding
[batch publication boundary](../ipc-credentials.md#batch-publication-boundary).
For Debian's activation/FD workflow:

```sh
sh tests/build-ipc-dbus.sh PREPARED_SYSROOT BUILD/ipc-dbus
python tests/test_ipc_credentials_runtime.py BUILD DEVICE_STORE --gdbus --activation BUILD/ipc-dbus
```

The activation session discovers its service in the read-only fixture directory
via `XDG_DATA_HOME`, without modifying the distribution's service files.
It checks a stock daemon's GetConnectionUnixUser, service activation and
usable descriptor delivery in both directions, under guest UID 0 and the
launcher's actual UID. No Android Desktop, real elevation or authentication
override is used.

`test_guest_accounts_runtime.py BUILD DEVICE_STORE [--installed]` uses a disposable
Debian store with the stock passwd and D-Bus packages. It creates, modifies and
removes fixture-owned users/groups, verifies named-launch NSS/group resolution
and home ownership, and checks that a denied non-root groupadd leaves group files
unchanged. Pending package configuration must finish with both D-Bus packages
installed, a messagebus account and a clean dpkg audit. Package service-start
policy is not replaced. The runner's native/guest controls compare Unix, IP and
other netlink results while audit is explicitly unavailable in the guest.
CMake builds `guest_interfaces`; it checks raw calls, protected tasks and
application ERRNO/TRAP/KILL precedence under root, nobody and shell guest IDs.
