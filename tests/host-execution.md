# Host Execution Identities

Shroot uses one native engine for ordinary ARM64 Linux and Android application
and shell identities. Every launch retains its explicitly selected executor.
Shared fixtures use `--executor local|app|shell` or `SHROOT_TEST_EXECUTOR`;
guest credentials are a separate setting. The default `local` transport keeps
the calling process's identity. The `app` and `shell` integration adapters
select MagicDesk's real Android contexts; see [fixture transports](README.md#fixture-transports).

## Ownership

- The local executor owns only disposable fixture directories, its exact child
  process groups, output and cancellation. Native component and guest/service
  runners share that owner; they never borrow another process's wait status or
  automatically switch Android/Linux identity.
- `GuestFixtureService` runs in `:guest_probe` with the app's real UID, SELinux
  domain and inherited Android seccomp. It never loads the adapter into ART or
  changes the main process's runtime limits.
- `GuestFixtureRunner` is a bounded transport through the bundled shell. Shared
  Python drivers own test cases, environments and assertions. Receipts live in
  `cache/guest-fixtures`; the service does not own a second Linux installation.
- Native admission accepts equal real/effective application IDs with no capabilities.
  `host_policy.c` adapts host faccessat and reports unavailable
  openat2/fchmodat2 primitives to their existing owners. It does not remove the
  Android filter or implement guest permissions.
- `host_open` retains native openat2 when available. On ENOSYS, a plain open
  uses openat; NO_SYMLINKS uses a pinned, no-follow component walk. Scoped
  lookup of the retained directory itself remains atomic. Unsupported
  resolve constraints fail explicitly, never becoming an unconstrained open.
- The debug service requires MANAGE_ACTIVITY_TASKS. The driver uses the
  authorized command console to start it. Artifact IO uses a separate app-UID
  console and authenticated loopback file transfer, with no `run-as` or identity
  switch. The guest itself runs in the Zygote-launched fixture service.

UID 2000 does not enable host-SIGSYS translation. There is no global
syscall-entry tracing fallback: its per-syscall ptrace cost defeats the
efficiency requirement.

## Integration Status

### Native API And Application Delivery

Standalone [host qualification](README.md#qualified-hosts) covers Android/Termux
and ordinary ARM64 Linux. MagicDesk's prepared-userspace integration separately
passes 79 User and 70 Shell checks on Android 16: package transactions, signals,
descriptor transfer, cancellation and recovery. User checks also exercise the
exact immutable execution helpers packaged in the APK. Native hardlink and
pathname-socket controls retain each executor's actual restrictions.

Catalog integration under both identities covers installation, metadata, DNS
updates, backup/restore, concurrent launches, targeted cancellation and removal.
Storage-update checks preserve installed inode identities, metadata and hardlinks
in Base and lazy modes. X11/Wayland checks cover D-Bus, arguments, environment,
process exit and cleanup. Cross-UID connection and independent-package delivery
have their own [application acceptance](https://github.com/mekhontsev/magicdesk/blob/develop/docs/linux-applications.md#verification).
These results do not qualify every distribution or Android release.

### Runtime Boundaries

| Boundary | Implemented in the production engine | Not established |
| --- | --- | --- |
| Guest policy | Immutable capture, native validation, successful-install publication, fork/exec ownership, TSYNC admission snapshots and original-policy dispatch/CONTINUE | General sandbox application coverage |
| Signals | Logical SIGSYS actions, private/shared pending queues, signalfd/read/readv, poll/epoll, temporary masks and kernel handler-entry frames; nested/nonlocal handlers, rt_sigreturn and proc/debugger projection | Other firmware and physical kernel 5.15; virtual epoll exclusive/wakeup policies remain explicitly unsupported |
| Notifications | Guest NEW_LISTENER installation, original-call dispatch/CONTINUE, interruption/restart, ADDFD, protected input capture and shared FD ownership | Broader concurrent exit/exec and sandbox application coverage |
| Protected proc | Task-affine descriptor/metadata capture and bounded process-directory snapshots, resumed filesystem walks, live umask reads and virtual dumpability with common inspection checks | Full foreign-target application coverage |
| Robust mutexes | Managed list registration/query, atomic owner-death cleanup and native wakes under User and logical PID namespaces; Shell outside PID namespaces retains native cleanup | Priority inheritance is not emulated; native-kernel limitations and full application acceptance remain separate qualifications. |
| Optional rseq registration | Host-denied `rseq` returns ENOSYS after original guest-policy admission; permitted calls remain native | No emulated restartable sequences. |
| Optional NUMA policy | Host-denied `get_mempolicy`, `set_mempolicy` and `mbind` return ENOSYS after guest-policy admission; permitted native calls are unchanged | No emulated NUMA placement; applications must use their ordinary non-NUMA fallback. |
| Optional resource comparison | Host-denied `kcmp` returns ENOSYS after guest-policy admission; permitted calls retain PID translation and access checks | No synthetic equality verdict; applications use their ordinary fallback when the host cannot compare resources. |
| Optional clock discipline | Host-denied `adjtimex` and `clock_adjtime` return ENOSYS; permitted native calls are unchanged | No fabricated NTP synchronization or clock adjustment; ordinary clocks remain native. |
| Device workflows | Per-distribution init, container, VM, k3s, browser/GPU and development-tool receipts below; shared ABI/debugger/policy/signal suites from a real app UID | Unrun scenarios and unresolved failures in the per-distribution tables; real kernel 5.15 and other firmware |

A component test is not an end-to-end application workflow. Guest listeners
use the shared control-file provider because Linux rejects a second native
NEW_LISTENER in Shroot's existing kernel-listener chain. Standalone protocol
oracles do not substitute for the shared production notification tests.
The Alpine debugger run covers GDB, LLDB, gdbserver, strace and Callgrind.
Its toolchain lacks gcrt1.o for gprof, and Android denies perf_event; those
capabilities are recorded as unavailable, not passed debugger workflows.

### Shared Mechanism Checks

`mount-graph`, `mount-namespace`, `mount-flags`, `supervisor-state`,
`private-memory` and `fs-dispatch` pass under both User and Shell with the native
build bundled in APK
`939cbff8652a1272176a2ba8eaf9724754522f91cc0c1f1a9a81d477b6f94204`.
User runs use that installed APK; Shell stages the same native build directly.
Receipts are `build/matrix-followup-20261110/CASE-{app,shell}-subtree5.json`.
They cover subtree/ancestor retirement and complete namespace snapshots,
retained memory actors, cancellation and exactly-once file completion across
quiescence owners. Every fixture releases its executor and owned resources.

The resource/network ownership model and guest cgroup suite also pass under
both executors with the native build bundled in APK
`e28f3820fcbba7d1540db8f6ac2c7c1b9c220b0e52323da7e5c7adcd54a20300`.
Receipts are `build/matrix-followup-20261110/cgroup-{app,shell}-flow8.json`.
Coverage includes 1152 distinct retained UDP clients for each address family,
TCP admission while those UDP identities remain live, atomic conntrack flush
and descriptor cleanup. Fourteen IPv4/IPv6 lifetime cases cross the real UDP
idle deadline: private and published endpoints, connected reply-first traffic,
explicit deletion and multicast. No packet is retried to hide failed delivery.
Four further IPv4/IPv6 cases delete and recreate the peer namespace: an unbound
client retains native connected IO, while an explicit interface binding must not
silently follow the replacement link.
These component checks do not substitute for nested container network workflows.

Protected native-capture cases deliberately use an unadapted nondumpable child.
Guest `PR_SET_DUMPABLE` remains virtualized under both executors; that fixture
does not imply ordinary guest processes become natively unreadable.

## Signal And Policy Admission

`seccomp_install.h` classifies both filter installation APIs and their native
results. A listener FD, including zero, is success; a positive-TID TSYNC failure
is not. `seccomp_policy` owns immutable original instructions, bounded cBPF
evaluation and shared ancestry. Task attachments are distinct from references
held by descriptors or in-flight operations. Replacing a head first attaches
its successor so an ancestor listener cannot observe a false last-user HUP.

`seccomp_capture` borrows a peer-read-only buffer through native installation
or confirmed task death. The supervisor retains the pre-seal writer, which the
guest must not inherit. The mapping turn prevents replacement of the captured
image during installation. Original-policy and guest-memory ownership stay in
their existing modules.

Both execution identities route admitted completions through an owned service
gate while retaining application-site kernel admission. Cold Android-denied filesystem
and SysV IPC calls are admitted against the original guest policy before
dispatch. ERRNO, TRAP and KILL tests preserve their distinct outcomes.
Guest TRACE data is not an internal selector identity; without supported guest
TRACESECCOMP observation it returns ENOSYS. An immutable may-TRACE hint avoids
a BPF walk on every ordinary selector stop.

`signal_actions` owns dispositions: CLONE_SIGHAND shares them, fork copies
them, and exec retains ignored dispositions. `signal_view` translates logical
state. `signal_operation` owns fault-aware exchanges, queue consumption and
deadlines without registers. The resident entry executes its typed copy/native
actions; `task_signal_control` supplies the Base transport for the same model.
Installed handler veneers restore original siginfo and the logical mask in the
kernel-built frame, then acknowledge their retained packet before entering the
application handler. This needs no additional ptrace stop unless a competing
memory mutation requires acknowledgement. Admission of that task's next
execution checkpoint rechecks the packet acknowledgement, whether it is a
kernel stop, notification or shared-channel request. A commit after the shared
event-loop scan cannot leave the handler's syscall behind stale entry ownership.
Failed frame construction releases
the packet and preserves the kernel's SIGSEGV and disposition behavior. An
unchanged exclusive native handler also needs no extra entry stop; untranslated
handler frames use the bounded PTRACE_INTERRUPT commit when required.
Nonlocal exits do not depend on a return hook. Resident mask updates commit the
native effect and logical SIGSYS view before copying the previous mask out;
Base retains its admitted syscall and exit owner. Both preserve pointer
validation and error/commit ordering. Protected copying uses
process_vm self-copy through the existing task owner when native inspection is
unavailable. Guest dumpability belongs to the common process-access owner;
runtime copying does not change that logical policy.
Metadata-only `O_PATH` opens retain proc inode access without admitting its
contents. Reopening such a pin applies the same guest permission and inspection
checks as a pathname open. Memory pins still publish address-space exposure,
including when inherited across fork, so lazy rewriting cannot treat them as
private memory.

Host-signal setup prepares the same peer-read-only pool used for filter images.
Eligible signal returns snapshot their kernel input there under the address-space
owner, without a dedicated syscall-exit stop. This is independent of whether
the application installs a filter; hosts that need no signal translation retain
their native path. Unrelocatable frames, debugger-owned returns and pending
delivery queues keep the observed kernel path. A queued carrier may borrow the
mask only after signal return has restored the application's context.

The `proc_file` status projection hides temporary service masks and the guest
debugger callback exposes logical SIGSYS state without adding a periodic query or touching ordinary file
IO. `signal_pending` owns private versus shared SIGSYS coalescing and consumption
tokens; other signals remain in their native queues. Guest sends preserve their
generation scope. External delivery already selected by the kernel retains that
task rather than inferring the target from `si_code`.

`signal_fd` shares descriptor masks through the common OFD model. Reads, vectored
reads, updates, nonblocking mode, fork and typed descriptor transfer use the same
task signal owner. Its epoll wait domain follows CLONE_SIGHAND, independently of
the CLONE_THREAD pending group. Ordinary exec retains that domain; exec detaches
it when handlers were shared with another process. Logical ET/ONESHOT events
commit after successful output publication; native events first use the kernel's
output validation. No mapping turn or shared transport slot survives a blocking
task-queue wait. Native masked/timed waits use the same private-stack argument
ownership. Temporary-mask tests cover ppoll, pselect6, epoll_pwait/pwait2
and sigsuspend, with pending/late signals, timeout, EINTR, sigreturn and longjmp.
Handler admission retains the wait's temporary delivery mask until frame entry:
the kernel's `PTRACE_GETSIGMASK` exposes the saved return mask while
`TIF_RESTORE_SIGMASK` is set, not the mask selecting that signal.

TSYNC quiesces only the affected group during installation and retains the old
immutable policy for observed admissions and pending forced host signals.
Both app UID and UID 2000 use one notification lifecycle: the supervisor
publishes a public ID only after acquiring its owned kernel carrier.
Already published notifications retain their IDs across installation. CONTINUE
and adapted output publication finish the admitted call through owned service
gates, not a second application admission. The next application call sees the
new policy. Ordinary calls incur neither a TSYNC scan nor global entry tracing.

SIGSYS must not be indiscriminately suppressed. A genuine guest TRAP can force
the kernel's default disposition when blocked or ignored; an Android denial
of an emulated operation must not alter the application's disposition.
See the baseline kernel's
[forced-signal implementation](https://github.com/torvalds/linux/blob/v5.15/kernel/signal.c).
Cancellation at a ptrace entry is also distinct from cancellation after seccomp:
an inherited filter can still reject syscall number -1.

## Notification Ownership

`seccomp_notify` supplies RECV/SEND/ID_VALID and readiness through the shared
control-file provider and wakeup. Notification IDs have a hash index and RECV
uses a ready queue. POLLIN reflects readable requests, not cancelled
ones. An unread withdrawal leaves one receive admission: RECV takes
the next live request first or returns ENOENT instead of blocking.
Cancellation after RECV does not leave another admission.

RECV holds its message through the adapter's terminal copy acknowledgement.
EFAULT or receiver cancellation requeues an unanswered message. A committed
SEND cannot be undone by a later copy failure or sender death. Last listener
close replies ENOSYS to unanswered callers. Pending calls retain queue state,
not the listener descriptor.

Each winning policy node observes its exact listener through the shared weak
OFD owner, never an ancestor listener or a recycled descriptor number. Dup and
SCM_RIGHTS retain that OFD. O_PATH reopening retains metadata only. Caller PID
numbers are captured once and translated to the receiver's retained namespace;
an invisible caller is reported as PID zero.

ADDFD reuses `fd_install`, including atomic SEND, fixed-slot replacement,
shared OFD position and descriptor metadata. Typed ioctl admission captures
input FDs through the existing file-table owner. Denied external access uses
task-affine capture without changing dumpability; ordinary file IO is unchanged.
Borrowed waits preserve native EINTR/restart decisions without re-executing
the internal service call at the restored application boundary.

Coordinator tests cover eight concurrent receivers, 512 exact replies,
mutable sender memory, cancellation, copy/SEND races, descriptor zero, fork,
SCM_RIGHTS, listener closure, task-user HUP and receiver PID views. Production
tests exercise original native and cold adapted calls, rejected installations,
signal interruption/restart and descriptor transfer. The internal Shroot
listener is never exposed as a guest FD.

## Running Tests

Use an awake, unlocked device with MagicDesk MCP configured. Close an active
Desktop through production cleanup before replacing the APK.

```sh
app=/path/to/magicdesk-android
export PYTHONPATH="$app/tests/shroot"
export SHROOT_SOURCE="$PWD"
export SHROOT_TEST_ADAPTER=magicdesk_executor
(cd "$app" && ./gradlew :app:assembleDebug -PMAGICDESK_GUEST_FIXTURES=true)
python "$app/tests/shroot/fixture_app.py" \
  --apk "$app/app/build/outputs/apk/debug/app-debug.apk" --command 'id; shroot list'

export SHROOT_TEST_EXECUTOR=app
build="$app/app/build/shroot"
python tests/test_resources.py "$build" --case all
python tests/test_resources.py "$build" --case private-memory
python tests/test_guest_policy.py --build "$build" --name alpine
python tests/test_clone3.py --build "$build" --name alpine
```

The same drivers accept `SHROOT_TEST_EXECUTOR=shell` for UID 2000. Where exposed,
`--executor` overrides that environment setting. Select a recipe-installed
environment owned by that executor; no test silently switches identity or
copies another identity's distribution. Guest credentials remain explicit.

The shared policy driver covers original BPF admission, TSYNC, listeners,
ADDFD, handler state, signalfd and masked waits in both Lazy/Base modes.
`--group`, `--case` and `--entry` select focused checks without changing their
assertions. Debugger coverage belongs to `test_debugger_runtime.py`; memory
coverage belongs to `test_resources.py --case private-memory`, not to
another app-only suite.

For the `app` adapter, fixtures are debug-only APK executables. It verifies their exact
ELF digests before use. Native tests execute immutable packaged ELFs; guest
mounts receive regular byte copies. Writable app data is never made directly
executable. The file adapter transports inert bytes and verifies SHA-256; it
does not supply the fixture's execution identity.

Reports retain real UID, SELinux domain, kernel, firmware, build identity,
commands and results. Full logs use authenticated, SHA-256-checked loopback
transfer, which requires the runner on the same device. The transport verifies
that the main MagicDesk process survives.
An observation timeout is not completion or permission to replay a command.
Recover the exact launch with `fixture_app.py --observe-run RUN_ID`.
The executor cleans that run's private artifacts after verified download and
cancels only commands it owns.

### Borrowing An Installed Environment

On a rooted local test phone, `borrowed_store.py` temporarily exposes an inactive
Shell installation to the real app executor without copying its rootfs. The
shared `FixtureExecutor` still owns guest execution; `su` prepares host access
only. Production User and Shell libraries remain separate.

```sh
python "$APP_TESTS/test_borrowed_environment.py" \
  --name steamos --command 'cat /etc/os-release; id' \
  --output build/borrowed-steamos
```

The driver runs the same command under Shell, User, then Shell again. `--script`
accepts a local guest shell script instead. Existing `Suite` fixtures can use
`with BorrowedStore(app_suite, library, store) as borrowed` and pass
`borrowed.store` to their ordinary raw-store checks. No duplicate app-only
functional suite is needed.

`BorrowedStore(..., retain=True)` explicitly keeps access for a later test batch.
Its mountpoints live under the app's `no_backup/borrowed-stores`, not Android's
purgeable cache. The helper then exits without restoring access; use its journal
to restore explicitly after stopping the guest. The Shell path remains inaccessible
while its host ownership/labels belong to User. Do not launch either identity
against this store outside the selected test batch.

Preparation retains the catalog lock and requires exclusive native lifetime
locks on the store and its complete source closure. Relative source paths,
physical inode identities, file modes and guest metadata remain intact. Private
bind mounts and temporary host ownership/SELinux labels provide access; no
global SELinux policy change is made. Mixed host access metadata, host file
capabilities, external physical hardlinks and existing nested mounts are rejected
before changing access. Large installations require a metadata walk; borrow once
for a batch, not once for each test case.

Without `retain=True`, completion or coordinator EOF restores host access.
Preparation failures also trigger recovery, even when retention was requested.
The helper checks the entire mount set before detaching the recorded binds,
then restores access and removes only empty directories it created and can
still identify. A live guest, unexpected mount or changed store identity
blocks restoration.

After a killed helper, stop its exact guest launch and run the same helper as
root in the global mount namespace with
`restore --journal /absolute/path/borrow-ID.json`. Keep the journal until it
records `restored: true`. Restore before rebooting: the journal checks live
device and inode numbers, which need not survive a reboot.

This is an access handoff, not a snapshot: guest file changes persist. Use
non-destructive checks or clean up their owned files. Root is a requirement of
this local testing helper, not of User-mode Shroot.

Between distribution batches, stop the owned guests and use the native image
helper's `maintain STORE` under the store's current executor to reclaim unused
projections, detached objects and untracked physical allocations. A live owner must still fail
with EBUSY. Do not delete a borrowed mountpoint as if it were a disposable copy:
it exposes the original installed data. Restore access only after maintenance
finishes, retaining the same journal.

## Robust Mutex Qualification

On NX809J / Linux 6.12.23, app UID 10647 passes all twenty libc robust cases,
thread identity and PI admission/fallback checks in both SteamOS glibc and
Alpine musl. This includes owner death after nonleader exec, childless ECHILD,
NULL waitid output, WNOWAIT, stop/continue, __WNOTHREAD, signalfd and adoption.
The installed APK build is
`0c5f7d1ac84d34ae509650f676e0848fc630e42cac57a98575652e5a45a48ee6`.
Receipts:

- `build/matrix-close-steamos/robust-integrated-23/oci-services-9bd52cb78d294437a3259836c1634269.json`
- `build/matrix-close-alpine/thread-identity-23/oci-services-c436fb92c18943d39f9515e0f396e6c9.json`
- SteamOS strace/GDB thread-identity regression:
  `build/matrix-close-steamos/robust-debuggers-23/oci-services-687016d5ecb5481e8edf184b4399f0e9.json`

Shell's Armtix/glibc static control passes all ten managed PID-namespace cases.
Outside that namespace, the nonleader-exec case fails identically under native
Android and Shroot: the process-shared mutex times out instead of reporting
EOWNERDEAD. The other nine cases pass in both controls. This is a qualified
native-kernel limitation (**U**), not a managed-path pass or a reason to weaken
the assertion. Receipt:
`build/matrix-close-armtix/robust-native-23/oci-services-9075427615e14606a8a2ace6b89ea99b.json`.
Shell keeps native registration outside logical PID namespaces.

The component suite tests bounded traversal and fourteen retained-executor
lifecycle cases, separately from libc integration. App receipt:
`build/matrix-close-steamos/robust-components-app-23.json`; Shell receipt:
`build/matrix-close-steamos/robust-components-shell-24.json`.
Supervisor-state and event-fairness suites pass under both executors, including
exhausted wait-output buffers and worker progress under continuous ptrace stops:
`build/matrix-close-steamos/robust-{supervisor,fairness}-{app,shell}-24.json`.
These component reruns use APK
`d9c1d46c6dfb145de4830eee2bc1662bbeee865864ba9b918519361c65b38143`.
Application acceptance is separate from these runtime checks. On APK
`2a97867ea16e958af6da5ee381094be1d6f818ce5150721f1a3f5fc435df81af`,
Steam client 1792618285 and its stock webhelper render the library and selected
game details in offscreen Plasma/Wayland and accept input and forwarded commands.
Evidence is under `build/matrix-close-steamos/steam-robust-30/`, with
`steam-final.png`, `steam-details-final.png` and command logs.
Normal shutdown leaves no client or webhelper while 100 sandboxed systemd
services run four at a time; see
`build/matrix-close-steamos/steam-final-{exited,services}-30.log` and the
`steam-final-30` session artifacts.
This qualifies the client, not game execution or a sandbox claim for
Valve's own webhelper launch policy. Alpine Podman qualifies its full booted
workflow on the same APK; see [Alpine User](#alpine-user).

The shared supervisor-state suite passes under User and Shell on this APK:
`build/matrix-close-steamos/robust-supervisor-{app,shell}-30.json`.
It exercises robust creation/retirement alongside the other quiescence owners,
including retained memory-repair stops, superseding terminal events, parked
checkpoint ownership and parent/child exit admission.
The mount API suite passes under User with SteamOS glibc and Shell with Armtix
glibc, including libc mount-table rereads under signals without SA_RESTART:

- `build/matrix-close-steamos/mount-api-app-30/oci-services-00377304263345f882d4e6785f40d904.json`
- `build/matrix-close-armtix/mount-api-shell-30/oci-services-c35cf3b4f0544a5db298c7a21e66a882.json`

SteamOS also passes a four-thread mount-table stress test and 100 service
launches, four at a time, retaining ProtectHostname, PrivateTmp and
ProtectSystem=strict: `build/matrix-close-steamos/mountinfo-signals-30.log`
and `build/matrix-close-steamos/mount-stress-30.log`.
No result here establishes untested kernel/firmware compatibility.
