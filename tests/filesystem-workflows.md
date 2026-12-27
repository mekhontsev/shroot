# Filesystem And OCI Fixtures

[Fixture guide](README.md) | [Native architecture](../architecture.md)

OCI images, mount views, storage semantics and file-watch workflows. Use disposable environments for mutation and failure-injection tests.

- [OCI And Filesystem View Checks](#oci-and-filesystem-view-checks)
- [Native Names And Publication](#native-names-and-publication)
- [Resource Ownership Checks](#resource-ownership-checks)
- [OCI and service checks](../images.md#checks)
- [Distribution qualification](validation-matrix.md)
- [Watch Transport Controls](#watch-transport-controls)
- [Production Watch Checks](#production-watch-checks)

## OCI And Filesystem View Checks

Transient-store checks retain a journal across SIGKILL at object publication,
namespace staging and commit. Reconnect and transferred custody preserve the
temporary durability policy and exact final cleanup. Persistent-store checks
assert WAL with synchronous NORMAL and explicit durability barriers independently; retained-directory journal access also
survives renaming the store while two connections remain open.
Checks include pre-checkpoint wakeup for namespace-only changes, bounded WAL
reuse, descriptor-cache admission across foreign writes, and bounded SQLite FD
retention with exact release after the final connection.

`test_resources.py BUILD --case durability` runs inode-owner and real guest
checks under the selected executor's UID. It covers data/WAL sync failures, allocation
reserve publication and reuse, four concurrent writers, directory-watch events,
snapshot-local inventory and modeled loss of uncheckpointed WAL. Guest calls run
with ordinary and nondumpable/seccomp-filtered processes, including retained
unlinked FDs, O_SYNC, tmpfs, writable-overlay remounts and native attachment
barriers. Native attachments do not acquire guest hardlink/FIFO permissions.
The same checks run in `--case all`; `--case stores` includes the inode-owner
part. Process kills and the WAL-loss model do not simulate physical power loss.

## Native Names And Publication

`test_resources.py BUILD --case stores` includes the production native-leaf and
publication owners. These checks use the default representation, not a feature
flag or an alternate provider. Ordinary eligible creation under a guest-owned
virtual-permission directory must perform zero SQL writes, xattr operations and
forced synchronization. Non-root creation and exceptional initial modes use
native names with one synced sparse-metadata preparation before publication,
still without SQL writes. Physical-permission import directories, default ACLs
and overlay projections retain catalogue allocation.

The matrix covers mixed directory enumeration and transferable offsets, retained
and unlinked FDs, O_PATH metadata, ACL/capability updates, Landlock inode pins,
native and mixed watch streams, hardlink promotion, sealing, snapshot COW,
overlay admission and portable backup/restore. Publication tests interrupt each
durable phase and recovery itself, inject IO errors, and check both cold and
already-open owners. Sparse-metadata transitions get separate interruption and
error injection, including private preparation before publishing non-root names.
Stable O_PATH nofollow sources must preserve the same inode after guest
rename/unlink; the buffered-open runtime fixture uses a guest-created parent
and forbids hidden socket RPC. Format-17 revision admission must preserve existing data and
reject a metadata upgrade while another owner holds the old revision.
Frozen SQL for each format-17 revision and sparse-metadata literals are
independent of current creation code. Tests compare upgraded/fresh schemas,
read migrated attributes through hardlinks, inject ENOSPC and death around
revision commits, and reject full
audits or schema admission on file-operation paths. The suite also checks
an independently generated OCI snapshot, native-revision export/restore and distinct source
dependencies across persistent scopes. Reopened COW generations must address
their original source bodies directly and keep independent writes.

`test_execfd.c`, built by `build-libc-fixtures.sh`, additionally copies a fresh
ELF, executes its O_PATH/CLOEXEC descriptor before and after unlink, closes all
inherited descriptors and reads the image through local and foreign proc paths.
It checks metadata, inode identity, writable-open rejection and proc-image
reexec. `test_landlock_guest.c` denies execution of attached and unlinked fresh
copies through preopened descriptors. Run both as guest `0:0` and `2000:2000`;
both exercise native-name allocation. Changing the guest UID does not change
the host executor. The fixture executable must belong to the selected guest user
for its sticky-directory link/unlink controls.

These are process-death and injected-error checks, not physical power-loss tests.
Chromium's separate browser workflow verifies the application-filter path with
its sandbox enabled; it is not replaced by filesystem component assertions.

## Resource Ownership Checks

Build `resource_guest` and `test_task_resources` with
`SHROOT_BUILD_TESTS=ON`. Run the resource owner directly for component
checks. The runner compares native controls with intercepted guests under
the [selected executor](README.md#fixture-transports), local by default:

```sh
python tests/test_resources.py BUILD
python tests/test_resources.py BUILD --case fs-buffer
```

The runner owns disposable stores and removes them unless `--keep` is selected.
For the full suite with the Android Shell adapter, `--executor shell --compare-installed`
adds matched metadata/spawn controls against the installed runtime.
Instrumented counters remain separate from timings. See
[resource verification](../resource-tests.md) for detailed assertions.
This guide indexes those checks rather than maintaining a second copy:

| Area | Focused cases | Contract |
| --- | --- | --- |
| Live readonly policy, graph publication, copied views and retained dirfds | `mount-policy`, `mount-graph`, `mount-namespace` | [Mount views](../mount-views.md) |
| Portable store/lower leases, authenticated origins and owner death | `inode-custody`, `origin-transfer`, `ipc-origins`, `ipc-origin-guest` | [Origin transfer](../mount-views.md#authenticated-origin-transfer) |
| Peer agreement, scoped rendezvous, ancillary formats and message custody | `ipc-peer`, `ipc-paths`, `ipc-ancillary`, `fd-messages` | [Unix IPC](../ipc-credentials.md) |
| Exact FD publication, terminal receipts, quotas and protected callers | `fd-observation`, `fd-handoff`, `fd-custody`, `fd-custody-dirfd`, `fd-custody-nofollow` | [Descriptor origins](../descriptor-origins.md) |
| Captured paths, checked output, native results and transfer cancellation | `fs-buffer`, `fs-dispatch`, `fs-results`, `fs-signals`, `fs-export`, `fs-return`, `fs-directory`, `fs-capture` | [Filesystem service](../filesystem-service.md) |
| Proc images, cwd, executable custody and restricted descriptors | `proc-custody`, `exec-custody`, `restricted-descriptors` | [Process resources](../process-resources.md) |
| Concurrent progress, ordered completion and descendant cleanup | `control-event`, `event-fairness`, `ofd-order`, `open-job`, `launch-cancel`, `rpc` | [Resource verification](../resource-tests.md) |
| Store recovery and lifetime | `stores`, `durability`, `transient-store` | [Inode store](../inode-store.md) |
| Minimum-kernel routes and mandatory-operation failure | `kernel-baseline` | [Kernel compatibility](../kernel-compatibility.md) |

The kernel-baseline case disables PIDFD_THREAD and exercises the existing fallback;
this does not replace testing on the minimum kernel. Missing Shroot
capabilities must leave independent shell execution available.

Mapped request/output checks include invalid and guard-page paths, relative cwd
and dirfd, live umask, closed/reused descriptors, signal cancellation and
ordinary/protected/application-filtered callers. A fallback-only success is not
proof of the optimized route: retain the route/custody counters.

Origin and graph fixtures check malformed parcels, source exit, queued rights,
forwarding, allocation/FD-exhaustion rollback and exact final release. They do
not establish transparent application mount-origin transfer merely by importing
a component parcel. Source/message association, store authorization and receiver
publication each need their own proof.

### Descriptor Capacity

`buffer-descriptors` fills the table before the first result and checks zero
and one free slot, both close-on-exec settings, protected callers, repeated
reads and a CLONE_FILES peer that survives the opener. `proc-open-slots`
collects its comparison data in the target to avoid prewarming the reader.
The native `fd-observation` suite detaches at marker consumption and again
after kernel installation but before acknowledgement. Only the latter
publishes a descriptor, including when its number is zero.

### Optional Transport Experiments

`fd-parcel`, `pidfd-table` and `mapping-task` are isolated experiments, not
new default runtime prerequisites. Keep their reports separate from the default
resource suite. In particular:
- A private parcel consumes a receiving slot; a relay adds a send that can hit
  the actual UID's in-flight-rights quota before native direct delivery does.
- A preallocated receiver slot does not establish ownership across arbitrary
  close_range, exec, table sharing or reduced limits.
- Protected-provider pidfd_getfd denial and io_uring unavailability are capability
  results, not reasons to disable guest protection or elevate the executor.
- Carrier agreement cannot change an existing NATIVE connection into ORIGINS_V1.
  Native peers must never receive private framing.

The [resource verification guide](../resource-tests.md#message-origin-checks)
retains candidate semantics, rejected alternatives and quota comparisons.

## Watch Transport Controls

```sh
python tests/test_watch_runtime.py BUILD --contracts
```

The production watch runner also executes the native transport controls built
by CMake's `SHROOT_BUILD_TESTS`: `watch_queue`, `watch_read` and
`watch_activation`. Use the local executor or choose an Android adapter
through `--executor` or `SHROOT_TEST_EXECUTOR`. Only the Android app adapter
requires a matching fixture-enabled debug APK.

The single-owner queue retains whole inotify records, adjacent coalescing,
bounded overflow and rejected-delivery state. Its stream socket carries readiness only.
Tests cover poll/edge-triggered epoll, short buffers, descriptor flags, dup,
SCM_RIGHTS lifetime, and a stolen marker failing without blocking the owner.
The owner does not retain a guest read end between operations. Record storage
is recycled up to its high-water mark; reads use caller-owned scratch memory.

The tracer fixture compares lazy process-wide and FD-selected read interception.
It checks zero ordinary-read stops before activation, short-record errors,
notification cancellation, EINTR, SA_RESTART and the application's signal context.
The FD-selected control additionally checks zero stops on unrelated reads after
activation, and validates the retained kernel-object identity after descriptor-number
reuse. Its microtimings describe this native fixture only, not GUI latency or
production-runtime overhead. Output memory is fixture-owned shared memory;
protected memory transfer and concurrent buffer mutation are not certified.

Two blocking transports have separate limits. A predeclared notification gate
uses the existing listener, but a filter admitting only the original read site
rejects it. The native same-site read control preserves that filter and signal
context, but is single-reader only: it restores a consumed readiness marker before
reading the queue. It does not implement production concurrent-reader ownership
or empty zero-length reads. Native inotify controls establish that an empty
nonblocking zero-length read returns EAGAIN, and that a record cannot span two
short readv vectors on the tested kernel. The mediated readv fixture exercises
only error/short-result completion within the first vector.

Activation controls explicitly observe EBUSY for a second USER_NOTIF listener,
ENOSYS rather than listener inheritance for a listenerless notification filter,
and TSYNC rejection after a peer diverges its filter chain. These are verified
limitations, not successful runtime workarounds. Production integration and
its ownership limits are described in the [watch contract](../watches.md).

## Production Watch Checks

Run the guest registration control in Base and Lazy without an installed distribution:

```sh
python tests/test_resources.py BUILD_DIRECTORY --executor local --case watch-registration
```

The C fixture checks the store, a tmpfs and a bind alias. Registration,
updates and failed exclusive creation must leave the queue empty. Data
opens check live flags, aliases, final close and one-shot retirement. Use
a real kernel that reports `O_PATH` activity to cover observable private
pins; a syscall profile alone cannot reproduce those events.

Configure Shroot with `-DSHROOT_BUILD_TESTS=ON`, then build
`bootstrap supervisor run service capabilities watch_guest watch_launch watch_store
watch_queue watch_read watch_activation`.
`test_watch_runtime.py BUILD_DIRECTORY` stages immutable production binaries
through the shared fixture executor, imports a fresh disposable store owned by
that executor and checks real guest libc inotify calls. It runs the store
fixture with `--open-burst` (three batches of 40,000 unrelated opens).
The component fixture checks the same transitions directly: unrelated IO
must neither wake the worker nor leave an event for the guest.
It neither installs an APK nor changes Desktop or access settings.
`--user 0:0` selects guest root, including the independent watcher/writer
launches, so newly created regular files exercise native names. The default
`--user 2000:2000` checks non-root creation and its sparse metadata; neither
changes Android UID.

For a focused check, run `ctest -R '^guest_native_name_events$'`.
It runs one C workload directly on a native directory, then through a
guest bind of the same directory in Base and Lazy. It checks watch
registration, intermediate lookups, reopening data through `/proc/self/fd`,
creation, rename and unlink against
the expected inotify events. Run it on the target kernel: a compatibility
profile does not change the host filesystem's notification behavior.

The mount component's `--data-reopen WORKDIR` case checks the filesystem
owner separately: reopening a regular file or directory on a native mount
works with one FD slot left, a stored file adds only one live FD, and
releasing the reopened FD's origin does not emit a close event.

`--mount-transport WORKDIR` checks that local binds and lookups do not
require a socket or permission to send FDs. Export is checked separately
with nested host mounts, a constrained FD table, and denied socket operations.
The full `--mount-graph` stress case holds 4096 mounts and their exported and
imported descriptors at once. For that case use `test_kernel_vm.py --nofile
65536`; omit the option to retain the kernel's initial test-user limits.

The suite covers directory/name events, rename cookies, file-data events,
read/readv/FIONREAD boundaries, concurrent readers, dup/fcntl, queued SCM_RIGHTS
through recvmsg/recvmmsg, descriptor reuse, EINTR/SA_RESTART and 64 execs.
The complete glibc/musl suite runs again with dumpability disabled. An external
observer verifies the sender and active filter mode without opening a guest
proc FD. It also checks the physical filter count across exec, receive and
descriptor churn when host procfs exposes `Seccomp_filters`. Otherwise it
reports the count as unavailable; mode alone cannot establish stack depth.
`receive-filtered` runs in Base and Lazy. A guest filter denies further
filter installation and `MSG_PEEK`. The denied peek leaves the queue,
descriptor table and both filter counts unchanged. Receiving an inotify FD
for the first time can install one private selector; receiving it again at
the same number via `recvmmsg` must install none. The guest still sees only
its own filter. Both deliveries must carry the tagged message, a readable
inotify event and working pipe aliases; closing the last writer must give EOF.
Churn checks 7,680 distinct duplicate targets without unbounded filter
growth. An aggregate interception counter detects accidental ordinary-read tracing
in the unsaturated case. Two independent observers receive a third launch's
mutations. Store controls verify rollback after SIGKILL, last-reader retirement
and journal-overflow notification. Reports retain exact uploads, identities,
commands and results; a timeout is a failure, not completion evidence.

`build-watch-libc-fixture.sh glibc|musl SYSROOT OUTPUT` builds the same guest
fixture with that userspace's libc. Pass its `rootfs.tar.gz` as `--rootfs`.
The archive supplies both `/bin/watch` and its matching loader; without
`--rootfs` the runner stages the native build's watch executable.
Use `--contracts` with the additional CMake targets `test_inodes test_import
test_rpc` for namespace/import/RPC regressions under the same executor identity.
Host-policy exclusions in the import fixture remain reported as LIMIT.

The GIO fixture links the stock Linux library and requires its inotify backend,
not a fallback poller. Its readiness follows successful registration; a separate
writer creates, renames and deletes the file. The D-Bus check registers ordinary
session-config watches and completes a bus request. It checks the named
`WATCH_PATH` counter, not a hardcoded operation number. The prepared NSS files
contain both guest users. A guest-root D-Bus warning about raising the host hard
FD limit to 65536 is retained as an explicit report limit; watch and bus failures
are not ignored. Build-only prepared inputs:

```sh
node tests/prepare.mjs build/watch-gio-sysroot --package libglib2.0-dev
sh tests/build-watch-gio.sh build/watch-gio-sysroot/sysroot build/watch-gio
python tests/prepare-watch-userspace.py PREPARED_DEBIAN_ROOTFS build/watch-userspace.tar.gz
python tests/test_watch_runtime.py BUILD_DIRECTORY \
    --userspace build/watch-userspace.tar.gz --gio build/watch-gio --contracts
```

Native fixtures and Linux libraries are not shipped in the APK. These focused
checks do not certify arbitrary application filters, cross-supervisor FD
transfer, all GUI workflows or performance against PRoot.

To check directory watches in real applications, edit a document from
another launch, accept Mousepad's reload and compare the clipboard text.
Create a file externally in an open Thunar folder, rename the visible
selection and verify the result from another process. Move the current
folder and check Thunar's parent navigation. Both clients must exit cleanly.

The guest fixture's `aliases DIRECTORY` command prints data-event attribution
before/after rename, unlink and last close with two hardlink names. It is a
characterization, not an assertion of exact Linux dentry history. Native controls
must report host hardlink permission denial rather than substituting copies.
