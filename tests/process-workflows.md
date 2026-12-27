# Process And Resource Fixtures

Select a [fixture executor](README.md#fixture-transports) and a disposable store.
For native, model-level assertions use [resource verification](../resource-tests.md).

## Process Limits And Providers

`test_resources.py BUILD --case cgroup` runs the native ownership model and
isolated guest cgroup tests in Base and lazy modes. It covers controller
publication/retirement, policy validation, hierarchical PID limits, threads,
clone3 target admission, zombie/reap accounting, poll notifications, sampled
CPU/RSS and cgroup namespaces. Repeat with `--kernel-profile linux-5.15` for
capability-fallback coverage; this is not a substitute for a physical 5.15 kernel.
CPU quotas, cpuset affinity and memory limits are retained policies, not enforced
controls. `memory.events`/`.local` must remain quiet after the initial read and
retire on group/controller removal. These tests keep that boundary explicit.

`test_resources.py BUILD --case kmsg` runs the private journal fixture in Base
and Lazy using a disposable store. It checks record formatting, cursor sharing,
edge- and level-triggered readiness, blocking reads, overrun and permissions.
`test_kmsg.py BUILD STORE --machine-entry` (or `--base`) runs the same C fixture
in a prepared store. Neither test reads host logs or observes host OOM events.
`test_proc_policy.py` covers private proc inventories and advisory kernel-policy
values through original and newly mounted proc views, including denied writers
and explicitly rejected strict overcommit. Repeat supported fixtures with
`--kernel-profile linux-5.15` to exercise capability fallbacks.

`test_clone3.py --build BUILD --store STORE` runs native controls followed by
Base and Lazy in a prepared disposable store. It checks clone argument versions,
child stacks/TLS, signal dispositions and delivery, selected PIDs, cgroup
placement and pidfds. The C fixture reports completed phases and progress during
the repeated signal case. Launchers own the overall watchdog; the fixture does
not insert a separate alarm or alter its workload for nesting depth.
The isolated native fork/wait probe controls only the native comparison.
Both guest modes must finish the full workload even when Android traps
the native call. A guest SIGSYS or ENOSYS on ordinary creation is a failure.
Use `--scratch` instead of `--store STORE` for a disposable minimal guest.
The standard `guest_clone3_host_abi` check uses the caller's actual host policy.
For a separate restricted-host run, `--executor local --host-without-clone3`
adds a TRAP before launching the runtime, leaving the native control unchanged.
This requires a runtime with inherited-trap handling and a host libc that
can start its own threads under this restriction. Installing the filter
inside a guest instead sets that guest's own policy, which survives exec.

## Thread Identity And Owner Death

`test_thread_identity_runtime.py BUILD STORE [FIXTURE] --debuggers` checks libc
thread identities and multi-threaded setuid/setgid/setgroups, including strace
both inside and outside a PID namespace. The store needs util-linux `unshare`,
and `--debuggers` requires strace and GDB. `--executor local|app|shell` selects
the host identity. Without a prebuilt fixture, the test needs `cc` and the
development files for the store's libc. The harness creates a private mountpoint
and removes it after the workload, including on failure. `--machine-entry`
requires observed Lazy completions in each guest workload, not just in setup.
`--case robust` independently checks
eleven cases both directly and inside a logical PID namespace: list registration/
query, owner death after thread/process exit, SIGKILL, leader/nonleader exec,
childless and real-child waits, thread-specific waits, native SIGCHLD readers
and subreaper adoption. Wait coverage includes WNOWAIT, NULL waitid output and
stop/continue events. `--native-control --executor shell` runs the same assertions
directly under Android before the Shroot variants. Supply a static fixture or
let the guest compiler build one.
It distinguishes kernel limitations without weakening the managed-path checks;
libc accepting a robust attribute alone is not a pass.
`test_resources.py BUILD --case robust-futex` tests the
cleanup cursor and retained-address-space executor independently of libc:
atomic owner replacement, sleeping-waiter wakeup, exit/SIGKILL/exec, private
child reaping, coalesced/directed SIGCHLD and subreaper adoption, including
concurrently blocked signalfd/waitpid readers and non-leader parent borrowing.
The same native signal queues supply those readers after retirement. Cleanup
faults retain the application's SIGSEGV disposition; malformed-list walks yield
bounded progress turns without accepting another cleanup over unfinished work.
The fixture uses `task_retained`, `task_robust` and `task_child_reap`, not its own
implementation of those operations. The runtime uses these same owners; the
separate libc fixture verifies their integration with distribution mutexes.
The supervisor-state suite checks filtered-wait selection, cancellation of
NULL-output waitid probes when their shared buffer pool is exhausted, shared
checkpoint ownership for parked signal waits, and retirement admission while
the parent or its children still have terminal events to complete. Memory-repair
stops are retained across every quiescence owner and replayed exactly once.
Provider-wait checks distinguish repeatable direct/IO preparation from committed
effects, partial transfers and splice. `test_mount_api.py` also uses libc reads
under signals without SA_RESTART while refreshing an already-open mount table;
Python's automatic EINTR retry cannot mask that assertion.
Signal information remains native while stopped and is translated separately
for debugger observation and delivery to the target.
Compile the fixture with both stock glibc and musl. The runner's `--case pi`
passes `--pid-futex` to the C fixture and checks
explicit PI rejection at either mutex attribute selection or initialization,
followed by contended ordinary mutexes, including with `dumpable=0`.

## Guest Credentials And Executable Policy

`test_setid.py BUILD STORE [--base | --machine-entry]` builds a small ELF and two
competing shared libraries with the disposable store's C compiler, or on the
host with `--glibc-sysroot DIR` and a matching ARM64 guest SDK. The guest runs
only the C probe and its libraries. It checks setuid/setgid through initial entry, path
exec, descriptor exec and an unlinked executable, without `--admit-elf`.
Assertions cover real/effective/saved/filesystem IDs, auxv, `AT_SECURE`, actual
loader rejection of an untrusted `LD_LIBRARY_PATH`, `no_new_privs`, ptrace,
unmapped user-namespace owners, `nosuid`, ignored script bits and failed exec.
Tests use stock libraries with default lazy entry or explicit Base. This is
guest credential behavior, not Android privilege or
complete kernel-equivalent isolation. The browser fixture separately verifies
stock Chromium's set-ID sandbox and its no-new-privileges rejection.

`test_service_runtime.py BUILD STORE OTHER_STORE [--base | --machine-entry]`
runs C assertions for file capabilities, ACLs, mounts, descriptors, FIFOs and
shared memory, including persistence across launches and separation between
stores. File-capability checks compare normal execution, `no_new_privs` and a
`nosuid` alias of the same executable. Both prepared stores need `/bin/sh` and
`mkdir` and `rmdir` on the [fixture search path](README.md#fixture-transports).
Alternatively, `--layout LAYOUT` creates
two disposable stores from an OCI layout; no guest shell or compiler is needed.

`test_nproc.py BUILD STORE` verifies per-real-UID process/thread quotas, shared
thread limits, fork copies, unreaped children, UID-change/exec admission,
protected memory, seccomp denial and `/proc/*/limits`, both directly and in a
private PID/mount namespace.

`test_readonly_exec.py BUILD STORE` creates fresh executable leaves, then checks
first exec, `/proc/self/exe` reexec, file-watch registration and mutation denials
on the base mount, a bind, a tmpfs bind and a read-only tmpfs superblock. This
guards systemd generator sandboxes against representation changes being mistaken
for guest writes.

## Descriptor And Wait Semantics

`test_filtered_fd.py BUILD STORE` compiles a small fixture with the guest's own
compiler and runs Base/lazy controls. Its application filter kills gettid,
clone and sendmsg, and constrains openat's original PC and flags. It checks
protected stdio metadata, CLOEXEC, read/mmap/close and single-effect O_EXCL.
The optional installed `file` utility is reported separately when unavailable.

`test_epoll_runtime.py --build BUILD --store STORE --trace --machine-entry`
includes exclusive FIFO/signalfd subscriptions, aliases, invalid mask/MOD
requests, retirement and application-filter coverage. The OCI nginx fixture
checks 1, 2 and automatic worker counts over routed TCP, repeated HTTP requests
and shutdown in the server's own signal domain; `--base`, `--machine-entry`
and `--kernel-profile linux-5.15` select independent admission checks.

The epoll fixture also runs mixed/native readiness, signal masks, shared-table races and denied
retirement through guest strace. Cold-admission cases add a first virtual interest
to an already-blocked finite or infinite epoll wait, including protected callers
and epoll_pwait2. The file-waiter stress case interleaves 16 rounds each of
open, mmap, metadata and IPC in one launch. The external deadlock watchdog
budgets all four series together; individual readiness deadlines stay fixed.
Native-ready cases cover one-shot consumption, invalid output
pointers and argument-sensitive application filters. `--base` selects the same
cases without lazy entry. `test_debugger_runtime.py` also accepts
`--machine-entry`; `--case strace-detach-socket` verifies that detaching does not
need data to arrive on a blocked socket. These regressions cover common Base
owners, not just SVC publication.

Use `--fixture PATH` with `test_debugger_runtime.py` to stage the built
`libshroot_guest_debugger_guest.so` instead of installing GCC for the C
fixture. Real-tool cases still require the tools they exercise.
`--case seize-stopped` checks the registers seen on attaching to a stopped
task, one SIGCONT delivery, and the next guest syscall entry and exit.
`test_nested_runtime.py BUILD --depth 2 --entry 1` requires completed Lazy calls
at the innermost runtime for each `waits`, `signals` or `debugger` case;
an outer runtime's statistics do not satisfy that check.
