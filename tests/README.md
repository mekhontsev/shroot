# Shroot Test Guide

Start with the native suite for runtime changes. It runs from this repository
alone. See the [distribution report](validation-matrix.md) for selected
application results, which are separate from the native suite.

## Standalone Native Checks

On the target ARM64 host, configure, build and run the suite from the checkout:

```sh
tests/build.sh build -DCMAKE_BUILD_TYPE=RelWithDebInfo
```

In Termux, set up the [native Android build](../README.md#build) and append
`-C cmake/TermuxHost.cmake` to the command above. Export `ANDROID_NDK_HOME`
for standalone fixture scripts as well; they use the same target profile.

For a configured test build, select just the work you need:

```sh
cmake --build build --target shroot-check-fixtures -j 4
ctest --test-dir build -LE benchmark --output-on-failure
ctest --test-dir build --rerun-failed --output-on-failure
```

| CTest selection | Scope |
| --- | --- |
| `-L component` | Native resource, policy, signal, storage and image contracts |
| `-L integration` | Integration checks, including public CLI, environment and import workflows |
| `-L transport` | Fixture runners, isolation from the observer and executor contracts |
| `-L packaging` | Bundle validation and dependency preparation |
| `-L benchmark` | Checkpoint timings; run without competing builds or workloads |
| No selection | All registered tests, including benchmarks |

Shroot unit tests exercise the engine and check its behavior in C. Python
sets up and launches fixtures. The CTest total also includes tests of the
Python harness itself, CLI integration, packaging and benchmarks; it is not
a count of C unit tests.

`component_elf` checks ELF layout, interpreter selection, stack contents and
rollback after failed preparation. `component_elf_native` enters a second
mapping of its own static PIE without linking the supervisor or syscall
adapter. It checks startup state in the new image, not guest virtualization.
Use the runtime checks for supervised launch and exec.

Use CMake, Ninja, a C compiler and Python 3.11+. Archive checks use `zstd`;
local HTTPS tests use OpenSSL. The standalone suite needs no Android
application, privileged service or public container registry. Run cross-built
fixtures on the target, not the build host. `TMPDIR` selects the writable
workspace for management, bundle and nested fixtures; the build supplies
the binaries and need not be writable by the guest.

The bind tests compare `O_TMPFILE` with a direct open on the same directory.
On a filesystem without it they verify the exact rejection and descriptor
balance. To exercise publication after sender exit, run with `TMPDIR` on a
writable native filesystem supporting `O_TMPFILE`, as the owner of the files.

[CI](../embedding.md#continuous-integration) runs on ARM64 Linux and cross-builds
Android artifacts. `tests/audit_bundle.py` inspects an archive without executing
it; `tests/test_bundle.py BUILD --prefix INSTALLATION` tests a relocated install
on the target. A production acceptance run uses a separate
`SHROOT_BUILD_TESTS=OFF` installation.

In Termux, `python tests/test_termux_upgrade.py OLD.deb NEW.deb ALPINE_ROOTFS.tar.gz`
installs both packages with APT in a temporary installation root. It runs Alpine
before and after the upgrade and checks its catalog identity and a guest file.
The two package versions must sort in ascending Debian version order. The
host package database and the user's environment library are not used.

### Qualified Hosts

The host coverage below spans component, management, runtime, transport and
packaging contracts, including native/kernel-profile admission and applicable
signal-checkpoint controls.

| Host | Execution identity | Kernel / page size | Additional verified workflows |
| --- | --- | --- | --- |
| Raspberry Pi 5, Debian 13 | UID/GID 1000, no effective capabilities or inherited seccomp | 6.18.60+rpt-rpi-2712 / 16 KiB | Installed production API/CLI, independent CMake consumer, stripped archive audit, stock Alpine 3.23.8 with `apk update`, Debian trixie with `dpkg --audit` and `apt-get update`, stock k3s with network policies, Traefik ingress, PVC and server restart |
| Android, Termux | UID/GID 10601, `untrusted_app_27`, no effective capabilities, inherited seccomp | 6.12.23-android16 / 4 KiB | Shared standalone native test set; not MagicDesk's Zygote identity or Shell |

Android uses Clang and bundled static dependencies. The Pi uses GCC, system
SQLite and dynamic runtime helpers. Static-only installed-bundle checks are not
registered for that configuration. Stock Alpine and Debian execute successfully with both builds in
Base and lazy-SVC modes, sharing the same installed stores without copies.

Linux package checks include logical guest root, shell execution, hardlinks and
file IO; lazy-SVC completion is observed. This is not the full distribution
GUI/container matrix or a performance comparison. The `linux-5.15` profile tests
capability fallbacks on these hosts, not a real 5.15 kernel. Executing stock musl
applications alone does not qualify a musl-hosted runtime; that build is covered
separately below.

### ARM64 Kernel Comparison

The kernel comparison boots ARM64 kernels in QEMU (KVM or HVF), with
4 KiB pages and an unprivileged test user (UID 1000, no effective capabilities).
These are real kernels, not capability profiles.

| Kernel | L1 | L2 (outer Base, inner Lazy) |
| --- | --- | --- |
| Ubuntu 5.4.0-216-generic (5.4.291) | 310/310 | 310/310 in complementary sets of 4 and 306 |
| Debian 5.10.0-32-arm64 (5.10.223) | 305/305 | 302/305 in the full run; all three failures passed on rerun |
| Ubuntu 5.15.0-208-generic (5.15.225) | 305/305 | 299/305 and 301/305 in full runs; all seven distinct failures passed on rerun |

These are per-kernel coverage results, not a single build across all hosts.
The 5.4 L2 sets were reconciled by test name. Changes to listener ID validation
and the last-slot test were checked separately: a full 5.4 L1 run, the
updated inbox component and 13 affected L2 tests. The last-slot check fills
the table, then releases one FD without lowering the UID-wide rights budget
to the number of open descriptors. It passed with every Base/Lazy nesting
pair on all three kernels, both normally and with the `linux-5.4` profile.
Stock glibc and musl controls on 5.4 and 5.10 exercise the same guest ABI.

Headless Debian 13 and Alpine 3.25 workloads included image operations,
systemd or OpenRC, Docker, Podman, rootless containers, LXC, selected LTP
tests and single- and two-node k3s. The Alpine Base checks on 5.4 and 5.10
verify NetworkPolicy transitions before and after the receiving node restarts.
These checks do not qualify every driver or package. Netavark IPv6 loopback
publication and BuildKit 0.33.0 cancellation cleanup also failed in native
controls without Shroot. BuildKit 0.34.1 passed the same cleanup check.
Debugger fixtures are not a full distribution debugger workflow.

Compare matched workloads on the same VM host. In three rounds on Pi 5
with KVM, median Lazy FD-range times were 1.031/1.010/0.205 s on
5.4/5.10/5.15 respectively. Marking a range costs more without native
`CLOSE_RANGE_CLOEXEC`. Median Lazy exec times were 0.463/0.398/0.421 s.
VM timings do not predict Android performance.

On Android 16 (API 36, Linux 6.12.23, 4 KiB pages, SELinux enforcing),
User and Shell passed `kernel-baseline` (35/35 and 36/36) with each of
`linux-5.4` and `linux-5.10`. The 5.4 profile also passed proc custody
(26/26 and 28/28) and ancillary IO (109/109 and 110/110). In Base and Lazy,
both executors used the inbox, split and atomic paths respectively for
5.4, 5.10 and 5.15. An independent private-loopback test on the three VM
kernels exercised the same paths without profiles, including as the outer
runtime of a nested launch.
This is not a physical Android 5.4, 5.10, 5.15 or 16 KiB page-size result.

### Nested Runtime

`test_nested_runtime.py BUILD --case nested` creates disposable outer and inner
stores using the same helper binaries. All four Base/lazy combinations cover
startup, fork/exec/wait, exit status, arguments, environment, hardlink/symlink
metadata and descriptor isolation. `--depth 3` extends this to eight combinations
and 24 launches. Both depths pass on the Android Termux host above.

`--case resources` also defaults to two runtimes. It checks PID namespaces,
message queues, device binds and descriptor metadata with routed networking.
It verifies the admitted entry mode at every level and counts Lazy completions
in the innermost runtime. Its native control covers PID selectors only.

The debugger, signal, mapping and wait cases default to one runtime.
Pass `--depth N` to run the same C workload in the innermost of N runtimes.
The runner creates a separate store for each level and tries all selected
Base/lazy combinations. `--native-control` runs the host control only once.
The mapping case runs the two SHM_LOCK launches under one parent. This lets
the second launch unlock the segment while the first launch's resident is
still alive, including when that parent is itself a guest.

In the distribution test, Alpine hosts Debian. All 272 native functional cases
completed from Debian across the full run and focused rechecks, including FIFO
and two-layer OCI import into Debian's inode-backed temporary directory. The
glibc runtime starts a third guest for debugger and signal tests. The recursive
case adds a fourth guest and checks all 12 launches across the four innermost
Base/lazy combinations. The 272 cases do not all run in the fourth guest.

These are functional results, not first-level timing guarantees. The RPC
fixture checks 1,000 consecutive descriptor exchanges at every depth; its
separate `stress` mode runs 100,000. Fourth-level launches took 37-68 s each; qualification used
longer test deadlines and a longer filesystem-worker startup deadline in the
measurement build. These checks do not cover nested execution on 16 KiB pages
or the full distribution GUI/container matrix.

Alpine 3.23.8 running inside the Android-hosted runtime builds Shroot with GCC
15.2 and its stock musl toolchain. The standalone checks cover the
installed/relocated bundle, netlink descriptor admission, Base/lazy nested
launches, debugger and signal controls. The outer runtime keeps the Termux UID;
guest root is logical. This covers a musl-built supervisor and worker, not only
musl applications running under an Android-built runtime.

`--case debugger` exercises the same C scenarios used by
`test_debugger_runtime.py`: syscall-info mutation, signal interruption of
metadata/poll/epoll calls, seccomp TRACE and number changes, SYSEMU, pending
interrupts, pidfd descriptor copies, foreign proc-FD reopen, service admission
and nondestructive signal-queue inspection. `proc-thread` checks leader/thread
proc aliases, fdinfo and cwd after independently splitting CLONE_FILES and
CLONE_FS ownership. Foreign proc-FD directory traversal also preserves mounted
providers, including `/dev/fd`, instead of exposing their physical carriers.
TRACE controls include filter
installation with live peers through both APIs: each original call must publish
one event and exit even when admission requires internal preparation.
`--scenario seccomp-trace:wait-restart` checks interrupted waits after
the tracer edits the PID, wait options or syscall number.
This case and `syscall-info` compare the saved first argument with an
independent native register edit on the same host. The interrupted wait
must expose that value both at signal delivery and on restart.
`--native-control` also executes the selected scenarios directly on the host.
An independent native probe checks whether the host permits syscall -1
(`skip`). If unavailable, only its native TRACE control is omitted. Both
guest modes still have to pass that case.
`--case signals` reuses the signal-delivery
and machine-context fixtures under Base and lazy entry, including ignored signals
and interrupts during native signal-frame construction. Machine-context groups
(`frame`, `alias`, `native`, `kernel`) retain all 77 alias cases and the native
frame controls. CTest registers
`nested_debugger_*`, `nested_signals_*`, `nested_mappings_*` and `nested_nested`; these supplement, not
replace, ordinary runtime and ELF tests. Debugger and signal names separate Base
(`0`) from lazy (`1`) so a failed variant can be repeated independently.
Debugger TRACE cases also accept `--scenario seccomp-trace:openat` (or
`install`, `wait-restart`, `getpid`, `getuid`, `getpgid`, `sigmask`, `skip`); signal interruption
accepts `syscall-signal:stat`, `:poll` and `:epoll`. The recursive driver runs
all groups with the same assertions, variants and 32 signal iterations per syscall.
CTest discovers these scenario names from the runner and registers each separately,
so one failure neither prevents later scenarios nor requires replaying earlier ones.

For a **full suite at level N**, start every command from the current CTest
manifest inside N enclosing Shroot runtimes. For an ARM64 cross-build, set
`-DSHROOT_CROSS_TEST_MANIFEST=ON` at configure time to register the same
target tests for external execution. `ctest --show-only=json-v1` then lists
the commands for that build; discovery on the build host is not a test run.
Make its build tree, source paths and referenced tools available to the guest.
Use `ctest --no-tests=error` for selections: a successful empty selection
is not coverage.
Do not subtract a layer for
tests that launch guests: at level three, a test that starts one guest exercises
level four, and a test that starts two exercises level five. Run one case at
a time and record the enclosing depth with each result. For timing comparisons,
record the runtime build at each level, the fixture build, the executor, and
whether its working directory is guest storage or a bind. Measure the same
interval on both builds: timing a command in an existing guest excludes
startup and teardown. A watchdog cutoff is not a completion time.

`--depth` counts the runtimes created by the recursive fixture, not runtimes
already enclosing it. Plan the total depth explicitly: inside Debian hosted by
Alpine, `--depth 1` exercises level three; the default adds levels three and four.
`ctest --test-dir build -LE 'benchmark|recursive'` separates ordinary contracts from this extra
recursion, then `test_nested_runtime.py BUILD --case nested --depth N` checks the
chosen additional levels. This is a test-plan choice, not a runtime depth limit.

For a full suite under an external process-tree observer, configure the test
build with `-DSHROOT_TEST_EXTERNAL_WATCHDOG=ON` before staging it. This removes
CTest wall limits and supplies `--external-watchdog` to the local fixture
runners. Passing the flag to a single runner does not disable a parent CTest
timeout. The observer owns cancellation and records elapsed time. See the
[offline VM](../kernel-compatibility.md#arm64-kernel-vm-checks) for `--idle-timeout` and the independent
VM deadline. Use `--ctest '.*'` instead of a raw CTest guest command for
automatic continuation after a stall. Its host watchdog bounds each CTest
case, restarting the budget at each verbose `RUN` or `PASS` progress line in
a composite case. Silence on the console alone is not evidence of a hang.

The switch does not change protocol deadlines, expected results or the guest
environment. It is cached by CMake; restore `-DSHROOT_TEST_EXTERNAL_WATCHDOG=OFF`
(the default) before using the build without an observer.

In ordinary runs, bound each command independently. Register runners that
already do this with `shroot_command_suite`: CTest must not charge later
commands for time spent on earlier ones. This includes runners called by
another suite, such as the relocated bundle's client checks. Keep a CTest
watchdog for individual tests that rely on it. Before extending a command
budget, verify completion with the same inputs and assertions under an
outer observer. Do not adjust a deadline that is part of the behavior under test.

## Fixture Transports

Shared resource, runtime, OCI service and headless-browser runners default to
`--executor local`. They keep the caller's real UID and host restrictions, use
an explicit native build and disposable fixture directories, and need no MCP
configuration. Assertions, Base/lazy entry selection and host-kernel profiles
are shared with the MagicDesk executors. An installed store must be supplied
explicitly; local tests never select a global distribution.

```sh
python tests/test_resources.py build --executor local --case supervisor-state
python tests/test_watch_runtime.py build --executor local
```

Build the fixtures used by the chosen workload; `shroot-check-fixtures` builds
the CTest set, not every optional application probe. Local evidence records UID,
groups, kernel, page size, SELinux context and effective capabilities. A Termux
run establishes that actual Android identity, not MagicDesk's different Zygote
domain, Shell, or ordinary Linux. Native streaming uses pipes; it does not loop
through a console, network log relay or file previews.

External transports are opt-in modules selected by `SHROOT_TEST_ADAPTER`.
They implement `executor(output, mode, prefix, config=None, server=None)` and
reuse the same guest assertions. Shroot never searches for another checkout or
silently substitutes execution identity. Its local executor needs no adapter.

MagicDesk provides the Android adapter and APK integration checks in
[`tests/shroot`](https://github.com/mekhontsev/magicdesk/tree/develop/tests/shroot).
To run an engine fixture with that adapter from this checkout:

```sh
export PYTHONPATH=/path/to/magicdesk-android/tests/shroot
export APP_TESTS="$PYTHONPATH"
export SHROOT_SOURCE="$PWD"
export SHROOT_TEST_ADAPTER=magicdesk_executor
export SHROOT_TEST_EXECUTOR=shell  # or app with a matching fixture APK
python tests/test_resources.py /path/to/exact/native/build --case supervisor-state
```

The adapter reads the existing MCP configuration (`~/.codex/config.toml`) without
modifying it. `app` invokes the debug APK's real Zygote identity and verifies the
exact packaged helper hashes; `shell` verifies UID 2000 and the shell SELinux
domain. App artifacts use an app-UID console and authenticated, SHA-256-checked
loopback file transfer; this adapter requires the runner on the same device and
does not use `run-as`. On-device service tests use a loopback log channel. Graphical checks
of Android presentation still require MagicDesk and its graphics/placement
services. A local headless browser pass does not qualify Android presentation or audio.

On Linux, `sh tests/test_xfce_readiness.sh` checks the desktop readiness
observers against a private Xvfb server and session bus, without starting Xfce.
It requires a C compiler, pkg-config, Xlib and libdbus headers, `xvfb-run`
with xauth, `dbus-run-session` and `timeout`. It distinguishes stale WM
properties and old session states from a live manager and mapped clients.
When compiling standalone graphics fixtures in a guest, keep their local
headers alongside the C sources (or add the checkout's `tests/` include path).

Commands using `$APP_TESTS` run the application-owned drivers from that
directory. Other `tests/` paths refer to this native repository.

## Choose A Suite

| Contract | Guide |
| --- | --- |
| Selected distribution results by executor and entry mode | [Distribution report](validation-matrix.md) |
| Bubblewrap, namespaces, credentials and application filters | [Namespace fixtures](namespaces.md) |
| OCI images, mounts, filesystem operations and watches | [Filesystem workflows](filesystem-workflows.md) |
| Entry contracts, stock musl/glibc workloads and native/PRoot comparisons | [Cooperative entry](cooperative-entry.md), [runtime contract](../cooperative-entry.md) |
| Browser workload and sandbox evidence | [Browser fixtures](browser/README.md) |
| Kernel seccomp/ptrace controls | [Sandbox controls](sandbox-research.md) |
| Shared regression under real Android application and shell identities | [Host execution identities](host-execution.md) |
| Lazy machine-code entry, signal boundaries and Go stress | [Lazy SVC entry](svc-rewriting.md) |
| Native namespace admission and restricted brokers | [Isolation controls](chromium-isolation.md) |
| Descriptor custody, publication and resource teardown | [Resource verification](../resource-tests.md) |

### Network Fixtures

Use `component_task_resources_nft` for transactions, reply readiness and
backpressure, and `component_task_resources_tun` for packet transport.
These checks do not establish that a packaged firewall or container engine
configured the expected rules. Verify traffic through the running service.
For proc, cgroups, signals and descriptor lifecycle, use
[process fixtures](process-workflows.md).

### USB Hardware Check

With a real provider and only test devices authorized, run `usb_guest --probe`
in the guest. It opens each visible device through the distribution's libusb
and checks a USB GET_DESCRIPTOR control transfer against discovery. It does
not claim interfaces or write to the device.

On an ARM64 Linux host with a readable, configured usbfs device, use
`tests/usb_provider.c` as the host and `tests/usb_guest.c` as the guest.
Compile the guest with the distribution's libusb headers and run it in a
disposable image with the matching loader, libusb and libudev. Example
from the repository root with an existing scratch directory:

```sh
cc -O2 tests/usb_provider.c -o "$scratch/provider"
cc -O2 tests/usb_guest.c -o "$scratch/guest" $(pkg-config --cflags --libs libusb-1.0)
"$scratch/provider" --detach /dev/bus/usb/001/001 "$(command -v shroot)" \
  exec debian --user 1000:1000 --env SHROOT_MACHINE_ENTRY=0 \
  --bind-ro-create "$scratch/guest" /usr/bin/usbtest -- /usr/bin/usbtest --read-only
```

Use the actual bus and device number. Select `--read-only` when the host
denies read/write opens, or `--read-write` when it grants them. Repeat with
`SHROOT_MACHINE_ENTRY=1`. The host withdraws the device at the third read-only
open without physically unplugging it. To test hotplug with two devices,
replace the host device argument with `--pair FIRST SECOND` and append the
second device path to the guest arguments. The guest must discover the new
device, receive removal of the first, open the remaining device and still
use its original FD. This does not test Android permissions or USB transfers.

### Installer Acceptance

[Installer acceptance](https://github.com/mekhontsev/magicdesk/blob/develop/tests/shroot/recipe-workflows.md#installer-acceptance) exercises the
packaged application, default catalog and ordinary interactive recipe.

### Named Environment Workflows

[Environment workflows](https://github.com/mekhontsev/magicdesk/blob/develop/tests/shroot/recipe-workflows.md#named-environment-workflows) cover
independent instances, files, graphical clients, backup and recovery.

## Evidence Rules

- Guest assertions are shared across executor identities. App-UID launchers
  establish the real Zygote context; they do not define a separate Shroot ABI
  or weaker expected results. For example, `test_proc_inspection_guest.c`
  supplies the same assertions under either executor. Proc inspection covers
  dumpable and protected tasks, absolute and dirfd-relative reads, stable
  process start identity, an active child and a child parked in FIFO open.
- Record the APK/helper identity, image source, executor UID and firmware/kernel.
  A staged helper validates that helper, not APK packaging or installer delivery.
- Keep native controls, Shroot component tests and real-application workflows
  distinct. An exit code alone does not prove a rendered page, audible output,
  container connectivity or complete browser isolation.
- Wait for the exact operation's completion and cleanup. A deadline is a failure
  bound, not evidence of readiness. Retain bounded logs and reproducible inputs
  in test artifacts rather than adding each run to this guide.
  `FixtureExecutor` carries each command's deadline through its selected
  transport, including full-output capture. Long commands do not change the
  shared client's defaults; a transport timeout never replays the command.
- Run destructive or failure-injection cases in disposable stores. Preserve the
  user's active sessions and use the agreed display for graphical checks.
- Unsupported hardware, unavailable native authority and an implementation
  failure are different results. Do not weaken assertions or silently disable a
  client's sandbox to obtain a pass.

## Kernel Profiles

`guest_optional_abis` is a regular CTest integration check with a disposable
minimal store. Its C assertions exercise optional native calls, guest policy
precedence and mandatory `clone3` child creation in Base and Lazy.
It requires no installed distribution. Run it on real Android app UIDs as
well as Linux: a kernel-version ceiling does not model zygote's syscall policy.
`guest_clone3_host_abi` runs the full [clone contract](process-workflows.md)
in Base and Lazy on every host. To additionally qualify a runtime that
handles inherited syscall traps, run
`python tests/test_clone3.py --build BUILD --executor local --scratch --host-without-clone3`
on that host. This restriction applies to the launcher and its runtime, not
just to the guest workload.

Use a native build configured with `-DSHROOT_BUILD_TESTS=ON`. The profiles
restrict the supervisor and its workers, without putting a denial filter
around the guest or disabling lazy SVC. They leave the launcher's existing
policy in force and do not require root, a reboot or a persistent store.

| Profile | First unavailable ARM64 syscall | FD delivery on a fully capable host |
| --- | ---: | --- |
| `linux-5.4` | 436 | Receiver inbox, no ADDFD |
| `linux-5.10` | 441 | ADDFD then a separate reply |
| `linux-5.15` | 449 | Atomic ADDFD with SEND |

For a quick check, `kernel-smoke` runs the selected profile in Base and Lazy.
It checks the admitted mode, completed Lazy calls, FD transfer and marking,
private file tables, metadata and re-exec. The result records the observed
FD delivery in each mode. A 5.10 check must exercise split delivery: a host
without ADDFD cannot validate it.

```sh
python tests/test_resources.py BUILD --case kernel-smoke --kernel-profile linux-5.10
python tests/test_resources.py BUILD --case kernel-baseline --kernel-profile linux-5.4
python tests/test_resources.py BUILD --case fs-results --kernel-profile linux-5.15
python tests/test_watch_runtime.py BUILD --kernel-profile linux-5.15
SHROOT_TEST_KERNEL_PROFILE=linux-5.15 python tests/test_clone3.py --build BUILD --name ENVIRONMENT
```

`kernel-baseline` compares native execution with the selected ceiling
(default `linux-5.15`) in both syscall entry modes.
Other commands select one profile; omit it or select `native` for the ordinary
host. The environment form applies to runners using the shared `Suite` launcher,
including prepared-distribution workflows. Stock native controls stay native.
For a standalone host component, use the device-side
`SHROOT_TEST_KERNEL_PROFILE=linux-5.4 libshroot_guest_kernel_baseline.so --host NATIVE-FIXTURE ...`; do not wrap a
whole Shroot launch in that command, because its descendants inherit the filter.

Reports retain the real kernel and verified profile separately. The runner
checks fixture support and records each observed profile activation; guest output
remains usable as JSON or text. A missing profile is a failure, not a silent
modern-kernel pass. Release binaries contain no profile hooks. See the
[scope and limits](../kernel-compatibility.md#host-kernel-profiles): this
tests missing host APIs, not old-kernel scheduling, SELinux or all native guest
semantics. It does not replace testing on the target kernel.
