# Debugging And Performance Fixtures

[Fixture guide](README.md) | [Native architecture](../architecture.md)

Debugger workflows and matched measurements. Keep tracing overhead, fixture completion and production workload success separate.

- [Developer Workflows](#developer-workflows)
- [Runtime Benchmarks](#runtime-benchmarks)

## Developer Workflows

`prepare_vscode.py` stages official ARM64 VS Code and the Microsoft C/C++ VSIX
in an explicitly selected disposable Ubuntu store. `test_vscode_runtime.py`
opens the sandbox-enabled editor on an owned virtual display and drives stock
GDB through the extension's Debug Adapter Protocol. Its default transport is
the integrated terminal with named FIFOs; `--debug-transport pipe` separately
checks stdio transport. It verifies a breakpoint, stack/locals, step, value
change, inferior exit, editor exit and graphics/display cleanup. It does not
claim a complete Linux security sandbox.

`test_developer_workflows.py BUILD --store STORE` checks authenticated loopback
Git/SSH clone and push, CMake/Ninja/CTest with install and incremental rebuild,
npm install/ci plus worker/child/watch/HTTP behavior, and pip venv/PEP517 C-extension
wheel build/install/use/removal. Ubuntu needs Git, OpenSSH client/server, CMake,
Ninja, GCC, Node/npm and Python venv/pip/development packages and the fixture's
`mdcode` user. `--case` selects an individual workflow. Each uses a unique private
directory; SSH retains key authentication and strict ownership checks.

`test_fifo_runtime.py BUILD --store STORE` checks independent launches sharing
FIFO streams and repeated ownership lifetimes. The service fixture covers
single-launch FIFO semantics; the [FIFO contract](../fifos.md)
lists readiness and watch limitations rather than treating these as certified.

`prepare_blender_gpu.py` stages explicitly supplied, hash-recorded Zink/Turnip
assets in a disposable Blender store. `test_distribution_app.py` with
`--application blender --protocol x11 --x11-manager --gpu-prefix /opt/md-gpu`
checks renderer identity, viewport drawing, captured pixels and normal closure.
The result concerns viewport acceleration, not Cycles GPU support.

## Runtime Benchmarks

`benchmark_watches.py BUILD --store STORE --baseline BUNDLE --current BUNDLE`
uses the `runtime-workloads` glibc fixture in `BUILD`. It compares metadata
traversal and process spawning with no watches, a same-process observer, and a
concurrent child observer. Warmup is excluded, sample order alternates, and
separate counter-enabled launches do not contribute timing samples. Monotonic
workload timing excludes watch registration/draining and launch preparation;
the report retains thermal/power snapshots and verifies events without overflow.
It measures neither compilation nor PRoot.

`benchmark_compile.py` compares the same Debian or Alpine GCC toolchain and SQLite
amalgamation under native chroot, Termux PRoot and the installed guest runtime.
It builds the standalone CLI and PIC shared library with `-O3 -flto`,
`make -B -jN` (`--jobs`, default 1), no compiler cache and a fixed compiler random seed. GNU time
runs inside each environment around make, excluding rootfs preparation,
transport, environment startup and subsequent SQL validation. Both generated
program/library paths must execute successfully; all five object/CLI/library
hashes must match across measured builds, not merely produce plausible timings.

`--workload metadata` checks 4,096 stat/open/fstat/read operations over a prepared
tree, including actual inode identity, link count and bytes. `--workload spawn`
checks 128 fork/exec/wait cycles of the same `/bin/true`. Fixture compilation and
tree preparation remain outside timing. The native tree is prepared as the Termux
owner; after each native chroot invocation, the runner restores ownership and
the original SELinux context of this benchmark tree outside the timed interval.
Do not run another workload against the same sysroot or store concurrently.

`--workload file-stat`, `file-open` and `file-cycle` reuse the readiness fixture:
respectively fstatat, openat/close, and create/close/rename/unlink, without file
payload writes or fsync. `--iterations` defaults to 1,024 operations per block;
`--file-blocks` defaults to eight consecutive blocks in one process. All blocks,
including the first encounter with each syscall site, contribute to elapsed time.
The report also retains first-block and tail timings. `poll` and `epoll` use one
block of ready, zero-timeout calls; use `--iterations 1000000` to avoid timing a
sub-millisecond sample. These workloads and metadata/spawn use their monotonic
internal timing, not GNU time's centisecond-rounded wall time.
Use `--modes guest-baseline guest --baseline-runtime REFERENCE_BUNDLE` for an
interleaved comparison of two immutable guest bundles under the same shell UID.
The reference bundle must support the same store and command contract.

For dispatch diagnosis, `fixtures/dispatch-benchmark.c` separates fork-only
from fork/exec of a minimal static or dynamic child. Build it with the guest
compiler and Linux UAPI headers (`-O2 -UNDEBUG`, and `-static` for the static
child). Examples:
`./dispatch fork 128 none`, `./dispatch exec 128 none /bench/dispatch-static`,
and `./dispatch poll 1000000 address`. `number` and `address` install two
allow-all seccomp controls that differ only in reading the syscall number or
instruction pointer. This distinguishes filter evaluation from userspace
interception; it is a diagnostic fixture, not a substitute for the full
application/compilation comparison. Record CPU state and alternate modes as
in the main harness.

Compare `poll` with `poll-after-share`, or `epoll` with `epoll-after-share`,
to measure the cost that remains after another process has shared the FD table
and exited. The child creation and wait are outside the timed interval;
the readiness operation and its expected result do not change.

Prepare a new build-only sysroot with the authenticated package helper:

```sh
node tests/prepare.mjs build/guest-compile \
    --suite trixie --package gcc --package make --package time --package coreutils
python "$APP_TESTS/benchmark_compile.py" build/guest-compile \
    --sqlite PATH_TO_SQLITE_AMALGAMATION --runtime INSTALLED_GUEST_BUNDLE
```

An independently prepared Alpine sysroot can use stock `apk add build-base time
coreutils` and a `manifest.json` recording the rootfs URL/hash and package
versions. Keep repository signature checking enabled. The runner imports it
through the image service, preserving hardlinks; it does not extract it with
Android shell `tar` into a writable guest root. `--guest-store` reuses an explicit
prepared store only after checking all fixture and compiler hashes.

The default is one excluded warmup and three measured builds per mode, with
rotating order. Root is explicitly used only for chroot; its bind mounts live
in a private mount namespace and disappear on exit. PRoot uses the current
Termux UID with seccomp acceleration enabled and no fake-root extension. Guest
requires the existing MCP command service to be UID 2000 and imports its own
store from identical source bytes, with guest UID 0 but host UID 2000. Neither the APK nor its access setting is
changed. The phone must remain awake throughout the comparison.

The JSON report retains tool/package/source/runtime identities, process CPU
affinity, wall/CPU times, thermal and CPU-frequency samples, power source,
all outputs and artifact hashes. Keep charging state unchanged; a detected
change leaves the report incomplete rather than mixing power conditions.
Caches are warmed, not globally dropped, and CPU governors are unchanged.
`--cpu-mask f` explicitly limits each runtime and its descendants to CPU 0-3;
without it, affinity is inherited. The guest script records its effective mask
before and after every invocation. Changed masks, or a mismatch with the
requested mask, invalidate the series. Endpoint agreement cannot detect a
temporary mid-sample Android scheduling-group change; keep the device's app
foreground/background state stable as well. CPU masks do not equalize Android
scheduling priorities or SELinux domains between executor identities.
Wall time is the comparable end-to-end build metric. GNU time's child
CPU accounting does not include every external supervisor/filesystem service.
The compile workload does not establish metadata-intensive performance; use
the separate workloads rather than generalizing one result. None establishes
GUI latency or cross-device speed claims. Increase workload length instead of
inferring precise ratios from very short, noisy samples.

When chroot, PRoot and guest are all measured, `performanceTarget` records
`sqrt(T_chroot * T_proot)` for that workload, the guest/target ratio and whether
the median meets it. This is an optimization target, not an aggregate score or
a substitute for workload correctness. Improvements elsewhere must also retain
the existing `file-stat`, `file-open` and `file-cycle` performance: interleave
the candidate with the previous fast bundle on the same store. Merely remaining
below the geometric target does not excuse a file-loop regression.

Use `--guest-statistics --modes guest` for a separately labelled diagnostic run
with aggregate syscall/ptrace/stop counters, filesystem/SQLite elapsed costs,
broker handling/delegation counts, supervisor readiness polls/blocking waits and
supervisor/namespace-worker CPU usage.
Store costs distinguish object sync, directory sync, commit and explicit
checkpoint. Commit includes automatic checkpoints and overlaps transaction/step
cost; these totals must not be added as independent time. Compare equivalent
durability workloads: a create/write/close loop without fsync is not a durable
write benchmark. Explicit file, directory and filesystem barriers have separate
correctness coverage in `test_resources.py BUILD --case durability`.
The worker's thread CPU is included in the supervisor process total; do not add
them together. Clock sampling is enabled only in that diagnostic mode.
Keep it separate from ordinary timing series. Frequency caps
and scheduling groups can differ between these executor
identities even without changing the power source; retain the individual samples
and ranges rather than attributing every wall-time difference to interception.

The libc, compilation, watch, readiness and network benchmark runners retain a
`cpu` record for each timed command through `benchmark_cpu.py`. It contains host
cpufreq policy membership, current/minimum/maximum/hardware-maximum frequencies
in kHz, governor, and `time_in_state` counters before and after the command.
Counter deltas and `residencyWeightedKhz` describe the whole policy over that
command envelope, including launch, warmup, teardown, transport, idle time and
other tasks. They are not the exact execution frequency of a benchmark thread
or of a shorter loop timed inside the command. The checkpoint protocol fixture
has one such envelope for its complete process, not for each internal sample.
Missing counters, resets and changed frequency tables remain explicitly unknown;
endpoint snapshots never substitute for residency. Differing endpoint limits
are recorded, but equal endpoints do not prove the limit stayed fixed throughout.

Collect these records for future ad hoc comparisons too, using
`observe_suite_cpu(suite)` or `observe_cpu(host_shell)` around each command and
attaching the returned evidence to its result. The collector runs outside the
timed workload and uses shell builtins; it starts no periodic sampling worker and
changes no system settings. Use a separate scheduler trace when per-thread
execution frequency is needed. Keep the CPU context alongside published timing
tables; do not silently combine series taken under different limits.

Affinity is a diagnostic control, not the default execution policy. Compare the
whole guest/helper chain with the same allowed CPUs; pinning only its helpers
is a different experiment. A serial request chain distributed across CPUs can
look lightly loaded to the governor even while it saturates end-to-end execution.
Record actual per-thread execution frequencies, runnable delay and remote
wakeups before attributing a pinned speedup to cache locality or fewer switches.
Scheduler traces must include executable-name changes and have no dropped or
overwritten records. Keep tracing runs separate from ordinary timing samples.

For a power-policy control, change only disposable test tasks, never the global
governor or a live application. A privileged clamp experiment does not establish
shell availability. An accepted Android performance-hint session or seccomp
synchronous-wakeup flag does not establish an effective scheduling improvement.
Verify the outcome. Private affinity masks must not become an implicit policy
for every guest: they can reduce parallel throughput and alter CPU discovery.

Configure the native CMake build with `-DSHROOT_BUILD_TESTS=ON` to build
`libshroot_guest_benchmark_namespace.so`. Run it under the same shell identity
with the prepared benchmark store as its sole argument. It executes the metadata
workload directly through the namespace engine, retaining inode/content checks
but excluding syscall interception and RPC. Its first sample warms the store;
the next three isolate engine cost. This diagnostic is not another guest runtime
or a replacement for end-to-end timings, and is not packaged in the APK.
