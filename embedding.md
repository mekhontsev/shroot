# Embedding Shroot

`libshroot` is the native C management API. The `shroot` command is a client of
that API. Both use the same native storage, image and runtime owners. The library
can be linked into native applications or used from a language binding.

## Process Boundary

The library contains only client management. It does not load the syscall
adapter, SQLite, the supervisor or a guest into its caller. Operations launch
an executable from an explicitly selected runtime directory. The image worker
uses the existing storage owners; guest launches replace that worker with the
existing runner and its supervised process tree.

`shroot_launch()` starts that complete execution unit. The supervisor owns the
filesystem worker's creation, readiness acknowledgement and shutdown; clients
do not start those threads separately or provide their scheduling. This keeps
internal thread topology outside the public contract. Submission and runtime
completion remain separate from application-specific readiness.

There is no resident management daemon or library-created background thread.
The private completion channel is used at operation admission and completion,
not for guest syscalls or data IO. The image worker, native launcher and
host-tree supervisor share this admission protocol. Bootstrap and
cooperative-entry dispatch retain their own execution contracts.

The host's actual credentials remain authoritative. Library calls never select
another Android UID, invoke `su`, modify SELinux policy or implicitly attach a
privileged service. Each independent Android application must own its
runtime and private store. Logical guest credentials are not an outer security
boundary for hostile code.

## Native Execution

Use `shroot exec --host=direct PROGRAM [ARG...]` or
`shroot_native_launch(context, argv, io, &job)` (client API 1.3 or later)
to run one trusted host ELF without an image, store or supervisor.
`argv` is a NULL-terminated vector; `argv[0]` is the executable path.
An embedder that only needs this operation can supply a runtime directory
containing just `libshroot_guest_native.so`. A missing helper for another
operation yields `-ENOENT`.

The CLI replaces itself with the loader. The C client starts the launcher
in a separate process. It uses the ordinary
[job contract](#completion-and-cancellation), including descriptor cleanup,
explicit environment and pidfd ownership. The launcher closes the control
channel before entering the program. A missing program sets `result.error`
to `-ENOENT`; a program that exits with 127 instead has `result.error == 0`.
Signals and cancellation target that one process, not its descendants.

This is the single-image [ELF loader](architecture.md#runtime-model).
It does not handle scripts or intercept child launches. The kernel's
`/proc/self/exe` still identifies the launcher.

### Supervised Host Programs

Both modes use the same loader and supervise descendants:

- `shroot_native_tree_launch(context, argv, io, &job)` (client API 1.4),
  or `shroot exec --host PROGRAM [ARG...]`, follows process creation and
  exec. File IO, credentials and signal handling remain native.
  Host proc files describe the bootstrap, not the loaded ELF.
- `shroot_tree_launch(context, argv, io, &job)` (client API 1.3), or
  `shroot exec --host=full PROGRAM [ARG...]`, also tracks guest descriptors,
  process images and policy. Use this mode for nested Shroot.

The runtime directory needs `libshroot_guest_supervisor.so` and
`libshroot_guest_bootstrap.so`, not the image worker or the native launcher.
By default the program path is also `argv[0]`. A shell that has already
resolved a name can use `--argv0 NAME -- PATH [ARG...]` after either mode
to preserve the invocation name independently of the executable path.
The C API takes the path in `argv[0]` as for native execution.
For separate file and invocation names or interpreter selection, use
`shroot_host_launch` (client API 1.5) with `shroot_host_options`.
Choose `SHROOT_HOST_NATIVE` or `SHROOT_HOST_FULL`. A non-NULL `program`
selects the executable without changing `argv[0]`.

Each `shroot_interpreter` entry corresponds to one CLI
`--interpreter NAME LOADER` before the program (up to 16 unique names).
Both paths are absolute. The rule matches the final ELF's PT_INTERP
literally, not a script's #! line or a filename prefix. Only a match
opens the replacement. Failure does not fall back to the original.
Rules apply to each execve and execveat, even with a fresh environment.
They neither rewrite the ELF file nor set a library search path.
The selected interpreter receives its absolute descriptor name at admission
as a NUL-terminated string via auxiliary key `0x4d440002`. This optional
per-image entry does not change AT_EXECFN or persist into unrelated images.
An ordinary loader may ignore it. The loader owns dependency lookup.

The initial working directory, files and authority are the host's. No
distribution, catalog, filesystem service or guest root identity is created.

The CLI becomes the supervisor. For a library job, `shroot_job_pid()` is
the supervisor PID. The job admits the supervisor before it starts the
program and closes its private channel before any descendants are created.
Cancellation targets that supervised execution. After admission, use the
supervisor's exit status: for example, a missing program exits with 127
rather than a separate `result.error`. A program can also return 127 itself.

This is supervised execution, not a sandbox. Both modes use Base entry.
An inner runtime under `--host=full` selects its entry mode independently.
For temporary file requirements and namespace behavior, see
[interception](interception.md).

### Host Directory Transfer

`shroot_host_backup` and `shroot_host_restore` (client API 1.5) operate on
an offline directory, without opening a distribution or following symlinks.
The CLI equivalents are `shroot backup --host DIRECTORY NEW_ARCHIVE` and
`shroot restore --host ARCHIVE NEW_DIRECTORY`. The result is a zstd-compressed
PAX tar, not an OCI image. Stop writers before export. Regular files, directories
and links transfer under the receiving UID. Sockets are skipped; device nodes
and FIFOs are unsupported. Privileged mode bits, ownership and extended attributes
are not transferred. Restore requires a new destination and publishes it only
after extraction succeeds. Only restore trusted software.

## Build And Link

The same project builds `libshroot.so`, `libshroot.a` and `shroot`. Public
declarations are in [`include/shroot.h`](include/shroot.h); internal runtime
structures and SQLite schema are not public ABI. Android shared libraries use
an unversioned `.so` filename for APK packaging; ordinary Linux uses a versioned
SONAME. Static linking is also available to an application's JNI adapter.

The version requested by `find_package` is the client API version,
independent of the Shroot release number (`major.minor.patch`).
The Linux SONAME changes only when the client ABI breaks.

```cmake
find_package(Shroot 1 CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE Shroot::shroot)
# Or Shroot::static; both publish the same public header.
```

`SHROOT_BUILD_RUNTIME=OFF` builds just the client library and CLI, without
downloading the native runtime's dependencies. Executing operations still
requires a compatible runtime bundle. `SHROOT_BUILD_TESTS=ON` adds client tests
and, when building the runtime, native fixtures. See the standalone consumer in
[`examples/client`](examples/client).

The library and runtime use the repository's [GPLv3 license](LICENSE). Linking
the library does not introduce an additional licensing exception.

### Runtime Bundle

`cmake --install build --prefix PREFIX --component Shroot --strip` installs the
CLI, public libraries/header/CMake package, execution helpers and dependency
licenses. The prefix can be moved as a unit; `bin/shroot` locates its sibling
`libexec/shroot` without a compiled-in installation path. Embedders select that
runtime directory explicitly. Never replace helpers used by a live launch.

`libexec/shroot/runtime.json` describes the version, target and helper filenames.
It is bundle metadata, not a persisted-store format or a replacement for native
capability admission. `testHooks` identifies a test-enabled engine; production
bundles are configured with `SHROOT_BUILD_TESTS=OFF`. Helper filenames ending in
`.so` are executable files suitable for Android APK native-library packaging,
not libraries to load into ART or another process.

```sh
cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j 4
cpack --config build-release/CPackConfig.cmake -B artifacts
```

CPack produces a stripped, versioned `tar.gz` and SHA-256 checksum for the selected host platform.
Only the Shroot install component is included, not fixture executables or source
caches. Shipped payload directories have mode `0755` regardless of the packager's
umask. This does not change permissions of installed stores. Client-only
archives have a `-client` filename suffix and no execution
engine. A third-party shared SQLite remains the integrator's packaging obligation.
The `bundle_*` tests install and relocate the default static-dependency package,
audit its ELF dependencies and execute the shared native client/CLI workflow.
Cross-built archives use the same layout audit without executing target code:

```sh
version=$(cat VERSION)
python3 tests/audit_bundle.py "artifacts/shroot-$version-android-aarch64.tar.gz" \
    --readelf /path/to/ndk/llvm-readelf --system Android --version "$version" --production
```

The audit verifies the checksum, helper set, dependency notices, ARM64 ELF
headers, stripped debug information, load-segment alignment and host-only dynamic
dependencies. Embedded library search paths and test-enabled production bundles
are rejected. This checks packaging, not execution capability on a target device.

### Continuous Integration

The [native workflow](.github/workflows/ci.yml) covers:

| Job | Contract |
| --- | --- |
| Client, GCC and Clang | No runtime downloads; C API tests and an independent installed CMake consumer |
| ARM64 Linux, Clang | Bundled static dependencies, native component/integration tests, separate production build and execution |
| ARM64 Linux, GCC | The same tests with system SQLite and dynamically linked execution helpers |
| Android cross builds, Linux | Pinned NDK, production Android archive and Termux package; checksum, layout and ELF audits |

Native Linux tests run as the runner's unprivileged identity and record its
kernel, UID, capabilities and page size. Android cross builds do not execute
Android tests on the CI host. A successful build is not evidence for an untested
device, kernel or page size.

Only successful pushes to the tip of `develop` update the rolling
[development prerelease](https://github.com/mekhontsev/shroot/releases/tag/development).
It publishes the tested production bundles, their SHA-256 checksums and
`BUILD.txt` with the version, commit and CI run. The download names are fixed:
`shroot-development-linux-aarch64.tar.gz`, `shroot-development-android-aarch64.tar.gz`
and `shroot-termux-aarch64.deb`.

The CLI and runtime metadata identify development builds by run number and
short commit ID. A build on a released version sorts after it in Termux
(`+dev.RUN.gSHA`); a build preparing a new version sorts before that release
(`-dev.RUN.gSHA`, packaged as `~dev.RUN.gSHA`). Neither changes the client ABI.
An embedding build can identify its pinned development source without a CI
run number using `-DSHROOT_VERSION_SUFFIX=+dev.gSHA` (replace SHA with the
short Shroot commit ID).
Only a matching `vX.Y.Z` tag on the history of `main` publishes a numbered
release. Both channels use the artifacts from the same run that checked them.

### SQLite Provider

`SHROOT_SQLITE` selects `bundled` (the default), `system`, or an existing CMake
target. The bundled source is pinned and hash-verified. System mode uses
`find_package(SQLite3)`. A parent project can share its own dependency:

```cmake
add_library(common_sqlite STATIC vendor/sqlite/sqlite3.c)
target_include_directories(common_sqlite PUBLIC vendor/sqlite)
target_compile_definitions(common_sqlite PRIVATE
    SQLITE_THREADSAFE=2 SQLITE_ENABLE_PREUPDATE_HOOK)
set(SHROOT_SQLITE common_sqlite)
add_subdirectory(shroot)
```

Shroot does not modify the supplied target or fetch another SQLite copy. Its
directory-anchored VFS remains a separate adapter using public SQLite APIs.
Static providers must also be suitable for linking into the PIE image worker.
The required contract is SQLite >= 3.37, `THREADSAFE=1` or `2`, preupdate hooks,
compile-option diagnostics, Unix VFS, WAL, foreign keys, triggers, CHECK constraints,
integrity checks, JSON functions and authorizer support. SQLite 3.37 requires
`SQLITE_ENABLE_JSON1`; newer versions must not use `SQLITE_OMIT_JSON`.
Headers and required symbols are checked
by compilation/linking; runtime admission checks the loaded provider once, before opening persistent
databases. Incompatible providers fail explicitly, without a silent fallback or
a changed storage format. Each connection remains owned by one runtime thread.
For performance-sensitive builds, the bundled settings also disable SQLite's
global allocation statistics (`SQLITE_DEFAULT_MEMSTATUS=0`). An external provider
retains its own defaults; qualifying its semantics does not prove identical speed.

`SHROOT_STATIC_RUNTIME=ON` retains the self-contained executable bundle. Use
`OFF` for dynamic native runtime executables when supplying a shared SQLite:

```sh
cmake -S . -B build -DSHROOT_SQLITE=system -DSHROOT_STATIC_RUNTIME=OFF
```

Freestanding guest-entry images retain static linking in either mode. A shared
SQLite is reused as a library file, not as an embedding application's database
connection. The integrator owns its ABI, runtime lookup and distribution; Shroot
does not copy system libraries into the installation. Android's private framework
SQLite is not an application dependency. A static provider shares the build but
still contributes code to each executable that links it. `libshroot` itself has
no SQLite dependency in either configuration.

Other bundled third-party dependencies are static. The image worker owns
libcurl and the full TLS stack for HTTPS downloads. The runtime's packet
stack uses lwIP. The [minimal SHA-256/HMAC implementation](images.md#import-boundary)
has its own symbol namespace, separate from TLS. The embedding library loads
none of these dependencies. Updating a bundled dependency requires rebuilding
the matching native bundle.
The image management worker always uses the host's dynamic libc for platform
DNS integration. `SHROOT_STATIC_RUNTIME` controls execution helpers, not that
host utility; its curl, TLS and compression code remain statically linked.

Run the same `database` and `client_runtime_*` tests for each shipped provider.
The standalone `tests/sqlite` project also accepts `SQLITE_AMALGAMATION`,
`SQLITE_KIND` and `SQLITE_FEATURES` to test a supplied target. `TEST_RUNTIME=ON`
embeds the complete Shroot project; otherwise it runs only the shared storage
contract fixture. `TEST_REJECTION=ON` verifies rejection before storage mutation.

## Objects And Ownership

- A context captures the explicit runtime directory. Keep that bundle immutable
  and available for the context's lifetime; do not replace helpers in place.
- A store selects a canonical host directory, not a global current distribution
  or an open SQLite connection. It does not lock or pin the directory's name;
  coordinate deletion, replacement and relocation with other callers. The
  existing native admission owner performs schema checks and locking when used.
- A library captures an absolute catalog directory, without creating it or
  opening its metadata in the embedding process. Named install, resolve, launch,
  backup/restore and prune use the [native catalog owner](library.md).
  To install a rootfs directly from HTTPS, use `SHROOT_SOURCE_ROOTFS` with
  the URL in `source` and the expected archive digest in `sha256`; the client
  does not download anything itself.
  To override the image's DNS configuration before the new name is published,
  set `shroot_install_options.resolver` to the desired resolv.conf text and
  `replace_resolver` to 1 before calling `shroot_environment_install()`. With
  `replace_resolver` left at zero, that text only seeds a missing or empty file.
- A job owns one child process, its pidfd and its completion channel. A submitted
  job is independent of the context and store objects.
- Contexts may be used concurrently. A job has one wait owner; another thread
  may signal or cancel it. Coordinate object destruction with all users.

Contexts outlive store and library handles. Close every completed job. Closing a running
job returns `-EBUSY`; it does not detach a process or silently kill its tree.
Destroying a context, store or library does not terminate previously submitted jobs.

All strings and IO descriptors passed to a submission are borrowed only until
that function returns. `NULL` IO inherits standard descriptors and the host
environment; an explicit descriptor value of `-1` means `/dev/null`. Guest
environment overrides are separate from the worker's host environment.
Unlisted inherited descriptors are closed before the worker begins storage
operations. Arguments are passed directly to `exec`, never through a shell.

Set `SHROOT_EXIT_WITH_COMMAND` in `shroot_launch_options.flags` to stop the
remaining guest tree on command exit. Without it, descendants may keep the
job alive. Both modes retain the job's resources through
[tree cleanup](process-lifetime.md#cancellation).

For a managed launch, set `shroot_launch_options.network` to `"none"`,
`"bridge"` or `"routed"`. Add `SHROOT_PACKET_NETWORK` to `flags` to select
[`--network-stack packet`](networking.md#tunnels-and-packet-observation).
Leaving the bit clear selects automatic transport. The bit is invalid with
native host networking; it never changes port publication or privileges.

To attach USB devices, set `SHROOT_USB_PROVIDER` in `flags` and
`usb_provider` to the name of a listening abstract Unix stream endpoint.
The field is ignored unless the flag is set. The provider authorizes the
executor and supplies a fresh native FD for each open. See the
[provider protocol](namespace-providers.md#usb-device-provider).

`shroot_launch_options.owner_fds` supplies optional opaque lifetime resources.
Submission duplicates them without changing the caller's descriptors or flags;
the supervisor retains its copies until the guest tree ends. They are neither
read nor installed in guest processes. The direct runner equivalent is repeatable
`--owner-fd FD`, transferring inherited descriptors to the supervisor. This is
resource custody, not a protocol, readiness check or new background thread.

`path_prefix` (CLI `--path-prefix`) prepends an explicitly attached command
directory to the final guest `PATH`, preserving image and user overrides.
It does not expose host paths or authorize commands by itself. Integrators own
their authorization and can supply ordinary attachments, environment values
and lifetime descriptors through this common launch contract.

For [Unix sockets](library.md#connect-to-a-host-unix-socket), a
`shroot_socket_route` maps a **guest source** to a **host target**.
`SHROOT_SOCKET_HOST_PATH` selects a filesystem socket; the other kinds
target abstract names. A `shroot_bind` goes the other way: attach a
**host source** at a **guest target** when the client needs directory lookup.

A `shroot_bind` with kind `SHROOT_BIND_FUSE` or `SHROOT_BIND_FUSE_READONLY`
attaches a host-provided filesystem at its guest target. Its source names a
Unix socket owned by the executor UID, not a directory. The provider owns
authorization and data; see [external FUSE peers](fuse.md) for the wire contract.

The library does not alter its caller's cwd, umask, environment, credentials or
signal handlers/masks. The first guest program inherits the submitting process's
umask for both named and path-based launches. Image maintenance and filesystem
workers use their own mask for storage operations.

The application must retain normal child reaping and must
not reap library-owned children through another `waitpid` owner. Submission
rejects `SIGCHLD=SIG_IGN` and `SA_NOCLDWAIT` instead of changing those settings.

## Completion And Cancellation

Submissions return zero or a negative errno. Success means a job was created,
not that import or guest startup completed. The worker receives admission only
after the client has retained its exact pidfd. A lost client before admission
does not authorize changes to storage.

Use the borrowed `shroot_job_fd()` with `poll`/`epoll`, then call
`shroot_job_wait(job, 1, &result)`. A blocking wait is available with zero as the
second argument. A ptracer can delay parent reaping after pidfd readiness;
the nonblocking wait still returns `-EAGAIN` until the status is available.
Drain output pipes while waiting: an output pipe's capacity
is not an output-storage service.

`shroot_result` separates an operation's negative errno from a process exit code
or terminating signal. Protocol corruption fails explicitly. Errors do not
depend on parsing human-readable stderr. Structured query output retains the
image worker's JSON/JSON-lines formats. A successful runtime `exec` closes the
completion channel, while the pidfd continues to track the runner's lifetime;
it is not a guest-application readiness notification.

`shroot_job_cancel()` sends SIGTERM through the retained pidfd. The existing
runner/guardian owns guest-tree cleanup. `shroot_job_signal()` supports explicit
signal forwarding, and `shroot_stop()` uses a validated live launch identifier.
Never treat a saved numeric PID as cancellation authority. Cancellation can
interrupt an import; existing staging recovery remains responsible for an
unpublished partial store. No new persisted format is introduced.

### Observing a launch

`shroot list --launches` (`shroot_library_list_launches()`) adds
`activeLaunches` to each catalog entry. The number counts owners validated
by the same registry as `shroot launches STORE`. A failed observation is
`null`, not a partial count. Each store is sampled independently. Plain
`shroot list` keeps its original fields and does not scan launch registries.

`shroot_launches()` reports `activity: 1` for a live owner that supports
observation. Pass its full launch ID to `shroot_observe()` or use
`shroot observe STORE ID`. Read stdout as JSON lines, not as one document.
There is one observer per launch. Cancel the observation job to disconnect;
it neither owns the guest nor requests cancellation of the launch.

Version 1 frames contain a monotonic timestamp `us`, live tasks `live`,
tasks created `tasks` and image transitions `images`. The remaining counters
advance during observation. Use differences between frames of the same
attachment, starting with the first frame as a baseline:

| Key | Event |
| --- | --- |
| `trace` | Seccomp trace stop decoded by ptrace |
| `notify` | Notification received by the namespace broker |
| `channel`, `reply` | Shared-channel requests admitted for processing (including control messages), and replies published |
| `files`, `fileUs` | Completed broker file execution or continuation steps, and their aggregate elapsed microseconds |
| `svc` | New entries published in the lazy site registry |

`tid` holds a last observed task ID per lane in the order trace, notify,
channel, reply, files, svc. Treat a lane without a count change as inactive.
Counters are sampled independently, not an atomic trace or a sum of distinct
syscalls. Direct operations outside these owners are not counted. Each
supervisor describes its own work only.

The observer pins the registered owner using the same validation as stop,
listens on a launch-specific abstract Unix socket and sends a SIGURG wake
through the pidfd. The supervisor reserves the wake after guest fork and
checks peer PID and UID, as does the observer. The observer requests a frame
about every 100 ms. The supervisor never waits for the reader. There is no
observer socket, timer, per-event clock read or counter update while detached.
The stream excludes addresses, paths, arguments and guest data.

A frontend using the CLI can pass `--parent-pid PID` to bind its command to the
spawning thread's lifetime. The CLI verifies its actual parent before submitting
work and forwards parent death through ordinary job cancellation. Use a stable
spawning thread for this opt-in Linux contract; it is not implicit behavior of
`libshroot`, and destroying a library handle does not cancel submitted jobs.
Ordinary CLI execution does not require it.

`SHROOT_EXEC` starts a new supervised tree in the selected store, not a command
inside another live tree. The API makes no claim of container-engine exec
semantics or extra guest isolation.

## Verification

Client tests cover concurrent callers, invalid completion records, literal
arguments, early and running cancellation, guest exit status, and preservation
of caller state. Runtime integration imports an archive with hardlinks and a
symlink, creates two instances, executes stock native guest programs, checks
descriptor isolation and descendant cleanup, and backs up/restores metadata.
The native library suite adds catalog admission, shared image/layer dependencies,
relocation, recovery and named launch cancellation.

```sh
ctest --test-dir build --output-on-failure
python3 tests/test_client_runtime.py build
```

These standalone workflows run on Android under Termux's app UID and on
Raspberry Pi 5 under an unprivileged Linux user with 16 KiB pages. The Pi checks
also execute a separately installed production bundle and stock Alpine/Debian
programs. See [qualified hosts](tests/README.md#qualified-hosts) for the exact
scope; client tests do not establish GUI, container or other-device compatibility.
