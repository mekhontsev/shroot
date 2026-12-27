# Host Execution Identities

Shroot uses one native engine on ARM64 Linux and Android. A launch retains its
selected host UID, groups, capabilities, SELinux domain and inherited seccomp
restrictions. Guest credentials are a separate setting; choosing a guest user
does not change the host executor. See [fixture transports](README.md#fixture-transports)
for the commands and the distinction between local, app and shell runs.

## Ownership

The local fixture executor keeps the caller's identity and owns only its
disposable directories, child processes, cancellation and output. It does not
discover an Android application, switch identity or borrow another process's
wait status. Android app and shell execution use an explicitly selected host
adapter. That adapter owns APK delivery and authorization; Shroot's shared C
fixtures keep the same assertions and Base/Lazy selection.

The runtime starts out of process. It does not load the syscall adapter into
ART. Host capabilities are probed at the owner that needs them, without
changing the selected identity. An Android denial is not a guest permission
decision, and UID 2000 does not enable a general host-SIGSYS translation or
global syscall-entry tracing fallback.

Native admission, logical guest policy, descriptor custody and cancellation
remain separate mechanisms. In particular, a successful host syscall probe
does not prove guest authorization, and a guest-filtered operation must not
be re-executed merely to inspect the host's decision. The owning contracts are
[interception](../interception.md), [process resources](../process-resources.md),
[process lifetime](../process-lifetime.md) and
[namespace execution](../namespace-execution.md).

## Running Tests

For a single host control, transfer just the executable and run
`shroot exec --host=direct ./probe` in the target identity. This needs only
the CLI and [native loader](../embedding.md#native-execution). It adds no
Shroot syscall interception. It does not replace the installed supervisor
or exercise a guest. For a component that links the code under test, rebuild
that component; for a guest regression, repeat it under the intended runtime.

Follow the [standalone build instructions](README.md#standalone-native-checks)
for your host. To repeat the supervisor component check or the full
non-benchmark selection with an existing test build:

```sh
python tests/test_resources.py build --executor local --case supervisor-state
ctest --test-dir build -LE benchmark --output-on-failure
```

The [test guide](README.md) lists fixture prerequisites and qualified hosts.
An installed distribution is supplied explicitly to a test that requires it.
For Android app or shell qualification, select the external adapter as shown in
[fixture transports](README.md#fixture-transports). The app adapter executes
packaged helpers under its actual Zygote identity and checks their hashes; a
Termux run cannot substitute for that identity. Run one qualification workload
at a time on the phone. Reports must retain the actual UID, kernel, page size,
SELinux context, build and run identity. An observation timeout does not
establish completion or permission to replay a command.

Host-independent component controls, guest application workloads and Android
presentation are distinct evidence. The [distribution report](validation-matrix.md)
records selected application results; the integrating app owns its Android
packaging, graphics and cross-UID acceptance checks.

## Borrowed Installed Stores

`tests/borrowed_store.py` is a root-assisted test helper for temporarily exposing
an **inactive** Shell installation to an app-identity fixture. It is not a
production storage mode or a copy: guest writes change the original store.
The helper takes exclusive catalog and native lifetime locks over the store
and its source closure. It rejects mixed host ownership or labels, external
physical hardlinks, file capabilities and existing nested mounts before
changing access. Private bind mounts and a journal govern the handoff.

Stop the exact guest before restoring the journal; a live guest, unexpected
mount or changed store identity blocks restoration. `retain=True` deliberately
leaves access transferred after the helper exits, so restoration is an explicit
operator obligation. Restore before reboot: the journal checks live device
and inode identities. Never delete a borrowed mountpoint as disposable data.
This test helper's root requirement does not apply to User-mode Shroot.

## Robust Mutex Qualification

`test_thread_identity_runtime.py BUILD STORE --case robust` compiles the C
fixture against the store's libc. It checks registration, owner death, recovery,
exec, child waits and SIGCHLD with and without a logical PID namespace. The
`component_robust_futex` CTest case separately checks retained cleanup and owner
lifetimes. See [process workflows](process-workflows.md#thread-identity-and-owner-death) for the
assertions and [process lifetime](../process-lifetime.md) for the owner.

On the qualified Android 6.12.23 host, managed PID-namespace cases pass with
stock glibc and musl. Outside that namespace, one process-shared nonleader-exec
case times out both natively and under Shell execution rather than reporting
`EOWNERDEAD`. This is a native-host limitation, not a managed-path pass. The
fixture must keep its assertion; a different host needs its own native control.

These checks do not establish priority-inheritance emulation or complete
application sandboxing. See the [qualified-host table](README.md#qualified-hosts)
for the supported host evidence and its limits.
