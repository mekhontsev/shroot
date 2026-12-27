# Guest Browser Fixtures

These fixtures build and test the production Shroot runtime. Guest assertions
are shared across the local and optional external executor adapters.
Use a prepared disposable Debian or Alpine store with matching browsers, libraries, fonts
and helper fixtures, never a personal browser profile.

The runtime supports application filters but is **not a complete security
sandbox**. `--executor local|shell|app` selects the host identity without changing guest
assertions; the store must belong to that executor. The
[interception contract](../../interception.md) defines ownership,
logical image admission and remaining isolation limits.

## Build And Run

`build.sh` builds the production execution helpers and accepts the project's
CMake options. SQLite uses the bundled dependency by default; see the
[provider requirements](../../embedding.md#sqlite-provider) for external SQLite.

```sh
sh tests/browser/build.sh build/guest-browser
python tests/browser/run.py --build build/guest-browser --store DEVICE_GUEST_STORE --work-dir /tmp/NEW_FIREFOX_PROFILE --expect-artifact /tmp/NEW_FIREFOX_PROFILE/page.png -- /usr/bin/firefox-esr --headless --no-remote --profile /tmp/NEW_FIREFOX_PROFILE --window-size 800,600 --screenshot /tmp/NEW_FIREFOX_PROFILE/page.png "data:text/html,<h1>Shroot guest browser</h1>"
python tests/browser/test_browser.py --build build/guest-browser --store DEVICE_GUEST_STORE
```

Use `test_browser.py --software` for the same DOM, screenshot and sandbox checks without Turnip
or a render node. It selects CPU rendering, not `--no-sandbox`. The app executor
uses the fixture-enabled APK and verifies its helper hashes against `--build`.

The full-browser fixture defaults to Debian's packaged helper at
`/usr/lib/chromium/chrome-sandbox`; `--helper` selects another guest path. It must
match the helper actually used by Chromium: the browser prefers a sibling
`chrome-sandbox`, while `CHROME_DEVEL_SANDBOX` is a fallback for eligible
user-managed builds, not an override of that sibling. The negative set-ID
control requires the distribution's `setpriv` on `PATH`. See Chromium's
[helper selection](https://chromium.googlesource.com/chromium/src/+/main/sandbox/linux/suid/client/setuid_sandbox_host.cc).
The test uses the packaged ELF's stored guest set-ID metadata without
`--admit-elf`. This does not turn its backing into a host set-ID executable or
grant Android root. All four runs select the same non-root guest user
(`--user`, default `2000:2000`), independently of the host identity.
With the automatic user/PID route, all four must render. With the explicit
set-ID route, the fourth sets `no_new_privs` and must reject helper elevation
before rendering, installing application filters or changing its proc root.

`--setuid-route` explicitly selects Chromium's set-ID sandbox using
`--disable-namespace-sandbox`, while retaining its seccomp filters and helper
admission checks. It does not use `--no-sandbox`. Automatic selection uses guest
user/PID namespaces, including the zygote's PID 1 and nested child namespaces.
Report the selected route; an explicit set-ID pass is not an automatic
namespace-sandbox pass.

The separate credential and retained-resource fixtures use an ordinary mode-0755
copy at `/tmp/md-chrome-helper-ordinary`, invoked directly for helper IPC and
renderer controls. Full-browser helper selection and no-new-privileges rejection belong
to `test_browser.py`.

Each run stages an immutable helper bundle and records device/build identity,
actual UID, hashes, command, output, exit status and console cleanup. The
supervisor owns only its newly created process tree. An event deadline fails and
cancels it after `--deadline-seconds` (5 to 120); an outer bound covers cleanup.
No Android task is traced, no display acquired and no kernel policy changed.

Exit zero alone is not rendering success. `--expect-artifact` rejects an existing
path and checks the resulting PNG signature; visual content needs separate
inspection. `--expect-output` requires an explicit marker. `workloadCompleted`
requires a successful exit and expectations. `sandboxSupportEstablished` and
`layerOneEstablished` remain false: no test here certifies full isolation.
The report's `log` points to the workload output, separate from setup and
cleanup diagnostics. `--work-dir` creates a new private guest directory
directly under `/tmp` and removes it after observation; an existing name is
rejected and left untouched.

## Regression Groups

- `test_browser.py`: three stock Chromium launches with fresh profiles, computed
  JavaScript/DOM values, real installed filters, PNG output and zero exit. The
  selected route is recorded independently of sandbox admission. A fourth run
  verifies helper-independent automatic startup or no_new_privs rejection of the
  set-ID helper under the same guest identity. Child signal exits and diagnostics remain
  in reports.
- `test_credentials.py`: explicit sealed-image catalogue, first-entry and exec
  logical credentials, secure auxv/loader, irreversible drops, no_new_privs,
  denied real credentials and retained descriptors.
- `test_retained.py`: protected metadata and exec, nonleader exec, descriptor
  and cwd ownership in threads with private FD tables, page-boundary paths,
  read-only output buffers, CLOEXEC, open-unlinked inode identity and immediate
  broker revocation after a sibling changes the shared CLONE_FS root,
  offsets, regular/directory/O_PATH/pipe FD reuse, shared dup/fork/thread seeks,
  seek, kernel-fast-path and internal-transport ERRNO/TRAP/KILL precedence,
  restricted-domain argument checks, failed exec descriptor cleanup, signals, group death,
  job control, sockets and three stock zygote/renderer starts.
- `test_renderer.py`: a separately labelled layer-two experiment. Its parent
  uses `--no-sandbox`, while `renderer-prefix.py` removes that flag from
  renderer children. This does not satisfy full-browser acceptance and must not
  be used for browsing.

```sh
python tests/browser/test_credentials.py --build BUILD --store DEVICE_GUEST_STORE
python tests/browser/test_retained.py --build BUILD --store DEVICE_GUEST_STORE
```

`build-control.sh` builds `control.c` for the prepared guest libc.
`broker-directories` checks shared dup/fork cursors, failed and partially copied
output, application-filter denial, nondumpable fallback and native procfs reads.
`build-identity.sh` tests the production logical-credential model.
`zygote_stage.py` exercises helper IPC, renderer fork, real filter installation
and nonempty Mojo startup independently of a displayed page. Prepared stores
supply these explicitly; they are not downloaded by the runtime.

## Video And Input Measurement

The functional checks above do not measure video playback. For a reproducible
comparison, alternate Base and lazy runs with fresh profiles, the same browser
and sandbox, host identity, display mode and local video. Start timing once
frames advance. Record frame and drop counts, startup time, input latency and
CPU deltas for the supervisor and its workers separately from browser CPU.
Use one core as 100%. A DevTools input-to-animation-frame round trip does not
measure physical keyboard-to-display latency.

Keep profiling separate from timing. Check accelerated completions during
playback, not just at startup. Avoid concurrent tests and builds; record CPU
frequency, battery temperature and display mode when available. Do not infer
thermal or frequency stability from endpoint samples alone.

Headless software rendering does not qualify a compositor, hardware decoding
or presentation. For desktop playback, record the active renderer and GPU
configuration. A local file cannot establish streaming performance: compare
the same content and playback segment, exclude advertisements, and separate
network stalls from input and rendering delays.

## Coverage And Limits

Device coverage is NX809J, Android 16, Linux 6.12.23, 4 KiB pages. The shell
executor runs as UID 2000; app-UID software Chromium coverage uses the real
untrusted application domain. Firefox's headless screenshot and
Chromium's three-profile JavaScript/PNG workflows establish execution, not
arbitrary browsing, network/GPU compatibility or confinement.

Alpine 3.23.6 with Chromium 149.0.7827.53-r0 passes both automatic namespace and
explicit set-ID routes. The latter exercises retained proc directory opens with
musl's `O_LARGEFILE`; the runtime preserves read-only open flags instead of
requiring one libc-specific combination. The matching native/guest metadata
fixtures also check nofollow, nonblocking, CLOEXEC on/off, O_PATH, one available
FD slot and flag-specific seccomp denial. The negative browser control requires
the helper's denial and actual child exit status, not version-specific wording
from the parent zygote diagnostic.

Protected metadata uses task-affine descriptor export, [receiver-owned
delivery](../../kernel-compatibility.md#syscall-entry-and-fd-publication) and
original-site replay without relaxing dumpability. A second native kernel tracer
cannot attach; guest GDB/strace use the supervisor's
[virtual debugging contract](../../debugging.md).
The logical proc-root restriction is not general chroot. Interpreter/library
admission, mapped-code protection, full descriptor/root confinement and
domain-authenticated filesystem authorization remain unverified or incomplete.
The [native boundary controls](../sandbox-research.md) record separate kernel
experiments; their results are not substituted for these production workflows.
