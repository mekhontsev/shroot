# Shroot

**Run ARM64 Linux environments on Android and Linux, without root or a VM.**

Install a distribution from an OCI image or rootfs archive, then run its
unmodified binaries on the host kernel. On Android, Shroot runs under an app's
own UID (including Termux) or Android Shell; on ARM64 Linux, it runs as your
normal user. Both need [Linux 5.4 or newer](kernel-compatibility.md).
Run `shroot --probe` to check the required operations under your current account.
Workloads include systemd, sandboxed Chromium and k3s.

Shroot stands for *Supervisor-Hosted Root*. Here, *root* means the root of the
guest filesystem, not root privileges on the host.

Use the `shroot` CLI for your own environments or the [`libshroot` C API](embedding.md)
to add Linux to another application. Both manage the same stores; neither
requires Java or an Android service.

[Install in Termux](#install-in-termux) |
[Install on Linux](#install-on-arm64-linux) |
[Start a distribution](#get-started) |
[Build](#build) |
[Embed](embedding.md) |
[Architecture](architecture.md) |
[Host tests](tests/README.md#qualified-hosts) |
[Distribution matrix](tests/validation-matrix.md)

<p align="center">
  <img src="assets/shroot-overview.svg" width="560"
       alt="Debian and Alpine share one host kernel. Native I/O goes directly to the kernel. An eligible rewritten call can finish in the guest thread or consult its launch supervisor.">
</p>

## Install In Termux

In **aarch64 Termux**, use the Termux `.deb` package from the
[latest GitHub release](https://github.com/mekhontsev/shroot/releases/latest),
not the generic Android `.tar.gz` archive. To install or upgrade:

```sh
url="https://github.com/mekhontsev/shroot/releases/latest/download"
pkg=shroot-termux-aarch64.deb
curl -fLO "$url/$pkg" && curl -fLO "$url/$pkg.sha256" &&
  sha256sum -c "$pkg.sha256" && PATH="$PREFIX/bin:$PATH" apt install "./$pkg"
```

No root, extra APK or APT repository is needed. Environments stay in
`$PREFIX/var/lib/shroot` across package upgrades. Continue with [Get Started](#get-started).

To test a fix before the next release, use the
[development prerelease](https://github.com/mekhontsev/shroot/releases/tag/development).
In the commands above, set `url` to
`https://github.com/mekhontsev/shroot/releases/download/development`.
Check `shroot --version` when reporting results.

## Install On ARM64 Linux

Download the `linux-aarch64.tar.gz` bundle and its matching `.sha256` file
from the [latest release](https://github.com/mekhontsev/shroot/releases/latest).
From a directory containing only that release's pair, run:

```sh
sha256sum -c shroot-*-linux-aarch64.tar.gz.sha256 &&
  mkdir -p "$HOME/.local" &&
  tar -xzf shroot-*-linux-aarch64.tar.gz --strip-components=1 -C "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"
```

## Get Started

Install Debian from Docker Hub and open a shell in it:

```sh
shroot install debian:stable --name debian
shroot login debian
```

Type `exit` to return to the host shell. To run a single command instead of
opening a login shell:

```sh
shroot exec debian cat /etc/os-release
```

Use `shroot login --help` for launch options, or see the
[Termux:X11 example](library.md#use-termuxx11) to connect a graphical application.

If you might need to downgrade Shroot, back up your environments **before**
upgrading. Opening an environment can [update its metadata](inode-store.md#storage-compatibility)
to a revision older engines cannot read.

With the environment stopped, back it up and restore it under a new name:

```sh
shroot backup debian debian.tar.zst
shroot restore debian.tar.zst --name restored
shroot list
```

`shroot backup` creates a compressed OCI image archive. Restore it in Shroot
or load the same file into Docker with `docker load -i debian.tar.zst`,
without conversion. See [images and storage](images.md#rootfs-archives-and-backup)
for details on guest metadata and ownership.

Already have an ARM64 rootfs tarball (uncompressed, gzip, zstd or XZ)? Import it with
`shroot install alpine-rootfs.tar.gz --rootfs --name alpine`.
To install directly from its HTTPS URL, use
`shroot install "$url" --rootfs --sha256 "$sha256" --name alpine`
with the archive's digest from a trusted source.
Already using PRoot-Distro? [Migrate an installed distribution](library.md#migrate-from-proot-distro)
from its backup without reinstalling packages. Check ownership before starting services.
`shroot --print-library` shows where your environments live.
See the [library guide](library.md) for other image sources, storage locations and cleanup.

For a guided installation with distribution packages and an optional desktop,
use [ShrootKit](https://github.com/mekhontsev/shrootkit). Its
[standalone installer](https://github.com/mekhontsev/shrootkit/releases/latest/download/shrootkit)
runs in the host console and uses the same Shroot library.

### Run A Native Program

To run a **trusted ARM64 ELF** on the host without installing a distribution:

```sh
shroot exec --host=direct ./probe --verbose
shroot exec --host ./tool
shroot exec --host=full ./tool
```

Use `--host=direct` to test one executable under the caller's actual kernel
policy. The ELF loader starts it without a supervisor or syscall interception.
The host handles subsequent exec calls; `/proc/self/exe` identifies the loader.

For a process tree, `--host` follows process creation and executable replacement,
leaving ordinary file operations to the host. Use `--host=full` for a program
that starts Shroot itself or needs its own image in `/proc/self/exe`.
Only these two modes require the supervisor. None opens a distribution.

Pass an executable path, not a command to search for in `PATH`. Insert
`--` before a path beginning with a dash.
The file must have execute permission. A dynamically linked program needs
its interpreter and libraries on the host. To use a compatible replacement
for an exact ELF interpreter name throughout a supervised tree:

```sh
shroot exec --host --interpreter /lib/ld-linux-aarch64.so.1 "$HOME/runtime/ld.so" ./tool
```

The loader must be executable and able to find its libraries. This does
not rewrite paths, scripts or dependencies. This is not a guest or sandbox:
the program uses your real credentials, files and kernel restrictions.
See [native execution](embedding.md#native-execution) for process semantics.

## How Shroot Compares To PRoot-Like Tools

Like [PRoot](https://github.com/termux/proot), Shroot runs Linux programs on
the host kernel without root privileges or a VM. Shroot implements a subset
of Linux kernel behavior in userspace. For example, when guest root calls
`chown`, the file's guest owner changes without changing its host owner.
Other guest processes see the change, permission checks use it, and it survives
a restart. Shroot also manages guest mounts, process IDs, cgroups and networking
so that systemd can run as PID 1 and k3s can run containers inside the guest.

PRoot-like tools can leave ordinary syscalls to the host kernel. For calls
that need interception, techniques include external tracing and rewriting
syscall instructions in the guest. Shroot's [Lazy SVC](#lazy-svc) can handle
a call in the guest thread or consult a separate supervisor for shared state.
Applications can install their own seccomp filters. Those filters still apply
to accelerated calls: rewriting a syscall site does not turn a denied call
into an allowed one. Chromium runs with its sandbox enabled.

For a debugger, what matters is which guest events it can observe, not how
the runtime intercepts a syscall. In Shroot, stock GDB can attach to a running
multithreaded program in the same launch, inspect its threads and detach.
See [guest debugging](debugging.md) for tested workflows and limits.

## What It Runs

- **Distributions and services:** stock glibc and musl programs, package managers
  and compilers. Boot systemd, OpenRC or runit as guest PID 1. With systemd,
  use user services, sockets and timers.
- **Containers and image builds:** run containers with Docker, Podman, runc,
  LXC or systemd-nspawn; manage booted machines with `machinectl`. BuildKit
  builds multistage images with cache and secret mounts.
- **Kubernetes and networking:** run a stock k3s server on Debian and an Alpine
  agent on the same phone. Tested workflows include cross-node DNS over VXLAN,
  NetworkPolicy, ingress and persistent volumes. Containers can also use
  [IPv4/IPv6 networks and port publishing](networking.md).
- **Packet networking:** run split or full WireGuard tunnels with `wg-quick`
  and `wireguard-go`, apply nftables rules to individual packets and inspect
  both sides of a tunnel with tcpdump or Wireshark. The tunnel interface
  shows the inner IP traffic; the guest uplink shows encrypted UDP packets.
- **Desktop and sandboxed applications:** X11/Wayland desktops, Chromium with
  its sandbox enabled, Firefox, VS Code and selected Flatpak/Snap browsers with
  FUSE document portals. Snap uses reduced confinement, not AppArmor isolation.
  Arch's pacman can use its Landlock filesystem sandbox. For graphical programs
  in Termux, see [connecting to Termux:X11](library.md#use-termuxx11).
- **Debugging and virtual machines:** use [GDB, LLDB, gdbserver or strace](debugging.md)
  inside the guest. QEMU TCG can boot a kernel and initrd under software
  emulation; libvirt can start, pause, resume and shut down the VM. No KVM is required.
- **Recursive execution:** [run Shroot inside Shroot](#recursive-execution) without
  a special nesting mode.

The [distribution matrix](tests/validation-matrix.md) shows which workloads
were tested on each distribution and where limitations remain.
[Host tests](tests/README.md#qualified-hosts) cover Android with 4 KiB pages
and a Raspberry Pi 5 with 16 KiB pages.

To start a guest with a virtual uplink and packet processing from launch:

```sh
shroot login debian --network bridge --network-stack packet
```

[Packet mode](networking.md#tunnels-and-packet-observation) costs extra CPU
and memory. Capture is limited to guest interfaces, and guest firewall rules
do not change the host firewall. For ordinary networking, leave
`--network-stack` at its default (`auto`).

## Lazy SVC

On the first interception of an eligible AArch64 syscall instruction (`svc`),
Shroot rewrites it in process memory. Later calls from that site can check the
guest's seccomp policy and complete in the calling thread, or ask the supervisor
over shared memory, without a ptrace stop on every call. Ordinary native reads
and writes stay native. Nothing is patched on disk.

When a site cannot be rewritten, the guest policy is unavailable, or a debugger
owns execution, Shroot uses its Base seccomp/ptrace path. Both paths use the same
syscall implementations. To select Base explicitly for a launch, pass
`--env SHROOT_MACHINE_ENTRY=0` to `shroot exec`.
See [cooperative entry](cooperative-entry.md) for admission,
signals, sandbox filters and performance controls.

See [how to compare builds](tests/performance.md) and
[compare against PRoot and native chroot](tests/performance.md#alpine-on-android).

## Recursive Execution

Shroot can run inside another Shroot environment. For example, start Alpine
in Termux, build Shroot there against musl, then use that build to run Debian.
Debian can in turn run the glibc build of Shroot. Each level has its own
supervisor and store, with no nesting mode or extra host privileges. See
[recursive test coverage](tests/README.md#nested-runtime).

## Storage And Integration

The host launches Shroot; Shroot's ELF loader loads guest programs from the
environment store. Private files, directories and symlinks can stay in native
subtrees. A [sparse SQLite catalogue](inode-store.md#ownership) tracks roots,
aliases, shared objects and metadata the host cannot represent directly.
Shared image layers and copy-on-write environments do not require host
hardlink or mount privileges. Installed stores retain their identity across
runtime updates.

`libshroot` manages installation, import, launch, cancellation, backup and cleanup.
Guest execution runs out of process: the library does not install signal
handlers or a syscall adapter into its host. Runtime thread topology stays
internal, and each launch retains its chosen identity and environment.

To [connect to a host Unix socket](library.md#connect-to-a-host-unix-socket),
route one guest address to the service or attach a directory when clients
need to discover sockets. An exact route does not expose the directory.

An optional [USB provider](namespace-providers.md#usb-device-provider) lets
unmodified `libusb` applications discover and open devices shared by the host.
The launcher handles authorization. Shroot reports hotplug events and gives
the guest a native `usbfs` file descriptor on each open. Applications can
claim and release individual interfaces and, where the host permits, temporarily
detach a kernel driver. USB transfers go directly to the kernel without a
userspace proxy.

[MagicDesk](https://github.com/mekhontsev/magicdesk) uses Shroot for its Linux
environments on Android. It adds terminals, graphics, audio, file exchange and
automation. Other integrations can use the same native API and explicit host
connections.

## Boundaries

Host-enforced isolation is separate from Shroot's guest semantics. On Android,
a distinct application UID with private storage supplies the kernel-enforced
[application sandbox](https://source.android.com/docs/security/app-sandbox),
including UID, SELinux and seccomp protections for native processes. Guest root
does not grant host root or access to another application's private data.

Shroot itself shares the host kernel and supplies a supported subset of Linux
semantics. Its logical separation between environments sharing one host UID is
not a security boundary for hostile code. Guest permissions, mount policy,
supported Landlock rules and seccomp checks remain meaningful, but unadapted
calls and inherited descriptors retain that UID's host authority. Explicitly
shared files, connections and graphics sessions remain shared capabilities;
different host UIDs do not isolate clients of the same X11 server from one another.

Logical cgroups enforce pids limits and freezer state, but not hard CPU, memory
or device limits. Snap's reduced confinement does not provide AppArmor isolation.
Graphics and hardware access depend on the host and the integration. Use trusted
images and programs; consult the relevant [resource contracts](architecture.md#contracts)
before relying on a particular isolation or device feature.

## Build

Build hosts are Linux and Android/Termux; Windows users can use WSL2 with Linux
tools. A native runtime build targets ARM64.

Install a C compiler, CMake, Ninja, Git, Linux UAPI headers and DRM headers
(`linux-libc-dev` and `libdrm-dev` on Debian; `linux-headers` and `libdrm-dev`
on Alpine). DRM headers describe the wire ABI; the runtime does not link libdrm.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
cmake --install build --prefix "$HOME/.local" --component Shroot
```

Ensure `$HOME/.local/bin` is on `PATH`. Android builds share the
[`cmake/Android.cmake`](cmake/Android.cmake) profile: ARM64, Android 11
(API 30), Release. To cross-compile on Linux with the Android NDK:

```sh
cmake -S . -B build/android -G Ninja -C cmake/Android.cmake \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake"
cmake --build build/android -j 4
```

To build on an ARM64 Android device, use Termux Clang and set
`ANDROID_NDK_HOME` to an extracted Android NDK (r27). The
`cmake/TermuxHost.cmake` profile includes the Android profile and uses the
NDK's headers, startup files and static libraries without running its host
programs. To produce a
Termux package, add the packaging profile in a separate build directory:

```sh
cmake -S . -B build/termux -G Ninja -C cmake/TermuxHost.cmake \
  -C packaging/termux.cmake
cmake --build build/termux -j 4
cpack --config build/termux/CPackConfig.cmake -B build/packages
```

The package installs one `shroot` command and selects `$PREFIX/var/lib/shroot`
at build time. Cross-packagers use `packaging/termux.cmake` with the target
`TERMUX_PREFIX` and the NDK toolchain instead of `cmake/TermuxHost.cmake`.
The package does not contain or own any installed environments.

With `ccache` installed, add `-DCMAKE_C_COMPILER_LAUNCHER=ccache` to the
configure command to reuse unchanged C compilations across clean builds.

Dependencies are pinned and linked statically by default. SQLite can instead
come from the system or an embedding project's CMake target, subject to the
[provider requirements](embedding.md#sqlite-provider). The image worker uses
dynamic host libc for DNS. HTTP/TLS dependencies belong only to that worker,
not the supervisor or `libshroot`.

The [embedding guide](embedding.md) covers CMake options, installed bundles,
client-only builds and API ownership. The [fixture guide](tests/README.md)
covers component tests and real-application checks.

## Documentation

| Task | Guide |
| --- | --- |
| Install, run, back up and remove environments | [Environment libraries](library.md) |
| Embed the C management API | [libshroot](embedding.md) |
| Understand runtime ownership and execution | [Architecture](architecture.md) |
| Work with OCI images, layers and storage | [Images](images.md), [inode store](inode-store.md) |
| Configure networking | [Networking](networking.md) |
| Check host requirements and fallbacks | [Kernel compatibility](kernel-compatibility.md) |
| Run tests and compare application coverage | [Fixtures](tests/README.md), [distribution matrix](tests/validation-matrix.md) |

Shroot is licensed under [GNU GPLv3](LICENSE). Dependency licenses and source
provenance are described in [ORIGIN.md](ORIGIN.md).
