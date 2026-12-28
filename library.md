# Environment Libraries

A library is a directory of named, independently writable
environments. The native image owner manages it; the CLI and `libshroot` use the
same implementation. Names are local to that library, not global distributions.

- [Migrate a PRoot-Distro guest](#migrate-from-proot-distro)
- [Connect a host socket](#connect-to-a-host-unix-socket), [attach USB devices](#attach-usb-devices) or [use Termux:X11](#use-termuxx11)
- [Inspect an environment offline](#offline-inspection) or [move the library](#identity-and-storage)
- [Download a rootfs](#https-rootfs-archives) or [pull a registry image](#registry-downloads)
- [Stop launches and reclaim space](#lifetime-and-recovery)

## Choose A Library

Without options, the standalone CLI uses the absolute `$XDG_DATA_HOME/shroot`,
or `$HOME/.local/share/shroot` when XDG data home is unset, empty or relative.
The Termux package selects its target `$PREFIX/var/lib/shroot` at build time;
an inherited `PREFIX` does not redirect a Linux binary running inside a guest.
Packagers can set an absolute `SHROOT_DEFAULT_LIBRARY` at CMake configuration.
Set `SHROOT_LIBRARY` to an absolute directory to override either default;
`--library DIR` takes precedence for one command. This is a CLI choice:
callers of `libshroot` always supply their own path.

`shroot --print-library` prints the selected directory without opening or
creating it. `shroot --library DIR COMMAND` selects a different library for one
invocation. A bare `work` in `login`, `exec`, `run`, `backup`, `remove` or
`resolver` is always an environment name; `./work` and `/path/to/work`
refer to a store directly. Selection never depends on what exists in the current directory.
`list` prints a JSON array, `resolve NAME` prints one JSON record, and
`path NAME` prints just its validated store path for use in shell scripts.
`shroot --version` identifies the executable; `shroot --probe` checks runtime
capabilities under the current host identity, without installing an environment.

```sh
shroot install alpine-rootfs.tar.gz --rootfs --name alpine
shroot install debian:stable --name debian
shroot list
shroot login alpine
shroot exec alpine /bin/sh -c 'id; uname -a'
shroot backup alpine alpine.tar.zst
shroot restore alpine.tar.zst --name restored
shroot remove restored
shroot prune
```

For `exec`, `run` and `login`, place Shroot options before the command.
In `shroot exec alpine --user 0:0 ls -la`, Shroot reads `--user 0:0` and
passes `-la` to `ls`. The explicit separator in `shroot exec alpine -- ls -la`
is optional unless the first command word starts with a dash.

By default a launch waits for all its descendants. Use `--exit-with-command`
when the foreground command owns the session: once it exits, Shroot stops
and reaps remaining descendants of that launch and returns the command's
status. Do not use this option for a launcher that hands off to a background
process you want to keep running.

The backup is also a Linux ARM64 container image: `docker load -i alpine.tar.zst`.
`restore` creates an independent writable environment from a Shroot snapshot
or an ordinary OCI archive. `install SOURCE --oci --name NAME` accepts a local
OCI layout directory or archive and creates an instance backed by a sealed image. `install REFERENCE --name NAME` pulls a public OCI
image over HTTPS, including registries requiring anonymous Bearer authorization.

By default, installation preserves the image's `/etc/resolv.conf`. Use
`--resolver CONTENTS` to fill a missing or empty file, or `--replace-resolver CONTENTS`
to set it even when the image supplies its own. These mutually exclusive options
take literal resolv.conf text, not a host filename. Both apply only to the new
writable instance, before its name is published. For example:

```sh
shroot install debian:stable --name work --replace-resolver 'nameserver 192.0.2.53'
```

Use a DNS server reachable from your guest in place of the example address.
For an already installed, idle environment use `shroot resolver NAME CONTENTS --replace`.
No host DNS choice or network privilege is implicit.

Initialization, installation and restore can create the library root and, for
the default location, its parents. An explicit directory's parent must exist.
An absent default library lists as `[]`; a missing explicitly selected library
or an incomplete catalog reports an error. Reads and removal never create libraries.
Names contain 1-64 ASCII letters, digits, `_`, `.` or `-`, starting
with a letter or digit. Arguments and paths are never interpreted as shell code.

## Migrate From PRoot-Distro

Stop databases and other services cleanly, then exit all sessions in the
source distribution. In Termux, export the installed ARM64 guest and install
it under a new Shroot name:

```sh
proot-distro backup ubuntu --output ubuntu.tar.gz
shroot install ./ubuntu.tar.gz --proot-distro --name ubuntu-migrated
shroot login ubuntu-migrated
```

Use a new output filename and check the backup for warnings about skipped
files. Keep the original installation until you have checked the copy. Shroot
reads the v5 backup's `NAME/rootfs/` directly; it does not need PRoot to be
installed on the destination. No recipe or package post-install scripts run.
External bind mounts are not part of the guest filesystem.

**Check owners before starting services.** PRoot-Distro v5 writes files as
`0:0`. Accounts in `/etc/passwd` survive, but a non-root user may be unable
to enter their own home, and a database may reject its data directory. Check
the affected paths against their intended service user and correct only those
whose ownership you know. Do not recursively change ownership of the whole
guest. Keep a database-native backup for important data. The exporter also
skips special files and can store emulated hardlinks as separate files;
Shroot cannot reconstruct metadata absent from the archive.

## Connect to a Host Unix Socket

For a client that knows the service name, forward just its `connect()` calls.
The **guest path comes first**, then the absolute host socket path:

```sh
shroot login debian --user 1000:1000 \
  --socket-host-path /tmp/anland/display_daemon.sock "$PREFIX/tmp/anland/display_daemon.sock"
```

This route does not create a guest file or expose the host directory. The host
server can start later. Each connection looks up the current server; replacing
its socket name does not disturb an established connection.

For clients that list sockets with `readdir` or check them with `stat`, attach
the containing directory instead. Here the **host directory comes first**:

```sh
shroot login debian --user 1000:1000 --bind-ro-create "$PREFIX/tmp/anland" /tmp/anland
```

This exposes the directory's contents. A read-only attachment prevents file
changes, not communication with a reachable socket. Use a single route when
only one service should be exposed. A socket itself is not a regular-file bind
source. For **abstract** host sockets use `--socket-path` or `--socket-abstract`,
even if the abstract name looks like a path.

## Attach USB Devices

With a cooperating host application, use
`shroot login debian --usb-provider "$endpoint"`. The host selects and
authorizes devices and supplies the endpoint, not a path or FD number.
Linux tools such as `lsusb` use ordinary device discovery. A program can
open the device only in modes the provider grants. See the
[provider protocol](namespace-providers.md#usb-device-provider).

## Use Termux:X11

A guest launched from Termux can use its existing Termux:X11 server. For
display `:1`, forward just the local X socket (both pathname and abstract
forms). In this example `$auth` is a private directory containing only the
server's `Xauthority` file, with a cookie valid for the guest's display name.
Start the server with that file (`termux-x11 :1 -nolisten tcp -auth "$auth/Xauthority"`).

```sh
socket="$TMPDIR/.X11-unix/X1"
shroot exec debian --env DISPLAY=:1 --env XAUTHORITY=/tmp/xauth/Xauthority \
  --bind-ro-create "$auth" /tmp/xauth \
  --socket-path /tmp/.X11-unix/X1 "$socket" \
  --socket-abstract /tmp/.X11-unix/X1 "$socket" -- /usr/bin/xev
```

The guest does not need the rest of Termux's temporary directory or disabled X
access control. To verify a running server, use
`python tests/test_termux_x11.py debian --display 1 --authority "$auth/Xauthority"`.
The test needs `xdpyinfo` and `xev` in the guest and `xdotool` in Termux. It
checks that the window maps and receives a mouse click and a keystroke.

## Offline Inspection

Use `shroot path NAME` to get the store path for these commands.

`shroot os-info /path/to/store` reads distribution presentation without
starting a guest. It returns JSON with `prettyName`, `versionId` and a
logo name (empty fields mean unavailable). The guest's
`/etc/os-release` takes precedence over `/usr/lib/os-release`.
These values are display hints, not a store identity or a software version
constraint.

`shroot files STORE read|list BYTE_LIMIT PATH... [--next PATH...]` reads
regular files or lists directories **without starting the guest**. Paths are
absolute in the guest filesystem; symlinks resolve there too. Each group
returns its first accessible candidate that fits the byte limit. One output
line per group contains the zero-based candidate index, a colon, and hex data;
directory data consists of NUL-terminated names. An empty match is `INDEX:`;
a miss is `-`. Limits: 128 KiB per group, 64 groups and 4 MiB of raw results.
`shroot application-roots STORE` prints the guest XDG data roots used by
`applications`, in precedence order, one hex-encoded path per line. Clients
decide how to interpret file contents and select presentation assets.

## Identity And Storage

The library contains `names`, `instances`, `images`, `layers`, `cache` and `work`.
Each name record retains a stable environment UUID and a separate storage key.
Published name records use format 2; format 1 is also admitted without rewriting
installed identities or paths. These catalog formats are independent of inode
storage family 17, metadata revisions, the runtime version and image import
identity. Unknown catalog versions fail without mutation.

Records use relative resource keys. Native source references remain relative
where possible. `relocate-library OLD NEW` moves an idle library without copying
file bodies and coordinates with the same catalog lock. A library handle captures
its selected path; recreate handles after an explicitly coordinated move.

Local rootfs input is hashed as it is copied into a private anonymous snapshot
for import. Identical archives share a sealed base image but retain separate
environment IDs and writable stores. Local OCI layouts use shared verified
layers. The importer owns archive validation and metadata; the catalog never
extracts files itself or creates another filesystem implementation.

## HTTPS Rootfs Archives

```sh
shroot install "$url" --rootfs --sha256 "$sha256" --name alpine
```

Supply the expected SHA-256 (64 hex digits) of the archive **as downloaded**,
from a trusted source. Uncompressed, gzip, zstd and XZ tar archives use the same importer
as local files. On a local rootfs, `--sha256` is optional. Registry references
use OCI digests instead.

The image worker follows HTTPS-only redirects, verifies TLS with the same trust
settings as registry pulls and accepts only a complete HTTP 200 response. It
downloads into a private anonymous file (up to 64 GiB), checks the digest, then
imports from that file. No archive cache or second download file is created.
A failed or cancelled transfer publishes no environment; retry the same command.
Identical bytes from disk or HTTPS share the same sealed base. For a URL source
the catalog records `sha256:HEX` rather than retaining a potentially signed URL.

## Registry Downloads

References accept a registry/repository with a tag or `@sha256:...` digest.
Unqualified names use Docker Hub and an omitted tag means `latest`. Multi-platform
indexes select Linux ARM64/v8; ambiguous matches, unsupported media, incorrect
sizes and digests fail before name publication. Downloaded layouts use the same
native importer and shared layers as local layouts. Identical selected manifests
share a sealed base, not writable state or environment identity.

TLS verifies the certificate chain and hostname. Android uses its system CA
directory; ordinary Linux uses its host certificate bundle or directory.
`--ca-file FILE` and `--ca-directory DIRECTORY` explicitly select custom trust.
There is no insecure mode. Both initial URLs and redirects require HTTPS and
reject embedded credentials. Registry tokens are sent only to that registry's
origin, never to a different-port/host CDN or to the token endpoint. Private
registry login credentials are not yet supported.

The library's `cache` retains verified digest-addressed blobs. Each reuse checks
size and hash. Downloads publish by synced no-replace rename, without a second
copy of large layers or a host hardlink requirement. Cancellation preserves
completed blobs; the next pull recovers abandoned download files under the
catalog lock. `prune` can discard the download cache without affecting imported
stores. Corrupt completed cache entries fail explicitly; prune before retrying.

Registry pulls accept JSON documents up to 8 MiB, follow at most five
index/manifest documents and accept up to 256 layers per image. Compressed
layers must fit within 64 GiB **in total**. The
[importer](images.md#import-boundary) also checks decompressed sizes.
Connection and stalled-transfer deadlines bound network failures, not total
installation time. The image worker links libcurl and the TLS stack
statically, but uses the host's dynamic libc for name resolution, including
Android's system resolver. Neither the guest syscall path nor the embedding
library loads the HTTP or TLS stack.

## Lifetime And Recovery

Catalog mutations take a nonblocking POSIX lock, shared with library relocation.
Concurrent mutation reports busy. Listing, resolution, launch, backup and
resolver updates can use published records even during installation. Backup
and resolver updates require exclusive use of the selected store, not the
whole catalog. A running environment prevents removal. Launch resolves a name to its
immutable storage key once. Runtime admission may fail if the selected store
becomes unavailable before its own lease is acquired; it never switches to a
replacement environment of the same name.

A new name is published only after its store and optional configuration are
ready, using a synced temporary file and no-replace rename. Failure to sync after
rename is an uncertain durable outcome: inspect the selected name before retrying.
Published data is not rolled back. Interrupted work remains unnamed and can be
collected by `prune`.

Removal rejects aliases and persistent dependents, then delegates to native
store removal. It does not need to read the selected store's SQLite metadata.
Unreadable metadata of another possible dependent remains an error, not evidence
that deletion is safe. Cleanup accepts only library-owned resources and never
follows a replacement symlink.

Pruning checks the complete dependency graph before deleting unreferenced
stores, removes dependents before their sources, and retains layers used by
surviving stores. Dependencies identify the containing directory by device and
inode, so alternate paths to the same store protect it even when its backing
objects are missing. If a trailing slash or dot requires following a dangling
link to the objects directory, collection fails rather than guessing its owner.
Only catalog paths are used for deletion.
Unknown stores and cycles fail explicitly. An indexed in-memory
graph avoids repeated whole-library scans for long source chains; it is not
another persistent database or work on the syscall path. Native leases still
arbitrate live use. Completed-removal journals and unpublished input files use
their existing recovery owners.

`list` emits a JSON array; `resolve NAME` emits one JSON object containing
`name`, `id`, `store`, `image` and `source`. Installation emits progress followed
by that record. Use a separate `resolve` for structured post-install inspection;
operation success and errors come from the job result, not progress text.

## Verification

`tests/test_library.py` runs against the actual native backend, without Java or
an Android application. It covers shared rootfs/OCI inputs, named execution and
cancellation, backup/restore, catalog locking, format admission, identity/store
separation, aliases, busy stores, corrupted metadata, relocation, recovery,
dependency cycles and long chains. It reuses the native client guest fixture.
Every run creates and removes its own temporary library.

`tests/test_registry.py` uses local HTTPS servers with explicit test trust and
the actual CLI, image worker and importer. It covers anonymous Bearer exchange,
multi-platform selection, cross-origin redirects, certificate verification,
corrupt input/cache, cancellation and retry, then executes the imported guest.
It also installs tar, gzip, zstd and XZ rootfs archives with pinned digests and
checks truncated transfers and cleanup. It uses Python, OpenSSL for ephemeral
certificates and zstd for test archives; no public network or preinstalled distribution is required.
