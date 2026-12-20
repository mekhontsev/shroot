#!/usr/bin/env python3
"""Package a bounded GIO/D-Bus fixture from an already verified Debian rootfs."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import tarfile
import uuid

from image_fixture_io import FixtureDirectories, file_sha256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = args.rootfs.resolve()

    def source_file(name):
        path = (root / name).resolve(strict=True)
        if not path.is_relative_to(root) or not path.is_file():
            raise ValueError(f'not a fixture file: {name}')
        return path

    pending = ["usr/bin/gio", "usr/bin/dbus-run-session", "usr/bin/dbus-daemon", "usr/bin/dbus-send", "bin/sh"]
    files = {}
    while pending:
        name = pending.pop()
        if name in files:
            continue
        source = source_file(name)
        files[name] = source.read_bytes()
        info = json.loads(subprocess.check_output(["llvm-readobj", "--needed-libs", "--elf-output-style=JSON", str(source)]))
        for library in info[0]["NeededLibraries"]:
            if not library or library in (".", "..") or "/" in library:
                raise ValueError(f'{name}: expected a library name, got {library!r}')
            candidates = ["lib/aarch64-linux-gnu/" + library, "usr/lib/aarch64-linux-gnu/" + library, "lib/" + library]
            dependency = next((path for path in candidates if (root / path).is_file()), None)
            if not dependency:
                raise FileNotFoundError(f'{name}: missing library {library}')
            pending.append(dependency)
    for name in ("lib/ld-linux-aarch64.so.1", "usr/share/dbus-1/session.conf"):
        files[name] = source_file(name).read_bytes()
    files["etc/passwd"] = (b"root:x:0:0:Guest root fixture:/tmp:/bin/sh\n"
                           b"shell:x:2000:2000:Guest fixture:/tmp:/bin/sh\n")
    files["etc/group"] = b"root:x:0:\nshell:x:2000:\n"
    files["etc/nsswitch.conf"] = b"passwd: files\ngroup: files\nhosts: files dns\n"
    files["etc/machine-id"] = (uuid.uuid4().hex + "\n").encode()
    with tarfile.open(args.output, "w:gz") as archive:
        directories = FixtureDirectories(archive)
        for name in ("tmp", "etc/dbus-1/session.d", "usr/share/dbus-1/session.d", "usr/share/dbus-1/services"):
            directories.add(name)
        for name, data in sorted(files.items()):
            directories.add(Path(name).parent)
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if data.startswith(b"\x7fELF") else 0o644
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    print(json.dumps({"archive": str(args.output), "sha256": file_sha256(args.output),
                      "entries": len(files), "bytes": sum(map(len, files.values()))}))


if __name__ == "__main__":
    main()
