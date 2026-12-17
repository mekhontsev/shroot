"""Shared native client input, independent of Android and its transports."""
import io
from pathlib import Path
import subprocess
import tarfile

from bundle_layout import elf_details, elf_interpreter


def installed_resolver(build, store, destination, *, timeout=30):
    subprocess.run([build / "shroot", "--runtime", build, "export-tree", store, "/etc", destination],
                   check=True, timeout=timeout)
    return (destination / "resolv.conf").read_text()


def guest_libraries(binary, timeout):
    interpreter = elf_interpreter(elf_details(binary, 'readelf', timeout=timeout))
    if not interpreter:
        return
    yield Path(interpreter)
    # These executables were built for the native runner. Its ELF loader
    # resolves the whole dependency tree, including the system SQLite provider.
    listing = subprocess.check_output([interpreter, '--list', str(binary.resolve())],
                                      env={'LC_ALL': 'C'}, text=True, timeout=timeout)
    for line in listing.splitlines():
        name, arrow, resolved = line.strip().partition(' => ')
        target = (resolved if arrow else name).rsplit(' (0x', 1)[0]
        # Bionic names the kernel mapping as if it were a resolved library.
        if target == '[vdso]':
            continue
        path = Path(target)
        if path.is_absolute():
            yield path
        elif arrow:
            raise ValueError(f'{binary}: unresolved dependency: {line.strip()}')


def archive_fixture(build, archive, *, binaries=(), directories=(), timeout=30):
    def installed_file(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ''
        entry.mode = 0o755 if entry.mode & 0o111 else 0o644
        return entry

    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
        # Implicit archive parents are private. Declare the entire path so
        # users other than the importer can reach programs and their loader.
        declared = {Path('.')}

        def directory(path):
            if path.is_absolute() or '..' in path.parts:
                raise ValueError(f'not a fixture directory: {path}')
            if path in declared:
                return
            directory(path.parent)
            entry = tarfile.TarInfo(str(path))
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o1777 if path == Path("tmp") else 0o755
            tar.addfile(entry)
            declared.add(path)

        def install(source, name):
            path = Path(name)
            directory(path.parent)
            tar.add(source, arcname=str(path), filter=installed_file)

        for name in ("tmp", "etc", *directories):
            directory(Path(name))
        install(build / "client-guest", "bin/client-guest")
        libraries = set()
        for path, name in binaries:
            install(path.resolve(strict=True), name)
            libraries.update(guest_libraries(path, timeout))
        for path in sorted(libraries):
            # Archive the bytes at the path used by the loader, not a host symlink.
            install(path.resolve(strict=True), path.relative_to('/'))
            # Bionic reports APEX paths, but without the host linker configuration
            # the guest looks up their sonames through the system aliases.
            if path.is_relative_to('/apex'):
                alias = Path('/system/lib64') / path.name
                if alias not in libraries and alias.is_symlink() and alias.readlink() == path:
                    install(alias, alias.relative_to('/'))
        payload = b"libshroot payload"
        entry = tarfile.TarInfo("payload")
        entry.mode = 0o644
        entry.size = len(payload)
        tar.addfile(entry, io.BytesIO(payload))
        for name, content in (("etc/resolv.conf", b"nameserver 192.0.2.53\n"),
                              ("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n"
                                             b"alice:x:1000:100:Alice:/tmp:/bin/client-guest\n"),
                              ("etc/group", b"audio:x:210:alice\nvideo:x:200:alice\n")):
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644
            entry.size = len(content)
            tar.addfile(entry, io.BytesIO(content))
        for name, kind in (("hardlink", tarfile.LNKTYPE), ("link", tarfile.SYMTYPE)):
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.linkname = "payload"
            tar.addfile(entry)
