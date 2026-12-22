"""Read-only checks shared by native installation and cross-built archives."""
import json
import os
from pathlib import Path
import re
import subprocess


if not __debug__:
    raise RuntimeError('Bundle checks require Python assertions; disable -O and PYTHONOPTIMIZE')

HELPERS = {'image', 'run', 'supervisor', 'bootstrap', 'service'}
HOST_LIBRARY = {
    'Android': re.compile(r'lib(c|m|dl)\.so'),
    'Linux': re.compile(r'(lib(c|m|dl|pthread|rt|gcc_s)\.so(\.\d+)*|'
                        r'libc\.musl-aarch64\.so\.1|ld-linux-aarch64\.so\.1)'),
}


def elf_details(path, readelf, *, timeout=30):
    return subprocess.check_output([readelf, '-W', '-h', '-l', '-S', '-d', str(path)],
                                   text=True, env=dict(os.environ, LC_ALL='C'), timeout=timeout)


def elf_interpreter(details):
    match = re.search(r'Requesting program interpreter:\s*([^\]]+)', details)
    return match[1] if match else None


def audit_elf(path, readelf, *, dynamic, executable, system, timeout=30):
    details = elf_details(path, readelf, timeout=timeout)
    assert re.search(r'Class:\s+ELF64\b', details), path
    assert re.search(r'Machine:\s+AArch64\b', details), path
    assert re.search(r'Data:.*little endian', details), path
    assert '.debug_info' not in details and '.zdebug_info' not in details, path
    needed = re.findall(r'\(NEEDED\).*\[([^\]]+)\]', details)
    if dynamic:
        assert needed and all(HOST_LIBRARY[system].fullmatch(name) for name in needed), (path, system, needed)
    else:
        assert not needed, (path, needed)
    assert not re.search(r'\((RPATH|RUNPATH)\)', details), (path, 'embedded library search path')
    loads = re.findall(r'^\s*LOAD\s+.*\s+(0x[0-9a-fA-F]+)\s*$', details, re.MULTILINE)
    assert loads and all(int(alignment, 16) >= 16384 for alignment in loads), (path, loads)
    interpreter = elf_interpreter(details)
    assert bool(interpreter) == (dynamic and executable), (path, interpreter)
    if interpreter:
        expected = (['/system/bin/linker64'] if system == 'Android' else
                    ['/lib/ld-linux-aarch64.so.1', '/lib64/ld-linux-aarch64.so.1',
                     '/lib/ld-musl-aarch64.so.1'])
        assert interpreter in expected, (path, interpreter)
    return needed


def audit_bundle(prefix, readelf='readelf', *, production=False, system=None, version=None, timeout=30):
    prefix = Path(prefix).resolve()
    runtime = prefix / 'libexec/shroot'
    metadata = json.loads((runtime / 'runtime.json').read_text())
    assert metadata['format'] == 1 and metadata['minimumKernel'] == '5.4', metadata
    assert metadata['system'] in ('Android', 'Linux'), metadata
    assert metadata['architecture'].lower() in ('aarch64', 'arm64'), metadata
    assert isinstance(metadata['testHooks'], bool), metadata
    if production:
        assert not metadata['testHooks'], 'Test-enabled runtime is not a production artifact'
    if system:
        assert metadata['system'] == system, metadata
    if version:
        assert metadata['version'] == version, metadata
    # CLI and libshroot locate these names directly, not via runtime.json.
    assert metadata['helpers'] == {role: f'libshroot_guest_{role}.so' for role in HELPERS}, metadata
    files = set(metadata['helpers'].values())
    assert {path.name for path in runtime.iterdir()} == files | {'runtime.json'}

    def binary(path, *, dynamic, executable):
        assert path.is_file() and path.resolve().is_relative_to(prefix), path
        if executable:
            assert not path.is_symlink(), path
            assert path.stat().st_mode & 0o100, ('Non-executable bundle member', path)
        audit_elf(path, readelf, dynamic=dynamic, executable=executable, system=metadata['system'], timeout=timeout)

    binary(prefix / 'bin/shroot', dynamic=False, executable=True)
    binary(prefix / 'bin/shroot-native', dynamic=False, executable=True)
    binary(prefix / 'lib/libshroot.so', dynamic=True, executable=False)
    for role, name in metadata['helpers'].items():
        binary(runtime / name, dynamic=role == 'image', executable=True)
    for filename in ('include/shroot.h', 'lib/libshroot.a', 'share/doc/shroot/LICENSE'):
        assert (prefix / filename).is_file(), filename
    package = prefix / 'lib/cmake/Shroot'
    for name in ('ShrootConfig.cmake', 'ShrootConfigVersion.cmake', 'ShrootTargets.cmake'):
        assert (package / name).is_file(), name
    assert any(p.is_file() for p in package.glob('ShrootTargets-*.cmake')), 'Missing Shroot imported locations'
    for name in ('sqlite', 'curl', 'mbedtls', 'lwip', 'zlib', 'zstd', 'xz', 'libarchive'):
        assert (prefix / 'share/doc/shroot/licenses' / (name + '.txt')).is_file(), name
    return metadata
