#!/usr/bin/env python3
"""Artifact validation is shared by native execution and cross-built bundles."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from audit_bundle import audit_archive
from bundle_layout import HELPERS, audit_bundle, audit_elf


ELF = '''Class: ELF64
Data: 2's complement, little endian
Machine: AArch64
  LOAD 0x000000 0x000000 0x000000 0x010000 0x010000 R E 0x4000
'''
NEEDED = '  0x000001 (NEEDED) Shared library: [libc.so]\n'
COMMANDS = ('shroot', 'shroot-native')


class ElfLayout(unittest.TestCase):
    def audit(self, details, dynamic=False, system='Android', *, executable=False):
        with patch('bundle_layout.elf_details', return_value=details):
            return audit_elf(Path('fixture'), 'readelf', dynamic=dynamic, executable=executable, system=system)

    def test_static_and_dynamic(self):
        self.assertEqual(self.audit(ELF), [])
        self.assertEqual(self.audit(ELF + NEEDED, True), ['libc.so'])

    def test_gnu_and_llvm_load_alignment(self):
        self.audit(ELF.replace('0x4000', '0x10000'))
        with self.assertRaises(AssertionError):
            self.audit(ELF + '  LOAD 0x000000 0x000000 0x000000 0x100 0x100 RW 0x1000\n')

    def test_reject_foreign_abi_and_debug_sections(self):
        for details in (ELF.replace('ELF64', 'ELF32'), ELF.replace('AArch64', 'X86-64'),
                        ELF.replace('little endian', 'big endian'),
                        ELF + '.debug_info', ELF + '.zdebug_info'):
            with self.subTest(details=details), self.assertRaises(AssertionError):
                self.audit(details)

    def test_reject_unexpected_linkage(self):
        for details, dynamic in ((ELF + NEEDED, False), (ELF, True),
                                 (ELF + NEEDED.replace('libc.so', 'liblwip.so'), True),
                                 (ELF + NEEDED.replace('libc.so', 'libsqlite3.so'), True)):
            with self.subTest(details=details, dynamic=dynamic), self.assertRaises(AssertionError):
                self.audit(details, dynamic)

    def test_dynamic_dependencies_must_exist_on_target_platform(self):
        for soname in ('libc.so.6', 'libc.musl-aarch64.so.1', 'libpthread.so.0',
                       'libgcc_s.so.1', 'ld-linux-aarch64.so.1'):
            details = ELF + NEEDED.replace('libc.so', soname)
            with self.subTest(soname=soname):
                self.assertEqual(self.audit(details, True, 'Linux'), [soname])
                with self.assertRaises(AssertionError):
                    self.audit(details, True, 'Android')

    def test_reject_build_machine_library_paths(self):
        for tag in ('RPATH', 'RUNPATH'):
            with self.subTest(tag=tag), self.assertRaises(AssertionError):
                self.audit(ELF + f'  ({tag}) Library path: [/build/lib]\n')

    def test_interpreter_matches_platform(self):
        for system, interpreter in (('Android', '/system/bin/linker64'),
                                    ('Linux', '/lib/ld-linux-aarch64.so.1'),
                                    ('Linux', '/lib/ld-musl-aarch64.so.1')):
            details = ELF + NEEDED + f'  [Requesting program interpreter: {interpreter}]\n'
            with self.subTest(system=system, interpreter=interpreter):
                self.audit(details, True, system, executable=True)
                with self.assertRaises(AssertionError):
                    self.audit(details, False, system, executable=True)
                with self.assertRaises(AssertionError):
                    self.audit(details, True, 'Linux' if system == 'Android' else 'Android', executable=True)

    def test_dynamic_executable_and_library_have_different_interpreter_requirements(self):
        with self.assertRaises(AssertionError):
            self.audit(ELF + NEEDED, dynamic=True, executable=True)
        with self.assertRaises(AssertionError):
            self.audit(ELF + NEEDED + '  [Requesting program interpreter: /system/bin/linker64]\n',
                       dynamic=True, executable=False)


class BundleLayout(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.prefix = Path(temporary.name) / 'bundle'
        self.runtime = self.prefix / 'libexec/shroot'
        self.runtime.mkdir(parents=True)
        self.metadata = dict(format=1, version='1.0.0-dev', minimumKernel='5.4', system='Android',
                             architecture='aarch64', testHooks=False,
                             helpers={role: f'libshroot_guest_{role}.so' for role in HELPERS})
        paths = [f'bin/{command}' for command in COMMANDS]
        paths += ['lib/libshroot.so', 'include/shroot.h', 'lib/libshroot.a', 'share/doc/shroot/LICENSE']
        paths += [f'lib/cmake/Shroot/{name}.cmake' for name in
                  ('ShrootConfig', 'ShrootConfigVersion', 'ShrootTargets', 'ShrootTargets-release')]
        paths += [f'libexec/shroot/{name}' for name in self.metadata['helpers'].values()]
        paths += [f'share/doc/shroot/licenses/{name}.txt'
                  for name in ('sqlite', 'curl', 'mbedtls', 'lwip', 'zlib', 'zstd', 'xz', 'libarchive')]
        for name in paths:
            path = self.prefix / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            if name.startswith(('bin/', 'libexec/')):
                path.chmod(0o755)
        elf = patch('bundle_layout.audit_elf', return_value=[])
        self.elf = elf.start()
        self.addCleanup(elf.stop)

    def audit(self, **options):
        (self.runtime / 'runtime.json').write_text(json.dumps(self.metadata))
        return audit_bundle(self.prefix, **options)

    def test_default_production_bundle(self):
        self.audit(production=True, system='Android', version='1.0.0-dev')
        self.assertCountEqual([call.args[0].name for call in self.elf.call_args_list],
                              [*COMMANDS, 'libshroot.so', *self.metadata['helpers'].values()])
        dynamic = {call.args[0].name for call in self.elf.call_args_list if call.kwargs['dynamic']}
        self.assertEqual(dynamic, {'libshroot.so', 'libshroot_guest_image.so'})

    def test_reject_mismatched_metadata(self):
        for key, value in (('testHooks', True), ('testHooks', 'false'), ('system', 'Windows'),
                           ('architecture', 'x86_64'), ('minimumKernel', '5.10'), ('format', 2)):
            original = self.metadata[key]
            with self.subTest(key=key), self.assertRaises(AssertionError):
                self.metadata[key] = value
                self.audit(production=True)
            self.metadata[key] = original
        for options in (dict(system='Linux'), dict(version='0.0.0')):
            with self.subTest(options=options), self.assertRaises(AssertionError):
                self.audit(**options)

    def test_reject_extra_runtime_and_missing_license(self):
        extra = self.runtime / 'test-helper'
        extra.touch()
        with self.assertRaises(AssertionError):
            self.audit()
        extra.unlink()
        for name in ('sqlite', 'curl', 'mbedtls', 'lwip', 'zlib', 'zstd', 'xz', 'libarchive'):
            notice = self.prefix / f'share/doc/shroot/licenses/{name}.txt'
            notice.unlink()
            with self.subTest(notice=name), self.assertRaisesRegex(AssertionError,name):
                self.audit()
            notice.touch()

    def test_reject_duplicate_or_escaping_helpers(self):
        for name in (self.metadata['helpers']['run'], '../outside'):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.metadata['helpers']['image'] = name
                self.audit()

    def test_helper_names_match_the_ones_clients_execute(self):
        original = self.runtime / self.metadata['helpers']['run']
        original.rename(self.runtime / 'renamed.so')
        self.metadata['helpers']['run'] = 'renamed.so'
        with self.assertRaises(AssertionError):
            self.audit()

    def test_require_installed_cmake_package(self):
        for path in sorted((self.prefix / 'lib/cmake/Shroot').glob('*.cmake')):
            with self.subTest(path=path.name):
                path.unlink()
                with self.assertRaisesRegex(AssertionError, 'Shroot'):
                    self.audit()
                path.touch()

    def test_executables_require_owner_execute_bit(self):
        paths = [self.prefix / 'bin' / name for name in COMMANDS]
        paths += [self.runtime / name for name in self.metadata['helpers'].values()]
        for path in paths:
            with self.subTest(path=path):
                path.chmod(0o655)
                with self.assertRaisesRegex(AssertionError, 'Non-executable'):
                    self.audit()
                path.chmod(0o755)

    def test_reject_symlinked_runtime(self):
        path = self.runtime / self.metadata['helpers']['image']
        path.unlink()
        path.symlink_to('../../bin/shroot')
        with self.assertRaises(AssertionError):
            self.audit()


class ArchiveLayout(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.archive = Path(temporary.name) / 'runtime.tar.gz'

    def test_watch_archive_declares_parents_of_empty_directories(self):
        root = self.archive.parent / 'source'
        for name in ('usr/bin/gio', 'usr/bin/dbus-run-session', 'usr/bin/dbus-daemon',
                     'usr/bin/dbus-send', 'bin/sh', 'lib/ld-linux-aarch64.so.1',
                     'usr/share/dbus-1/session.conf'):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture')
        script = Path(__file__).with_name('prepare-watch-userspace.py')
        with patch.object(sys, 'argv', [str(script), str(root), str(self.archive)]), \
                patch('subprocess.check_output', return_value=b'[{"NeededLibraries":[]}]'), \
                patch('builtins.print'):
            runpy.run_path(str(script), run_name='__main__')
        with tarfile.open(self.archive) as archive:
            declared = {Path('.')}
            for entry in archive:
                path = Path(entry.name)
                self.assertIn(path.parent, declared, entry.name)
                if entry.isdir():
                    self.assertNotIn(path, declared)
                    self.assertEqual(entry.mode, 0o1777 if entry.name == 'tmp' else 0o755)
                    declared.add(path)
            self.assertIn(Path('etc/dbus-1/session.d'), declared)

    def create(self, name='bundle/bin/shroot', mode=0o755, link=None, *, directory=False):
        with tarfile.open(self.archive, 'w:gz') as stream:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if link:
                info.type, info.linkname = tarfile.SYMTYPE, link
            elif directory:
                info.type = tarfile.DIRTYPE
            stream.addfile(info, io.BytesIO())
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        Path(str(self.archive) + '.sha256').write_text(f'{self.digest}  {self.archive.name}\n')

    def test_valid_checksum_and_root(self):
        self.create()
        with patch('audit_bundle.audit_bundle', return_value={}) as audit:
            audit_archive(self.archive, 'selected-readelf', production=True)
        self.assertEqual(audit.call_args.args[0].name, 'bundle')
        self.assertEqual(audit.call_args.args[1], 'selected-readelf')
        self.assertEqual(audit.call_args.kwargs, dict(production=True))

    def test_checksum_mismatch(self):
        self.create()
        with self.archive.open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(AssertionError, 'checksum'):
            audit_archive(self.archive, 'readelf')

    def test_wrong_checksum_filename(self):
        self.create()
        Path(str(self.archive) + '.sha256').write_text(f'{self.digest}  other.tar.gz\n')
        with self.assertRaisesRegex(AssertionError, 'exactly this artifact'):
            audit_archive(self.archive, 'readelf')

    def test_reject_traversal(self):
        for name in ('../escape', '/absolute', 'bundle/../../escape', 'bundle\\..\\escape'):
            self.create(name)
            with self.subTest(name=name), self.assertRaisesRegex(AssertionError, 'Unsafe archive path'):
                audit_archive(self.archive, 'readelf')

    def test_reject_external_link(self):
        self.create('bundle/link', link='../../outside')
        with self.assertRaises(tarfile.FilterError):
            audit_archive(self.archive, 'readelf')

    def test_reject_lost_executable_permission(self):
        for name in COMMANDS:
            self.create(f'bundle/bin/{name}', mode=0o644)
            with self.subTest(name=name), self.assertRaisesRegex(AssertionError, 'Non-executable'):
                audit_archive(self.archive, 'readelf')

    def test_packaged_directory_is_accessible_to_other_users(self):
        for mode in (0o755, 0o700, 0o750, 0o744, 0o777):
            self.create('bundle/bin', mode=mode, directory=True)
            with self.subTest(mode=oct(mode)), patch('audit_bundle.audit_bundle', return_value={}):
                if mode == 0o755:
                    audit_archive(self.archive, 'readelf')
                else:
                    with self.assertRaisesRegex(AssertionError, 'directory permissions'):
                        audit_archive(self.archive, 'readelf')


if __name__ == '__main__':
    unittest.main()
