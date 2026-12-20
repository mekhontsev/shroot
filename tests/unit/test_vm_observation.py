"""A stopped VM retains serial evidence but cannot qualify its workload."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import BytesIO, StringIO
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('vm_driver',
    Path(__file__).resolve().parents[1] / 'test_kernel_vm.py')
vm = importlib.util.module_from_spec(spec)
with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]), *sys.path]):
    spec.loader.exec_module(vm)


class VMObservation(unittest.TestCase):
    def test_guest_output_cannot_supersede_the_vm_result(self):
        success = 'PASS kernel contract in VM status=0'
        failure = 'FAIL kernel contract in VM status=256'
        with tempfile.TemporaryDirectory() as work:
            init = Path(work) / 'libshroot_guest_vm_init.so'
            init.touch()
            argv = ['vm', work, '--kernel', str(init), '--fixture', str(init)]
            for output in (success + '\n' + failure + '\n', 'expected: ' + success + '\n',
                           success + '1\n', success + '\n' + success + '\n', success):
                with self.subTest(output=output), patch.object(vm.sys, 'argv', argv), \
                        patch.object(vm, 'run_vm', return_value=(0, output)), \
                        patch.object(vm.subprocess, 'run'), redirect_stdout(self.output), \
                        self.assertRaisesRegex(RuntimeError, 'VM contract failed'):
                    vm.main()

    def test_cpu_selection_belongs_to_tcg(self):
        prefix = ['build', '--kernel', 'linux', '--fixture', 'guest']
        self.assertIsNone(vm.parse_options(prefix)[1].cpu)
        self.assertEqual(vm.parse_options(prefix + ['--cpu', 'cortex-a72'])[1].cpu, 'cortex-a72')
        for options in (['--accel', 'kvm', '--cpu', 'max'],
                        ['--accel', 'hvf', '--cpu', 'host'], ['--cpu', '']):
            with self.subTest(options=options), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                vm.parse_options(prefix + options)

    def test_report_hashes_staged_payload_not_changed_sources(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            init = root / 'libshroot_guest_vm_init.so'
            fixture = root / 'fixture'
            init.write_bytes(b'init')
            fixture.write_bytes(b'original')
            argv = ['vm', work, '--kernel', str(init), '--fixture', str(fixture)]
            original_pack = vm.fixture_archive

            def pack(*args, **kwargs):
                fixture.write_bytes(b'staged')
                return original_pack(*args, **kwargs)

            def consume(command, *, cwd, **kwargs):
                self.assertEqual((cwd / 'contract').read_bytes(), b'staged')
                fixture.write_bytes(b'later')

            with patch.object(vm.sys, 'argv', argv), \
                    patch.object(vm, 'run_vm', return_value=(0, 'PASS kernel contract in VM status=0\n')) as run, \
                    patch.object(vm, 'fixture_archive', side_effect=pack), \
                    patch.object(vm.subprocess, 'run', side_effect=consume), redirect_stdout(self.output):
                vm.main()
            command, _, _, report, _ = run.call_args.args
            self.assertEqual(command[command.index('-cpu') + 1], 'max')
            self.assertEqual(report['fixtureSha256'], hashlib.sha256(b'staged').hexdigest())
            self.assertEqual(report['initSha256'], hashlib.sha256(b'init').hexdigest())
            self.assertEqual(report['stagedSha256']['contract'], report['fixtureSha256'])
            self.assertEqual(fixture.read_bytes(), b'later')

    def test_prepared_disk_is_never_attached_writable(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            init = root / 'libshroot_guest_vm_init.so'
            init.touch()
            disk = root / 'clean,store.ext4'
            disk.write_bytes(b'original')
            host = root / 'host.cpio'
            host.write_bytes(b'host tools')
            argv = ['vm', work, '--kernel', str(init), '--fixture', str(init), '--host-initramfs', str(host),
                    '--store-snapshot', str(disk), '--accel', 'hvf']
            with patch.object(vm.sys, 'argv', argv), \
                    patch.object(vm, 'run_vm', return_value=(0, 'PASS kernel contract in VM status=0\n')) as run, \
                    patch.object(vm.subprocess, 'run') as pack, \
                    redirect_stdout(self.output):
                vm.main()
            command, _, _, report, _ = run.call_args.args
            pack.assert_called_once()
            self.assertEqual(pack.call_args.args[0][0], 'cpio')
            self.assertEqual(report['hostInitramfsSha256'], vm.sha256(host))
            self.assertEqual(report['hostLayers'], [dict(name=host.name, sha256=vm.sha256(host))])
            self.assertEqual(command[command.index('-accel') + 1], 'hvf')
            self.assertEqual(command[command.index('-cpu') + 1], 'host')
            drive = command[command.index('-drive') + 1]
            self.assertIn('clean,,store.ext4', drive)
            self.assertIn('snapshot=on', drive.split(','))
            self.assertEqual(disk.read_bytes(), b'original')
            self.assertEqual(report['scratchDisk']['snapshotSha256'], vm.sha256(disk))

    def test_host_layers_keep_order_alignment_and_identity(self):
        with tempfile.TemporaryDirectory() as work:
            a, b = Path(work) / 'base.cpio', Path(work) / 'tools.cpio'
            a.write_bytes(b'abc')
            b.write_bytes(b'tools')
            _, options = vm.parse_options([work, '--kernel', 'linux', '--fixture', 'guest',
                                           '--host-initramfs', str(a), '--host-initramfs', str(b)])
            output = BytesIO()
            vm.append_host_layers(output, options.host_initramfs, self.report)
            payload = b'abc\0tools'
            self.assertEqual(output.getvalue(), payload + bytes(3))
            self.assertEqual(self.report['hostInitramfsSha256'], hashlib.sha256(payload).hexdigest())
            self.assertEqual(self.report['hostLayers'], [dict(name=p.name, sha256=vm.sha256(p)) for p in (a, b)])
            b.unlink()
            with self.assertRaises(FileNotFoundError):
                vm.append_host_layers(BytesIO(), options.host_initramfs, {})

    def test_guest_owns_all_arguments_after_boundary(self):
        prefix = ['build', '--kernel', 'linux', '--runtime-rootfs', 'debian.tar.gz']
        guest = ['/bin/runner', '--timeout', '90', '--', '/bin/program', '', '--guest-args']
        self.assertIsNone(vm.parse_options(prefix)[1].guest_args)
        self.assertEqual(vm.parse_options(prefix + ['--guest-args'])[1].guest_args, [])
        args = vm.parse_options(prefix + ['--guest-args', *guest])[1]
        self.assertEqual(args.guest_args, guest)
        self.assertEqual(args.timeout, 180)

    def observe(self, transcript, error=None):
        def finish(command, *, stdout, **kwargs):
            stdout.write(transcript)
            if error:
                raise error
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as work, patch.object(vm.subprocess, 'run', finish):
            with redirect_stdout(self.output):
                return vm.run_vm(['qemu'], Path(work) / 'serial.log', 10, self.report, True)

    def setUp(self):
        self.report = {}
        self.output = StringIO()
        self.record = b'SHROOT_ENTRY_ADMISSION {"admittedMode":"base"}\n'

    def test_watchdog_retains_complete_records_and_raw_tail(self):
        transcript = self.record + b'BEGIN workload\nSHROOT_ENTRY_ADMISSION {"admit'
        timeout = subprocess.TimeoutExpired(['qemu'], 10)
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            self.observe(transcript, timeout)
        self.assertIs(raised.exception, timeout)
        self.assertEqual(self.report, dict(watchdogSeconds=10, admissions=[dict(admittedMode='base')],
                                           invalidAdmissionRecords=1))
        self.assertEqual(self.output.getvalue(), transcript.decode())

    def test_clean_exit_requires_complete_records(self):
        self.assertEqual(self.observe(self.record), (0, self.record.decode()))
        self.assertEqual(self.report, dict(admissions=[dict(admittedMode='base')]))
        with self.assertRaisesRegex(RuntimeError, 'admission record'):
            self.observe(self.record + b'SHROOT_ENTRY_ADMISSION {}\n')
