"""A stopped VM retains serial evidence but cannot qualify its workload."""
from contextlib import redirect_stdout
from io import StringIO
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('vm_driver',
    Path(__file__).resolve().parents[1] / 'test_kernel_vm.py')
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class VMObservation(unittest.TestCase):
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
            with patch.object(vm.sys, 'argv', argv), patch.object(vm, 'fixture_archive', return_value=init) as pack, \
                    patch.object(vm, 'run_vm', return_value=(0, 'PASS kernel contract in VM status=0')) as run, \
                    patch.object(vm.subprocess, 'run', side_effect=AssertionError('unexpected disk format')), \
                    redirect_stdout(self.output):
                vm.main()
            command, _, _, report, _ = run.call_args.args
            self.assertEqual(pack.call_args.args[-1], host)
            self.assertEqual(report['hostInitramfsSha256'], vm.sha256(host))
            self.assertEqual(command[command.index('-accel') + 1], 'hvf')
            self.assertEqual(command[command.index('-cpu') + 1], 'host')
            drive = command[command.index('-drive') + 1]
            self.assertIn('clean,,store.ext4', drive)
            self.assertIn('snapshot=on', drive.split(','))
            self.assertEqual(disk.read_bytes(), b'original')
            self.assertEqual(report['scratchDisk']['snapshotSha256'], vm.sha256(disk))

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
