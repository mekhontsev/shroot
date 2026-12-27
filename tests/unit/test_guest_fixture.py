"""Shared command transport preserves executor selection and test evidence."""
from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

lab = Path(__file__).resolve().parents[1]
with patch.object(sys, 'path', [str(lab), *sys.path]):
    from client_fixture import archive_fixture, guest_libraries
    from executors.local import LocalExecutor
    from fixture_executor import probe_native_capability
    from kernel_profile import KernelProfile
    from test_oci_services import Server, Suite
    import test_cooperative_libc
    import test_clone3
    import test_epoll_runtime
    from build_svc_glibc import stock_inputs
    import build_prepared
    import test_debugger_runtime
    from test_debugger_runtime import commands as debugger_commands, outcome
    from test_ipc_credentials_runtime import custody_cases
    from browser import run as browser_run
    import test_native_reads_runtime
    import resource_fixture
    import test_netlink_filter
    import test_network_multicast
    import test_resources
    from list_unittests import cases as unittest_cases
    import test_nested_runtime
    import test_guest_policy
    import test_thread_identity_runtime
    import test_termux_x11
    import test_bundle
    import test_client_runtime
    import test_library
    import test_oci
    import test_service_runtime


class GuestFixtureTest(unittest.TestCase):
    def test_epoll_file_waiters_need_their_own_completion_within_the_outer_watchdog(self):
        mode = 'admission-file-waiters'
        complete = 'PASS mixed epoll: cold admission progresses with queued open, mmap, metadata and IPC peers'
        for output in ('PASS mixed epoll: concurrent cold admission drains earlier readiness turns', complete):
            suite = Mock(base='/work', report={'id': 'probe', 'passed': False})
            suite.guest.return_value = ['guest']
            suite.guest_directories.return_value = unittest.mock.MagicMock()
            suite.command.return_value = output
            args = ['epoll', '--build', 'build', '--store', 'store', '--mode', mode]
            with patch.object(sys, 'argv', args), patch.object(test_epoll_runtime, 'Suite', return_value=suite):
                if output == complete:
                    test_epoll_runtime.main()
                else:
                    with self.assertRaisesRegex(AssertionError, mode):
                        test_epoll_runtime.main()
            self.assertEqual(suite.report['passed'], output == complete)
            command = suite.command.call_args_list[0]
            argv, = command.args
            deadline = int(argv[argv.index('--deadline-seconds') + 1])
            self.assertEqual(deadline, 4 * test_epoll_runtime.launch_contract('mixed')[0])
            self.assertGreater(command.kwargs['timeout'], deadline)
            suite.finish.assert_called_once()

    def test_x11_smoke_owns_only_its_mountpoint_on_failure(self):
        for conflict in (False, True):
            with self.subTest(conflict=conflict), tempfile.TemporaryDirectory() as work:
                authority = Path(work) / 'authority'
                authority.write_bytes(b'fixture')
                commands = []

                def launch(argv, **kwargs):
                    commands.append(argv)
                    if conflict or '/usr/bin/xdpyinfo' in argv:
                        raise subprocess.CalledProcessError(1, argv)
                    return b''

                with patch.dict(test_termux_x11.os.environ, TMPDIR=work), \
                        patch.object(sys, 'argv', ['x11', 'guest', '--display', '1',
                            '--authority', str(authority)]), \
                        patch.object(test_termux_x11.subprocess, 'check_output', side_effect=launch), \
                        self.assertRaises(subprocess.CalledProcessError):
                    test_termux_x11.main()
                self.assertIn('mkdir', commands[0])
                target = commands[0][-1]
                self.assertTrue(target.startswith('/tmp/shroot-test-xauth-'))
                if conflict:
                    self.assertEqual(len(commands), 1)
                else:
                    self.assertEqual(len(commands), 3)
                    self.assertEqual(commands[1][commands[1].index('--bind-ro') + 2], target)
                    self.assertIn('XAUTHORITY=' + target + '/cookie', commands[1])
                    self.assertEqual(commands[-1][-3:], ['rmdir', '--', target])

    def test_thread_identity_requires_workload_output_and_entry_evidence(self):
        for marker, completed, passed in ((False, 1, False), (True, 0, False), (True, 1, True)):
            evidence = {'completed': 0}
            suite = Mock(base='/private', report={'id': 'probe', 'cases': [], 'passed': False,
                                                   'machineEntry': evidence})
            suite.guest.side_effect = lambda store, *args: ['runner', '--store', store, *args]
            suite.case = Suite.case.__get__(suite, Suite)
            suite.guest_directories = Suite.guest_directories.__get__(suite, Suite)

            def command(argv, **kwargs):
                if argv[-1].endswith('/thread'):
                    evidence['completed'] += completed
                    return 'PASS thread identity: verified\n' if marker else ''
                # A setup or cleanup launch is not evidence for the workload.
                evidence['completed'] += 10
                return ''

            suite.command.side_effect = command
            with self.subTest(marker=marker, completed=completed), \
                    patch.object(test_thread_identity_runtime, 'Suite', return_value=suite), \
                    patch.object(sys, 'argv', ['thread', '/build', '/store', '/fixture', '--executor', 'local',
                        '--case', 'identity', '--machine-entry']), patch('builtins.print'):
                if passed:
                    test_thread_identity_runtime.main()
                else:
                    with self.assertRaisesRegex(AssertionError, 'Thread identity failures'):
                        test_thread_identity_runtime.main()
            self.assertEqual(passed, suite.report['passed'])
            self.assertEqual([passed, passed], [case['passed'] for case in suite.report['cases']])
            self.assertEqual([False, True], [case['pidNamespace'] for case in suite.report['cases']])
            workload = [call.args[0] for call in suite.command.call_args_list
                        if call.args[0][-1].endswith('/thread')]
            self.assertEqual(len(workload), 2)
            for argv in workload:
                self.assertIn('--bind-ro', argv)
                self.assertIn('/private/fixtures', argv)
            commands = [call.args[0] for call in suite.command.call_args_list]
            self.assertEqual(commands[0][-3:], ['mkdir', '--', '/tmp/md-thread-probe'])
            self.assertEqual(commands[-1][-3:], ['rmdir', '--', '/tmp/md-thread-probe'])
            suite.finish_scratch.assert_called_once()

    def test_thread_identity_scopes_compile_and_native_control_to_staged_fixture(self):
        suite = Mock(base='/private', report={'id': 'probe', 'cases': [], 'passed': False})
        suite.guest.side_effect = lambda store, *args: ['runner', '--store', store, *args]
        suite.executor.native_path.side_effect = lambda path: '/exec' + path
        suite.case = Suite.case.__get__(suite, Suite)
        suite.guest_directories = Suite.guest_directories.__get__(suite, Suite)
        suite.command.return_value = 'PASS thread identity: verified\n'
        with patch.object(test_thread_identity_runtime, 'Suite', return_value=suite), \
                patch.object(sys, 'argv', ['thread', '/build', '/store', '--executor', 'shell',
                    '--case', 'identity', '--debuggers', '--native-control']), patch('builtins.print'):
            test_thread_identity_runtime.main()
        directory, target = '/private/fixtures', '/tmp/md-thread-probe'
        commands = [call.args[0] for call in suite.command.call_args_list]
        self.assertEqual(['mkdir', '--', target], commands[0][-3:])
        self.assertEqual(['mkdir', directory], commands[1])
        self.assertEqual(['rmdir', '--', target], commands[-1][-3:])
        compile_command, native, *guest_commands = commands[2:-1]
        self.assertEqual(['--bind', directory, target],
                         compile_command[compile_command.index('--bind'):][:3])
        self.assertEqual(['cc', '-O2', '-pthread', '-static', target + '/test_thread_identity.c',
                          '-o', target + '/thread'], compile_command[-7:])
        self.assertEqual([directory + '/test_thread_identity.c', directory + '/kernel_clone.h'],
                         [call.args[1] for call in suite.stage_file.call_args_list])
        self.assertEqual(['/exec' + directory + '/thread'], native)
        self.assertEqual(6, len(guest_commands))
        for command in guest_commands:
            offset = command.index('--bind-ro')
            self.assertEqual([directory, target], command[offset + 1:offset + 3])
            self.assertEqual(target + '/thread', command[-1])
        self.assertEqual(['identity', 'identity', 'identity', 'strace', 'strace-outer',
                          'strace-inner', 'gdb-inner'], [case['name'] for case in suite.report['cases']])
        self.assertTrue(suite.report['passed'])
        suite.finish_scratch.assert_called_once()

    def test_policy_runner_requires_exact_entry_and_traversable_scratch_root(self):
        admitted = dict(requestedMode='lazy', admittedMode='lazy')
        downgraded = dict(requestedMode='lazy', admittedMode='base')
        for records, passed in (([admitted], True), ([], False), ([downgraded], False),
                                ([admitted, admitted], False)):
            suite = Mock(base='/private', report={'id': 'probe', 'cases': [], 'passed': False})
            suite.guest.side_effect = lambda store, *args: ['runner', '--store', store, *args]
            output = ''.join('SHROOT_ENTRY_ADMISSION ' + json.dumps(item) + '\n' for item in records)

            def command(argv, **kwargs):
                if argv[0] == 'runner':
                    self.assertIn('SHROOT_TEST_REPORT_ENTRY=1', argv)
                    return output + 'PASS fixture\n'
                return ''

            suite.command.side_effect = command
            with self.subTest(records=records), patch.object(test_guest_policy, 'Suite', return_value=suite), \
                    patch.object(sys, 'argv', ['policy', '--build', '/build', '--executor', 'local',
                        '--scratch', '--entry', 'lazy', '--case', 'dumpability']), patch('builtins.print'):
                if passed:
                    test_guest_policy.main()
                else:
                    with self.assertRaisesRegex(AssertionError, 'Failed policy cases'):
                        test_guest_policy.main()
            self.assertEqual(passed, suite.report['passed'])
            self.assertEqual(passed, suite.report['cases'][0]['passed'])
            self.assertEqual(records, suite.report['cases'][0]['admissions'])
            suite.chmod.assert_any_call('755', '/private/root',
                '/private/root/tmp/md-policy-probe',
                '/private/root/proc', '/private/root/dev')
            suite.chmod.assert_any_call('1777', '/private/root/tmp')
            imports = [call.args[0] for call in suite.command.call_args_list if '--import' in call.args[0]]
            self.assertEqual(imports, [['/private/service', '--import', '/private/root',
                                       '/private/store', '--preserve-ownership']])
            suite.finish_scratch.assert_called_once()

    def test_service_mountpoints_are_owned_and_released_on_every_exit(self):
        for failure in (None, 'second-mount', 'workload'):
            suite = Mock(base='/scratch', report={'passed': False})
            owned, removed = [], []
            suite.guest.side_effect = lambda store, *args: [store, *args]
            suite.guest_directories = Suite.guest_directories.__get__(suite, Suite)

            def command(argv, **kwargs):
                if 'mkdir' in argv and '--' in argv:
                    if failure == 'second-mount' and argv[0] == '/second':
                        raise RuntimeError('fixture failure')
                    self.assertNotIn(argv[0], owned)
                    owned.append(argv[0])
                elif 'rmdir' in argv and '--' in argv:
                    owned.remove(argv[0])
                    removed.append(argv[0])
                elif argv[-1] == 'all' and failure == 'workload':
                    raise RuntimeError('fixture failure')
                return ''

            suite.command.side_effect = command
            with self.subTest(failure=failure), patch.object(test_service_runtime, 'Suite', return_value=suite), \
                    patch.object(sys, 'argv', ['services', 'build', '/first', '/second', '--base']):
                if failure:
                    with self.assertRaisesRegex(RuntimeError, 'fixture failure'):
                        test_service_runtime.main()
                else:
                    test_service_runtime.main()
            self.assertEqual([], owned)
            self.assertEqual(['/first'] if failure == 'second-mount' else ['/second', '/first'], removed)
            self.assertEqual(suite.report['passed'], failure is None)
            suite.finish_scratch.assert_called_once()

    def test_proot_control_uses_staged_programs_and_actual_executor_identity(self):
        from test_cooperative_libc import proot_fixture
        suite = Mock(base='/scratch', report={})
        suite.executor.uid = 10876
        suite.executor.native_path.side_effect = lambda path: '/exec/' + Path(path).name
        suite.stage_binary.side_effect = lambda source, target: source.name
        suite.command.return_value = 'fixture version'
        argv = proot_fixture.stage(suite, Path('/source'))
        self.assertEqual('/exec/proot', argv[-1])
        self.assertIn('PROOT_LOADER=/exec/loader', argv)
        self.assertIn('PROOT_LOADER_32=/exec/loader32', argv)
        self.assertEqual(10876, suite.report['proot']['uid'])
        self.assertEqual({name: Path(name).name for name in proot_fixture.ASSETS}, suite.report['proot']['hashes'])
        self.assertEqual(len(proot_fixture.ASSETS), suite.stage_binary.call_count)

    def test_partial_multicast_topology_releases_only_acquired_objects(self):
        namespace = 'md-multicast-42'
        for fail, owned in (
                (('link', 'add', 'md-mc-br'), [namespace]),
                (('link', 'add', 'md-mc-port'), ['md-mc-br', namespace]),
                (('link', 'set', 'md-mc-peer'), ['md-mc-port', 'md-mc-br', namespace])):
            removed = []

            def command(ip, kind, op, name, *rest):
                if (kind, op, name) == fail:
                    raise RuntimeError('setup refused')
                if op == 'del':
                    removed.append(name)

            with self.subTest(fail=fail), patch.object(test_network_multicast.os, 'getpid', return_value=42), \
                    patch.object(test_network_multicast, 'command', command):
                with self.assertRaisesRegex(RuntimeError, 'setup refused'):
                    test_network_multicast.guest()
                self.assertEqual(removed, owned)

    def test_disabled_python_checks_fail_before_qualification(self):
        for check in ('from audit_bundle import verify_checksum',
                      'from fixture_executor import FixtureExecutor; FixtureExecutor.connect(None, "local")'):
            with self.subTest(check=check):
                result = subprocess.run([sys.executable, '-O', '-c', check], cwd=lab,
                                        capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('require Python assertions', result.stderr)

    def test_prepared_guest_only_receives_outputs_of_this_build(self):
        def compile_fixtures(*args):
            for name in ('md-fixture.so', 'md-sandbox-fixture'):
                path = Path(args[-1]) / name
                path.write_bytes(b'current')
                path.chmod(0o700)

        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            root = work / 'guest'
            for name in ('usr/lib', 'usr/bin'):
                (root / name).mkdir(parents=True)
            for name in ('md-stale-fixture', 'md-sandbox-guest-fixture'):
                (work / name).write_bytes(b'old')
            with patch.object(build_prepared, 'run', side_effect=compile_fixtures):
                build_prepared.install_libc_fixtures(work / 'sdk', work, root)
            self.assertEqual(list((root / 'usr/bin').iterdir()), [root / 'usr/bin/md-sandbox-fixture'])
            for name in ('usr/bin/md-sandbox-fixture', 'usr/lib/md-fixture.so'):
                self.assertEqual((root / name).read_bytes(), b'current')
                self.assertEqual((root / name).stat().st_mode & 0o777, 0o755)
            self.assertEqual((work / 'md-sandbox-guest-fixture').read_bytes(), b'current')
            self.assertEqual((work / 'md-stale-fixture').read_bytes(), b'old')

    def test_stock_sdk_uses_the_library_behind_the_soname(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'sdk'
            lib = root / 'usr/lib/aarch64-linux-gnu'
            lib.mkdir(parents=True)
            for name in ('crt1.o', 'crti.o', 'crtn.o', 'Scrt1.o', 'libc.a', 'libc_nonshared.a',
                         'libc.so.6', 'ld-linux-aarch64.so.1', 'libgcc_s.so.1.0'):
                (lib / name).touch()
            alias = lib / 'libgcc_s.so.1'
            alias.symlink_to('libgcc_s.so.1.0')
            self.assertEqual(stock_inputs(root)[alias.name], lib / 'libgcc_s.so.1.0')
            outside = Path(temporary) / 'host-library'
            outside.touch()
            alias.unlink()
            alias.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, 'libgcc_s'):
                stock_inputs(root)

    def test_android_vdso_is_virtual_but_unresolved_libraries_are_errors(self):
        loader = Path('/system/bin/linker64')
        binary = Path('/system/bin/toybox')
        listing = ('linux-vdso.so.1 => [vdso] (0x1234)\n'
                   'liblog.so => /system/lib64/liblog.so (0x5678)\n')
        with patch('client_fixture.elf_details', return_value=f' [Requesting program interpreter: {loader}]'), \
                patch('client_fixture.subprocess.check_output', return_value=listing) as output:
            self.assertEqual(list(guest_libraries(binary, 30)), [loader, Path('/system/lib64/liblog.so')])
            output.return_value = listing + 'libmissing.so => not found\n'
            with self.assertRaisesRegex(ValueError, 'unresolved dependency: libmissing'):
                list(guest_libraries(binary, 30))

    def test_dynamic_rootfs_keeps_loader_and_library_aliases_without_host_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            program = root / 'client-guest'
            program.write_bytes(b'probe')
            program.chmod(0o700)
            loader = root / 'ld.so'
            loader.write_bytes(b'loader')
            library = root / 'libprobe.so.1.2'
            library.write_bytes(b'library')
            alias = root / 'libprobe.so.1'
            alias.symlink_to(library.name)
            archive = root / 'rootfs.tar.gz'
            listing = (f'linux-vdso.so.1 (0x1)\nlibprobe.so.1 => {alias} (0x2)\n'
                       f'{loader} (0x3)\n')
            with patch('client_fixture.elf_details', return_value=f'[Requesting program interpreter: {loader}]'), \
                    patch('client_fixture.subprocess.check_output', return_value=listing):
                archive_fixture(root, archive, binaries=[(program, 'bin/one'), (program, 'runtime/helpers/two')])
            with tarfile.open(archive) as tar:
                for name, mode in (('bin', 0o755), ('etc', 0o755), ('tmp', 0o1777)):
                    directory_entry = tar.getmember(name)
                    self.assertTrue(directory_entry.isdir())
                    self.assertEqual((directory_entry.mode, directory_entry.uid, directory_entry.gid), (mode, 0, 0))
                entry = tar.getmember('bin/client-guest')
                self.assertEqual((entry.mode, entry.uid, entry.gid), (0o755, 0, 0))
                for parent in (Path('runtime'), Path('runtime/helpers'), loader.parent.relative_to('/')):
                    self.assertEqual(tar.getnames().count(str(parent)), 1)
                    entry = tar.getmember(str(parent))
                    self.assertTrue(entry.isdir())
                    self.assertEqual((entry.mode, entry.uid, entry.gid), (0o755, 0, 0))
                for path, expected in ((loader, b'loader'), (alias, b'library')):
                    name = str(path.relative_to('/'))
                    self.assertEqual(tar.getnames().count(name), 1)
                    self.assertTrue(tar.getmember(name).isfile())
                    self.assertEqual(tar.extractfile(name).read(), expected)

    def test_nested_case_discovery_has_no_runtime_side_effects(self):
        with patch.object(sys, 'argv', ['nested', '/missing-build', '--list-scenarios']), \
                patch('test_nested_runtime.subprocess.run') as run, \
                patch('test_nested_runtime.archive_fixture') as archive, patch('builtins.print') as output:
            test_nested_runtime.main()
        run.assert_not_called()
        archive.assert_not_called()
        names = output.call_args.args[0].splitlines()
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual({'stat', 'poll', 'epoll'},
                         {name.split(':')[1] for name in names if name.startswith('syscall-signal:')})
        self.assertEqual({'install', 'wait-restart', 'getpid', 'getuid', 'openat', 'getpgid', 'sigmask', 'skip'},
                         {name.split(':')[1] for name in names if name.startswith('seccomp-trace:')})

    def test_native_skip_probe_never_excludes_guest_trace_cases(self):
        for status in (0, -signal.SIGSYS, -signal.SIGABRT):
            with self.subTest(status=status), patch.object(sys, 'argv', [
                    'nested', '/build', '--native-control', '--scenario', 'seccomp-trace:skip']), \
                    patch('test_nested_runtime.archive_fixture'), patch('builtins.print'), \
                    patch('test_nested_runtime.run_fixture') as run:
                run.side_effect = lambda argv, **kwargs: Mock(
                    returncode=status if '--probe-syscall-skip' in argv else 0,
                    stdout=('SVC_RUNTIME_STATS {"completed":1,"unknown":0}\n'
                            if 'SHROOT_MACHINE_ENTRY=1' in argv else ''))
                if status == -signal.SIGABRT:
                    with self.assertRaises(AssertionError):
                        test_nested_runtime.main()
                    continue
                test_nested_runtime.main()
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(sum('--native-control' in command for command in commands), int(not status))
                guests = [cmd for cmd in commands if cmd[-3:] == ['/bin/debugger', 'seccomp-trace', 'skip']]
                self.assertEqual(len(guests), 2)

    def test_explicit_depth_launches_each_layer_without_changing_the_workload(self):
        with patch.object(sys, 'argv', ['nested', '/build', '--case', 'waits', '--depth', '2',
                  '--native-control']), patch('test_nested_runtime.archive_fixture') as archive, \
                patch('test_nested_runtime.run_fixture') as run, \
                patch('builtins.print'):
            run.side_effect = lambda argv, **kwargs: Mock(
                returncode=0, stdout=('SVC_RUNTIME_STATS {"completed":1,"unknown":0}\n'
                                      if 'SHROOT_MACHINE_ENTRY=1' in argv else ''))
            test_nested_runtime.main()
        calls = [call.args[0] for call in run.call_args_list]
        self.assertEqual(sum('create' in argv for argv in calls), 2)
        self.assertIn('runtime/libshroot_guest_run.so', [path for _, path in archive.call_args.kwargs['binaries']])
        self.assertEqual(sum('native-wait-cold' in argv and 'exec' not in argv for argv in calls), 3)
        commands = [argv for argv in calls if 'exec' in argv and 'native-wait-fence' in argv
                    and 'concurrent' in argv]
        self.assertEqual(len(commands), 4)
        modes = set()
        for argv in commands:
            self.assertEqual(argv.count('/runtime/libshroot_guest_run.so'), 1)
            self.assertIn('/nested/level-1', argv)
            outer, inner = [arg[-1] for arg in argv if arg.startswith('SHROOT_MACHINE_ENTRY=')]
            modes.add((outer, inner))
            self.assertEqual(argv[argv.index('/bin/mapping'):], [
                '/bin/mapping', 'native-wait-fence', 'patched' if inner == '1' else 'original', 'concurrent'])
        self.assertEqual(modes, {('0', '0'), ('0', '1'), ('1', '0'), ('1', '1')})

    def test_nested_lazy_rejects_base_only_completion(self):
        for stats in ('', 'SVC_RUNTIME_STATS {"completed":0,"unknown":0}\n',
                      'SVC_RUNTIME_STATS {"completed":1,"unknown":1}\n'):
            with self.subTest(stats=stats), patch.object(sys, 'argv',
                    ['nested', '/build', '--case', 'waits', '--entry', '1']), \
                    patch('test_nested_runtime.archive_fixture'), patch('builtins.print'), \
                    patch('test_nested_runtime.run_fixture',
                          return_value=Mock(returncode=0, stdout=stats)) as run:
                with self.assertRaises(AssertionError):
                    test_nested_runtime.main()
                guest = next(call for call in run.call_args_list if '/bin/mapping' in call.args[0])
                self.assertIn('--statistics', guest.args[0])
                self.assertTrue(guest.kwargs['capture'])

    def test_nested_resources_require_both_admissions_and_inner_work(self):
        markers = {
            ('cold-open',): 'PASS cold open:',
            ('pid-namespace',): 'PASS guest PID namespaces:',
            ('mqueue',): 'PASS guest mqueue:',
            ('cgroup-bpf',): 'PASS guest cgroup BPF:',
            ('device-bind',): 'PASS guest device binds:',
            ('descriptor-metadata', 'routed', '/tmp'): 'PASS descriptor metadata: routed',
        }
        for fault in ('downgraded', 'missing', 'idle', 'omitted', None):
            def execute(argv, **kwargs):
                if '/bin/test' not in argv:
                    return Mock(returncode=0)
                self.assertTrue(kwargs['capture'])
                self.assertEqual(argv.count('--statistics'), 1)
                self.assertGreater(argv.index('--statistics'), argv.index('/runtime/libshroot_guest_run.so'))
                admission = 'SHROOT_ENTRY_ADMISSION {"requestedMode":"lazy","admittedMode":"lazy"}\n'
                outer = '' if fault == 'missing' else admission
                inner = admission.replace('"admittedMode":"lazy"', '"admittedMode":"base"') if fault == 'downgraded' else admission
                completed = int(fault != 'idle')
                marker = markers[tuple(argv[argv.index('/bin/test') + 1:])]
                if fault == 'omitted':
                    marker = 'diagnostics: ' + marker
                return Mock(returncode=0, stdout=outer + inner + marker + '\n'
                            + 'SVC_RUNTIME_STATS {"completed":%d}\n' % completed)

            with self.subTest(fault=fault), patch.object(sys, 'argv', ['nested', '/build', '--case',
                    'resources', '--entry', '1', '--native-control']), \
                    patch('test_nested_runtime.archive_fixture'), patch('builtins.print'), \
                    patch('test_nested_runtime.run_fixture', side_effect=execute) as run:
                if fault:
                    with self.assertRaises(AssertionError):
                        test_nested_runtime.main()
                else:
                    test_nested_runtime.main()
                    calls = [call.args[0] for call in run.call_args_list]
                    self.assertEqual(calls[0][1:], ['pid-namespace', 'selectors'])
                    self.assertEqual([tuple(cmd[cmd.index('/bin/test') + 1:]) for cmd in calls
                                      if '/bin/test' in cmd], list(markers))

    def test_lock_pair_runs_in_the_immediate_parent_of_the_tested_runtime(self):
        runner = '/runtime/libshroot_guest_run.so'
        for depth in (1, 2, 3):
            with self.subTest(depth=depth), patch.object(sys, 'argv',
                    ['nested', '/build', '--case', 'mappings', '--entry', '0', '--depth', str(depth)]), \
                    patch('test_nested_runtime.archive_fixture'), patch('builtins.print'), \
                    patch('test_nested_runtime.run_fixture',
                          return_value=Mock(returncode=0, stdout='PASS SVC filter exec:\n')) as run:
                test_nested_runtime.main()
                commands = [call.args[0] for call in run.call_args_list]
                probes = [call for call in run.call_args_list if 'filter-probe-exec-thread' in call.args[0]]
                self.assertEqual(len(probes), 1)
                self.assertTrue(probes[0].kwargs['capture'])
                pairs = [cmd for cmd in commands if 'shm-lock-launches' in cmd]
                self.assertEqual(len(pairs), 1)
                command = pairs[0]
                index = command.index('shm-lock-launches')
                self.assertEqual(command[:index].count(runner), max(depth - 2, 0))
                self.assertEqual(command[index + 1], runner if depth > 1 else '/build/shroot')
                self.assertEqual(command[-2:], ['--', '/bin/service'])
                self.assertFalse(any(cmd[-1] in ('shm-lock-publish', 'shm-lock-consume') for cmd in commands))

    def test_prebuilt_bundle_relocation_does_not_install_or_modify_its_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'read only bundle'
            source.mkdir()
            (source / 'payload').write_text('unchanged')
            (source / 'alias').symlink_to('payload')

            def audit(prefix, readelf, *, timeout):
                self.assertEqual(timeout, None if external else 30)
                self.assertNotEqual(prefix, source)
                self.assertEqual('relocated bundle', prefix.name)
                self.assertEqual('unchanged', (prefix / 'payload').read_text())
                self.assertEqual(Path('payload'), (prefix / 'alias').readlink())
                return dict(version='test', helpers={})

            for external in (False, True):
                options = ['--case', 'cli'] + (['--external-watchdog'] if external else [])
                with patch.object(sys, 'argv', ['bundle', '/read-only-build', '--prefix', str(source), *options]), \
                        patch('test_bundle.audit_bundle', side_effect=audit), \
                        patch('test_bundle.subprocess.check_output', return_value='test\n') as version, \
                        patch('test_bundle.subprocess.run') as run, patch('builtins.print'):
                    test_bundle.main()
                self.assertEqual(version.call_args.kwargs['timeout'], None if external else 10)
                run.assert_called_once()
                self.assertTrue(run.call_args.args[0][1].endswith('test_client_runtime.py'))
                self.assertEqual(options, run.call_args.args[0][-len(options):])
                self.assertEqual(run.call_args.kwargs, dict(check=True))
            self.assertEqual('unchanged', (source / 'payload').read_text())
            self.assertEqual(Path('payload'), (source / 'alias').readlink())

    def test_nested_workloads_stage_only_their_inputs_in_private_storage(self):
        runtime = ['runtime/libshroot_guest_' + name + '.so' for name in ('run', 'supervisor', 'service', 'bootstrap')]
        workloads = (
            (['--case', 'debugger', '--scenario', 'syscall-info'], ['bin/debugger'], 1),
            (['--case', 'debugger', '--scenario', 'seccomp-trace:wait-restart'], ['bin/debugger'], 1),
            (['--case', 'debugger', '--scenario', 'seccomp-trace:openat'], ['bin/debugger'], 1),
            (['--case', 'signals'], ['bin/signal_delivery', 'bin/svc_machine_signal', 'bin/signal_checkpoint'], 1),
            (['--case', 'waits', '--depth', '2'], ['bin/mapping', *runtime], 2),
            (['--case', 'nested'], ['bin/probe', 'bin/service', *runtime], 2),
            (['--case', 'nested', '--depth', '3'], runtime, 3))
        for options, binaries, stores in workloads:
            with self.subTest(options=options), patch.object(sys, 'argv',
                    ['nested', '/read-only-build', '--entry', '0', *options]), \
                    patch('test_nested_runtime.tempfile.TemporaryDirectory') as temporary, \
                    patch('test_nested_runtime.archive_fixture') as archive, \
                    patch('test_nested_runtime.subprocess.run') as run, patch('builtins.print'):
                temporary.return_value.__enter__.return_value = '/private-work'
                run.side_effect = lambda argv, **kwargs: Mock(returncode=42 if argv[-1] == 'exit42' else 0,
                                                            stdout='original\n')
                test_nested_runtime.main()
                self.assertNotIn('dir', temporary.call_args.kwargs)
                self.assertEqual(binaries, [name for _, name in archive.call_args.kwargs['binaries']])
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(stores, sum('create' in command for command in commands))
                for call in run.call_args_list:
                    borrow = call.args[0][-2:] == ['/bin/signal_checkpoint', '--checkpoint-borrow']
                    self.assertEqual(call.kwargs['timeout'], 120 if borrow else 60, call.args[0])
                if 'seccomp-trace:openat' in options:
                    self.assertEqual(['seccomp-trace', 'openat'], commands[-1][-2:])
                    self.assertFalse(any('entry-control' in command for command in commands))
                if options[-1] in ('syscall-info', 'seccomp-trace:wait-restart'):
                    self.assertEqual('entry-control', commands[0][-1])
                    self.assertIn('TEST_PTRACE_X0=original', commands[-1])
                if options[1] == 'signals':
                    self.assertEqual(1, sum('--checkpoint-borrow' in command for command in commands))
                    groups = [command[-1] for command in commands if '--group' in command]
                    self.assertEqual(['frame', 'alias', 'native', 'kernel'], groups)
                    run.reset_mock()
                    sys.argv.append('--external-watchdog')
                    test_nested_runtime.main()
                    self.assertEqual(commands, [call.args[0] for call in run.call_args_list])
                    self.assertTrue(all(call.kwargs['timeout'] is None for call in run.call_args_list))

    def test_ctest_discovers_independent_cases_without_executing_them(self):
        fixture = type('Fixture', (unittest.TestCase,), {
            '__module__': '_fixture', 'test_first': lambda self: None,
            'test_second': lambda self: None})
        suite = unittest.TestSuite([
            unittest.TestSuite([fixture('test_first')]),
            unittest.TestSuite([unittest.TestSuite([fixture('test_second')])])])
        with patch.object(unittest.TestCase, 'run', side_effect=AssertionError('discovery ran a test')):
            self.assertEqual(['Fixture.test_first', 'Fixture.test_second'], list(unittest_cases(suite)))
        self.assertEqual(2, suite.countTestCases())

    def test_external_watchdog_does_not_reach_the_guest(self):
        runs = []
        for options, timeout in (([], 60), (['--external-watchdog'], None)):
            with patch.object(sys, 'argv', ['nested', '/build', '--entry', '0', '--scenario',
                              'syscall-info', *options]), patch('test_nested_runtime.archive_fixture'), \
                    patch('test_nested_runtime.tempfile.TemporaryDirectory') as tmp, \
                    patch('test_nested_runtime.run_fixture', return_value=Mock(returncode=0, stdout='updated\n')) as run, \
                    patch('builtins.print'):
                tmp.return_value.__enter__.return_value = '/work'
                test_nested_runtime.main()
                runs.append([call.args for call in run.call_args_list])
                self.assertIn('TEST_PTRACE_X0=updated', run.call_args.args[0])
                for call in run.call_args_list:
                    self.assertEqual(call.kwargs, {'timeout': timeout, 'capture': call.args[0][-1] == 'entry-control'})
        self.assertEqual(runs[0], runs[1])
        with self.assertRaises(AssertionError):
            self.suite('local', code=23).command(['/fixture/test'], timeout=None, quiet=True)
        for mode in ('app', 'shell'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.suite(mode).command(['/fixture/test'], timeout=None)

    def test_resource_watchdog_preserves_protocol_deadline(self):
        class LaunchObserved(Exception):
            pass

        def launch(case, external):
            commands = []

            def execute(command, timeout, **kwargs):
                if 'libshroot_guest_run.so' in command and '--store' in command:
                    commands.append((shlex.split(command), timeout))
                    raise LaunchObserved
                return dict(output='', exitCode=0)

            executor = Mock(mode='local', root='/fixture', state={}, evidence={}, execute=execute)
            with tempfile.TemporaryDirectory() as build:
                argv = ['resources', build, '--case', case, '--executor', 'local']
                if external:
                    argv.append('--external-watchdog')
                with patch.object(sys, 'argv', argv), patch('builtins.print'), \
                        patch('fixture_executor.FixtureExecutor.connect', return_value=executor), \
                        self.assertRaises(LaunchObserved):
                    test_resources.main()
            return commands[0]

        for case in ('mount-capacity', 'launch-cancel'):
            normal, bound = launch(case, False)
            observed, timeout = launch(case, True)
            self.assertEqual(bound, 15 if case == 'launch-cancel' else 120)
            self.assertIsNone(timeout)
            self.assertNotIn('timeout', observed)
            index = normal.index('--deadline-seconds')
            if case == 'launch-cancel':
                self.assertEqual(normal[index + 1], '2')
            else:
                self.assertEqual(normal[index + 1], '90')
                del normal[index:index + 2]
            self.assertEqual(normal, observed)

    def test_management_watchdog_preserves_command_and_checks_exit(self):
        library = test_library.LibraryTest()
        library.cli = ['/fixture/shroot']
        with patch.object(test_oci, 'BINARY', '/fixture/shroot', create=True):
            for suite, limit in ((library, 30), (test_oci.Images(), 60)):
                for external in (False, True):
                    suite.external_watchdog = external
                    with self.subTest(suite=type(suite).__name__, external=external), \
                            patch('subprocess.run') as run:
                        run.return_value = Mock(returncode=0, stdout='', stderr='')
                        suite.command('list')
                        self.assertEqual(run.call_args.args[0], ['/fixture/shroot', 'list'])
                        self.assertEqual(run.call_args.kwargs['timeout'], None if external else limit)
                        run.return_value.returncode = 23
                        with self.assertRaises(AssertionError):
                            suite.command('list')

    def test_client_api_command_keeps_exit_checks_with_external_watchdog(self):
        for options, timeout in (([], 180), (['--external-watchdog'], None)):
            with patch.object(sys, 'argv', ['client', '/fixture', '--case', 'api', *options]), \
                    patch.object(test_client_runtime, 'archive_fixture') as archive, patch('subprocess.run') as run:
                test_client_runtime.main()
                self.assertEqual(archive.call_args.kwargs['timeout'], None if options else 30)
                self.assertEqual(run.call_args.kwargs, dict(check=True, timeout=timeout))
                self.assertEqual(run.call_args.args[0][:2], ['/fixture/test_client_integration', '/fixture'])

    def test_external_watchdog_can_cancel_silent_local_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            executor = LocalExecutor(directory)
            try:
                ready = threading.Event()
                command = [sys.executable, '-c', "import signal; print('ready', flush=True); signal.pause()"]
                with ThreadPoolExecutor(max_workers=1) as worker:
                    job = worker.submit(executor.run, command, None,
                                        on_line=lambda line: ready.set() if line == 'ready\n' else None)
                    job.add_done_callback(lambda _: ready.set())
                    try:
                        # EVENT_WAIT: child readiness or early exit; the runner bounds a stuck fixture.
                        ready.wait()
                    finally:
                        executor.cancel()
                    outcome = job.result()
                    self.assertIn('ready', outcome['output'].splitlines())
                    self.assertEqual(137, outcome['exitCode'])
                with self.assertRaises(TimeoutError):
                    executor.run(command, 1)
            finally:
                executor.close()

    def test_ipc_custody_matrix_is_shared_and_complete(self):
        native, guest = ['/native', '--custody-native'], ['/runner', '--', '/guest', '--custody']
        cases = list(custody_cases(native, guest))
        self.assertEqual(20, len(cases))
        self.assertEqual(20, len({name for name, _ in cases}))
        for index, (name, argv) in enumerate(cases):
            receive, protected, is_guest = index // 4, index // 2 % 2, bool(index % 2)
            self.assertEqual(f'ancillary custody receive={receive} protected={protected} guest={is_guest}', name)
            self.assertEqual((guest if is_guest else native) + [str(receive), str(protected)], argv)
        self.assertEqual(['/native', '--custody-native'], native)
        self.assertEqual(['/runner', '--', '/guest', '--custody'], guest)

    def suite(self, mode='shell', code=0, output='output\n'):
        suite = Suite.__new__(Suite)
        suite.executor = Mock(mode=mode)
        suite.executor.shell = '/host/bin/sh'
        suite.executor.command_shell = '"$TEST_SHELL"'
        suite.executor.native_path.side_effect = lambda path: '/apk/test' if path == '/fixture/test' else path
        suite.executor.execute.return_value = dict(exitCode=code, output=output)
        suite.executor.client = Mock()
        suite.report = dict(commands=[])
        suite.kernel_profile = KernelProfile('native')
        suite.runner, suite.image = '/run', '/image'
        return suite

    def test_resource_probe_only_credits_its_own_receipt(self):
        for marker, completed, failure in (
                (True, 0, 'No completed lazy'), (False, 1, 'Missing guest completion'), (True, 1, None)):
            suite = self.suite('local')
            suite.base = '/fixture'
            suite.report.update(id='probe', cases=[], passed=False, machineEntry=dict(completed=0, processes=[]))
            suite.guest = Mock(return_value=['/run', 'store'])
            suite.stage_binary = Mock(return_value='digest')
            suite.finish = Mock()

            def command(argv, **kwargs):
                probe = '--bind-ro-create' in argv
                count = completed if probe else 10
                suite.record_entry('SVC_RUNTIME_STATS {"completed":%d}' % count)
                return 'PASS netlink BPF: done' if marker or not probe else ''

            suite.command = Mock(side_effect=command)
            with self.subTest(marker=marker, completed=completed), \
                    patch.object(resource_fixture, 'Suite', return_value=suite), \
                    patch.object(sys, 'argv', ['probe', 'build', 'store', '--machine-entry', '--executor', 'local']):
                if failure:
                    with self.assertRaisesRegex(AssertionError, failure):
                        test_netlink_filter.main()
                else:
                    test_netlink_filter.main()
                    self.assertEqual(suite.report['cases'][0]['lazyCompleted'], 1)
                self.assertEqual(suite.report['passed'], failure is None)
                self.assertEqual(suite.report['cases'][0]['passed'], failure is None)
                self.assertEqual(suite.command.call_args.args[0][-4:], ['rm', '-rf', '--',
                                                                        '/tmp/md-netlink-filter-probe'])
                suite.finish.assert_called_once()

    def test_observe_uses_the_selected_executor(self):
        for mode in ('app', 'shell'):
            with self.subTest(mode=mode):
                suite = self.suite(mode, 19)
                result = suite.observe(['/fixture/test', 'argument with spaces'], timeout=42, quiet=True)
                self.assertEqual(dict(exitCode=19, output='output\n'), result)
                command, timeout = suite.executor.execute.call_args.args
                self.assertEqual(57, timeout)
                self.assertIn(shlex.quote(shlex.join(['/apk/test', 'argument with spaces'])), command)
                self.assertIn('"$TEST_SHELL" -c ', command)
                suite.client.call.assert_not_called()
                self.assertEqual(19, suite.report['commands'][0]['exitCode'])

    def test_installed_server_uses_the_selected_shell_inside_timeout(self):
        suite = self.suite()
        suite.runner, suite.entry_options = 'shroot', ['--statistics']
        suite.executor.fork.return_value = suite.executor
        argv = suite.guest('/store dir', '--', '/bin/service', "a'b")
        with patch.object(threading.Thread, 'start'):
            server = Server(suite, argv, timeout=16)
        command = shlex.split(server.command.splitlines()[-1])
        self.assertEqual(['timeout', '16', '$TEST_SHELL', '-c'], command[:-1])
        self.assertEqual(argv, shlex.split(command[-1]))

    def server_suite(self, mode):
        suite = self.suite(mode)
        suite.report.update(servers=[], passed=True)
        suite.executor.root = '/fixture/parent'
        child = suite.executor.fork.return_value
        child.mode, child.root = mode, '/fixture/server 1'
        child.shell, child.command_shell = suite.executor.shell, suite.executor.command_shell
        child.execute.return_value = dict(exitCode=0, output='')
        return suite, child

    def test_server_releases_only_its_fork_after_completion_or_start_failure(self):
        for mode in ('shell', 'app'):
            for start in (True, False):
                with self.subTest(mode=mode, start=start):
                    suite, child = self.server_suite(mode)
                    if start:
                        server = Server(suite, ['/server'])
                        server.completed()
                        server.close()
                        server.close()
                    else:
                        with patch.object(threading.Thread, 'start', side_effect=RuntimeError('cannot start')), \
                                self.assertRaisesRegex(RuntimeError, 'cannot start'):
                            Server(suite, ['/server'])
                    child.close.assert_called_once()
                    suite.executor.close.assert_not_called()
                    suite.executor.execute.assert_called_once()
                    command = shlex.split(suite.executor.execute.call_args.args[0])
                    self.assertEqual(shlex.split(command[-1]), ['rmdir', '--', child.root])

    def test_server_cleanup_failure_invalidates_the_receipt(self):
        for mode in ('shell', 'app'):
            with self.subTest(mode=mode):
                suite, child = self.server_suite(mode)
                suite.executor.execute.return_value = dict(exitCode=1, output='still in use')
                server = Server(suite, ['/server'])
                server.completed()
                with self.assertRaisesRegex(AssertionError, 'still in use'):
                    server.close()
                child.close.assert_called_once()
                self.assertFalse(suite.report['passed'])
                record, = suite.report['servers']
                self.assertEqual(record['result']['exitCode'], 0)
                self.assertIn('still in use', record['cleanupFailure'])

    def test_server_cleanup_rejects_the_parent_workspace(self):
        suite, child = self.server_suite('shell')
        child.root = suite.executor.root
        server = Server(suite, ['/server'])
        server.completed()
        with self.assertRaisesRegex(ValueError, 'not independent'):
            server.close()
        suite.executor.execute.assert_not_called()
        self.assertFalse(suite.report['passed'])

    def test_browser_store_dispatch_precedes_optional_flags(self):
        with tempfile.TemporaryDirectory() as output:
            executor = self.suite().executor
            executor.root, executor.state, executor.uid = '/fixture', {}, 2000
            executor.closed, executor.evidence = True, {}
            executor.download.side_effect = lambda source, target: target.write_text(
                'done\nSVC_RUNTIME_STATS {"completed":1,"unknown":0}\n')
            argv = ['run.py', '--installed', '--executor', 'shell', '--build', output,
                    '--store', '/store dir', '--machine-entry', '--expect-output', 'done',
                    '--', '/bin/browser', "a'b"]
            with patch.object(browser_run.FixtureExecutor, 'connect', return_value=executor), \
                    patch.object(sys, 'argv', argv), patch('builtins.print'):
                self.assertEqual(0, browser_run.main())
            command, = [call.args[0] for call in executor.execute.call_args_list if '--diagnostics' in call.args[0]]
            launch = shlex.split(command)
            self.assertEqual(['$TEST_SHELL', '-c'], launch[4:6])
            runtime = shlex.split(launch[6])
            self.assertEqual(['shroot', '--store', '/store dir'], runtime[:3])
            self.assertEqual(['--', '/bin/browser', "a'b"], runtime[-3:])
            self.assertIn('--statistics', runtime)

    def test_browser_requires_measured_lazy_coverage(self):
        for stats in ('', 'SVC_RUNTIME_STATS {"completed":1,"unknown":1}\n'):
            with self.subTest(stats=stats), tempfile.TemporaryDirectory() as output:
                executor = self.suite().executor
                executor.root, executor.state, executor.uid = '/fixture', {}, 2000
                executor.closed, executor.evidence = True, {}
                executor.download.side_effect = lambda src, dest: dest.write_text('done\n' + stats)
                argv = ['run.py', '--installed', '--executor', 'shell', '--build', output,
                        '--store', '/store', '--machine-entry', '--expect-output', 'done', '--', 'app']
                with patch.object(browser_run.FixtureExecutor, 'connect', return_value=executor), \
                        patch.object(sys, 'argv', argv), patch('builtins.print'):
                    self.assertEqual(1, browser_run.main())
                path, = Path(output).glob('browser-results-*.json')
                report = json.loads(path.read_text())
                self.assertFalse(report['workloadCompleted'])
                self.assertIn('coverageFailure', report)

    def test_browser_lost_receipt_preserves_remote_workspaces(self):
        for interrupted in ('fixture mkdir', '--diagnostics', 'fixture rm'):
            with self.subTest(interrupted=interrupted), tempfile.TemporaryDirectory() as output:
                executor = self.suite().executor
                executor.root, executor.state, executor.uid = '/fixture', {}, 2000
                executor.closed, executor.evidence = True, {}
                executor.download.side_effect = lambda src, dest: dest.write_text('done')

                def execute(command, timeout):
                    if interrupted in command:
                        raise TimeoutError('no receipt')
                    return dict(exitCode=0, output='')

                executor.execute.side_effect = execute
                argv = ['run.py', '--installed', '--executor', 'shell', '--build', output,
                        '--store', '/store', '--work-dir', '/tmp/profile', '--expect-output', 'done', '--', 'app']
                with patch.object(browser_run.FixtureExecutor, 'connect', return_value=executor), \
                        patch.object(sys, 'argv', argv), patch('builtins.print'):
                    with self.assertRaisesRegex(TimeoutError, 'no receipt'):
                        browser_run.main()
                self.assertIn(interrupted, executor.execute.call_args_list[-1].args[0])
                executor.close.assert_called_once()
                path, = Path(output).glob('browser-results-*.json')
                report = json.loads(path.read_text())
                self.assertEqual('/fixture', report['workspaceRetained'])
                self.assertEqual('/tmp/profile', report['guestDirectory'])
                self.assertIn(interrupted, report['unconfirmedCommand'])

    def test_browser_validates_delivered_bytes_and_cleans_only_owned_directory(self):
        signature = b'\x89PNG\r\n\x1a\n'
        for created, payload in ((True, signature), (True, b'not PNG'), (False, signature)):
            with self.subTest(created=created, payload=payload), tempfile.TemporaryDirectory() as output:
                executor = self.suite().executor
                executor.root, executor.state, executor.uid = '/fixture', {}, 2000
                executor.closed, executor.evidence = True, {}
                commands = []

                def execute(command, timeout):
                    commands.append(command)
                    if '/usr/bin/od' in command:
                        return dict(exitCode=0, output=signature.hex(' '))
                    return dict(exitCode=int(not created and 'fixture mkdir' in command), output='')

                executor.execute.side_effect = execute
                executor.download.side_effect = lambda src, dest: dest.write_bytes(
                    payload if str(src).endswith('.png') else b'workload')
                argv = ['run.py', '--installed', '--executor', 'shell', '--build', output,
                        '--store', '/store', '--work-dir', '/tmp/profile', '--quiet',
                        '--expect-artifact', '/tmp/profile/page.png', '--', '/bin/browser']
                with patch.object(browser_run.FixtureExecutor, 'connect', return_value=executor), \
                        patch.object(sys, 'argv', argv), patch('builtins.print'):
                    if created:
                        self.assertEqual(int(payload != signature), browser_run.main())
                    else:
                        with self.assertRaises(AssertionError):
                            browser_run.main()
                self.assertEqual(sum('fixture rm -rf -- /tmp/profile' in cmd for cmd in commands), int(created))
                report, = Path(output).glob('browser-results-*.json')
                record = json.loads(report.read_text())
                self.assertEqual(record['workloadCompleted'], created and payload == signature)
                self.assertEqual(len(list(Path(output).glob('*.png'))), int(created and payload == signature))

    def test_installed_comparison_requires_two_runners_before_setup(self):
        for module, operands in ((test_resources, []), (test_native_reads_runtime, ['/store', '--metadata'])):
            for mode in ('local', 'app'):
                argv = ['test', '/unused', *operands, '--compare-installed', '--executor', mode]
                with self.subTest(test=module.__name__, mode=mode), patch.object(sys, 'argv', argv), \
                        patch('fixture_executor.FixtureExecutor.connect', side_effect=AssertionError('started')), \
                        patch.object(sys, 'stderr', new_callable=io.StringIO) as errors:
                    with self.assertRaises(SystemExit) as failure:
                        module.main()
                    self.assertEqual(2, failure.exception.code)
                    self.assertIn('--executor shell', errors.getvalue())

    def test_native_only_does_not_stage_a_guest_or_reuse_a_session(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            for options in (dict(build=path), dict(session={}), dict(machine_entry=False)):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    Suite(path, executor='local', native_only=True, **options)
            with self.assertRaisesRegex(ValueError, 'require --build'):
                Suite(path, executor='local')
            suite = Suite(path, executor='local', native_only=True, kernel_profile='native')
            try:
                self.assertIsNone(suite.runner)
                self.assertIsNone(suite.image)
                self.assertEqual('native', suite.report['entryMode'])
                self.assertFalse(suite.report['commands'])
                suite.report['passed'] = True
            finally:
                suite.finish_scratch()

    def test_staged_binary_must_match_before_chmod(self):
        suite = self.suite(output='wrong  /fixture/test\n')
        source = Path(__file__)
        with self.assertRaisesRegex(AssertionError, 'wrong'):
            suite.stage_binary(source, '/fixture/test')
        suite.executor.upload.assert_called_once_with(source, '/fixture/test', guest_only=False)
        suite.executor.chmod.assert_not_called()

    def test_pinned_input_rejected_before_upload(self):
        suite = self.suite()
        with self.assertRaisesRegex(ValueError, 'Unexpected SHA-256'):
            suite.stage_file(Path(__file__), '/fixture/archive', expected='0' * 64)
        suite.executor.upload.assert_not_called()

    def test_local_copy_receipt_is_the_destination_digest(self):
        suite = self.suite('local')
        suite.executor.upload.return_value = {'sha256': 'wrong'}
        with self.assertRaisesRegex(AssertionError, 'wrong'):
            suite.stage_binary(Path(__file__), '/fixture/test')
        suite.executor.execute.assert_not_called()
        suite.executor.chmod.assert_not_called()

    def test_scratch_cleanup_never_targets_another_workspace(self):
        for mode in ('app', 'shell', 'local'):
            suite = self.suite(mode)
            suite.finish = Mock()
            suite.command = Mock()
            suite.report['passed'] = True
            suite.base = suite.executor.root = '/test/scratch'
            suite.finish_scratch()
            suite.finish.assert_called_once()
            if mode == 'local':
                suite.command.assert_not_called()
                continue
            suite.command.assert_called_once_with(['rm', '-rf', '--', suite.base], quiet=True)
            suite.command.reset_mock()
            suite.base = '/another/fixture'
            with self.assertRaises(ValueError):
                suite.finish_scratch()
            self.assertFalse(suite.report['passed'])
            suite.finish_scratch()
            suite.command.assert_not_called()

    def test_completed_preflight_can_release_scratch_without_a_pass(self):
        for completed in (True, False):
            suite = self.suite('app')
            suite.finish, suite.command = Mock(), Mock()
            suite.report['passed'] = False
            suite.base = suite.executor.root = '/test/scratch'
            suite.finish_scratch(completed=completed)
            self.assertFalse(suite.report['passed'])
            if completed:
                suite.command.assert_called_once_with(['rm', '-rf', '--', suite.base], quiet=True)
                self.assertTrue(suite.report['workspaceRemoved'])
            else:
                suite.command.assert_not_called()
                self.assertEqual(suite.base, suite.report['workspaceRetained'])

    def test_command_requires_the_expected_exit(self):
        suite = self.suite(code=19)
        with self.assertRaises(AssertionError):
            suite.command(['/fixture/test'], quiet=True)
        self.assertEqual('output\n', suite.command(['/fixture/test'], expected=19, quiet=True))
        self.assertEqual(2, len(suite.report['commands']))

    def test_external_watchdog_observes_progress_before_completion(self):
        suite = self.suite('local')
        def execute(command, timeout, *, on_line):
            self.assertIsNone(timeout)
            on_line('checkpoint\n')
            output.assert_called_once_with('checkpoint\n', end='', flush=True)
            self.assertEqual([], suite.report['commands'])
            return dict(exitCode=0, output='checkpoint\n')
        suite.executor.execute.side_effect = execute
        with patch('builtins.print') as output:
            self.assertEqual('checkpoint\n', suite.command(['/fixture/test'], timeout=None))
            output.assert_called_once()
        self.assertEqual('checkpoint\n', suite.report['commands'][0]['output'])

    def test_native_suite_watchdog_owns_command_and_server_startup(self):
        suite = self.suite('local')
        suite.external_watchdog = True
        suite.command(['/fixture/test'], quiet=True)
        self.assertIsNone(suite.executor.execute.call_args.args[1])

        diagnostics = 'MD_WORKER_STARTUP phase=listener next=ready\n'
        server = Server.__new__(Server)
        server.suite, server.result, server.error = suite, {'exitCode': 19}, None
        server.lines = Mock()
        server.log = [diagnostics]
        server.lines.get.side_effect = [diagnostics, None]
        with self.assertRaisesRegex(AssertionError, 'ended before ready'):
            server.ready('ready', timeout=15, exact=True)
        self.assertTrue(all(call.kwargs == {'timeout': None} for call in server.lines.get.call_args_list))
        server.lines.get.side_effect = [diagnostics, 'ready\n']
        server.ready('ready', timeout=15, exact=True)
        server.process = Mock()
        server.process.is_alive.return_value = False
        server.completed(expected=19)
        server.process.join.assert_called_once_with(None)
        self.assertIs(server.wait_result(), server.result)
        with self.assertRaises(AssertionError):
            server.completed()
        server.error = 'lost transport'
        with self.assertRaisesRegex(AssertionError, 'lost transport'):
            server.wait_result()

    def test_transport_failure_is_not_a_command_result(self):
        suite = self.suite()
        suite.executor.execute.side_effect = TimeoutError('incomplete command')
        with self.assertRaises(TimeoutError):
            suite.observe(['/fixture/test'], quiet=True)
        self.assertEqual([], suite.report['commands'])

    def test_failure_keeps_full_report_without_repeating_large_output(self):
        output = 'begin\n' + 'diagnostic\n' * 4000 + 'end\n'
        suite = self.suite(code=19, output=output)
        with self.assertRaises(AssertionError) as error:
            suite.command(['/fixture/test'], quiet=True)
        self.assertLess(len(str(error.exception)), 10000)
        self.assertEqual(output, suite.report['commands'][0]['output'])
        self.assertIn('end', str(error.exception))

    def test_native_capability_does_not_mask_guest_failures(self):
        for mode in ('app', 'shell'):
            for code in (0, 77, 159):
                with self.subTest(mode=mode, code=code):
                    suite = self.suite(mode, code)
                    with patch('builtins.print'):
                        self.assertEqual(code == 0, suite.native_capability('/fixture/test', 'openat2'))
                    evidence = suite.report['nativeCapabilities'][0]
                    self.assertEqual(code, evidence['exitCode'])
                    self.assertIn('--probe-openat2', suite.report['commands'][0]['command'])
                    if code:
                        with self.assertRaises(AssertionError):
                            suite.command(['/fixture/test', 'resolution'], quiet=True)
        for code in (1, 124, 134, 139):
            with self.subTest(code=code), self.assertRaises(AssertionError):
                self.suite(code=code).native_capability('/fixture/test', 'openat2')

    def test_clone3_guest_requires_full_abi_independently_of_native_probe(self):
        full = dict(exitCode=0, output='PASS clone3 fork, TIDs, pidfd, protected callers and namespace lifecycle\n')
        test_clone3.guest_abi(full)
        for code in (0, 77, 159, 134, 124):
            with self.subTest(code=code), self.assertRaises(AssertionError):
                test_clone3.guest_abi(dict(exitCode=code, output='PASS fork/wait'))

    def test_probe_watchdog_belongs_to_the_observer(self):
        for timeout in (30, None):
            observe = Mock(return_value={'exitCode': 0})
            report = {}
            self.assertTrue(probe_native_capability(observe, report, '/fixture', 'example', timeout=timeout))
            observe.assert_called_once_with(['/fixture', '--probe-example'], quiet=True, timeout=timeout)
            self.assertEqual(report['nativeCapabilities'][0]['exitCode'], 0)

    def test_libc_native_abi_is_required_unless_startup_itself_is_denied(self):
        launch = ['env', 'MODE=1', '/loader', '--library-path', '/lib', '/stock', '/native']
        check = test_cooperative_libc.native_libc_abi
        suite = self.suite(output='PASS musl ABI: absent provider\n')
        self.assertTrue(check(suite, launch, checks_only=True))
        self.assertEqual(1, len(suite.report['commands']))
        for abi, startup, checks_only in ((159, 0, True), (159, 159, False), (159, 139, True),
                                         (134, 159, True), (0, 159, True)):
            with self.subTest(abi=abi, startup=startup, checks_only=checks_only), patch('builtins.print'):
                suite = self.suite()
                suite.executor.execute.side_effect = [dict(exitCode=code, output='') for code in (abi, startup)]
                with self.assertRaises(AssertionError):
                    check(suite, launch, checks_only=checks_only)
                self.assertEqual(2 if abi == 159 else 1, len(suite.report['commands']))
        suite = self.suite(code=159)
        with patch('builtins.print'):
            self.assertFalse(check(suite, launch, checks_only=True))
        self.assertFalse(suite.report['nativeCapabilities'][0]['available'])
        self.assertIn(shlex.join(launch + ['abi']), suite.report['commands'][0]['command'])
        self.assertIn(shlex.join(launch[:-1] + ['--probe-startup']), suite.report['commands'][1]['command'])

    def test_profile_keeps_raw_evidence_in_report(self):
        suite = self.suite()
        suite.kernel_profile = Mock(options=['--profile'], shell=lambda command: command)
        suite.kernel_profile.output.return_value = 'guest output\n'
        result = suite.observe(['/run', '--store', '/store'], quiet=True)
        suite.kernel_profile.observe.assert_called_once_with('output\n', required=True)
        self.assertEqual('guest output\n', result['output'])
        self.assertEqual('output\n', suite.report['commands'][0]['output'])
        self.assertEqual('output\n', suite.command(['/fixture/test'], quiet=True, raw=True))

    def test_debugger_missing_toolchain_is_not_a_pass(self):
        missing = 'UNAVAILABLE gprof: compiler does not supply gcrt1.o'
        self.assertEqual('unavailable', outcome('gprof', missing)['status'])
        self.assertIsNone(outcome('gprof', missing)['passed'])
        self.assertEqual('failed', outcome('gprof', 'gcc: compilation failed')['status'])
        self.assertEqual('failed', outcome('gdb-attach', missing)['status'])
        self.assertEqual('passed', outcome('gprof', 'PASS gprof')['status'])

    def test_debugger_evidence_belongs_to_the_workload(self):
        for marker, completed, expected in (('PASS perf-event', 0, False),
                                            ('PASS perf-event', 1, True),
                                            ('UNAVAILABLE perf-event errno=1 (denied)', 1, None)):
            evidence = {'completed': 0}
            suite = Mock(base='/private', report={'id': 'probe', 'cases': [], 'passed': False,
                                                   'machineEntry': evidence})
            suite.run.side_effect = lambda store, *args: ['image', 'run', store, *args]
            suite.case = Suite.case.__get__(suite, Suite)
            suite.guest_directories = Suite.guest_directories.__get__(suite, Suite)

            def command(argv, **kwargs):
                if argv[-1] == 'perf-event':
                    evidence['completed'] += completed
                    return marker
                evidence['completed'] += 10
                return ''

            suite.command.side_effect = command
            with self.subTest(marker=marker, completed=completed), tempfile.TemporaryDirectory() as work, \
                    patch.object(test_debugger_runtime, 'Suite', return_value=suite), \
                    patch.object(sys, 'argv', ['debugger', work, '--instance', '/instance', '--build', 'build',
                                              '--machine-entry', '--case', 'perf-event']), patch('builtins.print'):
                test_debugger_runtime.main()
                self.assertIs(suite.report['cases'][0]['passed'], expected)
                self.assertEqual(suite.report['passed'], expected is not False)
                command_args, = [c.args[0] for c in suite.command.call_args_list if c.args[0][-1] == 'perf-event']
                directory = command_args[command_args.index('--cwd') + 1]
                self.assertEqual(directory, suite.command.call_args.args[0][-1])
                suite.finish_scratch.assert_called_once()

    def test_debugger_requires_its_own_completion_line(self):
        self.assertFalse(outcome('syscall', 'PASS syscall-info\n')['passed'])
        self.assertFalse(outcome('strace', 'PASS strace-target\n')['passed'])
        self.assertFalse(outcome('gdb-attach', 'echo PASS gdb-attach\n')['passed'])
        self.assertTrue(outcome('syscall', 'trace\nPASS syscall\r\nstats')['passed'])

    def test_debugger_rejects_forbidden_trace_records(self):
        commands = dict(debugger_commands())
        for kind, record, forbidden in (
                ('shm', 'shmat(1, NULL, 0) = 0x1000\nshmdt(0x1000) = 0\n',
                 ('clone3(...) = 22', 'close_range(0, 9, 0) = 0')),
                ('jit', 'mprotect(0x2000, 4096, PROT_READ|PROT_EXEC) = 0\n',
                 ('mremap(...) = 0x4000', 'clone(...) = 22', 'mprotect(...) = -1 EINVAL'))):
            name = 'strace-' + kind
            script = commands[name][-1]
            with tempfile.TemporaryDirectory() as directory:
                for extra in ('', *forbidden):
                    with self.subTest(case=name, extra=extra):
                        Path(directory, 'md-debugger-' + kind + '.log').write_text(record * 4 + extra + '\n')
                        result = subprocess.run(['sh', '-ec', 'strace() { :; }\n' + script],
                                                cwd=directory, capture_output=True, text=True)
                        self.assertEqual(not extra, result.returncode == 0, result)
                        self.assertEqual(not extra, outcome(name, result.stdout)['passed'])


if __name__ == '__main__':
    unittest.main()
