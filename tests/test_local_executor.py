#!/usr/bin/env python3
"""Native transport contracts, without an APK or an MCP configuration."""
import argparse
import os
from pathlib import Path
import queue
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from fixture_executor import FixtureExecutor
from kernel_profile import KernelProfile
from test_oci_services import Server, Suite


class LocalCommands(unittest.TestCase):
    def setUp(self):
        self.output = tempfile.TemporaryDirectory(prefix='shroot-transport-')
        self.addCleanup(self.output.cleanup)
        with mock.patch('fixture_executor.adapter', side_effect=AssertionError('External host used')):
            self.executor = FixtureExecutor.connect(self.output.name, 'local')
        self.addCleanup(self.executor.close)

    def test_identity_and_private_cwd(self):
        result = self.executor.execute('id -u; pwd; printf "%s" "$TMPDIR"')
        self.assertEqual(result, dict(exitCode=0, output=f'{os.getuid()}\n{self.executor.root}\n{self.executor.root}'))
        self.assertEqual(self.executor.evidence['uid'], os.getuid())
        self.assertEqual(self.executor.evidence['kernel'], os.uname().release)
        self.assertEqual(self.executor.evidence['pageSize'], os.sysconf('SC_PAGE_SIZE'))
        self.assertIsNone(self.executor.console)

    def test_host_tools_use_the_native_host_not_android_paths(self):
        with mock.patch('executors.local.shutil.which', return_value='/usr/bin/time') as lookup:
            self.assertEqual(self.executor.host_tool('time'), '/usr/bin/time')
            lookup.assert_called_once_with('time')
        with mock.patch('executors.local.shutil.which', return_value=None):
            with self.assertRaisesRegex(RuntimeError, 'host utility: taskset'):
                self.executor.host_tool('taskset')

    def test_host_tools_prefer_path_over_platform_bin(self):
        root = Path(self.output.name)
        prefix = root / 'prefix'
        system = root / 'bin'
        prefix.mkdir()
        system.mkdir()
        for directory in (prefix, system):
            tool = directory / 'time'
            tool.touch(mode=0o700)
        with mock.patch.dict(os.environ, PATH=str(prefix), ANDROID_ROOT=str(root)):
            self.assertEqual(self.executor.host_tool('time'), str(prefix / 'time'))
            (prefix / 'time').unlink()
            self.assertEqual(self.executor.host_tool('time'), str(system / 'time'))
            self.assertEqual(os.environ['PATH'], str(prefix))
            del os.environ['ANDROID_ROOT']
            with self.assertRaisesRegex(RuntimeError, 'host utility: time'):
                self.executor.host_tool('time')

    def test_background_server_records_entry_once(self):
        suite = Suite.__new__(Suite)
        suite.executor = self.executor
        suite.kernel_profile = KernelProfile('native')
        evidence = {'completed': 0, 'processes': []}
        suite.report = {'servers': [], 'machineEntry': evidence}
        record = 'SVC_RUNTIME_STATS {"completed":7,"unknown":0}'
        server = Server(suite, ['printf', '%s\\n', record])
        try:
            server.completed()
        finally:
            server.close()
        server.close()
        self.assertEqual(evidence, {'completed': 7, 'processes': [{'completed': 7, 'unknown': 0}]})
        receipt, = suite.report['servers']
        self.assertEqual(receipt['log'], record + '\n')
        self.assertFalse(Path(server.executor.root).exists())
        self.assertTrue(Path(self.executor.root).is_dir())

    def test_server_start_failure_releases_its_directory(self):
        suite = Suite.__new__(Suite)
        suite.executor = self.executor
        suite.kernel_profile = KernelProfile('native')
        child = self.executor.fork()
        self.addCleanup(child.close)
        with mock.patch.object(self.executor, 'fork', return_value=child), \
                mock.patch.object(threading.Thread, 'start', side_effect=RuntimeError('cannot start')), \
                self.assertRaisesRegex(RuntimeError, 'cannot start'):
            Server(suite, ['true'])
        self.assertFalse(Path(child.root).exists())
        self.assertEqual(self.executor.execute('printf usable')['output'], 'usable')

    def test_fixture_labels_identify_at_most_one_launch(self):
        suite = Suite.__new__(Suite)
        suite.image = '/image'
        suite.command = mock.Mock(return_value='{"label":"other","launchId":"a"}\n')
        self.assertIsNone(suite.fixture_launch('store', 'mine'))
        suite.command.assert_called_once_with(['/image', 'launches', 'store'], quiet=True)
        suite.command.return_value += '{"label":"mine","launchId":"b"}\n'
        self.assertEqual(suite.fixture_launch('store', 'mine')['launchId'], 'b')
        suite.command.return_value += '{"label":"mine","launchId":"c"}\n'
        with self.assertRaisesRegex(AssertionError, 'Ambiguous'):
            suite.fixture_launch('store', 'mine')
        with self.assertRaises(ValueError):
            suite.fixture_launch('store', '')

    def test_lazy_evidence_is_local_to_each_case(self):
        suite = Suite.__new__(Suite)
        cases = []
        suite.report = {'cases': cases, 'machineEntry': {'completed': 0, 'processes': []}}
        record = 'SVC_RUNTIME_STATS {"completed":7,"unknown":0}'
        suite.record_entry(record)
        with suite.case('measured'):
            suite.record_entry(record)
        with suite.case('unmeasured'):
            pass
        self.assertTrue(cases[0]['passed'])
        self.assertEqual(cases[0]['lazyCompleted'], 7)
        self.assertFalse(cases[1]['passed'])
        self.assertEqual(cases[1]['lazyCompleted'], 0)
        with self.assertRaisesRegex(AssertionError, 'No completed lazy'):
            with suite.case('required', fail_fast=True):
                pass
        self.assertFalse(cases[2]['passed'])
        self.assertEqual(cases[2]['lazyCompleted'], 0)
        with suite.case('native control', guest=False):
            pass
        self.assertTrue(cases[3]['passed'])
        self.assertNotIn('lazyCompleted', cases[3])

    def test_guest_directories_release_only_successful_creations(self):
        suite = Suite.__new__(Suite)
        suite.report = {}
        prefix = ['/runner', '--store', 'fixture', '--user', '2000:2000']

        def command(argv, **kwargs):
            self.assertEqual(argv[:len(prefix) + 1], prefix + ['--'])
            tool, *paths = argv[len(prefix) + 1:]
            self.assertEqual(tool, '/bin/sh')
            self.assertIn('/nix/var/nix/profiles/system/sw/bin', paths[1])
            result = self.executor.execute(shlex.join([Path(tool).name, *paths]))
            if result['exitCode']:
                raise RuntimeError(paths[3])

        suite.command = command
        root = Path(self.executor.root)
        (root / 'existing').mkdir()
        with self.assertRaisesRegex(RuntimeError, 'mkdir'):
            with suite.guest_directories(prefix, 'owned', 'existing'):
                self.fail('accepted an existing directory')
        self.assertTrue((root / 'existing').is_dir())
        self.assertFalse((root / 'owned').exists())
        with suite.guest_directories(prefix, 'outer', 'outer/inner'):
            self.assertTrue((root / 'outer/inner').is_dir())
        self.assertFalse((root / 'outer').exists())
        unusual = "-dir with spaces ' $(exit 4)"
        with suite.guest_directories(prefix, unusual):
            self.assertTrue((root / unusual).is_dir())
        self.assertFalse((root / unusual).exists())
        (root / 'existing/retain').touch()
        with self.assertRaisesRegex(RuntimeError, 'mkdir'):
            with suite.guest_directories(prefix, 'existing', recursive=True):
                self.fail('accepted a pre-existing tree')
        self.assertTrue((root / 'existing/retain').exists())
        with suite.guest_directories(prefix, 'tree', mode=0o755, recursive=True):
            self.assertEqual((root / 'tree').stat().st_mode & 0o777, 0o755)
            (root / 'tree/content').touch()
        self.assertFalse((root / 'tree').exists())

        with self.assertRaisesRegex(ValueError, 'workload') as error:
            with suite.guest_directories(prefix, 'busy'):
                (root / 'busy/content').touch()
                raise ValueError('workload')
        self.assertIn('rmdir', error.exception.__notes__[0])
        self.assertFalse(suite.report['passed'])
        self.assertTrue((root / 'busy/content').exists())
        with self.assertRaisesRegex(RuntimeError, 'rmdir'):
            with suite.guest_directories(prefix, 'nonempty'):
                (root / 'nonempty/content').touch()

    def test_full_output_and_exit_are_not_replayed(self):
        script = ('from pathlib import Path; import sys; '
                  'p=Path("count"); assert not p.exists(); p.touch(); '
                  'sys.stdout.write("x" * 1000000); sys.stdout.flush(); '
                  'sys.stderr.write("stderr"); sys.exit(7)')
        result = self.executor.execute(shlex.join([sys.executable, '-c', script]), capture=True)
        self.assertEqual(result, dict(exitCode=7, output='x' * 1000000 + 'stderr'))

    def test_pipe_stream_complete_before_command_result(self):
        lines = []
        result = self.executor.execute("printf 'one\\ntwo\\nlast'", on_line=lines.append)
        self.assertEqual(lines, ['one\n', 'two\n', 'last'])
        self.assertEqual(result, dict(exitCode=0, output=''.join(lines)))

    def test_invalid_deadline_never_launches(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            self.executor.execute('touch bad', 0)
        self.assertFalse((Path(self.executor.root) / 'bad').exists())

    def test_transfer_paths_with_spaces_and_modes(self):
        source = Path(self.output.name) / "source ' with spaces"
        target = Path(self.executor.root) / "target ' with spaces"
        source.write_bytes(b'\x00\xfffixture')
        receipt = self.executor.upload(source, target)
        self.assertEqual(receipt['path'], str(target))
        self.assertEqual(self.executor.chmod('700', target)['exitCode'], 0)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        downloaded = source.with_name('download')
        self.executor.download(target, downloaded)
        self.assertEqual(source.read_bytes(), downloaded.read_bytes())

    def test_timeout_and_subsequent_command(self):
        with self.assertRaises(TimeoutError):
            self.executor.execute('exec sleep 60', 1)
        self.assertFalse(self.executor.active)
        self.assertEqual(self.executor.execute('printf recovered')['output'], 'recovered')

    def test_eof_does_not_finish_command_or_change_timeout(self):
        with self.assertRaisesRegex(TimeoutError, 'last line'):
            self.executor.execute('printf "last line"; exec >&- 2>&-; exec sleep 60', 1)
        self.assertFalse(self.executor.active)
        self.assertEqual(self.executor.execute('exec >&- 2>&-; exit 23'), dict(exitCode=23, output=''))

    def test_parent_exit_reaps_descendants_holding_output(self):
        for status in (0, 7):
            with self.subTest(status=status):
                result = self.executor.execute(f'sleep 60 & printf done; exit {status}', 10)
                self.assertEqual(result, dict(exitCode=status, output='done'))
                self.assertFalse(self.executor.active)

    def test_close_cancels_owned_tree_but_not_an_unrelated_child(self):
        unrelated = subprocess.Popen(['sleep', '60'], start_new_session=True)
        self.addCleanup(unrelated.wait)
        self.addCleanup(unrelated.kill)
        ready = queue.Queue()
        results = []
        script = 'sleep 60 & printf "ready\\n"; wait'
        thread = threading.Thread(target=lambda: results.append(
            self.executor.execute(script, 60, on_line=ready.put)))
        thread.start()
        try:
            self.assertEqual(ready.get(timeout=10), 'ready\n')
            self.executor.close()
        finally:
            self.executor.cancel()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results[0]['exitCode'], 128 + signal.SIGKILL)
        self.assertIsNone(unrelated.poll())
        self.assertFalse(Path(self.executor.root).exists())
        with self.assertRaisesRegex(RuntimeError, 'closed'):
            self.executor.execute('true')

    def test_callback_failure_reaps_child(self):
        def failure(line):
            raise ValueError('observer failed')
        with self.assertRaisesRegex(ValueError, 'observer failed'):
            self.executor.execute('printf "ready\\n"; sleep 60', on_line=failure)
        self.assertFalse(self.executor.active)

    def test_completion_setup_failure_reaps_child(self):
        with mock.patch('executors.local.open_pidfd', side_effect=OSError('pidfd failed')):
            with self.assertRaisesRegex(OSError, 'pidfd failed'):
                self.executor.execute('sleep 60')
        self.assertFalse(self.executor.active)

    def test_native_signal_uses_the_shared_shell_receipt_status(self):
        result = self.executor.execute('kill -TERM $$')
        self.assertEqual(result['exitCode'], 128 + signal.SIGTERM)

    def test_independent_fork_and_explicit_retention(self):
        child = self.executor.fork()
        self.assertNotEqual(child.root, self.executor.root)
        child.close()
        self.assertFalse(Path(child.root).exists())
        self.executor.keep = True
        self.addCleanup(shutil.rmtree, self.executor.root)
        self.executor.close()
        self.assertTrue(Path(self.executor.root).exists())

    def test_cleanup_mode_zero_directories_without_following_links(self):
        outside = Path(self.output.name) / 'outside'
        outside.mkdir(mode=0o500)
        root = Path(self.executor.root)
        private = root / 'mode-zero'
        private.mkdir()
        (private / 'file').touch()
        (private / 'link').symlink_to(outside, target_is_directory=True)
        private.chmod(0)
        self.executor.close()
        self.assertFalse(root.exists())
        self.assertEqual(outside.stat().st_mode & 0o777, 0o500)

    def test_default_local_and_no_implicit_identity_switch(self):
        parser = argparse.ArgumentParser()
        with mock.patch.dict(os.environ, {}, clear=True):
            FixtureExecutor.add_argument(parser)
        self.assertEqual(parser.parse_args([]).executor, 'local')
        with self.assertRaisesRegex(ValueError, 'Unknown fixture executor'):
            FixtureExecutor.connect(self.output.name, 'root')


if __name__ == '__main__':
    unittest.main()
