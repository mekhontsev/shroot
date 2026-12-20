"""Kernel-profile selection, launch propagation and evidence admission."""
import argparse
import base64
import importlib.util
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

lab = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('kernel_profile', lab / 'kernel_profile.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
KernelProfile = module.KernelProfile
with patch.object(sys, 'path', [str(lab), *sys.path]):
    import test_native_suite
    from test_oci_services import Suite


def evidence(profile='linux-5.15', **changes):
    record = dict(profile=profile, scope='host', verified=True, addfdFlagMask=2 if profile == 'linux-5.10' else 0,
                  kernel='6.12-test')
    record.update(changes)
    return KernelProfile.marker + json.dumps(record) + '\n'


class KernelProfileTest(unittest.TestCase):
    def test_native_has_no_effect(self):
        profile = KernelProfile('native')
        command = Mock()
        profile.prepare(command, '/supervisor')
        self.assertEqual('unset SHROOT_TEST_KERNEL_PROFILE\n/run', profile.shell('/run'))
        self.assertEqual([], profile.options)
        command.assert_not_called()

    def test_argument_and_environment(self):
        for name in ('linux-5.15', 'linux-5.10', 'linux-5.4'):
            with self.subTest(name=name), patch.dict('os.environ', SHROOT_TEST_KERNEL_PROFILE=name):
                parser = argparse.ArgumentParser()
                KernelProfile.add_argument(parser)
                self.assertEqual(name, parser.parse_args([]).kernel_profile)
                self.assertEqual('native', parser.parse_args(['--kernel-profile', 'native']).kernel_profile)
                self.assertEqual(name, KernelProfile().name)
                self.assertEqual(['--env', 'SHROOT_TEST_KERNEL_PROFILE=' + name], KernelProfile().options)
        with self.assertRaises(ValueError):
            KernelProfile('5.15-typo')

    def test_comparison_requires_opt_in_for_older_ceiling(self):
        with patch.dict('os.environ', clear=True):
            parser = argparse.ArgumentParser()
            KernelProfile.add_argument(parser)
            self.assertEqual('native', parser.parse_args([]).kernel_profile)
            self.assertEqual(('native', 'linux-5.15'), KernelProfile().comparison())
            for name in ('linux-5.15', 'linux-5.10', 'linux-5.4'):
                selected = parser.parse_args(['--kernel-profile', name]).kernel_profile
                self.assertEqual(('native', name), KernelProfile(selected).comparison())

    def test_native_suite_selects_both_entries_for_each_requested_profile(self):
        for requested in ((), ('linux-5.4',), ('linux-5.10',), ('linux-5.15', 'linux-5.10', 'linux-5.4')):
            argv = ['suite', '/unused', '--launch-policy-only', *('--kernel-profile=' + p for p in requested)]
            with self.subTest(profiles=requested), patch.object(sys, 'argv', argv), \
                    patch.object(test_native_suite, 'archive_fixture'), patch.object(test_native_suite, 'write_layout'), \
                    patch.object(test_native_suite, 'check_profile') as run, patch.object(sys, 'stderr', io.StringIO()):
                self.assertTrue(test_native_suite.main())
                names = requested or ('native', 'linux-5.15')
                self.assertEqual([(name, entry) for name in names for entry in (False, True)],
                                 [call.args[4:6] for call in run.call_args_list])

    def test_probe_requires_verified_evidence(self):
        for name, other in (('linux-5.15', 'linux-5.4'), ('linux-5.10', 'linux-5.15'), ('linux-5.4', 'linux-5.15')):
            with self.subTest(name=name):
                profile = KernelProfile(name)
                command = Mock(return_value=evidence(name))
                profile.prepare(command, '/supervisor')
                command.assert_called_once_with(['sh', '-c', f'export SHROOT_TEST_KERNEL_PROFILE={name}\nexec "$@"',
                                                 'kernel-profile', '/supervisor', '--test-kernel-profile'])
                self.assertEqual('6.12-test', profile.evidence['probe']['kernel'])
                self.assertEqual([], profile.evidence['launches'])
                for invalid in ('', evidence(name, verified=False), evidence(name, verified='false'),
                                evidence(name, scope='guest'), evidence('native'), evidence(other),
                                evidence(name) * 2):
                    with self.subTest(output=invalid), self.assertRaises(AssertionError):
                        profile.prepare(lambda _: invalid, '/supervisor')
                self.assertEqual([], profile.evidence['launches'])

    def test_split_profile_requires_supervisor_payload_check(self):
        for mask in (0, 1, 3):
            with self.subTest(mask=mask), self.assertRaises(AssertionError):
                KernelProfile('linux-5.10').prepare(Mock(return_value=evidence(
                    'linux-5.10', addfdFlagMask=mask)), '/supervisor')

    def test_payload_mask_checked_on_each_launch(self):
        profile = KernelProfile('linux-5.10')
        supervised = evidence('linux-5.10')
        standalone = evidence('linux-5.10', addfdFlagMask=0)
        profile.prepare(Mock(return_value=supervised), '/supervisor')
        for output in (standalone, supervised + standalone):
            with self.subTest(output=output), self.assertRaises(AssertionError):
                profile.observe(output, required=True)
        self.assertEqual([], profile.evidence['launches'])
        profile.observe(supervised, required=True)
        component = KernelProfile('linux-5.10', standalone=True)
        component.observe(standalone, required=True)
        with self.assertRaises(AssertionError):
            component.observe(supervised, required=True)
        with self.assertRaises(AssertionError):
            KernelProfile('linux-5.15').observe(evidence(addfdFlagMask=2), required=True)

    def test_delivery_is_observed_not_inferred_from_profile(self):
        for name, route in (('linux-5.4', 'inbox'), ('linux-5.10', 'split')):
            profile = KernelProfile(name)
            receipt = f'SHROOT_FD_DELIVERY {route}\n'
            for bad in ('', receipt * 2, 'SHROOT_FD_DELIVERY atomic\n',
                        'SHROOT_FD_DELIVERY ' + ('inbox' if route == 'split' else 'split')):
                with self.subTest(name=name, output=bad), self.assertRaises(AssertionError):
                    profile.observe_delivery(bad, 'base')
            self.assertEqual(route, profile.observe_delivery(receipt, 'base'))
            self.assertEqual({'base': route}, profile.evidence['fdDelivery'])

    def test_launch_requires_selected_ceiling_independently_of_probe(self):
        profile = KernelProfile('linux-5.4')
        command = Mock(return_value=evidence('linux-5.4'))
        profile.prepare(command, '/supervisor')
        for output in ('', evidence('linux-5.15')):
            with self.assertRaises(AssertionError):
                profile.observe(output, required=True)
        profile.observe(evidence('linux-5.4'), required=True)
        profile.prepare(command, '/supervisor')
        self.assertEqual([profile.evidence['probe']], profile.evidence['launches'])

    def test_executable_with_equals_and_spaces(self):
        profile = KernelProfile('linux-5.15')
        with tempfile.TemporaryDirectory(prefix='kernel= profile ') as temporary:
            executable = Path(temporary) / 'python=fixture'
            executable.symlink_to(sys.executable)
            command = [*profile.environment, str(executable), '-c',
                       'import os,sys; print(os.environ[sys.argv[1]]); print(sys.argv[2])',
                       profile.variable, 'argument=with spaces']
            result = subprocess.run(command, text=True, capture_output=True, check=True)
            self.assertEqual('linux-5.15\nargument=with spaces\n', result.stdout)

    def test_profile_does_not_require_an_executable_wrapper(self):
        profile = KernelProfile('linux-5.15')
        command = shlex.join(['/fixture with spaces/run', '--', 'guest argument'])
        selector, body = profile.shell(command).split('\n', 1)
        self.assertEqual(['export', 'SHROOT_TEST_KERNEL_PROFILE=linux-5.15'], shlex.split(selector))
        self.assertEqual(command, body)

    def test_guest_output_is_preserved(self):
        output = '{"guest":true}\n' + evidence() + 'last line'
        profile = KernelProfile('linux-5.15')
        profile.observe(output, required=True)
        self.assertEqual(1, len(profile.evidence['launches']))
        self.assertEqual('{"guest":true}\nlast line', profile.output(output))
        with self.assertRaises(AssertionError):
            profile.observe('{"guest":true}', required=True)

    def test_image_commands_inject_only_launch_options(self):
        suite = Suite.__new__(Suite)
        suite.kernel_profile = KernelProfile('linux-5.15')
        suite.image = '/image'
        suite.runner = '/run'
        suite.entry_options = ['--env', 'SHROOT_MACHINE_ENTRY=1']
        for action in ('run', 'exec', 'login'):
            self.assertEqual(['/image', action, '/store', *suite.kernel_profile.options, '--', '/bin/true'],
                             suite.image_command(action, '/store', '--', '/bin/true'))
        self.assertEqual(['/image', 'inspect', '/store'], suite.image_command('inspect', '/store'))
        self.assertEqual(['/run', '--store', '/store', *suite.entry_options, '--', '/bin/true'],
                         suite.guest('/store', '--', '/bin/true'))
        suite.image, suite.runner = None, 'shroot'
        self.assertEqual(['shroot', 'import', '/layout', '/image', '--preserve-ownership'],
                         suite.image_command('import', '/layout', '/image', '--preserve-ownership'))

    def test_installed_helpers_cannot_silently_ignore_profile(self):
        with self.assertRaisesRegex(ValueError, 'fixture build'):
            Suite(Path('/unused'), kernel_profile='linux-5.15')

    def test_retained_session_requires_its_live_profiled_owner(self):
        state = dict(id='session', ready=True, nativeBuild='build/fixtures', directory='/fixture',
                     environment={'store': '/store'}, kernelProfile={'profile': 'linux-5.15'})
        command = Mock(side_effect=[json.dumps({'label': 'session', 'launchId': 'launch'}) + '\n', evidence()])
        profile = KernelProfile('linux-5.15')
        profile.bind_session(command, state)
        self.assertEqual('launch', profile.evidence['owner']['launch']['launchId'])
        for changes in ({'closed': True}, {'ready': False}, {'nativeBuild': None},
                        {'kernelProfile': {'profile': 'native'}}):
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                profile.bind_session(Mock(), {**state, **changes})
        for launches, output in (('', evidence()),
                                 (json.dumps({'label': 'other'}), evidence()),
                                 (json.dumps({'label': 'session'}), 'no profile')):
            with self.subTest(launches=launches, output=output), self.assertRaises(AssertionError):
                profile.bind_session(Mock(side_effect=[launches, output]), state)

    def test_stdout_separates_diagnostics_without_trimming_data(self):
        suite = Suite.__new__(Suite)
        suite.base = '/fixture'
        suite.executor = Mock()
        suite.executor.native_path.side_effect = lambda path: path
        data = ' leading space\n{"guest":true}\n'
        framed = 'warning\nSHROOT_TEST_STDOUT ' + base64.b64encode(data.encode()).decode() + '\n'
        suite.command = Mock(return_value=framed)
        self.assertEqual(data, suite.stdout(['/run', '--store', '/store', '--', '/bin/cat', '/file']))
        for invalid in ('warning only', framed + framed):
            suite.command.return_value = invalid
            with self.assertRaises(ValueError):
                suite.stdout(['/run'])


if __name__ == '__main__':
    unittest.main()
