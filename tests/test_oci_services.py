"""Shared runtime fixture, executor and service lifecycle."""
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import queue
import shlex
import socket
import tarfile
import tempfile
import threading
import time
import uuid
from kernel_profile import KernelProfile
from fixture_executor import (FixtureExecutor, FixtureWatchdog, bounded_command, guest_command,
                              guest_tool, probe_native_capability)


class Server:
    def __init__(self, suite, argv, timeout=180):
        self.suite = suite
        self.lines = queue.Queue()
        self.log = []
        self.result = None
        self.error = None
        self.closed = False
        self.timeout = suite.wall_timeout(timeout)
        argv = [suite.executor.native_path(argv[0]), *argv[1:]]
        self.process = threading.Thread(target=self.execute)
        self.executor = suite.executor.fork('server')
        try:
            self.command = suite.kernel_profile.shell(bounded_command(self.executor, argv, self.timeout))
            self.process.start()
        except BaseException as primary:
            try:
                self._release()
            except Exception as cleanup:
                primary.add_note(f'Server cleanup: {cleanup}')
            raise

    def record(self, line):
        self.log.append(line)
        print(line, end='', flush=True)
        self.lines.put(line)

    def execute(self):
        try:
            self.result = self.executor.execute(self.command, None if self.timeout is None else self.timeout + 15,
                                                on_line=self.record)
        except Exception as error:
            self.error = str(error)
        finally:
            self.lines.put(None)

    def ready(self, text, timeout=90, *, exact=False):
        timeout = self.suite.wall_timeout(timeout)
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            # EVENT_WAIT: an actual service record; EOF or the observer's deadline fails.
            try:
                line = self.lines.get(timeout=None if deadline is None else max(0, deadline - time.monotonic()))
            except queue.Empty:
                raise TimeoutError(f'No service readiness record {text!r} within {timeout}s') from None
            if line is None:
                raise AssertionError('server ended before ' + text + ': ' + ''.join(self.log)
                                     + ' result=' + repr(self.result) + ' error=' + repr(self.error))
            matched = line.rstrip('\r\n') == text if exact else text in line
            if matched:
                return

    def _join(self, timeout=30):
        # EVENT_WAIT: drain the command and log owners; timeout fails the fixture.
        self.process.join(timeout)
        assert not self.process.is_alive(), 'fixture owner still active'

    def completed(self, expected=0, timeout=30):
        self._join(self.suite.wall_timeout(timeout))
        assert self.error is None, self.error
        assert self.result['exitCode'] == expected, self.result

    def _release(self):
        # Closing the Shell console cancels the command. Other transports
        # must stay open until the command owner has recorded its result.
        with ExitStack() as cleanup:
            if self.process.ident is None:
                self.executor.close()
            elif self.executor.mode == 'shell':
                cleanup.callback(self._join)
                self.executor.close()
            else:
                cleanup.callback(self.executor.close)
                cleanup.callback(self._join)
                self.executor.cancel()
        # LocalExecutor owns its directory. The parent's live transport
        # can remove an empty remote workspace after child console closure.
        if self.executor.mode != 'local':
            if self.executor.root == self.suite.executor.root:
                raise ValueError('Server workspace is not independent')
            self.suite.command(['rmdir', '--', self.executor.root], quiet=True)

    def close(self):
        if self.closed:
            return
        self.closed = True
        record = {'command': self.command}
        try:
            self._release()
        except BaseException as error:
            record['cleanupFailure'] = repr(error)
            self.suite.report['passed'] = False
            raise
        finally:
            output = ''.join(self.log)
            record.update(log=output, result=self.result, error=self.error)
            self.suite.report['servers'].append(record)
        self.suite.record_entry(output)
        self.suite.kernel_profile.observe(output, required=True)


def add_machine_entry_argument(parser):
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--machine-entry', dest='machine_entry', action='store_const', const=True,
                       default=None, help='Require measured lazy SVC completions')
    modes.add_argument('--base', dest='machine_entry', action='store_const', const=False,
                       help='Disable lazy SVC entry; otherwise use the production default')


def record_machine_entry(evidence, output):
    if evidence is None:
        return
    for line in output.splitlines():
        if line.startswith('SVC_RUNTIME_STATS '):
            record = json.loads(line.removeprefix('SVC_RUNTIME_STATS '))
            evidence['processes'].append(record)
            evidence['completed'] += record['completed']
        elif line.startswith('SHROOT_ENTRY_ADMISSION '):
            record = json.loads(line.removeprefix('SHROOT_ENTRY_ADMISSION '))
            if record not in evidence.setdefault('admission', []):
                evidence['admission'].append(record)


def machine_entry_failure(evidence):
    if not evidence['completed']:
        reason = 'No completed lazy SVC calls; Base-only execution is not a pass'
        if evidence.get('admission'):
            reason += ': ' + json.dumps(evidence['admission'])
        return reason
    if any(item['unknown'] for item in evidence['processes']):
        return 'Lazy SVC entry reported an unknown outcome'
    return None


class Suite(FixtureWatchdog):
    def __init__(self, output, build=None, machine_entry=None, kernel_profile=None, session=None, executor=None,
                 *, external_watchdog=False, native_only=False):
        if native_only and (build or session is not None or machine_entry is not None):
            raise ValueError('Native-only fixtures do not launch a guest runtime')
        if session is not None:
            selected = session.get('executor', {}).get('mode', 'shell')
            if executor is not None and executor != selected:
                raise ValueError('Retained session executor cannot be changed')
            executor = selected
        if session is not None and kernel_profile is None:
            kernel_profile = os.environ.get('SHROOT_TEST_KERNEL_PROFILE',
                session.get('kernelProfile', {}).get('profile', 'native'))
        self.kernel_profile = KernelProfile(kernel_profile)
        if self.kernel_profile.options and not build and session is None:
            raise ValueError('Kernel profiles require an explicit fixture build, not installed APK helpers')
        selected = executor or os.environ.get('SHROOT_TEST_EXECUTOR', 'local')
        if external_watchdog and selected != 'local':
            raise ValueError('An external watchdog requires local custody of the process tree')
        self.external_watchdog = external_watchdog
        if not native_only and selected == 'local' and not build and session is None:
            raise ValueError('Local suites require --build pointing to the native runtime bundle')
        output.mkdir(parents=True, exist_ok=True)
        self.executor = FixtureExecutor.connect(output, selected, 'oci-services')
        tag = uuid.uuid4().hex
        self.base = self.executor.root
        self.output = output / ('oci-services-' + tag + '.json')
        self.report = {'id': tag, 'directory': self.base, **self.executor.state,
                       'uid': self.executor.uid, 'images': [], 'commands': [], 'servers': [], 'cases': [], 'passed': False}
        self.entry_options = ([] if machine_entry is None else
                              ['--env', 'SHROOT_MACHINE_ENTRY=' + ('1' if machine_entry else '0')])
        self.report['kernelProfile'] = self.kernel_profile.evidence
        self.report['entryMode'] = 'default' if machine_entry is None else ('lazy' if machine_entry else 'base')
        if machine_entry:
            self.entry_options.append('--statistics')
            self.report['machineEntry'] = {'processes': [], 'completed': 0}
        self.console = self.executor.console
        self.report['consoleId'] = self.console
        self.runner = None
        self.image = None
        if native_only:
            self.report['entryMode'] = 'native'
            return
        try:
            if session is not None:
                assert build is None, 'Use the retained session build, not a second runtime'
                self.runner = session['runner']
                self.image = session.get('image') or (session['directory'] + '/libshroot_guest_image.so'
                                                     if session.get('nativeBuild') else None)
                self.report.update(session=session['id'], nativeBuild=session.get('nativeBuild'),
                    nativeHashes=session.get('nativeHashes'), entryMode=session.get('entryMode', 'default'))
                self.kernel_profile.bind_session(
                    lambda argv: self.command(argv, quiet=True, raw=True), session)
            elif build:
                hashes = self.stage_runtime(build, self.base)
                self.runner = self.executor.native_path(self.base + '/libshroot_guest_run.so')
                self.image = self.executor.native_path(self.base + '/libshroot_guest_image.so')
                self.report['nativeBuild'] = str(build)
                self.report['nativeHashes'] = hashes
                self.kernel_profile.prepare(lambda argv: self.command(argv, quiet=True),
                    self.executor.native_path(self.base + '/libshroot_guest_supervisor.so'))
            else:
                self.runner = (self.executor.libraries + '/libshroot_guest_run.so'
                               if self.executor.mode == 'app' else
                               self.command(['/system/bin/sh', '-c', 'command -v shroot']).strip())
                if self.executor.mode == 'app':
                    self.image = self.executor.libraries + '/libshroot_guest_image.so'
        except Exception as error:
            self.report['preparationFailure'] = repr(error)
            self.finish()
            raise

    def stage_file(self, source, target, *, expected=None):
        with source.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if expected is not None and digest != expected:
            raise ValueError(f'Unexpected SHA-256 for {source}: {digest}; expected {expected}')
        receipt = self.upload(source, target)
        # LocalExecutor hashes the destination after copying. Remote upload
        # receipts need not describe the bytes readable by the executor.
        actual = (receipt['sha256'] if self.executor.mode == 'local' else
                  self.command(['sha256sum', target], quiet=True).split()[0])
        assert actual == digest, (target, actual, digest)
        return digest

    def stage_binary(self, source, target, mode='700'):
        digest = self.stage_file(source, target)
        self.chmod(mode, target)
        return digest

    def stage_runtime(self, build, directory):
        hashes = {}
        for target in ('bootstrap', 'supervisor', 'run', 'image'):
            filename = 'libshroot_guest_' + target + '.so'
            hashes[filename] = self.stage_binary(build / filename, directory + '/' + filename)
        return hashes

    def image_command(self, *args):
        if args and args[0] in ('run', 'exec', 'login'):
            args = (*args[:2], *self.kernel_profile.options, *args[2:])
        return [self.image or self.runner, *args]

    def installed_environment(self, name, store=None):
        if store is None:
            if self.executor.mode == 'local':
                raise ValueError('Local suites require an explicit --store; no global environment is selected')
            store = self.command(['shroot', 'path', name], quiet=True).strip()
        # Cold admission belongs to the runtime under test, not to read-only
        # inspection by an APK which may carry an older schema revision.
        self.command(self.image_command('prepare', store), quiet=True)
        info = json.loads(self.command(self.image_command('inspect', store), quiet=True))
        info.update(name=name, store=store, launches=self.launches(store))
        return info

    def launches(self, store):
        records = self.command(self.image_command('launches', store), quiet=True)
        return [json.loads(line) for line in records.splitlines() if line.strip()]

    def fixture_launch(self, store, label):
        """A missing fixture may have exited; an ambiguous label is never a target."""
        if not label:
            raise ValueError('Missing fixture label')
        owned = [item for item in self.launches(store) if item['label'] == label]
        if len(owned) > 1:
            raise AssertionError(f'Ambiguous fixture label: {owned}')
        return owned[0] if owned else None

    @property
    def client(self):
        if self.executor.mode == 'local':
            raise RuntimeError('This integration requires an external host adapter')
        return self.executor.client

    @property
    def transport(self):
        if self.executor.mode == 'local':
            raise RuntimeError('This integration requires an external host adapter')
        return self.executor.transport

    def observe(self, argv, quiet=False, timeout=180, raw=False):
        timeout = self.wall_timeout(timeout)
        argv = [self.executor.native_path(argv[0]), *argv[1:]]
        text = bounded_command(self.executor, argv, timeout, kill_after=15)
        text = self.kernel_profile.shell(text)
        stream = timeout is None and not quiet
        if stream:
            result = self.executor.execute(text, None, on_line=lambda line: print(line, end='', flush=True))
        else:
            result = self.executor.execute(text, None if timeout is None else timeout + 15)
        self.report['commands'].append({'command': text, **result})
        self.record_entry(result['output'])
        if self.kernel_profile.options and not raw and '--test-kernel-profile' not in argv:
            launching = (self.runner in argv and '--store' in argv
                         or self.image in argv and any(action in argv for action in ('run', 'exec', 'login')))
            self.kernel_profile.observe(result['output'], required=launching and result['exitCode'] == 0)
        if not quiet and not stream:
            print(result['output'], end='', flush=True)
        if not raw and '--test-kernel-profile' not in argv:
            result = {**result, 'output': self.kernel_profile.output(result['output'])}
        return result

    def command(self, argv, quiet=False, timeout=180, expected=0, raw=False):
        result = self.observe(argv, quiet=quiet, timeout=timeout, raw=raw)
        assert result['exitCode'] == expected, dict(exitCode=result['exitCode'],
                                                  expected=expected, output=result['output'][-8192:])
        return result['output']

    def upload(self, source, target, **options):
        return self.executor.upload(source, target, **options)

    def native_capability(self, fixture, name):
        return probe_native_capability(self.observe, self.report, fixture, name)

    def download(self, source, target, **options):
        return self.executor.download(source, target, **options)

    def chmod(self, mode, *targets):
        result = self.executor.chmod(mode, *targets)
        assert result['exitCode'] == 0, result

    def prepare(self, name, layout):
        base = self.base + '/' + name
        self.command(['mkdir', '-p', base + '/layout'])
        with tempfile.TemporaryDirectory(prefix='md-oci-services-') as temporary:
            archive = Path(temporary) / 'layout.tar'
            with tarfile.open(archive, 'w') as stream:
                for item in ('oci-layout', 'index.json', 'blobs'):
                    stream.add(layout / item, arcname=item)
            self.upload(archive, base + '/layout.tar')
        self.command(['tar', '-xf', base + '/layout.tar', '-C', base + '/layout'])
        self.command(self.image_command('import', base + '/layout', base + '/image', '--preserve-ownership'))
        self.command(self.image_command('create', base + '/image', base + '/instance'))
        info = json.loads(self.command(self.image_command('inspect', base + '/instance'), quiet=True))
        self.report['images'].append({'name': name, 'index': json.loads((layout / 'index.json').read_text()),
                                     'inspection': info, 'directory': base})
        return base + '/instance'

    def stdout(self, argv):
        # console.execute merges both streams. Frame query data so diagnostics
        # remain visible in the receipt without becoming JSON, paths or file data.
        script = ('output=$(mktemp "$1/stdout.XXXXXX") || exit; shift; '
                  'trap \'rm -f "$output"\' EXIT; "$@" >"$output"; status=$?; '
                  'printf "\\nSHROOT_TEST_STDOUT "; base64 "$output" | tr -d "\\n"; '
                  'printf "\\n"; exit "$status"')
        argv = [self.executor.native_path(argv[0]), *argv[1:]]
        output = self.command([self.executor.shell, '-c', script, 'stdout', self.base, *argv], quiet=True)
        encoded, = [line.removeprefix('SHROOT_TEST_STDOUT ') for line in output.splitlines()
                    if line.startswith('SHROOT_TEST_STDOUT ')]
        return base64.b64decode(encoded, validate=True).decode()

    def run(self, store, *options):
        return self.image_command('run', store, *self.entry_options, *options)

    def guest(self, store, *options):
        return guest_command(self.runner, store, *self.entry_options, *options)

    @contextmanager
    def guest_directories(self, prefix, path, *others, quiet=False, mode=None, recursive=False):
        """Own only directories created by this fixture, under the same guest identity."""
        create = ['mkdir'] if mode is None else ['mkdir', '-m', format(mode, 'o')]
        remove = ['rm', '-rf'] if recursive else ['rmdir']
        owned = []
        primary = None
        try:
            for target in (path, *others):
                self.command(guest_tool(prefix, *create, '--', target), quiet=quiet)
                owned.append(target)
            yield
        except BaseException as error:
            primary = error
            raise
        finally:
            if owned:
                try:
                    self.command(guest_tool(prefix, *remove, '--', *reversed(owned)), quiet=quiet)
                except Exception as cleanup:
                    self.report.update(passed=False, guestDirectoryFailure=repr(cleanup))
                    if primary is None:
                        raise
                    primary.add_note(f'Guest directory cleanup: {cleanup}')

    @contextmanager
    def case(self, name, *, fail_fast=False):
        """Record one workload without crediting setup or another case for its entry coverage."""
        case = {'name': name, 'passed': False}
        self.report['cases'].append(case)
        evidence = self.report.get('machineEntry')
        before = evidence['completed'] if evidence is not None else 0
        try:
            yield case
            if evidence is not None:
                case['lazyCompleted'] = evidence['completed'] - before
                if not case['lazyCompleted']:
                    raise AssertionError('No completed lazy SVC calls in this case')
            case['passed'] = True
        except Exception as error:
            case['error'] = repr(error)
            if fail_fast:
                raise
        print(name, case, flush=True)

    def record_entry(self, output):
        record_machine_entry(self.report.get('machineEntry'), output)

    def finish_scratch(self):
        """Release one-shot staging only. A failed transport may still have live users."""
        try:
            if self.executor.mode != 'local':
                if self.report['passed']:
                    if self.base != self.executor.root:
                        raise ValueError('Staging directory does not belong to this executor')
                    self.command(['rm', '-rf', '--', self.base], quiet=True)
                    self.report['workspaceRemoved'] = True
                else:
                    self.report['workspaceRetained'] = self.base
        except Exception as error:
            self.report.update(passed=False, workspaceFailure=repr(error))
            raise
        finally:
            self.finish()

    def finish(self):
        coverage_error = None
        try:
            self.executor.close()
        except Exception as error:
            self.report['passed'] = False
            self.report['cleanupFailure'] = repr(error)
            raise
        finally:
            self.report['executor'] = self.executor.evidence
            evidence = self.report.get('machineEntry')
            if self.report['passed'] and evidence is not None:
                coverage_error = machine_entry_failure(evidence)
                if coverage_error:
                    self.report.update(passed=False, coverageFailure=coverage_error)
            self.output.write_text(json.dumps(self.report, indent=2) + '\n')
            print('Report:', self.output, flush=True)
        if coverage_error:
            raise AssertionError(coverage_error)


def port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def write_script(suite, store, path, text):
    suite.command(suite.run(store, '--entrypoint', '/bin/sh', '--', '-ec',
                            'printf %s "$1" > "$2"', 'fixture', text, path))
