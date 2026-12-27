"""Select a fixture transport without changing identity or test semantics."""
import argparse
from contextlib import contextmanager
import json
import os
import shlex
from host_integration import adapter

MAX_DEADLINE_SECONDS = 7200
FILTER_OBSERVER = 'libshroot_guest_capabilities.so'


def fixture_records(output, prefix):
    """Parse only complete receipt lines, not prefixes embedded in diagnostics."""
    return [json.loads(line[len(prefix):]) for line in output.splitlines() if line.startswith(prefix)]


def filter_observer_prefix(executor, name=FILTER_OBSERVER):
    """Run outside the guest: test_filter_count.h needs a duplex socket on stdin."""
    return [executor.native_path(executor.root + '/' + name), '--observe-filters']


def add_external_watchdog(parser):
    parser.add_argument('--external-watchdog', action='store_true',
                        help='The enclosing runner monitors the process tree instead of a wall timeout')


class FixtureWatchdog:
    external_watchdog = False

    @classmethod
    def parse(cls, parser):
        add_external_watchdog(parser)
        return parser.parse_args(namespace=cls())

    def wall_timeout(self, seconds):
        """Bounds for the harness only; protocol deadlines do not use this."""
        return None if self.external_watchdog else seconds

    def launch_deadline(self, seconds):
        """A launch watchdog, never a deadline under test (e.g. cancellation)."""
        return () if self.external_watchdog else ('--deadline-seconds', str(seconds))


def deadline_seconds(value):
    seconds = int(value)
    if not 1 <= seconds <= MAX_DEADLINE_SECONDS:
        raise argparse.ArgumentTypeError(f'deadline must be between 1 and {MAX_DEADLINE_SECONDS} seconds')
    return seconds


def bounded_shell(executor, command, timeout, *, kill_after=None):
    if timeout is None:
        if executor.mode != 'local':
            raise ValueError('An external watchdog requires local custody of the process tree')
        return command
    seconds = deadline_seconds(timeout)
    grace = [] if kill_after is None else ['-k', str(deadline_seconds(kill_after))]
    # The native executor owns the deadline and process group. GNU timeout
    # would create a second group outside its cancellation boundary.
    if executor.mode == 'local':
        return command
    return shlex.join(['timeout', *grace, str(seconds)]) + ' ' + command


def bounded_command(executor, argv, timeout, *, kill_after=None):
    command = shlex.join(map(str, argv))
    if executor.mode != 'local':
        # A shell function is not an executable for timeout. Keep the
        # executor's command shell and its function lookup inside the deadline.
        shell = getattr(executor, 'command_shell', shlex.quote(executor.shell))
        command = shell + ' -c ' + shlex.quote(command)
    return bounded_shell(executor, command, timeout, kill_after=kill_after)


def guest_command(runner, store, *options):
    # The installed shell selects the runtime (not the management CLI) by argv[1].
    return [runner, '--store', store, *options]


def guest_tool(prefix, name, *arguments):
    """Resolve fixture utilities in the guest, independently of the workload's environment."""
    # The low-level launcher opens the exact pathname. Some guests provide
    # only sh in /bin and have no login shell to select their system profile.
    return [*prefix, '--', '/bin/sh', '-ec',
            'PATH=${PATH:+$PATH:}/nix/var/nix/profiles/system/sw/bin; exec "$@"',
            'fixture', name, *arguments]


@contextmanager
def guest_directories(command, prefix, path, *others, mode=None, recursive=False, report=None):
    """Release only paths whose creation this fixture observed, under the same identity."""
    create = ['mkdir'] if mode is None else ['mkdir', '-m', format(mode, 'o')]
    remove = ['rm', '-rf'] if recursive else ['rmdir']
    owned = []
    primary = None
    try:
        for target in (path, *others):
            command(guest_tool(prefix, *create, '--', target))
            owned.append(target)
        yield
    except BaseException as error:
        primary = error
        raise
    finally:
        if owned:
            try:
                command(guest_tool(prefix, *remove, '--', *reversed(owned)))
            except Exception as cleanup:
                if report is not None:
                    report.update(passed=False, guestDirectoryFailure=repr(cleanup))
                if primary is None:
                    raise
                primary.add_note(f'Guest directory cleanup: {cleanup}')


def check_installed_comparison(parser, executor, profile):
    if executor != 'shell':
        parser.error('--compare-installed requires --executor shell: local has no installed adapter '
                     'and app runs the packaged helpers for both candidates')
    if profile.options:
        parser.error('Kernel profiles require fixture helpers, not installed APK helpers')


def add_diagnostics_argument(parser):
    parser.add_argument('--diagnostics', nargs='?', const='all', choices=('all', 'signals'),
                        help='Record Shroot transitions or only guest faults/abnormal exits; not for timing')


def diagnostic_options(mode):
    return ['--diagnostics' if mode == 'all' else '--diagnostics=signals'] if mode else []


def probe_native_capability(observe, report, fixture, name, *, timeout=30):
    command = fixture if isinstance(fixture, (list, tuple)) else [fixture]
    result = observe([*command, '--probe-' + name], quiet=True, timeout=timeout)
    assert result['exitCode'] in (0, 77, 159), result
    available = result['exitCode'] == 0
    report.setdefault('nativeCapabilities', []).append(
        dict(fixture=fixture, capability=name, available=available, **result))
    if not available:
        print('UNAVAILABLE native ' + name + ': ' + str(result), flush=True)
    return available


class FixtureExecutor:
    choices = ('local', 'shell', 'app')

    @classmethod
    def add_argument(cls, parser, *, android_only=False):
        choices = ('shell', 'app') if android_only else cls.choices
        parser.add_argument('--executor', choices=choices,
                            default=os.environ.get('SHROOT_TEST_EXECUTOR', 'shell' if android_only else 'local'),
                            help='Host execution identity; local keeps the calling process UID')

    @classmethod
    def connect(cls, output, mode=None, prefix='fixture', *, config=None, server=None):
        if not __debug__:
            raise RuntimeError('Fixture checks require Python assertions; disable -O and PYTHONOPTIMIZE')
        mode = mode or os.environ.get('SHROOT_TEST_EXECUTOR', 'local')
        if mode == 'local':
            from executors.local import LocalExecutor
            return LocalExecutor(output, prefix)
        if mode in ('shell', 'app'):
            return adapter().executor(output, mode, prefix, config=config, server=server)
        raise ValueError('Unknown fixture executor: ' + mode)
