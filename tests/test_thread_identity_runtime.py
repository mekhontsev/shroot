#!/usr/bin/env python3
"""Check libc thread identity during PID-namespace birth publication."""
import argparse
from pathlib import Path
from fixture_executor import FixtureExecutor, guest_tool
from test_oci_services import Suite, add_machine_entry_argument

PID_NAMESPACE = ['/usr/bin/unshare', '--pid', '--fork', '--mount-proc']
STRACE = ['/usr/bin/strace', '-f', '-qq', '-o', '/dev/null']
GDB = ['/usr/bin/gdb', '-nx', '-batch', '-ex', 'set debuginfod enabled off',
       '-ex', 'set disable-randomization off', '-ex', 'run', '--args']
IDENTITY = 'PASS thread identity:'
ROBUST = ('query', 'thread', 'exit', 'kill', 'exec', 'thread-exec',
          'children', 'thread-children', 'notices', 'orphan', 'core')


def run_cases(suite, args, base, target):
    directory = suite.base + '/fixtures'
    fixture = directory + '/thread'
    suite.command(['mkdir', directory])
    if args.fixture:
        suite.stage_binary(args.fixture, fixture)
    else:
        source = Path(__file__).with_name('test_thread_identity.c')
        for path in (source, source.with_name('kernel_clone.h')):
            suite.stage_file(path, directory + '/' + path.name)
        compile_guest = base + ['--bind', directory, target, '--deadline-seconds', '60']
        options = ['-static'] if args.native_control else []
        suite.command(guest_tool(compile_guest, 'cc', '-O2', '-pthread', *options,
                                 target + '/' + source.name, '-o', target + '/thread'), timeout=70)

    def verify(name, marker, *, options=(), wrapper=(), pid_namespace=False, native=False, deadline=20):
        with suite.case(name, guest=not native) as record:
            record.update(pidNamespace=pid_namespace, native=native)
            command = ([suite.executor.native_path(fixture)] if native else
                       [*base, '--bind-ro', directory, target, '--deadline-seconds', str(deadline),
                        '--', *wrapper, target + '/thread'])
            output = suite.command([*command, *options], timeout=deadline + 10, quiet=True)
            assert any(line.startswith(marker) for line in output.splitlines()), output

    variants = [((), False, False), (PID_NAMESPACE, True, False)]
    if args.native_control:
        variants.insert(0, ((), False, True))
    for wrapper, namespace, native in variants:
        placement = dict(wrapper=wrapper, pid_namespace=namespace, native=native)
        if args.case in ('all', 'identity'):
            verify('identity', IDENTITY, **placement)
        if args.case in ('all', 'pi'):
            verify('pi', 'PASS PI futex admission', options=['--pid-futex'], **placement)
        if args.case in ('all', 'robust'):
            for case in ROBUST:
                verify('robust-' + case, 'PASS robust', options=['--robust-' + case], **placement)
    if args.debuggers:
        # Trace from both sides of the PID boundary; tracer and recipient
        # must not accidentally share the same siginfo PID translation.
        for name, namespace, wrapper in (
                ('strace', False, STRACE), ('strace-outer', True, STRACE + PID_NAMESPACE),
                ('strace-inner', True, PID_NAMESPACE + STRACE), ('gdb-inner', True, PID_NAMESPACE + GDB)):
            verify(name, IDENTITY, wrapper=wrapper, pid_namespace=namespace, deadline=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    parser.add_argument('fixture', type=Path, nargs='?',
                        help='Prebuilt fixture; otherwise compile with the guest compiler and libc')
    parser.add_argument('--debuggers', action='store_true', help='Also exercise installed strace and GDB')
    parser.add_argument('--case', choices=('all', 'identity', 'pi', 'robust'), default='all')
    parser.add_argument('--native-control', action='store_true',
                        help='Build a static fixture and compare the native Shell executor outside Shroot')
    parser.add_argument('--output', type=Path, default=Path('build/thread-identity'))
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    if args.native_control and args.executor != 'shell':
        parser.error('Native ELF control requires the Shell executor executable directory')
    suite = Suite(args.output, args.build, executor=args.executor, machine_entry=args.machine_entry)
    target = '/tmp/md-thread-' + suite.report['id']
    base = suite.guest(args.store, '--user', '0:0')
    try:
        with suite.guest_directories(base, target):
            run_cases(suite, args, base, target)
        suite.report['passed'] = all(case['passed'] for case in suite.report['cases'])
    finally:
        suite.finish_scratch()
    assert suite.report['passed'], 'Thread identity failures: ' + str(suite.output)


if __name__ == '__main__':
    main()
