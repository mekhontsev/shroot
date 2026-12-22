#!/usr/bin/env python3
"""Compare one static fixture natively and through Shroot under one executor."""
import argparse
import hashlib
from pathlib import Path

from test_oci_services import Suite, add_machine_entry_argument
from fixture_executor import FixtureExecutor

CASES = ('waitid-peek', 'wait-errors', 'traceme-late-wait4', 'traceme-late-waitid',
         'debug-wait4-signal', 'debug-waitid-signal', 'debug-wait4-restart', 'debug-waitid-restart',
         'traceme-thread-wait4', 'traceme-thread-waitid', 'ptrace-options', 'syscall-info',
         'signal-delivery', 'file-lifetime', 'resolution', 'resolution-race', 'proc-owners',
         'rights-peek', 'rights-truncate', 'rights-truncated-tail', 'rights-limit', 'rights-last-slot', 'rights-last-slot-warm',
         'rights-receiver-slots', 'rights-receiver-slots-filled', 'rights-receiver-slots-warm',
         'rights-receiver-slots-reset', 'rights-receiver-batch-reset', 'rights-receiver-pair-reset',
         'rights-receiver-order', 'rights-receiver-zero',
         'rights-batch', 'rights-fault',
         'rights-control-fault', 'rights-header-outputs', 'rights-name', 'rights-timeout-fault',
         'rights-batch-fault', 'rights-socket-error', 'rights-socket-error-reset', 'rights-publication-error',
         'rights-error-consumers', 'rights-publication-consumers', 'rights-watch-fault',
         'receive-entry', 'receive-entry-signals', 'receive-vectors', 'receive-full-table',
         'receive-large-batch', 'receive-batch-snapshot', 'receive-batch-order', 'receive-batch-order-reset',
         'receive-batch-interrupted', 'receive-batch-interrupted-reset')


def observations(name, output):
    lines = output.splitlines()
    assert 'PASS ' + name in lines, output
    records = [line for line in lines if line.startswith('OBS ')]
    assert records, output
    return records


RESOLUTION_CASES = ('resolution', 'resolution-race')


def compare(suite, args, case, fixture, root, leaf, openat2):
    name = case['name']
    native_dir = suite.base + '/' + leaf
    guest_dir = root + '/' + leaf
    probe = root + '/probe'
    commands = {
        'native': [fixture, name, native_dir],
        'guest': suite.run(args.instance, '--user', '2000:2000', '--bind-ro-create',
                           fixture, probe, '--', probe, name, guest_dir),
    }
    for backend, command in commands.items():
        if backend == 'native' and name in RESOLUTION_CASES and not openat2:
            case['nativeUnavailable'] = 'openat2 denied by host policy or unavailable'
            continue
        if args.filtered:
            command.append('--filtered')
        try:
            output = suite.command(command, timeout=30)
            unavailable = [line for line in output.splitlines() if line.startswith('UNAVAILABLE ')]
            if backend == 'guest':
                assert not unavailable, unavailable
            elif unavailable:
                case['nativeUnavailableSubchecks'] = unavailable
            case[backend] = observations(name, output)
        except Exception as error:
            case[backend + 'Error'] = repr(error)
    case['compared'] = 'native' in case and 'guest' in case
    if 'guest' not in case or ('nativeUnavailable' not in case and 'native' not in case):
        raise AssertionError('Missing required kernel contract observations')
    if case['compared'] and case['native'] != case['guest']:
        raise AssertionError('Guest observations differ from native')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--instance', required=True, help='Disposable prepared store')
    parser.add_argument('--build', type=Path)
    parser.add_argument('--case', action='append', choices=CASES)
    parser.add_argument('--filtered', action='store_true', help='Deny guest CLONE_THREAD and use nondumpable callers')
    add_machine_entry_argument(parser)
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.output, args.build, machine_entry=args.machine_entry, executor=args.executor)
    suite.report['filtered'] = args.filtered
    try:
        with args.fixture.open('rb') as source:
            digest = hashlib.file_digest(source, 'sha256').hexdigest()
        fixture = suite.base + '/kernel-contract'
        suite.upload(args.fixture, fixture)
        assert suite.command(['sha256sum', fixture], quiet=True).split()[0] == digest
        suite.report['fixtureSha256'] = digest
        suite.chmod('755', fixture)
        names = args.case or CASES
        openat2 = not any(name in RESOLUTION_CASES for name in names) or suite.native_capability(fixture, 'openat2')
        root = '/tmp/kernel-contract-' + suite.report['id']
        prefix = suite.run(args.instance, '--user', '0:0')
        with suite.guest_directories(prefix, root, mode=0o700, recursive=True):
            suite.command([*prefix, '--', 'chown', '2000:2000', root])
            leaves = [f'{index}-{name}' for index, name in enumerate(names)]
            suite.command(['mkdir', *(suite.base + '/' + leaf for leaf in leaves)])
            suite.command(suite.run(args.instance, '--user', '2000:2000', '--', 'mkdir',
                                    *(root + '/' + leaf for leaf in leaves)))
            for name, leaf in zip(names, leaves):
                with suite.case(name) as case:
                    compare(suite, args, case, fixture, root, leaf, openat2)
        suite.report['passed'] = all(case['passed'] for case in suite.report['cases'])
    finally:
        suite.finish_scratch()
    return 0 if suite.report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
