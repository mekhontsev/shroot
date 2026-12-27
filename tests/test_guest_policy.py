#!/usr/bin/env python3
"""Guest seccomp and signal contracts, identical for every Android executor."""
import argparse
from contextlib import nullcontext
import json
from pathlib import Path

from fixture_executor import FixtureExecutor, FixtureWatchdog
from test_oci_services import Suite


POLICY = ('plain', 'blocked', 'ignored', 'allow', 'errno', 'trap', 'blocked-trap',
          'ignored-trap', 'kill', 'protected-creation', 'modern-mount',
          'modern-mount-filtered', 'modern-mount-denied', 'cold-identity',
          'cold-identity-denied', 'oom-sharing', 'oom-policy', 'pid-init-signals', 'process-group-selection',
          'optional-native-calls', 'clone-birth', 'unavailable-calls', 'accept-calls', 'socket-service-filter',
          'vfork-shared-socket', 'namespace-service-filter', 'relative-path-filter',
          'proc', 'proc-limits', 'dumpability')
SYNC_NOTIFICATIONS = (
    'tsync-notification', 'tsync-notification-native',
    'tsync-continue', 'tsync-continue-native', 'tsync-continue-identity',
    'tsync-continue-fcntl', 'tsync-continue-setfd', 'tsync-continue-dup',
    'tsync-continue-dup3', 'tsync-continue-dupfd', 'tsync-continue-dupfd-cloexec',
    'tsync-continue-close', 'tsync-continue-range', 'tsync-continue-range-cloexec',
    'tsync-continue-fioclex', 'tsync-continue-fionclex',
    'tsync-continue-open', 'tsync-continue-stat', 'tsync-continue-pid')
SYNC = ('filter-flags', 'tsync-after-exit', 'tsync-cold', 'tsync-cold-fork',
        *SYNC_NOTIFICATIONS, 'socket-tsync', 'signal-wait-tsync', 'signal-epoll-tsync')
NOTIFICATIONS = ('listener', 'listener-continue', 'listener-continue-read', 'listener-error', 'listener-close',
                 'listener-stat', 'listener-stat-interrupt', 'listener-stat-restart',
                 'listener-reject', 'listener-cold', 'listener-cold-continue',
                 'listener-interrupt', 'listener-restart', 'listener-cold-interrupt',
                 'listener-cold-restart', 'listener-addfd-send', 'listener-addfd-last',
                 'listener-addfd-last-cold', 'listener-addfd',
                 'listener-addfd-fixed', 'listener-addfd-fixed-send', 'listener-addfd-readonly',
                 'listener-addfd-queue', 'listener-addfd-queue-fixed',
                 'listener-addfd-queue-shared', 'listener-addfd-queue-shared-fixed', 'listener-addfd-queue-shared-send',
                 'listener-addfd-protected-send', 'listener-addfd-protected-fixed',
                 'listener-addfd-protected', 'listener-exec', 'listener-target-death')
SIGNALS = ('signal-entry', 'signal-entry-filtered', 'signal-views', 'signal-wait',
           'signal-wait-filtered', 'signal-wait-threads', 'signal-wait-masks',
           'signal-wait-masks-filtered', 'trace-cookie-0', 'trace-cookie-55',
           'trace-cookie-65535', 'signal-descriptors', 'signal-descriptors-filtered',
           'signal-mask-edges', 'signal-mask-queries', 'signal-descriptor-interrupt', 'signal-descriptor-restart',
           'signal-wait-pressure', 'signal-wait-pressure-filtered', 'signal-epoll',
           'signal-epoll-filtered', 'signal-epoll-pressure', 'signal-epoll-pressure-filtered',
           'signal-ppoll-pressure', 'signal-pselect-pressure',
           'signal-ppoll-wide', 'signal-pselect-wide', 'signal-wide-deadline',
           'signal-epoll-domains', 'signal-epoll-fault', 'signal-epoll-fault-filtered',
           'socket-signals', 'socket-child-signals', 'pipe-signals')
GROUPS = dict(policy=POLICY, sync=SYNC, notifications=NOTIFICATIONS, signals=SIGNALS)


def cases(group):
    selected = GROUPS if group == 'all' else {group: GROUPS[group]}
    for names in selected.values():
        for name in names:
            yield name, 'guest_policy', [name]
    if group in ('all', 'signals'):
        for mode in (*range(15), *range(17, 38), 68, 69, 70):
            yield 'signal-shadow-' + str(mode), 'signal_shadow', ['guest', str(mode)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--name')
    target.add_argument('--store')
    target.add_argument('--scratch', action='store_true', help='Use a disposable minimal guest')
    parser.add_argument('--output', type=Path, default=Path('build/guest-policy'))
    parser.add_argument('--group', choices=('all', *GROUPS), default='all')
    parser.add_argument('--case', action='append', choices=[name for name, _, _ in cases('all')])
    parser.add_argument('--entry', choices=('both', 'lazy', 'base'), default='both')
    parser.add_argument('--diagnostics', action='store_true')
    FixtureExecutor.add_argument(parser)
    args = FixtureWatchdog.parse(parser)
    selected = [item for item in cases(args.group) if not args.case or item[0] in args.case]
    assert selected, 'No selected policy cases'
    suite = Suite(args.output, args.build, executor=args.executor, external_watchdog=args.external_watchdog)
    mount = '/tmp/md-policy-' + suite.report['id']
    try:
        if args.scratch:
            root, store = suite.base + '/root', suite.base + '/store'
            source_dirs = [root + mount, root + '/proc', root + '/dev']
            suite.command(['mkdir', '-p', *source_dirs])
            # A credential drop must still be able to traverse the guest root
            # even if the host created the disposable tree with umask 077.
            suite.chmod('755', root, *source_dirs)
            suite.chmod('1777', root + '/tmp')
            service = suite.base + '/service'
            suite.stage_binary(args.build / 'libshroot_guest_service.so', service)
            suite.command([service, '--import', root, store, '--preserve-ownership'])
        else:
            store = args.store or suite.installed_environment(args.name)['store']
        binaries = suite.base + '/fixtures'
        suite.command(['mkdir', binaries])
        for fixture in sorted({item[1] for item in selected}):
            binary = 'libshroot_guest_' + fixture + '.so'
            suite.stage_binary(args.build / binary, binaries + '/' + binary, mode='755', guest_only=True)
        directories = nullcontext() if args.scratch else suite.guest_directories(
            suite.guest(store, '--user', '0:0'), mount, quiet=True)
        with directories:
            for entry in ((0, 1) if args.entry == 'both' else (int(args.entry == 'lazy'),)):
                for name, fixture, options in selected:
                    record = dict(name=name, entry=entry, passed=False)
                    suite.report['cases'].append(record)
                    try:
                        output = suite.command(suite.guest(store, '--user', '0:0',
                            *(['--diagnostics'] if args.diagnostics else []),
                            '--env', 'SHROOT_MACHINE_ENTRY=' + str(entry),
                            '--env', 'SHROOT_TEST_REPORT_ENTRY=1',
                            '--bind-ro', binaries, mount, *args.launch_deadline(60), '--',
                            mount + '/libshroot_guest_' + fixture + '.so', *options), timeout=75, quiet=True)
                        prefix = 'SHROOT_ENTRY_ADMISSION '
                        admissions = record['admissions'] = [
                            json.loads(line.removeprefix(prefix)) for line in output.splitlines()
                            if line.startswith(prefix)]
                        mode = 'lazy' if entry else 'base'
                        assert [(item.get('requestedMode'), item.get('admittedMode'))
                                for item in admissions] == [(mode, mode)], admissions
                        assert 'PASS' in output and 'FAIL' not in output, output
                        record['passed'] = True
                    except Exception as error:
                        record['error'] = str(error)
                    print(('PASS' if record['passed'] else 'FAIL') + f' {name} entry={entry}', flush=True)
        suite.report['passed'] = all(record['passed'] for record in suite.report['cases'])
    finally:
        suite.finish_scratch()
    assert suite.report['passed'], 'Failed policy cases: ' + str(suite.output)


if __name__ == '__main__':
    main()
