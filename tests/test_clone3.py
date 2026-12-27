#!/usr/bin/env python3
"""Clone ABI contracts under the selected executor and in an installed userspace."""
import argparse
from contextlib import nullcontext
from pathlib import Path

from fixture_executor import FixtureExecutor, FixtureWatchdog
from test_oci_services import Suite


def guest_abi(result):
    lines = result['output'].splitlines()
    assert result['exitCode'] == 0, result
    assert 'PASS clone3 fork, TIDs, pidfd, protected callers and namespace lifecycle' in lines, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--name')
    target.add_argument('--store')
    target.add_argument('--scratch', action='store_true', help='Use a disposable minimal guest')
    parser.add_argument('--host-without-clone3', action='store_true',
                        help='Exercise both guest entries with an inherited clone3 TRAP')
    FixtureExecutor.add_argument(parser)
    args = FixtureWatchdog.parse(parser)
    if args.host_without_clone3 and args.executor != 'local':
        parser.error('--host-without-clone3 requires the local launcher')
    suite = Suite(args.output or args.build, args.build, executor=args.executor,
                  external_watchdog=args.external_watchdog)
    mount = '/tmp/md-clone-' + suite.report['id']
    try:
        if args.scratch:
            root, store = suite.base + '/root', suite.base + '/store'
            suite.command(['mkdir', '-p', *(root + path for path in (mount, '/proc', '/dev', '/sys/fs/cgroup'))])
            service = suite.base + '/service'
            suite.stage_binary(args.build / 'libshroot_guest_service.so', service)
            suite.command([service, '--import', root, store, '--preserve-ownership'])
            directories = nullcontext()
        else:
            info = suite.installed_environment(args.name) if args.name else dict(store=args.store)
            suite.report['environment'] = info
            store = info['store']
            directories = suite.guest_directories(suite.guest(store, '--user', '0:0'), mount)
        binary = 'libshroot_guest_clone3_guest.so'
        directory = suite.base + '/fixture'
        suite.command(['mkdir', directory])
        suite.stage_binary(args.build / binary, directory + '/' + binary)
        fixture = directory + '/' + binary
        if suite.native_capability(fixture, 'clone3'):
            suite.command([fixture, '--native'])
        prefix = [fixture, '--host-without-clone3'] if args.host_without_clone3 else []
        with directories:
            for mode in (0, 1):
                command = suite.guest(store, '--user', '0:0',
                    '--env', 'SHROOT_MACHINE_ENTRY=' + str(mode),
                    '--bind-ro', directory, mount, *args.launch_deadline(90), '--',
                    mount + '/' + binary)
                guest_abi(suite.observe([*prefix, *command], timeout=120))
        suite.command([*prefix, suite.base + '/libshroot_guest_supervisor.so', '--user', '0:0',
                       suite.executor.native_path(suite.base + '/libshroot_guest_bootstrap.so'),
                       directory, '/' + binary, '--cgroup-descriptor'])
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    raise SystemExit(main())
