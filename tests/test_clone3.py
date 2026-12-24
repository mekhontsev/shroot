#!/usr/bin/env python3
"""Clone ABI contracts under the selected executor and in an installed userspace."""
import argparse
from pathlib import Path

from test_oci_services import Suite


def guest_abi(result, native):
    lines = result['output'].splitlines()
    if not native and result['exitCode'] == 77:
        assert 'PASS clone3 unavailable: ENOSYS and fork/wait' in lines, result
        return False
    assert result['exitCode'] == 0, result
    assert 'PASS clone3 fork, TIDs, pidfd, protected callers and namespace lifecycle' in lines, result
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--name')
    target.add_argument('--store')
    args = parser.parse_args()
    suite = Suite(args.output or args.build, args.build)
    mount = '/tmp/md-clone-' + suite.report['id']
    blocked = False
    try:
        info = suite.installed_environment(args.name) if args.name else dict(store=args.store)
        suite.report['environment'] = info
        store = info['store']
        binary = 'libshroot_guest_clone3_guest.so'
        directory = suite.base + '/fixture'
        suite.command(['mkdir', directory])
        suite.stage_binary(args.build / binary, directory + '/' + binary)
        fixture = directory + '/' + binary
        native = suite.native_capability(fixture, 'clone3')
        if native:
            suite.command([fixture, '--native'])
        modes = []
        with suite.guest_directories(suite.guest(store, '--user', '0:0'), mount):
            for mode in (0, 1):
                result = suite.observe(suite.guest(store, '--user', '0:0',
                    '--env', 'SHROOT_MACHINE_ENTRY=' + str(mode),
                    '--bind-ro', directory, mount, '--deadline-seconds', '90', '--',
                    mount + '/' + binary), timeout=120)
                modes.append(guest_abi(result, native))
        assert modes[0] == modes[1], 'Base and Lazy disagree on clone3 admission'
        if not modes[0]:
            suite.report['cases'].append(dict(name='clone3', status='blocked', passed=None,
                reason='Host clone3 unavailable; Base and Lazy verified ENOSYS and fork/wait only'))
            blocked = True
            return 77
        suite.command([suite.base + '/libshroot_guest_supervisor.so', '--user', '0:0',
                       suite.executor.native_path(suite.base + '/libshroot_guest_bootstrap.so'),
                       directory, '/' + binary, '--cgroup-descriptor'])
        suite.report['passed'] = True
    finally:
        suite.finish_scratch(completed=blocked)


if __name__ == '__main__':
    raise SystemExit(main())
