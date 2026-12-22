#!/usr/bin/env python3
"""Clone ABI contracts under the selected executor and in an installed userspace."""
import argparse
from pathlib import Path

from test_oci_services import Suite


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--name')
    target.add_argument('--store')
    args = parser.parse_args()
    suite = Suite(args.build, args.build)
    mount = '/tmp/md-clone-' + suite.report['id']
    try:
        info = suite.installed_environment(args.name) if args.name else dict(store=args.store)
        suite.report['environment'] = info
        store = info['store']
        binary = 'libshroot_guest_clone3_guest.so'
        directory = suite.base + '/fixture'
        suite.command(['mkdir', directory])
        suite.stage_binary(args.build / binary, directory + '/' + binary)
        suite.command([directory + '/' + binary, '--native'])
        suite.command([suite.base + '/libshroot_guest_supervisor.so', '--user', '0:0',
                       suite.executor.native_path(suite.base + '/libshroot_guest_bootstrap.so'),
                       directory, '/' + binary, '--cgroup-descriptor'])
        with suite.guest_directories(suite.guest(store, '--user', '0:0'), mount):
            for mode in (0, 1):
                result = suite.command(suite.guest(store, '--user', '0:0',
                    '--env', 'SHROOT_MACHINE_ENTRY=' + str(mode),
                    '--bind-ro', directory, mount, '--deadline-seconds', '90', '--',
                    mount + '/' + binary), timeout=120)
                assert 'PASS clone3 fork, TIDs, pidfd, protected callers and namespace lifecycle' in result.splitlines()
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
