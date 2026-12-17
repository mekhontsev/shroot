#!/usr/bin/env python3
"""Guest-only kernel message device: records, cursors and event-driven readers."""
import argparse
from pathlib import Path
from fixture_executor import FixtureExecutor
from kernel_profile import KernelProfile
from test_oci_services import Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    add_machine_entry_argument(parser)
    KernelProfile.add_argument(parser)
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.build, args.build, machine_entry=args.machine_entry,
                  kernel_profile=args.kernel_profile, executor=args.executor)
    target = '/tmp/md-kmsg-' + suite.report['id']
    prefix = suite.guest(args.store, '--user', '0:0')
    try:
        suite.upload(args.build / 'libshroot_guest_kmsg_guest.so', suite.base + '/kmsg')
        suite.chmod('700', suite.base + '/kmsg')
        with suite.guest_directories(prefix, target):
            suite.command(prefix + ['--bind-ro', suite.base, target, '--deadline-seconds', '45', '--',
                                    target + '/kmsg'], timeout=60)
        suite.report['passed'] = True
    finally:
        try:
            suite.command(['rm', '-rf', '--', suite.base])
        finally:
            suite.finish()


if __name__ == '__main__':
    main()
