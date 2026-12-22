#!/usr/bin/env python3
"""Run the native proc mount policy fixture in an installed guest."""
import argparse
from pathlib import Path

from fixture_executor import guest_tool
from resource_fixture import resource_probe
from test_oci_services import Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.build, args.build, machine_entry=args.machine_entry)
    prefix = suite.guest(args.store, '--user', '0:0')
    try:
        with resource_probe(suite, args.build, prefix, 'proc-policy') as (bound, probe, work):
            # Capture the executor's native PID and cgroup outside the guest tree.
            with suite.case('proc mount policy', fail_fast=True):
                launch = guest_tool([*bound, '--deadline-seconds', '60'], 'unshare', '--mount',
                                    probe, 'proc-mount-policy', work + '/mount')
                control = 'cgroup=$(cat /proc/$$/cgroup) || exit; exec "$@" "$$" "$cgroup"'
                output = suite.command([suite.executor.shell, '-c', control, 'proc-fixture', *launch], timeout=80)
                assert 'PASS detached proc scoped controls and traversal restrictions' in output
                assert 'PASS mounted proc retains inaccessible kernel-control mount targets' in output
                assert 'PASS proc bind/remount, readonly metadata and denied data open' in output
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
