#!/usr/bin/env python3
"""Exercise the IPC mount fixture and the distribution's mount utility."""
import argparse
from pathlib import Path
import re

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
        with resource_probe(suite, args.build, prefix, 'mqueue') as (launch, probe, work):
            with suite.case('IPC-owned mqueue filesystem', fail_fast=True):
                output = suite.command([*launch, '--deadline-seconds', '100',
                                        '--', probe, 'mqueue', work], timeout=120)
                assert 'PASS guest mqueue:' in output, output
            target = work + '/mount'
            with suite.guest_directories(prefix, target):
                with suite.case('util-linux mqueue mount', fail_fast=True):
                    output = suite.command(guest_tool([*prefix, '--deadline-seconds', '100'],
                        'unshare', '--mount', '--ipc', '/bin/sh', '-ec',
                        'strace -e trace=fsopen,fsconfig,fsmount,move_mount mount -t mqueue mqueue "$1"; umount "$1"',
                        'mount-fixture', target), timeout=120)
                    assert re.search(r'^move_mount\([^\n]*"' + re.escape(target)
                                     + r'",[^\n]*\)\s*= 0$', output, re.MULTILINE), output
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
