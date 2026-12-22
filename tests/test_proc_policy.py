#!/usr/bin/env python3
"""Exercise proc policy and retained descriptors in a private guest namespace."""
import argparse
from pathlib import Path

from resource_fixture import resource_host_probe, resource_probe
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
            psi = str(int(suite.native_capability(resource_host_probe(suite), 'proc-pressure')))
            with suite.case('proc policy', fail_fast=True):
                output = suite.command([*bound, '--deadline-seconds', '90', '--',
                                        probe, 'proc-policy', work, psi], timeout=110)
                assert 'PASS detached proc:' in output and 'PASS proc policy:' in output
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
