#!/usr/bin/env python3
"""Run the native memfd view workload in an explicitly selected guest store."""
import argparse
from pathlib import Path

from fixture_executor import FixtureExecutor
from test_oci_services import Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--store', required=True)
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(Path('build/memfd-view-results'), args.build, machine_entry=args.machine_entry,
                  executor=args.executor)
    directory = '/tmp/md-memfd-' + suite.report['id']
    prefix = suite.guest(args.store, '--user', '0:0')
    try:
        source = args.build / 'libshroot_guest_resource_guest.so'
        host = suite.base + '/probe'
        suite.report['fixtureHash'] = suite.stage_binary(source, host)
        target = directory + '/probe'
        with suite.guest_directories(prefix, directory, recursive=True):
            result = suite.command([*prefix, '--bind-ro-create', host, target, '--deadline-seconds', '90',
                                    '--', target, 'memfd-views'], timeout=110)
            assert 'PASS live readonly memfd:' in result, result
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
