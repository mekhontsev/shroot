#!/usr/bin/env python3
"""Descriptor mount API and stock util-linux consumers in the selected executor."""
import argparse
from pathlib import Path
import tempfile

from fixture_compiler import glibc_compiler, guest_compiler
from fixture_executor import FixtureExecutor, guest_tool
from test_oci_services import Suite, add_machine_entry_argument


def prepare_libc(suite, bound, target, scratch, sysroot):
    source = Path(__file__).with_name('test_mount_table_libc.c')
    if sysroot is None:
        suite.stage_file(source, suite.base + '/' + source.name)
        guest_compiler(suite, bound)('guest_pie', target + '/' + source.name, '-o', scratch + '/libc')
        return scratch + '/libc'
    with tempfile.TemporaryDirectory() as work:
        probe = Path(work) / 'libc'
        glibc_compiler(sysroot)('guest_pie', source, '-o', probe)
        suite.stage_binary(probe, suite.base + '/libc')
    return target + '/libc'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    parser.add_argument('--glibc-sysroot', type=Path,
                        help='Cross-build for a matching glibc guest instead of using its cc')
    add_machine_entry_argument(parser)
    parser.add_argument('--output', type=Path)
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.output or args.build, args.build, executor=args.executor, machine_entry=args.machine_entry)
    target = '/tmp/md-mount-api-' + suite.report['id']
    scratch = target + '-work'
    prefix = suite.guest(args.store, '--user', '0:0', '--network', 'routed')
    bound = [*prefix, '--bind-ro', suite.base, target]
    private = ['/usr/bin/unshare', '--user', '--map-users=0:0:65536', '--map-groups=0:0:65536',
               '--mount', '--pid', '--fork']
    try:
        suite.stage_binary(args.build / 'libshroot_guest_mount_api_guest.so', suite.base + '/mount-api')
        suite.command([suite.executor.host_tool('ln'), '-s', 'mount-api', suite.base + '/linked'])
        with suite.guest_directories(prefix, target, scratch, recursive=True):
            libc = prepare_libc(suite, bound, target, scratch, args.glibc_sysroot)
            with suite.case('libc table refresh', fail_fast=True):
                suite.command([*bound, '--deadline-seconds', '30', '--', *private,
                               libc, scratch + '/refresh'], timeout=45)
            with suite.case('root mount', fail_fast=True):
                suite.command([*bound, '--deadline-seconds', '30', '--', '/usr/bin/unshare', '--mount',
                               target + '/mount-api', 'root'], timeout=45)
            # The executing inode must belong to the guest store, not to the host bind.
            probe = scratch + '/mount-api'
            suite.command(guest_tool(bound, 'cp', '--', target + '/mount-api', probe))
            with suite.case('mount lifetime', fail_fast=True):
                suite.command([*prefix, '--deadline-seconds', '100', '--', *private, probe, 'lifetime', scratch],
                              timeout=120)
            with suite.case('mount tables', fail_fast=True):
                suite.command([*prefix, '--deadline-seconds', '100', '--', *private, probe, 'tables', scratch],
                              timeout=120)
            with suite.case('mount operations', fail_fast=True):
                result = suite.command([*bound, '--deadline-seconds', '100', '--', *private,
                                        probe, 'operations', scratch, target], timeout=120)
                if 'PASS overlay through the common filesystem provider' not in result.splitlines():
                    raise AssertionError('The guest did not reach the final overlay check')
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
