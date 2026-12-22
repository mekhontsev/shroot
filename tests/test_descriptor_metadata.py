#!/usr/bin/env python3
"""Run the descriptor fixture in a prepared store, including two independent launches."""
import argparse
from contextlib import closing
from pathlib import Path

from fixture_executor import FixtureExecutor, guest_tool
from kernel_profile import KernelProfile
from resource_fixture import resource_probe
from test_oci_services import Server, Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    parser.add_argument('--network', choices=('host', 'routed'), default='routed')
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    KernelProfile.add_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.build, args.build, machine_entry=args.machine_entry,
                  kernel_profile=args.kernel_profile, executor=args.executor)
    try:
        prefix = suite.guest(args.store, '--user', '0:0', '--network', args.network)
        with resource_probe(suite, args.build, prefix, 'descriptor') as (bound, probe, work):
            launch = [*bound, '--deadline-seconds', '60']
            program = [probe, 'descriptor-metadata']
            for name, command in (
                ('initial', [*launch, '--', *program]),
                ('mapped', guest_tool(launch, 'unshare', '--user', '--map-users=0:0:65536',
                                      '--map-groups=0:0:65536', '--mount', *program)),
            ):
                with suite.case(name, fail_fast=True):
                    output = suite.command([*command, args.network, work], timeout=80)
                    assert 'PASS descriptor metadata: ' + args.network in output.splitlines()
            with suite.case('independent launches', fail_fast=True):
                endpoint = work + '/rights.sock'
                peer = [*launch, '--', *program]
                with closing(Server(suite, [*peer, 'server', endpoint], timeout=80)) as server:
                    server.ready('READY anonymous descriptor sender', exact=True)
                    output = suite.command([*peer, 'client', endpoint], timeout=80)
                    assert 'PASS descriptor metadata: client' in output.splitlines()
                    server.completed()
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
