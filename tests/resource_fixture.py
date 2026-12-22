"""Stage the same native resource probe used by the minimal guest suite in a selected store."""
from contextlib import contextmanager

from fixture_executor import FixtureExecutor
from test_oci_services import Suite, add_machine_entry_argument


def resource_host_probe(suite):
    return suite.base + '/probe'


@contextmanager
def resource_probe(suite, build, prefix, case):
    """Expose just the probe; collect its mountpoint and writable scratch on exit."""
    directory = '/tmp/md-' + case + '-' + suite.report['id']
    host = resource_host_probe(suite)
    suite.report['fixtureHash'] = suite.stage_binary(build / 'libshroot_guest_resource_guest.so', host)
    target = directory + '/probe'
    with suite.guest_directories(prefix, directory, recursive=True):
        yield [*prefix, '--bind-ro-create', host, target], target, directory


def run_resource_fixture(parser, case, marker, *, output=None, options=(), deadline=90, pass_directory=False):
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(output or args.build, args.build, machine_entry=args.machine_entry, executor=args.executor)
    try:
        prefix = suite.guest(args.store, '--user', '0:0')
        with resource_probe(suite, args.build, prefix, case) as (launch, target, directory):
            with suite.case(case, fail_fast=True):
                program = [target, case]
                if pass_directory:
                    program.append(directory)
                result = suite.command([*launch, *options, '--deadline-seconds', str(deadline), '--', *program],
                                       timeout=deadline + 20)
                if not any(line.startswith(marker) for line in result.splitlines()):
                    raise AssertionError(f'Missing guest completion: {marker}')
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()
