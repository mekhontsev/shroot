"""Stage the same native resource probe used by the minimal guest suite in a selected store."""
from fixture_executor import FixtureExecutor
from test_oci_services import Suite, add_machine_entry_argument


def run_resource_fixture(parser, case, marker, *, output=None, options=(), deadline=90):
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(output or args.build, args.build, machine_entry=args.machine_entry, executor=args.executor)
    directory = '/tmp/md-' + case + '-' + suite.report['id']
    try:
        prefix = suite.guest(args.store, '--user', '0:0')
        host = suite.base + '/probe'
        suite.report['fixtureHash'] = suite.stage_binary(args.build / 'libshroot_guest_resource_guest.so', host)
        target = directory + '/probe'
        with suite.guest_directories(prefix, directory, recursive=True):
            with suite.case(case, fail_fast=True):
                result = suite.command([*prefix, *options, '--bind-ro-create', host, target,
                                        '--deadline-seconds', str(deadline), '--', target, case],
                                       timeout=deadline + 20)
                if not any(line.startswith(marker) for line in result.splitlines()):
                    raise AssertionError(f'Missing guest completion: {marker}')
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()
