"""Host transport for stock CPython integration workloads."""
from pathlib import Path

from fixture_executor import FixtureExecutor
from test_oci_services import Suite, add_machine_entry_argument


class PythonScript:
    """Stage once; expose only this script and qualify each invocation separately."""

    def __init__(self, suite, source, directory):
        source = Path(source)
        self.suite = suite
        self.name = source.name
        self.script = suite.base + '/' + source.name
        self.target = directory + '/' + source.name
        self.digest = suite.stage_file(source, self.script)
        suite.report.setdefault('fixtureHashes', {})[source.name] = self.digest

    def run(self, prefix, *markers, args=(), wrapper=(), flags=(), deadline=90):
        name = ' '.join([*wrapper, self.name, *args])
        with self.suite.case(name, fail_fast=True):
            output = self.suite.command(
                [*prefix, '--bind-ro-create', self.script, self.target,
                 '--deadline-seconds', str(deadline), '--env', 'PYTHONOPTIMIZE=0',
                 '--', *wrapper, '/usr/bin/python3', *flags, self.target, *args],
                timeout=deadline + 20)
            lines = output.splitlines()
            for marker in markers:
                if not any(line.startswith(marker) for line in lines):
                    raise AssertionError(f'Missing guest completion: {marker}')


def run_python_fixture(parser, source, *markers, output=None, deadline=90):
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(output or args.build, args.build, machine_entry=args.machine_entry, executor=args.executor)
    directory = '/tmp/md-python-' + suite.report['id']
    prefix = suite.guest(args.store, '--user', '0:0')
    try:
        script = PythonScript(suite, source, directory)
        suite.report['fixtureHash'] = script.digest
        with suite.guest_directories(prefix, directory, recursive=True):
            script.run(prefix, *markers, args=('--guest',), deadline=deadline)
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()
