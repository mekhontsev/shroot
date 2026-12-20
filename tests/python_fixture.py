"""Host transport for stock CPython integration workloads."""
from pathlib import Path

from fixture_executor import FixtureExecutor
from test_oci_services import Suite, add_machine_entry_argument


class PythonScript:
    """Expose the script and its declared sibling modules, not their host directory."""

    def __init__(self, suite, source, directory, *, modules=()):
        source = Path(source)
        self.suite = suite
        self.name = source.name
        self.target = directory + '/' + source.name
        self.bindings = []
        hashes = suite.report.setdefault('fixtureHashes', {})
        for path in (source, *(source.with_name(module) for module in modules)):
            staged = suite.base + '/' + path.name
            hashes[path.name] = suite.stage_file(path, staged)
            self.bindings += ['--bind-ro-create', staged, directory + '/' + path.name]
        self.digest = hashes[source.name]

    def run(self, prefix, *markers, args=(), wrapper=(), flags=(), deadline=90):
        name = ' '.join([*wrapper, self.name, *args])
        with self.suite.case(name, fail_fast=True):
            output = self.suite.command(
                [*prefix, *self.bindings,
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
