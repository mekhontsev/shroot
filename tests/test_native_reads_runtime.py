#!/usr/bin/env python3
"""Namespace reads with an external descriptor owner under the selected executor."""
import argparse
from pathlib import Path
import shlex
from fixture_executor import FixtureExecutor, check_installed_comparison, guest_command
from kernel_profile import KernelProfile
from test_oci_services import Suite
from benchmark_cpu import observe_suite_cpu


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    parser.add_argument('--lsof', action='store_true', help='Measure the installed guest lsof without DNS')
    parser.add_argument('--metadata', action='store_true', help='Measure ordinary inode-tree metadata and links')
    parser.add_argument('--profile', action='store_true', help='Enable cost counters for each measured runner; adds clock sampling')
    parser.add_argument('--compare-installed', action='store_true', help='Compare the same store/arguments with the installed runtime')
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    if args.compare_installed:
        check_installed_comparison(parser, args.executor, KernelProfile())
    if (args.compare_installed or args.profile) and not (args.metadata or args.lsof):
        parser.error('Measurements require --metadata or --lsof')
    suite = Suite(args.build, args.build, executor=args.executor)
    target = '/tmp/md-native-reads-' + suite.report['id']
    options = ['--user', '0:0', '--deadline-seconds', '120']
    base = suite.guest(args.store, *options)
    try:
        suite.upload(Path(__file__).with_name('test_native_reads_guest.py'), suite.base + '/probe.py')
        suite.command([suite.executor.shell, '-ec',
                       'printf "native data" > "$1/target"\nln -s target "$1/link"', 'fixture', suite.base])
        with suite.guest_directories(base, target, target + '-alias'):
            command = shlex.join(base + ['--bind-ro', suite.base, target, '--', '/usr/bin/python3', target + '/probe.py'])
            # Keep the FD owner alive even on shells that exec their last command.
            suite.command([suite.executor.shell, '-c', 'exec 3< "$1/target"\n' + command + ' "$$" "$2" "$3"\nexit $?',
                           'fixture', suite.base, target, target + '-alias'])
            workloads = []
            if args.metadata:
                workloads.append(('metadata', '''import os, time
names = sorted(os.listdir('/usr/bin'))[:128]
paths = ['/usr/bin/' + name for name in names]
links = [path for path in paths if os.path.islink(path)]
for _ in range(3):
    start = time.monotonic()
    size = 0
    for _ in range(30):
        for path in paths:
            size += os.lstat(path).st_size
        for path in links:
            size += len(os.readlink(path))
    print('metadata_seconds=%.6f paths=%d links=%d checksum=%d' % (time.monotonic()-start, len(paths), len(links), size), flush=True)
'''))
            if args.lsof:
                code = '''import itertools, os, socket, subprocess, time
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    endpoint = 'TCP@127.0.0.1:' + str(listener.getsockname()[1])
    for _ in range(3):
        start = time.monotonic()
        result = subprocess.run(['/usr/bin/lsof', '-nP', '-F', 'upnR', '-i', endpoint],
                                check=True, capture_output=True, text=True)
        elapsed = time.monotonic() - start
        lines = iter(result.stdout.splitlines())
        owner = 'p' + str(os.getpid())
        assert owner in lines, result
        fields = set(itertools.takewhile(lambda line: not line.startswith('p'), lines))
        assert {'u' + str(os.getuid()), 'R' + str(os.getppid())} <= fields, (owner, fields)
        print('lsof_seconds=%.6f' % elapsed, flush=True)
'''
                workloads.append(('lsof', code))
            candidates = [('installed', guest_command('shroot', args.store, *options))] if args.compare_installed else []
            candidates.append(('candidate', base))
            counters = ['--statistics'] if args.profile else []
            for name, code in workloads:
                for candidate, runner in candidates:
                    print(candidate.upper() + ' ' + name, flush=True)
                    with observe_suite_cpu(suite) as cpu:
                        output = suite.command([*runner, *counters, '--', '/usr/bin/python3', '-c', code])
                    suite.report.setdefault('measurements', []).append(
                        dict(workload=name, candidate=candidate, cpu=cpu, output=output))
        suite.report['passed'] = True
    finally:
        suite.finish()


if __name__ == '__main__':
    main()
