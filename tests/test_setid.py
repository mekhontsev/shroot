#!/usr/bin/env python3
"""Exercise the distribution loader with stored set-ID and file capabilities."""
import argparse
from pathlib import Path
import tempfile

from fixture_compiler import glibc_compiler, guest_compiler
from fixture_executor import FixtureExecutor, guest_tool
from test_oci_services import Suite, add_machine_entry_argument


SOURCE = Path(__file__).resolve().parent


def build_probes(compile_guest, source, output, target):
    for name, value in [('trusted', 7), ('untrusted', 99)]:
        compile_guest('guest_cc', '-shared', '-fPIC', '-DSETID_LIBRARY_VALUE=' + str(value),
                      source + '/setid-library.c', '-o', output + '/' + name + '/libsetid-test.so')
    # Secure entry must resolve an absolute guest RUNPATH, independently of
    # the build directory and of the LD_LIBRARY_PATH supplied by the test.
    compile_guest('guest_pie', source + '/setid-probe.c', '-L' + output + '/trusted',
                  '-lsetid-test', '-Wl,-rpath,' + target + '/trusted', '-o', output + '/probe')


def prepare(suite, prefix, target, sysroot):
    source = suite.base + '/setid'
    suite.command(['mkdir', source])
    mounted = target + '/inputs'
    stage = [*prefix, '--bind-ro-create', source, mounted]
    suite.command(guest_tool(prefix, 'mkdir', '-m', '755', target + '/trusted', target + '/untrusted'))
    if sysroot is None:
        for name in ('setid-probe.c', 'setid-library.c'):
            suite.stage_file(SOURCE / 'fixtures' / name, source + '/' + name)

        build_probes(guest_compiler(suite, stage), mounted, target, target)
    else:
        with tempfile.TemporaryDirectory() as work:
            for name in ('trusted', 'untrusted'):
                (Path(work) / name).mkdir()
            build_probes(glibc_compiler(sysroot), str(SOURCE / 'fixtures'), work, target)
            for name in ('probe', 'trusted/libsetid-test.so', 'untrusted/libsetid-test.so'):
                staged = name.replace('/', '-')
                suite.stage_file(Path(work) / name, source + '/' + staged)
                suite.command(guest_tool(stage, 'cp', '--', mounted + '/' + staged, target + '/' + name))
    # Neither the compiler's nor the transport's umask determines what
    # the second (unprivileged) guest invocation can read.
    suite.command(guest_tool(prefix, 'chmod', '755', target + '/probe'))
    suite.command(guest_tool(prefix, 'chmod', '644', target + '/trusted/libsetid-test.so',
                             target + '/untrusted/libsetid-test.so'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    parser.add_argument('--glibc-sysroot', type=Path,
                        help='Cross-build for a matching glibc guest instead of using its cc')
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.build, args.build, machine_entry=args.machine_entry, executor=args.executor)
    target = '/tmp/md-setid-' + suite.report['id']
    prefix = suite.guest(args.store, '--user', '0:0')
    try:
        with suite.guest_directories(prefix, target, mode=0o755, recursive=True):
            prepare(suite, prefix, target, args.glibc_sysroot)
            with suite.case('stored set-ID exec', fail_fast=True):
                output = suite.command([*prefix, '--deadline-seconds', '90', '--',
                                        target + '/probe', '--run', target], timeout=110)
                assert 'PASS stored set-ID:' in output, output
            with suite.case('initial stored set-ID entry', fail_fast=True):
                user = suite.guest(args.store, '--user', '1000:1000',
                                   '--env', 'LD_LIBRARY_PATH=' + target + '/untrusted')
                output = suite.command([*user, '--', target + '/both', '--initial'])
                assert 'PASS initial stored set-ID entry' in output, output
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
