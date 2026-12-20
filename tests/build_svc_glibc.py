#!/usr/bin/env python3
"""Reuse existing glibc libraries; compile only the small comparison workload."""
import argparse
import shutil
import tarfile
import tempfile
from pathlib import Path
from test_oci_services import Suite
from fixture_executor import FixtureExecutor


RUNTIME_LIBS = ('libc.so.6', 'ld-linux-aarch64.so.1', 'libgcc_s.so.1')


def stock_inputs(stock):
    root = stock.resolve(strict=True)
    directory = root / 'usr/lib/aarch64-linux-gnu'
    files = {}
    for name in ('libc.a', 'crt1.o', 'crti.o', 'crtn.o', 'Scrt1.o', 'libc_nonshared.a', *RUNTIME_LIBS):
        source = (directory / name).resolve(strict=True)
        if not source.is_relative_to(root) or not source.is_file():
            raise ValueError(f'{name} is not a regular file within {root}: {source}')
        files[name] = source
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path, help='stock toolchain sysroot')
    parser.add_argument('output', type=Path)
    parser.add_argument('--build', type=Path, help='Native runtime bundle; required for local execution')
    environment = parser.add_mutually_exclusive_group(required=True)
    environment.add_argument('--environment', help='Installed Linux environment with a C toolchain')
    environment.add_argument('--store', help='Explicit inode store with a Linux C toolchain')
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    files = stock_inputs(args.stock)
    args.output.mkdir(parents=True, exist_ok=True)
    lab = Path(__file__).resolve().parent
    suite = Suite(args.output / 'receipts', args.build, executor=args.executor)
    try:
        store = suite.installed_environment(args.environment or 'toolchain', args.store)['store']
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / 'inputs.tar'
            with tarfile.open(archive, 'w') as out:
                out.add(args.stock / 'usr/include', arcname='usr/include')
                # Debian's multiarch asm headers can link into this sibling tree.
                uapi = Path('usr/lib/linux/uapi')
                if (args.stock / uapi).is_dir():
                    out.add(args.stock / uapi, arcname=str(uapi))
                for name, source in files.items():
                    out.add(source, arcname='stock/' + name)
                out.add(lab / 'test_cooperative_libc.c', arcname='probe.c')
                for name in ('test_fd_set.h', 'test_fd_count.h', 'test_directory_entries.h'):
                    out.add(lab / name, arcname=name)
                out.add(lab / 'build-svc-glibc-probes.sh', arcname='build.sh')
            suite.report['inputs'] = suite.stage_file(archive, suite.base + '/inputs.tar')
        work = suite.base + '/work'
        suite.command(['mkdir', work])
        suite.command(['tar', '-oxf', suite.base + '/inputs.tar', '-C', work])
        suite.command(suite.guest(store, '--user', '0:0', '--bind', work, '/tmp',
                                  '--', '/bin/sh', '/tmp/build.sh'), timeout=120)
        for kind in ('static', 'dynamic'):
            suite.download(work + '/probe-' + kind, args.output / ('probe-' + kind), overwrite=True)
        (args.output / 'lib').mkdir(exist_ok=True)
        for name in RUNTIME_LIBS:
            shutil.copyfile(files[name], args.output / 'lib' / name)
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
