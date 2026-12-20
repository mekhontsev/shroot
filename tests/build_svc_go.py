#!/usr/bin/env python3
"""Build the stock-Go stress fixture through the explicitly selected executor."""
import argparse
from pathlib import Path
from test_oci_services import Suite
from fixture_executor import FixtureExecutor


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path, help='Official Go 1.27.2 linux-arm64 archive')
    parser.add_argument('output', type=Path)
    parser.add_argument('--source', type=Path, default=Path(__file__).with_name('test_svc_go.go'))
    parser.add_argument('--build', type=Path, help='Use this Shroot bundle to run Go (required for local cgo)')
    environment = parser.add_mutually_exclusive_group()
    environment.add_argument('--cgo-environment', help='Installed Linux environment with a C toolchain')
    environment.add_argument('--cgo-store', help='Explicit inode store with a Linux C toolchain')
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    expected = '94f3e30b8e374bc285e7dadc11e0865726b9bc6e85b841ccceaabc0214c6b7c8'
    cgo = bool(args.cgo_environment or args.cgo_store)
    guest = cgo or args.build is not None
    suite = Suite(args.output.parent / 'svc-go-receipts', args.build, executor=args.executor, native_only=not guest)
    try:
        work = suite.base + '/work'
        suite.command(['mkdir', work])
        suite.report['goArchive'] = suite.stage_file(args.archive, suite.base + '/go.tar.gz', expected=expected)
        suite.report['goSource'] = suite.stage_file(args.source, work + '/probe.go')
        suite.command(['tar', '-xzf', suite.base + '/go.tar.gz', '-C', work], quiet=True)
        suite.command(['mkdir', work + '/tmp', work + '/cache'])
        base = '/tmp' if guest else work
        environment = ['GOTOOLCHAIN=local', 'GOENV=off', 'GOROOT=' + base + '/go',
                       'GOCACHE=' + base + '/cache', 'GOTMPDIR=' + base + '/tmp',
                       'CGO_ENABLED=' + str(int(cgo))]
        options = []
        sources = [base + '/probe.go']
        if cgo:
            store = suite.installed_environment(args.cgo_environment or 'toolchain', args.cgo_store)['store']
            suite.report['cgoSource'] = suite.stage_file(Path(__file__).with_name('test_svc_cgo.go'), work + '/cgo.go')
            environment.append('CC=/usr/bin/cc')
            options.append('-ldflags=-linkmode=external -extldflags=-static')
            sources.append(base + '/cgo.go')
        elif guest:
            # The stock pure Go toolchain needs no distribution or C runtime.
            store = suite.base + '/store'
            suite.stage_binary(args.build / 'libshroot_guest_service.so', suite.base + '/service')
            suite.command(['mkdir', '-p', suite.base + '/root/tmp'])
            suite.command([suite.base + '/service', '--import', suite.base + '/root', store, '--preserve-ownership'])
        if guest:
            prefix = suite.guest(store, '--user', '0:0', '--bind', work, base,
                                 *(part for item in environment for part in ('--env', item)), '--')
        else:
            prefix = ['env', *environment]
        suite.command([*prefix, base + '/go/bin/go', 'build', '-p', '4', *options,
                       '-o', base + '/probe', *sources], timeout=240)
        suite.download(work + '/probe', args.output, overwrite=True)
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
