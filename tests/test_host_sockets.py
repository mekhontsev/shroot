"""Launch the same C host/client workload natively and in disposable stores."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import subprocess

from client_fixture import archive_fixture
from executors.local import LocalExecutor
from fixture_executor import FixtureWatchdog
from kernel_profile import KernelProfile

MODES = ('native', 'abstract', 'path', 'bind', 'bind-ro', 'resource')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('--runtime', type=Path, help='Use a different runtime with the same C workload')
    parser.add_argument('--nested', action='store_true')
    parser.add_argument('--entry', choices=['0', '1'], action='append')
    parser.add_argument('--mode', action='append', choices=MODES)
    parser.add_argument('--statistics', action='store_true')
    KernelProfile.add_argument(parser)
    args = FixtureWatchdog.parse(parser)
    build = args.build.resolve()
    runtime = args.runtime.resolve() if args.runtime else build
    fixture = build / 'libshroot_guest_host_sockets.so'
    profile = KernelProfile(args.kernel_profile)
    cli = [build / 'shroot', '--runtime', runtime]

    with closing(LocalExecutor(build, 'ux')) as executor:
        def run(argv):
            command = list(map(str, argv))
            receipt = executor.run(command, args.wall_timeout(90), on_line=lambda line: print(line, end='', flush=True))
            if receipt['exitCode']:
                raise subprocess.CalledProcessError(receipt['exitCode'], command)

        root = Path(executor.root)
        binaries = [(fixture, 'bin/check')]
        if args.nested:
            for helper in ('run', 'bootstrap', 'supervisor', 'service'):
                binary = 'libshroot_guest_' + helper + '.so'
                binaries.append((runtime / binary, 'runtime/' + binary))
        archive_fixture(build, root / 'fs.tar', binaries=binaries, directories=('tmp/host',), timeout=args.wall_timeout(30))
        run([*cli, 'rootfs', root / 'fs.tar', root / 'image'])
        run([*cli, 'create', root / 'image', root / 'instance'])
        if args.nested:
            run([*cli, 'create', root / 'image', root / 'outer'])
        for mode in args.mode or MODES:
            for entry in ['0'] if mode == 'native' else args.entry or ['0', '1']:
                directory = root / (mode + entry)
                directory.mkdir()
                (directory / 'regular').touch()
                (directory / 'alias').symlink_to('stream')
                (directory / 'loop').symlink_to('loop')
                (directory / 'outside').symlink_to('../outside')
                (root / 'outside').touch(exist_ok=True)
                print('HOST SOCKETS', mode, entry, args.kernel_profile, flush=True)
                if mode == 'native':
                    run([fixture, mode, directory])
                    continue
                env = ['--env', 'SHROOT_MACHINE_ENTRY=' + entry]
                if args.nested:
                    cmd = [*cli, 'exec', root / 'outer', *env, *profile.options,
                           '--user', f'{os.getuid()}:{os.getgid()}', '--bind-create', root, '/nested',
                           '--', '/runtime/libshroot_guest_run.so', '--store', '/nested/instance']
                    host = Path('/nested') / directory.name
                else:
                    cmd = [*cli, 'exec', root / 'instance', *profile.options]
                    host = directory
                cmd += [*env, '--user', '1000:1000']
                if args.statistics:
                    cmd += ['--statistics']
                if mode.startswith('bind'):
                    cmd += ['--' + mode, host, '/tmp/host']
                elif mode == 'resource':
                    cmd += ['--socket-resource-path', '/tmp/host/stream', directory / 'stream']
                else:
                    for leaf in ('stream', 'packet', 'datagram', 'regular'):
                        cmd += ['--socket-path' if mode == 'abstract' else '--socket-host-path',
                                '/tmp/host/' + leaf, (directory if mode == 'abstract' else host) / leaf]
                run([fixture, mode, directory, *cmd, '--', '/bin/check', 'guest', mode])


if __name__ == '__main__':
    main()
