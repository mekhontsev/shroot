#!/usr/bin/env python3
"""Native client integration; no Android application or automation service."""
import argparse
import json
import os
import resource
import select
import signal
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
from client_fixture import archive_fixture
from fixture_executor import FixtureWatchdog
from kernel_profile import KernelProfile


def await_tree(process, wall):
    # EVENT_WAIT: a single atomic record confirms both guest processes are running.
    assert select.select([process.stdout], [], [], wall(30))[0], 'guest tree did not start'
    ready = os.read(process.stdout.fileno(), 6)
    assert ready == b'ready\n', (ready, process.poll(), process.args)


def owner_lifetime(command, tail, wall):
    reader, owner = socket.socketpair()
    process = None
    try:
        process = subprocess.Popen([*command, '--owner-fd', str(owner.fileno()), *tail, 'hold'],
                                   pass_fds=(owner.fileno(),), stdout=subprocess.PIPE)
        owner.close()
        await_tree(process, wall)
        assert not select.select([reader], [], [], 0)[0], 'owner FD closed before tree exit'
        process.terminate()
        output, _ = process.communicate(timeout=wall(30))
        assert output == b'', output
        assert process.returncode in (128 + signal.SIGTERM, -signal.SIGTERM), process.returncode
        assert select.select([reader], [], [], 5)[0], 'owner FD survived tree exit'
        assert reader.recv(1) == b''
    finally:
        owner.close(); reader.close()
        if process and process.poll() is None:
            process.kill(); process.communicate(timeout=wall(15))


def parent_lifetime(cli, instance, wall):
    launcher = ('import os, subprocess, sys; '
                'child = subprocess.Popen(sys.argv[1:2] + ["--parent-pid", str(os.getpid())] + sys.argv[2:]); '
                'sys.stdin.buffer.read(1)')
    process = subprocess.Popen([sys.executable, '-c', launcher, *cli, 'exec', str(instance),
                                '--', '/bin/client-guest', 'hold'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        await_tree(process, wall)
        process.kill()
        output, _ = process.communicate(timeout=wall(30))
        assert process.returncode == -signal.SIGKILL
        assert output == b'', output
        # EOF verifies that the guest tree released the inherited output pipe.
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=wall(15))


def check_entry(output, mode):
    marker = 'SHROOT_ENTRY_ADMISSION '
    admission, = (json.loads(line[len(marker):]) for line in output.splitlines()
                  if line.startswith(marker))
    assert admission['requestedMode'] == admission['admittedMode'] == mode, admission


def host_tree(runtime, build, root, cli, instance, wall):
    program = build / 'client-guest'
    supervisor = [runtime / 'libshroot_guest_supervisor.so', runtime / 'libshroot_guest_bootstrap.so']
    tree = [*cli, 'exec', '--host=full', program]
    env = dict(os.environ, TMPDIR=str(root))
    env.pop('SHROOT_TEST_REPORT_ENTRY', None)
    native = [*cli, 'exec', '--host', program]
    for option in ('--host=full', '--host'):
        conflict = subprocess.run([supervisor[0], '--user', '0:0', supervisor[1], option, program, program, 'exit42'],
                                  capture_output=True, env=env, timeout=wall(10))
        assert conflict.returncode == 125 and b'host files' in conflict.stderr, conflict
    view = subprocess.check_output([program, 'tree-host-view'], text=True, env=env, timeout=wall(10))
    for launch in (native, tree):
        subprocess.run([*launch, 'tree-host-view', view.rstrip('\n')], check=True, env=env, timeout=wall(30))
    subprocess.run([*tree, 'tree-namespace-transition'], check=True, env=env, timeout=wall(30))
    subprocess.run([*tree, 'tree-namespace-join'], check=True, env=env, timeout=wall(30))
    subprocess.run([*tree, 'tree-owner-view', root], check=True, env=env, timeout=wall(30))
    for launcher in ([], supervisor):
        subprocess.run([program, 'tree-ipc', *launcher], check=True, env=env, timeout=wall(30))
    sockets = subprocess.check_output([program, 'tree-host-socket', root], text=True, env=env, timeout=wall(30))
    for launch in (native, tree):
        subprocess.run([*launch, 'tree-host-socket', root, sockets.rstrip('\n')], check=True, env=env, timeout=wall(30))
    subprocess.run([*tree, 'tree-exec', root], check=True, env=env, timeout=wall(30))
    subprocess.run([*native, 'tree-native-exec', root], check=True, env=env, timeout=wall(30))
    followed = subprocess.run([*native, 'native-follow'], env=env, timeout=wall(10))
    assert followed.returncode == 42, followed
    # A launcher may have a private cache but no writable system temporary directory.
    fallback = dict(env, TMPDIR='/dev/null', XDG_RUNTIME_DIR='relative', XDG_CACHE_HOME=str(root))
    subprocess.run([*tree, 'tree-exec', root], check=True, env=fallback, timeout=wall(30))
    subprocess.run([*tree, 'install-guest-policy'], check=True, env=env, timeout=wall(30))
    io = build / 'libshroot_guest_ipc_io_job.so'
    subprocess.run([io], check=True, env=env, timeout=wall(30))
    subprocess.run([*native[:-1], io], check=True, env=env, timeout=wall(30))
    subprocess.run([*tree[:-1], io], check=True, env=env, timeout=wall(30))
    for entry, mode in (('0', 'base'), ('1', 'lazy')):
        command = [*tree, 'exec-nnp', *cli, 'exec', instance, '--statistics',
                   '--env', 'SHROOT_MACHINE_ENTRY=' + entry, '--', '/bin/client-guest', 'fork-exec', 'exit42']
        result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=wall(30))
        assert result.returncode == 42, result
        check_entry(result.stdout, mode)


def network_inbox(build, instance, wall):
    profile = KernelProfile('linux-5.4')

    def launch(entry, mode, options, case, receipt):
        command = [build / 'client-guest', 'exec-nnp', build / 'libshroot_guest_run.so',
                   '--store', instance, *options, *profile.options,
                   '--env', 'SHROOT_TEST_REPORT_ENTRY=1', '--env', 'SHROOT_MACHINE_ENTRY=' + entry,
                   '--', '/bin/client-guest', case]
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=wall(30))
        print(result.stdout, end='')
        profile.observe(result.stdout, required=True)
        check_entry(result.stdout, mode)
        result.check_returncode()
        assert receipt in result.stdout.splitlines()

    for entry, mode in (('0', 'base'), ('1', 'lazy')):
        launch(entry, mode, ['--network', 'none'], 'private-loopback', 'PASS private loopback: no off-link route')
        launch(entry, mode, ['--user', '0:0'], 'offline-exec',
               'PASS offline exec: fresh Unix sockets, local services and cross-namespace pathname IPC')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--prefix", type=Path)
    parser.add_argument("--consumer", type=Path)
    parser.add_argument('--case', choices=('api', 'cli', 'attachments', 'lifetime', 'network', 'network_inbox', 'filter_budget'))
    args = FixtureWatchdog.parse(parser)
    wall = args.wall_timeout
    build = args.build.resolve()
    prefix = args.prefix.resolve() if args.prefix else None
    runtime = prefix / "libexec/shroot" if prefix else build
    with tempfile.TemporaryDirectory(prefix="shroot-client-") as directory:
        root = Path(directory)
        archive = root / "rootfs.tar"
        archive_fixture(build, archive, timeout=wall(30))
        if args.case in (None, 'api'):
            subprocess.run([str(build / "test_client_integration"), str(runtime), str(archive), str(root),
                            str(build / 'client-guest')],
                           check=True, timeout=wall(180))
            if args.case == 'api':
                return
        cli = [str(prefix / "bin/shroot")] if prefix else [str(build / "shroot"), "--runtime", str(build)]
        image = root / "cli-image"
        instance = root / "cli-instance"
        subprocess.run(cli + ["rootfs", str(archive), str(image)], check=True, timeout=wall(30))
        subprocess.run(cli + ["create", str(image), str(instance)], check=True, timeout=wall(30))
        result = subprocess.run(cli + ["inspect", str(instance)], check=True, text=True,
                                capture_output=True, timeout=wall(30))
        assert json.loads(result.stdout)["format"] == 17
        if args.consumer:
            result = subprocess.run([str(args.consumer.resolve()), str(runtime), str(instance)],
                                    check=True, text=True, capture_output=True, timeout=wall(30))
            assert json.loads(result.stdout)["format"] == 17
        if args.case in (None, 'cli'):
            program = str(build / 'client-guest')
            literal = ['--help', '--host=full', '--user', '--', '', 'two words']
            for action in ('exec', 'run', 'login'):
                launch = [*cli, action, instance, '--cwd', '/']
                for separator in ([], ['--']):
                    result = subprocess.run([*launch, *separator, '/bin/client-guest', *literal], timeout=wall(30))
                    assert result.returncode == 42, result
                bad = subprocess.run([*launch, '--typo', '/bin/client-guest', 'exit42'],
                                     capture_output=True, timeout=wall(10))
                assert bad.returncode == 125, bad
            bad = subprocess.run([*cli, 'exec', '--host=unknown', program, 'exit42'],
                                 capture_output=True, timeout=wall(10))
            assert bad.returncode == 2, bad
            host_tree(runtime, build, root, cli, instance, wall)
            # A direct launch must work with just the single-image loader.
            direct = root / 'loader-only'
            direct.mkdir()
            loader = 'libshroot_guest_native.so'
            (direct / loader).symlink_to(runtime / loader)
            direct_cli = [cli[0], '--runtime', direct, 'exec', '--host=direct']
            for option in (['--argv0', 'name'], ['--interpreter', '/name', '/loader']):
                bad = subprocess.run([*direct_cli, *option, program, 'exit42'],
                                     capture_output=True, timeout=wall(10))
                assert bad.returncode == 2, bad
            for mode in ('--host', '--host=full'):
                host = [*cli, 'exec', mode]
                for name in ('probe', '-option', 'name with spaces', ''):
                    result = subprocess.run([*host, '--argv0', name, '--', program,
                                             'native-check', name, '--help', '', "spaces ' ; $(false)"],
                                            env=dict(os.environ, NATIVE_CHECK='host'), timeout=wall(10))
                    assert result.returncode == 42, result
            for mode in ('--host=direct', '--host', '--host=full'):
                host = direct_cli if mode == '--host=direct' else [*cli, 'exec', mode]
                for separator in ([], ['--']):
                    result = subprocess.run([*host, *separator, program, 'native-check', program,
                                             '--help', '', "spaces ' ; $(false)"],
                                            env=dict(os.environ, NATIVE_CHECK='host', SHROOT_LIBRARY='invalid-relative'),
                                            timeout=wall(10))
                    assert result.returncode == 42, result
                for help_args in (['--help'], ['exec', '--help'], ['exec', mode, '--help']):
                    help_text = subprocess.check_output([*cli, *help_args], text=True, timeout=wall(10))
                    options = '' if mode == '--host=direct' else '[--interpreter NAME LOADER]... [--argv0 NAME] '
                    assert f'exec {mode} {options}[--] PROGRAM' in help_text, help_text
                for argv, code in (([], 2), (['--'], 2), (['--unknown'], 2),
                                   (['./missing'], 127), ([str(archive)], 126)):
                    result = subprocess.run([*host, *argv], capture_output=True, timeout=wall(10))
                    assert result.returncode == code, result
            for launch in ([*cli, "run", str(instance)],
                           [str(runtime / "libshroot_guest_run.so"), "--store", str(instance)]):
                subprocess.run([*launch, "--", "/bin/client-guest", "umask=0027"],
                               umask=0o027, check=True, timeout=wall(30))
            for user in ('alice', 'alice:17'):
                subprocess.run(cli + ['login', str(instance), '--user', user, '--env', 'USER=override',
                                      '--env', 'TEST_SELECTION=' + user],
                               check=True, timeout=wall(30))
            subprocess.run(cli + ["exec", str(instance), "--env", "LIBSHROOT_TEST=retained ' value",
                                  "--cwd", "/", "--hostname", "client-test", "--", "/bin/client-guest",
                                  "spaces ' ; $(false)"], check=True, timeout=wall(30))
            result = subprocess.run(cli + ["exec", str(instance), "--", "/bin/client-guest", "exit42"],
                                    timeout=wall(30))
            assert result.returncode == 42
            for command in ([*cli, 'exec', str(instance)], [str(runtime / 'libshroot_guest_run.so'), '--store', str(instance)]):
                subprocess.run(command + ['--env', 'PATH=/custom:/bin', '--path-prefix', '/integration',
                                         '--', '/bin/client-guest', 'path', '/integration:/custom:/bin'],
                               check=True, timeout=wall(30))
            for parent in ('1', '0', '-1', 'invalid', '2147483648'):
                result = subprocess.run(cli + ['--parent-pid', parent, 'format'], capture_output=True, timeout=wall(10))
                assert result.returncode == 125, result
        if args.case in (None, 'attachments'):
            attachment = root / 'attachment'
            attachment.mkdir()
            other = root / 'other-attachment'
            other.mkdir()
            (attachment / 'token').write_text('read-only')
            native_tmpfile = json.loads(subprocess.check_output(
                [str(build / 'client-guest'), 'native-tmpfile', str(attachment)],
                text=True, timeout=wall(30)))
            assert len(native_tmpfile) == 2 and all(isinstance(value, int) for value in native_tmpfile)
            print(f'Native attachment O_TMPFILE errno (ordinary/exclusive): {native_tmpfile}', flush=True)
            for entry in ('0', '1'):
                launches = [cli + ['exec', str(instance)],
                            [str(runtime / 'libshroot_guest_run.so'), '--store', str(instance)]]
                for owner, launch in enumerate(launches):
                    target = f'/readonly-{entry}-{owner}'
                    for repeat in range(2):
                        subprocess.run(launch + ['--bind-ro-create', str(attachment), target,
                                                '--env', 'SHROOT_MACHINE_ENTRY=' + entry,
                                                '--', '/bin/client-guest', 'readonly-bind', target],
                                       check=True, timeout=wall(30))
                    subprocess.run(launch + ['--bind-create', str(attachment), '/native',
                                            '--env', 'SHROOT_MACHINE_ENTRY=' + entry,
                                            '--', '/bin/client-guest', 'native-tmpfile', '/native',
                                            *map(str, native_tmpfile)],
                                   check=True, timeout=wall(30))
                    if not native_tmpfile[0]:
                        subprocess.run(launch + ['--bind-create', str(attachment), '/native',
                                                '--bind-ro-create', str(other), '/native-alias',
                                                '--env', 'SHROOT_MACHINE_ENTRY=' + entry,
                                                '--', '/bin/client-guest', 'publish-tmpfile', '/native'],
                                       check=True, timeout=wall(30))
                        assert (attachment / 'token').read_bytes() == b'read-only'
                        assert (attachment / 'published').read_bytes() == b'AB'
                        (attachment / 'published').unlink()
                        assert {p.name for p in attachment.iterdir()} == {'token'}
                        assert not list((instance / 'mounts' / 'tmpfiles').iterdir())
        if args.case in (None, 'lifetime'):
            parent_lifetime(cli, instance, wall)
            for command in ([*cli, 'exec', str(instance)], [str(runtime / 'libshroot_guest_run.so'), '--store', str(instance)]):
                owner_lifetime(command, ['--', '/bin/client-guest'], wall)
            owner_lifetime([runtime / 'libshroot_guest_supervisor.so'],
                           [runtime / 'libshroot_guest_bootstrap.so', '--host=full', build / 'client-guest',
                            'client-guest'], wall)
        if args.case == 'network_inbox' or (args.case is None and not prefix):
            network_inbox(build, instance, wall)
        if args.case in (None, 'network'):
            for host in ([], ['--network', 'host']):
                result = subprocess.run([*cli, 'exec', str(instance), *host,
                                         '--network-stack', 'packet', '--', '/bin/client-guest', 'exit42'],
                                        capture_output=True, timeout=wall(30))
                assert result.returncode not in (0, 42) and b'--network-stack packet requires' in result.stderr
            with socket.socket() as port:
                port.bind(('127.0.0.1', 0))
                publication = f'127.0.0.1:{port.getsockname()[1]}:8080'
            result = subprocess.run(cli + ['exec', str(instance), '--network', 'bridge',
                                    '--dns', '192.0.2.53',
                                    '--subnet', '192.0.2.0/24', '--subnet', '2001:db8::/64',
                                    '--gateway', '192.0.2.1', '--gateway', '2001:db8::1',
                                    '--ip', '192.0.2.2', '--ip6', '2001:db8::2',
                                    '--publish', publication,
                                    '--', '/bin/client-guest', 'exit42'], timeout=wall(30))
            assert result.returncode == 42
            limits = resource.getrlimit(resource.RLIMIT_NOFILE)
            for entry in ('0', '1'):
                mode = ['--env', 'SHROOT_MACHINE_ENTRY=' + entry]
                guest = ['--', '/bin/client-guest', 'resolver']
                for stack in ('auto', 'packet'):
                    result = subprocess.run([*cli, 'exec', str(instance), *mode, '--network-stack', stack,
                                             '--network', 'none', '--', '/bin/client-guest', 'exit42'],
                                            timeout=wall(30))
                    assert result.returncode == 42
                subprocess.run([*cli, 'exec', str(instance), *mode, '--network', 'bridge',
                                '--dns', '::ffff:198.51.100.53', '--dns', '2001:db8::53',
                                *guest, '::ffff:198.51.100.53', '2001:db8::53'], check=True, timeout=wall(30))
                subprocess.run([str(runtime / 'libshroot_guest_run.so'), '--store', str(instance),
                                *mode, *guest, '192.0.2.53'], check=True, timeout=wall(30))
                subprocess.run(cli + ["exec", str(instance), "--network", "routed",
                                      "--env", "SHROOT_MACHINE_ENTRY=" + entry,
                                      "--", "/bin/client-guest", "limits"], check=True, timeout=wall(60),
                               preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (128, 4096)))
                published = subprocess.run(cli + ["exec", str(instance), "--network", "routed",
                                                "--publish", "auto", "--env", "SHROOT_MACHINE_ENTRY=" + entry,
                                                "--", "/bin/client-guest", "exit42"],
                                           timeout=wall(30))
                assert published.returncode == 42
                assert resource.getrlimit(resource.RLIMIT_NOFILE) == limits
        if args.case in (None, 'filter_budget'):
            for entry in ('0', '1'):
                for workload in ('descriptor-batches', 'mixed-descriptors'):
                    subprocess.run([str(build / 'client-guest'), 'exec-filter-pressure', *cli,
                                    'exec', str(instance), '--network', 'routed',
                                    '--env', 'SHROOT_MACHINE_ENTRY=' + entry,
                                    '--', '/bin/client-guest', workload], check=True, timeout=wall(240))
        for store in (instance, image):
            subprocess.run(cli + ["remove", str(store)], check=True, timeout=wall(30))
        print('PASS client runtime:', args.case or 'all cases')


if __name__ == "__main__":
    main()
