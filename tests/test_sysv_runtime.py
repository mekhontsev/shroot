#!/usr/bin/env python3
"""SysV atomicity, ownership, lifecycle and independent-launch IPC contracts."""
import argparse
from contextlib import closing
from pathlib import Path
import secrets
import uuid
from test_oci_services import Suite, Server, write_script, add_machine_entry_argument

CASES = ('pid-metadata', 'pid-metadata-native', 'atomic', 'buffer-slots', 'shm-slots', 'shm-denied', 'shm-terminal', 'shm-concurrent', 'shm-owner-death', 'shm-exec', 'wait-slots', 'wait-capacity', 'wait-denied', 'wait-stopped',
         'sem-wake', 'sem-signal', 'sem-remove', 'timed', 'undo-fork-exec',
         'undo-thread', 'undo-kill', 'undo-clear', 'zero-wait', 'messages', 'message-wait',
         'permissions', 'protected', 'group-signal', 'cross-launch', 'owner-death')


def ipc_key():
    # Zero is IPC_PRIVATE, not a key shared between independent launches.
    return str(1 + secrets.randbelow(0x7fffffff))


def owner_death(suite, args, command, fixture):
    helper = suite.base + '/libshroot_guest_test_launch_registry.so'
    suite.upload(args.registry_helper, helper)
    suite.chmod('700', helper)
    key = ipc_key()
    label = 'sysv-' + uuid.uuid4().hex
    with closing(Server(suite, command('owner', key, env='SHROOT_GUEST_LABEL=' + label))) as owner:
        owner.ready('SYSV-OWNER', timeout=10, exact=True)
        launch = suite.fixture_launch(args.instance, label)
        if not launch or launch['program'] != fixture:
            raise AssertionError(f'No matching SysV owner: {launch}')
        with closing(Server(suite, command('peer', key))) as peer:
            peer.ready('SYSV-PEER-WAITING', timeout=10, exact=True)
            # The registry helper pins the exact supervisor, not a PID from guest output.
            suite.command([helper, '--crash', args.instance, launch['launchId']])
            peer.ready('PASS peer', timeout=10, exact=True)
            peer.completed()
        owner.completed(expected=125)


def run_cases(suite, args, directory):
    fixture = directory + '/probe'
    options = ['--diagnostics'] if args.diagnostics else []
    if not args.machine_entry:
        options.append('--statistics')
    if args.fixture:
        uploaded = suite.base + '/sysv-guest'
        suite.upload(args.fixture, uploaded)
        suite.chmod('755', uploaded)
        options.extend(['--bind-ro-create', uploaded, fixture])
    else:
        for source in ('test_clock.h', 'test_fd_capacity.h', 'test_sysv_guest.c'):
            write_script(suite, args.instance, directory + '/' + source, Path(__file__).with_name(source).read_text())
        suite.command(suite.run(args.instance, '--', 'gcc', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
                                directory + '/test_sysv_guest.c', '-o', fixture))
        suite.command(suite.run(args.instance, '--', '/bin/chmod', '755', fixture))

    def command(*argv, user='2000:2000', env=None):
        extra = ['--env', env] if env else []
        return suite.run(args.instance, *options, *extra, '--user', user, '--', fixture, *argv)

    for name in args.case or CASES:
        with suite.case(name):
            if name == 'cross-launch':
                key = ipc_key()
                with closing(Server(suite, command('serve', key))) as server:
                    server.ready('SYSV-READY', timeout=10, exact=True)
                    suite.command(command('wake', key), timeout=25)
                    server.completed()
            elif name == 'owner-death':
                owner_death(suite, args, command, fixture)
            else:
                # The default covers both PID translations. Explicit entry
                # selection already belongs to Suite and must not be overridden.
                user = '0:0' if name == 'pid-metadata' else '2000:2000'
                modes = (0, 1) if name == 'pid-metadata' and args.machine_entry is None else (None,)
                for entry in modes:
                    env = f'SHROOT_MACHINE_ENTRY={entry}' if entry is not None else None
                    output = suite.command(command(name, user=user, env=env), timeout=25)
                    assert 'PASS ' + name in output.splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--instance', required=True)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--fixture', type=Path, help='Use a prebuilt test_sysv_guest instead of guest GCC')
    parser.add_argument('--registry-helper', type=Path, help='Native test_launch_registry for owner-death without --build')
    parser.add_argument('--case', choices=CASES, action='append')
    parser.add_argument('--diagnostics', action='store_true')
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    if 'owner-death' in (args.case or CASES) and not args.registry_helper:
        if not args.build:
            parser.error('owner-death requires --build or --registry-helper')
        args.registry_helper = args.build / 'libshroot_guest_test_launch_registry.so'
    suite = Suite(args.output, args.build, machine_entry=args.machine_entry)
    try:
        directory = '/tmp/md-sysv-' + suite.report['id']
        with suite.guest_directories(suite.run(args.instance), directory, mode=0o755, recursive=True):
            run_cases(suite, args, directory)
        suite.report['passed'] = all(c['passed'] for c in suite.report['cases'])
    finally:
        suite.finish_scratch()
    return 0 if suite.report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
