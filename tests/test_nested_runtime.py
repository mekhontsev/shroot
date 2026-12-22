#!/usr/bin/env python3
"""Exercise guest tracing and nested runtime with the same native helpers."""
import argparse
import itertools
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from client_fixture import archive_fixture
from fixture_executor import FixtureWatchdog, fixture_records, probe_native_capability


def run_fixture(argv, *, timeout, capture=False):
    output = dict(stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) if capture else {}
    # A resize of the observer's terminal must not inject SIGWINCH into a traced guest.
    return subprocess.run(argv, stdin=subprocess.DEVNULL, start_new_session=True, timeout=timeout, **output)


TRACE_GROUPS = ('install', 'wait-restart', 'getpid', 'getuid', 'openat', 'getpgid', 'sigmask', 'skip')


def native_debugger_cases(build, scenarios, timeout):
    if not {'seccomp-trace', 'seccomp-trace:skip'}.intersection(scenarios):
        return scenarios

    def observe(argv, *, quiet, timeout):
        result = run_fixture(argv, timeout=timeout, capture=quiet)
        code = result.returncode
        return dict(exitCode=code if code >= 0 else 128 - code, output=result.stdout)

    # Only the independent native probe can establish a host restriction.
    # A failing tracer or guest fixture is never evidence of unavailability.
    probe = str(build / 'libshroot_guest_test_signal_checkpoint.so')
    if probe_native_capability(observe, {}, probe, 'syscall-skip', timeout=timeout):
        return scenarios
    controls = []
    for case in scenarios:
        if case == 'seccomp-trace':
            controls.extend('seccomp-trace:' + group for group in TRACE_GROUPS if group != 'skip')
        elif case != 'seccomp-trace:skip':
            controls.append(case)
    return controls


def check_identity_reads(run, nested_command):
    # The Base observer sees real calls from the inner runtime. Use the
    # same warmup in both inner launches to remove startup from the count.
    def observe(inner, case):
        entries = ['1'] if inner else []
        output = run(nested_command(entries, stats_at={0, 1}, inner_options=['--user', '0:0'])
                     + [case], capture=True).stdout
        reads, = fixture_records(output, 'SHROOT_TEST_READS ')
        reports = output.split('MD_CPU supervisor ')[1:]
        assert len(reports) == len(entries) + 1, len(reports)
        counts = re.findall(rf"^MD_SYSCALL nr={reads['nr']} trace=(\d+) notification=(\d+)$", reports[-1], re.M)
        if inner:
            completions = sum(row['completed'] for row in fixture_records(output, 'SVC_RUNTIME_STATS '))
            assert completions >= max(1, reads['count']), completions
        return sum(int(a) + int(b) for a, b in counts), reads['count']

    direct, reads = observe(False, 'identity-reads')
    assert direct >= reads > 0, ('observer missed native UID reads', direct, reads)
    warm, _ = observe(True, 'identity-warmup')
    active, _ = observe(True, 'identity-reads')
    assert active == warm, ('virtual UID reads reached the host', warm, active, reads)
    print(f'PASS {reads} published UID reads: outer calls {warm} -> {active} (direct control {direct})', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('--case', choices=('debugger', 'signals', 'mappings', 'waits', 'nested', 'resources'), default='debugger')
    parser.add_argument('--diagnostics', action='store_true')
    parser.add_argument('--statistics', action='store_true')
    parser.add_argument('--native-control', action='store_true')
    parser.add_argument('--depth', type=int, help='Runtime levels (default: 2 for nested and resources, 1 otherwise)')
    parser.add_argument('--entry', action='append', choices=('0', '1'),
                        help='Select Base (0) or lazy (1); default tests both at every level')
    parser.add_argument('--scenario', action='append', help='Existing debugger fixture scenario[:group]')
    parser.add_argument('--list-scenarios', action='store_true', help='List debugger cases without running fixtures')
    args = FixtureWatchdog.parse(parser)
    if args.depth is None:
        args.depth = 2 if args.case in ('nested', 'resources') else 1
    if args.depth < 1:
        parser.error('--depth must be positive')
    if args.case != 'debugger' and (args.scenario or args.list_scenarios):
        parser.error('Debugger scenarios require --case debugger')
    if args.case == 'nested' and args.native_control:
        parser.error('The nested client requires guest storage; there is no native control')
    build = args.build.resolve()
    cli = [str(build / 'shroot'), '--runtime', str(build)]
    scenarios = args.scenario or [
        'syscall', 'syscall-info',
        *('syscall-signal:' + group for group in ('stat', 'poll', 'epoll')),
        'syscall-suspend', 'mixed', 'seize-stopped',
        *('seccomp-trace:' + group for group in TRACE_GROUPS),
        'syscall-emulation', 'seccomp-interrupt', 'signal-wait-interrupt', 'pidfd-copy', 'pidfd-types', 'proc-fd', 'proc-thread',
        'service-gates', 'pending-peek', 'owner-exit', 'exitkill', 'exitkill-terminal']
    if args.list_scenarios:
        print('\n'.join(scenarios))
        return
    print(f'HOST uid={os.getuid()} gid={os.getgid()} kernel={os.uname().release} '
          f'machine={os.uname().machine} page_size={os.sysconf("SC_PAGE_SIZE")}', flush=True)

    def run(argv, expected=0, *, capture=False, timeout=60, require_lazy=False):
        print('RUN', *map(str, argv), flush=True)
        started = time.monotonic()
        result = run_fixture(argv, timeout=args.wall_timeout(timeout), capture=capture or require_lazy)
        if capture or require_lazy:
            print(result.stdout, end='', flush=True)
        assert result.returncode == expected, result
        if require_lazy:
            samples = fixture_records(result.stdout, 'SVC_RUNTIME_STATS ')
            assert samples and sum(row['completed'] for row in samples)>0, (argv, samples)
            assert not any(row['unknown'] for row in samples), (argv, samples)
        print(f'PASS exit={result.returncode} elapsed={time.monotonic() - started:.3f}s', flush=True)
        return result

    signal_fixtures = {'signal_delivery': [()],
                       'svc_machine_signal': [('--group', name) for name in ('frame', 'alias', 'native', 'kernel')],
                       'signal_checkpoint': [('--checkpoint-borrow',), ('--terminal-race',)]}
    def svc_cases(command, entry, *, require_lazy=False):
        state = 'patched' if entry == '1' else 'original'
        if args.case == 'waits':
            run([*command, 'native-wait-cold'], require_lazy=require_lazy)
            run([*command, 'native-wait-cold', state, 'reused-fd'], require_lazy=require_lazy)
            run([*command, 'watch-wait-fence'], require_lazy=require_lazy)
            run([*command, 'native-wait-fence', state], require_lazy=require_lazy)
            run([*command, 'native-wait-cold', state, 'concurrent'], require_lazy=require_lazy)
            run([*command, 'native-wait-fence', state, 'concurrent'], require_lazy=require_lazy)
            run([*command, 'native-waits', state], require_lazy=require_lazy)
            return
        run([*command, 'protection-readmission', state], require_lazy=require_lazy)
        run([*command, 'protection-readmission', state, 'filtered'], require_lazy=require_lazy)
        run([*command, 'protection-exec', state], require_lazy=require_lazy)
        run([*command, 'partial-move', state], require_lazy=require_lazy)

    if args.native_control and args.case in ('mappings', 'waits'):
        svc_cases([build / 'libshroot_guest_test_svc_mapping.so'], '0')
    elif args.native_control and args.case == 'signals':
        for fixture, cases in signal_fixtures.items():
            for case in cases:
                run([str(build / f'libshroot_guest_test_{fixture}.so'), *case])
    elif args.native_control and args.case == 'resources':
        run([build / 'libshroot_guest_resource_guest.so', 'pid-namespace', 'selectors'])
    elif args.native_control:
        with tempfile.NamedTemporaryFile(prefix='shroot-debugger-') as data:
            data.write(b'shroot syscall fixture\n')
            data.flush()
            for scenario in native_debugger_cases(build, scenarios, args.wall_timeout(30)):
                run([str(build / 'libshroot_guest_debugger_guest.so'), '--native-control', *scenario.split(':'),
                     *([data.name] if scenario == 'syscall' else [])])
    binaries = [(build / 'libshroot_guest_debugger_guest.so', 'bin/debugger')] if args.case == 'debugger' else []
    if args.case == 'debugger' and 'pidfd-copy' in scenarios:
        binaries.append((build / 'libshroot_guest_watch_guest.so', 'bin/watch'))
    entry_cases = {'syscall-info', 'seccomp-trace', 'seccomp-trace:wait-restart'}
    if args.case == 'debugger' and entry_cases.intersection(scenarios):
        control = run([str(binaries[0][0]), 'entry-control'], capture=True)
        entry_env = ['--env', 'TEST_PTRACE_X0=' + control.stdout.splitlines()[-1]]
    if args.case == 'signals':
        binaries = [(build / f'libshroot_guest_test_{fixture}.so', f'bin/{fixture}')
                    for fixture in signal_fixtures]
    if args.case in ('mappings', 'waits'):
        binaries.append((build / 'libshroot_guest_test_svc_mapping.so', 'bin/mapping'))
    if args.case == 'resources':
        binaries.append((build / 'libshroot_guest_resource_guest.so', 'bin/test'))
    service = build / 'libshroot_guest_service_runtime.so'
    if args.case == 'nested' and args.depth == 2:
        binaries.append((build / 'libshroot_guest_cooperative_guest.so', 'bin/probe'))
    if args.case == 'mappings' or (args.case == 'nested' and args.depth == 2):
        binaries.append((service, 'bin/service'))
    for name in (('run', 'supervisor', 'service', 'bootstrap') if args.depth > 1 else ()):
        binary = 'libshroot_guest_' + name + '.so'
        binaries.append((build / binary, 'runtime/' + binary))
    with tempfile.TemporaryDirectory(prefix='shroot-nested-') as directory:
        root = Path(directory)
        archive_fixture(build, root / 'rootfs.tar', binaries=binaries, timeout=args.wall_timeout(30))
        run(cli + ['rootfs', str(root / 'rootfs.tar'), str(root / 'image')])
        run(cli + ['create', str(root / 'image'), str(root / 'outer')])
        for level in range(1, args.depth):
            run(cli + ['create', str(root / 'image'), str(root / f'level-{level}')])

        def run_workload(modes):
            if args.case == 'resources':
                # Count only the innermost runtime. An accelerated outer
                # helper cannot establish execution of a Lazy guest case.
                command = launch(modes, stats_at={len(modes)-1} if modes[-1] == '1' else set())
                expected = ['lazy' if mode == '1' else 'base' for mode in modes]
                for case, marker, options in (
                    (('cold-open',), 'PASS cold open:', ()),
                    (('pid-namespace',), 'PASS guest PID namespaces:', ()),
                    (('mqueue',), 'PASS guest mqueue:', ()),
                    (('cgroup-bpf',), 'PASS guest cgroup BPF:', ()),
                    (('device-bind',), 'PASS guest device binds:', ()),
                    (('descriptor-metadata', 'routed', '/tmp'), 'PASS descriptor metadata: routed',
                     ('--network', 'routed')),
                ):
                    result = run(command + ['--user', '0:0', *options, '--', '/bin/test', *case], capture=True)
                    assert any(line.startswith(marker) for line in result.stdout.splitlines()), (modes, case)
                    admissions = fixture_records(result.stdout, 'SHROOT_ENTRY_ADMISSION ')
                    assert [(a['requestedMode'], a['admittedMode']) for a in admissions] == [
                        (mode, mode) for mode in expected], (modes, case, admissions)
                    if modes[-1] == '1':
                        records = fixture_records(result.stdout, 'SVC_RUNTIME_STATS ')
                        assert sum(row['completed'] for row in records) > 0, (modes, case, records)
                return
            innermost_lazy=modes[-1]=='1'
            command = launch(modes,stats_at={len(modes)-1} if innermost_lazy else None)
            if args.case == 'debugger':
                for scenario in scenarios:
                    env = entry_env if scenario in entry_cases else []
                    run(command + env + ['--', '/bin/debugger', *scenario.split(':')],
                        require_lazy=innermost_lazy)
                    if scenario == 'seize-stopped':
                        run(command + ['--user', '0:0', '--', '/bin/debugger', scenario, 'pid'],
                            require_lazy=innermost_lazy)
                    if scenario == 'pidfd-copy':
                        run(command + ['--', '/bin/watch', 'copy-received'], require_lazy=innermost_lazy)
            elif args.case in ('mappings', 'waits'):
                svc_cases(command + ['--', '/bin/mapping'], modes[-1], require_lazy=innermost_lazy)
                if args.case == 'waits':
                    return
                # The old leader exits while a sibling owns exec. Reporting its
                # counters must not block the exec that releases the old mm.
                output = run(launch(modes, stats_at={len(modes) - 1}) + [
                    '--', '/bin/mapping', 'filter-probe-exec-thread'], capture=True).stdout
                assert 'PASS SVC filter exec:' in output, output
                if modes[-1] == '1':
                    samples = fixture_records(output, 'SVC_RUNTIME_STATS ')
                    before, after = samples
                    assert before['pid'] == after['pid'] and before['completed'] > 0, output
                    assert before['filteredCompleted'] == 0 and after['filteredCompleted'] >= 1000, output
                for case in ('shm-remap', 'shm-inventory', 'shm-lock'):
                    run(command + ['--', '/bin/service', case])
                run_lock_launches(modes)
            elif args.case == 'signals':
                for fixture, cases in signal_fixtures.items():
                    for case in cases:
                        run(command + ['--', f'/bin/{fixture}', *case],
                            timeout=120 if case == ('--checkpoint-borrow',) else 60,
                            require_lazy=innermost_lazy)
                # Guest cancellation must work even when Android's inherited
                # native policy rejects syscall -1 outside the runtime.
                run(command + ['--', '/bin/signal_checkpoint', '--syscall-stop-restore'],
                    require_lazy=innermost_lazy)

        def launch(modes, *, stats_at=None, observer=False, driver=()):
            command = []
            for level, mode in enumerate(modes):
                if level:
                    command.append('--')
                if level + 1 == len(modes):
                    command.extend(driver)
                if level:
                    command += ['/runtime/libshroot_guest_run.so', '--store', f'/nested/level-{level}']
                else:
                    command += [*cli, 'exec', str(root / 'outer')]
                if args.diagnostics:
                    command += ['--diagnostics']
                if (args.statistics if stats_at is None else level in stats_at):
                    command += ['--statistics']
                if mode is not None:
                    command += ['--env', 'SHROOT_MACHINE_ENTRY=' + mode]
                if args.case == 'resources':
                    command += ['--env', 'SHROOT_TEST_REPORT_ENTRY=1']
                if level + 1 < len(modes) or (not level and observer):
                    if not level:
                        command += ['--user', f'{os.getuid()}:{os.getgid()}']
                    command += ['--bind-create', '/nested' if level else str(root), '/nested']
            return command

        def run_lock_launches(modes):
            # The lock resident outlives the publisher. Keep its parent runtime
            # alive for the independent launch that consumes and releases it.
            driver = ['/bin/service' if len(modes) > 1 else str(service), 'shm-lock-launches']
            run(launch(modes, driver=driver) + ['--', '/bin/service'])

        entries_to_test = args.entry or ('0', '1')
        for entry in entries_to_test:
            combinations = itertools.product(entries_to_test, repeat=args.depth-1)
            if args.case != 'nested':
                for entries in combinations:
                    run_workload((entry, *entries))
                continue

            def nested_command(entries, *, stats_at=None, inner_options=(), program='/bin/client-guest'):
                command = launch((entry, *entries), stats_at=stats_at, observer=True)
                if entries:
                    command += inner_options
                return command + ['--env', "LIBSHROOT_TEST=retained ' value", '--', program]

            if args.depth == 2 and entry == '0' and '1' in entries_to_test:
                result = run(nested_command([None], stats_at={1}) + ['priority-baseline'], capture=True)
                records = fixture_records(result.stdout, 'SVC_RUNTIME_STATS ')
                assert sum(row['completed'] for row in records) > 0, (
                    'No inner Lazy completions with an outer Base launch', records)
                check_identity_reads(run, nested_command)
            if args.depth == 2:
                run(launch([entry]) + ['--user', '0:0', '--', '/bin/probe', '--credential-changes'])
                case = nested_command([None]) + ['priority-denied']
                run([str(build / 'client-guest'), 'exec-deny-priority', *case])
                inner = case.index('/runtime/libshroot_guest_run.so')
                run([*case[:inner], '/bin/client-guest', 'exec-deny-priority', *case[inner:]])
            for entries in combinations:
                nested = nested_command(entries)
                if args.depth == 2:
                    run_lock_launches((entry, *entries))
                    run(nested + ['install-guest-policy'])
                    run(nested_command(entries, inner_options=['--user', '0:0'], program='/bin/probe')
                        + ['--credential-changes'])
                run(nested + ['exit42'], expected=42)
                run(nested + ['fork-exec', 'exit42'], expected=42)
                run(nested + ['fork-exec', "spaces ' ; $(false)"])


if __name__ == '__main__':
    main()
