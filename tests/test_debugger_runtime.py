#!/usr/bin/env python3
"""Matched debugger lifecycle and profiler workflows for Shroot and Termux PRoot."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile

from test_oci_services import Suite, add_machine_entry_argument, write_script
from fixture_executor import FixtureExecutor
from test_proot_debugger import run
from test_development_runtime import development_sources

TARGET = './md-debugger-tests'
DEBUGGER_SOURCE = 'tests/test_debugger_guest.c'
STRACE_DETACH = r'''
import selectors
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
socket_mode = len(sys.argv) > 1 and sys.argv[1] == '--socket'
temporary = tempfile.TemporaryDirectory(prefix='md-strace-detach-')
pair = socket.socketpair() if socket_mode else None
program = ['python3', '-u', '-c',
    'import socket; s=socket.socket(fileno=0); print("READY"); '
    'assert s.recv(1)==b"x"; print("PASS strace-target")'] if socket_mode else ['./md-debugger-tests', 'strace-target']
child = subprocess.Popen(program, stdin=pair[1] if pair else subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
if pair:
    pair[1].close()
tracer = None
try:
    assert child.stdout.readline().strip() == 'READY'
    tracer = subprocess.Popen(['strace', '-f', '-o', temporary.name+'/trace.log',
                               '-p', str(child.pid)], stderr=subprocess.PIPE)
    with selectors.DefaultSelector() as selector:
        selector.register(tracer.stderr, selectors.EVENT_READ)
        messages = b''
        deadline = time.monotonic() + 10
        # EVENT_WAIT: strace acknowledges attachment; expiry fails the workflow.
        while b'attached' not in messages:
            assert selector.select(max(0, deadline-time.monotonic())), messages
            data = tracer.stderr.read1(4096)
            assert data, messages
            messages += data
    print(messages.decode(), end='', flush=True)
    deadline = time.monotonic() + 10
    previous, since = None, time.monotonic()
    # Bounded observation: syscall 260 is ARM64 wait4, 73 is its interruptible
    # runtime carrier. Resident entry parks on FUTEX_WAIT with channel state 8
    # (MD_ENTRY_PARKED). Signal the waiting tracer, not its attachment setup.
    while True:
        current = Path('/proc/'+str(tracer.pid)+'/syscall').read_text().split()
        if current != previous:
            previous, since = current, time.monotonic()
        # Repeated identical observations exclude a transient attachment probe.
        parked = (len(current) >= 4 and current[0] == '98'
                  and int(current[2], 0) == 0 and int(current[3], 0) == 8)
        if current and (current[0] in ('260', '73') or parked) and time.monotonic()-since >= 0.05:
            break
        assert time.monotonic() < deadline, current
        time.sleep(0.001)
    tracer.send_signal(signal.SIGINT)
    # EVENT_WAIT: SIGINT must detach from idle tracees, without target activity.
    _, errors = tracer.communicate(timeout=10)
    print(errors.decode(), end='', flush=True)
    assert tracer.returncode in (0, -signal.SIGINT), tracer.returncode
    if pair:
        pair[0].sendall(b'x')
    output, _ = child.communicate(None if pair else 'x', timeout=10)
    assert child.returncode == 0 and 'PASS strace-target' in output.splitlines(), output
    print('PASS strace-detach' + ('-socket' if pair else ''))
finally:
    for process in (tracer, child):
        if process is not None:
            if process.poll() is None: process.kill()
            process.wait(timeout=10)
    if pair:
        pair[0].close()
    temporary.cleanup()
'''
GDB_ATTACH = r'''
import subprocess
import sys
target = sys.argv[1] if len(sys.argv) > 1 else 'gdb-target'
child = subprocess.Popen(['./md-debugger-tests', target],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    # EVENT_WAIT: target readiness and debugger completion; outer launch bounds failures.
    assert child.stdout.readline().strip() == 'READY'
    result = subprocess.run(['gdb', '--batch', '-nx',
        '-ex', 'set debuginfod enabled off',
        '-ex', 'attach '+str(child.pid), '-ex', 'echo MD_ATTACHED\\n',
        '-ex', 'python assert len(gdb.selected_inferior().threads()) == '
               + ('41' if target == 'gdb-thread-target' else '1') + '; print("MD_THREADS_OK")',
        '-ex', 'thread apply all bt 8', '-ex', 'echo MD_BACKTRACE\\n',
        '-ex', 'python assert int(gdb.parse_and_eval("magic_value")) == 42; print("MD_VALUE_OK")',
        '-ex', 'set var magic_value=43', '-ex', 'detach', '-ex', 'echo MD_DETACHED\\n'],
        capture_output=True, text=True, timeout=20)
    print(result.stdout, result.stderr)
    assert result.returncode == 0
    if target in ('gdb-poll-target', 'gdb-epoll-target', 'gdb-socket-target'):
        assert target.replace('-', '_') in result.stdout, result.stdout
        assert 'corrupt stack' not in result.stdout, result.stdout
    output, _ = child.communicate('x', timeout=10)
    assert child.returncode == 0 and 'PASS '+target in output.splitlines()
    assert {'MD_ATTACHED', 'MD_THREADS_OK', 'MD_BACKTRACE', 'MD_VALUE_OK', 'MD_DETACHED'} <= set(result.stdout.splitlines())
    suffix = {'gdb-thread-target': '-threads', 'gdb-poll-target': '-poll',
              'gdb-epoll-target': '-epoll', 'gdb-socket-target': '-socket'}.get(target, '')
    print('PASS gdb-attach' + suffix)
except subprocess.TimeoutExpired as error:
    print(error.stdout, error.stderr, flush=True)
    raise
finally:
    if child.poll() is None: child.kill()
    child.wait()
'''
LLDB = r'''
import subprocess
try:
    # EVENT_WAIT: LLDB completes the breakpoint/step/exit workflow; expiry fails it.
    result = subprocess.run(['lldb', '--batch', './md-debugger-step',
        '-o', 'settings set target.disable-aslr false',
        '-o', 'breakpoint set -n answer', '-o', 'run',
        '-o', 'frame variable input', '-o', 'next', '-o', 'frame variable result',
        '-o', 'continue'], capture_output=True, text=True, timeout=25)
except subprocess.TimeoutExpired as error:
    print(error.stdout, error.stderr, flush=True)
    raise
print(result.stdout, result.stderr)
assert result.returncode == 0
assert 'input = 41' in result.stdout and 'result = 42' in result.stdout
assert 'exited with status = 0' in result.stdout
print('PASS lldb')
'''
GDB_IO = r'''
import subprocess
import sys
target = sys.argv[1] if len(sys.argv) > 1 else 'gdb-io-target'
child = subprocess.Popen(['./md-debugger-tests', target],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
debugger = None
try:
    assert child.stdout.readline().strip() == 'READY'
    commands = ['gdb', '--batch', '-nx', '-ex', 'set debuginfod enabled off',
                '-ex', 'attach '+str(child.pid), '-ex', 'break io_marker',
                '-ex', 'echo MD_ATTACHED\\n']
    for iteration in range(16):
        commands += ['-ex', 'continue',
                     '-ex', 'python assert int(gdb.parse_and_eval("iteration")) == '+str(iteration),
                     '-ex', 'echo MD_IO_BREAK\\n']
    commands += ['-ex', 'detach', '-ex', 'echo MD_DETACHED\\n']
    debugger = subprocess.Popen(commands, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = []
    # EVENT_WAIT: attach acknowledgement releases target; outer timeout cancels failures.
    for line in debugger.stdout:
        print(line, end='', flush=True)
        output.append(line)
        if line.strip() == 'MD_ATTACHED':
            child.stdin.write('x'*16)
            child.stdin.flush()
    assert debugger.wait(timeout=10) == 0
    remaining, _ = child.communicate(timeout=10)
    print(remaining)
    assert child.returncode == 0 and 'PASS '+target in remaining.splitlines()
    output = ''.join(output)
    assert output.count('MD_IO_BREAK') == 16 and 'MD_DETACHED' in output
    assert 'Error while executing Python code' not in output
    print('PASS ' + ('gdb-active-waits' if target == 'gdb-wait-target' else 'gdb-active-io'))
finally:
    if debugger is not None:
        if debugger.poll() is None: debugger.kill()
        debugger.wait(timeout=10)
    if child.poll() is None: child.kill()
    child.wait(timeout=10)
'''
GDB_FORK = r'''
import ctypes
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
# A retired virtual source leaves the selector installed, as inherited from init.
# PRoot compares the same target lifecycle without Shroot's virtual source.
if '--selector' in sys.argv[1:]:
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    assert fd >= 0, ctypes.get_errno()
    with select.epoll() as queue:
        queue.register(fd, select.EPOLLIN | select.EPOLLERR)
    os.close(fd)
child = subprocess.Popen(['./md-debugger-tests', 'gdb-fork-target'],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
debugger = None
try:
    assert child.stdout.readline().strip() == 'READY'
    debugger = subprocess.Popen(['gdb', '--batch', '-nx',
        '-ex', 'set debuginfod enabled off', '-ex', 'attach '+str(child.pid),
        '-ex', 'python assert len(gdb.selected_inferior().threads()) == 41',
        '-ex', 'set var magic_value=43', '-ex', 'echo MD_ATTACHED\\n',
        '-ex', 'continue'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = []
    # EVENT_WAIT: attachment releases target; fixture alarm and launch bound failures.
    for line in debugger.stdout:
        print(line, end='', flush=True)
        output.append(line)
        if line.strip() == 'MD_ATTACHED':
            deadline = time.monotonic() + 5
            # Bounded observation: release only after GDB enters its idle native poll.
            while True:
                call = Path('/proc/'+str(debugger.pid)+'/syscall').read_text().split()
                if call and call[0] == '73' and int(call[2], 16):
                    status = Path('/proc/'+str(debugger.pid)+'/status').read_text()
                    mask = int(next(line.split()[1] for line in status.splitlines()
                                    if line.startswith('SigBlk:')), 16)
                    assert not mask & (1 << (signal.SIGCHLD-1)), hex(mask)
                    break
                assert time.monotonic() < deadline, call
                time.sleep(.001)
            child.stdin.write('x')
            child.stdin.flush()
    assert debugger.wait(timeout=10) == 0
    remaining, _ = child.communicate(timeout=10)
    print(remaining)
    assert child.returncode == 0 and 'PASS gdb-fork-target' in remaining.splitlines()
    output = ''.join(output)
    assert output.count('Detaching after fork') == 4 and 'exited normally' in output
    assert 'Error while executing Python code' not in output
    print('PASS gdb-attach-fork')
finally:
    for process in (debugger, child):
        if process is not None:
            if process.poll() is None: process.kill()
            process.wait(timeout=10)
'''
GDB_SHM = r'''
import subprocess
commands = ['gdb', '--batch', '-nx', './md-debugger-tests',
    '-ex', 'set debuginfod enabled off', '-ex', 'set args shm-target',
    '-ex', 'break shm_marker', '-ex', 'run']
for _ in range(4):
    commands += ['-ex', 'python assert len(gdb.selected_inferior().threads()) == 1',
                 '-ex', 'python assert int(gdb.parse_and_eval("*address")) == ord("S")',
                 '-ex', 'echo MD_SHM_BREAK\\n', '-ex', 'continue']
# EVENT_WAIT: four breakpoints and inferior completion; expiry is a failure.
try:
    result = subprocess.run(commands, capture_output=True, text=True, timeout=25)
except subprocess.TimeoutExpired as error:
    print(error.stdout, error.stderr, flush=True)
    raise
print(result.stdout, result.stderr)
assert result.returncode == 0 and result.stdout.count('MD_SHM_BREAK') == 4
assert 'PASS shm-target' in result.stdout.splitlines() and 'exited normally' in result.stdout
assert 'Error while executing Python code' not in result.stderr
assert '[New ' not in result.stdout
print('PASS gdb-shm')
'''
GDB_JIT = r'''
import subprocess
commands = ['gdb', '--batch', '-nx', './md-debugger-tests',
    '-ex', 'set debuginfod enabled off', '-ex', 'set args jit-target',
    '-ex', 'break jit_marker', '-ex', 'run']
for value in range(37, 41):
    commands += ['-ex', 'python assert len(gdb.selected_inferior().threads()) == 1',
                 '-ex', 'python assert int(gdb.parse_and_eval("value")) == '+str(value),
                 '-ex', 'python assert int(gdb.parse_and_eval("address[0]")) == '+str(0x52800000 | value << 5),
                 '-ex', 'echo MD_JIT_BREAK\\n', '-ex', 'continue']
# EVENT_WAIT: each executable view reaches its breakpoint; expiry fails the run.
try:
    result = subprocess.run(commands, capture_output=True, text=True, timeout=25)
except subprocess.TimeoutExpired as error:
    print(error.stdout, error.stderr, flush=True)
    raise
print(result.stdout, result.stderr)
assert result.returncode == 0 and result.stdout.count('MD_JIT_BREAK') == 4
assert 'PASS jit-target' in result.stdout.splitlines() and 'exited normally' in result.stdout
assert 'Error while executing Python code' not in result.stderr
assert '[New ' not in result.stdout
print('PASS gdb-jit')
'''


def traced_target(name, checks, forbidden, options=''):
    log = 'md-debugger-' + name + '.log'
    errors = 'md-debugger-' + name + '.err'
    # A negated command is exempt from sh -e. Only grep status 1 means no match.
    script = [f'strace -f -qq {options} -o {log} {TARGET} {name}-target 2>{errors}',
              f'cat {errors}', f'test ! -s {errors}']
    script.extend(f"""test "$(grep -c '{pattern}' {log})" = 4""" for pattern in checks)
    script += [f"""if grep -E '{forbidden}' {log}; then exit 1; else test "$?" -eq 1; fi""",
               'echo PASS strace-' + name]
    return 'strace-' + name, ['/bin/sh', '-ec', '\n'.join(script)]


def commands(*, proot=False):
    cases = [(name, [TARGET, name]) for name in (
        'attach', 'seize', 'seize-stopped', 'trace-exit', 'syscall', 'syscall-edit-close', 'exec',
        'syscall-exec', 'syscall-signal', 'credential-transition', 'mixed', 'wait-signal', 'syscall-info',
        'seccomp-trace', 'syscall-emulation', 'seccomp-interrupt', 'signal-wait-interrupt', 'pidfd-copy',
        'pidfd-types', 'proc-fd', 'proc-thread', 'service-gates', 'pending-peek', 'kill-stopped',
        'owner-exit', 'exitkill', 'exitkill-terminal', 'thread-exec', 'syscall-thread-exec',
        'clone-untraced', 'shared-files-debugger', 'self-dump-threads', 'self-dump-io', 'perf-event')]
    cases += [('filtered-' + name, [TARGET, 'filtered-' + name])
              for name in ('exec', 'syscall-exec', 'thread-exec', 'syscall-thread-exec')]
    cases.append(('strace-detach', ['python3', '-c', STRACE_DETACH]))
    cases.append(('strace-detach-socket', ['python3', '-c', STRACE_DETACH, '--socket']))
    cases.append(('gdb-attach', ['python3', '-c', GDB_ATTACH]))
    cases.append(('gdb-attach-threads', ['python3', '-c', GDB_ATTACH, 'gdb-thread-target']))
    cases.append(('gdb-attach-poll', ['python3', '-c', GDB_ATTACH, 'gdb-poll-target']))
    cases.append(('gdb-attach-epoll', ['python3', '-c', GDB_ATTACH, 'gdb-epoll-target']))
    cases.append(('gdb-attach-socket', ['python3', '-c', GDB_ATTACH, 'gdb-socket-target']))
    cases.append(('gdb-active-io', ['python3', '-c', GDB_IO]))
    cases.append(('gdb-active-waits', ['python3', '-c', GDB_IO, 'gdb-wait-target']))
    cases.append(('gdb-attach-fork', ['python3', '-c', GDB_FORK, *([] if proot else ['--selector'])]))
    cases.append(('gdb-shm', ['python3', '-c', GDB_SHM]))
    cases.append(('gdb-jit', ['python3', '-c', GDB_JIT]))
    cases.append(('lldb', ['python3', '-c', LLDB]))
    cases.append(('gdbserver', ['gdb', '--batch', '-nx', '-x', 'md-gdbserver.commands']))
    cases.append(('gprof', ['/bin/sh', '-ec',
        'crt=$(gcc -print-file-name=gcrt1.o)\n'
        'if [ "$crt" = gcrt1.o ] || [ ! -f "$crt" ]; then\n'
        '  echo "UNAVAILABLE gprof: compiler does not supply gcrt1.o"; exit 0\nfi\n'
        'gcc -pg -O0 -g md-debugger-step.c -o md-debugger-profile\n'
        './md-debugger-profile\ntest -s gmon.out\n'
        'gprof ./md-debugger-profile gmon.out >md-gprof.out\ngrep answer md-gprof.out\necho PASS gprof']))
    cases.append(('callgrind', ['/bin/sh', '-ec',
        'valgrind --tool=callgrind --callgrind-out-file=md-callgrind.out ./md-debugger-step\n'
        'grep "fn=.*answer" md-callgrind.out\n'
        'grep -E "summary: [1-9]" md-callgrind.out\necho PASS callgrind']))
    cases.append(('strace', ['/bin/sh', '-ec',
        "strace -f -qq -o md-debugger-strace.log /bin/sh -ec 'cat /etc/passwd >/dev/null; test -r /etc/passwd' 2>md-debugger-strace.err\n"
        "cat md-debugger-strace.err\n"
        "test ! -s md-debugger-strace.err\n"
        "grep -E 'openat\\(AT_FDCWD, \"/etc/passwd\", O_RDONLY(\\|O_LARGEFILE)?\\)' md-debugger-strace.log\n"
        "grep 'execve(' md-debugger-strace.log\n"
        "grep -E 'clone3?\\(' md-debugger-strace.log\necho PASS strace"]))
    cases.append(traced_target('shm', ('shmat(', 'shmdt('), r'clone3?\(|close_range\(0,'))
    cases.append(traced_target('jit', ('mprotect(.*PROT_READ|PROT_EXEC) *= 0',),
                               r'mremap\(|clone3?\(|= -1', '-e trace=mprotect,mremap,clone,clone3'))
    return cases


def outcome(name, output):
    lines = output.splitlines()
    if name == 'perf-event' and any(line.startswith('UNAVAILABLE perf-event errno=') for line in lines):
        return {'passed': None, 'status': 'unavailable'}
    if name == 'gprof' and 'UNAVAILABLE gprof: compiler does not supply gcrt1.o' in lines:
        return {'passed': None, 'status': 'unavailable', 'reason': 'toolchain lacks gcrt1.o'}
    passed = 'PASS '+name in lines
    return {'passed': passed, 'status': 'passed' if passed else 'failed'}


def debugger_sources():
    # Keep quoted includes relative to the C file in both guest workspaces.
    root = Path(__file__).resolve().parents[1]
    return {name: (root / name).read_text() for name in (
        DEBUGGER_SOURCE, 'tests/test_seized_child.h', 'tests/test_watch_record.h',
        'tests/test_wait_signal.h',
        'tests/trace_stop_diagnostic.h',
        'src/process_owner.h', 'src/signal_abi.h')}


def preparation(cases, fixture, server):
    """Files, executables and builds relative to either executor's private workspace."""
    names = {name for name, _ in cases}
    files, binaries, builds = {}, {}, []
    if names - {'strace', 'strace-detach-socket', 'gdbserver', 'gprof', 'callgrind', 'lldb'}:
        if fixture:
            binaries['md-debugger-tests'] = fixture
        else:
            files.update(debugger_sources())
            builds.append(['gcc', '-O0', '-g', '-pthread', DEBUGGER_SOURCE, '-o', TARGET])
    if names & {'gdbserver', 'gprof', 'callgrind', 'lldb'}:
        sources = development_sources()
        files['md-debugger-step.c'] = sources['/tmp/md-debug.c']
        if names & {'gdbserver', 'callgrind', 'lldb'}:
            builds.append(['gcc', '-O0', '-g', 'md-debugger-step.c', '-o', 'md-debugger-step'])
        if 'gdbserver' in names:
            if server:
                binaries['md-gdbserver'] = server
            program = './md-gdbserver' if server else 'gdbserver'
            remote = sources['/tmp/md-gdb.commands'].replace('/tmp/md-debug', './md-debugger-step')
            remote = remote.replace('run\n', f'target remote | {program} --once --no-startup-with-shell '
                                    '--no-disable-randomization - ./md-debugger-step\ncontinue\n')
            files['md-gdbserver.commands'] = remote + 'echo PASS gdbserver\\n\n'
    return files, binaries, builds


def record_fixture(report, name, source, digest):
    report.setdefault('fixtures', {})[name] = digest
    if name == 'md-gdbserver':
        report['gdbserverBinary'] = {'path': str(source), 'sha256': digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument('--proot')
    backend.add_argument('--instance')
    parser.add_argument('--build', type=Path)
    parser.add_argument('--fixture', type=Path, help='Use a prebuilt test_debugger_guest instead of compiling it with guest GCC')
    parser.add_argument('--case', action='append', choices=[name for name, _ in commands()])
    parser.add_argument('--diagnostics', action='store_true')
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    parser.add_argument('--pid-namespace', action='store_true')
    parser.add_argument('--gdbserver-binary', type=Path,
                        help='Optional standalone guest binary; never replaces the installed package')
    args = parser.parse_args()
    if args.proot and (args.build or args.diagnostics or args.pid_namespace or args.machine_entry is not None
                      or args.executor == 'app'):
        parser.error('runtime and namespace options apply only to Shroot')
    args.output.mkdir(parents=True, exist_ok=True)
    cases = [(n, a) for n, a in commands(proot=bool(args.proot)) if not args.case or n in args.case]
    assert cases
    files, binaries, builds = preparation(cases, args.fixture, args.gdbserver_binary)
    if args.proot:
        env = os.environ.copy()
        env['LC_ALL'] = 'C'
        report = {'uid': os.getuid(), 'kernel': os.uname().release, 'cases': []}
        with tempfile.TemporaryDirectory(prefix='md-debugger-') as temporary:
            for name, text in files.items():
                path = Path(temporary, name)
                path.parent.mkdir(exist_ok=True)
                path.write_text(text)
            prefix = ['proot-distro', 'login', '--isolated', '--work-dir', '/tmp', '--bind', temporary + ':/tmp']
            for name, path in binaries.items():
                staged = Path(temporary, name)
                shutil.copyfile(path, staged)
                staged.chmod(0o755)
                with staged.open('rb') as binary:
                    record_fixture(report, name, path, hashlib.file_digest(binary, 'sha256').hexdigest())
            prefix += [args.proot, '--']
            for build in builds:
                setup = run(prefix + build, env, 30)
                assert not setup['timedOut'] and setup['exitCode'] == 0, setup
            for name, argv in cases:
                result = run(prefix + argv, env, 35)
                result.update(name=name, **(outcome(name, result['output']) if not result['timedOut'] and result['exitCode'] == 0
                                           else {'passed': False, 'status': 'failed'}))
                report['cases'].append(result)
                print(name, result, flush=True)
        report['passed'] = all(c['passed'] is not False for c in report['cases'])
        (args.output / 'proot.json').write_text(json.dumps(report, indent=2)+'\n')
    else:
        suite = Suite(args.output, args.build, machine_entry=args.machine_entry, executor=args.executor)
        try:
            directory = '/tmp/md-debugger-' + suite.report['id']
            prefix = suite.run(args.instance, '--entrypoint', '')
            with suite.guest_directories(prefix, directory, mode=0o700, recursive=True):
                if DEBUGGER_SOURCE in files:
                    suite.command([*prefix, '--cwd', directory, '--', 'mkdir', 'tests', 'src'])
                for name, text in files.items():
                    write_script(suite, args.instance, directory + '/' + name, text)
                for build in builds:
                    suite.command([*prefix, '--cwd', directory, '--', *build])
                options = ['--cwd', directory, '--env', 'LC_ALL=C', '--env', 'TMPDIR=' + directory]
                if args.diagnostics:
                    options.append('--diagnostics')
                for name, path in binaries.items():
                    staged = suite.base + '/' + name
                    digest = suite.stage_binary(path, staged, '755')
                    record_fixture(suite.report, name, path, digest)
                    options.extend(['--bind-ro-create', staged, directory + '/' + name])
                for name, argv in cases:
                    with suite.case(name) as case:
                        if args.pid_namespace:
                            command = suite.guest(args.instance, *options, '--user', '0:0',
                                                  '--', '/bin/sh', '-c', 'exec "$@"', 'debugger-test',
                                                  'unshare', '--mount', '--pid', '--fork', '--mount-proc', *argv)
                        else:
                            user = ['--user', '0:0'] if name == 'credential-transition' else []
                            command = [*prefix, *options, *user, '--', *argv]
                        output = suite.command(command, timeout=35)
                        result = outcome(name, output)
                        assert result['passed'] is not False, output
                        if result['passed'] is None:
                            case.update(result)
                    case['status'] = {False: 'failed', True: 'passed', None: 'unavailable'}[case['passed']]
            suite.report['passed'] = all(c['passed'] is not False for c in suite.report['cases'])
        finally:
            suite.finish_scratch()
        report = suite.report
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
