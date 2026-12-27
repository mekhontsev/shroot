"""Continue a serial CTest selection across disposable QEMU boots."""
import json
import re
import subprocess
import time

START_LINE = re.compile(r'\s*Start\s+\d+: (\S+)\s*')
RESULT_LINE = re.compile(r'\s*\d+/\d+ Test\s+#\d+: (\S+) \.+\s*(.*?)\s+[\d.]+ sec\s*')
PROGRESS_LINE = re.compile(r'\d+: (?:RUN|PASS)(?:\s|$)')


def run_vm_case_watchdog(command, serial, timeout, case_timeout, report):
    started = time.monotonic()
    active = None
    active_since = 0.0
    offset = 0
    pending = b''
    with serial.open('wb') as output, subprocess.Popen(command, stdin=subprocess.DEVNULL,
            stdout=output, stderr=subprocess.STDOUT) as process:
        try:
            while True:
                try:
                    status = process.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    status = None
                with serial.open('rb') as source:
                    source.seek(offset)
                    chunk = source.read()
                    offset += len(chunk)
                pending += chunk
                *lines, pending = pending.split(b'\n')
                for raw in lines:
                    line = raw.decode(errors='replace')
                    match = START_LINE.fullmatch(line)
                    if match:
                        active, active_since = match[1], time.monotonic()
                    elif active and PROGRESS_LINE.match(line):
                        active_since = time.monotonic()
                    match = RESULT_LINE.fullmatch(line)
                    if match and match[1] == active:
                        active = None
                if status is not None:
                    return status
                if active and time.monotonic() - active_since >= case_timeout:
                    report['caseWatchdog'] = {'test': active, 'seconds': case_timeout}
                    raise subprocess.TimeoutExpired(command, case_timeout)
                if time.monotonic() - started >= timeout:
                    report['watchdogSeconds'] = timeout
                    raise subprocess.TimeoutExpired(command, timeout)
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait()
            raise


def select_tests(build, pattern):
    output = subprocess.check_output(['ctest', '--test-dir', str(build), '-LE', 'benchmark',
                                      '-R', pattern, '--show-only=json-v1'])
    names = [test['name'] for test in json.loads(output)['tests']]
    if not names or len(names) != len(set(names)):
        raise ValueError('Expected a nonempty CTest selection with unique names')
    return names


def observed_tests(serial, names):
    # CTest flushes Start before launching a test. Its final XML/JSON report
    # is not available if the VM dies. Never infer progress from test numbers.
    started = []
    completed = {}
    expected = set(names)
    for line in serial.splitlines():
        start = START_LINE.fullmatch(line)
        if start:
            name = start[1]
            if name not in expected or name in started or len(started) != len(completed):
                raise RuntimeError('Ambiguous CTest start: ' + line)
            started.append(name)
        result = RESULT_LINE.fullmatch(line)
        if result:
            if not started or result[1] != started[-1] or result[1] in completed:
                raise RuntimeError('Unexpected CTest result: ' + line)
            completed[result[1]] = result[2]
    if len(started) > len(completed):
        completed[started[-1]] = 'Interrupted'
    return completed


def run_suite(build, pattern, work, boot):
    pending = select_tests(build, pattern)
    report = dict(passed=False, results={}, pending=pending, boots=[])
    try:
        while pending:
            path = work / f"boot-{len(report['boots']) + 1}"
            path.mkdir()
            report['boots'].append(path.name)
            selection = '^(' + '|'.join(map(re.escape, pending)) + ')$'
            command = ['/usr/bin/ctest', '--test-dir', str(build), '-j', '1',
                       '--no-tests=error', '--verbose', '-R', selection]
            try:
                boot(path, command)
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                failure = error
            else:
                failure = None
            serial = path / 'serial.log'
            if not serial.is_file():
                if failure is not None:
                    raise failure
                raise RuntimeError(f'VM completed without a serial log in {path}')
            results = observed_tests(serial.read_text(errors='replace'), pending)
            report['results'].update(results)
            pending = report['pending'] = [name for name in pending if name not in results]
            if failure is None:
                if pending or any(value != 'Passed' for value in results.values()):
                    raise RuntimeError(f'Incomplete or inconsistent CTest results in {path}')
                break
            if not results or not pending or 'Interrupted' not in results.values():
                raise failure
            print(f'Interrupted {next(reversed(results))}; continuing {len(pending)} tests in a fresh VM',
                  flush=True)
        if len(report['boots']) != 1:
            raise RuntimeError(f'CTest suite had interrupted tests; see {work}')
        report['passed'] = True
    finally:
        summary = work / 'suite.json'
        summary.write_text(json.dumps(report, indent=2) + '\n')
        print('Suite:', summary, flush=True)
