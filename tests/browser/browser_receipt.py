"""Invoke the browser fixture and load the evidence for that exact launch."""
import json
from pathlib import Path
import subprocess
import sys


def run_browser(options):
    command = [sys.executable, str(Path(__file__).with_name('run.py')), *options]
    # EVENT_WAIT: the runner bounds the owned guest tree and its cleanup.
    result = subprocess.run(command, text=True, capture_output=True)
    print(result.stdout, end='', flush=True)
    print(result.stderr, end='', file=sys.stderr, flush=True)
    paths = [line.removeprefix('Report: ') for line in result.stdout.splitlines() if line.startswith('Report: ')]
    if len(paths) != 1:
        raise RuntimeError(f'Browser runner exited {result.returncode} with {len(paths)} reports')
    path = paths[0]
    report = json.loads(Path(path).read_text())
    if 'log' not in report:
        raise RuntimeError(f'Browser runner exited {result.returncode} without a workload log; see {path}')
    output = Path(report['log']).read_text(errors='replace')
    return result.returncode, path, report, output
