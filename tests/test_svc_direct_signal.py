#!/usr/bin/env python3
"""Deterministic signals at every executed SVC-only gate instruction."""
import argparse
from pathlib import Path
from fixture_executor import FixtureExecutor
from test_oci_services import Suite


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    suite = Suite(Path('build/svc-direct-signals'), native_only=True, executor=args.executor)
    try:
        binary = suite.base + '/signals'
        suite.report['signalHash'] = suite.stage_binary(args.build / 'libshroot_guest_test_svc_direct_signal.so', binary)
        output = suite.command([binary], timeout=250)
        assert 'PASS SVC arbitrary boundary:' in output
        assert output.count('SVC_SIGNAL_PATH ') == 8
        output = suite.command([binary, '--mmap-guard'], timeout=60)
        assert 'PASS mmap argument guard:' in output
        for control in ('--unsafe-context', '--unsafe-checkpoint'):
            output = suite.command([binary, control], timeout=20)
            assert 'PASS negative signal control:' in output
        output = suite.command([binary, '--queued'], timeout=30)
        assert output.count('PASS queued RT:') == 8
        output = suite.command([binary, '--queued-unsafe'], timeout=20)
        assert 'PASS negative queued RT:' in output
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
