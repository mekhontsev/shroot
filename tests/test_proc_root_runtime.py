#!/usr/bin/env python3
"""Foreign process roots in stock Python under the selected Android identity."""
import argparse
from pathlib import Path
from fixture_executor import FixtureExecutor
from python_fixture import PythonScript
from test_oci_services import Suite


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    parser.add_argument('--entry', choices=('lazy', 'base'), default='lazy')
    FixtureExecutor.add_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.build, args.build, machine_entry=args.entry == 'lazy', executor=args.executor)
    target = '/tmp/md-proc-root-' + suite.report['id']
    base = suite.guest(args.store, '--user', '0:0')
    try:
        probe = PythonScript(suite, Path(__file__).with_name('test_proc_root_guest.py'), target)
        selectors = PythonScript(suite, Path(__file__).with_name('test_fd_selector_guest.py'), target,
                                 modules=('netlink_dump.py',))
        with suite.guest_directories(base, target, recursive=True):
            selectors.run(base, 'PASS descriptor selector order: proc watch',
                          'PASS descriptor selector order: watch proc', deadline=60)
            for wrapper in ([], ['/usr/bin/unshare', '--pid', '--fork', '--mount-proc']):
                probe.run(base, 'PASS foreign proc root: namespace, chroot, suffix',
                          wrapper=wrapper, flags=('-X', 'faulthandler'))
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
