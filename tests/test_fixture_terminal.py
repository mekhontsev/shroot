"""Give a native foreground control and the ordinary fixture runner the same private PTY."""
import argparse
import fcntl
import os
import subprocess
import sys
import termios

from fixture_executor import FixtureWatchdog
from test_nested_runtime import run_fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--observer', action='store_true')
    args = FixtureWatchdog.parse(parser)
    if args.observer:
        fcntl.ioctl(1, termios.TIOCSCTTY, 0)
        subprocess.run([args.binary, 'foreground'], check=True, stdin=subprocess.DEVNULL, timeout=args.wall_timeout(30))
        run_fixture([args.binary, 'isolated'], timeout=args.wall_timeout(30)).check_returncode()
        return
    master, slave = os.openpty()
    try:
        subprocess.run([sys.executable, __file__, *sys.argv[1:], '--observer'], check=True,
                       start_new_session=True, stdin=subprocess.DEVNULL, stdout=slave)
    finally:
        os.close(slave)
        os.close(master)


if __name__ == '__main__':
    main()
