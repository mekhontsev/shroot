"""Give a native foreground control and the ordinary fixture runner the same private PTY."""
import fcntl
import os
import subprocess
import sys
import termios

from test_nested_runtime import run_fixture


def main():
    binary = sys.argv[1]
    if sys.argv[2:] == ['--observer']:
        fcntl.ioctl(1, termios.TIOCSCTTY, 0)
        subprocess.run([binary, 'foreground'], check=True, stdin=subprocess.DEVNULL, timeout=30)
        run_fixture([binary, 'isolated'], timeout=30).check_returncode()
        return
    master, slave = os.openpty()
    try:
        subprocess.run([sys.executable, __file__, binary, '--observer'], check=True,
                       start_new_session=True, stdin=subprocess.DEVNULL, stdout=slave)
    finally:
        os.close(slave)
        os.close(master)


if __name__ == '__main__':
    main()
