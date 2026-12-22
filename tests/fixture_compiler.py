"""Build C probes against the guest libc, either in the guest or with its SDK."""
from pathlib import Path
import subprocess

from fixture_executor import guest_tool


def guest_compiler(suite, prefix):
    def compile_guest(kind, *flags):
        pie = ['-fPIE', '-pie'] if kind == 'guest_pie' else []
        suite.command(guest_tool(prefix, 'cc', '-std=c17', '-O2', '-Wall', '-Wextra',
                                 '-Werror', '-UNDEBUG', *pie, *flags))
    return compile_guest


def glibc_compiler(sysroot):
    def compile_guest(kind, *flags):
        subprocess.run(['sh', '-ec', '. "$1"\nguest_sdk glibc "$2"\nshift 2\n"$@"',
                        'fixture', Path(__file__).with_name('guest-compiler.sh'), sysroot,
                        kind, '-UNDEBUG', *flags], check=True)
    return compile_guest
