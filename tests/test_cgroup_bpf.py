#!/usr/bin/env python3
"""Exercise logical cgroup BPF program and map lifetime in an installed guest."""
import argparse
from pathlib import Path

from resource_fixture import run_resource_fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    run_resource_fixture(parser, 'cgroup-bpf', 'PASS guest cgroup BPF:', pass_directory=True)


if __name__ == '__main__':
    main()
