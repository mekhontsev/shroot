#!/usr/bin/env python3
"""Classic socket filters on guest netlink queues, including OFD sharing."""
import argparse
from pathlib import Path

from resource_fixture import run_resource_fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    run_resource_fixture(parser, 'netlink-filter', 'PASS netlink BPF:', options=('--network', 'bridge'), deadline=60)


if __name__ == '__main__':
    main()
