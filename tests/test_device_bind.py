#!/usr/bin/env python3
"""Exercise bound device identities and access in an installed guest."""
import argparse
from pathlib import Path

from resource_fixture import run_resource_fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store')
    run_resource_fixture(parser, 'device-bind', 'PASS guest device binds:', pass_directory=True)


if __name__ == '__main__':
    main()
