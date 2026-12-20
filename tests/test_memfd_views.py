#!/usr/bin/env python3
"""Run the native memfd view workload in an explicitly selected guest store."""
import argparse
from pathlib import Path

from resource_fixture import run_resource_fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--store', required=True)
    run_resource_fixture(parser, 'memfd-views', 'PASS live readonly memfd:', output=Path('build/memfd-view-results'))


if __name__ == '__main__':
    main()
