#!/usr/bin/env python3
"""Service contracts across launches in two independent disposable stores."""
import argparse
from contextlib import ExitStack
import uuid
from pathlib import Path
from test_oci_services import Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('store', nargs='?')
    parser.add_argument('other_store', nargs='?')
    parser.add_argument('--layout', type=Path)
    parser.add_argument('--installed', action='store_true')
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    if bool(args.layout) == bool(args.store or args.other_store) or (args.store and not args.other_store):
        parser.error('choose --layout or two prepared stores')
    suite = Suite(args.build, None if args.installed else args.build, machine_entry=args.machine_entry)
    try:
        with ExitStack() as mounts:
            if args.layout:
                args.store = suite.prepare('contracts', args.layout)
                args.other_store = suite.base + '/contracts/other'
                suite.command(suite.image_command('create', suite.base + '/contracts/image', args.other_store))
            directory = suite.base + '/fixtures'
            suite.command(['mkdir', directory])
            fixture = 'libshroot_guest_service_runtime.so'
            for name in (fixture, 'libshroot_guest_test_credentials.so'):
                suite.stage_binary(args.build / name, directory + '/' + name)
            suite.command([directory + '/libshroot_guest_test_credentials.so', suite.base + '/unit-store'])

            target = '/fixture'
            binding = '--bind-ro-create' if args.layout else '--bind-ro'
            if not args.layout:
                for store in (args.store, args.other_store):
                    mounts.enter_context(suite.guest_directories(suite.guest(store, '--user', '0:0'), target))

            def run(store, *argv, options=()):
                return suite.command(suite.guest(store, '--user', '0:0', '--deadline-seconds', '90',
                    *options, binding, directory, target, '--', target + '/' + fixture, *argv))

            run(args.store, 'all')
            for hostname in ('first.example', 'second.example'):
                run(args.store, 'hostname', hostname, options=('--hostname', hostname))
            key = str(1 + (uuid.uuid4().int % 0x7ffffffe))
            run(args.store, 'publish', key)
            run(args.other_store, 'absent', key)
            run(args.store, 'consume', key)
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
