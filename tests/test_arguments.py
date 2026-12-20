#!/usr/bin/env python3
"""Long exec vectors, proc images and mkinitcpio-style file batches in a disposable store."""
import argparse
from pathlib import Path
from fixture_executor import FixtureExecutor
from test_oci_services import Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--store', required=True)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--fixtures', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=Path('build/argument-results'))
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    suite = Suite(args.output, args.build, machine_entry=args.machine_entry, executor=args.executor)
    suite.report['store'] = args.store
    target = '/tmp/md-arguments-' + suite.report['id']
    base = suite.guest(args.store, '--user', '0:0')
    try:
        source = args.fixtures / 'md-arguments-fixture'
        suite.report['fixtureHash'] = suite.stage_binary(source, suite.base + '/' + source.name)
        program = target + '/' + source.name
        with suite.guest_directories(base, target):
            mount = ['--bind-ro', suite.base, target, '--']
            prefix = base + mount
            suite.command(prefix + [program], timeout=120)
            image = suite.image_command('exec', args.store, *suite.entry_options, '--user', 'root', *mount)
            vector = [program, 'vector', *(f'argument-{i}' for i in range(4096))]
            for launch in (prefix, image):
                result = suite.command(launch + vector)
                assert 'PASS 4096 ordered launch arguments' in result, result
            suite.command(prefix + ['/bin/bash', '-ec', r'''
work=$(mktemp -d /tmp/md-arguments-files.XXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/source" "$work/early"
cd "$work/source"
files=()
for ((i=0;i<4096;i++)); do
    name="file-$i.zst"
    printf 'file %d\n' "$i" > "$name"
    files+=("$name")
done
cp -flt "$work/early" --parents "${files[@]}"
rm -f "${files[@]}"
"$1" batch
''', 'batch', program], timeout=180)
        suite.report['passed'] = True
    finally:
        suite.finish_scratch()


if __name__ == '__main__':
    main()
