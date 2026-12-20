#!/usr/bin/env python3
"""Prepare a minimal official Astra ARM64 userspace fixture, not an installed OS.

Repository trust is HTTPS plus Release -> Packages -> archive SHA256, not a
pinned signing key. No maintainer scripts run and no host files are extracted.
"""
import argparse
import email.parser
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from image_fixture_io import copy_hashed, file_sha256, new_tree
from rootfs_oci_fixture import write_layout


BASE = 'https://dl.astralinux.ru/astra/stable/4.7_arm/repository-main/'
SUITE = '4.7_arm'
PACKAGES = ('base-files', 'libc6', 'libc-bin', 'libgcc1', 'libtinfo6', 'libacl1',
            'libattr1', 'libselinux1', 'libpcre3', 'libgmp10', 'libpcre2-8-0',
            'liblzma5', 'libbz2-1.0', 'zlib1g', 'bash', 'dash', 'coreutils',
            'sed', 'grep', 'findutils', 'diffutils', 'gzip', 'tar', 'xz-utils')


def package_records(lines):
    parser = email.parser.Parser()
    block = []
    for line in lines:
        if line.strip():
            block.append(line)
        elif block:
            yield parser.parsestr(''.join(block))
            block.clear()
    if block:
        yield parser.parsestr(''.join(block))


def choose_packages(lines):
    selected = {}
    for record in package_records(lines):
        name = record['Package']
        if name not in PACKAGES or record['Architecture'] not in ('arm64', 'all'):
            continue
        if name in selected:
            # Compare epochs and Debian revisions, not lexical version strings.
            status = subprocess.run(['dpkg', '--compare-versions', record['Version'],
                                     'gt', selected[name]['Version']])
            if status.returncode == 1:
                continue
            status.check_returncode()
        selected[name] = record
    missing = set(PACKAGES) - selected.keys()
    if missing:
        raise ValueError(f'Missing ARM64 packages: {sorted(missing)}')
    return selected


def verified_copy(relative, target, size, expected, cache=None):
    if relative.startswith('/') or '..' in relative.split('/') or ':' in relative:
        raise ValueError('repository-relative path required')
    cached = cache / Path(relative).name if cache else None
    source = (cached.open('rb') if cached and cached.is_file()
              else urllib.request.urlopen(BASE + relative, timeout=90))
    with source:
        digest, count = copy_hashed(source, target, limit=size)
    if count != size or digest != expected:
        raise ValueError(f'{relative}: size or SHA256 mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--cache', type=Path)
    args = parser.parse_args()
    with new_tree(args.output) as output:
        prepare(output, args.cache)


def prepare(output, cache):
    with urllib.request.urlopen(BASE + f'dists/{SUITE}/Release', timeout=90) as response:
        release = response.read()
    release_record = email.parser.Parser().parsestr(release.decode())
    index_name = 'main/binary-arm64/Packages.gz'
    entries = [line.split() for line in release_record['SHA256'].splitlines() if line.strip()]
    (expected, size, _), = [entry for entry in entries if entry[2] == index_name]
    with tempfile.TemporaryFile(dir=output) as compressed:
        verified_copy(f'dists/{SUITE}/{index_name}', compressed, int(size), expected)
        compressed.seek(0)
        with gzip.open(compressed, 'rt', encoding='utf-8') as lines:
            index = choose_packages(lines)
    report = {'repository': BASE, 'suite': SUITE, 'architecture': 'arm64',
              'trust': 'HTTPS; unsigned Release -> Packages -> deb SHA256 chain',
              'releaseSha256': hashlib.sha256(release).hexdigest(), 'indexSha256': expected,
              'packages': [], 'installedDistribution': False}
    archives = []
    for name in PACKAGES:
        record = index[name]
        package = output / Path(record['Filename']).name
        with package.open('xb') as target:
            verified_copy(record['Filename'], target, int(record['Size']), record['SHA256'], cache)
        archive = output / (name + '.tar.gz')
        command = ['dpkg-deb', '--fsys-tarfile', str(package)]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as unpack:
            with unpack.stdout, gzip.GzipFile(archive, 'xb', mtime=0) as layer:
                shutil.copyfileobj(unpack.stdout, layer)
        if unpack.returncode:
            raise subprocess.CalledProcessError(unpack.returncode, command)
        archives.append(archive)
        report['packages'].append({'name': name, 'version': record['Version'],
                                  'file': record['Filename'], 'sha256': record['SHA256']})
        print(name, record['Version'], flush=True)
    archive = output / 'fixture.tar.gz'
    archives.append(archive)
    with gzip.GzipFile(archive, 'xb', mtime=0) as compressed, tarfile.open(fileobj=compressed, mode='w') as layer:
        for name, mode in (('tmp', 0o1777), ('proc', 0o755), ('dev', 0o755),
                           ('root', 0o700), ('etc', 0o755)):
            member = tarfile.TarInfo(name)
            member.type, member.mode = tarfile.DIRTYPE, mode
            layer.addfile(member)
        member = tarfile.TarInfo('bin/sh')
        member.type, member.linkname, member.mode = tarfile.SYMTYPE, 'dash', 0o777
        layer.addfile(member)
        for name, text in {'etc/passwd': 'root:x:0:0:root:/root:/bin/bash\n',
                           'etc/group': 'root:x:0:\n'}.items():
            data = text.encode()
            member = tarfile.TarInfo(name)
            member.mode, member.size = 0o644, len(data)
            layer.addfile(member, io.BytesIO(data))
    report['archives'] = {p.name: file_sha256(p) for p in archives}
    (output / 'manifest.json').write_text(json.dumps(report, indent=2) + '\n')
    write_layout(archives, output / 'layered-layout')


if __name__ == '__main__':
    main()
