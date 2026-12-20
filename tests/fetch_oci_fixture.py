#!/usr/bin/env python3
"""Fetch a public registry ARM64 image as an OCI layout for runtime fixtures.

Development input only, not an APK registry client. Retains original verified
descriptors and compressed blobs; it neither extracts files nor executes code.
"""
import argparse
import json
from pathlib import Path
import re
import tempfile
import urllib.parse
import urllib.request
from image_fixture_io import copy_hashed, file_sha256

ACCEPT = ', '.join(('application/vnd.oci.image.index.v1+json',
                    'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.oci.image.manifest.v1+json',
                    'application/vnd.docker.distribution.manifest.v2+json'))
MAX_BYTES = 256 * 1024 * 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository', help='For example library/alpine')
    parser.add_argument('reference', help='Explicit tag or sha256 digest')
    parser.add_argument('destination', type=Path)
    parser.add_argument('--registry', default='registry-1.docker.io',
                        choices=('registry-1.docker.io', 'mcr.microsoft.com', 'quay.io',
                                 'registry.fedoraproject.org'))
    parser.add_argument('--resume', action='store_true', help='Reuse only size/digest-verified downloaded blobs')
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=args.resume)
    with tempfile.TemporaryDirectory(dir=args.destination, prefix='.fetch-') as name:
        fetch(args, Path(name))


def fetch(args, staging):
    blobs = args.destination / 'blobs/sha256'
    blobs.mkdir(parents=True, exist_ok=args.resume)
    query = urllib.parse.urlencode({'service': 'registry.docker.io',
                                   'scope': f'repository:{args.repository}:pull'})
    headers = {'Accept': ACCEPT}
    if args.registry == 'registry-1.docker.io':
        with urllib.request.urlopen('https://auth.docker.io/token?' + query, timeout=60) as response:
            headers['Authorization'] = 'Bearer ' + json.load(response)['token']
    base = 'https://' + args.registry + '/v2/' + args.repository

    def get(path, descriptor=None, *, expected=None):
        limit = MAX_BYTES
        if descriptor is not None:
            expected = descriptor['digest']
            limit = descriptor['size']
            if type(limit) is not int or not 0 <= limit <= MAX_BYTES:
                raise ValueError(f'Invalid blob size: {limit}')
        if expected is not None and not re.fullmatch('sha256:[0-9a-f]{64}', expected):
            raise ValueError(f'Invalid digest: {expected}')
        if descriptor is not None and args.resume:
            cached = blobs / expected[7:]
            if (not cached.is_symlink() and cached.is_file() and cached.stat().st_size == limit
                    and file_sha256(cached) == cached.name):
                return cached, descriptor
        print('Fetching ' + path, flush=True)
        request = urllib.request.Request(base + path, headers=headers)
        staged = staging / 'blob'
        with urllib.request.urlopen(request, timeout=120) as response, staged.open('wb') as output:
            digest, size = copy_hashed(response, output, limit=limit)
            media = response.headers.get_content_type()
        if expected is not None and expected != 'sha256:' + digest:
            raise ValueError(f'{path}: expected digest {expected}, received sha256:{digest}')
        if descriptor is not None and size != limit:
            raise ValueError(f'{path}: expected {limit} bytes, received {size}')
        blob = staged.replace(blobs / digest)
        return blob, {'mediaType': media, 'digest': 'sha256:' + digest, 'size': size}

    pinned = args.reference if ':' in args.reference else None
    raw, selected = get('/manifests/' + args.reference, expected=pinned)
    manifest = json.loads(raw.read_bytes())
    if 'manifests' in manifest:
        matches = [entry for entry in manifest['manifests']
                   if entry.get('platform', {}).get('os') == 'linux'
                   and entry['platform'].get('architecture') == 'arm64'
                   and entry['platform'].get('variant', 'v8') == 'v8']
        if len(matches) != 1:
            raise ValueError(f'Expected one Linux ARM64 manifest, got {len(matches)}')
        selected = matches[0]
        raw, _ = get('/manifests/' + selected['digest'], selected)
        manifest = json.loads(raw.read_bytes())
    for descriptor in [manifest['config'], *manifest['layers']]:
        get('/blobs/' + descriptor['digest'], descriptor)
    selected.setdefault('annotations', {})['org.opencontainers.image.ref.name'] = 'fixture'
    # A resumed layout remains usable until every new referenced blob is ready.
    for name, value in [('oci-layout', {'imageLayoutVersion': '1.0.0'}),
                        ('index.json', {'schemaVersion': 2, 'manifests': [selected]})]:
        (staging / name).write_text(json.dumps(value) + '\n')
        (staging / name).replace(args.destination / name)
    print(json.dumps({'registry': args.registry, 'repository': args.repository,
                      'reference': args.reference, 'manifest': selected['digest']}))


if __name__ == '__main__':
    main()
