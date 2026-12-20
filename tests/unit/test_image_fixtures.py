"""Host-only checks for fixture input identities, retries and publication."""
from contextlib import redirect_stdout
from email.message import Message
import gzip
import hashlib
import importlib
import io
import json
import lzma
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]), *sys.path]):
    import fetch_oci_fixture as registry
    suid_source = importlib.import_module('build-suid-context')
    from rootfs_oci_fixture import write_layout


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def descriptor(data):
    return {'size': len(data), 'digest': 'sha256:' + sha256(data)}


class FixtureInputs(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.destination = Path(work.name) / 'fixture'

    def test_exact_unfiltered_tar_and_oci_digests(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode='w') as stream:
            entry = tarfile.TarInfo('etc/value')
            entry.size = 4
            stream.addfile(entry, io.BytesIO(b'test'))
            entry = tarfile.TarInfo('etc/alias')
            entry.type, entry.linkname = tarfile.LNKTYPE, 'etc/value'
            stream.addfile(entry)
            for name in ('./dev/null', 'etc/device', '/dev/absolute', 'dev/../escape'):
                entry = tarfile.TarInfo(name)
                entry.type, entry.devmajor, entry.devminor = tarfile.CHRTYPE, 1, 3
                stream.addfile(entry)
        raw = archive.getvalue()
        for extension, encode in (('gz', gzip.compress), ('xz', lzma.compress)):
            with self.subTest(extension=extension):
                source = self.destination.with_suffix('.tar.' + extension)
                encoded = encode(raw)
                source.write_bytes(encoded)
                layout = self.destination.with_suffix('.' + extension)
                write_layout([source], layout)
                self.assertEqual(source.read_bytes(), encoded)

                def blob(item):
                    data = (layout / 'blobs/sha256' / item['digest'][7:]).read_bytes()
                    self.assertEqual(descriptor(data), {k: item[k] for k in ('size', 'digest')})
                    return data

                index = json.loads((layout / 'index.json').read_text())
                manifest = json.loads(blob(index['manifests'][0]))
                config = json.loads(blob(manifest['config']))
                self.assertEqual(config['rootfs']['diff_ids'], ['sha256:' + sha256(raw)])
                data = gzip.decompress(blob(manifest['layers'][0]))
                self.assertEqual(data, raw)
                with tarfile.open(fileobj=io.BytesIO(data)) as stream:
                    self.assertEqual(stream.getnames(), ['etc/value', 'etc/alias', './dev/null',
                                                         'etc/device', '/dev/absolute', 'dev/../escape'])
                    self.assertTrue(stream.getmember('etc/alias').islnk())
                    self.assertEqual(stream.extractfile('etc/alias').read(), b'test')

    def test_bad_second_layer_does_not_block_retry(self):
        source = self.destination.with_name('root.tar.gz')
        source.write_bytes(gzip.compress(b'input'))
        broken = source.with_name('damaged.gz')
        broken.write_bytes(source.read_bytes()[:-4])
        with self.assertRaises(EOFError):
            write_layout([source, broken], self.destination)
        self.assertFalse(self.destination.exists())
        manifest = write_layout([source, source], self.destination)
        blobs = self.destination / 'blobs/sha256'
        layers = json.loads((blobs / manifest['digest'][7:]).read_bytes())['layers']
        self.assertEqual(len(layers), 2)
        self.assertEqual(layers[0], layers[1])
        self.assertEqual((blobs / layers[0]['digest'][7:]).read_bytes(), source.read_bytes())

    def fetch(self, reference, responses, *options):
        def reply(request, timeout):
            response = io.BytesIO(responses[request.full_url.split('/')[-1]])
            response.headers = Message()
            return response

        args = ['fetch', 'example', reference, str(self.destination), '--registry', 'quay.io', *options]
        with patch.object(sys, 'argv', args), patch('urllib.request.urlopen', reply), redirect_stdout(io.StringIO()):
            registry.main()

    def test_registry_checks_requested_digest_even_for_single_manifest(self):
        config = b'{}'
        raw = json.dumps({'config': descriptor(config), 'layers': []}).encode()
        requested = 'sha256:' + sha256(raw + b' ')
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.fetch(requested, {requested: raw, descriptor(config)['digest']: config})
        self.assertFalse((self.destination / 'index.json').exists())

    def test_pinned_index_selects_only_arm64_and_preserves_valid_index_on_failure(self):
        config = b'{}'
        raw = json.dumps({'config': descriptor(config), 'layers': []}).encode()
        arm = dict(descriptor(raw), platform={'architecture': 'arm64', 'os': 'linux'})
        other = dict(descriptor(b'other'), platform={'architecture': 'amd64', 'os': 'linux'})
        index = json.dumps({'manifests': [other, arm]}).encode()
        ref = descriptor(index)['digest']
        self.fetch(ref, {ref: index, arm['digest']: raw, descriptor(config)['digest']: config})
        path = self.destination / 'index.json'
        installed = path.read_bytes()
        self.assertEqual(json.loads(installed)['manifests'][0]['digest'], arm['digest'])
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.fetch(ref, {ref: raw}, '--resume')
        self.assertEqual(path.read_bytes(), installed)

    def test_resume_reuses_only_verified_blobs(self):
        config, layer = b'{}', b'payload'
        config_id, layer_id = descriptor(config)['digest'], descriptor(layer)['digest']
        raw = json.dumps({'config': descriptor(config), 'layers': [descriptor(layer)]}).encode()
        ref = descriptor(raw)['digest']
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.fetch(ref, {ref: raw, config_id: config, layer_id: b'damaged'})
        blobs = self.destination / 'blobs/sha256'
        self.assertFalse((self.destination / 'index.json').exists())
        self.assertEqual({p.name for p in blobs.iterdir()}, {sha256(raw), sha256(config)})
        (blobs / sha256(layer)).write_bytes(b'damaged')
        self.fetch(ref, {ref: raw, layer_id: layer}, '--resume')
        self.assertEqual((blobs / sha256(layer)).read_bytes(), layer)
        self.assertTrue((self.destination / 'index.json').is_file())

    def test_compiler_input_is_published_only_after_verification(self):
        body = b'test source'
        name = 'subdir/source.c'
        path = self.destination / ('chromium-' + suid_source.VERSION) / name
        args = ['build-suid-context.py', str(self.destination)]
        with patch.object(sys, 'argv', args), patch.dict(suid_source.FILES, {name: sha256(body)}, clear=True), \
                patch('urllib.request.urlopen', side_effect=[io.BytesIO(b'bad'), io.BytesIO(body)]) as fetch, \
                patch.object(suid_source.subprocess, 'run') as compile_test:
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                suid_source.main()
            self.assertFalse(path.exists())
            compile_test.assert_not_called()
            suid_source.main()
            self.assertEqual(body, path.read_bytes())
            suid_source.main()
            self.assertEqual(2, fetch.call_count)
            self.assertEqual(2, compile_test.call_count)
            self.assertEqual({name: sha256(body)},
                             json.loads((self.destination / 'suid-source.json').read_text())['sha256'])
            path.write_bytes(b'incomplete old cache')
            with patch('urllib.request.urlopen', return_value=io.BytesIO(body)):
                suid_source.main()
            self.assertEqual(body, path.read_bytes())
