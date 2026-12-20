import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {archiveSuites, sha256, verifyIndex, verifyRelease as verify} from './verify-release.mjs';

const work = path.resolve(process.argv[2]);
const manifest = JSON.parse(fs.readFileSync(path.join(work, 'manifest.json')));
const {suite} = manifest;
const verifyRelease = (...args) => verify(...args, suite);
const key = path.join(work, `archive-key-${archiveSuites[suite].version}.gpg`), home = path.join(work, 'gnupg');
const signature = path.join(work, 'Release.gpg'), release = path.join(work, 'Release');
verifyRelease(key, home, signature, release);
assert.throws(() => verify(key, home, signature, release, suite === 'bookworm' ? 'trixie' : 'bookworm'));
const temp = fs.mkdtempSync(path.join(work, 'signature-test-'));
try {
  const changedRelease = path.join(temp, 'Release');
  const bytes = fs.readFileSync(release);
  assert.equal(sha256(bytes), manifest.releaseSha256);
  const index = fs.readFileSync(path.join(work, 'Packages.xz'));
  assert.equal(verifyIndex(bytes, index), manifest.indexSha256);
  index[0] ^= 1;
  assert.throws(() => verifyIndex(bytes, index), /integrity mismatch/);
  const gzip = manifest.packages.find(p => p.name === 'gzip');
  assert.equal(sha256(fs.readFileSync(path.join(work, path.basename(gzip.file)))), gzip.sha256);
  bytes[0] ^= 1;
  fs.writeFileSync(changedRelease, bytes);
  assert.throws(() => verifyRelease(key, home, signature, changedRelease));
  const changedSignature = path.join(temp, 'Release.gpg');
  fs.writeFileSync(changedSignature, fs.readFileSync(signature).subarray(0, 32));
  assert.throws(() => verifyRelease(key, home, changedSignature, release));
  const wrongKey = path.join(temp, 'empty.gpg');
  fs.writeFileSync(wrongKey, '');
  assert.throws(() => verifyRelease(wrongKey, home, signature, release));
  console.log('PASS signed Release, package index and gzip archive; mutations and missing key rejected');
} finally {
  fs.rmSync(temp, {recursive: true});
}
