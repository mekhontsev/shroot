// Host transport only. APT resolves a local synthetic index without downloading.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {packagePlan} from './package-plan.mjs';

function packageRecord(version, digit) {
  const file = 'pool/main/m/md-test/md-test_' + version + '_arm64.deb';
  return [
    'Package: md-test', 'Architecture: arm64', 'Version: ' + version,
    'Filename: ' + file, 'Size: 1234', 'MD5sum: ' + digit.repeat(32),
    'SHA256: ' + digit.repeat(64), 'Description: test fixture',
    ' Filename: this is a continuation, not a package field',
  ].join('\n');
}

test('Debian selection keeps the exact APT archive across duplicate versions', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'shroot-plan-'));
  t.after(() => fs.rmSync(root, {recursive: true, force: true}));
  const archive = path.join(root, 'Packages.xz');
  const records = [packageRecord('1.9', '1'), packageRecord('1.10+b1', '2')];
  const writeIndex = rows => fs.writeFileSync(archive, execFileSync('xz', ['-c'],
    {input: rows.join('\n\n') + '\n'}));
  const select = seeds => packagePlan(root, archive, ['md-test'], seeds, 'trixie');
  for (const order of [records, [...records].reverse()]) {
    writeIndex(order);
    for (const seeds of [[], ['md-test']]) {
      assert.deepEqual(await select(seeds), [{
        name: 'md-test', version: '1.10+b1', size: 1234, sha256: '2'.repeat(64),
        file: 'pool/main/m/md-test/md-test_1.10+b1_arm64.deb',
      }]);
    }
  }
  await assert.rejects(select(['--version']), /Expected Debian package name/);
  writeIndex([records[0].replace('SHA256:', 'Other:')]);
  await assert.rejects(select([]), /Incomplete Debian package index record/);
  writeIndex([records[0]]);
  fs.truncateSync(archive, fs.statSync(archive).size - 1);
  await assert.rejects(select([]), /Cannot decompress/);
});
