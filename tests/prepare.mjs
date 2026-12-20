#!/usr/bin/env node
// Build-only sysroot preparation, never package installation or maintainer scripts.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {parseArgs} from 'node:util';
import {archiveSuites, indexName, sha256, verifyIndex, verifyRelease} from './verify-release.mjs';
import {packagePlan} from './package-plan.mjs';

const {values, positionals} = parseArgs({allowPositionals: true, options: {
  graphics: {type: 'boolean', default: false}, gtk: {type: 'boolean', default: false},
  applications: {type: 'boolean', default: false}, cache: {type: 'string'},
  qt: {type: 'boolean', default: false}, suite: {type: 'string', default: 'bookworm'},
  desktop: {type: 'boolean', default: false},
  package: {type: 'string', multiple: true, default: []},
}});
const [output] = positionals;
if (!output || positionals.length !== 1)
  throw new Error('Usage: node prepare.mjs OUTPUT_DIRECTORY [--graphics|--gtk|--applications|--qt|--desktop] [--suite bookworm|trixie] [--package NAME ...] [--cache PREPARED_DIRECTORY]');
const suite = values.suite;
const signingKey = archiveSuites[suite];
if (!Object.hasOwn(archiveSuites, suite)) throw new Error('Expected bookworm or trixie');
if (values.qt || values.desktop) values.applications = true;
if (values.applications) values.gtk = true;
if (fs.existsSync(path.join(output, 'sysroot')) || fs.existsSync(path.join(output, 'manifest.json')))
  throw new Error('Use a fresh output directory; do not mix sysroot package versions');
const base = 'https://deb.debian.org/debian/';
const packages = ['libc6', 'libc6-dev', 'linux-libc-dev', 'dash', 'coreutils',
  'libselinux1', 'libpcre2-8-0', 'libgmp10', 'dpkg', 'tar', 'gzip',
  'libmd0', 'libbz2-1.0', 'liblzma5', 'libzstd1', 'zlib1g', 'libacl1', 'libattr1', 'libc-bin', 'diffutils',
  'libsqlite3-0', 'libsqlite3-dev'];
if (values.graphics || values.gtk) packages.push('libwayland-client0', 'libwayland-dev', 'libffi8',
  'wayland-protocols', 'xkb-data');
// Host extraction cannot preserve these packages' hard links. Keep their real
// archives, never substitute copies/symlinks. The sysroot is not an installed OS.
const archiveOnly = new Set(['gzip', 'perl', 'perl-base']);
fs.mkdirSync(output, {recursive: true});
function run(command, args) {
  const result = spawnSync(command, args, {maxBuffer: 80 * 1024 * 1024});
  if (result.status !== 0) throw new Error(`${command}: ${result.stderr || result.error}`);
  return result.stdout;
}
async function download(relative) {
  const cached = values.cache && path.join(values.cache, path.basename(relative));
  // Cached bytes pass exactly the same signature/hash checks as downloaded bytes.
  if (cached && fs.existsSync(cached)) return fs.readFileSync(cached);
  let response;
  for (let attempt = 0; attempt < 3; ++attempt) {
    try {
      response = await fetch(new URL(relative, base), {signal: AbortSignal.timeout(120000)});
      break;
    } catch (error) {
      if (attempt === 2) throw error;
    }
  }
  if (!response.ok) throw new Error(`${relative}: HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}
const release = await download(`dists/${suite}/Release`);
const releaseFile = path.resolve(output, 'Release');
fs.writeFileSync(releaseFile, release);
// The archive key fingerprint is pinned, not trusted merely because HTTPS served a key.
// https://ftp-master.debian.org/keys.html
const keyFile = path.resolve(output, `archive-key-${signingKey.version}.asc`);
fs.writeFileSync(keyFile, await download(`https://ftp-master.debian.org/keys/archive-key-${signingKey.version}.asc`));
const keyring = path.resolve(output, `archive-key-${signingKey.version}.gpg`);
const keyHome = path.resolve(output, 'gnupg');
fs.mkdirSync(keyHome, {recursive: true, mode: 0o700});
run('gpg', ['--no-options', '--batch', '--yes', '--homedir', keyHome, '--dearmor', '--output', keyring, keyFile]);
const signatureFile = path.resolve(output, 'Release.gpg');
fs.writeFileSync(signatureFile, await download(`dists/${suite}/Release.gpg`));
verifyRelease(keyring, keyHome, signatureFile, releaseFile, suite);
const index = await download(`dists/${suite}/${indexName}`);
const indexSha256 = verifyIndex(release, index);
const archive = path.join(output, 'Packages.xz');
fs.writeFileSync(archive, index);
const seeds = [...values.package];
if (values.gtk) seeds.push('gtk-3-examples', 'fontconfig', 'fonts-dejavu-core', 'libglib2.0-bin', 'dbus-x11');
if (values.applications) seeds.push('mousepad', 'galculator', 'curl', 'ca-certificates');
if (values.desktop) seeds.push('xfwm4', 'xfce4-panel', 'xfdesktop4', 'xfce4-session',
  'xfce4-settings', 'xfce4-terminal', 'thunar', 'libx11-dev', 'libdbus-1-dev');
if (values.qt) seeds.push('qml-qt6', 'qt6-wayland', 'qml6-module-qtquick-controls',
  'qml6-module-qtquick-layouts', 'qml6-module-qtquick-window',
  'qml6-module-qtqml-workerscript', 'qml6-module-qtquick-templates');
const selected = await packagePlan(output, archive, packages, seeds, suite);
const manifest = {suite, architecture: 'arm64', profile: values.desktop ? 'desktop' : values.applications ? 'applications' : values.gtk ? 'gtk' : values.graphics ? 'graphics' : 'base', base,
  additionalPackages: values.package,
  trust: 'Pinned Debian archive OpenPGP signature and Release -> Packages -> deb SHA256 chain',
  signingKeyFingerprint: signingKey.fingerprint,
  releaseSha256: sha256(release), indexSha256, packages: []};
// Leave verified archives available for retry, never a partial compiler root.
const stage = fs.mkdtempSync(path.join(output, '.prepare-'));
try {
  const root = path.join(stage, 'sysroot');
  fs.mkdirSync(root);
  for (const record of selected) {
    const {name, version, file, size} = record;
    const bytes = await download(file);
    if (bytes.length !== size || sha256(bytes) !== record.sha256)
      throw new Error(`Package integrity mismatch: ${name}`);
    const local = path.join(output, path.basename(file));
    fs.writeFileSync(local, bytes);
    const extracted = !archiveOnly.has(name);
    if (extracted) run('dpkg-deb', ['-x', local, root]);
    manifest.packages.push({...record, extracted});
    process.stdout.write(`${name} ${version} verified${extracted ? ' and extracted' : ' (archive only)'}\n`);
  }
  // Debian's merged-/usr packages rely on these distribution aliases.
  for (const directory of ['bin', 'sbin', 'lib']) {
    if (!fs.existsSync(path.join(root, directory))) fs.symlinkSync('usr/' + directory, path.join(root, directory));
  }
  const metadata = path.join(stage, 'manifest.json');
  fs.writeFileSync(metadata, JSON.stringify(manifest, null, 2) + '\n');
  fs.renameSync(root, path.join(output, 'sysroot'));
  fs.renameSync(metadata, path.join(output, 'manifest.json'));
} finally {
  fs.rmSync(stage, {recursive: true, force: true});
}
