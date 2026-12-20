// Build-only dependency selection. APT never installs, downloads or executes hooks.
import fs from 'node:fs';
import path from 'node:path';
import {spawn, spawnSync} from 'node:child_process';
import {pipeline} from 'node:stream/promises';
import {archiveSuites} from './verify-release.mjs';

function aptPlan(root, seeds, suite) {
  const lists = path.join(root, 'lists');
  fs.mkdirSync(path.join(lists, 'partial'), {recursive: true});
  fs.mkdirSync(path.join(root, 'archives/partial'), {recursive: true});
  fs.mkdirSync(path.join(root, 'empty'), {recursive: true});
  fs.writeFileSync(path.join(root, 'status'), '');
  fs.writeFileSync(path.join(root, 'sources.list'), `deb https://deb.debian.org/debian ${suite} main\n`);
  const config = path.join(root, 'apt.conf');
  fs.writeFileSync(config, `Dir "${root}";
Dir::Etc::main "-";
Dir::Etc::parts "${root}/empty";
Dir::Etc::sourcelist "${root}/sources.list";
Dir::Etc::sourceparts "${root}/empty";
Dir::Etc::preferences "-";
Dir::Etc::preferencesparts "${root}/empty";
Dir::State::status "${root}/status";
Dir::State::lists "${lists}";
Dir::Cache "${root}";
Dir::Cache::archives "${root}/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Architecture "arm64";
APT::Architectures { "arm64"; };
APT::Install-Recommends "false";
APT::Install-Suggests "false";
Debug::NoLocking "true";
`);
  // Only the already authenticated index is available; every chosen archive is
  // subsequently checked against that index, independently of APT's trust state.
  const plan = spawnSync('apt-get', ['--print-uris', '--download-only', '--yes',
    '--allow-unauthenticated', 'install', '--', ...seeds], {encoding: 'utf8',
    env: {...process.env, APT_CONFIG: config, LC_ALL: 'C'}, maxBuffer: 8 * 1024 * 1024});
  fs.writeFileSync(path.join(root, '..', 'plan.txt'), (plan.stdout || '') + (plan.stderr || ''));
  if (plan.status !== 0) throw new Error(`Isolated APT plan failed: ${plan.stderr || plan.error}`);
  const selected = new Map();
  for (const line of plan.stdout.split('\n')) {
    if (!line.startsWith("'")) continue;
    const match = /^'([^']+)'\s+\S+\s+(\d+)(?:\s+\S+)?$/.exec(line.trimEnd());
    if (!match) throw new Error('Invalid APT URI record');
    const url = new URL(match[1]);
    if (url.origin !== 'https://deb.debian.org' || url.search || url.hash || !url.pathname.startsWith('/debian/'))
      throw new Error('APT selected an archive outside the Debian repository');
    const file = decodeURIComponent(url.pathname.slice('/debian/'.length));
    if (selected.has(file)) throw new Error('Duplicate APT archive: ' + file);
    selected.set(file, Number(match[2]));
  }
  return selected;
}

// Keep only the selected stanzas, not every description in the distribution.
async function* stanzas(stream) {
  let pending = '';
  for await (const chunk of stream.setEncoding('utf8')) {
    const parts = (pending + chunk).split('\n\n');
    pending = parts.pop();
    yield* parts;
  }
  if (pending) yield pending;
}

function latest(candidates) {
  return candidates.reduce((best, candidate) => {
    if (best.version === candidate.version)
      throw new Error('Ambiguous package: ' + best.name + ' ' + best.version);
    const result = spawnSync('dpkg', ['--compare-versions', candidate.version, 'gt', best.version]);
    if (result.status !== 0 && result.status !== 1)
      throw new Error(`Debian version comparison failed: ${result.error || result.stderr}`);
    return result.status === 0 ? candidate : best;
  });
}

export async function packagePlan(output, archive, base, seeds, suite) {
  if (!Object.hasOwn(archiveSuites, suite)) throw new Error('Unsupported suite');
  for (const seed of seeds)
    if (!/^[a-z0-9][a-z0-9+.-]+$/.test(seed)) throw new Error('Expected Debian package name: ' + seed);
  const directory = path.resolve(output, 'apt-plan');
  if (seeds.length) fs.mkdirSync(directory, {recursive: true});
  const root = seeds.length ? fs.mkdtempSync(path.join(directory, 'work-')) : null;
  const xz = spawn('xz', ['-dc', '--', archive], {stdio: ['ignore', 'pipe', 'inherit']});
  const done = new Promise(resolve => {
    xz.on('error', resolve);
    xz.on('close', resolve);
  });
  try {
    // APT seeks in its lists. Give it one seekable copy, shared with the
    // record selector. A base-only build needs no APT staging at all.
    if (!root) {
      const selected = await selectPackages(xz.stdout, base, seeds, new Map());
      if (await done !== 0) throw new Error('Cannot decompress Debian package index');
      return selected;
    }
    fs.mkdirSync(path.join(root, 'lists'));
    const index = path.join(root, 'lists', `deb.debian.org_debian_dists_${suite}_main_binary-arm64_Packages`);
    await pipeline(xz.stdout, fs.createWriteStream(index));
    if (await done !== 0) throw new Error('Cannot decompress Debian package index');
    const requested = aptPlan(root, seeds, suite);
    return await selectPackages(fs.createReadStream(index), base, seeds, requested);
  } finally {
    if (!xz.stdout.readableEnded) xz.kill();
    await done;
    if (root) fs.rmSync(root, {recursive: true, force: true});
  }
}

async function selectPackages(stream, base, seeds, requested) {
  const defaults = new Map(base.map(name => [name, []]));
  const chosen = new Map();
  for await (const stanza of stanzas(stream)) {
    const name = /^Package: (\S+)$/m.exec(stanza)?.[1];
    if (!name || (!defaults.has(name) && !requested.size)) continue;
    const file = /^Filename: (\S+)$/m.exec(stanza)?.[1];
    if (!requested.has(file) && !defaults.has(name)) continue;
    if (!/^Architecture: (arm64|all)$/m.test(stanza)) continue;
    const version = /^Version: (\S+)$/m.exec(stanza)?.[1];
    const size = Number(/^Size: (\d+)$/m.exec(stanza)?.[1]);
    const sha256 = /^SHA256: ([a-f0-9]{64})$/m.exec(stanza)?.[1];
    if (!file || !version || !Number.isSafeInteger(size) || !sha256)
      throw new Error('Incomplete Debian package index record: ' + name);
    const record = {name, version, file, sha256, size};
    if (requested.has(file)) {
      if (requested.get(file) !== size || chosen.has(name)) throw new Error('Inconsistent APT selection: ' + file);
      chosen.set(name, record);
      requested.delete(file);
    } else defaults.get(name).push(record);
  }
  if (requested.size) throw new Error('Missing authenticated archive: ' + requested.keys().next().value);
  for (const seed of seeds) if (!chosen.has(seed)) throw new Error('APT omitted requested package: ' + seed);
  const names = new Set([...base, ...[...chosen.keys()].sort()]);
  return Array.from(names, name => {
    if (chosen.has(name)) return chosen.get(name);
    if (!defaults.get(name).length) throw new Error('Package not found: ' + name);
    return latest(defaults.get(name));
  });
}
