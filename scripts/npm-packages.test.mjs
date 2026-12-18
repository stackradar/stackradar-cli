import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { archiveName, buildPackages, platforms } from './npm-packages.mjs';

const version = '1.2.3';

function fakeDist({ skip } = {}) {
  const dist = mkdtempSync(path.join(tmpdir(), 'npm-packages-test-'));
  for (const platform of platforms) {
    const name = archiveName(version, platform);
    if (name === skip) {
      continue;
    }
    const staging = path.join(dist, `staging-${platform.goos}-${platform.goarch}`);
    mkdirSync(staging);
    const binary = platform.goos === 'windows' ? 'stackradar.exe' : 'stackradar';
    writeFileSync(path.join(staging, binary), `binary for ${platform.goos} ${platform.goarch}\n`);
    if (platform.goos === 'windows') {
      // A stored zip with one file, so the test needs no zip tool.
      writeFileSync(path.join(dist, name), storedZip(binary, readFileSync(path.join(staging, binary))));
    } else {
      execFileSync('tar', ['-czf', path.join(dist, name), '-C', staging, binary]);
    }
  }
  return dist;
}

test('builds six platform packages and the main package', () => {
  const out = path.join(mkdtempSync(path.join(tmpdir(), 'npm-packages-out-')), 'npm');
  const written = buildPackages(version, fakeDist(), out);

  assert.deepEqual(
    written.map(({ name }) => name),
    [
      '@stackradar/cli-darwin-x64',
      '@stackradar/cli-darwin-arm64',
      '@stackradar/cli-linux-x64',
      '@stackradar/cli-linux-arm64',
      '@stackradar/cli-win32-x64',
      '@stackradar/cli-win32-arm64',
      'stackradar',
    ],
  );

  const linux = JSON.parse(readFileSync(path.join(out, 'cli-linux-arm64/package.json'), 'utf8'));
  assert.equal(linux.version, version);
  assert.deepEqual(linux.os, ['linux']);
  assert.deepEqual(linux.cpu, ['arm64']);
  assert.equal(linux.repository.url, 'git+https://github.com/stackradar/stackradar-cli.git');
  assert.equal(readFileSync(path.join(out, 'cli-linux-arm64/bin/stackradar'), 'utf8'), 'binary for linux arm64\n');
  assert.equal(statSync(path.join(out, 'cli-linux-arm64/bin/stackradar')).mode & 0o777, 0o755);

  const windows = JSON.parse(readFileSync(path.join(out, 'cli-win32-x64/package.json'), 'utf8'));
  assert.deepEqual(windows.os, ['win32']);
  assert.deepEqual(windows.cpu, ['x64']);
  assert.deepEqual(windows.files, ['bin/stackradar.exe', 'NOTICE']);
  assert.equal(readFileSync(path.join(out, 'cli-win32-x64/bin/stackradar.exe'), 'utf8'), 'binary for windows amd64\n');

  const main = JSON.parse(readFileSync(path.join(out, 'stackradar/package.json'), 'utf8'));
  assert.equal(main.version, version);
  assert.equal(main.bin.stackradar, 'bin/stackradar.js');
  assert.deepEqual(Object.values(main.optionalDependencies), Array(6).fill(version));
  assert.ok(statSync(path.join(out, 'stackradar/LICENSE.md')).isFile());
  assert.ok(statSync(path.join(out, 'stackradar/NOTICE')).isFile());
});

test('fails when an archive is missing', () => {
  const missing = archiveName(version, platforms[3]);
  const out = path.join(mkdtempSync(path.join(tmpdir(), 'npm-packages-out-')), 'npm');
  assert.throws(() => buildPackages(version, fakeDist({ skip: missing }), out), new RegExp(`missing archives.*${missing}`));
});

test('refuses a version that is not semver', () => {
  const out = path.join(mkdtempSync(path.join(tmpdir(), 'npm-packages-out-')), 'npm');
  for (const bad of ['v1.2.3', '1.2', '01.2.3', '1.2.3-01', '1.2.3-', '1.2.3+build']) {
    assert.throws(() => buildPackages(bad, fakeDist(), out), /not a release version/, bad);
  }
});

test('accepts prerelease versions', () => {
  const out = path.join(mkdtempSync(path.join(tmpdir(), 'npm-packages-out-')), 'npm');
  for (const good of ['0.0.0-next', '1.2.3-rc.1', '1.2.3-0', '1.2.3-0a']) {
    const dist = mkdtempSync(path.join(tmpdir(), 'npm-packages-test-'));
    assert.throws(() => buildPackages(good, dist, out), /missing archives/, good);
  }
});

function storedZip(name, data) {
  const nameBytes = Buffer.from(name);
  const crc = crc32(data);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(10, 4);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(nameBytes.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(10, 6);
  central.writeUInt32LE(crc, 16);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(nameBytes.length, 28);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + nameBytes.length, 12);
  end.writeUInt32LE(local.length + nameBytes.length + data.length, 16);
  return Buffer.concat([local, nameBytes, data, central, nameBytes, end]);
}

function crc32(data) {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}
