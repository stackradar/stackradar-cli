#!/usr/bin/env node
// Builds the npm packages for one release from its archives.
//
// Usage: node scripts/npm-packages.mjs <version> <dist-dir> <out-dir>
//
// Writes <out-dir>/stackradar and one <out-dir>/cli-<os>-<cpu> per platform,
// each ready for npm pack or npm publish.

import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const platforms = [
  { goos: 'darwin', goarch: 'amd64', os: 'darwin', cpu: 'x64' },
  { goos: 'darwin', goarch: 'arm64', os: 'darwin', cpu: 'arm64' },
  { goos: 'linux', goarch: 'amd64', os: 'linux', cpu: 'x64' },
  { goos: 'linux', goarch: 'arm64', os: 'linux', cpu: 'arm64' },
  { goos: 'windows', goarch: 'amd64', os: 'win32', cpu: 'x64' },
  { goos: 'windows', goarch: 'arm64', os: 'win32', cpu: 'arm64' },
];

const identifier = '(0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*)';
const versionPattern = new RegExp(
  `^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(-${identifier}(\\.${identifier})*)?$`,
);

export function archiveName(version, platform) {
  const extension = platform.goos === 'windows' ? 'zip' : 'tar.gz';
  return `stackradar_${version}_${platform.goos}_${platform.goarch}.${extension}`;
}

export function buildPackages(version, distDir, outDir) {
  if (!versionPattern.test(version)) {
    throw new Error(`not a release version: ${JSON.stringify(version)}`);
  }

  const missing = platforms
    .map((platform) => archiveName(version, platform))
    .filter((name) => !existsSync(path.join(distDir, name)));
  if (missing.length > 0) {
    throw new Error(`missing archives in ${distDir}: ${missing.join(', ')}`);
  }

  const main = JSON.parse(readFileSync(path.join(root, 'npm/stackradar/package.json'), 'utf8'));

  // Remove only the folders this script writes, whatever outDir is.
  for (const dir of [...platforms.map((platform) => `cli-${platform.os}-${platform.cpu}`), 'stackradar']) {
    rmSync(path.join(outDir, dir), { recursive: true, force: true });
  }
  const written = [];

  for (const platform of platforms) {
    const name = `@stackradar/cli-${platform.os}-${platform.cpu}`;
    const dir = path.join(outDir, `cli-${platform.os}-${platform.cpu}`);
    const binary = platform.goos === 'windows' ? 'stackradar.exe' : 'stackradar';
    mkdirSync(path.join(dir, 'bin'), { recursive: true });

    const archive = path.resolve(distDir, archiveName(version, platform));
    if (platform.goos === 'windows') {
      execFileSync('unzip', ['-q', '-o', archive, binary, '-d', path.join(dir, 'bin')]);
    } else {
      execFileSync('tar', ['-xzf', archive, '-C', path.join(dir, 'bin'), binary]);
    }
    chmodSync(path.join(dir, 'bin', binary), 0o755);

    writeJSON(path.join(dir, 'package.json'), {
      name,
      version,
      description: `The stackradar binary for ${platform.os} ${platform.cpu}. Install the stackradar package instead.`,
      homepage: main.homepage,
      bugs: main.bugs,
      license: main.license,
      repository: { type: main.repository.type, url: main.repository.url },
      os: [platform.os],
      cpu: [platform.cpu],
      files: [`bin/${binary}`, 'NOTICE'],
      preferUnplugged: true,
    });
    writeFile(
      path.join(dir, 'README.md'),
      `# ${name}\n\nThe \`stackradar\` binary for ${platform.os} ${platform.cpu}. ` +
        'Install the [`stackradar`](https://www.npmjs.com/package/stackradar) package, ' +
        'which uses this one when it matches your platform.\n',
    );
    copyLegalFiles(dir);
    written.push({ name, dir });
  }

  const mainDir = path.join(outDir, 'stackradar');
  mkdirSync(path.join(mainDir, 'bin'), { recursive: true });
  copyFile(path.join(root, 'npm/stackradar/bin/stackradar.js'), path.join(mainDir, 'bin/stackradar.js'), 0o755);
  copyFile(path.join(root, 'npm/stackradar/README.md'), path.join(mainDir, 'README.md'));
  copyLegalFiles(mainDir);
  writeJSON(path.join(mainDir, 'package.json'), {
    ...main,
    version,
    optionalDependencies: Object.fromEntries(written.map(({ name }) => [name, version])),
  });
  // The main package goes last, so it is published after every package it depends on.
  written.push({ name: main.name, dir: mainDir });

  return written;
}

function copyLegalFiles(dir) {
  copyFile(path.join(root, 'LICENSE.md'), path.join(dir, 'LICENSE.md'));
  copyFile(path.join(root, 'NOTICE'), path.join(dir, 'NOTICE'));
}

// Modes are set explicitly because npm pack keeps them, whatever the umask was.
function copyFile(from, to, mode = 0o644) {
  copyFileSync(from, to);
  chmodSync(to, mode);
}

function writeFile(file, content) {
  writeFileSync(file, content);
  chmodSync(file, 0o644);
}

function writeJSON(file, value) {
  writeFile(file, `${JSON.stringify(value, null, 2)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [version, distDir, outDir] = process.argv.slice(2);
  if (!version || !distDir || !outDir) {
    console.error('usage: node scripts/npm-packages.mjs <version> <dist-dir> <out-dir>');
    process.exit(2);
  }
  try {
    for (const { dir } of buildPackages(version, distDir, outDir)) {
      console.log(dir);
    }
  } catch (error) {
    console.error(`npm-packages: ${error.message}`);
    process.exit(1);
  }
}
