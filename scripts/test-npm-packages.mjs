#!/usr/bin/env node
// Installs the packed npm packages into scratch projects and runs the CLI through npx.
//
// Usage: node scripts/test-npm-packages.mjs <tarball-dir> <version>

import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const [tarballDir, version] = process.argv.slice(2);
if (!tarballDir || !version) {
  console.error('usage: node scripts/test-npm-packages.mjs <tarball-dir> <version>');
  process.exit(2);
}

const dir = path.resolve(tarballDir);
const tarballs = readdirSync(dir);
const main = tarballs.find((file) => file === `stackradar-cli-${version}.tgz`);
if (!main) {
  fail(`stackradar-cli-${version}.tgz is not in ${dir}`);
}

// Point every platform package at its tarball, so npm picks the one for this machine
// as it would from the registry.
const overrides = {};
for (const file of tarballs) {
  const match = file.match(/^stackradar-(cli-[a-z0-9]+-[a-z0-9]+)-/);
  if (match) {
    overrides[`@stackradar/${match[1]}`] = `file:./${file}`;
  }
}
if (Object.keys(overrides).length !== 6) {
  fail(`expected 6 platform tarballs in ${dir}, found ${Object.keys(overrides).length}`);
}

const platformPackage = `@stackradar/cli-${process.platform}-${process.arch}`;

{
  const project = newProject();
  run(project, 'npm', ['install', '--no-audit', '--no-fund']);

  const installed = readdirSync(path.join(project, 'node_modules', '@stackradar')).filter((name) => name !== 'cli');
  check(
    installed.length === 1 && `@stackradar/${installed[0]}` === platformPackage,
    `expected ${platformPackage} to be the only platform package installed, found ${installed.join(', ')}`,
  );

  const versionRun = run(project, 'npx', ['@stackradar/cli', 'version']);
  check(
    versionRun.stdout.startsWith(`stackradar ${version} `),
    `npx @stackradar/cli version printed ${JSON.stringify(versionRun.stdout)}`,
  );

  const unknown = run(project, 'npx', ['@stackradar/cli', 'no-such-command'], { allowFailure: true });
  check(unknown.status === 1, `an unknown command exited with ${unknown.status}, not 1`);
  check(unknown.stderr.includes('unknown command'), `an unknown command printed ${JSON.stringify(unknown.stderr)}`);

  // Through node and not npx, so no shell splits the argument on Windows.
  const launcher = path.join(project, 'node_modules', '@stackradar', 'cli', 'bin', 'stackradar.js');
  const spaced = run(project, process.execPath, [launcher, 'no such "command"'], { allowFailure: true, shell: false });
  check(
    spaced.stderr.includes('unknown command "no such \\"command\\""'),
    `an argument with spaces and quotes reached the CLI as ${JSON.stringify(spaced.stderr)}`,
  );

  const installedJSON = path.join(project, 'node_modules', platformPackage, 'package.json');
  const manifest = JSON.parse(readFileSync(installedJSON, 'utf8'));
  writeFileSync(installedJSON, JSON.stringify({ ...manifest, version: `${version}-other` }));
  const mismatch = run(project, process.execPath, [launcher, 'version'], { allowFailure: true, shell: false });
  check(mismatch.status === 1, `with another version of ${platformPackage}, the CLI exited with ${mismatch.status}, not 1`);
  check(
    mismatch.stderr.includes(`needs ${platformPackage} ${version}, but found ${version}-other`),
    `with another version of ${platformPackage}, the CLI printed ${JSON.stringify(mismatch.stderr)}`,
  );
}

{
  const project = newProject();
  run(project, 'npm', ['install', '--omit=optional', '--no-audit', '--no-fund']);

  const missing = run(project, 'npx', ['@stackradar/cli', 'version'], { allowFailure: true });
  check(missing.status === 1, `without the platform package, the CLI exited with ${missing.status}, not 1`);
  check(
    missing.stderr.includes(`the package ${platformPackage} is not installed`) &&
      missing.stderr.includes('npm install --include=optional @stackradar/cli'),
    `without the platform package, the CLI printed ${JSON.stringify(missing.stderr)}`,
  );
}

console.log(`The npm packages work on ${process.platform} ${process.arch}.`);

function newProject() {
  const project = mkdtempSync(path.join(tmpdir(), 'stackradar-npm-'));
  // Relative file: specs, so Windows drive letters never end up in them.
  for (const file of tarballs.filter((name) => name.endsWith('.tgz'))) {
    copyFileSync(path.join(dir, file), path.join(project, file));
  }
  writeFileSync(
    path.join(project, 'package.json'),
    JSON.stringify({ private: true, dependencies: { '@stackradar/cli': `file:./${main}` }, overrides }, null, 2),
  );
  return project;
}

// npm and npx are .cmd files on Windows, which Node runs only through a shell.
function run(cwd, command, args, { allowFailure = false, shell = process.platform === 'win32' } = {}) {
  console.log(`$ ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { cwd, encoding: 'utf8', shell });
  process.stdout.write(result.stdout ?? '');
  process.stderr.write(result.stderr ?? '');
  if (result.error) {
    fail(`${command} did not run: ${result.error.message}`);
  }
  if (!allowFailure && result.status !== 0) {
    fail(`${command} ${args.join(' ')} exited with ${result.status}`);
  }
  return result;
}

function check(condition, message) {
  if (!condition) {
    fail(message);
  }
}

function fail(message) {
  console.error(`test-npm-packages: ${message}`);
  process.exit(1);
}
