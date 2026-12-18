#!/usr/bin/env node
'use strict';

// Runs the stackradar binary from the platform package npm installed next to this one.

const childProcess = require('node:child_process');
const os = require('node:os');
const path = require('node:path');

const supported = new Set([
  'darwin-arm64',
  'darwin-x64',
  'linux-arm64',
  'linux-x64',
  'win32-arm64',
  'win32-x64',
]);

const target = `${process.platform}-${process.arch}`;
const packageName = `@stackradar/cli-${target}`;

function fail(lines) {
  process.stderr.write(`${lines.join('\n')}\n`);
  process.exit(1);
}

if (!supported.has(target)) {
  fail([
    `stackradar: there is no npm package for ${process.platform} ${process.arch}.`,
    'Other ways to install the CLI: https://github.com/stackradar/stackradar-cli#install',
  ]);
}

let packageJSON;
try {
  packageJSON = require.resolve(`${packageName}/package.json`);
} catch {
  fail([
    `stackradar: the package ${packageName} is not installed.`,
    'npm installs it as an optional dependency of stackradar, so it is missing when',
    'optional dependencies were left out (--omit=optional or --no-optional).',
    'Install stackradar again with them:',
    '',
    '  npm install --include=optional stackradar',
    '',
    'Other ways to install the CLI: https://github.com/stackradar/stackradar-cli#install',
  ]);
}

const binary = path.join(
  path.dirname(packageJSON),
  'bin',
  process.platform === 'win32' ? 'stackradar.exe' : 'stackradar',
);

const result = childProcess.spawnSync(binary, process.argv.slice(2), {
  stdio: 'inherit',
  windowsHide: true,
});

if (result.error) {
  fail([`stackradar: could not run ${binary}: ${result.error.message}`]);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
  // Node ignores some signals, such as SIGPIPE, so exit as a shell would if this one did not end us.
  process.exit(128 + (os.constants.signals[result.signal] ?? 0));
}

process.exit(result.status ?? 1);
