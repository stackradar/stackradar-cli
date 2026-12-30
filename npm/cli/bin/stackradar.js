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

const expectedVersion = require('../package.json').version;
const reinstall = [
  'Install @stackradar/cli again with its optional dependencies, adding --global if you',
  'installed it globally:',
  '',
  '  npm install --include=optional @stackradar/cli',
  '',
  'Other ways to install the CLI: https://github.com/stackradar/stackradar-cli#install',
];

let packageJSON;
try {
  packageJSON = require.resolve(`${packageName}/package.json`);
} catch {
  fail([
    `stackradar: the package ${packageName} is not installed.`,
    'npm installs it as an optional dependency of @stackradar/cli, so it is missing when',
    'optional dependencies were left out (--omit=optional or --no-optional).',
    ...reinstall,
  ]);
}

// Node may find another copy higher up the folder tree, so only run the version this package depends on.
const foundVersion = require(packageJSON).version;
if (foundVersion !== expectedVersion) {
  fail([
    `stackradar: @stackradar/cli ${expectedVersion} needs ${packageName} ${expectedVersion}, but found ${foundVersion}.`,
    ...reinstall,
  ]);
}

const binary = path.join(
  path.dirname(packageJSON),
  'bin',
  process.platform === 'win32' ? 'stackradar.exe' : 'stackradar',
);

const child = childProcess.spawn(binary, process.argv.slice(2), {
  stdio: 'inherit',
  windowsHide: true,
});

// Pass on the signals that stop a command, so the CLI stops too when only this process receives them.
const forwarded = ['SIGINT', 'SIGTERM', 'SIGHUP'];
const forward = (signal) => {
  child.kill(signal);
};
for (const signal of forwarded) {
  process.on(signal, forward);
}

child.on('error', (error) => {
  fail([`stackradar: could not run ${binary}: ${error.message}`]);
});

child.on('exit', (code, signal) => {
  for (const name of forwarded) {
    process.removeListener(name, forward);
  }
  if (signal) {
    process.kill(process.pid, signal);
    // Node ignores some signals, such as SIGPIPE, so exit as a shell would if this one did not end us.
    process.exit(128 + (os.constants.signals[signal] ?? 0));
  }
  process.exit(code ?? 1);
});
