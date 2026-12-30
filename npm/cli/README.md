# @stackradar/cli

The [StackRadar](https://stackradar.com/) command line client, packaged for npm.

```sh
npx @stackradar/cli --help
npm install --global @stackradar/cli
```

The installed command is `stackradar`.

npm installs the binary for your platform only, from one of these packages:
`@stackradar/cli-darwin-arm64`, `@stackradar/cli-darwin-x64`,
`@stackradar/cli-linux-arm64`, `@stackradar/cli-linux-x64`,
`@stackradar/cli-win32-arm64` and `@stackradar/cli-win32-x64`. They are
optional dependencies of this package, so installing with `--omit=optional`
leaves the CLI without a binary.

Each version is published from the matching
[GitHub release](https://github.com/stackradar/stackradar-cli/releases) by its
release workflow, with npm provenance.

See the [stackradar-cli repository](https://github.com/stackradar/stackradar-cli)
for the commands, other ways to install, and how to verify a release.
