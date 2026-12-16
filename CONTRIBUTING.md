# Contributing

Report bugs and request features in [GitHub issues](https://github.com/stackradar/stackradar-cli/issues).
Include the output of `stackradar version`, the command you ran, and what you
expected to happen. Report security issues privately as described in
[SECURITY.md](./SECURITY.md), not in a public issue.

## Pull requests

Changes reach `main` through pull requests. For anything larger than a small
fix, open an issue first so we can agree on the approach.

A pull request must:

- pass `make fmt-check vet test lint`. CI runs the same checks, plus
  govulncheck and a GoReleaser snapshot build.
- add tests to the automated test suite for new functionality, and update them
  for changed behaviour.
- keep each commit focused, with an imperative subject line.

A maintainer reviews and approves every pull request before it is merged.

## License

Contributions are accepted under the [Apache License 2.0](./LICENSE.md).
