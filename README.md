# StackRadar CLI

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/stackradar/stackradar-cli/badge)](https://scorecard.dev/viewer/?uri=github.com/stackradar/stackradar-cli)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13518/badge)](https://www.bestpractices.dev/projects/13518)

`stackradar` collects dependency evidence from CI workspaces and uploads it to
[StackRadar](https://stackradar.com/). It can also sign you in to StackRadar to
list your organizations and their members.

The CLI is intentionally provider-agnostic. It discovers dependency files,
creates a deterministic upload bundle, and uploads an existing bundle when given
an authentication token. CI-specific wrappers are responsible for provider
details such as requesting a GitHub Actions OIDC token.

For GitHub Actions, use [`stackradar/stackradar-action`](https://github.com/stackradar/stackradar-action).
The action downloads and verifies a released CLI binary, requests GitHub Actions
OIDC when uploading, and then delegates to this CLI.

## Install

On macOS and Linux:

```sh
curl -fsSL https://stackradar.com/install | sh
```

On Windows, in PowerShell:

```powershell
irm https://stackradar.com/install.ps1 | iex
```

The script installs the latest release into `~/.local/bin`, or
`%LOCALAPPDATA%\Programs\stackradar` on Windows, without admin rights. If that
folder is not on your `PATH`, it prints the command that adds it. To update, run
the install command again.

The archive must match the release's SHA-256 checksum. When `cosign` is
installed, the script also verifies the signature of the checksum file. If a
check fails, nothing is installed.

On macOS, the CLI requires macOS 13 Ventura or later.

### Choose the Version or Folder

Set `STACKRADAR_VERSION` to install a specific release, and
`STACKRADAR_INSTALL_DIR` to install into another folder. On macOS and Linux,
set them for `sh`, after the pipe:

```sh
curl -fsSL https://stackradar.com/install | STACKRADAR_VERSION=v0.4.1 STACKRADAR_INSTALL_DIR="$HOME/bin" sh
```

In PowerShell, set them first. They stay set until you close the window:

```powershell
$env:STACKRADAR_VERSION = 'v0.4.1'
$env:STACKRADAR_INSTALL_DIR = "$HOME\bin"
irm https://stackradar.com/install.ps1 | iex
```

### Read the Script First

On macOS and Linux:

```sh
curl -fsSL https://stackradar.com/install -o install.sh
less install.sh
```

Then run it:

```sh
sh install.sh
```

In PowerShell:

```powershell
irm https://stackradar.com/install.ps1 -OutFile install.ps1
notepad install.ps1
```

Then run it:

```powershell
Get-Content -Raw install.ps1 | iex
```

### Download Manually

Download the archive for your system from
[GitHub Releases](https://github.com/stackradar/stackradar-cli/releases):

- macOS: `stackradar_<version>_darwin_<arch>.tar.gz`
- Linux: `stackradar_<version>_linux_<arch>.tar.gz`
- Windows: `stackradar_<version>_windows_<arch>.zip`

`<version>` is the release without the `v`, such as `0.4.1`, and `<arch>` is
`amd64` or `arm64`. Extract the archive and move `stackradar` (`stackradar.exe`
on Windows) to a folder on your `PATH`.

To verify a release before you install from it, follow
[Verify a Release](#verify-a-release) with `TAG` set to that release.

### Install with npm

With Node.js 18 or later, run the CLI without installing it:

```sh
npx @stackradar/cli --help
```

Or install it for your user:

```sh
npm install --global @stackradar/cli
```

The installed command is `stackradar`.

npm installs only the binary for your platform, from an optional dependency of
the `@stackradar/cli` package. Installing with `--omit=optional` leaves it out.

## Commands

```sh
stackradar --help
stackradar version
stackradar bundle --help
stackradar upload --help
stackradar sbom upload --help
stackradar auth --help
stackradar orgs list --help
stackradar members list --help
```

Create an upload bundle:

```sh
stackradar bundle --path .
```

By default, `bundle` writes `stackradar.zip` in the current working directory.
Use `--output <file>` to choose another path:

```sh
stackradar bundle --path . --output /tmp/stackradar.zip
```

Upload an existing bundle:

```sh
STACKRADAR_TOKEN=<token> stackradar upload stackradar.zip
```

The token can also be passed with `--token`. Use `--dry-run` to validate the
bundle and print upload metadata without sending it:

```sh
stackradar upload stackradar.zip --dry-run
```

`upload` sends the CLI name and version with each upload. Wrappers that run
the CLI, such as `stackradar-action`, set `STACKRADAR_INTEGRATION` to their own
name and version, which is sent alongside it (up to 200 characters).

When StackRadar already has the bundle from the same CI run, for example when
every job of a matrix uploads, `upload` does not send it again and prints
`Bundle already received:` with the existing upload. StackRadar matches on the
CI run attempt and commit, not on the bundle's contents, so jobs that bundle
different paths should pass `--always-send`.

## SBOM Upload

`stackradar sbom upload` sends SBOM files that your own tools build, such as
Syft, Trivy or cdxgen, into a stream. A stream holds the packages of the latest
upload under its name, and each upload replaces them.

```sh
stackradar sbom upload dist/ reports/*.cdx.json --stream web
```

Each path is a file, a folder or a glob. A folder contributes the SBOMs among
its top-level `.json` files and ignores the rest and any symbolic links; folders
are not searched recursively. A file reached through more than one path is sent
once. A file named directly must be an SBOM. Accepted formats are
CycloneDX 1.4 or later and SPDX 2.2 or 2.3, as JSON. One upload takes at most 20
files of up to 50 MiB each.

The stream defaults to the repository name from `GITHUB_REPOSITORY`. Without
it, a single file names the stream after the SBOM's root component: the
CycloneDX `metadata.component` or the SPDX document name, lowercased, without a
container image's tag or digest, so a scan of `rockylinux:9.2` goes into
`rockylinux`. Pass `--stream` when that name changes between builds, such as an
archive name with a version in it.

In GitHub Actions, pass the workflow's OIDC token. All files are sent together
as one upload, and their packages are combined into the stream:

```sh
STACKRADAR_TOKEN=<oidc-token> stackradar sbom upload dist/
```

Elsewhere, use a Project's Ingest Key. It uploads one file per stream. When both
a token and an Ingest Key are set, the token is used:

```sh
STACKRADAR_INGEST_KEY=<ingest-key> stackradar sbom upload sbom.spdx.json --stream web
```

With an Ingest Key, `--artifact-id` records which build the SBOM describes, such
as an image digest or a build ID, and the CLI prints a link to the stream:

```sh
STACKRADAR_INGEST_KEY=<ingest-key> stackradar sbom upload rocky.cdx.json --artifact-id sha256:...
```

`STACKRADAR_INGEST_URL` or `--ingest-url` changes where Ingest Key uploads go.
The CLI sends the stream name, the SBOM files, the artifact ID when given, and
its own name and version. Use `--dry-run` to check the files and print what
would be sent without sending it.

## Sign In and Read Your Organizations

Sign in with your browser to read what your StackRadar account can see:

```sh
stackradar auth login
stackradar orgs list
stackradar members list --org <slug>
```

`auth login` opens a StackRadar page where you approve the sign-in, and the
browser returns to the CLI on `127.0.0.1`. When the CLI runs on another machine,
for example over SSH, the browser cannot reach it: after you approve, copy the
address from the browser's address bar and paste it into the terminal. Use
`--no-browser` to print the address without opening a browser.

`orgs list` shows the organizations you belong to and your role in each.
`members list` shows an organization's members, their role, and whether they
have multi-factor authentication; only the organization's Owners can list
members. Both print a table, or the API's objects as a JSON array with
`--json`.

The sign-in is stored in `credentials.json` in the `stackradar` folder of your
user config directory (for example `~/.config/stackradar` on Linux and
`~/Library/Application Support/stackradar` on macOS), readable only by you, and
separately for each API URL. Access tokens are refreshed when they expire.

```sh
stackradar auth status   # where the sign-in comes from and when it expires
stackradar auth token    # print an access token for scripts
stackradar auth logout   # revoke the sign-in and delete it
```

- `STACKRADAR_API_TOKEN`: an access token to use instead of the stored sign-in.
- `STACKRADAR_API_URL` or `--api-url`: the StackRadar address, by default
  `https://stackradar.com`. It applies to `auth`, `orgs` and `members` only.

## Bundle Contents

Bundles contain:

- discovered dependency manifests and lockfiles
- Go `go.mod` files, except those under a `testdata` directory (`go.sum` and
  `go.work` are not sent)
- .NET `.csproj`, `.fsproj` and `.vbproj` project files, `packages.lock.json`
  and `packages.<Project>.lock.json`, `packages.config` and
  `packages.<Project>.config`, and `Directory.Packages.props`, except those
  under a `bin`, `obj` or `packages` directory (`Directory.Build.props`,
  `global.json`, `nuget.config` and `obj/project.assets.json` are not sent)
- `.nvmrc` and `.node-version` files in directories that also hold an npm
  manifest or lockfile
- `stackradar-manifest.json`, including CLI metadata, git commit/ref/branch
  context when available, clean/dirty git state when available, and per-file
  SHA-256 digests

Discovery honors repository ignore rules and skips dependency/vendor/build
directories that should not be uploaded as dependency evidence.

Only files under `--path` are bundled. When `--path` is below
`--repository-root` and a .NET project in it takes its package versions from a
`Directory.Packages.props` above `--path`, `bundle` prints a warning naming
that file. That covers a project with no `Directory.Packages.props` of its own
under `--path`, and one whose `Directory.Packages.props` imports one above
`--path`, either with
`$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, $(MSBuildThisFileDirectory)..))`
or with a relative path such as `../Directory.Packages.props`. Scan from the
repository root to include it.

### GitHub Actions

When `--path` is the repository root, `bundle` also reads GitHub Actions
workflows (`.github/workflows/*.yml` and `*.yaml`) and every `action.yml` or
`action.yaml`. These files are never added to the bundle. The manifest lists
only each file's path and the `uses:` values of its jobs and steps, exactly as
written, for example `actions/checkout@v4`. Nothing else from these files is
sent.

A file larger than 1 MiB, with invalid YAML, or with more than 1,000 `uses:`
values is listed without references, and a warning is printed. A `uses:` value
longer than 1,024 bytes is left out. Discovery reads at most 1,000 workflow and
action files.

The manifest lists at most 10,000 `uses:` values in total. Files are read in
path order, and the file that would go past that total, and every file after
it, is listed without references, with a warning. When a manifest would be
larger than 4 MiB, `bundle` lists every workflow and action file without
references, with a warning. If it is still larger than 4 MiB, the bundle is not
written. `upload` refuses a bundle whose manifest is larger than 4 MiB before
sending anything.

A repository with workflows but no dependency files can still be bundled. To
leave GitHub Actions out, pass `--exclude '.github/**'` and exclude any other
directories that hold `action.yml` files.

## Release Integrity

Every tagged release is built in GitHub Actions from a tag that points to a
commit on `main` with a successful `ci.yml` run for that exact commit.

The release workflow publishes:

- OS and architecture-specific archives
- a SHA-256 checksum file
- a keyless Sigstore signature bundle for the checksum file
- archive SBOMs in SPDX JSON format
- GitHub artifact attestations for every artifact listed in the checksum file
- SLSA provenance for every archive and SBOM listed in the checksum file

After the GitHub release is published, the release workflow builds the npm
packages from its archives, once the checksum signature and checksums are
verified, and stages them on npm with provenance. A maintainer approves them
with 2FA before anyone can install them.

Releases are created as drafts while GoReleaser uploads archives, checksums,
signatures, and SBOMs. SLSA provenance is attached to the same draft release.
The draft release is verified before publication: checksum signature, archive
checksums, artifact attestations, SLSA provenance, and a Linux binary smoke
test must all pass.

SBOM files are not signed individually. They are covered by the signed checksum
manifest, GitHub artifact attestations, and SLSA provenance. This avoids
redundant per-file signatures while still proving the released SBOM bytes.

The workflows pin third-party Actions to commit SHAs with version comments for
Renovate, pin the installed cosign and Syft versions, and intentionally keep
the SLSA generator reusable workflow tag-pinned because the SLSA generator and
verifier require a trusted reusable workflow ref.

## Verify a Release

Install the GitHub CLI, `cosign`, and `slsa-verifier`, then run:

```sh
REPO=stackradar/stackradar-cli
TAG=v0.1.0
VERSION="${TAG#v}"
WORKDIR="stackradar-${VERSION}-verify"

mkdir -p "$WORKDIR"
gh release download "$TAG" --repo "$REPO" --dir "$WORKDIR"
cd "$WORKDIR"

cosign verify-blob "stackradar_${VERSION}_checksums.txt" \
  --bundle "stackradar_${VERSION}_checksums.txt.sigstore.json" \
  --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

shasum -a 256 -c "stackradar_${VERSION}_checksums.txt"

artifacts=()
while read -r _ artifact; do
  case "$artifact" in
    *.tar.gz|*.zip|*.sbom.spdx.json)
      gh attestation verify "$artifact" \
        --repo "$REPO" \
        --signer-workflow "${REPO}/.github/workflows/release.yml" \
        --source-ref "refs/tags/${TAG}"
      artifacts+=("$artifact")
      ;;
  esac
done < "stackradar_${VERSION}_checksums.txt"

slsa-verifier verify-artifact "${artifacts[@]}" \
  --provenance-path "stackradar_${VERSION}_multiple.intoto.jsonl" \
  --source-uri "github.com/${REPO}" \
  --source-tag "$TAG"
```

To verify the npm packages, run `npm audit signatures` in a project that
installs `@stackradar/cli`. It checks the registry signatures and the provenance
attestations of every installed package.

## Development

```sh
make fmt-check
make vet
make test
make lint
make release-check
```

Build a local binary:

```sh
make build
```

Create a local GoReleaser snapshot:

```sh
make snapshot
```

Build the npm packages from the snapshot and install them with npx (needs
Node.js 18 or later):

```sh
make test-npm npm-packages
node scripts/test-npm-packages.mjs dist/npm-tarballs 0.0.0-next
```

Release process details are in [RELEASE.md](./RELEASE.md). Security reporting
instructions are in [SECURITY.md](./SECURITY.md).
