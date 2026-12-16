#!/bin/sh
# Installs the StackRadar CLI on macOS or Linux.
#
#   curl -fsSL https://stackradar.com/install | sh
#
# STACKRADAR_VERSION      release to install, such as v0.4.1 (default: latest)
# STACKRADAR_INSTALL_DIR  folder to install into (default: $HOME/.local/bin)
#
# The archive is checked against the release's SHA-256 checksums. When cosign is
# installed, the checksums file's signature is verified too.

set -u

REPO="stackradar/stackradar-cli"
RELEASES="https://github.com/$REPO/releases"

work_dir=""
staged=""
gnu_wget=""
unchecked_tls=""

say() {
	printf 'stackradar install: %s\n' "$*"
}

fail() {
	printf 'stackradar install: error: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	if [ -n "$staged" ]; then
		rm -f "$staged"
	fi
	if [ -n "$work_dir" ]; then
		rm -rf "$work_dir"
	fi
}

has() {
	command -v "$1" >/dev/null 2>&1
}

is_digits() {
	case "$1" in
	'' | *[!0-9]*) return 1 ;;
	esac
	return 0
}

# Prints the tag (with a leading v) for a version such as 0.4.1 or v0.4.1-rc.1, or fails.
normalize_tag() {
	case "$1" in
	'' | *[!0-9A-Za-z.+-]*) return 1 ;;
	esac
	v="${1#v}"
	major="${v%%.*}"
	[ "$major" != "$v" ] || return 1
	rest="${v#*.}"
	minor="${rest%%.*}"
	[ "$minor" != "$rest" ] || return 1
	rest="${rest#*.}"
	patch="${rest%%[-+]*}"
	suffix="${rest#"$patch"}"
	is_digits "$major" && is_digits "$minor" && is_digits "$patch" || return 1
	case "$suffix" in
	'') ;;
	[-+]*)
		suffix="${suffix#?}"
		case "$suffix" in
		'' | *[!0-9A-Za-z.-]*) return 1 ;;
		esac
		;;
	*) return 1 ;;
	esac
	printf 'v%s\n' "$v"
}

# GNU wget reads wgetrc files, which can turn off certificate checks; BusyBox wget has no such option.
wget_cmd() {
	if [ -n "$gnu_wget" ]; then
		wget --no-config "$@"
	else
		wget "$@"
	fi
}

# Some BusyBox builds download over TLS without checking certificates, and only print a note.
note_unchecked_tls() {
	case "$1" in
	*"certificate validation not implemented"*) unchecked_tls=1 ;;
	esac
}

download() {
	if has curl; then
		curl -q --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 --output "$2" "$1"
		return
	fi
	errors="$(wget_cmd -q -O "$2" "$1" 2>&1)"
	status=$?
	note_unchecked_tls "$errors"
	if [ "$status" -ne 0 ] && [ -n "$errors" ]; then
		printf '%s\n' "$errors" >&2
	fi
	return "$status"
}

# Prints the URL that the latest release address redirects to.
latest_url() {
	if has curl; then
		curl -q --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
			--head --output /dev/null --write-out '%{url_effective}' "$RELEASES/latest"
		return
	fi
	headers="$(wget_cmd -S --spider "$RELEASES/latest" 2>&1)" || return 1
	location=""
	cr="$(printf '\r')"
	while IFS= read -r line || [ -n "$line" ]; do
		line="${line%"$cr"}"
		line="${line#"${line%%[! ]*}"}"
		case "$line" in
		[Ll]ocation:*)
			location="${line#*:}"
			location="${location# }"
			location="${location% \[following\]}"
			;;
		esac
	done <<EOF
$headers
EOF
	printf '%s\n' "$location"
}

sha256() {
	if has sha256sum; then
		sum="$(sha256sum "$1")" || return 1
	else
		sum="$(shasum -a 256 "$1")" || return 1
	fi
	printf '%s\n' "${sum%% *}"
}

# Prints the checksum listed for exactly the file name $2 in the checksums file $1.
listed_checksum() {
	while IFS= read -r line || [ -n "$line" ]; do
		hash="${line%%  *}"
		name="${line#*  }"
		if [ "$name" = "$2" ] && [ "$hash" != "$line" ]; then
			case "$hash" in
			*[!0-9a-f]*) return 1 ;;
			esac
			[ "${#hash}" -eq 64 ] || return 1
			printf '%s\n' "$hash"
			return 0
		fi
	done <"$1"
	return 1
}

# Prints $1 as a single-quoted shell word.
quote() {
	rest="$1"
	quoted=""
	while :; do
		case "$rest" in
		*"'"*)
			quoted="$quoted${rest%%"'"*}'\\''"
			rest="${rest#*"'"}"
			;;
		*)
			printf "'%s%s'" "$quoted" "$rest"
			return
			;;
		esac
	done
}

main() {
	trap cleanup EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM

	case "$(uname -s)" in
	Darwin) os="darwin" ;;
	Linux) os="linux" ;;
	MINGW* | MSYS* | CYGWIN*)
		fail "this script does not support Windows. In PowerShell, run: irm https://stackradar.com/install.ps1 | iex"
		;;
	*) fail "unsupported operating system: $(uname -s). Download a release from $RELEASES" ;;
	esac

	case "$(uname -m)" in
	x86_64 | amd64) arch="amd64" ;;
	arm64 | aarch64) arch="arm64" ;;
	*) fail "unsupported architecture: $(uname -m). Download a release from $RELEASES" ;;
	esac

	has curl || has wget || fail "curl or wget is required"
	if ! has curl; then
		case "$(wget --no-config --version 2>&1)" in
		*"GNU Wget"*) gnu_wget=1 ;;
		esac
	fi
	has tar || fail "tar is required"
	has sha256sum || has shasum || fail "sha256sum or shasum is required"

	install_dir="${STACKRADAR_INSTALL_DIR:-}"
	if [ -z "$install_dir" ]; then
		[ -n "${HOME:-}" ] || fail "HOME is not set; set STACKRADAR_INSTALL_DIR to the folder to install into"
		install_dir="$HOME/.local/bin"
	fi

	requested="${STACKRADAR_VERSION:-latest}"
	if [ "$requested" = "latest" ]; then
		url="$(latest_url)" || fail "could not look up the latest release at $RELEASES/latest"
		tag="$(normalize_tag "${url##*/}")" || fail "could not find the latest release at $RELEASES/latest"
	else
		tag="$(normalize_tag "$requested")" || fail "STACKRADAR_VERSION must be latest or a version such as v0.4.1"
	fi
	version="${tag#v}"

	archive="stackradar_${version}_${os}_${arch}.tar.gz"
	checksums="stackradar_${version}_checksums.txt"
	base="$RELEASES/download/$tag"

	work_dir="$(mktemp -d "${TMPDIR:-/tmp}/stackradar.XXXXXX")" || fail "could not create a temporary folder"

	say "downloading StackRadar CLI $tag for $os/$arch"
	download "$base/$archive" "$work_dir/$archive" || fail "could not download $base/$archive"
	download "$base/$checksums" "$work_dir/$checksums" || fail "could not download $base/$checksums"

	if [ -n "$unchecked_tls" ] && ! has cosign; then
		fail "this wget does not check TLS certificates, so the download cannot be trusted. Install curl, or install cosign to verify the release signature, and try again"
	fi

	if has cosign; then
		download "$base/$checksums.sigstore.json" "$work_dir/$checksums.sigstore.json" ||
			fail "could not download $base/$checksums.sigstore.json"
		cosign verify-blob "$work_dir/$checksums" \
			--bundle "$work_dir/$checksums.sigstore.json" \
			--certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$tag" \
			--certificate-oidc-issuer "https://token.actions.githubusercontent.com" ||
			fail "cosign could not verify the signature of $checksums. Update cosign and try again"
		say "verified the signature of $checksums with cosign"
	else
		say "cosign is not installed, so the signature of $checksums was not checked"
	fi

	expected="$(listed_checksum "$work_dir/$checksums" "$archive")" || fail "$checksums has no checksum for $archive"
	actual="$(sha256 "$work_dir/$archive")" || fail "could not compute the checksum of $archive"
	[ "$actual" = "$expected" ] || fail "checksum mismatch for $archive: expected $expected, got $actual"
	say "verified the SHA-256 checksum of $archive"

	mkdir "$work_dir/extract" || fail "could not create a temporary folder"
	tar -xzf "$work_dir/$archive" -C "$work_dir/extract" stackradar || fail "could not extract stackradar from $archive"
	if [ ! -f "$work_dir/extract/stackradar" ] || [ -L "$work_dir/extract/stackradar" ]; then
		fail "$archive does not contain stackradar"
	fi

	mkdir -p -- "$install_dir" || fail "could not create $install_dir"
	install_dir="$(CDPATH='' cd -- "$install_dir" && pwd)" || fail "could not open $install_dir"
	if [ -d "$install_dir/stackradar" ]; then
		fail "$install_dir/stackradar is a folder. Remove it and try again"
	fi
	staged="$(mktemp "$install_dir/.stackradar.XXXXXX")" || fail "could not write to $install_dir"
	cp "$work_dir/extract/stackradar" "$staged" || fail "could not write to $install_dir"
	chmod 755 "$staged" || fail "could not make $staged executable"

	if ! printed="$("$staged" version 2>&1)"; then
		if [ "$os" = "darwin" ]; then
			fail "the StackRadar CLI did not run. It needs macOS 13 or later"
		fi
		fail "the StackRadar CLI did not run on this system"
	fi

	mv -f "$staged" "$install_dir/stackradar" || fail "could not move stackradar into $install_dir"
	staged=""

	say "installed $install_dir/stackradar"
	printf '%s\n' "$printed"

	case ":${PATH:-}:" in
	*":$install_dir:"*) ;;
	*)
		say "$install_dir is not on your PATH. To add it, put this line in your shell profile:"
		# shellcheck disable=SC2016 # $PATH is meant to stay unexpanded in the printed line.
		printf '\n  export PATH=%s:"$PATH"\n\n' "$(quote "$install_dir")"
		;;
	esac
}

main "$@"
