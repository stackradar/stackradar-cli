#!/bin/sh
# Tests install.sh against a fake release: fake curl, wget, cosign and uname
# commands serve local files, so no network is used.
#
# Usage: scripts/test-install.sh [shell]   (the shell that runs install.sh, default sh)
#
# A BusyBox shell built to prefer its own applets over PATH ignores the fakes.

set -u

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
SHELL_PATH="$(command -v "${1:-sh}")" || {
	echo "shell not found: ${1:-sh}" >&2
	exit 1
}
TMP="$(mktemp -d)" && [ -n "$TMP" ] && [ -d "$TMP" ] || {
	echo "could not create a temporary folder" >&2
	exit 1
}
trap 'rm -rf "$TMP"' EXIT

TAG="v1.2.3"
VERSION="1.2.3"
passed=0
failed=0

# Commands install.sh may use. The fakes come first on PATH; nothing else is on it,
# so a cosign, curl or wget on the runner does not change the result.
mkdir "$TMP/tools"
for tool in sh tar gzip sha256sum shasum mktemp rm mkdir cp mv chmod; do
	if path="$(command -v "$tool")"; then
		ln -s "$path" "$TMP/tools/$tool"
	fi
done

write_fake_binary() {
	cat >"$1" <<'EOF'
#!/bin/sh
echo "stackradar 1.2.3 (fake)"
EOF
	chmod 755 "$1"
}

# make_release <dir> [binary] [version]: archives for every platform, checksums and a signature bundle.
make_release() {
	release_version="${3:-$VERSION}"
	rm -rf "$1"
	mkdir -p "$1/content"
	if [ -n "${2:-}" ]; then
		cp "$2" "$1/content/stackradar"
	else
		write_fake_binary "$1/content/stackradar"
	fi
	echo "license" >"$1/content/LICENSE.md"
	echo "readme" >"$1/content/README.md"
	: >"$1/checksums"
	for platform in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
		archive="stackradar_${release_version}_${platform}.tar.gz"
		tar -czf "$1/$archive" -C "$1/content" LICENSE.md README.md stackradar
		echo "{}" >"$1/$archive.sbom.spdx.json"
		# The SBOM line comes first so a prefix match on the archive name would pick it.
		printf '%s  %s\n' "$(sha256_of "$1/$archive.sbom.spdx.json")" "$archive.sbom.spdx.json" >>"$1/checksums"
		printf '%s  %s\n' "$(sha256_of "$1/$archive")" "$archive" >>"$1/checksums"
	done
	mv "$1/checksums" "$1/stackradar_${release_version}_checksums.txt"
	echo "{}" >"$1/stackradar_${release_version}_checksums.txt.sigstore.json"
	rm -rf "$1/content"
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sum="$(sha256sum "$1")"
	else
		sum="$(shasum -a 256 "$1")"
	fi
	echo "${sum%% *}"
}

# Fresh fakes and folders for one test.
setup() {
	rm -rf "$TMP/case"
	mkdir -p "$TMP/case/fake" "$TMP/case/home" "$TMP/case/tmp"
	FAKE="$TMP/case/fake"
	RELEASE="$TMP/case/release"
	LOG="$TMP/case/downloads.log"
	OUT="$TMP/case/out"
	DIR="$TMP/case/bin dir"
	TOOLS="$TMP/tools"
	: >"$LOG"
	make_release "$RELEASE"
	fake_uname Linux x86_64
	fake_curl
}

fake_uname() {
	cat >"$FAKE/uname" <<EOF
#!/bin/sh
case "\$1" in
-s) echo "$1" ;;
-m) echo "$2" ;;
esac
EOF
	chmod 755 "$FAKE/uname"
}

fake_curl() {
	cat >"$FAKE/curl" <<EOF
#!/bin/sh
[ "\$1" = "-q" ] || { echo "curl called without -q first" >&2; exit 2; }
out=""
url=""
head=""
proto=""
tls=""
while [ "\$#" -gt 0 ]; do
	case "\$1" in
	--output) shift; out="\$1" ;;
	--write-out) shift ;;
	--proto) shift; proto="\$1" ;;
	--tlsv1.2) tls=1 ;;
	--head) head=1 ;;
	--retry) shift ;;
	-*) ;;
	*) url="\$1" ;;
	esac
	shift
done
[ "\$proto" = "=https" ] && [ -n "\$tls" ] || { echo "curl called without --proto =https --tlsv1.2" >&2; exit 2; }
printf 'curl %s\n' "\$url" >>"$LOG"
if [ -n "\$head" ]; then
	printf 'https://github.com/stackradar/stackradar-cli/releases/tag/$TAG'
	exit 0
fi
cp "$RELEASE/\${url##*/}" "\$out" 2>/dev/null || { echo "curl: (22) 404" >&2; exit 22; }
EOF
	chmod 755 "$FAKE/curl"
}

# fake_wget [gnu|unchecked]: a BusyBox-like wget; "gnu" must get --no-config, and
# "unchecked" is a BusyBox build that does not check TLS certificates.
fake_wget() {
	rm -f "$FAKE/curl"
	cat >"$FAKE/wget" <<EOF
#!/bin/sh
gnu=""
unchecked=""
[ "${1:-}" = "gnu" ] && gnu=1
[ "${1:-}" = "unchecked" ] && unchecked=1
if [ "\$1" = "--no-config" ] && [ "\$2" = "--version" ]; then
	if [ -n "\$gnu" ]; then echo "GNU Wget 1.25.0 built on linux-gnu."; exit 0; fi
	echo "wget: unrecognized option '--no-config'" >&2
	exit 1
fi
if [ "\$1" = "--no-config" ]; then
	[ -n "\$gnu" ] || { echo "wget: unrecognized option '--no-config'" >&2; exit 1; }
	shift
elif [ -n "\$gnu" ]; then
	echo "GNU wget called without --no-config" >&2
	exit 2
fi
if [ -n "\$unchecked" ]; then
	echo "wget: note: TLS certificate validation not implemented" >&2
fi
if [ "\$1" = "-S" ]; then
	printf 'wget -S %s\n' "\$3" >>"$LOG"
	printf '  HTTP/1.1 302 Found\r\n  Location: https://github.com/stackradar/stackradar-cli/releases/tag/v0.0.1\r\n' >&2
	printf 'Location: https://github.com/stackradar/stackradar-cli/releases/tag/v0.0.1 [following]\n' >&2
	printf '  HTTP/1.1 302 Found\r\n  location: https://github.com/stackradar/stackradar-cli/releases/tag/$TAG\r\n' >&2
	printf 'Location: https://github.com/stackradar/stackradar-cli/releases/tag/$TAG [following]\n' >&2
	printf '  HTTP/1.1 200 OK\r\n' >&2
	exit 0
fi
printf 'wget %s\n' "\$4" >>"$LOG"
cp "$RELEASE/\${4##*/}" "\$3" 2>/dev/null || { echo "wget: server returned error: HTTP/1.1 404 Not Found" >&2; exit 1; }
EOF
	chmod 755 "$FAKE/wget"
}

# fake_cosign <exit status>
fake_cosign() {
	cat >"$FAKE/cosign" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >"$TMP/case/cosign.args"
exit $1
EOF
	chmod 755 "$FAKE/cosign"
}

# run_install [VAR=value...]: pipes install.sh to the shell, as users do.
run_install() {
	cat "$ROOT/install.sh" | env -i PATH="$FAKE:$TOOLS" HOME="$TMP/case/home" TMPDIR="$TMP/case/tmp" \
		STACKRADAR_INSTALL_DIR="$DIR" "$@" "$SHELL_PATH" >"$OUT" 2>&1
	status=$?
}

# rebuild_archive <folder> <member...>: replaces the linux_amd64 archive and its checksum line.
rebuild_archive() {
	archive="stackradar_${VERSION}_linux_amd64.tar.gz"
	checksums="$RELEASE/stackradar_${VERSION}_checksums.txt"
	folder="$1"
	shift
	tar -czf "$RELEASE/$archive" -C "$folder" "$@"
	grep -v "  $archive\$" "$checksums" >"$checksums.new"
	printf '%s  %s\n' "$(sha256_of "$RELEASE/$archive")" "$archive" >>"$checksums.new"
	mv "$checksums.new" "$checksums"
}

# tools_without <command...>: a copy of the tools folder without those commands.
tools_without() {
	TOOLS="$TMP/case/tools"
	mkdir "$TOOLS"
	for link in "$TMP/tools"/*; do
		skip=""
		for name in "$@"; do
			[ "${link##*/}" = "$name" ] && skip=1
		done
		[ -n "$skip" ] || ln -s "$(readlink "$link")" "$TOOLS/${link##*/}"
	done
}

pass() {
	passed=$((passed + 1))
	echo "ok - $1"
}

failure() {
	failed=$((failed + 1))
	echo "not ok - $1: $2"
	sed 's/^/    /' "$OUT"
}

# check <name> <expected status: 0 or error> [text that must be in the output...]
check() {
	name="$1"
	expected="$2"
	shift 2
	if [ "$expected" = "0" ] && [ "$status" -ne 0 ]; then
		failure "$name" "exited with $status"
		return 1
	fi
	if [ "$expected" = "error" ] && [ "$status" -eq 0 ]; then
		failure "$name" "exited with 0"
		return 1
	fi
	for text in "$@"; do
		if ! grep -F -q -e "$text" "$OUT"; then
			failure "$name" "output lacks: $text"
			return 1
		fi
	done
	if [ "$expected" = "0" ]; then
		if [ ! -x "$DIR/stackradar" ] || [ "$("$DIR/stackradar" version)" != "stackradar 1.2.3 (fake)" ]; then
			failure "$name" "stackradar is not installed in $DIR"
			return 1
		fi
		if [ "$(ls -A "$DIR")" != "stackradar" ]; then
			failure "$name" "stray files in $DIR: $(ls -A "$DIR")"
			return 1
		fi
	fi
	if [ -n "$(ls -A "$TMP/case/tmp")" ]; then
		failure "$name" "temporary files left behind"
		return 1
	fi
	pass "$name"
}

refute_output() {
	if grep -F -q -e "$2" "$OUT"; then
		failure "$1" "output contains: $2"
		return 1
	fi
	return 0
}

downloaded() {
	if ! grep -F -q -e "$2" "$LOG"; then
		failure "$1" "did not download $2"
		return 1
	fi
	return 0
}

# check_installs_nothing <name> [text...]: runs the current setup into an empty
# folder and over an earlier install; both must fail and change nothing.
check_installs_nothing() {
	name="$1"
	shift
	run_install
	if [ -d "$DIR" ] && [ -n "$(ls -A "$DIR")" ]; then
		failure "$name" "files left in $DIR: $(ls -A "$DIR")"
		return
	fi
	check "$name (empty folder)" error "$@" || return

	mkdir -p "$DIR"
	printf '#!/bin/sh\necho old\n' >"$DIR/stackradar"
	chmod 755 "$DIR/stackradar"
	run_install
	if [ "$(cat "$DIR/stackradar")" != "$(printf '#!/bin/sh\necho old')" ] || [ "$(ls -A "$DIR")" != "stackradar" ]; then
		failure "$name" "the earlier install changed: $(ls -A "$DIR")"
		return
	fi
	check "$name (earlier install)" error "$@"
}

test_installs_latest() {
	setup
	run_install
	check "installs the latest release" 0 \
		"downloading StackRadar CLI $TAG for linux/amd64" \
		"signature of stackradar_${VERSION}_checksums.txt was not checked" \
		"verified the SHA-256 checksum of stackradar_${VERSION}_linux_amd64.tar.gz" \
		"stackradar 1.2.3 (fake)" \
		"is not on your PATH" \
		"export PATH='$DIR':\"\$PATH\"" &&
		downloaded "latest lookup" "curl https://github.com/stackradar/stackradar-cli/releases/latest" &&
		downloaded "archive" "curl https://github.com/stackradar/stackradar-cli/releases/download/$TAG/stackradar_${VERSION}_linux_amd64.tar.gz" &&
		downloaded "checksums" "curl https://github.com/stackradar/stackradar-cli/releases/download/$TAG/stackradar_${VERSION}_checksums.txt"
	if grep -q sigstore "$LOG"; then
		failure "no bundle without cosign" "downloaded the signature bundle"
	fi
}

test_replaces_earlier_install() {
	setup
	mkdir -p "$DIR"
	printf '#!/bin/sh\necho old\n' >"$DIR/stackradar"
	run_install
	check "replaces an earlier install" 0
}

test_version_with_and_without_v() {
	for requested in "$VERSION" "$TAG"; do
		setup
		run_install STACKRADAR_VERSION="$requested"
		check "installs STACKRADAR_VERSION=$requested" 0 "downloading StackRadar CLI $TAG" &&
			downloaded "pinned archive" "/download/$TAG/stackradar_${VERSION}_linux_amd64.tar.gz"
		if grep -q /latest "$LOG"; then
			failure "pinned version skips latest lookup" "looked up the latest release"
		fi
	done
	setup
	run_install STACKRADAR_VERSION=latest
	check "installs STACKRADAR_VERSION=latest" 0 && downloaded "latest lookup" "/releases/latest"
}

test_rejects_bad_versions() {
	for requested in "1.2" "v1.2.3.4" "vv1.2.3" "1.2.3-" "1.2.3+a+b" "../1.2.3" "1.2.3;id" "1.2.3 " " 1.2.3" "$(printf '1.2.3\nv1.2.3')"; do
		setup
		run_install STACKRADAR_VERSION="$requested"
		label="$(printf '%s' "$requested" | tr '\n' '~')"
		check "rejects STACKRADAR_VERSION='$label'" error "STACKRADAR_VERSION must be latest or a version" || continue
		if [ -s "$LOG" ]; then
			failure "rejects STACKRADAR_VERSION='$label'" "downloaded something"
		fi
	done
}

test_path_message_hidden_when_on_path() {
	setup
	cat "$ROOT/install.sh" | env -i PATH="$FAKE:$TMP/tools:$DIR" HOME="$TMP/case/home" TMPDIR="$TMP/case/tmp" \
		STACKRADAR_INSTALL_DIR="$DIR" "$SHELL_PATH" >"$OUT" 2>&1
	status=$?
	check "no PATH message when the folder is on PATH" 0 && refute_output "no PATH message" "not on your PATH"
}

test_default_folder() {
	setup
	DIR="$TMP/case/home/.local/bin"
	cat "$ROOT/install.sh" | env -i PATH="$FAKE:$TMP/tools" HOME="$TMP/case/home" TMPDIR="$TMP/case/tmp" \
		"$SHELL_PATH" >"$OUT" 2>&1
	status=$?
	check "installs into ~/.local/bin by default" 0 "installed $DIR/stackradar"
}

test_requires_home_or_folder() {
	setup
	cat "$ROOT/install.sh" | env -i PATH="$FAKE:$TMP/tools" TMPDIR="$TMP/case/tmp" "$SHELL_PATH" >"$OUT" 2>&1
	status=$?
	check "needs HOME or STACKRADAR_INSTALL_DIR" error "HOME is not set; set STACKRADAR_INSTALL_DIR"
}

test_wget() {
	for kind in busybox gnu; do
		setup
		if [ "$kind" = "gnu" ]; then fake_wget gnu; else fake_wget; fi
		run_install
		check "installs the latest release with $kind wget" 0 "downloading StackRadar CLI $TAG" &&
			downloaded "wget archive" "wget https://github.com/stackradar/stackradar-cli/releases/download/$TAG/stackradar_${VERSION}_linux_amd64.tar.gz"
	done
}

test_cosign_verifies() {
	setup
	fake_cosign 0
	run_install
	check "verifies the signature with cosign" 0 "verified the signature of stackradar_${VERSION}_checksums.txt with cosign" &&
		downloaded "bundle" "/download/$TAG/stackradar_${VERSION}_checksums.txt.sigstore.json" || return
	expected="verify-blob $TMP/case/tmp/"
	identity="--certificate-identity https://github.com/stackradar/stackradar-cli/.github/workflows/release.yml@refs/tags/$TAG --certificate-oidc-issuer https://token.actions.githubusercontent.com"
	args="$(cat "$TMP/case/cosign.args")"
	case "$args" in
	"$expected"*"/stackradar_${VERSION}_checksums.txt --bundle "*"/stackradar_${VERSION}_checksums.txt.sigstore.json $identity") ;;
	*) failure "cosign arguments" "$args" ;;
	esac
}

test_cosign_fails() {
	setup
	fake_cosign 1
	check_installs_nothing "stops when cosign cannot verify" "Update cosign and try again"
}

test_corrupted_archive() {
	setup
	printf 'x' >>"$RELEASE/stackradar_${VERSION}_linux_amd64.tar.gz"
	check_installs_nothing "stops on a corrupted archive" "checksum mismatch for stackradar_${VERSION}_linux_amd64.tar.gz"
}

test_wrong_checksum() {
	setup
	checksums="$RELEASE/stackradar_${VERSION}_checksums.txt"
	archive="stackradar_${VERSION}_linux_amd64.tar.gz"
	grep -v "  $archive\$" "$checksums" >"$checksums.new"
	printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "$archive" >>"$checksums.new"
	mv "$checksums.new" "$checksums"
	check_installs_nothing "stops on a wrong checksum" "checksum mismatch for $archive"
}

test_missing_checksum_line() {
	setup
	checksums="$RELEASE/stackradar_${VERSION}_checksums.txt"
	grep -v "  stackradar_${VERSION}_linux_amd64.tar.gz\$" "$checksums" >"$checksums.new"
	mv "$checksums.new" "$checksums"
	check_installs_nothing "stops when the checksum line is missing" "has no checksum for stackradar_${VERSION}_linux_amd64.tar.gz"
}

test_missing_archive() {
	setup
	rm "$RELEASE/stackradar_${VERSION}_linux_amd64.tar.gz"
	check_installs_nothing "stops when the download fails" "could not download"
}

test_binary_that_does_not_run() {
	setup
	fake_uname Darwin arm64
	printf '#!/bin/sh\nexit 1\n' >"$TMP/case/broken"
	make_release "$RELEASE" "$TMP/case/broken"
	check_installs_nothing "says macOS 13 is needed when the binary does not run" "It needs macOS 13 or later"
}

test_darwin_arm64() {
	setup
	fake_uname Darwin arm64
	run_install
	check "installs on macOS arm64" 0 "for darwin/arm64" && downloaded "darwin archive" "stackradar_${VERSION}_darwin_arm64.tar.gz"
}

test_linux_aarch64() {
	setup
	fake_uname Linux aarch64
	run_install
	check "installs on Linux aarch64" 0 "for linux/arm64"
}

test_unsupported_systems() {
	setup
	fake_uname MINGW64_NT-10.0 x86_64
	check_installs_nothing "points Windows shells to PowerShell" "irm https://stackradar.com/install.ps1 | iex"
	setup
	fake_uname FreeBSD amd64
	check_installs_nothing "stops on an unsupported OS" "unsupported operating system: FreeBSD"
	setup
	fake_uname Linux i686
	check_installs_nothing "stops on an unsupported architecture" "unsupported architecture: i686"
}

test_truncated_script() {
	setup
	lines="$(wc -l <"$ROOT/install.sh")"
	for keep in $((lines / 2)) $((lines - 1)); do
		head -n "$keep" "$ROOT/install.sh" | env -i PATH="$FAKE:$TMP/tools" HOME="$TMP/case/home" TMPDIR="$TMP/case/tmp" \
			STACKRADAR_INSTALL_DIR="$DIR" "$SHELL_PATH" >"$OUT" 2>&1
		if [ -s "$LOG" ] || [ -e "$DIR" ]; then
			failure "a truncated script ($keep lines) does nothing" "it downloaded or installed something"
		else
			pass "a truncated script ($keep lines) does nothing"
		fi
	done
}

test_cosign_missing_bundle() {
	setup
	fake_cosign 0
	rm "$RELEASE/stackradar_${VERSION}_checksums.txt.sigstore.json"
	check_installs_nothing "stops when the signature bundle is missing" "could not download https://github.com/stackradar/stackradar-cli/releases/download/$TAG/stackradar_${VERSION}_checksums.txt.sigstore.json"
}

test_prerelease_versions() {
	for requested in "1.2.3-rc.1" "v1.2.3+build.5"; do
		setup
		pinned="v${requested#v}"
		make_release "$RELEASE" "" "${pinned#v}"
		fake_cosign 0
		run_install STACKRADAR_VERSION="$requested"
		if ! check "installs STACKRADAR_VERSION=$requested" 0 "downloading StackRadar CLI $pinned" ||
			! downloaded "prerelease archive" "/download/$pinned/stackradar_${pinned#v}_linux_amd64.tar.gz"; then
			continue
		fi
		case "$(cat "$TMP/case/cosign.args")" in
		*"--certificate-identity https://github.com/stackradar/stackradar-cli/.github/workflows/release.yml@refs/tags/$pinned "*) ;;
		*) failure "cosign identity for $requested" "$(cat "$TMP/case/cosign.args")" ;;
		esac
	done
}

test_archive_without_binary() {
	setup
	mkdir "$TMP/case/content"
	echo "readme" >"$TMP/case/content/README.md"
	rebuild_archive "$TMP/case/content" README.md
	check_installs_nothing "stops when the archive has no stackradar" "could not extract stackradar from"
}

test_archive_with_symlink() {
	setup
	mkdir "$TMP/case/content"
	ln -s /bin/sh "$TMP/case/content/stackradar"
	rebuild_archive "$TMP/case/content" stackradar
	check_installs_nothing "stops when stackradar in the archive is a symlink" "does not contain stackradar"
}

test_folder_in_the_way() {
	setup
	mkdir -p "$DIR/stackradar"
	echo "keep" >"$DIR/stackradar/file"
	run_install
	if [ "$(cat "$DIR/stackradar/file")" != "keep" ] || [ "$(ls -A "$DIR")" != "stackradar" ] || [ "$(ls -A "$DIR/stackradar")" != "file" ]; then
		failure "stops when stackradar is a folder" "the folder changed: $(ls -A "$DIR" "$DIR/stackradar")"
		return
	fi
	check "stops when stackradar is a folder" error "stackradar is a folder. Remove it and try again"
}

test_checksum_tools() {
	if [ -e "$TMP/tools/shasum" ]; then
		setup
		tools_without sha256sum
		run_install
		check "uses shasum without sha256sum" 0 "verified the SHA-256 checksum"
	fi
	setup
	tools_without sha256sum shasum
	run_install
	check "needs sha256sum or shasum" error "sha256sum or shasum is required"
}

test_path_line_is_quoted() {
	setup
	DIR="$TMP/case/it's \$(echo no) \"dir\""
	run_install
	check "installs into a folder with quotes and \$ in its name" 0 "is not on your PATH" || return
	line="$(grep '^  export PATH=' "$OUT")"
	result="$(env -i PATH=/nowhere /bin/sh -c "$line; printf '%s' \"\$PATH\"")"
	if [ "$result" != "$DIR:/nowhere" ]; then
		failure "the PATH line keeps the folder name as it is" "$line gave $result"
	else
		pass "the PATH line keeps the folder name as it is"
	fi
}

test_wget_without_certificate_checks() {
	setup
	fake_wget unchecked
	check_installs_nothing "stops when wget does not check certificates and cosign is missing" "this wget does not check TLS certificates"
	setup
	fake_wget unchecked
	fake_cosign 0
	run_install
	check "installs with an unchecked wget when cosign verifies the signature" 0 "verified the signature of stackradar_${VERSION}_checksums.txt with cosign"
	setup
	fake_wget unchecked
	fake_cosign 1
	check_installs_nothing "stops with an unchecked wget when cosign cannot verify" "Update cosign and try again"
}

test_installs_latest
test_replaces_earlier_install
test_version_with_and_without_v
test_rejects_bad_versions
test_path_message_hidden_when_on_path
test_default_folder
test_requires_home_or_folder
test_wget
test_cosign_verifies
test_cosign_fails
test_corrupted_archive
test_wrong_checksum
test_missing_checksum_line
test_missing_archive
test_binary_that_does_not_run
test_darwin_arm64
test_linux_aarch64
test_unsupported_systems
test_truncated_script
test_cosign_missing_bundle
test_prerelease_versions
test_archive_without_binary
test_archive_with_symlink
test_folder_in_the_way
test_checksum_tools
test_path_line_is_quoted
test_wget_without_certificate_checks

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
