# Tests install.ps1 against a fake release: an Invoke-WebRequest function in this
# scope serves local files, so no network is used. Runs in Windows PowerShell 5.1
# and PowerShell 7. Elsewhere it only checks that install.ps1 refuses to run.
#
# Usage: scripts/test-install.ps1 [-Binary <stackradar.exe>]
# Without -Binary it builds the CLI with go to use as the binary in the fake release.

param([string]$Binary)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent $PSScriptRoot
$installPath = Join-Path $root 'install.ps1'
$installScript = [IO.File]::ReadAllText($installPath)
$tag = 'v1.2.3'
$version = '1.2.3'
$latestUrl = 'https://github.com/stackradar/stackradar-cli/releases/latest'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('stackradar-test-' + [Guid]::NewGuid().ToString('N'))
$script:passed = 0
$script:failed = 0
$script:responseStyle = '5.1'

function Invoke-WebRequest {
	param([string]$Uri, [string]$OutFile, [string]$Method, [switch]$UseBasicParsing)
	if (-not $UseBasicParsing) {
		throw 'Invoke-WebRequest was called without -UseBasicParsing'
	}
	Add-Content -LiteralPath $script:log -Value $Uri
	# Script scope: install.ps1's own variables are visible here by dynamic scoping.
	if ($Uri -ceq $script:latestUrl) {
		$final = [uri]"https://github.com/stackradar/stackradar-cli/releases/tag/$($script:tag)"
		if ($script:responseStyle -eq '7') {
			return [pscustomobject]@{ BaseResponse = [pscustomobject]@{ RequestMessage = [pscustomobject]@{ RequestUri = $final } } }
		}
		return [pscustomobject]@{ BaseResponse = [pscustomobject]@{ ResponseUri = $final } }
	}
	$source = Join-Path $script:release ($Uri.Substring($Uri.LastIndexOf('/') + 1))
	if (-not (Test-Path -LiteralPath $source)) {
		throw "The remote server returned an error: (404) Not Found."
	}
	Copy-Item -LiteralPath $source -Destination $OutFile
}

function Get-Sha256([string]$Path) {
	(Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function New-Release([string]$Dir, [string]$ReleaseVersion = $version) {
	if (Test-Path -LiteralPath $Dir) {
		Remove-Item -LiteralPath $Dir -Recurse -Force
	}
	New-Item -ItemType Directory -Path $Dir | Out-Null
	$text = Join-Path $Dir 'text.md'
	Set-Content -LiteralPath $text -Value 'text'
	$lines = @()
	foreach ($arch in 'amd64', 'arm64') {
		$archive = "stackradar_${ReleaseVersion}_windows_${arch}.zip"
		$zip = [IO.Compression.ZipFile]::Open((Join-Path $Dir $archive), 'Create')
		try {
			[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $text, 'LICENSE.md')
			[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $text, 'README.md')
			[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $script:binaryPath, 'stackradar.exe')
		} finally {
			$zip.Dispose()
		}
		Set-Content -LiteralPath (Join-Path $Dir "$archive.sbom.spdx.json") -Value '{}'
		# The SBOM line comes first so a prefix match on the archive name would pick it.
		$lines += "$(Get-Sha256 (Join-Path $Dir "$archive.sbom.spdx.json"))  $archive.sbom.spdx.json"
		$lines += "$(Get-Sha256 (Join-Path $Dir $archive))  $archive"
	}
	Remove-Item -LiteralPath $text
	[IO.File]::WriteAllText((Join-Path $Dir "stackradar_${ReleaseVersion}_checksums.txt"), (($lines -join "`n") + "`n"))
	Set-Content -LiteralPath (Join-Path $Dir "stackradar_${ReleaseVersion}_checksums.txt.sigstore.json") -Value '{}'
}

function Initialize-Case {
	$case = Join-Path $tmp 'case'
	if (Test-Path -LiteralPath $case) {
		Remove-Item -LiteralPath $case -Recurse -Force
	}
	$script:case = $case
	$script:fake = Join-Path $case 'fake'
	$script:release = Join-Path $case 'release'
	$script:log = Join-Path $case 'downloads.log'
	$script:caseTemp = Join-Path $case 'temp'
	$script:dir = Join-Path $case 'bin dir'
	$script:responseStyle = '5.1'
	New-Item -ItemType Directory -Path $script:fake, $script:caseTemp | Out-Null
	[IO.File]::WriteAllText($script:log, '')
	New-Release $script:release
}

function New-FakeCosign([int]$ExitCode) {
	$argsFile = Join-Path $script:case 'cosign.args'
	Set-Content -LiteralPath (Join-Path $script:fake 'cosign.cmd') -Encoding Ascii -Value @(
		'@echo off'
		"echo %* > `"$argsFile`""
		"exit /b $ExitCode"
	)
}

# Runs install.ps1 the way users do, with a clean set of the variables it reads.
function Invoke-Install([hashtable]$Environment = @{}) {
	$values = @{
		STACKRADAR_VERSION = $null
		STACKRADAR_INSTALL_DIR = $script:dir
		PROCESSOR_ARCHITECTURE = 'AMD64'
		PROCESSOR_ARCHITEW6432 = $null
		Path = "$($script:fake);$env:SystemRoot\System32"
		TEMP = $script:caseTemp
		TMP = $script:caseTemp
	}
	foreach ($key in $Environment.Keys) {
		$values[$key] = $Environment[$key]
	}
	$saved = @{}
	foreach ($key in $values.Keys) {
		$saved[$key] = [Environment]::GetEnvironmentVariable($key)
		[Environment]::SetEnvironmentVariable($key, $values[$key])
	}
	$output = New-Object Collections.ArrayList
	$script:installError = $null
	# Users run install.ps1 at a prompt with the default preferences; it must leave them as they are.
	$ErrorActionPreference = 'Continue'
	$ProgressPreference = 'Continue'
	$protocol = [Net.ServicePointManager]::SecurityProtocol
	try {
		Invoke-Expression $installScript *>&1 | ForEach-Object { [void]$output.Add("$_") }
	} catch {
		$script:installError = $_.Exception.Message
		[void]$output.Add($script:installError)
	} finally {
		foreach ($key in $saved.Keys) {
			[Environment]::SetEnvironmentVariable($key, $saved[$key])
		}
	}
	$script:output = $output -join "`n"
	foreach ($name in 'repo', 'tag', 'installDir', 'archive', 'workDir') {
		if (Get-Variable -Name $name -Scope Local -ErrorAction SilentlyContinue) {
			$script:installError = "install.ps1 left `$$name in the caller's scope"
		}
	}
	if ([Net.ServicePointManager]::SecurityProtocol -ne $protocol) {
		$script:installError = "install.ps1 left SecurityProtocol at $([Net.ServicePointManager]::SecurityProtocol)"
	}
	if ($ErrorActionPreference -ne 'Continue' -or $ProgressPreference -ne 'Continue') {
		$script:installError = "install.ps1 changed the caller's preferences"
	}
	$ErrorActionPreference = 'Stop'
}

function Pass([string]$Name) {
	$script:passed++
	Write-Host "ok - $Name"
}

function Fail([string]$Name, [string]$Why) {
	$script:failed++
	Write-Host "not ok - ${Name}: $Why"
	foreach ($line in ($script:output -split "`n")) {
		Write-Host "    $line"
	}
}

function Get-DirEntries([string]$Dir) {
	if (-not (Test-Path -LiteralPath $Dir)) {
		return @()
	}
	@(Get-ChildItem -LiteralPath $Dir -Force | ForEach-Object { $_.Name })
}

# Assert-Result <name> <success|error> [text that must be in the output...]
function Assert-Result([string]$Name, [string]$Expected, [string[]]$Texts = @(), [string]$Dir = $script:dir) {
	if ($Expected -eq 'success' -and $script:installError) {
		Fail $Name "failed: $($script:installError)"
		return $false
	}
	if ($Expected -eq 'error' -and -not $script:installError) {
		Fail $Name 'succeeded'
		return $false
	}
	foreach ($text in $Texts) {
		if (-not $script:output.Contains($text)) {
			Fail $Name "output lacks: $text"
			return $false
		}
	}
	if ($Expected -eq 'success') {
		$entries = @(Get-DirEntries $Dir)
		if (($entries -join ',') -ne 'stackradar.exe') {
			Fail $Name "expected only stackradar.exe in ${Dir}: $($entries -join ',')"
			return $false
		}
		$printed = & (Join-Path $Dir 'stackradar.exe') version
		if ($LASTEXITCODE -ne 0 -or -not ("$printed".StartsWith('stackradar '))) {
			Fail $Name "the installed binary did not print its version: $printed"
			return $false
		}
	}
	if (@(Get-DirEntries $script:caseTemp).Count -ne 0) {
		Fail $Name "temporary files left behind: $((Get-DirEntries $script:caseTemp) -join ',')"
		return $false
	}
	Pass $Name
	return $true
}

function Assert-Downloaded([string]$Name, [string]$Url) {
	if (-not ((Get-Content -LiteralPath $script:log) -ccontains $Url)) {
		Fail $Name "did not download $Url"
	}
}

# Runs the current case into an empty folder and over an earlier install; both
# must fail and change nothing.
function Assert-InstallsNothing([string]$Name, [string[]]$Texts, [hashtable]$Environment = @{}) {
	Invoke-Install $Environment
	$entries = @(Get-DirEntries $script:dir)
	if ($entries.Count -ne 0) {
		Fail $Name "files left in $($script:dir): $($entries -join ',')"
		return
	}
	if (-not (Assert-Result "$Name (empty folder)" 'error' $Texts)) {
		return
	}

	New-Item -ItemType Directory -Path $script:dir -Force | Out-Null
	$old = Join-Path $script:dir 'stackradar.exe'
	Set-Content -LiteralPath $old -Value 'old'
	Invoke-Install $Environment
	if ((Get-Content -LiteralPath $old) -ne 'old' -or ((Get-DirEntries $script:dir) -join ',') -ne 'stackradar.exe') {
		Fail $Name "the earlier install changed: $((Get-DirEntries $script:dir) -join ',')"
		return
	}
	[void](Assert-Result "$Name (earlier install)" 'error' $Texts)
}

function Test-InstallsLatest {
	foreach ($style in '5.1', '7') {
		Initialize-Case
		$script:responseStyle = $style
		Invoke-Install
		$ok = Assert-Result "installs the latest release ($style redirect)" 'success' @(
			"downloading StackRadar CLI $tag for windows/amd64"
			"signature of stackradar_${version}_checksums.txt was not checked"
			"verified the SHA-256 checksum of stackradar_${version}_windows_amd64.zip"
			'is not on your Path'
			"[Environment]::SetEnvironmentVariable('Path', '$($script:dir);' + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
		)
		if ($ok) {
			Assert-Downloaded 'latest lookup' $latestUrl
			Assert-Downloaded 'archive' "https://github.com/stackradar/stackradar-cli/releases/download/$tag/stackradar_${version}_windows_amd64.zip"
			Assert-Downloaded 'checksums' "https://github.com/stackradar/stackradar-cli/releases/download/$tag/stackradar_${version}_checksums.txt"
			if ((Get-Content -LiteralPath $script:log) -match 'sigstore') {
				Fail 'no bundle without cosign' 'downloaded the signature bundle'
			}
		}
	}
}

function Test-ReplacesEarlierInstall {
	Initialize-Case
	New-Item -ItemType Directory -Path $script:dir | Out-Null
	Set-Content -LiteralPath (Join-Path $script:dir 'stackradar.exe') -Value 'old'
	Invoke-Install
	[void](Assert-Result 'replaces an earlier install' 'success')
}

function Test-Versions {
	foreach ($requested in $version, $tag) {
		Initialize-Case
		Invoke-Install @{ STACKRADAR_VERSION = $requested }
		if (Assert-Result "installs STACKRADAR_VERSION=$requested" 'success' @("downloading StackRadar CLI $tag")) {
			if ((Get-Content -LiteralPath $script:log) -ccontains $latestUrl) {
				Fail 'pinned version skips latest lookup' 'looked up the latest release'
			}
		}
	}
	Initialize-Case
	Invoke-Install @{ STACKRADAR_VERSION = 'latest' }
	if (Assert-Result 'installs STACKRADAR_VERSION=latest' 'success') {
		Assert-Downloaded 'latest lookup' $latestUrl
	}

	foreach ($requested in '1.2', 'v1.2.3.4', 'vv1.2.3', '1.2.3-', '1.2.3+a+b', '..\1.2.3', '1.2.3;id', 'V1.2.3', "1.2.3`n", "1.2.3`nv1.2.3") {
		Initialize-Case
		Invoke-Install @{ STACKRADAR_VERSION = $requested }
		$label = $requested.Replace("`n", '~')
		if (Assert-Result "rejects STACKRADAR_VERSION='$label'" 'error' @('STACKRADAR_VERSION must be latest or a version')) {
			if ((Get-Content -LiteralPath $script:log)) {
				Fail "rejects STACKRADAR_VERSION='$label'" 'downloaded something'
			}
		}
	}
}

function Test-PathMessageHidden {
	Initialize-Case
	Invoke-Install @{ Path = "$($script:fake);$($script:dir)\;$env:SystemRoot\System32" }
	if (Assert-Result 'no Path message when the folder is on Path' 'success') {
		if ($script:output.Contains('not on your Path')) {
			Fail 'no Path message when the folder is on Path' 'printed the Path message'
		}
	}
}

function Test-DefaultFolder {
	Initialize-Case
	$localAppData = Join-Path $script:case 'local app data'
	$expected = Join-Path $localAppData 'Programs\stackradar'
	Invoke-Install @{ STACKRADAR_INSTALL_DIR = $null; LOCALAPPDATA = $localAppData }
	[void](Assert-Result 'installs into %LOCALAPPDATA%\Programs\stackradar by default' 'success' @("installed $expected\stackradar.exe") $expected)
}

function Test-Cosign {
	Initialize-Case
	New-FakeCosign 0
	Invoke-Install
	if (Assert-Result 'verifies the signature with cosign' 'success' @("verified the signature of stackradar_${version}_checksums.txt with cosign")) {
		Assert-Downloaded 'bundle' "https://github.com/stackradar/stackradar-cli/releases/download/$tag/stackradar_${version}_checksums.txt.sigstore.json"
		$cosignArgs = (Get-Content -Raw -LiteralPath (Join-Path $script:case 'cosign.args')).Replace('"', '')
		$identity = "--certificate-identity https://github.com/stackradar/stackradar-cli/.github/workflows/release.yml@refs/tags/$tag --certificate-oidc-issuer https://token.actions.githubusercontent.com"
		if (-not ($cosignArgs.StartsWith('verify-blob ') -and $cosignArgs.Contains("stackradar_${version}_checksums.txt.sigstore.json") -and $cosignArgs.Contains($identity))) {
			Fail 'cosign arguments' $cosignArgs
		}
	}

	Initialize-Case
	New-FakeCosign 1
	Assert-InstallsNothing 'stops when cosign cannot verify' @('Update cosign and try again')
}

function Test-BadDownloads {
	$archive = "stackradar_${version}_windows_amd64.zip"

	Initialize-Case
	[IO.File]::AppendAllText((Join-Path $script:release $archive), 'x')
	Assert-InstallsNothing 'stops on a corrupted archive' @("checksum mismatch for $archive")

	Initialize-Case
	$checksums = Join-Path $script:release "stackradar_${version}_checksums.txt"
	$lines = @(Get-Content -LiteralPath $checksums | Where-Object { -not $_.EndsWith("  $archive") })
	[IO.File]::WriteAllText($checksums, ((@($lines) + "$('0' * 64)  $archive") -join "`n") + "`n")
	Assert-InstallsNothing 'stops on a wrong checksum' @("checksum mismatch for $archive")

	Initialize-Case
	$lines = @(Get-Content -LiteralPath $checksums | Where-Object { -not $_.EndsWith("  $archive") })
	[IO.File]::WriteAllText($checksums, ($lines -join "`n") + "`n")
	Assert-InstallsNothing 'stops when the checksum line is missing' @("has no checksum for $archive")

	Initialize-Case
	Remove-Item -LiteralPath (Join-Path $script:release $archive)
	Assert-InstallsNothing 'stops when the download fails' @('could not download')
}

function Test-Architectures {
	Initialize-Case
	Invoke-Install @{ PROCESSOR_ARCHITECTURE = 'ARM64' }
	if (Assert-Result 'installs on ARM64' 'success' @('for windows/arm64')) {
		Assert-Downloaded 'arm64 archive' "https://github.com/stackradar/stackradar-cli/releases/download/$tag/stackradar_${version}_windows_arm64.zip"
	}

	Initialize-Case
	Invoke-Install @{ PROCESSOR_ARCHITECTURE = 'x86'; PROCESSOR_ARCHITEW6432 = 'AMD64' }
	[void](Assert-Result 'uses the native architecture from 32-bit PowerShell' 'success' @('for windows/amd64'))

	Initialize-Case
	Assert-InstallsNothing 'stops on an unsupported architecture' @('unsupported architecture: x86') @{ PROCESSOR_ARCHITECTURE = 'x86' }
}

function Test-FileInUse {
	Initialize-Case
	New-Item -ItemType Directory -Path $script:dir | Out-Null
	$old = Join-Path $script:dir 'stackradar.exe'
	Set-Content -LiteralPath $old -Value 'old'
	$lock = [IO.File]::Open($old, 'Open', 'Read', 'None')
	try {
		Invoke-Install
	} finally {
		$lock.Dispose()
	}
	if ((Get-Content -LiteralPath $old) -ne 'old' -or ((Get-DirEntries $script:dir) -join ',') -ne 'stackradar.exe') {
		Fail 'keeps a running stackradar.exe' "the earlier install changed: $((Get-DirEntries $script:dir) -join ',')"
		return
	}
	[void](Assert-Result 'keeps a running stackradar.exe' 'error' @('close it and try again'))
}

function Test-MoreCases {
	Initialize-Case
	New-FakeCosign 0
	Remove-Item -LiteralPath (Join-Path $script:release "stackradar_${version}_checksums.txt.sigstore.json")
	Assert-InstallsNothing 'stops when the signature bundle is missing' @("could not download https://github.com/stackradar/stackradar-cli/releases/download/$tag/stackradar_${version}_checksums.txt.sigstore.json")

	foreach ($requested in '1.2.3-rc.1', 'v1.2.3+build.5') {
		Initialize-Case
		$pinned = 'v' + $requested.TrimStart('v')
		New-Release $script:release $pinned.Substring(1)
		New-FakeCosign 0
		Invoke-Install @{ STACKRADAR_VERSION = $requested }
		if (Assert-Result "installs STACKRADAR_VERSION=$requested" 'success' @("downloading StackRadar CLI $pinned")) {
			Assert-Downloaded 'prerelease archive' "https://github.com/stackradar/stackradar-cli/releases/download/$pinned/stackradar_$($pinned.Substring(1))_windows_amd64.zip"
			$cosignArgs = (Get-Content -Raw -LiteralPath (Join-Path $script:case 'cosign.args')).Replace('"', '')
			if (-not $cosignArgs.Contains("--certificate-identity https://github.com/stackradar/stackradar-cli/.github/workflows/release.yml@refs/tags/$pinned ")) {
				Fail "cosign identity for $requested" $cosignArgs
			}
		}
	}

	Initialize-Case
	$archive = "stackradar_${version}_windows_amd64.zip"
	$archivePath = Join-Path $script:release $archive
	Remove-Item -LiteralPath $archivePath
	$readme = Join-Path $script:case 'README.md'
	Set-Content -LiteralPath $readme -Value 'readme'
	$zip = [IO.Compression.ZipFile]::Open($archivePath, 'Create')
	try {
		[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $readme, 'README.md')
		[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $script:binaryPath, 'bin/stackradar.exe')
	} finally {
		$zip.Dispose()
	}
	$checksums = Join-Path $script:release "stackradar_${version}_checksums.txt"
	$lines = @(Get-Content -LiteralPath $checksums | Where-Object { -not $_.EndsWith("  $archive") })
	[IO.File]::WriteAllText($checksums, ((@($lines) + "$(Get-Sha256 $archivePath)  $archive") -join "`n") + "`n")
	Assert-InstallsNothing 'stops when the archive has no stackradar.exe' @("$archive does not contain stackradar.exe")

	Initialize-Case
	New-Item -ItemType Directory -Path (Join-Path $script:dir 'stackradar.exe') | Out-Null
	Set-Content -LiteralPath (Join-Path (Join-Path $script:dir 'stackradar.exe') 'file') -Value 'keep'
	Invoke-Install
	if ((Get-Content -LiteralPath (Join-Path (Join-Path $script:dir 'stackradar.exe') 'file')) -ne 'keep' -or ((Get-DirEntries $script:dir) -join ',') -ne 'stackradar.exe') {
		Fail 'stops when stackradar.exe is a folder' "the folder changed: $((Get-DirEntries $script:dir) -join ',')"
	} else {
		[void](Assert-Result 'stops when stackradar.exe is a folder' 'error' @('stackradar.exe is a folder. Remove it and try again'))
	}

	Initialize-Case
	$script:dir = Join-Path $script:case ("it's " + [char]0x2019 + "(`$HOME) dir")
	Invoke-Install
	if (Assert-Result 'installs into a folder with quotes in its name' 'success') {
		# Evaluate only the quoted literal from the printed command, so the real user Path stays as it is.
		$line = @($script:output -split "`n" | Where-Object { $_.Contains('SetEnvironmentVariable(') })[0]
		$start = $line.IndexOf("'Path', ") + 8
		$literal = $line.Substring($start, $line.IndexOf(' + [Environment]') - $start)
		$tokens = $null
		$errors = $null
		$ast = [Management.Automation.Language.Parser]::ParseInput($literal, [ref]$tokens, [ref]$errors)
		$value = $null
		if ($errors.Count -eq 0 -and $tokens.Count -eq 2 -and $tokens[0].Kind -eq 'StringLiteral') {
			$value = $tokens[0].Value
		}
		if ($value -ne "$($script:dir);") {
			Fail 'the Path command keeps the folder name as it is' "$literal gave $value"
		} else {
			Pass 'the Path command keeps the folder name as it is'
		}
	}
}

function Test-ScriptEncoding {
	$bytes = [IO.File]::ReadAllBytes($installPath)
	$nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
	if ($nonAscii -ne 0) {
		$script:output = ''
		Fail 'install.ps1 is ASCII without a byte order mark' "$nonAscii non-ASCII bytes"
	} else {
		Pass 'install.ps1 is ASCII without a byte order mark'
	}
}

New-Item -ItemType Directory -Path $tmp | Out-Null
try {
	Test-ScriptEncoding
	if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
		$script:caseTemp = $tmp
		$script:dir = Join-Path $tmp 'bin'
		$script:output = ''
		$script:installError = $null
		try {
			& { $installScript | Invoke-Expression } *>&1 | Out-Null
		} catch {
			$script:installError = $_.Exception.Message
			$script:output = $script:installError
		}
		[void](Assert-Result 'refuses to run outside Windows' 'error' @('curl -fsSL https://stackradar.com/install | sh') -Dir $script:dir)
	} else {
		if (-not ('System.IO.Compression.ZipFile' -as [type])) {
			Add-Type -AssemblyName System.IO.Compression.FileSystem
		}
		if ($Binary) {
			$script:binaryPath = (Get-Item -LiteralPath $Binary).FullName
		} else {
			$script:binaryPath = Join-Path $tmp 'stackradar.exe'
			Push-Location $root
			try {
				& go build -o $script:binaryPath ./cmd/stackradar
				if ($LASTEXITCODE -ne 0) {
					throw 'go build failed'
				}
			} finally {
				Pop-Location
			}
		}
		Test-InstallsLatest
		Test-ReplacesEarlierInstall
		Test-Versions
		Test-PathMessageHidden
		Test-DefaultFolder
		Test-Cosign
		Test-BadDownloads
		Test-Architectures
		Test-FileInUse
		Test-MoreCases
	}
} finally {
	Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "$($script:passed) passed, $($script:failed) failed"
if ($script:failed -ne 0) {
	throw "$($script:failed) install.ps1 tests failed"
}
