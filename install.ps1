# Installs the StackRadar CLI on Windows.
#
#   irm https://stackradar.com/install.ps1 | iex
#
# $env:STACKRADAR_VERSION      release to install, such as v0.4.1 (default: latest)
# $env:STACKRADAR_INSTALL_DIR  folder to install into (default: %LOCALAPPDATA%\Programs\stackradar)
#
# The archive is checked against the release's SHA-256 checksums. When cosign is
# installed, the checksums file's signature is verified too.
#
# Runs in its own scope, and throws instead of calling exit, which would close the window.

& {
	Set-StrictMode -Version 2.0
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'

	$repo = 'stackradar/stackradar-cli'
	$releases = "https://github.com/$repo/releases"

	function Write-Step([string]$Message) {
		Write-Host "stackradar install: $Message"
	}

	function Stop-Install([string]$Message) {
		throw "stackradar install: error: $Message"
	}

	function ConvertTo-Tag([string]$Value) {
		if ($Value -cmatch '^v?([0-9]+[.][0-9]+[.][0-9]+([-+][0-9A-Za-z.-]+)?)\z') {
			return "v$($Matches[1])"
		}
		return $null
	}

	function Get-LatestUrl {
		$response = Invoke-WebRequest -Uri "$releases/latest" -Method Head -UseBasicParsing
		$base = $response.BaseResponse
		if ($base.PSObject.Properties['ResponseUri']) {
			return [string]$base.ResponseUri.AbsoluteUri
		}
		return [string]$base.RequestMessage.RequestUri.AbsoluteUri
	}

	function Save-File([string]$Url, [string]$Path) {
		try {
			Invoke-WebRequest -Uri $Url -OutFile $Path -UseBasicParsing
		} catch {
			Stop-Install "could not download ${Url}: $($_.Exception.Message)"
		}
	}

	function Get-ListedChecksum([string]$ChecksumsPath, [string]$Name) {
		foreach ($line in [IO.File]::ReadAllLines($ChecksumsPath)) {
			if ($line -cmatch '^([0-9a-f]{64})  (.+)\z' -and $Matches[2] -ceq $Name) {
				return $Matches[1]
			}
		}
		return $null
	}

	function Test-OnPath([string]$Dir) {
		foreach ($entry in ($env:Path -split ';')) {
			if ($entry -and $entry.TrimEnd('\') -eq $Dir.TrimEnd('\')) {
				return $true
			}
		}
		return $false
	}

	if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
		Stop-Install 'this script is for Windows. On macOS or Linux, run: curl -fsSL https://stackradar.com/install | sh'
	}

	$machine = $env:PROCESSOR_ARCHITEW6432
	if (-not $machine) {
		$machine = $env:PROCESSOR_ARCHITECTURE
	}
	switch ($machine) {
		'AMD64' { $arch = 'amd64' }
		'ARM64' { $arch = 'arm64' }
		default { Stop-Install "unsupported architecture: $machine. Download a release from $releases" }
	}

	$installDir = $env:STACKRADAR_INSTALL_DIR
	if (-not $installDir) {
		if (-not $env:LOCALAPPDATA) {
			Stop-Install 'LOCALAPPDATA is not set; set STACKRADAR_INSTALL_DIR to the folder to install into'
		}
		$installDir = Join-Path $env:LOCALAPPDATA 'Programs\stackradar'
	}

	# Windows PowerShell 5.1 may not offer TLS 1.2 by default; newer versions stay enabled.
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

	$requested = $env:STACKRADAR_VERSION
	if (-not $requested -or $requested -ceq 'latest') {
		try {
			$url = Get-LatestUrl
		} catch {
			Stop-Install "could not look up the latest release at $releases/latest`: $($_.Exception.Message)"
		}
		if (-not $url.StartsWith('https://', [StringComparison]::Ordinal)) {
			Stop-Install "the latest release address redirected to a non-HTTPS address: $url"
		}
		$tag = ConvertTo-Tag ($url.Substring($url.LastIndexOf('/') + 1))
		if (-not $tag) {
			Stop-Install "could not find the latest release at $releases/latest"
		}
	} else {
		$tag = ConvertTo-Tag $requested
		if (-not $tag) {
			Stop-Install 'STACKRADAR_VERSION must be latest or a version such as v0.4.1'
		}
	}
	$version = $tag.Substring(1)

	$archive = "stackradar_${version}_windows_${arch}.zip"
	$checksums = "stackradar_${version}_checksums.txt"
	$base = "$releases/download/$tag"
	$workDir = Join-Path ([IO.Path]::GetTempPath()) ('stackradar-' + [Guid]::NewGuid().ToString('N'))
	$staged = $null

	try {
		New-Item -ItemType Directory -Path $workDir | Out-Null

		Write-Step "downloading StackRadar CLI $tag for windows/$arch"
		Save-File "$base/$archive" (Join-Path $workDir $archive)
		Save-File "$base/$checksums" (Join-Path $workDir $checksums)

		$cosign = Get-Command cosign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
		if ($cosign) {
			Save-File "$base/$checksums.sigstore.json" (Join-Path $workDir "$checksums.sigstore.json")
			$verified = $false
			try {
				& $cosign.Source verify-blob (Join-Path $workDir $checksums) `
					--bundle (Join-Path $workDir "$checksums.sigstore.json") `
					--certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag" `
					--certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
				$verified = ($LASTEXITCODE -eq 0)
			} catch {
				$verified = $false
			}
			if (-not $verified) {
				Stop-Install "cosign could not verify the signature of $checksums. Update cosign and try again"
			}
			Write-Step "verified the signature of $checksums with cosign"
		} else {
			Write-Step "cosign is not installed, so the signature of $checksums was not checked"
		}

		$expected = Get-ListedChecksum (Join-Path $workDir $checksums) $archive
		if (-not $expected) {
			Stop-Install "$checksums has no checksum for $archive"
		}
		$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $workDir $archive)).Hash.ToLowerInvariant()
		if ($actual -cne $expected) {
			Stop-Install "checksum mismatch for ${archive}: expected $expected, got $actual"
		}
		Write-Step "verified the SHA-256 checksum of $archive"

		if (-not ('System.IO.Compression.ZipFile' -as [type])) {
			Add-Type -AssemblyName System.IO.Compression.FileSystem
		}
		$binary = Join-Path $workDir 'stackradar.exe'
		$zip = $null
		try {
			$zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $workDir $archive))
			$entry = $zip.Entries | Where-Object { $_.FullName -ceq 'stackradar.exe' } | Select-Object -First 1
			if ($entry) {
				[IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $binary)
			}
		} catch {
			Stop-Install "could not extract stackradar.exe from ${archive}: $($_.Exception.Message)"
		} finally {
			if ($zip) {
				$zip.Dispose()
			}
		}
		if (-not (Test-Path -LiteralPath $binary)) {
			Stop-Install "$archive does not contain stackradar.exe"
		}

		try {
			New-Item -ItemType Directory -Path $installDir -Force | Out-Null
			$installDir = (Get-Item -LiteralPath $installDir).FullName
			$staged = Join-Path $installDir ('.stackradar-' + [Guid]::NewGuid().ToString('N') + '.exe')
			Copy-Item -LiteralPath $binary -Destination $staged
		} catch {
			Stop-Install "could not write to ${installDir}: $($_.Exception.Message)"
		}

		$runs = $false
		try {
			$null = & $staged version
			$runs = ($LASTEXITCODE -eq 0)
		} catch {
			$runs = $false
		}
		if (-not $runs) {
			Stop-Install 'the StackRadar CLI did not run on this system'
		}

		$target = Join-Path $installDir 'stackradar.exe'
		try {
			Move-Item -LiteralPath $staged -Destination $target -Force
		} catch {
			Stop-Install "could not replace ${target}. If stackradar is running, close it and try again"
		}
		$staged = $null

		Write-Step "installed $target"
		& $target version
		if ($LASTEXITCODE -ne 0) {
			Stop-Install "$target version failed"
		}

		if (-not (Test-OnPath $installDir)) {
			Write-Step "$installDir is not on your Path. To add it for your user, run:"
			Write-Host ''
			Write-Host "  [Environment]::SetEnvironmentVariable('Path', `"$installDir;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
			Write-Host ''
			Write-Host 'Then open a new terminal.'
		}
	} finally {
		if ($staged -and (Test-Path -LiteralPath $staged)) {
			Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
		}
		if (Test-Path -LiteralPath $workDir) {
			Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
		}
	}
}
