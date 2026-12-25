# Gentrail Local Windows installer.
# The release workflow pins the archive version and SHA-256 digest together.
[CmdletBinding()]
param(
    [switch]$Nightly,
    [switch]$Stable,
    [string]$Version = "",
    [string]$ChecksumsSha256 = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7 on modern platforms negotiates TLS 1.2+ by default.
}

$PinnedVersion = "v0.8.13"
$PinnedDigest = "1e6f95034c1ea6b6cc68f19710daf5e9aa7abfbbd0f61bf8cad2c3c42790c8e6"
$RepoBase = "https://github.com/aigentrail/gentrail-local/releases/download"
$LatestApi = "https://api.github.com/repos/aigentrail/gentrail-local/releases/latest"

if ($Nightly -and $Stable) {
    throw "Choose only one of -Nightly or -Stable."
}
if ($Version -and ($Nightly -or $Stable)) {
    throw "-Version cannot be combined with -Nightly or -Stable."
}

$Channel = if ($Version) {
    "version"
} elseif ($Nightly) {
    "nightly"
} elseif ($Stable) {
    "stable"
} elseif ($env:GENTRAIL_CHANNEL) {
    $env:GENTRAIL_CHANNEL
} else {
    "stable"
}

if ($Channel -notin @("stable", "nightly", "version")) {
    throw "Unknown channel: $Channel (expected stable, nightly, or version)."
}

if ($ChecksumsSha256) {
    if ($Channel -ne "version") {
        throw "-ChecksumsSha256 requires -Version TAG."
    }
    if ($ChecksumsSha256.Length -ne 64 -or $ChecksumsSha256 -cnotmatch '^[a-f0-9]{64}$') {
        throw "-ChecksumsSha256 requires a 64-character lowercase SHA-256 digest."
    }
}

if ($Channel -eq "version") {
    if ($Version -cnotmatch '^[0-9a-zA-Z][0-9a-zA-Z._-]*$') {
        throw "Invalid release tag: $Version"
    }
}

$Arch = if ($env:PROCESSOR_ARCHITEW6432) {
    $env:PROCESSOR_ARCHITEW6432
} else {
    $env:PROCESSOR_ARCHITECTURE
}
if ($Arch -ne "AMD64") {
    throw "Unsupported operating system or architecture: $Arch (only x86_64 Windows is supported)."
}

$Asset = "gentrail-windows-x86_64.tar.gz"

$BinDir = if ($env:GENTRAIL_BIN_DIR) {
    $env:GENTRAIL_BIN_DIR
} elseif ($env:LOCALAPPDATA) {
    Join-Path $env:LOCALAPPDATA "Programs\gentrail\bin"
} elseif ($env:USERPROFILE) {
    Join-Path $env:USERPROFILE ".local\bin"
} else {
    throw "Cannot resolve installation directory. Set GENTRAIL_BIN_DIR to an absolute path."
}

if (-not [System.IO.Path]::IsPathRooted($BinDir)) {
    throw "GENTRAIL_BIN_DIR must be an absolute path."
}

foreach ($Name in @("gentrail.exe", "gentrail-local.exe")) {
    $Candidate = Join-Path $BinDir $Name
    if (Test-Path -LiteralPath $Candidate -PathType Container) {
        throw "Refusing to replace directory $Candidate. Set GENTRAIL_BIN_DIR to another directory."
    }
}

function Invoke-Download {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile
    )
    if ($Uri -notmatch '^https://') {
        throw "Refusing non-HTTPS download URL: $Uri"
    }
    $LastError = $null
    for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
        try {
            $RequestParams = @{
                Uri     = $Uri
                OutFile = $OutFile
                Headers = @{ "User-Agent" = "gentrail-installer" }
            }
            if ($PSVersionTable.PSVersion.Major -lt 6) {
                $RequestParams["UseBasicParsing"] = $true
            }
            Invoke-WebRequest @RequestParams | Out-Null
            return
        } catch {
            $LastError = $_
            if ($Attempt -lt 3) {
                Start-Sleep -Seconds $Attempt
            }
        }
    }
    throw "Download failed for ${Uri}: $LastError"
}

function Get-LowerSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-Sha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Expected,
        [Parameter(Mandatory = $true)][string]$Path
    )
    $Actual = Get-LowerSha256 -Path $Path
    if ($Actual -cne $Expected) {
        throw "SHA-256 verification failed for $(Split-Path -Leaf $Path). Expected $Expected, got $Actual."
    }
}

function Find-ManifestDigest {
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][string]$AssetName
    )
    $MatchesFound = @()
    foreach ($Line in (Get-Content -LiteralPath $ManifestPath -Encoding UTF8)) {
        if ($Line -cmatch '^([a-f0-9]{64}) (?: |\*)(.+)$') {
            $EntryDigest = $Matches[1]
            $EntryName = $Matches[2]
            if ($EntryName -ceq $AssetName) {
                $MatchesFound += $EntryDigest
            }
        } else {
            throw "Malformed entry in SHA256SUMS."
        }
    }
    if ($MatchesFound.Count -ne 1) {
        throw "Expected a single SHA-256 digest for $AssetName in SHA256SUMS."
    }
    return $MatchesFound[0]
}

function Resolve-LatestTag {
    $RequestParams = @{
        Uri     = $LatestApi
        Headers = @{
            "User-Agent" = "gentrail-installer"
            "Accept"     = "application/vnd.github+json"
        }
    }
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $RequestParams["UseBasicParsing"] = $true
    }
    $Response = Invoke-WebRequest @RequestParams
    $Release = $Response.Content | ConvertFrom-Json
    if ($Release.draft -or $Release.prerelease) {
        throw "Latest release is not a supported stable release."
    }
    $Tag = [string]$Release.tag_name
    if ($Tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
        throw "Invalid latest release tag: $Tag"
    }
    return $Tag
}

function Replace-Binary {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $Parent = Split-Path -Parent $Destination
    $TempName = ".gentrail-stage-$([guid]::NewGuid().ToString('N')).exe"
    $Staged = Join-Path $Parent $TempName
    Copy-Item -LiteralPath $Source -Destination $Staged -Force
    try {
        if (Test-Path -LiteralPath $Destination) {
            $Backup = Join-Path $Parent ".gentrail-old-$([guid]::NewGuid().ToString('N')).exe"
            Move-Item -LiteralPath $Destination -Destination $Backup -Force
            try {
                Move-Item -LiteralPath $Staged -Destination $Destination -Force
            } catch {
                try {
                    Move-Item -LiteralPath $Backup -Destination $Destination -Force
                } catch {
                    # Keep the original failure visible to the caller.
                }
                throw
            }
            Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue
        } else {
            Move-Item -LiteralPath $Staged -Destination $Destination -Force
        }
    } finally {
        if (Test-Path -LiteralPath $Staged) {
            Remove-Item -LiteralPath $Staged -Force -ErrorAction SilentlyContinue
        }
    }
}

function Show-PathHint {
    param([Parameter(Mandatory = $true)][string]$Directory)
    $Normalized = $Directory.TrimEnd('\', '/').ToLowerInvariant()
    $Candidates = @()
    if ($env:PATH) {
        $Candidates += $env:PATH -split [IO.Path]::PathSeparator
    }
    try {
        $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if ($UserPath) {
            $Candidates += $UserPath -split [IO.Path]::PathSeparator
        }
    } catch {
        # Ignore registry access errors on non-Windows test hosts.
    }
    $Found = $false
    foreach ($Entry in $Candidates) {
        if ($Entry -and $Entry.TrimEnd('\', '/').ToLowerInvariant() -eq $Normalized) {
            $Found = $true
            break
        }
    }
    if (-not $Found) {
        Write-Host "Note: $Directory is not on PATH. Add it to your user PATH with:"
        Write-Host "  `$p = [Environment]::GetEnvironmentVariable('Path', 'User')"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', (`$p, '$Directory' -join ';').Trim(';'), 'User')"
        Write-Host "Then open a new terminal."
    }
}

$TarExe = if ($env:SystemRoot -and (Test-Path -LiteralPath (Join-Path $env:SystemRoot "System32\tar.exe"))) {
    Join-Path $env:SystemRoot "System32\tar.exe"
} else {
    "tar"
}
if (-not (Get-Command $TarExe -ErrorAction SilentlyContinue)) {
    throw "tar.exe is required to extract Gentrail Local archives (included in Windows 10 and 11)."
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$TmpDir = Join-Path $BinDir (".gentrail." + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir "archive.tar.gz"
    $ManifestPath = Join-Path $TmpDir "SHA256SUMS"

    if ($Channel -eq "stable" -and $PinnedVersion -and $PinnedDigest) {
        $Digest = $PinnedDigest
        Invoke-Download -Uri "$RepoBase/$PinnedVersion/$Asset" -OutFile $ArchivePath
    } else {
        $ReleaseTag = switch ($Channel) {
            "nightly" { "nightly" }
            "version" { $Version }
            default { Resolve-LatestTag }
        }
        Invoke-Download -Uri "$RepoBase/$ReleaseTag/$Asset" -OutFile $ArchivePath
        Invoke-Download -Uri "$RepoBase/$ReleaseTag/SHA256SUMS" -OutFile $ManifestPath
        if ($ChecksumsSha256) {
            Assert-Sha256 -Expected $ChecksumsSha256 -Path $ManifestPath
        }
        $Digest = Find-ManifestDigest -ManifestPath $ManifestPath -AssetName $Asset
    }

    Assert-Sha256 -Expected $Digest -Path $ArchivePath

    $Entries = @(& $TarExe -tzf $ArchivePath)
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to inspect archive."
    }
    if ($Entries.Count -ne 1 -or $Entries[0].Trim() -cne "gentrail.exe") {
        throw "Archive must contain only gentrail.exe."
    }

    & $TarExe -xzf $ArchivePath -C $TmpDir gentrail.exe
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to extract gentrail.exe."
    }

    $Extracted = Join-Path $TmpDir "gentrail.exe"
    if (-not (Test-Path -LiteralPath $Extracted -PathType Leaf)) {
        throw "Extracted gentrail.exe is missing."
    }

    $ExtractedHash = Get-LowerSha256 -Path $Extracted
    $PrimaryDest = Join-Path $BinDir "gentrail.exe"
    $AliasDest = Join-Path $BinDir "gentrail-local.exe"

    if ((Test-Path -LiteralPath $PrimaryDest -PathType Leaf) -and
        (Test-Path -LiteralPath $AliasDest -PathType Leaf) -and
        ((Get-LowerSha256 -Path $PrimaryDest) -ceq $ExtractedHash) -and
        ((Get-LowerSha256 -Path $AliasDest) -ceq $ExtractedHash)) {
        Write-Host "Gentrail Local ($Channel) is already up to date. Run: `"$PrimaryDest`""
        Show-PathHint -Directory $BinDir
        return
    }

    $Verb = if (Test-Path -LiteralPath $PrimaryDest) { "Updated" } else { "Installed" }

    & $Extracted --version
    if ($LASTEXITCODE -ne 0) {
        throw "Downloaded gentrail.exe failed --version check."
    }

    Replace-Binary -Source $Extracted -Destination $PrimaryDest
    Replace-Binary -Source $Extracted -Destination $AliasDest

    Write-Host "$Verb Gentrail Local ($Channel). Run: `"$PrimaryDest`""
    if ($Verb -eq "Updated") {
        Write-Host "Agent hooks were not changed. Check them with: `"$PrimaryDest`" doctor"
    }
    Show-PathHint -Directory $BinDir
} finally {
    Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
