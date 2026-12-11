[CmdletBinding()]
param(
    [string]$Version,
    [switch]$SkipBuild,
    [string]$ReleaseDirectory
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$stagingRoot = $null
$temporaryZip = $null
$sourceReleaseDirectory = $null
if ($ReleaseDirectory) {
    if (-not $SkipBuild) { throw '-ReleaseDirectory requires -SkipBuild to package the exact existing binaries.' }
    $sourceReleaseDirectory = (Resolve-Path -LiteralPath $ReleaseDirectory).ProviderPath
}

. (Join-Path $PSScriptRoot 'common.ps1')

Push-Location -LiteralPath $projectRoot
try {
    $metadataText = & cargo metadata --no-deps --format-version 1
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed.' }
    $metadata = $metadataText | ConvertFrom-Json
    $appPackage = @($metadata.packages | Where-Object { $_.name -eq 'aegis-app' })[0]
    if (-not $appPackage) { throw 'aegis-app is missing from the workspace.' }
    if (-not $Version) { $Version = $appPackage.version }
    if ($Version -notmatch '^[0-9][0-9A-Za-z.+_-]*$') { throw 'Invalid package version.' }

    $target = 'x86_64-pc-windows-msvc'
    if (-not $SkipBuild) {
        & cargo build --release --target $target -p aegis-app -p aegis-settings
        if ($LASTEXITCODE -ne 0) { throw 'Release build failed; no package was replaced.' }
    }
    $binaryDirectory = if ($sourceReleaseDirectory) { $sourceReleaseDirectory } else {
        Join-Path $metadata.target_directory "$target/release"
    }
    $binaries = @('aegis-dock.exe', 'aegis-dock-settings.exe')
    foreach ($name in $binaries) {
        $binary = Join-Path $binaryDirectory $name
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Missing release binary: $binary" }
        Assert-Win64Executable $binary
    }

    $distRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot 'dist'))
    New-Item -ItemType Directory -Force -Path $distRoot | Out-Null
    $packageName = "AegisDock-$Version-win64-portable"
    $stagingRoot = Join-Path $distRoot ('.package-' + [Guid]::NewGuid().ToString('N'))
    $packageRoot = Join-Path $stagingRoot $packageName
    New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
    foreach ($name in $binaries) {
        Copy-Item -LiteralPath (Join-Path $binaryDirectory $name) -Destination (Join-Path $packageRoot $name)
    }
    Copy-Item -LiteralPath (Join-Path $projectRoot 'README.md') -Destination (Join-Path $packageRoot 'README.md')
    Copy-Item -LiteralPath (Join-Path $projectRoot 'docs/build.md') -Destination (Join-Path $packageRoot 'BUILD.md')
    $licensePath = Join-Path $projectRoot 'LICENSE'
    if (-not (Test-Path -LiteralPath $licensePath -PathType Leaf)) {
        $licensePath = Join-Path $projectRoot 'assets/brand/LICENSE.txt'
    }
    Copy-Item -LiteralPath $licensePath -Destination (Join-Path $packageRoot 'LICENSE.txt')
    if (Test-Path -LiteralPath (Join-Path $projectRoot 'LICENSE') -PathType Leaf) {
        Copy-Item -LiteralPath (Join-Path $projectRoot 'LICENSE') -Destination (Join-Path $packageRoot 'LICENSE')
    }
    # Ship notices and font licenses, never source font payloads or local captures/configs.
    foreach ($relative in @('THIRD_PARTY_NOTICES.md', 'docs/licenses/rust-dependencies.md', 'docs/licenses/rust-licenses.txt')) {
        $source = Join-Path $projectRoot $relative
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing required notice: $relative" }
        $destinationNotice = Join-Path $packageRoot $relative
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destinationNotice) | Out-Null
        Copy-Item -LiteralPath $source -Destination $destinationNotice
    }
    $rustLicenseRoot = Join-Path $projectRoot 'docs/licenses'
    foreach ($notice in Get-ChildItem -LiteralPath $rustLicenseRoot -File -Recurse | Where-Object { $_.Extension -in @('.md', '.txt') -or $_.Name -eq 'LICENSE' }) {
        $relative = $notice.FullName.Substring($rustLicenseRoot.Length).TrimStart('\', '/')
        $destinationNotice = Join-Path (Join-Path $packageRoot 'docs/licenses') $relative
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destinationNotice) | Out-Null
        Copy-Item -LiteralPath $notice.FullName -Destination $destinationNotice
    }
    $fontRoot = Join-Path $projectRoot 'assets/fonts'
    if (Test-Path -LiteralPath $fontRoot -PathType Container) {
        $fontDestination = Join-Path $packageRoot 'assets/fonts'
        New-Item -ItemType Directory -Force -Path $fontDestination | Out-Null
        Copy-Item -LiteralPath (Join-Path $fontRoot 'manifest.toml') -Destination (Join-Path $fontDestination 'manifest.toml')
        foreach ($notice in Get-ChildItem -LiteralPath $fontRoot -File -Recurse | Where-Object { $_.Name -match '^(OFL|LICENSE|COPYING|NOTICE)(\..*)?$' }) {
            $relative = $notice.FullName.Substring($fontRoot.Length).TrimStart('\', '/')
            $destinationNotice = Join-Path $fontDestination $relative
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destinationNotice) | Out-Null
            Copy-Item -LiteralPath $notice.FullName -Destination $destinationNotice
        }
    }
    foreach ($relative in @('assets/themes/LICENSE.txt', 'assets/themes/manifest.toml')) {
        $source = Join-Path $projectRoot $relative
        if (Test-Path -LiteralPath $source -PathType Leaf) {
            $destinationNotice = Join-Path $packageRoot $relative
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destinationNotice) | Out-Null
            Copy-Item -LiteralPath $source -Destination $destinationNotice
        }
    }

    $temporaryZip = Join-Path $distRoot ('.package-' + [Guid]::NewGuid().ToString('N') + '.zip')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($stagingRoot, $temporaryZip)
    $destination = Join-Path $distRoot ($packageName + '.zip')
    Move-Item -LiteralPath $temporaryZip -Destination $destination -Force
    $temporaryZip = $null
    $hash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
    Write-Output "Package: $destination"
    Write-Output "SHA256: $hash"
} finally {
    # Only remove our unique temporary directory after verifying its absolute location.
    if ($stagingRoot -and (Test-Path -LiteralPath $stagingRoot)) {
        $resolvedStage = [IO.Path]::GetFullPath($stagingRoot)
        $expectedDist = [IO.Path]::GetFullPath((Join-Path $projectRoot 'dist')) + [IO.Path]::DirectorySeparatorChar
        if (-not $resolvedStage.StartsWith($expectedDist, [StringComparison]::OrdinalIgnoreCase) -or
            -not ([IO.Path]::GetFileName($resolvedStage)).StartsWith('.package-')) {
            throw "Refusing cleanup outside the packaging staging directory: $resolvedStage"
        }
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
    if ($temporaryZip -and (Test-Path -LiteralPath $temporaryZip)) {
        Remove-Item -LiteralPath $temporaryZip -Force
    }
    Pop-Location
}
