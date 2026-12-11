[CmdletBinding()]
param(
    [string]$PackagePath,
    [ValidatePattern('^\d+\.\d+\.\d+(\.\d+)?$')]
    [string]$Version = '0.2.0',
    [string]$CompilerPath,
    # A separate identity isolates config paths, shortcuts, Run value and uninstall key.
    [ValidatePattern('^AegisDockInstallerTest[A-Za-z0-9-]+$')]
    [string]$VerificationName
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$distRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot 'dist'))
$stagingRoot = $null

. (Join-Path $PSScriptRoot 'common.ps1')

function Find-Compiler {
    if ($CompilerPath) {
        $candidate = (Resolve-Path -LiteralPath $CompilerPath).ProviderPath
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw 'CompilerPath must be a file.' }
        return $candidate
    }
    $command = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw 'Inno Setup 6 not found. Install it explicitly or pass -CompilerPath; this script downloads nothing.'
}

try {
    if (-not $PackagePath) { $PackagePath = Join-Path $distRoot "AegisDock-$Version-win64-portable.zip" }
    $resolvedPackage = (Resolve-Path -LiteralPath $PackagePath).ProviderPath
    if (-not (Test-Path -LiteralPath $resolvedPackage -PathType Leaf)) { throw 'PackagePath must be a ZIP file.' }
    $compiler = Find-Compiler
    $packageName = "AegisDock-$Version-win64-portable"
    $appName = 'AegisDock'
    $appGuid = 'D4F8E2A1-7B93-4C5E-A812-9F3E6B4C2D71'
    if ($VerificationName) {
        $appName = $VerificationName
        # Deterministic per test name, deliberately distinct from the production ID.
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($VerificationName)) }
        finally { $sha.Dispose() }
        $appGuid = ([Guid]::new([byte[]]$bytes[0..15])).ToString()
    }
    $outputBaseName = "$appName-$Version-Setup"
    New-Item -ItemType Directory -Path $distRoot -Force | Out-Null
    $stagingRoot = Join-Path $distRoot ('.installer-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stagingRoot | Out-Null
    $packageRoot = Join-Path $stagingRoot $packageName
    $stagingPrefix = $stagingRoot + [IO.Path]::DirectorySeparatorChar

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($resolvedPackage)
    try {
        if ($archive.Entries.Count -eq 0 -or $archive.Entries.Count -gt 2048) { throw 'Invalid ZIP entry count.' }
        $paths = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $files = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $totalLength = 0L
        # Validate the entire central directory before extracting anything.
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            $parts = $name.TrimEnd('/').Split('/')
            if ($parts.Count -eq 0 -or $parts[0] -cne $packageName -or
                $name -match '[:\x00-\x1f]' -or $parts -contains '..' -or $parts -contains '.' -or
                $parts -contains '' -or $name -match '[. ](/|$)' -or -not $paths.Add($name.TrimEnd('/'))) {
                throw "Unsafe or duplicate ZIP path: $name"
            }
            # Reject Unix symlinks; no links or alternate streams are needed in this package.
            if ((($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { throw "ZIP symlink rejected: $name" }
            if ($name.EndsWith('/')) { continue }
            $relative = $name.Substring($packageName.Length + 1)
            $allowed = $relative -cmatch '^(aegis-dock\.exe|aegis-dock-settings\.exe|README\.md|BUILD\.md|LICENSE|LICENSE\.txt|THIRD_PARTY_NOTICES\.md)$' -or
                $relative -cmatch '^docs/licenses/(?:[A-Za-z0-9_-]+/)*(?:[A-Za-z0-9_-]+\.(?:md|txt)|LICENSE)$' -or
                $relative -cmatch '^assets/fonts/(?:manifest\.toml|(?:[A-Za-z0-9_-]+/)+(?:OFL|LICENSE|COPYING|NOTICE)(?:\.(?:txt|md))?)$' -or
                $relative -cmatch '^assets/themes/(?:LICENSE\.txt|manifest\.toml)$'
            if (-not $allowed) { throw "Unexpected package file (personal data is not allowed): $relative" }
            if ($entry.Length -eq 0) { throw "Empty package file: $relative" }
            $totalLength += $entry.Length
            if ($entry.Length -gt 128MB -or $totalLength -gt 256MB) { throw 'Package exceeds safe extraction size.' }
            [void]$files.Add($relative)
        }
        foreach ($required in @('aegis-dock.exe', 'aegis-dock-settings.exe', 'README.md', 'BUILD.md', 'LICENSE.txt',
            'THIRD_PARTY_NOTICES.md', 'docs/licenses/rust-dependencies.md', 'docs/licenses/rust-licenses.txt',
            'assets/fonts/manifest.toml', 'assets/themes/LICENSE.txt', 'assets/themes/manifest.toml')) {
            if (-not $files.Contains($required)) { throw "Missing required package file: $required" }
        }
        if (@($files | Where-Object { $_ -cmatch '^assets/fonts/.+/(OFL|LICENSE|COPYING|NOTICE)(\.(txt|md))?$' }).Count -eq 0) {
            throw 'Package has no font license notices.'
        }
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            $destination = [IO.Path]::GetFullPath((Join-Path $stagingRoot $name))
            if (-not $destination.StartsWith($stagingPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Extraction escaped staging: $name"
            }
            if ($name.EndsWith('/')) {
                New-Item -ItemType Directory -Path $destination -Force | Out-Null
            } else {
                New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destination, $false)
            }
        }
    } finally { $archive.Dispose() }
    $fontManifest = [IO.File]::ReadAllText((Join-Path $packageRoot 'assets/fonts/manifest.toml'))
    $licenseReferences = [regex]::Matches($fontManifest, '(?m)^license_file\s*=\s*"([^"\r\n]+)"\s*$')
    if ($licenseReferences.Count -eq 0) { throw 'Font manifest has no license references.' }
    foreach ($reference in $licenseReferences) {
        $relativeLicense = 'assets/fonts/' + $reference.Groups[1].Value
        if (-not $files.Contains($relativeLicense)) { throw "Missing font license referenced by manifest: $relativeLicense" }
    }
    foreach ($binary in @('aegis-dock.exe', 'aegis-dock-settings.exe')) {
        Assert-Win64Executable (Join-Path $packageRoot $binary)
    }
    $compileOutput = Join-Path $stagingRoot 'output'
    $arguments = @('/Qp', "/DPackageDir=$packageRoot", "/DAppVersion=$Version", "/DAppName=$appName",
        "/DAppGuid=$appGuid", "/DOutputDir=$compileOutput", "/DOutputBaseName=$outputBaseName",
        (Join-Path $PSScriptRoot 'installer.iss'))
    & $compiler @arguments
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed (exit $LASTEXITCODE); existing installer was retained." }
    $compiled = Join-Path $compileOutput ($outputBaseName + '.exe')
    if (-not (Test-Path -LiteralPath $compiled -PathType Leaf)) { throw 'Compiler did not produce the expected installer.' }
    $destinationInstaller = Join-Path $distRoot ($outputBaseName + '.exe')
    $hash = (Get-FileHash -LiteralPath $compiled -Algorithm SHA256).Hash
    Move-Item -LiteralPath $compiled -Destination $destinationInstaller -Force
    [IO.File]::WriteAllText(($destinationInstaller + '.sha256'), "$hash  $outputBaseName.exe`r`n", [Text.Encoding]::ASCII)
    Write-Output "Installer: $destinationInstaller"
    Write-Output "SHA256: $hash"
    if ($VerificationName) { Write-Output "Verification identity: $appName (AppId AegisDock.$appGuid); do not launch the app during installer tests." }
} finally {
    if ($stagingRoot -and (Test-Path -LiteralPath $stagingRoot)) {
        $resolvedStage = [IO.Path]::GetFullPath($stagingRoot)
        $expectedParent = $distRoot + [IO.Path]::DirectorySeparatorChar
        if (-not $resolvedStage.StartsWith($expectedParent, [StringComparison]::OrdinalIgnoreCase) -or
            [IO.Path]::GetDirectoryName($resolvedStage) -ne $distRoot -or
            [IO.Path]::GetFileName($resolvedStage) -notmatch '^\.installer-[a-f0-9]{32}$') {
            throw "Refusing cleanup outside the unique installer staging directory: $resolvedStage"
        }
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
}
