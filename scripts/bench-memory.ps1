<#
.SYNOPSIS
Reproducible idle resident-memory, WebView2-isolation, and zero-network benchmark for AegisDock.
#>
[CmdletBinding()]
param(
    [string]$DockExe = '',
    [int]$WaitSeconds = 60,
    [int]$Samples = 5,
    [string]$JsonOut = ''
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

if (-not $DockExe) {
    $candidates = @(
        (Join-Path $projectRoot 'target\x86_64-pc-windows-msvc\release\aegis-dock.exe'),
        (Join-Path $projectRoot 'target\release\aegis-dock.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\AegisDock\aegis-dock.exe')
    )
    $DockExe = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}
if (-not $DockExe -or -not (Test-Path -LiteralPath $DockExe -PathType Leaf)) {
    throw 'aegis-dock.exe not found. Build release first (cargo build --release -p aegis-app).'
}

$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('aegis-bench-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
$cfgPath = Join-Path $tempDir 'config.toml'
@"
version = 1
ui_language = "en"
edge = "Bottom"

[appearance]
skin = "builtin:obsidian"

[appearance.label]
font = "Tahoma"
size = 12.0

[behavior]
reserve_space = false
show_tray_icon = false
"@ | Set-Content -LiteralPath $cfgPath -Encoding UTF8

$proc = $null
try {
    $proc = Start-Process -FilePath $DockExe -ArgumentList @('--config', $cfgPath) -PassThru
    Start-Sleep -Seconds $WaitSeconds

    $privList = New-Object System.Collections.Generic.List[double]
    $wsList = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Samples; $i++) {
        $p = Get-Process -Id $proc.Id -ErrorAction Stop
        $privList.Add([math]::Round($p.PrivateMemorySize64 / 1MB, 2))
        $wsList.Add([math]::Round($p.WorkingSet64 / 1MB, 2))
        if ($i + 1 -lt $Samples) { Start-Sleep -Seconds 2 }
    }

    $sortedPriv = $privList | Sort-Object
    $sortedWs = $wsList | Sort-Object
    $mid = [math]::Floor($Samples / 2)
    $medianPriv = $sortedPriv[$mid]
    $medianWs = $sortedWs[$mid]

    $webviewChildren = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($proc.Id)" |
        Where-Object { $_.Name -match 'msedgewebview2' }).Count
    $tcpCount = @(Get-NetTCPConnection -OwningProcess $proc.Id -ErrorAction SilentlyContinue).Count
    $udpCount = @(Get-NetUDPEndpoint -OwningProcess $proc.Id -ErrorAction SilentlyContinue).Count
    $binSizeMb = [math]::Round((Get-Item -LiteralPath $DockExe).Length / 1MB, 2)

    $result = [ordered]@{
        binary_size_mb = $binSizeMb
        wait_seconds = $WaitSeconds
        samples = $Samples
        median_private_mb = $medianPriv
        median_working_set_mb = $medianWs
        webview2_children = $webviewChildren
        tcp_sockets = $tcpCount
        udp_sockets = $udpCount
    }
    if ($JsonOut) {
        $result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $JsonOut -Encoding UTF8
    }
    $result | ConvertTo-Json -Depth 4
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
