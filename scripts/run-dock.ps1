# AegisDock launcher: starts aegis-dock.exe, restarts it if it exits abnormally,
# and writes exit codes plus any error output (panic messages) to a log.
# A normal exit (code 0: Quit from the dock, or another instance already running) stops the loop.
param(
    [string]$Exe = '',
    [int]$MaxRestarts = 5,
    [int]$WindowSeconds = 120
)
$ErrorActionPreference = 'Stop'

if (-not $Exe) {
    # Prefer the local release build so development runs pick up fresh changes.
    $candidates = @(
        (Join-Path $PSScriptRoot '..\target\release\aegis-dock.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\AegisDock\aegis-dock.exe')
    )
    $Exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
$logDir = Join-Path $env:LOCALAPPDATA 'AegisDock\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'dock.log'
function Write-Log([string]$text) {
    Add-Content -LiteralPath $log -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $text) -Encoding UTF8
}

if (-not $Exe -or -not (Test-Path -LiteralPath $Exe)) {
    Write-Log 'aegis-dock.exe not found (install AegisDock or build target\release).'
    exit 1
}

$env:RUST_BACKTRACE = '1'
$restarts = New-Object System.Collections.Generic.List[datetime]
Write-Log "launcher start: $Exe"
while ($true) {
    $errFile = Join-Path $logDir 'last-stderr.txt'
    $proc = Start-Process -FilePath $Exe -PassThru -Wait -RedirectStandardError $errFile
    $code = $proc.ExitCode
    $stderr = if (Test-Path -LiteralPath $errFile) { (Get-Content -LiteralPath $errFile -Raw) } else { '' }
    if ($stderr) { Write-Log ("stderr:`n" + $stderr.TrimEnd()) }
    if ($code -eq 0) {
        Write-Log 'dock exited normally (code 0); launcher stops.'
        break
    }
    Write-Log "dock exited abnormally (code $code); restarting."
    $now = Get-Date
    $restarts.Add($now)
    $recent = @($restarts | Where-Object { ($now - $_).TotalSeconds -le $WindowSeconds })
    if ($recent.Count -gt $MaxRestarts) {
        Write-Log "more than $MaxRestarts crashes within $WindowSeconds s; launcher gives up."
        break
    }
    Start-Sleep -Seconds 2
}
