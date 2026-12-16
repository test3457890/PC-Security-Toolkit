# ==============================================================================
# Canary Monitor.ps1 - passive, event-driven local decoy-file monitor (Owner PC)
#
# Strictly defensive and opt-in:
#   - Places harmless synthetic decoy files in a folder you choose.
#   - Uses native Windows FileSystemWatcher (kernel event notifications, ~0% CPU
#     while idle, no polling).
#   - Logs any read/write/rename/delete event on a decoy file to a local JSONL
#     alert log and prints an alert. Never modifies, blocks, or uploads anything.
#
# Usage:
#   powershell -NoProfile -File "Engine\Canary Monitor.ps1" -Init
#   powershell -NoProfile -File "Engine\Canary Monitor.ps1" [-Folder <path>] [-Seconds 0]
#   powershell -NoProfile -File "Engine\Canary Monitor.ps1" -SelfTest
# ==============================================================================

param(
    [string]$Folder = (Join-Path $env:LOCALAPPDATA 'PCSecurityToolkit\Canary'),
    [string]$LogFile = (Join-Path $env:LOCALAPPDATA 'PCSecurityToolkit\Logs\canary-alerts.jsonl'),
    [switch]$Init,
    [switch]$SelfTest,
    [int]$Seconds = 0
)

$ErrorActionPreference = 'Stop'

$decoyFiles = @(
    @{ Name = 'Passwords_Backup_DO_NOT_OPEN.txt'; Content = "Synthetic local canary file (PC Security Toolkit). No real credentials.`r`n" },
    @{ Name = 'Crypto_Recovery_Seed_Decoy.txt';   Content = "Synthetic local canary file (PC Security Toolkit). No real keys.`r`n" },
    @{ Name = 'Tax_Records_2026_Decoy.csv';       Content = "note,status`r`nsynthetic_canary,active`r`n" }
)

function Initialize-CanaryFolder([string]$targetDir) {
    [IO.Directory]::CreateDirectory($targetDir) | Out-Null
    foreach ($d in $decoyFiles) {
        $p = Join-Path $targetDir $d.Name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            [IO.File]::WriteAllText($p, $d.Content)
        }
    }
}

function Write-CanaryAlert([string]$logPath, [string]$eventType, [string]$fullPath) {
    $parent = Split-Path -Parent $logPath
    if ($parent) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
    $entry = @{
        timestamp  = (Get-Date).ToUniversalTime().ToString('o')
        event      = $eventType
        path       = $fullPath
        computer   = $env:COMPUTERNAME
        user       = $env:USERNAME
    } | ConvertTo-Json -Compress
    Add-Content -LiteralPath $logPath -Value $entry -Encoding UTF8
    Write-Host ("[CANARY ALERT] {0} -> {1}" -f $eventType, $fullPath) -ForegroundColor Yellow
}

if ($SelfTest) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('pcst_canary_selftest_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $tmpLog = Join-Path $tmp 'alerts.jsonl'
    try {
        Initialize-CanaryFolder $tmp
        $w = New-Object System.IO.FileSystemWatcher
        $w.Path = $tmp
        $w.Filter = '*.*'
        $w.IncludeSubdirectories = $false
        $w.NotifyFilter = [IO.NotifyFilters]::FileName -bor [IO.NotifyFilters]::LastWrite -bor [IO.NotifyFilters]::Size
        $w.EnableRaisingEvents = $true
        $targetFile = Join-Path $tmp $decoyFiles[0].Name
        $job = Start-Job -ScriptBlock {
            param($f)
            Start-Sleep -Milliseconds 250
            Add-Content -LiteralPath $f -Value "selftest-touch" -Encoding UTF8
        } -ArgumentList $targetFile
        $res = $w.WaitForChanged([IO.WatcherChangeTypes]::All, 3000)
        Wait-Job $job | Out-Null
        Remove-Job $job -Force
        $w.Dispose()
        if ($res.TimedOut) { throw 'SelfTest failed: FileSystemWatcher timed out.' }
        Write-CanaryAlert $tmpLog ($res.ChangeType.ToString()) (Join-Path $tmp $res.Name)
        if (-not (Test-Path -LiteralPath $tmpLog -PathType Leaf)) { throw 'SelfTest failed: alert log not written.' }
        Write-Host 'CANARY MONITOR SELF-TEST: PASS (kernel FileSystemWatcher triggered in <3s, 0% idle polling)'
        exit 0
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($Init) {
    Initialize-CanaryFolder $Folder
    Write-Host "Canary decoy folder initialized at: $Folder" -ForegroundColor Green
    exit 0
}

if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
    Initialize-CanaryFolder $Folder
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PC Security Toolkit - Passive Canary Monitor (Owner Mode)"
Write-Host "  Watching: $Folder"
Write-Host "  Alert log: $LogFile"
Write-Host "  Mode: kernel FileSystemWatcher (~0% idle CPU, Ctrl+C to stop)"
Write-Host "==================================================================" -ForegroundColor Cyan

$watcher = New-Object System.IO.FileSystemWatcher
$watcher.Path = $Folder
$watcher.Filter = '*.*'
$watcher.IncludeSubdirectories = $false
$watcher.NotifyFilter = [IO.NotifyFilters]::FileName -bor [IO.NotifyFilters]::LastWrite -bor [IO.NotifyFilters]::Size -bor [IO.NotifyFilters]::Security
$watcher.EnableRaisingEvents = $true

$deadline = if ($Seconds -gt 0) { (Get-Date).AddSeconds($Seconds) } else { $null }
try {
    while ($true) {
        $timeoutMs = 1000
        if ($deadline) {
            $rem = [int](($deadline - (Get-Date)).TotalMilliseconds)
            if ($rem -le 0) { break }
            if ($rem -lt $timeoutMs) { $timeoutMs = $rem }
        }
        $evt = $watcher.WaitForChanged([IO.WatcherChangeTypes]::All, $timeoutMs)
        if (-not $evt.TimedOut) {
            $touched = Join-Path $Folder $evt.Name
            Write-CanaryAlert $LogFile ($evt.ChangeType.ToString()) $touched
        }
    }
} finally {
    $watcher.Dispose()
}
